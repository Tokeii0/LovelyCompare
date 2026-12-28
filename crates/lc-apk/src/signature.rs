//! Pure-Rust Android APK Signing Block (`APK Sig Block 42` v2/v3/v3.1) scanner, v1 JAR
//! PKCS#7 SignedData DER extractor, X.509 Certificate parser, and repackaging detector.
//!
//! Zero OpenSSL, zero external CLI tools, and zero non-test `.unwrap()`.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sha1::Digest as _;

use crate::{ApkError, ApkResult};

/// 16-byte magic footer of the Android APK Signing Block.
pub const APK_SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";
/// APK Signature Scheme v2 ID (`0x7109871a`).
pub const APK_SIG_SCHEME_V2_ID: u32 = 0x7109_871a;
/// APK Signature Scheme v3 ID (`0xf05368c0`).
pub const APK_SIG_SCHEME_V3_ID: u32 = 0xf053_68c0;
/// APK Signature Scheme v3.1 ID (`0x1b93ad61`).
pub const APK_SIG_SCHEME_V3_1_ID: u32 = 0x1b93_ad61;

const ZIP_EOCD_SIGNATURE: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];
const OID_PKCS7_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";

/// Parsed X.509 signing certificate forensic metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApkCertificateInfo {
    pub subject: String,
    pub issuer: String,
    /// Uppercase hexadecimal serial number.
    pub serial_hex: String,
    /// ISO-8601 / RFC 3339 UTC timestamp string (e.g. `2025-01-01T00:00:00Z`).
    pub not_before: String,
    /// ISO-8601 / RFC 3339 UTC timestamp string.
    pub not_after: String,
    /// Public key algorithm description (e.g. `RSA (2048-bit)`, `EC (P-256)`, `Ed25519`).
    pub key_algorithm: String,
    /// Uppercase colon-separated SHA-256 fingerprint of raw DER certificate bytes (`AA:BB:...`).
    pub sha256_fingerprint: String,
    /// Uppercase colon-separated SHA-1 fingerprint of raw DER certificate bytes (`AA:BB:...`).
    pub sha1_fingerprint: String,
}

/// Complete signature scheme and certificate summary for a single APK.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApkSignatureInfo {
    pub v1_jar: bool,
    pub v2_apk_sig: bool,
    pub v3_apk_sig: bool,
    pub v3_1_apk_sig: bool,
    pub signing_block_present: bool,
    pub signing_block_ids: Vec<u32>,
    pub v1_signature_files: Vec<String>,
    pub certificates: Vec<ApkCertificateInfo>,
}

impl ApkSignatureInfo {
    /// Returns `true` if any signing scheme or certificate is detected.
    pub fn is_signed(&self) -> bool {
        self.v1_jar
            || self.v2_apk_sig
            || self.v3_apk_sig
            || self.v3_1_apk_sig
            || !self.certificates.is_empty()
    }

    /// Human-readable active scheme list (e.g. `["v1", "v2", "v3"]`).
    pub fn active_schemes(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.v1_jar {
            out.push("v1 (JAR)");
        }
        if self.v2_apk_sig {
            out.push("v2");
        }
        if self.v3_apk_sig {
            out.push("v3");
        }
        if self.v3_1_apk_sig {
            out.push("v3.1");
        }
        out
    }
}

/// High-level forensic verdict comparing two APKs' signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureDiffStatus {
    Identical,
    CertificateChanged,
    SchemeChanged,
    Unsigned,
    OneSideUnsigned,
}

/// Forensic diff between the left and right APK signature schemes and signing certificates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureDiff {
    pub status: SignatureDiffStatus,
    /// Flagged `true` whenever signing certificates differ or only one APK is signed.
    pub repackaging_alert: bool,
    pub left: ApkSignatureInfo,
    pub right: ApkSignatureInfo,
    pub added_fingerprints: Vec<String>,
    pub removed_fingerprints: Vec<String>,
    pub shared_fingerprints: Vec<String>,
}

/// Inspect both APK Signing Block (v2/v3/v3.1) and v1 JAR signature files (`META-INF/*.RSA|DSA|EC`).
pub fn inspect_apk_signatures(
    apk_bytes: &[u8],
    v1_sig_files: &[(String, Vec<u8>)],
    has_v1_manifest_mf: bool,
) -> ApkSignatureInfo {
    let mut info = ApkSignatureInfo::default();
    let mut seen_fp = BTreeSet::new();

    // 1. Scan APK Signing Block before ZIP Central Directory
    if let Some(block) = scan_apk_signing_block(apk_bytes) {
        info.signing_block_present = true;
        info.v2_apk_sig = block.v2_apk_sig;
        info.v3_apk_sig = block.v3_apk_sig;
        info.v3_1_apk_sig = block.v3_1_apk_sig;
        info.signing_block_ids = block.block_ids;
        for cert_der in block.raw_certs {
            if let Ok(cert) = parse_x509_certificate(&cert_der)
                && seen_fp.insert(cert.sha256_fingerprint.clone())
            {
                info.certificates.push(cert);
            }
        }
    }

    // 2. Inspect v1 JAR signature blocks (META-INF/*.RSA, *.DSA, *.EC)
    if !v1_sig_files.is_empty() {
        info.v1_jar = has_v1_manifest_mf || !v1_sig_files.is_empty();
        for (path, data) in v1_sig_files {
            info.v1_signature_files.push(path.clone());
            if let Ok(certs) = extract_pkcs7_certificates(data) {
                for cert in certs {
                    if seen_fp.insert(cert.sha256_fingerprint.clone()) {
                        info.certificates.push(cert);
                    }
                }
            }
        }
    }

    info
}

/// Compare signature schemes and certificates between two APKs.
pub fn diff_signatures(left: &ApkSignatureInfo, right: &ApkSignatureInfo) -> SignatureDiff {
    let left_signed = left.is_signed();
    let right_signed = right.is_signed();

    let left_fps: BTreeSet<String> = left
        .certificates
        .iter()
        .map(|c| c.sha256_fingerprint.clone())
        .collect();
    let right_fps: BTreeSet<String> = right
        .certificates
        .iter()
        .map(|c| c.sha256_fingerprint.clone())
        .collect();

    let added_fingerprints: Vec<String> = right_fps.difference(&left_fps).cloned().collect();
    let removed_fingerprints: Vec<String> = left_fps.difference(&right_fps).cloned().collect();
    let shared_fingerprints: Vec<String> = left_fps.intersection(&right_fps).cloned().collect();

    let schemes_identical = left.v1_jar == right.v1_jar
        && left.v2_apk_sig == right.v2_apk_sig
        && left.v3_apk_sig == right.v3_apk_sig
        && left.v3_1_apk_sig == right.v3_1_apk_sig;

    let (status, repackaging_alert) = match (left_signed, right_signed) {
        (false, false) => (SignatureDiffStatus::Unsigned, false),
        (true, false) | (false, true) => (SignatureDiffStatus::OneSideUnsigned, true),
        (true, true) => {
            if left_fps != right_fps {
                (SignatureDiffStatus::CertificateChanged, true)
            } else if !schemes_identical {
                (SignatureDiffStatus::SchemeChanged, false)
            } else {
                (SignatureDiffStatus::Identical, false)
            }
        }
    };

    SignatureDiff {
        status,
        repackaging_alert,
        left: left.clone(),
        right: right.clone(),
        added_fingerprints,
        removed_fingerprints,
        shared_fingerprints,
    }
}

// ============================================================================
// APK Signing Block (APK Sig Block 42) Scanner
// ============================================================================

struct ScannedSigBlock {
    v2_apk_sig: bool,
    v3_apk_sig: bool,
    v3_1_apk_sig: bool,
    block_ids: Vec<u32>,
    raw_certs: Vec<Vec<u8>>,
}

/// Find the offset of the ZIP End of Central Directory (EOCD) record.
pub(crate) fn find_zip_eocd(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 22 {
        return None;
    }
    let max_comment = 65_535usize;
    let min_pos = bytes.len().saturating_sub(22 + max_comment);
    let mut pos = bytes.len() - 22;
    loop {
        if bytes[pos..pos + 4] == ZIP_EOCD_SIGNATURE {
            let comment_len = u16::from_le_bytes([bytes[pos + 20], bytes[pos + 21]]) as usize;
            if pos + 22 + comment_len == bytes.len() {
                return Some(pos);
            }
        }
        if pos == min_pos {
            break;
        }
        pos -= 1;
    }
    None
}

fn scan_apk_signing_block(bytes: &[u8]) -> Option<ScannedSigBlock> {
    let eocd_pos = find_zip_eocd(bytes)?;
    let cd_offset = u32::from_le_bytes([
        bytes[eocd_pos + 16],
        bytes[eocd_pos + 17],
        bytes[eocd_pos + 18],
        bytes[eocd_pos + 19],
    ]) as usize;

    if cd_offset < 32 || cd_offset > eocd_pos {
        return None;
    }

    // Check 16-byte magic right before Central Directory
    if &bytes[cd_offset - 16..cd_offset] != APK_SIG_BLOCK_MAGIC {
        return None;
    }

    let footer_size = u64::from_le_bytes([
        bytes[cd_offset - 24],
        bytes[cd_offset - 23],
        bytes[cd_offset - 22],
        bytes[cd_offset - 21],
        bytes[cd_offset - 20],
        bytes[cd_offset - 19],
        bytes[cd_offset - 18],
        bytes[cd_offset - 17],
    ]);

    // Total on-disk block size = footer_size + 8 (for leading uint64 size field)
    let total_size = usize::try_from(footer_size.checked_add(8)?).ok()?;
    if total_size < 32 || total_size > cd_offset {
        return None;
    }
    let block_start = cd_offset - total_size;

    let header_size = u64::from_le_bytes([
        bytes[block_start],
        bytes[block_start + 1],
        bytes[block_start + 2],
        bytes[block_start + 3],
        bytes[block_start + 4],
        bytes[block_start + 5],
        bytes[block_start + 6],
        bytes[block_start + 7],
    ]);
    if header_size != footer_size {
        return None;
    }

    let pairs_start = block_start + 8;
    let pairs_end = cd_offset - 24;
    let mut pos = pairs_start;

    let mut result = ScannedSigBlock {
        v2_apk_sig: false,
        v3_apk_sig: false,
        v3_1_apk_sig: false,
        block_ids: Vec::new(),
        raw_certs: Vec::new(),
    };

    while pos + 12 <= pairs_end {
        let pair_len = u64::from_le_bytes([
            bytes[pos],
            bytes[pos + 1],
            bytes[pos + 2],
            bytes[pos + 3],
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]);
        pos += 8;
        let pair_len_usize = match usize::try_from(pair_len) {
            Ok(v) if v >= 4 => v,
            _ => break,
        };
        let Some(pair_end) = pos.checked_add(pair_len_usize) else {
            break;
        };
        if pair_end > pairs_end {
            break;
        }
        let id = u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
        let value = &bytes[pos + 4..pair_end];
        result.block_ids.push(id);

        match id {
            APK_SIG_SCHEME_V2_ID => {
                result.v2_apk_sig = true;
                extract_v2_v3_signer_certs(value, &mut result.raw_certs);
            }
            APK_SIG_SCHEME_V3_ID => {
                result.v3_apk_sig = true;
                extract_v2_v3_signer_certs(value, &mut result.raw_certs);
            }
            APK_SIG_SCHEME_V3_1_ID => {
                result.v3_1_apk_sig = true;
                extract_v2_v3_signer_certs(value, &mut result.raw_certs);
            }
            _ => {}
        }

        pos = pair_end;
    }

    Some(result)
}

/// Extract length-prefixed X.509 DER certificates from an APK Sig Scheme v2 / v3 / v3.1 block.
fn extract_v2_v3_signer_certs(block_val: &[u8], out_certs: &mut Vec<Vec<u8>>) {
    let Some(signers_seq) = read_len_prefixed_u32(block_val, &mut 0) else {
        return;
    };
    let mut s_pos = 0usize;
    while s_pos < signers_seq.len() {
        let Some(signer) = read_len_prefixed_u32(signers_seq, &mut s_pos) else {
            break;
        };
        let mut inner_pos = 0usize;
        let Some(signed_data) = read_len_prefixed_u32(signer, &mut inner_pos) else {
            continue;
        };
        let mut sd_pos = 0usize;
        // 1. digests (skip)
        if read_len_prefixed_u32(signed_data, &mut sd_pos).is_none() {
            continue;
        }
        // 2. certificates sequence
        let Some(certs_seq) = read_len_prefixed_u32(signed_data, &mut sd_pos) else {
            continue;
        };
        let mut c_pos = 0usize;
        while c_pos < certs_seq.len() {
            let Some(cert_bytes) = read_len_prefixed_u32(certs_seq, &mut c_pos) else {
                break;
            };
            if !cert_bytes.is_empty() {
                out_certs.push(cert_bytes.to_vec());
            }
        }
    }
}

fn read_len_prefixed_u32<'a>(buf: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let hdr = buf.get(*pos..*pos + 4)?;
    let len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    *pos += 4;
    let end = pos.checked_add(len)?;
    let slice = buf.get(*pos..end)?;
    *pos = end;
    Some(slice)
}

// ============================================================================
// Pure-Rust ASN.1 DER / BER TLV, PKCS#7 SignedData & X.509 Certificate Parser
// ============================================================================

#[derive(Debug, Clone, Copy)]
struct DerNode<'a> {
    tag: u8,
    content: &'a [u8],
    /// Exact TLV bytes including tag and length prefix (needed for DER cert hashing).
    raw: &'a [u8],
}

const MAX_DER_DEPTH: usize = 32;

fn parse_der_tlv<'a>(input: &'a [u8]) -> Option<(DerNode<'a>, &'a [u8])> {
    parse_der_tlv_depth(input, 0)
}

fn parse_der_tlv_depth<'a>(input: &'a [u8], depth: usize) -> Option<(DerNode<'a>, &'a [u8])> {
    if depth >= MAX_DER_DEPTH || input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let mut pos = 1usize;

    // Multi-byte tag number (high-tag-number form)
    if (tag & 0x1F) == 0x1F {
        let mut count = 0;
        loop {
            let b = *input.get(pos)?;
            pos += 1;
            count += 1;
            if (b & 0x80) == 0 {
                break;
            }
            if count >= 4 {
                return None;
            }
        }
    }

    let len_byte = *input.get(pos)?;
    pos += 1;

    if len_byte == 0x80 {
        // BER indefinite length (only valid for constructed tags; used by some JAR PKCS#7 signers)
        if (tag & 0x20) == 0 {
            return None;
        }
        let content_start = pos;
        let mut scan = pos;
        while scan + 2 <= input.len() {
            if input[scan] == 0x00 && input[scan + 1] == 0x00 {
                let content = &input[content_start..scan];
                let end = scan + 2;
                return Some((
                    DerNode {
                        tag,
                        content,
                        raw: &input[..end],
                    },
                    &input[end..],
                ));
            }
            let (_, rest) = parse_der_tlv_depth(&input[scan..], depth + 1)?;
            let consumed = input.len() - scan - rest.len();
            if consumed == 0 {
                return None;
            }
            scan += consumed;
        }
        return None;
    }

    let content_len = if (len_byte & 0x80) == 0 {
        len_byte as usize
    } else {
        let num_octets = (len_byte & 0x7F) as usize;
        if num_octets == 0 || num_octets > 4 {
            return None;
        }
        let len_slice = input.get(pos..pos + num_octets)?;
        pos += num_octets;
        let mut l = 0usize;
        for &b in len_slice {
            l = (l << 8) | (b as usize);
        }
        l
    };

    let end = pos.checked_add(content_len)?;
    if end > input.len() {
        return None;
    }

    Some((
        DerNode {
            tag,
            content: &input[pos..end],
            raw: &input[..end],
        },
        &input[end..],
    ))
}

fn parse_der_children<'a>(mut buf: &'a [u8]) -> Vec<DerNode<'a>> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        if buf.len() >= 2 && buf[0] == 0 && buf[1] == 0 {
            break;
        }
        let Some((node, rest)) = parse_der_tlv(buf) else {
            break;
        };
        out.push(node);
        buf = rest;
    }
    out
}

/// Extract all X.509 certificates embedded in a v1 PKCS#7 SignedData DER blob (`META-INF/*.RSA`).
pub fn extract_pkcs7_certificates(der: &[u8]) -> ApkResult<Vec<ApkCertificateInfo>> {
    let mut certs = Vec::new();
    let mut seen = BTreeSet::new();

    if let Some((root, _)) = parse_der_tlv(der)
        && root.tag == 0x30
    {
        let top_children = parse_der_children(root.content);
        // ContentInfo ::= SEQUENCE { contentType OID (1.2.840.113549.1.7.2), content [0] EXPLICIT SignedData }
        let is_signed_data = top_children
            .first()
            .filter(|n| n.tag == 0x06)
            .and_then(|n| parse_oid(n.content))
            .as_deref()
            == Some(OID_PKCS7_SIGNED_DATA);

        if is_signed_data
            && let Some(content_wrapper) = top_children.get(1).filter(|n| n.tag == 0xA0)
            && let Some((signed_data, _)) = parse_der_tlv(content_wrapper.content)
            && signed_data.tag == 0x30
        {
            for field in parse_der_children(signed_data.content) {
                // certificates [0] IMPLICIT CertificateSet OPTIONAL (tag 0xA0)
                if field.tag == 0xA0 {
                    for cert_node in parse_der_children(field.content) {
                        if cert_node.tag == 0x30
                            && let Ok(info) = parse_x509_certificate(cert_node.raw)
                            && seen.insert(info.sha256_fingerprint.clone())
                        {
                            certs.push(info);
                        }
                    }
                }
            }
        }
    }

    // Fallback: raw X.509 DER certificate directly.
    if certs.is_empty()
        && let Ok(info) = parse_x509_certificate(der)
    {
        certs.push(info);
    }

    if certs.is_empty() {
        return Err(ApkError::InvalidSignature(
            "no valid X.509 certificates found in PKCS#7 container".into(),
        ));
    }

    Ok(certs)
}

/// Parse a DER-encoded X.509 certificate into [`ApkCertificateInfo`].
pub fn parse_x509_certificate(der: &[u8]) -> ApkResult<ApkCertificateInfo> {
    let (cert_seq, _) = parse_der_tlv(der)
        .filter(|(n, _)| n.tag == 0x30)
        .ok_or_else(|| ApkError::InvalidSignature("X.509 certificate is not a DER SEQUENCE".into()))?;

    let cert_raw = cert_seq.raw;
    let cert_fields = parse_der_children(cert_seq.content);
    if cert_fields.len() < 3 || cert_fields[0].tag != 0x30 {
        return Err(ApkError::InvalidSignature(
            "X.509 certificate missing tbsCertificate / signatureAlgorithm / signatureValue".into(),
        ));
    }

    let tbs_fields = parse_der_children(cert_fields[0].content);
    if tbs_fields.len() < 6 {
        return Err(ApkError::InvalidSignature(format!(
            "tbsCertificate has too few fields ({})",
            tbs_fields.len()
        )));
    }

    // Optional explicit [0] version tag at index 0
    let mut idx = 0usize;
    if tbs_fields[0].tag == 0xA0 {
        idx = 1;
    }
    if tbs_fields.len() < idx + 6 {
        return Err(ApkError::InvalidSignature(
            "tbsCertificate truncated after version field".into(),
        ));
    }

    let serial_node = tbs_fields[idx];
    if serial_node.tag != 0x02 {
        return Err(ApkError::InvalidSignature(
            "tbsCertificate serialNumber is not an INTEGER".into(),
        ));
    }
    let serial_hex = format_serial_hex(serial_node.content);

    // idx + 1 is signature AlgorithmIdentifier
    let issuer = format_x509_name(tbs_fields[idx + 2])?;
    let (not_before, not_after) = parse_x509_validity(tbs_fields[idx + 3])?;
    let subject = format_x509_name(tbs_fields[idx + 4])?;
    let key_algorithm = parse_spki_algorithm(tbs_fields[idx + 5]);

    let sha256 = sha2::Sha256::digest(cert_raw);
    let sha1 = sha1::Sha1::digest(cert_raw);

    Ok(ApkCertificateInfo {
        subject,
        issuer,
        serial_hex,
        not_before,
        not_after,
        key_algorithm,
        sha256_fingerprint: format_colon_hex(sha256.as_slice()),
        sha1_fingerprint: format_colon_hex(sha1.as_slice()),
    })
}

fn format_serial_hex(bytes: &[u8]) -> String {
    let trimmed = if bytes.len() > 1 && bytes[0] == 0x00 {
        &bytes[1..]
    } else {
        bytes
    };
    let mut out = String::with_capacity(trimmed.len() * 2);
    for &b in trimmed {
        let _ = write!(out, "{b:02X}");
    }
    if out.is_empty() {
        "00".to_string()
    } else {
        out
    }
}

fn format_colon_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        let _ = write!(out, "{b:02X}");
    }
    out
}

fn format_x509_name(name_seq: DerNode<'_>) -> ApkResult<String> {
    if name_seq.tag != 0x30 {
        return Err(ApkError::InvalidSignature(
            "X.509 Name is not a SEQUENCE".into(),
        ));
    }
    let mut parts = Vec::new();
    for rdn_set in parse_der_children(name_seq.content) {
        if rdn_set.tag != 0x31 {
            continue;
        }
        for atv in parse_der_children(rdn_set.content) {
            if atv.tag != 0x30 {
                continue;
            }
            let pair = parse_der_children(atv.content);
            if pair.len() < 2 || pair[0].tag != 0x06 {
                continue;
            }
            let oid = parse_oid(pair[0].content).unwrap_or_else(|| "?".to_string());
            let key = oid_to_rdn_label(&oid);
            let val = decode_asn1_string(pair[1]);
            parts.push(format!("{key}={val}"));
        }
    }
    Ok(parts.join(", "))
}

fn oid_to_rdn_label(oid: &str) -> &str {
    match oid {
        "2.5.4.3" => "CN",
        "2.5.4.5" => "SERIALNUMBER",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "1.2.840.113549.1.9.1" => "E",
        "0.9.2342.19200300.100.1.25" => "DC",
        other => other,
    }
}

fn decode_asn1_string(node: DerNode<'_>) -> String {
    match node.tag {
        0x1E => {
            // BMPString (UTF-16BE)
            let mut units = Vec::with_capacity(node.content.len() / 2);
            for &[b0, b1] in node.content.as_chunks::<2>().0 {
                units.push(u16::from_be_bytes([b0, b1]));
            }
            String::from_utf16_lossy(&units)
        }
        _ => String::from_utf8_lossy(node.content).into_owned(),
    }
}

fn parse_x509_validity(validity_seq: DerNode<'_>) -> ApkResult<(String, String)> {
    if validity_seq.tag != 0x30 {
        return Err(ApkError::InvalidSignature(
            "X.509 Validity is not a SEQUENCE".into(),
        ));
    }
    let items = parse_der_children(validity_seq.content);
    if items.len() < 2 {
        return Err(ApkError::InvalidSignature(
            "X.509 Validity missing notBefore/notAfter".into(),
        ));
    }
    Ok((parse_asn1_time(items[0]), parse_asn1_time(items[1])))
}

fn parse_asn1_time(node: DerNode<'_>) -> String {
    let raw = String::from_utf8_lossy(node.content);
    let s = raw.trim();
    match node.tag {
        0x17 if s.is_ascii() && s.len() >= 12 => {
            // UTCTime: YYMMDDHHMMSSZ (RFC 5280: YY >= 50 -> 19YY, else 20YY)
            let yy: u32 = s[0..2].parse().unwrap_or(0);
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            format!(
                "{year:04}-{}-{}T{}:{}:{}Z",
                &s[2..4],
                &s[4..6],
                &s[6..8],
                &s[8..10],
                &s[10..12]
            )
        }
        0x18 if s.is_ascii() && s.len() >= 14 => {
            // GeneralizedTime: YYYYMMDDHHMMSSZ
            format!(
                "{}-{}-{}T{}:{}:{}Z",
                &s[0..4],
                &s[4..6],
                &s[6..8],
                &s[8..10],
                &s[10..12],
                &s[12..14]
            )
        }
        _ => s.to_string(),
    }
}

fn parse_spki_algorithm(spki: DerNode<'_>) -> String {
    if spki.tag != 0x30 {
        return "Unknown".to_string();
    }
    let fields = parse_der_children(spki.content);
    let Some(alg_seq) = fields.first().filter(|n| n.tag == 0x30) else {
        return "Unknown".to_string();
    };
    let alg_items = parse_der_children(alg_seq.content);
    let Some(oid) = alg_items
        .first()
        .filter(|n| n.tag == 0x06)
        .and_then(|n| parse_oid(n.content))
    else {
        return "Unknown".to_string();
    };

    match oid.as_str() {
        "1.2.840.113549.1.1.1" => {
            // Try to extract RSA modulus bit-length from BIT STRING -> SEQUENCE { modulus INTEGER, exp INTEGER }
            if let Some(bit_str) = fields.get(1).filter(|n| n.tag == 0x03 && n.content.len() > 1)
                && let Some((rsa_seq, _)) = parse_der_tlv(&bit_str.content[1..])
            {
                let rsa_parts = parse_der_children(rsa_seq.content);
                if let Some(modulus) = rsa_parts.first().filter(|n| n.tag == 0x02) {
                    let trimmed = if modulus.content.len() > 1 && modulus.content[0] == 0 {
                        &modulus.content[1..]
                    } else {
                        modulus.content
                    };
                    let bits = trimmed.len() * 8;
                    if bits >= 512 {
                        return format!("RSA ({bits}-bit)");
                    }
                }
            }
            "RSA".to_string()
        }
        "1.2.840.10045.2.1" => {
            let curve = alg_items
                .get(1)
                .filter(|n| n.tag == 0x06)
                .and_then(|n| parse_oid(n.content))
                .map(|c| match c.as_str() {
                    "1.2.840.10045.3.1.7" => "P-256",
                    "1.3.132.0.34" => "P-384",
                    "1.3.132.0.35" => "P-521",
                    _ => "ECDSA",
                });
            match curve {
                Some(c) => format!("EC ({c})"),
                None => "EC".to_string(),
            }
        }
        "1.2.840.10040.4.1" => "DSA".to_string(),
        "1.3.101.112" => "Ed25519".to_string(),
        "1.3.101.113" => "Ed448".to_string(),
        other => format!("OID:{other}"),
    }
}

fn parse_oid(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let first = bytes[0];
    let (arc0, arc1) = if first < 40 {
        (0u32, u32::from(first))
    } else if first < 80 {
        (1u32, u32::from(first - 40))
    } else {
        (2u32, u32::from(first - 80))
    };

    let mut out = format!("{arc0}.{arc1}");
    let mut val: u64 = 0;
    let mut in_arc = false;
    for &b in &bytes[1..] {
        in_arc = true;
        val = val.checked_shl(7)?.checked_add(u64::from(b & 0x7F))?;
        if (b & 0x80) == 0 {
            let _ = write!(out, ".{val}");
            val = 0;
            in_arc = false;
        }
    }
    if in_arc {
        return None;
    }
    Some(out)
}

// ============================================================================
// Pure-Rust DER X.509 Certificate, PKCS#7 & APK Signing Block Builders
// (for spec-compliant demo APKs & unit tests)
// ============================================================================

/// Build a spec-compliant DER-encoded X.509 v3 Certificate (2048-bit RSA SPKI) in pure Rust.
pub fn build_der_x509_cert(
    common_name: &str,
    org: &str,
    country: &str,
    serial_bytes: &[u8],
    not_before_utc: &str,
    not_after_utc: &str,
    key_seed: u8,
) -> Vec<u8> {
    // Version [0] EXPLICIT INTEGER 2 (X.509 v3)
    let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
    let serial = der_integer_unsigned(serial_bytes);

    // sha256WithRSAEncryption: 1.2.840.113549.1.1.11 + NULL
    let sig_alg = der_tlv(
        0x30,
        &concat(&[
            der_oid(&[1, 2, 840, 113_549, 1, 1, 11]),
            der_tlv(0x05, &[]),
        ]),
    );

    let name_der = der_x509_name(&[
        (&[2, 5, 4, 3][..], common_name),
        (&[2, 5, 4, 10][..], org),
        (&[2, 5, 4, 6][..], country),
    ]);

    let validity = der_tlv(
        0x30,
        &concat(&[
            der_tlv(0x17, not_before_utc.as_bytes()),
            der_tlv(0x17, not_after_utc.as_bytes()),
        ]),
    );

    // SubjectPublicKeyInfo: rsaEncryption (1.2.840.113549.1.1.1) + 2048-bit modulus
    let mut modulus = vec![0x80 | (key_seed & 0x7F)];
    for i in 1..256usize {
        modulus.push(((i as u8).wrapping_mul(31)).wrapping_add(key_seed));
    }
    let rsa_pub_seq = der_tlv(
        0x30,
        &concat(&[
            der_integer_unsigned(&modulus),
            der_integer_unsigned(&[0x01, 0x00, 0x01]), // 65537
        ]),
    );
    let mut bit_str = Vec::with_capacity(1 + rsa_pub_seq.len());
    bit_str.push(0x00); // unused bits
    bit_str.extend_from_slice(&rsa_pub_seq);

    let spki = der_tlv(
        0x30,
        &concat(&[
            der_tlv(
                0x30,
                &concat(&[
                    der_oid(&[1, 2, 840, 113_549, 1, 1, 1]),
                    der_tlv(0x05, &[]),
                ]),
            ),
            der_tlv(0x03, &bit_str),
        ]),
    );

    let tbs = der_tlv(
        0x30,
        &concat(&[
            version,
            serial,
            sig_alg.clone(),
            name_der.clone(),
            validity,
            name_der,
            spki,
        ]),
    );

    let mut sig_bits = vec![0x00];
    let digest = sha2::Sha256::digest(&tbs);
    sig_bits.extend_from_slice(digest.as_slice());

    der_tlv(0x30, &concat(&[tbs, sig_alg, der_tlv(0x03, &sig_bits)]))
}

/// Wrap one or more DER X.509 certificates into a spec-compliant PKCS#7 `SignedData` container
/// suitable for `META-INF/CERT.RSA`.
pub fn wrap_pkcs7_signed_data(certs_der: &[&[u8]]) -> Vec<u8> {
    let version = der_tlv(0x02, &[0x01]);
    // digestAlgorithms SET { AlgorithmIdentifier(SHA-256) }
    let digest_algs = der_tlv(
        0x31,
        &der_tlv(
            0x30,
            &concat(&[
                der_oid(&[2, 16, 840, 1, 101, 3, 4, 2, 1]),
                der_tlv(0x05, &[]),
            ]),
        ),
    );
    // encapContentInfo SEQUENCE { id-data OID }
    let encap = der_tlv(0x30, &der_oid(&[1, 2, 840, 113_549, 1, 7, 1]));

    let mut certs_inner = Vec::new();
    for c in certs_der {
        certs_inner.extend_from_slice(c);
    }
    let certs_implicit = der_tlv(0xA0, &certs_inner);
    let signer_infos = der_tlv(0x31, &[]);

    let signed_data = der_tlv(
        0x30,
        &concat(&[version, digest_algs, encap, certs_implicit, signer_infos]),
    );

    der_tlv(
        0x30,
        &concat(&[
            der_oid(&[1, 2, 840, 113_549, 1, 7, 2]),
            der_tlv(0xA0, &signed_data),
        ]),
    )
}

/// Inject an Android `APK Sig Block 42` containing optional v2, v3, and v3.1 signer blocks
/// immediately before the ZIP Central Directory, updating the EOCD `cd_offset` so the resulting
/// bytes remain a 100% valid ZIP/APK archive.
pub fn inject_apk_signing_block(
    zip_bytes: &[u8],
    v2_certs: &[&[u8]],
    v3_certs: &[&[u8]],
    v3_1_certs: &[&[u8]],
) -> ApkResult<Vec<u8>> {
    let eocd_pos = find_zip_eocd(zip_bytes)
        .ok_or_else(|| ApkError::InvalidArchive("ZIP EOCD not found".into()))?;
    let cd_offset = u32::from_le_bytes([
        zip_bytes[eocd_pos + 16],
        zip_bytes[eocd_pos + 17],
        zip_bytes[eocd_pos + 18],
        zip_bytes[eocd_pos + 19],
    ]) as usize;
    if cd_offset > eocd_pos {
        return Err(ApkError::InvalidArchive("invalid ZIP cd_offset".into()));
    }

    let mut pairs = Vec::new();
    if !v2_certs.is_empty() {
        append_sig_pair(&mut pairs, APK_SIG_SCHEME_V2_ID, &encode_v2_v3_block(v2_certs));
    }
    if !v3_certs.is_empty() {
        append_sig_pair(&mut pairs, APK_SIG_SCHEME_V3_ID, &encode_v2_v3_block(v3_certs));
    }
    if !v3_1_certs.is_empty() {
        append_sig_pair(
            &mut pairs,
            APK_SIG_SCHEME_V3_1_ID,
            &encode_v2_v3_block(v3_1_certs),
        );
    }

    // size_of_block excludes the leading 8-byte size field, includes pairs + 8-byte footer size + 16-byte magic.
    let size_of_block = (pairs.len() + 8 + 16) as u64;
    let mut sig_block = Vec::with_capacity(8 + size_of_block as usize);
    sig_block.extend_from_slice(&size_of_block.to_le_bytes());
    sig_block.extend_from_slice(&pairs);
    sig_block.extend_from_slice(&size_of_block.to_le_bytes());
    sig_block.extend_from_slice(APK_SIG_BLOCK_MAGIC);

    let new_cd_offset = (cd_offset + sig_block.len()) as u32;
    let mut out = Vec::with_capacity(zip_bytes.len() + sig_block.len());
    out.extend_from_slice(&zip_bytes[..cd_offset]);
    out.extend_from_slice(&sig_block);
    out.extend_from_slice(&zip_bytes[cd_offset..]);

    let new_eocd_pos = eocd_pos + sig_block.len();
    if let Some(slot) = out.get_mut(new_eocd_pos + 16..new_eocd_pos + 20) {
        slot.copy_from_slice(&new_cd_offset.to_le_bytes());
    }
    Ok(out)
}

fn append_sig_pair(out: &mut Vec<u8>, id: u32, value: &[u8]) {
    let pair_len = (4 + value.len()) as u64;
    out.extend_from_slice(&pair_len.to_le_bytes());
    out.extend_from_slice(&id.to_le_bytes());
    out.extend_from_slice(value);
}

fn encode_v2_v3_block(certs: &[&[u8]]) -> Vec<u8> {
    let mut certs_inner = Vec::new();
    for c in certs {
        write_len_prefixed_u32(&mut certs_inner, c);
    }
    let mut signed_data = Vec::new();
    // digests (empty sequence)
    write_len_prefixed_u32(&mut signed_data, &[]);
    // certificates sequence
    write_len_prefixed_u32(&mut signed_data, &certs_inner);
    // additional attributes (empty)
    write_len_prefixed_u32(&mut signed_data, &[]);

    let mut signer = Vec::new();
    write_len_prefixed_u32(&mut signer, &signed_data);
    // signatures (empty)
    write_len_prefixed_u32(&mut signer, &[]);
    // public key (empty)
    write_len_prefixed_u32(&mut signer, &[]);

    let mut signers = Vec::new();
    write_len_prefixed_u32(&mut signers, &signer);

    let mut block = Vec::new();
    write_len_prefixed_u32(&mut block, &signers);
    block
}

fn write_len_prefixed_u32(out: &mut Vec<u8>, payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + content.len());
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(content);
    out
}

fn der_integer_unsigned(bytes: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(bytes.len() + 1);
    if bytes.is_empty() {
        v.push(0);
    } else {
        if (bytes[0] & 0x80) != 0 {
            v.push(0x00);
        }
        v.extend_from_slice(bytes);
    }
    der_tlv(0x02, &v)
}

fn der_oid(arcs: &[u32]) -> Vec<u8> {
    if arcs.len() < 2 {
        return der_tlv(0x06, &[]);
    }
    let mut content = Vec::new();
    content.push((arcs[0] * 40 + arcs[1]) as u8);
    for &arc in &arcs[2..] {
        let mut stack = [0u8; 5];
        let mut idx = 0usize;
        let mut v = arc;
        stack[idx] = (v & 0x7F) as u8;
        v >>= 7;
        while v > 0 {
            idx += 1;
            stack[idx] = ((v & 0x7F) as u8) | 0x80;
            v >>= 7;
        }
        for i in (0..=idx).rev() {
            content.push(stack[i]);
        }
    }
    der_tlv(0x06, &content)
}

fn der_x509_name(rdns: &[(&[u32], &str)]) -> Vec<u8> {
    let mut seq = Vec::new();
    for &(oid, val) in rdns {
        let atv = der_tlv(0x30, &concat(&[der_oid(oid), der_tlv(0x0C, val.as_bytes())]));
        seq.extend_from_slice(&der_tlv(0x31, &atv));
    }
    der_tlv(0x30, &seq)
}

fn concat(parts: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = parts.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(total);
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}
