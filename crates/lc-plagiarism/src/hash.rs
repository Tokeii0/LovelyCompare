//! Cryptographic evidence integrity digests (SHA-256 + BLAKE3) for chain-of-custody verification.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use memchr::memchr_iter;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::PlagiarismResult;

/// Dual cryptographic digest and size/line metadata anchoring every analyzed code artifact.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EvidenceDigest {
    /// Lowercase 64-character hex SHA-256 digest of the raw bytes.
    pub sha256: String,
    /// Lowercase 64-character hex BLAKE3 digest of the raw bytes.
    pub blake3: String,
    /// Raw byte length of the analyzed file or snippet.
    pub byte_len: u64,
    /// Line count of the analyzed file or snippet (`0` for empty input).
    pub line_count: usize,
}

/// Encode raw digest bytes as lowercase hexadecimal.
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Count logical lines in a byte slice (`0` for empty input; trailing `\n` does not add an extra line).
pub fn count_lines_bytes(bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        return 0;
    }
    let newlines = memchr_iter(b'\n', bytes).count();
    if bytes.last() == Some(&b'\n') {
        newlines
    } else {
        newlines + 1
    }
}

/// Compute dual SHA-256 and BLAKE3 evidence digests over raw bytes.
pub fn compute_digest_bytes(bytes: &[u8]) -> EvidenceDigest {
    let sha_out = Sha256::digest(bytes);
    let sha256 = encode_hex(sha_out.as_slice());
    let blake3 = if bytes.len() >= 1024 * 1024 {
        let mut h = blake3::Hasher::new();
        h.update_rayon(bytes);
        h.finalize().to_hex().to_string()
    } else {
        blake3::hash(bytes).to_hex().to_string()
    };

    EvidenceDigest {
        sha256,
        blake3,
        byte_len: bytes.len() as u64,
        line_count: count_lines_bytes(bytes),
    }
}

/// Compute SHA-256 + line metadata while reusing an already-computed BLAKE3 hex digest.
pub(crate) fn compute_digest_bytes_with_blake3(
    bytes: &[u8],
    precomputed_blake3: String,
) -> EvidenceDigest {
    let sha_out = Sha256::digest(bytes);
    let sha256 = encode_hex(sha_out.as_slice());

    EvidenceDigest {
        sha256,
        blake3: precomputed_blake3,
        byte_len: bytes.len() as u64,
        line_count: count_lines_bytes(bytes),
    }
}

/// Compute dual SHA-256 and BLAKE3 evidence digests over UTF-8 text.
pub fn compute_digest_str(text: &str) -> EvidenceDigest {
    compute_digest_bytes(text.as_bytes())
}

/// Stream a file from disk in fixed chunks to compute both SHA-256 and BLAKE3 digests in O(1) RAM.
pub fn compute_digest_file(path: &Path) -> PlagiarismResult<EvidenceDigest> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut sha_hasher = Sha256::new();
    let mut b3_hasher = blake3::Hasher::new();

    let mut buf = [0u8; 64 * 1024];
    let mut byte_len: u64 = 0;
    let mut newlines: usize = 0;
    let mut last_byte: Option<u8> = None;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        sha_hasher.update(chunk);
        b3_hasher.update(chunk);
        byte_len = byte_len.saturating_add(n as u64);
        newlines = newlines.saturating_add(memchr_iter(b'\n', chunk).count());
        last_byte = chunk.last().copied();
    }

    let line_count = match last_byte {
        None => 0,
        Some(b'\n') => newlines,
        Some(_) => newlines + 1,
    };

    let sha_out = sha_hasher.finalize();
    Ok(EvidenceDigest {
        sha256: encode_hex(sha_out.as_slice()),
        blake3: b3_hasher.finalize().to_hex().to_string(),
        byte_len,
        line_count,
    })
}

/// Verify that `bytes` match an expected [`EvidenceDigest`] (SHA-256, BLAKE3, and byte length).
pub fn verify_digest_bytes(bytes: &[u8], expected: &EvidenceDigest) -> bool {
    let actual = compute_digest_bytes(bytes);
    actual.byte_len == expected.byte_len
        && actual.sha256.eq_ignore_ascii_case(&expected.sha256)
        && actual.blake3.eq_ignore_ascii_case(&expected.blake3)
}
