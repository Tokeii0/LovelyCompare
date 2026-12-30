use chardetng::{EncodingDetector, Iso2022JpDetection, Utf8Detection};
use encoding_rs::{Encoding, GB18030, GBK, SHIFT_JIS, UTF_8, UTF_16BE, UTF_16LE};
use serde::{Deserialize, Serialize};

use crate::error::{DiffError, Result};

/// Supported character encodings for decoding and saving text files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TextEncoding {
    #[default]
    Utf8,
    Utf8Bom,
    Utf16Le,
    Utf16Be,
    Gbk,
    Gb18030,
    ShiftJis,
}

impl TextEncoding {
    pub const ALL: [Self; 7] = [
        Self::Utf8,
        Self::Utf8Bom,
        Self::Utf16Le,
        Self::Utf16Be,
        Self::Gbk,
        Self::Gb18030,
        Self::ShiftJis,
    ];

    /// Display label suitable for status bars and encoding pickers.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Utf8 => "UTF-8",
            Self::Utf8Bom => "UTF-8 with BOM",
            Self::Utf16Le => "UTF-16 LE",
            Self::Utf16Be => "UTF-16 BE",
            Self::Gbk => "GBK",
            Self::Gb18030 => "GB18030",
            Self::ShiftJis => "Shift-JIS",
        }
    }

    /// Parse a user- or config-provided encoding label (case-insensitive).
    pub fn from_name(input: &str) -> Option<Self> {
        let normalized: String = input
            .chars()
            .filter(|c| !matches!(c, ' ' | '-' | '_'))
            .map(|c| c.to_ascii_lowercase())
            .collect();
        match normalized.as_str() {
            "utf8" => Some(Self::Utf8),
            "utf8bom" | "utf8withbom" => Some(Self::Utf8Bom),
            "utf16le" | "utf16" => Some(Self::Utf16Le),
            "utf16be" => Some(Self::Utf16Be),
            "gbk" | "gb2312" | "cp936" => Some(Self::Gbk),
            "gb18030" => Some(Self::Gb18030),
            "shiftjis" | "sjis" | "cp932" | "windows31j" => Some(Self::ShiftJis),
            _ => None,
        }
    }

    pub const fn has_bom(self) -> bool {
        matches!(self, Self::Utf8Bom | Self::Utf16Le | Self::Utf16Be)
    }

    fn encoding_rs(self) -> &'static Encoding {
        match self {
            Self::Utf8 | Self::Utf8Bom => UTF_8,
            Self::Utf16Le => UTF_16LE,
            Self::Utf16Be => UTF_16BE,
            Self::Gbk => GBK,
            Self::Gb18030 => GB18030,
            Self::ShiftJis => SHIFT_JIS,
        }
    }
}

/// Line ending style detected in or targeted for a text document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LineEnding {
    #[default]
    Lf,
    Crlf,
    Cr,
    Mixed,
}

impl LineEnding {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lf | Self::Mixed => "\n",
            Self::Crlf => "\r\n",
            Self::Cr => "\r",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Lf => "LF",
            Self::Crlf => "CRLF",
            Self::Cr => "CR",
            Self::Mixed => "Mixed",
        }
    }
}

/// Decoded text along with detected encoding, BOM, and line-ending metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedText {
    pub text: String,
    pub encoding: TextEncoding,
    pub line_ending: LineEnding,
    pub had_bom: bool,
    pub had_replacement_chars: bool,
}

/// Detect the most likely character encoding of raw file bytes.
pub fn detect_encoding(bytes: &[u8]) -> TextEncoding {
    if bytes.is_empty() {
        return TextEncoding::Utf8;
    }

    // 1. Explicit BOM checks.
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return TextEncoding::Utf8Bom;
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return TextEncoding::Utf16Le;
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        return TextEncoding::Utf16Be;
    }

    // 2. BOM-less UTF-16 heuristic (ASCII-heavy UTF-16 produces alternating NUL bytes).
    if bytes.len() >= 4 && bytes.len().is_multiple_of(2) {
        let sample_len = bytes.len().min(4096) & !1;
        let pairs = sample_len / 2;
        let mut even_nuls = 0usize;
        let mut odd_nuls = 0usize;
        for chunk in bytes[..sample_len].as_chunks::<2>().0 {
            if chunk[0] == 0 {
                even_nuls += 1;
            }
            if chunk[1] == 0 {
                odd_nuls += 1;
            }
        }
        if odd_nuls > pairs / 4 && even_nuls == 0 {
            return TextEncoding::Utf16Le;
        }
        if even_nuls > pairs / 4 && odd_nuls == 0 {
            return TextEncoding::Utf16Be;
        }
    }

    // 3. Valid UTF-8 takes precedence over legacy multibyte encodings.
    if std::str::from_utf8(bytes).is_ok() {
        return TextEncoding::Utf8;
    }

    // 4. Statistical detection via chardetng (sampled up to 64 KiB for speed on multi-MB files).
    const DETECT_SAMPLE_BYTES: usize = 64 * 1024;
    let sample = &bytes[..bytes.len().min(DETECT_SAMPLE_BYTES)];
    let sample_complete = bytes.len() <= DETECT_SAMPLE_BYTES;

    let mut detector = EncodingDetector::new(Iso2022JpDetection::Deny);
    detector.feed(sample, sample_complete);
    let guessed = detector.guess(None, Utf8Detection::Allow);

    if guessed == GBK || guessed == GB18030 {
        return if contains_gb18030_four_byte_seq(sample) {
            TextEncoding::Gb18030
        } else {
            TextEncoding::Gbk
        };
    }
    if guessed == SHIFT_JIS {
        return TextEncoding::ShiftJis;
    }
    if guessed == UTF_16LE {
        return TextEncoding::Utf16Le;
    }
    if guessed == UTF_16BE {
        return TextEncoding::Utf16Be;
    }

    // 5. Fallback heuristic on at most the first 64 KiB (zero full-buffer decode allocations).
    if contains_gb18030_four_byte_seq(sample)
        && decodes_cleanly_prefix(GB18030, sample, sample_complete)
    {
        return TextEncoding::Gb18030;
    }
    let sjis_ok = decodes_cleanly_prefix(SHIFT_JIS, sample, sample_complete);
    let gbk_ok = decodes_cleanly_prefix(GBK, sample, sample_complete);
    match (gbk_ok, sjis_ok) {
        (true, false) => TextEncoding::Gbk,
        (false, true) => TextEncoding::ShiftJis,
        (true, true) => {
            if looks_like_shift_jis(sample) {
                TextEncoding::ShiftJis
            } else {
                TextEncoding::Gbk
            }
        }
        (false, false) => TextEncoding::Utf8,
    }
}

/// Validate whether `sample` decodes cleanly under `encoding` using a small stack buffer,
/// failing fast on the first decoding error without allocating a decoded `String`.
fn decodes_cleanly_prefix(
    encoding: &'static Encoding,
    sample: &[u8],
    is_complete: bool,
) -> bool {
    let mut decoder = encoding.new_decoder_without_bom_handling();
    let mut dst = [0u8; 4096];
    let mut src_pos = 0usize;
    loop {
        let (result, read, _, had_errors) =
            decoder.decode_to_utf8(&sample[src_pos..], &mut dst, is_complete);
        if had_errors {
            return false;
        }
        src_pos += read;
        match result {
            encoding_rs::CoderResult::InputEmpty => return true,
            encoding_rs::CoderResult::OutputFull => continue,
        }
    }
}

/// Decode raw bytes using an optional explicit encoding or automatic detection.
pub fn decode_bytes(bytes: &[u8], encoding_hint: Option<TextEncoding>) -> DecodedText {
    let encoding = encoding_hint.unwrap_or_else(|| detect_encoding(bytes));
    let (payload, had_bom) = match encoding {
        TextEncoding::Utf8Bom if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) => (&bytes[3..], true),
        TextEncoding::Utf8 if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) => (&bytes[3..], true),
        TextEncoding::Utf16Le if bytes.starts_with(&[0xFF, 0xFE]) => (&bytes[2..], true),
        TextEncoding::Utf16Be if bytes.starts_with(&[0xFE, 0xFF]) => (&bytes[2..], true),
        _ => (bytes, false),
    };

    let (cow, had_replacement_chars) = encoding.encoding_rs().decode_without_bom_handling(payload);
    let text = cow.into_owned();
    let line_ending = detect_line_ending(&text);

    DecodedText {
        text,
        encoding,
        line_ending,
        had_bom,
        had_replacement_chars,
    }
}

/// Encode text into the specified [`TextEncoding`].
///
/// Returns `Err(DiffError::EncodingUnmappable)` if the target encoding cannot represent
/// all characters losslessly. Use [`encode_text_lossy`] if lossy replacement is acceptable.
pub fn encode_text(text: &str, encoding: TextEncoding) -> Result<Vec<u8>> {
    match encoding {
        TextEncoding::Utf8 => Ok(text.as_bytes().to_vec()),
        TextEncoding::Utf8Bom => {
            let mut out = Vec::with_capacity(text.len() + 3);
            out.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
            out.extend_from_slice(text.as_bytes());
            Ok(out)
        }
        TextEncoding::Utf16Le => {
            let mut out = Vec::with_capacity(2 + text.len() * 2);
            out.extend_from_slice(&[0xFF, 0xFE]);
            for unit in text.encode_utf16() {
                out.extend_from_slice(&unit.to_le_bytes());
            }
            Ok(out)
        }
        TextEncoding::Utf16Be => {
            let mut out = Vec::with_capacity(2 + text.len() * 2);
            out.extend_from_slice(&[0xFE, 0xFF]);
            for unit in text.encode_utf16() {
                out.extend_from_slice(&unit.to_be_bytes());
            }
            Ok(out)
        }
        TextEncoding::Gbk | TextEncoding::Gb18030 | TextEncoding::ShiftJis => {
            let (bytes, _, had_unmappable) = encoding.encoding_rs().encode(text);
            if had_unmappable {
                return Err(DiffError::EncodingUnmappable {
                    encoding: encoding.name(),
                });
            }
            Ok(bytes.into_owned())
        }
    }
}

/// Encode text into `encoding`, substituting unmappable characters instead of failing.
pub fn encode_text_lossy(text: &str, encoding: TextEncoding) -> (Vec<u8>, bool) {
    match encoding {
        TextEncoding::Utf8
        | TextEncoding::Utf8Bom
        | TextEncoding::Utf16Le
        | TextEncoding::Utf16Be => {
            // Unicode encodings can represent every Rust `str` without loss.
            let bytes = encode_text(text, encoding).unwrap_or_default();
            (bytes, false)
        }
        TextEncoding::Gbk | TextEncoding::Gb18030 | TextEncoding::ShiftJis => {
            let (bytes, _, had_unmappable) = encoding.encoding_rs().encode(text);
            (bytes.into_owned(), had_unmappable)
        }
    }
}

/// Detect the line ending convention used in `text`.
pub fn detect_line_ending(text: &str) -> LineEnding {
    let bytes = text.as_bytes();
    let mut lf = 0usize;
    let mut crlf = 0usize;
    let mut cr = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b'\r' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                    crlf += 1;
                    i += 2;
                } else {
                    cr += 1;
                    i += 1;
                }
            }
            b'\n' => {
                lf += 1;
                i += 1;
            }
            _ => i += 1,
        }
    }

    let present_kinds = usize::from(lf > 0) + usize::from(crlf > 0) + usize::from(cr > 0);
    match present_kinds {
        0 => LineEnding::Lf,
        1 => {
            if crlf > 0 {
                LineEnding::Crlf
            } else if cr > 0 {
                LineEnding::Cr
            } else {
                LineEnding::Lf
            }
        }
        _ => LineEnding::Mixed,
    }
}

/// Convert all line endings (`\r\n`, `\n`, `\r`) in `text` to `target`.
pub fn convert_line_endings(text: &str, target: LineEnding) -> String {
    let replacement = target.as_str();
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b'\r' => {
                out.push_str(&text[start..i]);
                out.push_str(replacement);
                if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                    i += 2;
                } else {
                    i += 1;
                }
                start = i;
            }
            b'\n' => {
                out.push_str(&text[start..i]);
                out.push_str(replacement);
                i += 1;
                start = i;
            }
            _ => i += 1,
        }
    }

    out.push_str(&text[start..]);
    out
}

/// A line slice split into its text content (without EOL) and its original EOL suffix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineSlice<'a> {
    pub content: &'a str,
    pub eol: &'a str,
}

/// Split `text` into lines while preserving each line's original EOL (`\r\n`, `\n`, `\r`, or `""`).
///
/// An empty string returns an empty `Vec`. A trailing newline ends the last line rather than
/// creating an extra empty line (matching standard diff and editor conventions).
pub fn split_lines_with_eol(text: &str) -> (Vec<LineSlice<'_>>, bool) {
    if text.is_empty() {
        return (Vec::new(), false);
    }

    let bytes = text.as_bytes();
    let mut lines = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut trailing_newline = false;

    while i < bytes.len() {
        match bytes[i] {
            b'\r' => {
                let eol_end = if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                    i + 2
                } else {
                    i + 1
                };
                lines.push(LineSlice {
                    content: &text[start..i],
                    eol: &text[i..eol_end],
                });
                start = eol_end;
                i = eol_end;
                trailing_newline = i == bytes.len();
            }
            b'\n' => {
                lines.push(LineSlice {
                    content: &text[start..i],
                    eol: &text[i..i + 1],
                });
                start = i + 1;
                i += 1;
                trailing_newline = i == bytes.len();
            }
            _ => i += 1,
        }
    }

    if start < bytes.len() {
        lines.push(LineSlice {
            content: &text[start..],
            eol: "",
        });
        trailing_newline = false;
    }

    (lines, trailing_newline)
}

/// Split `text` into line contents with all line endings (`\r\n`, `\n`, `\r`) stripped.
pub fn split_lines_content(text: &str) -> Vec<&str> {
    split_lines_with_eol(text)
        .0
        .into_iter()
        .map(|l| l.content)
        .collect()
}

/// Join lines with the given `line_ending` and optional trailing newline.
pub fn join_lines(lines: &[String], line_ending: LineEnding, trailing_newline: bool) -> String {
    if lines.is_empty() {
        return String::new();
    }
    let eol = line_ending.as_str();
    let total_len: usize = lines.iter().map(|l| l.len() + eol.len()).sum();
    let mut out = String::with_capacity(total_len);
    for (idx, line) in lines.iter().enumerate() {
        out.push_str(line);
        if idx + 1 < lines.len() || trailing_newline {
            out.push_str(eol);
        }
    }
    out
}

fn contains_gb18030_four_byte_seq(bytes: &[u8]) -> bool {
    let mut i = 0usize;
    while i + 3 < bytes.len() {
        let b0 = bytes[i];
        if b0 < 0x80 {
            i += 1;
            continue;
        }
        let b1 = bytes[i + 1];
        if (0x81..=0xFE).contains(&b0) && (0x30..=0x39).contains(&b1) {
            let b2 = bytes[i + 2];
            let b3 = bytes[i + 3];
            if (0x81..=0xFE).contains(&b2) && (0x30..=0x39).contains(&b3) {
                return true;
            }
        }
        i += 2;
    }
    false
}

fn looks_like_shift_jis(bytes: &[u8]) -> bool {
    let mut i = 0usize;
    let mut sjis_signals = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if (0xA1..=0xDF).contains(&b) {
            // Half-width katakana is characteristic of Shift-JIS.
            sjis_signals += 1;
            i += 1;
        } else if ((0x81..=0x9F).contains(&b) || (0xE0..=0xFC).contains(&b)) && i + 1 < bytes.len()
        {
            let b2 = bytes[i + 1];
            if (0x40..=0x7E).contains(&b2) || (0x80..=0xFC).contains(&b2) {
                if (0x81..=0x9F).contains(&b) && b2 <= 0x7E {
                    sjis_signals += 1;
                }
                i += 2;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    sjis_signals > 0
}
