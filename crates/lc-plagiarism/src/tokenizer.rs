//! Language-aware, rename-resistant canonical tokenizer with exact 1-based line tracking.

use std::path::Path;

use lc_diff::ast_diff::AstLanguage;
use serde::{Deserialize, Serialize};

/// Canonical placeholder substituted for identifiers when identifier canonicalization is enabled.
pub const CANON_IDENT: &str = "$ID";
/// Canonical placeholder substituted for string/char literals when canonicalization is enabled.
pub const CANON_STRING: &str = "$STR";
/// Canonical placeholder substituted for numeric literals when canonicalization is enabled.
pub const CANON_NUMBER: &str = "$NUM";

/// Recognized programming and markup languages for comment stripping, keyword preservation, and AST parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SourceLanguage {
    Rust,
    C,
    Cpp,
    Java,
    Kotlin,
    JavaScript,
    TypeScript,
    Tsx,
    Python,
    Go,
    CSharp,
    Php,
    Swift,
    Smali,
    Json,
    Sql,
    XmlHtml,
    Shell,
    #[default]
    PlainText,
}

impl SourceLanguage {
    /// Human-readable display name.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Rust => "Rust",
            Self::C => "C",
            Self::Cpp => "C++",
            Self::Java => "Java",
            Self::Kotlin => "Kotlin",
            Self::JavaScript => "JavaScript",
            Self::TypeScript => "TypeScript",
            Self::Tsx => "TSX",
            Self::Python => "Python",
            Self::Go => "Go",
            Self::CSharp => "C#",
            Self::Php => "PHP",
            Self::Swift => "Swift",
            Self::Smali => "Smali",
            Self::Json => "JSON",
            Self::Sql => "SQL",
            Self::XmlHtml => "XML/HTML",
            Self::Shell => "Shell",
            Self::PlainText => "Plain Text",
        }
    }

    /// Infer [`SourceLanguage`] from a file extension (with or without leading dot).
    pub fn from_extension(ext: &str) -> Self {
        match ext.trim().trim_start_matches('.').to_ascii_lowercase().as_str() {
            "rs" => Self::Rust,
            "c" | "h" => Self::C,
            "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" | "ipp" => Self::Cpp,
            "java" => Self::Java,
            "kt" | "kts" => Self::Kotlin,
            "js" | "jsx" | "mjs" | "cjs" => Self::JavaScript,
            "ts" | "mts" | "cts" => Self::TypeScript,
            "tsx" => Self::Tsx,
            "py" | "pyi" | "pyw" => Self::Python,
            "go" => Self::Go,
            "cs" => Self::CSharp,
            "php" | "phtml" => Self::Php,
            "swift" => Self::Swift,
            "smali" => Self::Smali,
            "json" | "jsonc" => Self::Json,
            "sql" => Self::Sql,
            "xml" | "html" | "htm" | "xhtml" | "svg" | "vue" | "svelte" => Self::XmlHtml,
            "sh" | "bash" | "zsh" | "ksh" | "ps1" | "psm1" => Self::Shell,
            _ => Self::PlainText,
        }
    }

    /// Infer [`SourceLanguage`] from a file path or archive entry name.
    pub fn from_path(path: &str) -> Self {
        Path::new(path)
            .extension()
            .and_then(|e| e.to_str())
            .map(Self::from_extension)
            .unwrap_or(Self::PlainText)
    }

    /// Infer [`SourceLanguage`] from a language name, alias, extension, or filename hint.
    pub fn from_hint(hint: &str) -> Self {
        let trimmed = hint.trim();
        if trimmed.is_empty() {
            return Self::PlainText;
        }
        match trimmed.to_ascii_lowercase().as_str() {
            "rust" | "rs" => Self::Rust,
            "c" => Self::C,
            "c++" | "cpp" | "cxx" | "cc" => Self::Cpp,
            "java" => Self::Java,
            "kotlin" | "kt" | "kts" => Self::Kotlin,
            "javascript" | "js" | "jsx" | "node" => Self::JavaScript,
            "typescript" | "ts" => Self::TypeScript,
            "tsx" => Self::Tsx,
            "python" | "py" | "python3" => Self::Python,
            "go" | "golang" => Self::Go,
            "c#" | "csharp" | "cs" | "dotnet" => Self::CSharp,
            "php" => Self::Php,
            "swift" => Self::Swift,
            "smali" | "dalvik" => Self::Smali,
            "json" | "jsonc" => Self::Json,
            "sql" | "mysql" | "postgres" | "sqlite" => Self::Sql,
            "xml" | "html" | "htm" => Self::XmlHtml,
            "sh" | "bash" | "shell" | "zsh" | "powershell" | "ps1" => Self::Shell,
            _ => Self::from_path(trimmed),
        }
    }

    /// Map this language to a Tree-sitter [`AstLanguage`] supported by `lc-diff`, if available.
    pub const fn to_ast_language(self) -> Option<AstLanguage> {
        match self {
            Self::Rust => Some(AstLanguage::Rust),
            Self::TypeScript => Some(AstLanguage::TypeScript),
            Self::Tsx => Some(AstLanguage::Tsx),
            Self::JavaScript => Some(AstLanguage::JavaScript),
            Self::Python => Some(AstLanguage::Python),
            Self::Json => Some(AstLanguage::Json),
            Self::C => Some(AstLanguage::C),
            Self::Go => Some(AstLanguage::Go),
            _ => None,
        }
    }

    /// Returns `true` if `ext` is a default recognized source/text file extension for directory/ZIP scans.
    pub fn is_default_scannable_extension(ext: &str) -> bool {
        matches!(
            ext.trim().trim_start_matches('.').to_ascii_lowercase().as_str(),
            "rs" | "c"
                | "h"
                | "cc"
                | "cpp"
                | "cxx"
                | "hpp"
                | "hh"
                | "hxx"
                | "java"
                | "kt"
                | "kts"
                | "js"
                | "jsx"
                | "mjs"
                | "cjs"
                | "ts"
                | "tsx"
                | "mts"
                | "cts"
                | "py"
                | "pyi"
                | "go"
                | "cs"
                | "php"
                | "swift"
                | "smali"
                | "sql"
                | "sh"
                | "bash"
                | "zsh"
                | "ps1"
                | "rb"
                | "scala"
                | "dart"
                | "lua"
                | "r"
                | "m"
                | "mm"
                | "vue"
                | "svelte"
                | "html"
                | "htm"
                | "xhtml"
                | "xml"
                | "css"
                | "scss"
                | "less"
                | "json"
                | "jsonc"
                | "yaml"
                | "yml"
                | "toml"
                | "properties"
                | "conf"
                | "ini"
                | "cfg"
                | "jsp"
                | "ftl"
                | "vm"
                | "groovy"
                | "gradle"
                | "bat"
                | "cmd"
                | "txt"
                | "md"
        )
    }

    const fn supports_slash_comments(self) -> bool {
        matches!(
            self,
            Self::Rust
                | Self::C
                | Self::Cpp
                | Self::Java
                | Self::Kotlin
                | Self::JavaScript
                | Self::TypeScript
                | Self::Tsx
                | Self::Go
                | Self::CSharp
                | Self::Php
                | Self::Swift
                | Self::Json
                | Self::PlainText
        )
    }

    const fn supports_nested_block_comments(self) -> bool {
        matches!(self, Self::Rust | Self::Kotlin | Self::Swift)
    }

    const fn supports_hash_comments(self) -> bool {
        matches!(self, Self::Python | Self::Php | Self::Smali | Self::Shell)
    }

    const fn supports_dash_comments(self) -> bool {
        matches!(self, Self::Sql)
    }

    const fn supports_html_comments(self) -> bool {
        matches!(self, Self::XmlHtml | Self::PlainText)
    }
}

/// Lexical category of a tokenized source element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenKind {
    Keyword,
    Identifier,
    StringLiteral,
    NumberLiteral,
    Operator,
    Punctuation,
    Comment,
    Whitespace,
}

/// A single canonicalized token with exact 1-based source line coordinates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceToken {
    /// Canonical representation used for fingerprinting (e.g. `$ID`, `$STR`, `$NUM`, or preserved keyword/op).
    pub canonical: String,
    /// Original raw source lexeme.
    pub raw: String,
    pub kind: TokenKind,
    /// 1-based starting line number (inclusive).
    pub line: usize,
    /// 1-based ending line number (inclusive).
    pub end_line: usize,
    /// 1-based starting column (character offset within `line`).
    pub column: usize,
    /// Byte offset start in the source UTF-8 buffer.
    pub byte_start: usize,
    /// Byte offset end (exclusive) in the source UTF-8 buffer.
    pub byte_end: usize,
}

/// Options governing tokenization & canonicalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenizerOptions {
    pub canonicalize_identifiers: bool,
    pub ignore_comments: bool,
    pub ignore_whitespace: bool,
}

impl Default for TokenizerOptions {
    fn default() -> Self {
        Self {
            canonicalize_identifiers: true,
            ignore_comments: true,
            ignore_whitespace: true,
        }
    }
}

/// Tokenize `source` according to `language` and `options`, preserving exact 1-based source line numbers.
pub fn tokenize(
    source: &str,
    language: SourceLanguage,
    options: TokenizerOptions,
) -> Vec<SourceToken> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i: usize = 0;
    let mut line: usize = 1;
    let mut col: usize = 1;
    let mut tokens = Vec::with_capacity(len / 4);

    while i < len {
        let b = bytes[i];

        // 1. Whitespace
        if b.is_ascii_whitespace() {
            let start = i;
            let start_line = line;
            let start_col = col;
            while i < len && bytes[i].is_ascii_whitespace() {
                if bytes[i] == b'\n' {
                    line += 1;
                    col = 1;
                } else {
                    col += 1;
                }
                i += 1;
            }
            if !options.ignore_whitespace {
                let raw = source[start..i].to_string();
                let canonical = if raw.contains('\n') {
                    "$NL".to_string()
                } else {
                    "$WS".to_string()
                };
                tokens.push(SourceToken {
                    canonical,
                    raw,
                    kind: TokenKind::Whitespace,
                    line: start_line,
                    end_line: line,
                    column: start_col,
                    byte_start: start,
                    byte_end: i,
                });
            }
            continue;
        }

        // 2. Comments
        // 2a. `//` line comment
        if language.supports_slash_comments() && i + 1 < len && b == b'/' && bytes[i + 1] == b'/' {
            let start = i;
            let start_line = line;
            let start_col = col;
            while i < len && bytes[i] != b'\n' {
                i += 1;
                col += 1;
            }
            if !options.ignore_comments {
                let raw = source[start..i].to_string();
                tokens.push(SourceToken {
                    canonical: normalize_comment(&raw),
                    raw,
                    kind: TokenKind::Comment,
                    line: start_line,
                    end_line: line,
                    column: start_col,
                    byte_start: start,
                    byte_end: i,
                });
            }
            continue;
        }

        // 2b. `/* ... */` block comment
        if language.supports_slash_comments() && i + 1 < len && b == b'/' && bytes[i + 1] == b'*' {
            let start = i;
            let start_line = line;
            let start_col = col;
            i += 2;
            col += 2;
            let mut depth: usize = 1;
            let nested = language.supports_nested_block_comments();
            while i < len && depth > 0 {
                if nested && i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                    col += 2;
                } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                    col += 2;
                } else {
                    if bytes[i] == b'\n' {
                        line += 1;
                        col = 1;
                    } else {
                        col += 1;
                    }
                    i += 1;
                }
            }
            if !options.ignore_comments {
                let raw = source[start..i].to_string();
                tokens.push(SourceToken {
                    canonical: normalize_comment(&raw),
                    raw,
                    kind: TokenKind::Comment,
                    line: start_line,
                    end_line: line,
                    column: start_col,
                    byte_start: start,
                    byte_end: i,
                });
            }
            continue;
        }

        // 2c. `#` line comment (Python, PHP, Smali, Shell; and PlainText when not `#include`/`#[`)
        if b == b'#'
            && (language.supports_hash_comments()
                || (language == SourceLanguage::PlainText && is_plaintext_hash_comment(bytes, i)))
        {
            let start = i;
            let start_line = line;
            let start_col = col;
            while i < len && bytes[i] != b'\n' {
                i += 1;
                col += 1;
            }
            if !options.ignore_comments {
                let raw = source[start..i].to_string();
                tokens.push(SourceToken {
                    canonical: normalize_comment(&raw),
                    raw,
                    kind: TokenKind::Comment,
                    line: start_line,
                    end_line: line,
                    column: start_col,
                    byte_start: start,
                    byte_end: i,
                });
            }
            continue;
        }

        // 2d. `--` SQL line comment (and PlainText `-- ` comment)
        if i + 1 < len
            && b == b'-'
            && bytes[i + 1] == b'-'
            && (language.supports_dash_comments()
                || (language == SourceLanguage::PlainText
                    && (i + 2 == len || bytes[i + 2].is_ascii_whitespace())))
        {
            let start = i;
            let start_line = line;
            let start_col = col;
            while i < len && bytes[i] != b'\n' {
                i += 1;
                col += 1;
            }
            if !options.ignore_comments {
                let raw = source[start..i].to_string();
                tokens.push(SourceToken {
                    canonical: normalize_comment(&raw),
                    raw,
                    kind: TokenKind::Comment,
                    line: start_line,
                    end_line: line,
                    column: start_col,
                    byte_start: start,
                    byte_end: i,
                });
            }
            continue;
        }

        // 2e. `<!-- ... -->` XML/HTML comment
        if language.supports_html_comments()
            && i + 3 < len
            && &bytes[i..i + 4] == b"<!--"
        {
            let start = i;
            let start_line = line;
            let start_col = col;
            i += 4;
            col += 4;
            while i < len {
                if i + 2 < len && &bytes[i..i + 3] == b"-->" {
                    i += 3;
                    col += 3;
                    break;
                }
                if bytes[i] == b'\n' {
                    line += 1;
                    col = 1;
                } else {
                    col += 1;
                }
                i += 1;
            }
            if !options.ignore_comments {
                let raw = source[start..i].to_string();
                tokens.push(SourceToken {
                    canonical: normalize_comment(&raw),
                    raw,
                    kind: TokenKind::Comment,
                    line: start_line,
                    end_line: line,
                    column: start_col,
                    byte_start: start,
                    byte_end: i,
                });
            }
            continue;
        }

        // 3. String / Character Literals
        // 3a. Rust raw strings `r#"..."#` / `br#"..."#`
        if language == SourceLanguage::Rust
            && let Some(end_idx) = try_scan_rust_raw_string(bytes, i)
        {
            let start = i;
            let start_line = line;
            let start_col = col;
            advance_line_col(&bytes[start..end_idx], &mut line, &mut col);
            i = end_idx;
            let raw = source[start..i].to_string();
            let canonical = if options.canonicalize_identifiers {
                CANON_STRING.to_string()
            } else {
                raw.clone()
            };
            tokens.push(SourceToken {
                canonical,
                raw,
                kind: TokenKind::StringLiteral,
                line: start_line,
                end_line: line,
                column: start_col,
                byte_start: start,
                byte_end: i,
            });
            continue;
        }

        // 3b. Python/Kotlin/Java/Swift triple-quoted strings `"""..."""` or `'''...'''`
        if i + 2 < len
            && ((b == b'"' && bytes[i + 1] == b'"' && bytes[i + 2] == b'"')
                || (b == b'\'' && bytes[i + 1] == b'\'' && bytes[i + 2] == b'\''))
        {
            let quote = b;
            let start = i;
            let start_line = line;
            let start_col = col;
            i += 3;
            col += 3;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    let esc_len = 1 + next_char(source, i + 1).len_utf8();
                    let next_i = (i + esc_len).min(len);
                    advance_line_col(&bytes[i..next_i], &mut line, &mut col);
                    i = next_i;
                    continue;
                }
                if i + 2 < len
                    && bytes[i] == quote
                    && bytes[i + 1] == quote
                    && bytes[i + 2] == quote
                {
                    i += 3;
                    col += 3;
                    break;
                }
                if bytes[i] == b'\n' {
                    line += 1;
                    col = 1;
                } else {
                    col += 1;
                }
                i += 1;
            }
            let raw = source[start..i].to_string();
            let canonical = if options.canonicalize_identifiers {
                CANON_STRING.to_string()
            } else {
                raw.clone()
            };
            tokens.push(SourceToken {
                canonical,
                raw,
                kind: TokenKind::StringLiteral,
                line: start_line,
                end_line: line,
                column: start_col,
                byte_start: start,
                byte_end: i,
            });
            continue;
        }

        // 3c. Double-quoted string `"..."`, backtick template/raw string `` `...` ``
        if b == b'"'
            || (b == b'`'
                && matches!(
                    language,
                    SourceLanguage::JavaScript
                        | SourceLanguage::TypeScript
                        | SourceLanguage::Tsx
                        | SourceLanguage::Go
                        | SourceLanguage::Shell
                        | SourceLanguage::Php
                        | SourceLanguage::Sql
                ))
        {
            let quote = b;
            let start = i;
            let start_line = line;
            let start_col = col;
            i += 1;
            col += 1;
            let escapes = !(b == b'`' && language == SourceLanguage::Go);
            while i < len {
                let c = bytes[i];
                if escapes && c == b'\\' && i + 1 < len {
                    let esc_len = 1 + next_char(source, i + 1).len_utf8();
                    let next_i = (i + esc_len).min(len);
                    advance_line_col(&bytes[i..next_i], &mut line, &mut col);
                    i = next_i;
                    continue;
                }
                if c == quote {
                    i += 1;
                    col += 1;
                    break;
                }
                if c == b'\n' {
                    if quote == b'"' {
                        // Terminate broken single-line double-quoted string cleanly at EOL.
                        break;
                    }
                    line += 1;
                    col = 1;
                } else {
                    col += 1;
                }
                i += 1;
            }
            let raw = source[start..i].to_string();
            let canonical = if options.canonicalize_identifiers {
                CANON_STRING.to_string()
            } else {
                raw.clone()
            };
            tokens.push(SourceToken {
                canonical,
                raw,
                kind: TokenKind::StringLiteral,
                line: start_line,
                end_line: line,
                column: start_col,
                byte_start: start,
                byte_end: i,
            });
            continue;
        }

        // 3d. Single-quoted literal `'...'` (carefully distinguishing Rust lifetimes like `'a` or `'static`)
        if b == b'\'' {
            if language == SourceLanguage::Rust {
                if let Some(end_idx) = try_scan_rust_char_literal(bytes, i) {
                    let start = i;
                    let start_line = line;
                    let start_col = col;
                    advance_line_col(&bytes[start..end_idx], &mut line, &mut col);
                    i = end_idx;
                    let raw = source[start..i].to_string();
                    let canonical = if options.canonicalize_identifiers {
                        CANON_STRING.to_string()
                    } else {
                        raw.clone()
                    };
                    tokens.push(SourceToken {
                        canonical,
                        raw,
                        kind: TokenKind::StringLiteral,
                        line: start_line,
                        end_line: line,
                        column: start_col,
                        byte_start: start,
                        byte_end: i,
                    });
                    continue;
                }
                // Rust lifetime `'a`, `'static`, `'_`: scan as identifier/keyword rather than unterminated string!
                if i + 1 < len && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_') {
                    let start = i;
                    let start_line = line;
                    let start_col = col;
                    i += 1;
                    col += 1;
                    while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                        i += 1;
                        col += 1;
                    }
                    let raw = source[start..i].to_string();
                    let is_static = raw == "'static" || raw == "'_";
                    let canonical = if is_static || !options.canonicalize_identifiers {
                        raw.clone()
                    } else {
                        "'$LT".to_string()
                    };
                    tokens.push(SourceToken {
                        canonical,
                        raw,
                        kind: if is_static {
                            TokenKind::Keyword
                        } else {
                            TokenKind::Identifier
                        },
                        line: start_line,
                        end_line: line,
                        column: start_col,
                        byte_start: start,
                        byte_end: i,
                    });
                    continue;
                }
            } else {
                let start = i;
                let start_line = line;
                let start_col = col;
                i += 1;
                col += 1;
                while i < len {
                    let c = bytes[i];
                    if c == b'\\' && i + 1 < len {
                        let esc_len = 1 + next_char(source, i + 1).len_utf8();
                        let next_i = (i + esc_len).min(len);
                        advance_line_col(&bytes[i..next_i], &mut line, &mut col);
                        i = next_i;
                        continue;
                    }
                    if c == b'\'' {
                        i += 1;
                        col += 1;
                        break;
                    }
                    if c == b'\n' {
                        break;
                    }
                    i += 1;
                    col += 1;
                }
                let raw = source[start..i].to_string();
                let canonical = if options.canonicalize_identifiers {
                    CANON_STRING.to_string()
                } else {
                    raw.clone()
                };
                tokens.push(SourceToken {
                    canonical,
                    raw,
                    kind: TokenKind::StringLiteral,
                    line: start_line,
                    end_line: line,
                    column: start_col,
                    byte_start: start,
                    byte_end: i,
                });
                continue;
            }
        }

        // 4. Numeric literals
        if b.is_ascii_digit()
            || (b == b'.' && i + 1 < len && bytes[i + 1].is_ascii_digit())
        {
            let start = i;
            let start_line = line;
            let start_col = col;
            if b == b'0' && i + 1 < len && matches!(bytes[i + 1], b'x' | b'X' | b'b' | b'B' | b'o' | b'O')
            {
                i += 2;
                col += 2;
                while i < len && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
                    i += 1;
                    col += 1;
                }
            } else {
                while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                    i += 1;
                    col += 1;
                }
                if i + 1 < len && bytes[i] == b'.' && bytes[i + 1].is_ascii_digit() {
                    i += 1;
                    col += 1;
                    while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                        i += 1;
                        col += 1;
                    }
                }
                if i < len && matches!(bytes[i], b'e' | b'E') {
                    let save_i = i;
                    let save_col = col;
                    i += 1;
                    col += 1;
                    if i < len && matches!(bytes[i], b'+' | b'-') {
                        i += 1;
                        col += 1;
                    }
                    if i < len && bytes[i].is_ascii_digit() {
                        while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                            i += 1;
                            col += 1;
                        }
                    } else {
                        i = save_i;
                        col = save_col;
                    }
                }
            }
            // Optional numeric type suffix (e.g. `u64`, `f32`, `L`, `UL`).
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
                col += 1;
            }
            let raw = source[start..i].to_string();
            let canonical = if options.canonicalize_identifiers {
                CANON_NUMBER.to_string()
            } else {
                raw.clone()
            };
            tokens.push(SourceToken {
                canonical,
                raw,
                kind: TokenKind::NumberLiteral,
                line: start_line,
                end_line: line,
                column: start_col,
                byte_start: start,
                byte_end: i,
            });
            continue;
        }

        // 5. Smali directives (`.class`, `.method`, `.end`, etc.) and dashed opcodes (`invoke-virtual`, `const/4`)
        if language == SourceLanguage::Smali
            && b == b'.'
            && i + 1 < len
            && bytes[i + 1].is_ascii_alphabetic()
        {
            let start = i;
            let start_line = line;
            let start_col = col;
            i += 1;
            col += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'-' | b'_')) {
                i += 1;
                col += 1;
            }
            let raw = source[start..i].to_string();
            let kw = is_keyword(language, &raw);
            let canonical = if kw || !options.canonicalize_identifiers {
                raw.clone()
            } else {
                CANON_IDENT.to_string()
            };
            tokens.push(SourceToken {
                canonical,
                raw,
                kind: if kw {
                    TokenKind::Keyword
                } else {
                    TokenKind::Identifier
                },
                line: start_line,
                end_line: line,
                column: start_col,
                byte_start: start,
                byte_end: i,
            });
            continue;
        }

        // 6. Identifiers & Keywords (ASCII + UTF-8 letters; PHP `$var` variables; Smali dashed opcodes)
        let ch = next_char(source, i);
        let is_ident_start = ch.is_alphabetic()
            || ch == '_'
            || (ch == '$' && matches!(language, SourceLanguage::Php | SourceLanguage::JavaScript | SourceLanguage::TypeScript | SourceLanguage::Tsx | SourceLanguage::Java | SourceLanguage::Kotlin));

        if is_ident_start {
            let start = i;
            let start_line = line;
            let start_col = col;
            i += ch.len_utf8();
            col += 1;

            while i < len {
                let c = next_char(source, i);
                let cont = c.is_alphanumeric()
                    || c == '_'
                    || (c == '$' && matches!(language, SourceLanguage::JavaScript | SourceLanguage::TypeScript | SourceLanguage::Tsx | SourceLanguage::Java | SourceLanguage::Kotlin))
                    || (language == SourceLanguage::Smali
                        && matches!(c, '-' | '/')
                        && i + 1 < len
                        && (bytes[i + 1].is_ascii_alphanumeric()));
                if !cont {
                    break;
                }
                i += c.len_utf8();
                col += 1;
            }

            let raw = source[start..i].to_string();
            let kw = is_keyword(language, &raw);
            let (kind, canonical) = if kw {
                let norm_kw = if language == SourceLanguage::Sql {
                    raw.to_ascii_lowercase()
                } else {
                    raw.clone()
                };
                (TokenKind::Keyword, norm_kw)
            } else if options.canonicalize_identifiers {
                (TokenKind::Identifier, CANON_IDENT.to_string())
            } else {
                (TokenKind::Identifier, raw.clone())
            };

            tokens.push(SourceToken {
                canonical,
                raw,
                kind,
                line: start_line,
                end_line: line,
                column: start_col,
                byte_start: start,
                byte_end: i,
            });
            continue;
        }

        // 7. Multi-character & single-character operators / punctuation
        let start = i;
        let start_line = line;
        let start_col = col;
        let (tok_len, kind) = scan_operator_or_punct(bytes, i, ch);
        i += tok_len;
        col += source[start..i].chars().count();
        let raw = source[start..i].to_string();
        tokens.push(SourceToken {
            canonical: raw.clone(),
            raw,
            kind,
            line: start_line,
            end_line: line,
            column: start_col,
            byte_start: start,
            byte_end: i,
        });
    }

    tokens
}

fn next_char(source: &str, byte_idx: usize) -> char {
    source[byte_idx..].chars().next().unwrap_or('\0')
}

fn advance_line_col(slice: &[u8], line: &mut usize, col: &mut usize) {
    for &b in slice {
        if b == b'\n' {
            *line += 1;
            *col = 1;
        } else {
            *col += 1;
        }
    }
}

fn normalize_comment(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .trim_start_matches("//")
        .trim_start_matches("/*")
        .trim_end_matches("*/")
        .trim_start_matches('#')
        .trim_start_matches("--")
        .trim_start_matches("<!--")
        .trim_end_matches("-->")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    format!("$CMT:{trimmed}")
}

fn is_plaintext_hash_comment(bytes: &[u8], pos: usize) -> bool {
    let rest = &bytes[pos + 1..];
    if rest.starts_with(b"[") || rest.starts_with(b"![") {
        return false;
    }
    for directive in [
        b"include".as_slice(),
        b"define",
        b"ifdef",
        b"ifndef",
        b"endif",
        b"pragma",
        b"if",
        b"else",
        b"elif",
        b"region",
        b"endregion",
    ] {
        if rest.starts_with(directive) {
            return false;
        }
    }
    true
}

fn try_scan_rust_raw_string(bytes: &[u8], pos: usize) -> Option<usize> {
    let len = bytes.len();
    let mut p = pos;
    if p < len && bytes[p] == b'b' {
        p += 1;
    }
    if p >= len || bytes[p] != b'r' {
        return None;
    }
    p += 1;
    let mut hashes: usize = 0;
    while p < len && bytes[p] == b'#' {
        hashes += 1;
        p += 1;
    }
    if p >= len || bytes[p] != b'"' {
        return None;
    }
    p += 1;
    while p < len {
        if bytes[p] == b'"' {
            let mut matched = 0;
            let mut q = p + 1;
            while matched < hashes && q < len && bytes[q] == b'#' {
                matched += 1;
                q += 1;
            }
            if matched == hashes {
                return Some(q);
            }
        }
        p += 1;
    }
    Some(len)
}

fn try_scan_rust_char_literal(bytes: &[u8], pos: usize) -> Option<usize> {
    let len = bytes.len();
    if pos + 2 >= len || bytes[pos] != b'\'' {
        return None;
    }
    if bytes[pos + 1] == b'\\' {
        // Escaped char: `'\n'`, `'\x7f'`, `'\u{1F600}'`
        let mut p = pos + 2;
        if p >= len {
            return None;
        }
        p += 1;
        while p < len && p <= pos + 12 && bytes[p] != b'\n' {
            if bytes[p] == b'\'' {
                return Some(p + 1);
            }
            p += 1;
        }
        None
    } else {
        // Single UTF-8 scalar value followed immediately by `'`
        let rest = std::str::from_utf8(&bytes[pos + 1..]).ok()?;
        let ch = rest.chars().next()?;
        if ch == '\'' || ch == '\n' {
            return None;
        }
        let close_pos = pos + 1 + ch.len_utf8();
        if close_pos < len && bytes[close_pos] == b'\'' {
            Some(close_pos + 1)
        } else {
            None
        }
    }
}

fn scan_operator_or_punct(bytes: &[u8], pos: usize, ch: char) -> (usize, TokenKind) {
    let rem = &bytes[pos..];
    if rem.len() >= 3 {
        let tri = &rem[..3];
        if matches!(
            tri,
            b"===" | b"!==" | b"..=" | b"..." | b"<<=" | b">>=" | b"**=" | b"??=" | b"<=>" | b"->*"
        ) {
            return (3, TokenKind::Operator);
        }
    }
    if rem.len() >= 2 {
        let bi = &rem[..2];
        if matches!(
            bi,
            b"=="
                | b"!="
                | b"<="
                | b">="
                | b"&&"
                | b"||"
                | b"->"
                | b"=>"
                | b"::"
                | b".."
                | b"<<"
                | b">>"
                | b"+="
                | b"-="
                | b"*="
                | b"/="
                | b"%="
                | b"&="
                | b"|="
                | b"^="
                | b"++"
                | b"--"
                | b"**"
                | b"??"
                | b"?."
                | b":="
                | b"<-"
                | b"<>"
                | b"//"
        ) {
            return (2, TokenKind::Operator);
        }
    }
    let kind = if matches!(
        ch,
        '+' | '-' | '*' | '/' | '%' | '=' | '<' | '>' | '!' | '&' | '|' | '^' | '~' | '?'
    ) {
        TokenKind::Operator
    } else {
        TokenKind::Punctuation
    };
    (ch.len_utf8(), kind)
}

/// Returns `true` if `word` is a preserved structural keyword or primitive type for `language`.
pub fn is_keyword(language: SourceLanguage, word: &str) -> bool {
    match language {
        SourceLanguage::Rust => matches!(
            word,
            "as" | "async"
                | "await"
                | "break"
                | "const"
                | "continue"
                | "crate"
                | "dyn"
                | "else"
                | "enum"
                | "extern"
                | "false"
                | "fn"
                | "for"
                | "if"
                | "impl"
                | "in"
                | "let"
                | "loop"
                | "match"
                | "mod"
                | "move"
                | "mut"
                | "pub"
                | "ref"
                | "return"
                | "self"
                | "Self"
                | "static"
                | "struct"
                | "super"
                | "trait"
                | "true"
                | "type"
                | "unsafe"
                | "use"
                | "where"
                | "while"
                | "bool"
                | "char"
                | "str"
                | "i8"
                | "i16"
                | "i32"
                | "i64"
                | "i128"
                | "isize"
                | "u8"
                | "u16"
                | "u32"
                | "u64"
                | "u128"
                | "usize"
                | "f32"
                | "f64"
                | "Option"
                | "Result"
                | "Some"
                | "None"
                | "Ok"
                | "Err"
                | "Vec"
                | "String"
        ),
        SourceLanguage::C => matches!(
            word,
            "auto"
                | "break"
                | "case"
                | "char"
                | "const"
                | "continue"
                | "default"
                | "do"
                | "double"
                | "else"
                | "enum"
                | "extern"
                | "float"
                | "for"
                | "goto"
                | "if"
                | "inline"
                | "int"
                | "long"
                | "register"
                | "restrict"
                | "return"
                | "short"
                | "signed"
                | "sizeof"
                | "static"
                | "struct"
                | "switch"
                | "typedef"
                | "union"
                | "unsigned"
                | "void"
                | "volatile"
                | "while"
                | "bool"
                | "true"
                | "false"
                | "NULL"
                | "size_t"
                | "uint8_t"
                | "uint16_t"
                | "uint32_t"
                | "uint64_t"
                | "int8_t"
                | "int16_t"
                | "int32_t"
                | "int64_t"
                | "include"
                | "define"
                | "ifdef"
                | "ifndef"
                | "endif"
                | "pragma"
        ),
        SourceLanguage::Cpp => {
            is_keyword(SourceLanguage::C, word)
                || matches!(
                    word,
                    "alignas"
                        | "alignof"
                        | "and"
                        | "asm"
                        | "catch"
                        | "class"
                        | "co_await"
                        | "co_return"
                        | "co_yield"
                        | "concept"
                        | "consteval"
                        | "constexpr"
                        | "constinit"
                        | "const_cast"
                        | "decltype"
                        | "delete"
                        | "dynamic_cast"
                        | "explicit"
                        | "export"
                        | "friend"
                        | "mutable"
                        | "namespace"
                        | "new"
                        | "noexcept"
                        | "not"
                        | "nullptr"
                        | "operator"
                        | "or"
                        | "override"
                        | "final"
                        | "private"
                        | "protected"
                        | "public"
                        | "reinterpret_cast"
                        | "requires"
                        | "static_assert"
                        | "static_cast"
                        | "template"
                        | "this"
                        | "throw"
                        | "try"
                        | "typeid"
                        | "typename"
                        | "using"
                        | "virtual"
                        | "wchar_t"
                        | "std"
                )
        }
        SourceLanguage::Java => matches!(
            word,
            "abstract"
                | "assert"
                | "boolean"
                | "break"
                | "byte"
                | "case"
                | "catch"
                | "char"
                | "class"
                | "const"
                | "continue"
                | "default"
                | "do"
                | "double"
                | "else"
                | "enum"
                | "extends"
                | "final"
                | "finally"
                | "float"
                | "for"
                | "goto"
                | "if"
                | "implements"
                | "import"
                | "instanceof"
                | "int"
                | "interface"
                | "long"
                | "native"
                | "new"
                | "null"
                | "package"
                | "private"
                | "protected"
                | "public"
                | "record"
                | "return"
                | "sealed"
                | "short"
                | "static"
                | "strictfp"
                | "super"
                | "switch"
                | "synchronized"
                | "this"
                | "throw"
                | "throws"
                | "transient"
                | "true"
                | "false"
                | "try"
                | "var"
                | "void"
                | "volatile"
                | "while"
                | "yield"
                | "String"
                | "Object"
                | "List"
                | "Map"
                | "Set"
        ),
        SourceLanguage::Kotlin => matches!(
            word,
            "abstract"
                | "annotation"
                | "as"
                | "break"
                | "catch"
                | "class"
                | "companion"
                | "const"
                | "constructor"
                | "continue"
                | "crossinline"
                | "do"
                | "else"
                | "enum"
                | "external"
                | "false"
                | "final"
                | "finally"
                | "for"
                | "fun"
                | "if"
                | "import"
                | "in"
                | "infix"
                | "inline"
                | "interface"
                | "internal"
                | "is"
                | "lateinit"
                | "noinline"
                | "null"
                | "object"
                | "operator"
                | "override"
                | "package"
                | "private"
                | "protected"
                | "public"
                | "reified"
                | "return"
                | "sealed"
                | "super"
                | "suspend"
                | "tailrec"
                | "this"
                | "throw"
                | "true"
                | "try"
                | "typealias"
                | "typeof"
                | "val"
                | "var"
                | "vararg"
                | "when"
                | "where"
                | "while"
                | "Int"
                | "Long"
                | "Double"
                | "Float"
                | "Boolean"
                | "String"
                | "Unit"
                | "Any"
                | "Nothing"
        ),
        SourceLanguage::JavaScript | SourceLanguage::TypeScript | SourceLanguage::Tsx => matches!(
            word,
            "abstract"
                | "any"
                | "as"
                | "asserts"
                | "async"
                | "await"
                | "bigint"
                | "boolean"
                | "break"
                | "case"
                | "catch"
                | "class"
                | "const"
                | "constructor"
                | "continue"
                | "debugger"
                | "declare"
                | "default"
                | "delete"
                | "do"
                | "else"
                | "enum"
                | "export"
                | "extends"
                | "false"
                | "finally"
                | "for"
                | "from"
                | "function"
                | "get"
                | "if"
                | "implements"
                | "import"
                | "in"
                | "infer"
                | "instanceof"
                | "interface"
                | "is"
                | "keyof"
                | "let"
                | "module"
                | "namespace"
                | "never"
                | "new"
                | "null"
                | "number"
                | "object"
                | "of"
                | "override"
                | "package"
                | "private"
                | "protected"
                | "public"
                | "readonly"
                | "return"
                | "satisfies"
                | "set"
                | "static"
                | "string"
                | "super"
                | "switch"
                | "symbol"
                | "this"
                | "throw"
                | "true"
                | "try"
                | "type"
                | "typeof"
                | "undefined"
                | "unique"
                | "unknown"
                | "var"
                | "void"
                | "while"
                | "with"
                | "yield"
        ),
        SourceLanguage::Python => matches!(
            word,
            "False"
                | "None"
                | "True"
                | "and"
                | "as"
                | "assert"
                | "async"
                | "await"
                | "break"
                | "case"
                | "class"
                | "continue"
                | "def"
                | "del"
                | "elif"
                | "else"
                | "except"
                | "finally"
                | "for"
                | "from"
                | "global"
                | "if"
                | "import"
                | "in"
                | "is"
                | "lambda"
                | "match"
                | "nonlocal"
                | "not"
                | "or"
                | "pass"
                | "raise"
                | "return"
                | "try"
                | "while"
                | "with"
                | "yield"
                | "self"
                | "cls"
                | "int"
                | "float"
                | "str"
                | "bool"
                | "list"
                | "dict"
                | "set"
                | "tuple"
                | "bytes"
                | "range"
                | "len"
        ),
        SourceLanguage::Go => matches!(
            word,
            "break"
                | "case"
                | "chan"
                | "const"
                | "continue"
                | "default"
                | "defer"
                | "else"
                | "fallthrough"
                | "for"
                | "func"
                | "go"
                | "goto"
                | "if"
                | "import"
                | "interface"
                | "map"
                | "package"
                | "range"
                | "return"
                | "select"
                | "struct"
                | "switch"
                | "type"
                | "var"
                | "bool"
                | "byte"
                | "complex64"
                | "complex128"
                | "float32"
                | "float64"
                | "int"
                | "int8"
                | "int16"
                | "int32"
                | "int64"
                | "rune"
                | "string"
                | "uint"
                | "uint8"
                | "uint16"
                | "uint32"
                | "uint64"
                | "uintptr"
                | "true"
                | "false"
                | "nil"
        ),
        SourceLanguage::CSharp => matches!(
            word,
            "abstract"
                | "as"
                | "async"
                | "await"
                | "base"
                | "bool"
                | "break"
                | "byte"
                | "case"
                | "catch"
                | "char"
                | "checked"
                | "class"
                | "const"
                | "continue"
                | "decimal"
                | "default"
                | "delegate"
                | "do"
                | "double"
                | "else"
                | "enum"
                | "event"
                | "explicit"
                | "extern"
                | "false"
                | "finally"
                | "fixed"
                | "float"
                | "for"
                | "foreach"
                | "goto"
                | "if"
                | "implicit"
                | "in"
                | "init"
                | "int"
                | "interface"
                | "internal"
                | "is"
                | "lock"
                | "long"
                | "namespace"
                | "new"
                | "null"
                | "object"
                | "operator"
                | "out"
                | "override"
                | "params"
                | "partial"
                | "private"
                | "protected"
                | "public"
                | "readonly"
                | "record"
                | "ref"
                | "required"
                | "return"
                | "sbyte"
                | "sealed"
                | "short"
                | "sizeof"
                | "stackalloc"
                | "static"
                | "string"
                | "struct"
                | "switch"
                | "this"
                | "throw"
                | "true"
                | "try"
                | "typeof"
                | "uint"
                | "ulong"
                | "unchecked"
                | "unsafe"
                | "ushort"
                | "using"
                | "var"
                | "virtual"
                | "void"
                | "volatile"
                | "where"
                | "while"
                | "yield"
        ),
        SourceLanguage::Php => matches!(
            word,
            "abstract"
                | "and"
                | "array"
                | "as"
                | "break"
                | "callable"
                | "case"
                | "catch"
                | "class"
                | "clone"
                | "const"
                | "continue"
                | "declare"
                | "default"
                | "do"
                | "echo"
                | "else"
                | "elseif"
                | "empty"
                | "enddeclare"
                | "endfor"
                | "endforeach"
                | "endif"
                | "endswitch"
                | "endwhile"
                | "enum"
                | "eval"
                | "exit"
                | "extends"
                | "false"
                | "final"
                | "finally"
                | "fn"
                | "for"
                | "foreach"
                | "function"
                | "global"
                | "goto"
                | "if"
                | "implements"
                | "include"
                | "include_once"
                | "instanceof"
                | "insteadof"
                | "interface"
                | "isset"
                | "list"
                | "match"
                | "namespace"
                | "new"
                | "null"
                | "or"
                | "print"
                | "private"
                | "protected"
                | "public"
                | "readonly"
                | "require"
                | "require_once"
                | "return"
                | "static"
                | "switch"
                | "throw"
                | "trait"
                | "true"
                | "try"
                | "unset"
                | "use"
                | "var"
                | "while"
                | "xor"
                | "yield"
                | "int"
                | "float"
                | "string"
                | "bool"
                | "void"
                | "mixed"
        ),
        SourceLanguage::Swift => matches!(
            word,
            "actor"
                | "any"
                | "as"
                | "associatedtype"
                | "async"
                | "await"
                | "break"
                | "case"
                | "catch"
                | "class"
                | "continue"
                | "default"
                | "defer"
                | "deinit"
                | "do"
                | "else"
                | "enum"
                | "extension"
                | "fallthrough"
                | "false"
                | "fileprivate"
                | "for"
                | "func"
                | "guard"
                | "if"
                | "import"
                | "in"
                | "indirect"
                | "infix"
                | "init"
                | "inout"
                | "internal"
                | "is"
                | "let"
                | "mutating"
                | "nil"
                | "nonmutating"
                | "open"
                | "operator"
                | "override"
                | "prefix"
                | "private"
                | "protocol"
                | "public"
                | "repeat"
                | "rethrows"
                | "return"
                | "self"
                | "Self"
                | "some"
                | "static"
                | "struct"
                | "subscript"
                | "super"
                | "switch"
                | "throw"
                | "throws"
                | "true"
                | "try"
                | "typealias"
                | "var"
                | "where"
                | "while"
                | "Int"
                | "Double"
                | "Float"
                | "Bool"
                | "String"
                | "Void"
        ),
        SourceLanguage::Smali => matches!(
            word,
            ".class"
                | ".super"
                | ".source"
                | ".implements"
                | ".field"
                | ".method"
                | ".end"
                | ".locals"
                | ".registers"
                | ".param"
                | ".prologue"
                | ".line"
                | ".local"
                | ".restart"
                | ".catch"
                | ".catchall"
                | ".annotation"
                | ".subannotation"
                | ".array-data"
                | ".packed-switch"
                | ".sparse-switch"
                | "public"
                | "private"
                | "protected"
                | "static"
                | "final"
                | "abstract"
                | "synthetic"
                | "constructor"
                | "nop"
                | "move"
                | "move/from16"
                | "move/16"
                | "move-wide"
                | "move-object"
                | "move-object/from16"
                | "move-result"
                | "move-result-wide"
                | "move-result-object"
                | "move-exception"
                | "return-void"
                | "return"
                | "return-wide"
                | "return-object"
                | "const/4"
                | "const/16"
                | "const"
                | "const/high16"
                | "const-wide/16"
                | "const-wide/32"
                | "const-wide"
                | "const-string"
                | "const-string/jumbo"
                | "const-class"
                | "monitor-enter"
                | "monitor-exit"
                | "check-cast"
                | "instance-of"
                | "array-length"
                | "new-instance"
                | "new-array"
                | "filled-new-array"
                | "fill-array-data"
                | "throw"
                | "goto"
                | "goto/16"
                | "goto/32"
                | "packed-switch"
                | "sparse-switch"
                | "cmpl-float"
                | "cmpg-float"
                | "cmpl-double"
                | "cmpg-double"
                | "cmp-long"
                | "if-eq"
                | "if-ne"
                | "if-lt"
                | "if-ge"
                | "if-gt"
                | "if-le"
                | "if-eqz"
                | "if-nez"
                | "if-ltz"
                | "if-gez"
                | "if-gtz"
                | "if-lez"
                | "aget"
                | "aget-wide"
                | "aget-object"
                | "aget-boolean"
                | "aget-byte"
                | "aget-char"
                | "aget-short"
                | "aput"
                | "aput-wide"
                | "aput-object"
                | "aput-boolean"
                | "aput-byte"
                | "aput-char"
                | "aput-short"
                | "iget"
                | "iget-wide"
                | "iget-object"
                | "iget-boolean"
                | "iget-byte"
                | "iget-char"
                | "iget-short"
                | "iput"
                | "iput-wide"
                | "iput-object"
                | "iput-boolean"
                | "iput-byte"
                | "iput-char"
                | "iput-short"
                | "sget"
                | "sget-wide"
                | "sget-object"
                | "sget-boolean"
                | "sget-byte"
                | "sget-char"
                | "sget-short"
                | "sput"
                | "sput-wide"
                | "sput-object"
                | "sput-boolean"
                | "sput-byte"
                | "sput-char"
                | "sput-short"
                | "invoke-virtual"
                | "invoke-super"
                | "invoke-direct"
                | "invoke-static"
                | "invoke-interface"
                | "invoke-virtual/range"
                | "invoke-super/range"
                | "invoke-direct/range"
                | "invoke-static/range"
                | "invoke-interface/range"
                | "add-int"
                | "sub-int"
                | "mul-int"
                | "div-int"
                | "rem-int"
                | "and-int"
                | "or-int"
                | "xor-int"
                | "shl-int"
                | "shr-int"
                | "ushr-int"
                | "add-int/2addr"
                | "sub-int/2addr"
                | "mul-int/2addr"
                | "div-int/2addr"
                | "add-int/lit8"
                | "add-int/lit16"
        ),
        SourceLanguage::Json => matches!(word, "true" | "false" | "null"),
        SourceLanguage::Sql => {
            let lower = word.to_ascii_lowercase();
            matches!(
                lower.as_str(),
                "select"
                    | "from"
                    | "where"
                    | "join"
                    | "inner"
                    | "left"
                    | "right"
                    | "outer"
                    | "on"
                    | "group"
                    | "by"
                    | "order"
                    | "having"
                    | "limit"
                    | "offset"
                    | "insert"
                    | "into"
                    | "values"
                    | "update"
                    | "set"
                    | "delete"
                    | "create"
                    | "table"
                    | "index"
                    | "view"
                    | "drop"
                    | "alter"
                    | "and"
                    | "or"
                    | "not"
                    | "in"
                    | "is"
                    | "null"
                    | "as"
                    | "distinct"
                    | "union"
                    | "all"
                    | "case"
                    | "when"
                    | "then"
                    | "else"
                    | "end"
            )
        }
        SourceLanguage::Shell => matches!(
            word,
            "if" | "then"
                | "else"
                | "elif"
                | "fi"
                | "for"
                | "in"
                | "do"
                | "done"
                | "while"
                | "until"
                | "case"
                | "esac"
                | "function"
                | "return"
                | "local"
                | "export"
                | "unset"
                | "shift"
                | "exit"
                | "break"
                | "continue"
                | "true"
                | "false"
        ),
        SourceLanguage::XmlHtml | SourceLanguage::PlainText => matches!(
            word,
            "if" | "else"
                | "for"
                | "while"
                | "return"
                | "function"
                | "class"
                | "struct"
                | "enum"
                | "fn"
                | "def"
                | "let"
                | "var"
                | "const"
                | "true"
                | "false"
                | "null"
                | "import"
                | "export"
                | "public"
                | "private"
                | "static"
                | "void"
                | "int"
                | "bool"
                | "string"
        ),
    }
}
