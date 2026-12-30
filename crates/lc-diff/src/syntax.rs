//! Universal Syntax Highlighting Engine for LovelyCompare.
//!
//! Combines two complementary layers:
//! 1. **Pure-Rust `syntect` (`fancy-regex`, zero Oniguruma C dependency)** backed by
//!    `SyntaxSet::load_defaults_newlines()` (cached in [`OnceLock`]) covering 50+ classic
//!    Sublime grammars (C, C++, C#, Java, Python, Ruby, PHP, Perl, HTML, CSS, XML, JSON,
//!    YAML, Markdown, SQL, Bash/Shell, Makefile, Objective-C, LaTeX, Haskell, Scala, Lua,
//!    Clojure, Lisp, Diff, Regex, etc.).
//! 2. **Stateful Extended Universal Lexer (`ExtendedLanguage`)** covering 26 modern, mobile,
//!    config, and forensic languages that Sublime defaults omit or under-highlight (Rust,
//!    TypeScript/TSX/JSX, Kotlin, Swift, Dart, Go, Zig, Smali/Dalvik, TOML, Dockerfile,
//!    Protobuf, PowerShell, Vue, Svelte, Nix, HCL/Terraform, GraphQL, SCSS, Less, INI/.env,
//!    Assembly, CMake, Gradle, JSONC) with full multi-line state continuity (`/* ... */`,
//!    nested comments, `<!-- ... -->`, `<# ... #>`, `#[[ ... ]]`, `"""..."""`, `r#"..."#`,
//!    backtick templates, and here-strings).
//!
//! Every emitted [`SyntaxSpan`] maps cleanly onto [`lc_core::SyntaxPalette`] via
//! [`SyntaxRole::color`] with guaranteed sorted, non-overlapping, valid UTF-8 byte bounds.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::ops::Range;
use std::path::Path;
use std::sync::{OnceLock, RwLock};

use lc_core::{RgbaColor, SyntaxPalette};
use serde::{Deserialize, Serialize};
use syntect::parsing::{ParseState, Scope, ScopeStack, SyntaxReference, SyntaxSet};

use crate::encoding::split_lines_content;

/// Maximum bytes of a single line passed into `syntect`'s regex engine to guarantee
/// sub-millisecond worst-case responsiveness on pathological minified single-line files.
const MAX_SYNTECT_LINE_BYTES: usize = 8 * 1024;

/// Maximum bytes of a single line scanned by the extended lexer before leaving the tail plain.
const MAX_EXTENDED_LINE_BYTES: usize = 64 * 1024;

/// Semantic syntax token role mapped directly onto [`lc_core::SyntaxPalette`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SyntaxRole {
    #[default]
    Plain,
    Keyword,
    ControlFlow,
    String,
    Number,
    Comment,
    Function,
    TypeName,
    Constant,
    Operator,
    Attribute,
    Variable,
    Punctuation,
}

impl SyntaxRole {
    /// Resolve this token role to its theme color in `palette` (`Plain` returns `None`).
    #[inline]
    pub const fn color(self, palette: &SyntaxPalette) -> Option<RgbaColor> {
        match self {
            Self::Plain => None,
            Self::Keyword => Some(palette.keyword),
            Self::ControlFlow => Some(palette.control_flow),
            Self::String => Some(palette.string),
            Self::Number => Some(palette.number),
            Self::Comment => Some(palette.comment),
            Self::Function => Some(palette.function),
            Self::TypeName => Some(palette.type_name),
            Self::Constant => Some(palette.constant),
            Self::Operator => Some(palette.operator),
            Self::Attribute => Some(palette.attribute),
            Self::Variable => Some(palette.variable),
            Self::Punctuation => Some(palette.punctuation),
        }
    }
}

/// Highlighted byte span within a single source line.
///
/// Invariants guaranteed by every public highlighter function:
/// - `range.start < range.end <= line.len()`
/// - `line.is_char_boundary(range.start) && line.is_char_boundary(range.end)`
/// - Spans within a line are sorted ascending and strictly non-overlapping.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SyntaxSpan {
    pub range: Range<usize>,
    pub role: SyntaxRole,
}

/// Metadata entry describing a selectable syntax highlighting language.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LanguageInfo {
    pub id: String,
    pub display_name: String,
    pub extensions: Vec<String>,
}

/// Modern, mobile, config, and forensic languages handled by the native stateful
/// Extended Universal Lexer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtendedLanguage {
    Rust,
    TypeScript,
    Tsx,
    Jsx,
    Kotlin,
    Swift,
    Dart,
    Go,
    Zig,
    Smali,
    Toml,
    Dockerfile,
    Protobuf,
    PowerShell,
    Vue,
    Svelte,
    Nix,
    Hcl,
    GraphQl,
    Scss,
    Less,
    Ini,
    Assembly,
    CMake,
    Gradle,
    Jsonc,
}

impl ExtendedLanguage {
    pub const ALL: [Self; 26] = [
        Self::Rust,
        Self::TypeScript,
        Self::Tsx,
        Self::Jsx,
        Self::Kotlin,
        Self::Swift,
        Self::Dart,
        Self::Go,
        Self::Zig,
        Self::Smali,
        Self::Toml,
        Self::Dockerfile,
        Self::Protobuf,
        Self::PowerShell,
        Self::Vue,
        Self::Svelte,
        Self::Nix,
        Self::Hcl,
        Self::GraphQl,
        Self::Scss,
        Self::Less,
        Self::Ini,
        Self::Assembly,
        Self::CMake,
        Self::Gradle,
        Self::Jsonc,
    ];

    pub const fn id(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::TypeScript => "typescript",
            Self::Tsx => "tsx",
            Self::Jsx => "jsx",
            Self::Kotlin => "kotlin",
            Self::Swift => "swift",
            Self::Dart => "dart",
            Self::Go => "go",
            Self::Zig => "zig",
            Self::Smali => "smali",
            Self::Toml => "toml",
            Self::Dockerfile => "dockerfile",
            Self::Protobuf => "protobuf",
            Self::PowerShell => "powershell",
            Self::Vue => "vue",
            Self::Svelte => "svelte",
            Self::Nix => "nix",
            Self::Hcl => "hcl",
            Self::GraphQl => "graphql",
            Self::Scss => "scss",
            Self::Less => "less",
            Self::Ini => "ini",
            Self::Assembly => "assembly",
            Self::CMake => "cmake",
            Self::Gradle => "gradle",
            Self::Jsonc => "jsonc",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Rust => "Rust",
            Self::TypeScript => "TypeScript",
            Self::Tsx => "TypeScript (TSX)",
            Self::Jsx => "JavaScript (JSX)",
            Self::Kotlin => "Kotlin",
            Self::Swift => "Swift",
            Self::Dart => "Dart",
            Self::Go => "Go",
            Self::Zig => "Zig",
            Self::Smali => "Smali (Dalvik)",
            Self::Toml => "TOML",
            Self::Dockerfile => "Dockerfile",
            Self::Protobuf => "Protocol Buffers",
            Self::PowerShell => "PowerShell",
            Self::Vue => "Vue",
            Self::Svelte => "Svelte",
            Self::Nix => "Nix",
            Self::Hcl => "HCL / Terraform",
            Self::GraphQl => "GraphQL",
            Self::Scss => "SCSS",
            Self::Less => "Less",
            Self::Ini => "INI / Properties / Env",
            Self::Assembly => "Assembly",
            Self::CMake => "CMake",
            Self::Gradle => "Gradle",
            Self::Jsonc => "JSON with Comments",
        }
    }

    pub const fn extensions(self) -> &'static [&'static str] {
        match self {
            Self::Rust => &["rs"],
            Self::TypeScript => &["ts", "mts", "cts"],
            Self::Tsx => &["tsx"],
            Self::Jsx => &["jsx", "mjs", "cjs"],
            Self::Kotlin => &["kt", "kts"],
            Self::Swift => &["swift"],
            Self::Dart => &["dart"],
            Self::Go => &["go"],
            Self::Zig => &["zig"],
            Self::Smali => &["smali"],
            Self::Toml => &["toml"],
            Self::Dockerfile => &["dockerfile"],
            Self::Protobuf => &["proto"],
            Self::PowerShell => &["ps1", "psm1", "psd1"],
            Self::Vue => &["vue"],
            Self::Svelte => &["svelte"],
            Self::Nix => &["nix"],
            Self::Hcl => &["tf", "tfvars", "hcl"],
            Self::GraphQl => &["graphql", "gql"],
            Self::Scss => &["scss", "sass"],
            Self::Less => &["less"],
            Self::Ini => &["ini", "cfg", "conf", "properties", "env", "editorconfig"],
            Self::Assembly => &["asm", "s", "nasm"],
            Self::CMake => &["cmake"],
            Self::Gradle => &["gradle"],
            Self::Jsonc => &["jsonc", "json5"],
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        match id.trim().to_ascii_lowercase().as_str() {
            "rust" | "rs" => Some(Self::Rust),
            "typescript" | "ts" | "mts" | "cts" => Some(Self::TypeScript),
            "tsx" => Some(Self::Tsx),
            "jsx" | "mjs" | "cjs" => Some(Self::Jsx),
            "kotlin" | "kt" | "kts" => Some(Self::Kotlin),
            "swift" => Some(Self::Swift),
            "dart" => Some(Self::Dart),
            "go" | "golang" => Some(Self::Go),
            "zig" => Some(Self::Zig),
            "smali" | "dalvik" => Some(Self::Smali),
            "toml" => Some(Self::Toml),
            "dockerfile" | "docker" | "containerfile" => Some(Self::Dockerfile),
            "protobuf" | "proto" | "proto3" => Some(Self::Protobuf),
            "powershell" | "ps1" | "psm1" | "psd1" | "pwsh" => Some(Self::PowerShell),
            "vue" => Some(Self::Vue),
            "svelte" => Some(Self::Svelte),
            "nix" => Some(Self::Nix),
            "hcl" | "tf" | "tfvars" | "terraform" => Some(Self::Hcl),
            "graphql" | "gql" => Some(Self::GraphQl),
            "scss" | "sass" => Some(Self::Scss),
            "less" => Some(Self::Less),
            "ini" | "cfg" | "conf" | "env" | "dotenv" | "properties" => Some(Self::Ini),
            "assembly" | "asm" | "s" | "nasm" => Some(Self::Assembly),
            "cmake" => Some(Self::CMake),
            "gradle" => Some(Self::Gradle),
            "jsonc" | "json5" => Some(Self::Jsonc),
            _ => None,
        }
    }
}

/// Global cached `syntect` syntax set (`default-syntaxes` + `regex-fancy` pure-Rust backend).
fn syntax_set() -> &'static SyntaxSet {
    static SYNTAX_SET: OnceLock<SyntaxSet> = OnceLock::new();
    SYNTAX_SET.get_or_init(SyntaxSet::load_defaults_newlines)
}

/// Global cached `Scope -> ScopeClass` classification map shared across threads so
/// `scope.build_string()` is computed at most once per unique `Scope` for the entire process.
fn global_scope_cache() -> &'static RwLock<HashMap<Scope, ScopeClass>> {
    static SCOPE_CACHE: OnceLock<RwLock<HashMap<Scope, ScopeClass>>> = OnceLock::new();
    SCOPE_CACHE.get_or_init(|| RwLock::new(HashMap::with_capacity(256)))
}

thread_local! {
    /// Lock-free thread-local mirror of [`global_scope_cache`] for zero-contention hot loops.
    static TL_SCOPE_CACHE: RefCell<HashMap<Scope, ScopeClass>> =
        RefCell::new(HashMap::with_capacity(128));
}

/// Return a sorted catalog of all supported languages (`auto`, `plain`, all 26 extended
/// languages, and all 50+ built-in Sublime grammars merged without duplicate IDs).
///
/// Built once and cached in [`OnceLock`].
pub fn supported_languages() -> Vec<LanguageInfo> {
    static SUPPORTED_LANGUAGES: OnceLock<Vec<LanguageInfo>> = OnceLock::new();
    SUPPORTED_LANGUAGES
        .get_or_init(build_supported_languages)
        .clone()
}

fn build_supported_languages() -> Vec<LanguageInfo> {
    let mut map: BTreeMap<String, LanguageInfo> = BTreeMap::new();

    for lang in ExtendedLanguage::ALL {
        map.insert(
            lang.id().to_string(),
            LanguageInfo {
                id: lang.id().to_string(),
                display_name: lang.display_name().to_string(),
                extensions: lang.extensions().iter().map(|s| (*s).to_string()).collect(),
            },
        );
    }

    for syntax in syntax_set().syntaxes() {
        if syntax.hidden {
            continue;
        }
        let id = canonical_syntect_id(&syntax.name);
        if id == "plain" || id == "auto" {
            continue;
        }
        map.entry(id.clone()).or_insert_with(|| LanguageInfo {
            id,
            display_name: clean_syntect_display_name(&syntax.name),
            extensions: syntax
                .file_extensions
                .iter()
                .map(|e| e.to_ascii_lowercase())
                .collect(),
        });
    }

    let mut rest: Vec<LanguageInfo> = map.into_values().collect();
    rest.sort_by(|a, b| {
        a.display_name
            .to_ascii_lowercase()
            .cmp(&b.display_name.to_ascii_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut out = Vec::with_capacity(rest.len() + 2);
    out.push(LanguageInfo {
        id: "auto".into(),
        display_name: "Auto".into(),
        extensions: Vec::new(),
    });
    out.push(LanguageInfo {
        id: "plain".into(),
        display_name: "Plain Text".into(),
        extensions: vec!["txt".into(), "log".into()],
    });
    out.extend(rest);
    out
}

fn canonical_syntect_id(name: &str) -> String {
    match name {
        "Plain Text" => "plain".into(),
        "Bourne Again Shell (bash)" => "bash".into(),
        "C++" => "cpp".into(),
        "C#" => "csharp".into(),
        "Objective-C" => "objective-c".into(),
        "Objective-C++" => "objective-cpp".into(),
        "Batch File" => "batch".into(),
        "Java Properties" => "java-properties".into(),
        "Java Server Page (JSP)" => "jsp".into(),
        "Regular Expressions (Python)" | "Regular Expression" => "regex".into(),
        "Ruby on Rails" => "ruby-on-rails".into(),
        "HTML (Rails)" => "html-rails".into(),
        "HTML (Tcl)" => "html-tcl".into(),
        "JavaScript (Babel)" => "javascript".into(),
        "Lisp" => "lisp".into(),
        "Make" | "Makefile" => "makefile".into(),
        other => {
            let mut out = String::with_capacity(other.len());
            let mut prev_dash = false;
            for ch in other.chars() {
                if ch.is_ascii_alphanumeric() {
                    out.push(ch.to_ascii_lowercase());
                    prev_dash = false;
                } else if !prev_dash && !out.is_empty() {
                    out.push('-');
                    prev_dash = true;
                }
            }
            while out.ends_with('-') {
                out.pop();
            }
            if out.is_empty() { "plain".into() } else { out }
        }
    }
}

fn clean_syntect_display_name(name: &str) -> String {
    match name {
        "Bourne Again Shell (bash)" => "Bash / Shell".into(),
        other => other.to_string(),
    }
}

/// Detect a canonical language identifier from an optional file path/URI and optional first line
/// (shebang or magic header). Falls back to `"plain"`.
pub fn detect_language(path: Option<&str>, first_line: Option<&str>) -> String {
    if let Some(raw_path) = path {
        let cleaned = strip_uri_prefix_and_fragment(raw_path);
        if let Some(file_name) = Path::new(cleaned).file_name().and_then(|s| s.to_str())
            && let Some(lang) = detect_by_filename(file_name)
        {
            return lang.to_string();
        }
        if let Some(ext) = extract_extension(cleaned)
            && let Some(lang) = detect_by_extension(&ext)
        {
            return lang;
        }
    }

    if let Some(line) = first_line
        && let Some(lang) = detect_by_first_line(line)
    {
        return lang.to_string();
    }

    "plain".into()
}

fn strip_uri_prefix_and_fragment(raw: &str) -> &str {
    let trimmed = raw.trim();
    // Handle `zip:///foo.apk!/AndroidManifest.xml` or `git:///repo@HEAD!/src/main.rs`
    let after_bang = match trimmed.rsplit_once("!/") {
        Some((_, inner)) if !inner.is_empty() => inner,
        _ => trimmed,
    };
    after_bang
        .split_once('?')
        .map_or(after_bang, |(p, _)| p)
}

fn extract_extension(path: &str) -> Option<String> {
    let file_name = Path::new(path).file_name()?.to_str()?;
    // Handle compound extensions first (e.g. `.gradle.kts`, `.d.ts`)
    let lower = file_name.to_ascii_lowercase();
    if lower.ends_with(".gradle.kts") {
        return Some("kts".into());
    }
    let (_, ext) = file_name.rsplit_once('.')?;
    if ext.is_empty() {
        None
    } else {
        Some(ext.to_ascii_lowercase())
    }
}

fn detect_by_filename(file_name: &str) -> Option<&'static str> {
    let lower = file_name.to_ascii_lowercase();
    if lower == "dockerfile"
        || lower.starts_with("dockerfile.")
        || lower.ends_with(".dockerfile")
        || lower == "containerfile"
        || lower.starts_with("containerfile.")
    {
        return Some("dockerfile");
    }
    if lower == "cmakelists.txt" {
        return Some("cmake");
    }
    if lower == "makefile" || lower == "gnumakefile" || lower == "justfile" || lower == "bsdmakefile"
    {
        return Some("makefile");
    }
    if lower == "cargo.toml" || lower == "pyproject.toml" || lower == "poetry.lock" {
        return Some("toml");
    }
    if lower == "androidmanifest.xml" || lower == "pom.xml" || lower == "info.plist" {
        return Some("xml");
    }
    if lower == "jenkinsfile" || lower == "build.gradle" || lower == "settings.gradle" {
        return Some("gradle");
    }
    if lower == "gemfile" || lower == "rakefile" || lower == "podfile" || lower == "vagrantfile" {
        return Some("ruby");
    }
    if lower == "build" || lower == "build.bazel" || lower == "workspace" || lower == "sconstruct" {
        return Some("python");
    }
    if lower == ".bashrc"
        || lower == ".zshrc"
        || lower == ".bash_profile"
        || lower == ".profile"
        || lower == ".zprofile"
    {
        return Some("bash");
    }
    if lower == ".env"
        || lower.starts_with(".env.")
        || lower == ".editorconfig"
        || lower == ".gitignore"
        || lower == ".gitattributes"
        || lower == ".npmrc"
        || lower == ".gitconfig"
    {
        return Some("ini");
    }
    if lower == "tsconfig.json" || lower == "jsconfig.json" {
        return Some("jsonc");
    }
    None
}

/// Strictly sorted static list of remaining lowercase extensions handled by `syntect`'s
/// built-in grammars. Guarding `syntax_set()` behind this table guarantees unknown extensions
/// (`.bin`, `.parquet`, `.png`, `.apk`, `.wav`, etc.) NEVER trigger a cold `SyntaxSet` load.
const KNOWN_SYNTECT_FALLBACK_EXTS: &[&str] = &[
    "ad",
    "applescript",
    "as",
    "asa",
    "asp",
    "bash_login",
    "bash_logout",
    "bash_profile",
    "bashrc",
    "bib",
    "bsh",
    "bst",
    "build",
    "c++",
    "cabal",
    "cgi",
    "cp",
    "cpy",
    "d",
    "di",
    "dtml",
    "dtx",
    "edn",
    "el",
    "erb",
    "eyaml",
    "eyml",
    "fcgi",
    "fs",
    "fsi",
    "fsx",
    "gyp",
    "gypi",
    "h++",
    "haml",
    "handlebars",
    "hbs",
    "htc",
    "inc",
    "ipp",
    "jsp",
    "latex",
    "ltx",
    "m",
    "mak",
    "markdn",
    "matlab",
    "mdown",
    "mdwn",
    "mkd",
    "mkdn",
    "ml",
    "mli",
    "mll",
    "mly",
    "mm",
    "opml",
    "p",
    "pas",
    "php3",
    "php4",
    "php5",
    "php7",
    "phps",
    "phpt",
    "phtml",
    "pod",
    "pp",
    "profile",
    "pt",
    "r",
    "rails",
    "rake",
    "rbx",
    "rd",
    "re",
    "rhtml",
    "rjs",
    "rxml",
    "sbt",
    "script",
    "shtml",
    "sml",
    "ss",
    "st",
    "sublime-build",
    "sublime-color-scheme",
    "sublime-commands",
    "sublime-completions",
    "sublime-keymap",
    "sublime-macro",
    "sublime-menu",
    "sublime-mousemap",
    "sublime-project",
    "sublime-settings",
    "sublime-syntax",
    "sublime-theme",
    "sublime-workspace",
    "t",
    "tcl",
    "textile",
    "tld",
    "tml",
    "vb",
    "vbs",
    "xml",
    "xsd",
    "xsl",
    "xslt",
    "yaws",
    "zlogin",
    "zlogout",
    "zprofile",
    "zshenv",
    "zshrc",
];

fn detect_by_extension(ext: &str) -> Option<String> {
    // 1. Direct O(1) match for all ExtendedLanguage and common canonical extensions.
    let explicit = match ext {
        // ExtendedLanguage extensions
        "rs" => Some("rust"),
        "ts" | "mts" | "cts" => Some("typescript"),
        "tsx" => Some("tsx"),
        "jsx" | "mjs" | "cjs" => Some("jsx"),
        "kt" | "kts" => Some("kotlin"),
        "swift" => Some("swift"),
        "dart" => Some("dart"),
        "go" => Some("go"),
        "zig" => Some("zig"),
        "smali" => Some("smali"),
        "toml" => Some("toml"),
        "dockerfile" => Some("dockerfile"),
        "proto" => Some("protobuf"),
        "ps1" | "psm1" | "psd1" => Some("powershell"),
        "vue" => Some("vue"),
        "svelte" => Some("svelte"),
        "nix" => Some("nix"),
        "tf" | "tfvars" | "hcl" => Some("hcl"),
        "graphql" | "gql" => Some("graphql"),
        "scss" | "sass" => Some("scss"),
        "less" => Some("less"),
        "ini" | "cfg" | "conf" | "properties" | "env" | "editorconfig" => Some("ini"),
        "asm" | "s" | "nasm" => Some("assembly"),
        "cmake" => Some("cmake"),
        "gradle" => Some("gradle"),
        "jsonc" | "json5" => Some("jsonc"),

        // Fast native-routed & canonical common languages
        "c" | "h" => Some("c"),
        "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" | "inl" => Some("cpp"),
        "cs" | "csx" => Some("csharp"),
        "m" => Some("objective-c"),
        "mm" => Some("objective-cpp"),
        "java" => Some("java"),
        "js" => Some("javascript"),
        "py" | "pyi" | "pyw" => Some("python"),
        "rb" | "gemspec" => Some("ruby"),
        "php" | "phtml" => Some("php"),
        "pl" | "pm" => Some("perl"),
        "html" | "htm" | "xhtml" => Some("html"),
        "css" => Some("css"),
        "xml" | "xsd" | "xsl" | "xslt" | "svg" | "plist" | "csproj" | "axml" => Some("xml"),
        "json" | "arb" => Some("json"),
        "yaml" | "yml" => Some("yaml"),
        "md" | "markdown" | "mdx" => Some("markdown"),
        "sql" | "ddl" | "dml" | "psql" => Some("sql"),
        "sh" | "bash" | "zsh" | "ksh" => Some("bash"),
        "mk" | "mak" => Some("makefile"),
        "tex" | "sty" | "cls" => Some("latex"),
        "hs" | "lhs" => Some("haskell"),
        "scala" | "sc" => Some("scala"),
        "lua" => Some("lua"),
        "groovy" | "gvy" => Some("groovy"),
        "clj" | "cljs" | "cljc" | "edn" => Some("clojure"),
        "lisp" | "lsp" | "cl" | "el" | "scm" => Some("lisp"),
        "diff" | "patch" => Some("diff"),
        "bat" | "cmd" => Some("batch"),
        "r" => Some("r"),
        "erl" | "hrl" => Some("erlang"),
        "ml" | "mli" => Some("ocaml"),
        "d" => Some("d"),
        "pas" | "pp" => Some("pascal"),
        "rst" => Some("restructuredtext"),
        "dot" | "gv" => Some("graphviz-dot"),
        "txt" | "text" | "log" => Some("plain"),
        _ => None,
    };
    if let Some(id) = explicit {
        return Some(id.to_string());
    }

    // 2. Guard `syntax_set()` behind the static table so unknown extensions (.bin, .parquet, .png)
    // never trigger a cold `SyntaxSet::load_defaults_newlines()` initialization.
    if KNOWN_SYNTECT_FALLBACK_EXTS.binary_search(&ext).is_ok()
        && let Some(syn) = syntax_set().find_syntax_by_extension(ext)
    {
        return Some(canonical_syntect_id(&syn.name));
    }

    None
}

fn detect_by_first_line(first_line: &str) -> Option<&'static str> {
    let trimmed = first_line.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(shebang) = trimmed.strip_prefix("#!") {
        let lower = shebang.to_ascii_lowercase();
        if lower.contains("python") {
            return Some("python");
        }
        if lower.contains("bash")
            || lower.contains("zsh")
            || lower.contains("/sh")
            || lower.ends_with(" sh")
            || lower.contains("dash")
            || lower.contains("ksh")
        {
            return Some("bash");
        }
        if lower.contains("pwsh") || lower.contains("powershell") {
            return Some("powershell");
        }
        if lower.contains("ts-node") || lower.contains("tsx") || lower.contains("deno") {
            return Some("typescript");
        }
        if lower.contains("node") || lower.contains("bun") {
            return Some("javascript");
        }
        if lower.contains("ruby") {
            return Some("ruby");
        }
        if lower.contains("perl") {
            return Some("perl");
        }
        if lower.contains("php") {
            return Some("php");
        }
        if lower.contains("lua") {
            return Some("lua");
        }
        if lower.contains("rust-script") || lower.contains("cargo") {
            return Some("rust");
        }
        if lower.contains("awk") {
            return Some("bash");
        }
    }

    if trimmed.starts_with("<?xml") {
        return Some("xml");
    }
    if trimmed.starts_with("<?php") {
        return Some("php");
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("<!doctype html") || lower.starts_with("<html") {
        return Some("html");
    }
    if trimmed.starts_with("diff --git ") || trimmed.starts_with("--- a/") {
        return Some("diff");
    }
    if trimmed.starts_with(".class ") {
        return Some("smali");
    }
    if trimmed.starts_with("syntax = \"proto") || trimmed.starts_with("syntax = 'proto") {
        return Some("protobuf");
    }

    None
}

/// Highlight a slice of lines for `language_id`, preserving multi-line state across lines.
///
/// Always returns `out.len() == lines.len()`. Safe for empty slices, empty lines,
/// CJK/emoji Unicode text, and huge lines.
pub fn highlight_lines(language_id: &str, lines: &[&str]) -> Vec<Vec<SyntaxSpan>> {
    if lines.is_empty() {
        return Vec::new();
    }

    let resolved = resolve_language_id(language_id, lines.first().copied());
    if resolved == "plain" {
        return vec![Vec::new(); lines.len()];
    }

    if let Some(native_lang) = NativeLanguage::from_id(&resolved) {
        return highlight_native_lines(native_lang, lines);
    }

    if let Some(syntax) = find_syntect_syntax(&resolved) {
        return highlight_syntect_lines(syntax, lines);
    }

    vec![Vec::new(); lines.len()]
}

/// Highlight a full text string for `language_id`, splitting lines identically to `lc-diff`.
pub fn highlight_text(language_id: &str, text: &str) -> Vec<Vec<SyntaxSpan>> {
    let lines = split_lines_content(text);
    highlight_lines(language_id, &lines)
}

/// Auto-detect the language from `path` and the first line of `text`, returning
/// `(detected_language_id, per_line_spans)`.
pub fn highlight_document_for_path(
    path: Option<&str>,
    text: &str,
) -> (String, Vec<Vec<SyntaxSpan>>) {
    let lines = split_lines_content(text);
    let lang = detect_language(path, lines.first().copied());
    let spans = highlight_lines(&lang, &lines);
    (lang, spans)
}

fn resolve_language_id(raw: &str, first_line: Option<&str>) -> String {
    let trimmed = raw.trim().trim_start_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed == "auto" {
        return detect_language(None, first_line);
    }
    if trimmed == "plain" || trimmed == "plaintext" || trimmed == "text" || trimmed == "txt" {
        return "plain".into();
    }
    if let Some(ext) = ExtendedLanguage::from_id(&trimmed) {
        return ext.id().to_string();
    }
    if let Some(detected) = detect_by_extension(&trimmed) {
        return detected;
    }
    match trimmed.as_str() {
        "c++" => "cpp".into(),
        "c#" => "csharp".into(),
        "shell" | "sh" | "zsh" => "bash".into(),
        "js" => "javascript".into(),
        "py" => "python".into(),
        "rb" => "ruby".into(),
        "md" => "markdown".into(),
        "yml" => "yaml".into(),
        "objc" | "objectivec" => "objective-c".into(),
        "objcpp" | "objectivecpp" => "objective-cpp".into(),
        "make" => "makefile".into(),
        other => other.to_string(),
    }
}

fn find_syntect_syntax(id: &str) -> Option<&'static SyntaxReference> {
    let ss = syntax_set();
    let preferred_ext = match id {
        "c" => Some("c"),
        "cpp" => Some("cpp"),
        "csharp" => Some("cs"),
        "objective-c" => Some("m"),
        "objective-cpp" => Some("mm"),
        "java" => Some("java"),
        "javascript" => Some("js"),
        "python" => Some("py"),
        "ruby" => Some("rb"),
        "php" => Some("php"),
        "perl" => Some("pl"),
        "html" => Some("html"),
        "css" => Some("css"),
        "xml" => Some("xml"),
        "json" => Some("json"),
        "yaml" => Some("yaml"),
        "markdown" => Some("md"),
        "sql" => Some("sql"),
        "bash" => Some("sh"),
        "makefile" => Some("Makefile"),
        "latex" => Some("tex"),
        "haskell" => Some("hs"),
        "scala" => Some("scala"),
        "lua" => Some("lua"),
        "groovy" => Some("groovy"),
        "clojure" => Some("clj"),
        "lisp" => Some("lisp"),
        "diff" => Some("diff"),
        "regex" => Some("re"),
        "batch" => Some("bat"),
        "r" => Some("R"),
        "erlang" => Some("erl"),
        "ocaml" => Some("ml"),
        "d" => Some("d"),
        "pascal" => Some("pas"),
        "restructuredtext" => Some("rst"),
        "graphviz-dot" => Some("dot"),
        _ => None,
    };

    if let Some(ext) = preferred_ext
        && let Some(syn) = ss.find_syntax_by_extension(ext)
    {
        return Some(syn);
    }

    if let Some(syn) = ss.find_syntax_by_token(id) {
        return Some(syn);
    }

    ss.syntaxes()
        .iter()
        .find(|s| canonical_syntect_id(&s.name) == id)
}

// ============================================================================
// Layer 1: Syntect (Sublime TextMate Grammars -> Semantic SyntaxRole)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScopeClass {
    Neutral,
    Comment,
    String,
    MappingKey,
    EmbeddedBoundary,
    Role(SyntaxRole),
}

fn highlight_syntect_lines(syntax: &SyntaxReference, lines: &[&str]) -> Vec<Vec<SyntaxSpan>> {
    let ss = syntax_set();
    let mut parse_state = ParseState::new(syntax);
    let mut scope_stack = ScopeStack::new();
    let mut line_buf = String::with_capacity(256);
    let mut out = Vec::with_capacity(lines.len());

    TL_SCOPE_CACHE.with(|tl_cell| {
        let mut scope_cache = tl_cell.borrow_mut();

        for &line in lines {
            if line.is_empty() {
                // Still feed `\n` so state machines track blank lines properly.
                line_buf.clear();
                line_buf.push('\n');
                if let Ok(ops) = parse_state.parse_line(&line_buf, ss) {
                    for (_, op) in ops {
                        let _ = scope_stack.apply(&op);
                    }
                }
                out.push(Vec::new());
                continue;
            }

            let scan_len = floor_char_boundary(line, line.len().min(MAX_SYNTECT_LINE_BYTES));
            let scan_slice = &line[..scan_len];

            line_buf.clear();
            line_buf.push_str(scan_slice);
            line_buf.push('\n');

            let ops = match parse_state.parse_line(&line_buf, ss) {
                Ok(ops) => ops,
                Err(_) => {
                    out.push(Vec::new());
                    continue;
                }
            };

            let mut spans: Vec<SyntaxSpan> = Vec::new();
            let mut prev = 0usize;

            for (offset, op) in ops {
                let clamped = offset.min(scan_len);
                if clamped > prev && line.is_char_boundary(prev) && line.is_char_boundary(clamped) {
                    let role = classify_scope_stack(&scope_stack, &mut scope_cache);
                    if role != SyntaxRole::Plain {
                        push_merged_span(&mut spans, prev..clamped, role);
                    }
                }
                let _ = scope_stack.apply(&op);
                prev = clamped;
            }

            if prev < scan_len && line.is_char_boundary(prev) && line.is_char_boundary(scan_len) {
                let role = classify_scope_stack(&scope_stack, &mut scope_cache);
                if role != SyntaxRole::Plain {
                    push_merged_span(&mut spans, prev..scan_len, role);
                }
            }

            out.push(spans);
        }
    });

    out
}

#[inline]
fn lookup_scope_class(scope: Scope, local: &mut HashMap<Scope, ScopeClass>) -> ScopeClass {
    if let Some(&cls) = local.get(&scope) {
        return cls;
    }
    let global = global_scope_cache();
    if let Ok(read_guard) = global.read()
        && let Some(&cls) = read_guard.get(&scope)
    {
        local.insert(scope, cls);
        return cls;
    }
    let cls = classify_single_scope(&scope.build_string());
    if let Ok(mut write_guard) = global.write() {
        write_guard.insert(scope, cls);
    }
    local.insert(scope, cls);
    cls
}

fn classify_scope_stack(stack: &ScopeStack, cache: &mut HashMap<Scope, ScopeClass>) -> SyntaxRole {
    let scopes = stack.as_slice();
    if scopes.is_empty() {
        return SyntaxRole::Plain;
    }

    let mut last_string_idx: Option<usize> = None;
    let mut last_embedded_idx: Option<usize> = None;
    let mut has_mapping_key = false;

    for (idx, &scope) in scopes.iter().enumerate() {
        let cls = lookup_scope_class(scope, cache);
        match cls {
            ScopeClass::Comment => return SyntaxRole::Comment,
            ScopeClass::String => last_string_idx = Some(idx),
            ScopeClass::MappingKey => has_mapping_key = true,
            ScopeClass::EmbeddedBoundary => last_embedded_idx = Some(idx),
            ScopeClass::Neutral | ScopeClass::Role(_) => {}
        }
    }

    // Inside a string literal (and not inside an embedded `${...}` interpolation above it).
    if let Some(str_idx) = last_string_idx {
        let embedded_inside_string = last_embedded_idx.is_some_and(|e| e > str_idx);
        if !embedded_inside_string {
            // Check for escape sequences inside string (`\n`, `\u0041`)
            for &scope in &scopes[(str_idx + 1)..] {
                if let Some(&ScopeClass::Role(SyntaxRole::Constant)) = cache.get(&scope) {
                    return SyntaxRole::Constant;
                }
            }
            if has_mapping_key {
                return SyntaxRole::Attribute;
            }
            return SyntaxRole::String;
        }
    }

    let floor = last_embedded_idx.unwrap_or(0);
    for &scope in scopes[floor..].iter().rev() {
        if let Some(&cls) = cache.get(&scope) {
            match cls {
                ScopeClass::Role(role) => return role,
                ScopeClass::MappingKey => return SyntaxRole::Attribute,
                ScopeClass::Comment => return SyntaxRole::Comment,
                ScopeClass::String => return SyntaxRole::String,
                ScopeClass::Neutral | ScopeClass::EmbeddedBoundary => {}
            }
        }
    }

    if has_mapping_key {
        return SyntaxRole::Attribute;
    }

    SyntaxRole::Plain
}

fn classify_single_scope(scope: &str) -> ScopeClass {
    if scope == "comment" || scope.starts_with("comment.") {
        return ScopeClass::Comment;
    }
    if scope == "string" || scope.starts_with("string.") {
        return ScopeClass::String;
    }
    if scope.starts_with("meta.mapping.key")
        || scope.starts_with("meta.structure.dictionary.key")
        || scope.starts_with("support.type.property-name")
        || scope.starts_with("entity.name.tag.yaml")
        || scope.starts_with("meta.property-name")
    {
        return ScopeClass::MappingKey;
    }
    if scope.starts_with("meta.interpolation")
        || scope.starts_with("meta.embedded")
        || scope.starts_with("punctuation.section.interpolation")
    {
        return ScopeClass::EmbeddedBoundary;
    }

    if scope.starts_with("constant.numeric") {
        return ScopeClass::Role(SyntaxRole::Number);
    }
    if scope.starts_with("constant.character.escape")
        || scope.starts_with("constant.language")
        || scope.starts_with("constant.other")
        || scope.starts_with("constant.boolean")
        || scope.starts_with("support.constant")
        || scope == "constant"
    {
        return ScopeClass::Role(SyntaxRole::Constant);
    }
    if scope.starts_with("keyword.control.directive") || scope.starts_with("meta.preprocessor") {
        return ScopeClass::Role(SyntaxRole::Attribute);
    }
    if scope.starts_with("keyword.control") {
        return ScopeClass::Role(SyntaxRole::ControlFlow);
    }
    if scope.starts_with("keyword.operator") {
        return ScopeClass::Role(SyntaxRole::Operator);
    }
    if scope.starts_with("keyword") || scope.starts_with("storage") {
        return ScopeClass::Role(SyntaxRole::Keyword);
    }
    if scope.starts_with("entity.name.function")
        || scope.starts_with("entity.name.method")
        || scope.starts_with("support.function")
        || scope.starts_with("variable.function")
        || scope.starts_with("meta.function-call.generic")
    {
        return ScopeClass::Role(SyntaxRole::Function);
    }
    if scope.starts_with("entity.other.attribute-name")
        || scope.starts_with("meta.annotation")
        || scope.starts_with("storage.type.annotation")
        || scope.starts_with("meta.macro")
        || scope.starts_with("support.macro")
        || scope.starts_with("entity.name.constant.preprocessor")
    {
        return ScopeClass::Role(SyntaxRole::Attribute);
    }
    if scope.starts_with("entity.name.type")
        || scope.starts_with("entity.name.class")
        || scope.starts_with("entity.name.struct")
        || scope.starts_with("entity.name.enum")
        || scope.starts_with("entity.name.interface")
        || scope.starts_with("entity.name.trait")
        || scope.starts_with("entity.other.inherited-class")
        || scope.starts_with("support.type")
        || scope.starts_with("support.class")
        || scope.starts_with("entity.name.tag")
        || scope.starts_with("entity.name.section")
    {
        return ScopeClass::Role(SyntaxRole::TypeName);
    }
    if scope.starts_with("markup.heading") {
        return ScopeClass::Role(SyntaxRole::Keyword);
    }
    if scope.starts_with("markup.raw")
        || scope.starts_with("markup.inline.raw")
        || scope.starts_with("markup.fenced_code")
        || scope.starts_with("markup.inserted")
    {
        return ScopeClass::Role(SyntaxRole::String);
    }
    if scope.starts_with("markup.deleted") {
        return ScopeClass::Role(SyntaxRole::ControlFlow);
    }
    if scope.starts_with("markup.changed") {
        return ScopeClass::Role(SyntaxRole::Number);
    }
    if scope.starts_with("markup.bold") {
        return ScopeClass::Role(SyntaxRole::Constant);
    }
    if scope.starts_with("markup.italic") {
        return ScopeClass::Role(SyntaxRole::Attribute);
    }
    if scope.starts_with("markup.quote") {
        return ScopeClass::Role(SyntaxRole::Comment);
    }
    if scope.starts_with("markup.underline.link") || scope.starts_with("markup.link") {
        return ScopeClass::Role(SyntaxRole::Function);
    }
    if scope.starts_with("variable.language") {
        return ScopeClass::Role(SyntaxRole::Keyword);
    }
    if scope.starts_with("variable") {
        return ScopeClass::Role(SyntaxRole::Variable);
    }
    if scope.starts_with("punctuation") {
        return ScopeClass::Role(SyntaxRole::Punctuation);
    }

    ScopeClass::Neutral
}

// ============================================================================
// Layer 2: Stateful Extended Universal Lexer (26 Modern / Mobile / Forensic Languages)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Default)]
enum LexerState {
    #[default]
    Normal,
    BlockComment {
        depth: u16,
        nested: bool,
    },
    HtmlComment,
    PowerShellComment,
    CMakeComment,
    TripleString {
        quote: u8,
        escape: bool,
    },
    BacktickString {
        escape: bool,
    },
    RustRawString {
        hashes: usize,
    },
    NixIndentedString,
    PowerShellHereString {
        quote: u8,
    },
}

/// Internal dispatch enum covering all 26 [`ExtendedLanguage`]s plus high-frequency
/// mainstream languages routed through the fast native lexer (`.js`, `.json`, `.py`,
/// `.c`, `.h`, `.cpp`, `.hpp`, `.java`, `.sql`) so 100k-line files highlight in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NativeLanguage {
    Rust,
    TypeScript,
    Tsx,
    Jsx,
    JavaScript,
    Json,
    Jsonc,
    Python,
    C,
    Cpp,
    Java,
    Sql,
    Kotlin,
    Swift,
    Dart,
    Go,
    Zig,
    Smali,
    Toml,
    Dockerfile,
    Protobuf,
    PowerShell,
    Vue,
    Svelte,
    Nix,
    Hcl,
    GraphQl,
    Scss,
    Less,
    Ini,
    Assembly,
    CMake,
    Gradle,
}

impl NativeLanguage {
    #[cfg(test)]
    const ALL_CODE_SPECS: [Self; 24] = [
        Self::Rust,
        Self::TypeScript,
        Self::Tsx,
        Self::Jsx,
        Self::JavaScript,
        Self::Python,
        Self::C,
        Self::Cpp,
        Self::Java,
        Self::Kotlin,
        Self::Swift,
        Self::Dart,
        Self::Go,
        Self::Zig,
        Self::Protobuf,
        Self::Vue,
        Self::Svelte,
        Self::Nix,
        Self::Hcl,
        Self::GraphQl,
        Self::Scss,
        Self::Less,
        Self::Gradle,
        Self::Jsonc,
    ];

    fn from_id(id: &str) -> Option<Self> {
        match id {
            "rust" => Some(Self::Rust),
            "typescript" => Some(Self::TypeScript),
            "tsx" => Some(Self::Tsx),
            "jsx" => Some(Self::Jsx),
            "javascript" => Some(Self::JavaScript),
            "json" => Some(Self::Json),
            "jsonc" => Some(Self::Jsonc),
            "python" => Some(Self::Python),
            "c" => Some(Self::C),
            "cpp" => Some(Self::Cpp),
            "java" => Some(Self::Java),
            "sql" => Some(Self::Sql),
            "kotlin" => Some(Self::Kotlin),
            "swift" => Some(Self::Swift),
            "dart" => Some(Self::Dart),
            "go" => Some(Self::Go),
            "zig" => Some(Self::Zig),
            "smali" => Some(Self::Smali),
            "toml" => Some(Self::Toml),
            "dockerfile" => Some(Self::Dockerfile),
            "protobuf" => Some(Self::Protobuf),
            "powershell" => Some(Self::PowerShell),
            "vue" => Some(Self::Vue),
            "svelte" => Some(Self::Svelte),
            "nix" => Some(Self::Nix),
            "hcl" => Some(Self::Hcl),
            "graphql" => Some(Self::GraphQl),
            "scss" => Some(Self::Scss),
            "less" => Some(Self::Less),
            "ini" => Some(Self::Ini),
            "assembly" => Some(Self::Assembly),
            "cmake" => Some(Self::CMake),
            "gradle" => Some(Self::Gradle),
            _ => None,
        }
    }
}

fn highlight_native_lines(lang: NativeLanguage, lines: &[&str]) -> Vec<Vec<SyntaxSpan>> {
    let mut state = LexerState::Normal;
    let mut out = Vec::with_capacity(lines.len());

    for &line in lines {
        if line.is_empty() {
            out.push(Vec::new());
            continue;
        }
        let scan_len = floor_char_boundary(line, line.len().min(MAX_EXTENDED_LINE_BYTES));
        let slice = &line[..scan_len];
        let spans = match lang {
            NativeLanguage::Smali => lex_smali_line(slice),
            NativeLanguage::Toml => lex_toml_line(slice, &mut state),
            NativeLanguage::Ini => lex_ini_line(slice),
            NativeLanguage::Dockerfile => lex_dockerfile_line(slice),
            NativeLanguage::CMake => lex_cmake_line(slice, &mut state),
            NativeLanguage::Assembly => lex_assembly_line(slice, &mut state),
            NativeLanguage::PowerShell => lex_powershell_line(slice, &mut state),
            NativeLanguage::Json => lex_json_line(slice, &mut state, false),
            NativeLanguage::Jsonc => lex_json_line(slice, &mut state, true),
            NativeLanguage::Sql => lex_sql_line(slice, &mut state),
            _ => lex_code_line(lang, slice, &mut state),
        };
        out.push(spans);
    }

    out
}

/// Shared multi-line state continuation handler. Returns the byte index where `Normal` state
/// resumes (or `line.len()` if the entire line remained inside the multi-line construct).
fn continue_multiline_state(
    line: &str,
    state: &mut LexerState,
    spans: &mut Vec<SyntaxSpan>,
) -> usize {
    let bytes = line.as_bytes();
    let len = bytes.len();

    match state.clone() {
        LexerState::Normal => 0,
        LexerState::BlockComment { mut depth, nested } => {
            let mut i = 0usize;
            while i < len {
                if nested && i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth = depth.saturating_add(1);
                    i += 2;
                } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth = depth.saturating_sub(1);
                    i += 2;
                    if depth == 0 {
                        push_safe_span(spans, line, 0..i, SyntaxRole::Comment);
                        *state = LexerState::Normal;
                        return i;
                    }
                } else {
                    i += char_len_at(line, i);
                }
            }
            push_safe_span(spans, line, 0..len, SyntaxRole::Comment);
            *state = LexerState::BlockComment { depth, nested };
            len
        }
        LexerState::HtmlComment => {
            if let Some(pos) = line.find("-->") {
                let end = pos + 3;
                push_safe_span(spans, line, 0..end, SyntaxRole::Comment);
                *state = LexerState::Normal;
                end
            } else {
                push_safe_span(spans, line, 0..len, SyntaxRole::Comment);
                len
            }
        }
        LexerState::PowerShellComment => {
            if let Some(pos) = line.find("#>") {
                let end = pos + 2;
                push_safe_span(spans, line, 0..end, SyntaxRole::Comment);
                *state = LexerState::Normal;
                end
            } else {
                push_safe_span(spans, line, 0..len, SyntaxRole::Comment);
                len
            }
        }
        LexerState::CMakeComment => {
            if let Some(pos) = line.find("]]") {
                let end = pos + 2;
                push_safe_span(spans, line, 0..end, SyntaxRole::Comment);
                *state = LexerState::Normal;
                end
            } else {
                push_safe_span(spans, line, 0..len, SyntaxRole::Comment);
                len
            }
        }
        LexerState::TripleString { quote, escape } => {
            let mut i = 0usize;
            while i < len {
                if escape && bytes[i] == b'\\' && i + 1 < len {
                    i += 1;
                    i += char_len_at(line, i);
                    continue;
                }
                if i + 2 < len
                    && bytes[i] == quote
                    && bytes[i + 1] == quote
                    && bytes[i + 2] == quote
                {
                    let end = i + 3;
                    push_safe_span(spans, line, 0..end, SyntaxRole::String);
                    *state = LexerState::Normal;
                    return end;
                }
                i += char_len_at(line, i);
            }
            push_safe_span(spans, line, 0..len, SyntaxRole::String);
            len
        }
        LexerState::BacktickString { escape } => {
            let mut i = 0usize;
            while i < len {
                if escape && bytes[i] == b'\\' && i + 1 < len {
                    i += 1;
                    i += char_len_at(line, i);
                    continue;
                }
                if bytes[i] == b'`' {
                    let end = i + 1;
                    push_safe_span(spans, line, 0..end, SyntaxRole::String);
                    *state = LexerState::Normal;
                    return end;
                }
                i += char_len_at(line, i);
            }
            push_safe_span(spans, line, 0..len, SyntaxRole::String);
            len
        }
        LexerState::RustRawString { hashes } => {
            if let Some(end) = find_rust_raw_string_end(bytes, 0, hashes) {
                push_safe_span(spans, line, 0..end, SyntaxRole::String);
                *state = LexerState::Normal;
                end
            } else {
                push_safe_span(spans, line, 0..len, SyntaxRole::String);
                len
            }
        }
        LexerState::NixIndentedString => {
            let mut i = 0usize;
            while i < len {
                if i + 2 < len && bytes[i] == b'\'' && bytes[i + 1] == b'\'' && bytes[i + 2] == b'\'' {
                    // Escaped `'''` inside Nix `''...''`
                    i += 3;
                    continue;
                }
                if i + 1 < len && bytes[i] == b'\'' && bytes[i + 1] == b'\'' {
                    let end = i + 2;
                    push_safe_span(spans, line, 0..end, SyntaxRole::String);
                    *state = LexerState::Normal;
                    return end;
                }
                i += char_len_at(line, i);
            }
            push_safe_span(spans, line, 0..len, SyntaxRole::String);
            len
        }
        LexerState::PowerShellHereString { quote } => {
            // PowerShell here-strings end with `"@` or `'@` at the start of a line.
            if bytes.len() >= 2 && bytes[0] == quote && bytes[1] == b'@' {
                push_safe_span(spans, line, 0..2, SyntaxRole::String);
                *state = LexerState::Normal;
                2
            } else {
                push_safe_span(spans, line, 0..len, SyntaxRole::String);
                len
            }
        }
    }
}

/// Language feature profile driving the unified fast code lexer.
///
/// INVARIANT: `keywords`, `control_flow`, `types`, and `constants` MUST be strictly sorted
/// in ascending ASCII lexicographical order for `slice::binary_search`.
struct LangSpec {
    slash_comments: bool,
    block_comments: bool,
    nested_block_comments: bool,
    hash_comments: bool,
    html_comments: bool,
    triple_double_strings: bool,
    triple_single_strings: bool,
    backtick_strings: bool,
    backtick_escape: bool,
    single_quote_strings: bool,
    at_attributes: bool,
    dollar_variables: bool,
    jsx_or_html_tags: bool,
    pascal_case_types: bool,
    all_caps_constants: bool,
    keywords: &'static [&'static str],
    control_flow: &'static [&'static str],
    types: &'static [&'static str],
    constants: &'static [&'static str],
}

fn lang_spec(lang: NativeLanguage) -> LangSpec {
    match lang {
        NativeLanguage::Rust => LangSpec {
            slash_comments: true,
            block_comments: true,
            nested_block_comments: true,
            hash_comments: false,
            html_comments: false,
            triple_double_strings: false,
            triple_single_strings: false,
            backtick_strings: false,
            backtick_escape: false,
            single_quote_strings: false,
            at_attributes: false,
            dollar_variables: false,
            jsx_or_html_tags: false,
            pascal_case_types: true,
            all_caps_constants: true,
            keywords: &[
                "as", "async", "const", "crate", "dyn", "enum", "extern", "fn", "impl", "in",
                "let", "macro_rules", "mod", "move", "mut", "pub", "raw", "ref", "self", "static",
                "struct", "super", "trait", "type", "union", "unsafe", "use", "where",
            ],
            control_flow: &[
                "await", "break", "continue", "else", "for", "if", "loop", "match", "return",
                "try", "while", "yield",
            ],
            types: &[
                "Self", "bool", "char", "f32", "f64", "i128", "i16", "i32", "i64", "i8", "isize",
                "str", "u128", "u16", "u32", "u64", "u8", "usize",
            ],
            constants: &["Err", "None", "Ok", "Some", "false", "true"],
        },
        NativeLanguage::TypeScript
        | NativeLanguage::Tsx
        | NativeLanguage::Jsx
        | NativeLanguage::JavaScript => LangSpec {
            slash_comments: true,
            block_comments: true,
            nested_block_comments: false,
            hash_comments: false,
            html_comments: false,
            triple_double_strings: false,
            triple_single_strings: false,
            backtick_strings: true,
            backtick_escape: true,
            single_quote_strings: true,
            at_attributes: true,
            dollar_variables: false,
            jsx_or_html_tags: matches!(lang, NativeLanguage::Tsx | NativeLanguage::Jsx),
            pascal_case_types: true,
            all_caps_constants: true,
            keywords: &[
                "abstract", "as", "async", "class", "const", "constructor", "debugger", "declare",
                "delete", "enum", "extends", "function", "get", "implements", "in", "infer",
                "instanceof", "interface", "is", "keyof", "let", "module", "namespace", "new",
                "of", "override", "private", "protected", "public", "readonly", "satisfies", "set",
                "static", "super", "this", "type", "typeof", "var", "void",
            ],
            control_flow: &[
                "await", "break", "case", "catch", "continue", "default", "do", "else", "export",
                "finally", "for", "from", "if", "import", "return", "switch", "throw", "try",
                "while", "with", "yield",
            ],
            types: &[
                "Array", "BigInt", "Date", "Error", "Map", "Object", "Promise", "Record", "RegExp",
                "Set", "Symbol", "any", "bigint", "boolean", "never", "number", "object", "string",
                "symbol", "unknown",
            ],
            constants: &["Infinity", "NaN", "false", "null", "true", "undefined"],
        },
        NativeLanguage::Python => LangSpec {
            slash_comments: false,
            block_comments: false,
            nested_block_comments: false,
            hash_comments: true,
            html_comments: false,
            triple_double_strings: true,
            triple_single_strings: true,
            backtick_strings: false,
            backtick_escape: false,
            single_quote_strings: true,
            at_attributes: true,
            dollar_variables: false,
            jsx_or_html_tags: false,
            pascal_case_types: true,
            all_caps_constants: true,
            keywords: &[
                "and", "as", "assert", "async", "class", "cls", "def", "del", "from", "global",
                "import", "in", "is", "lambda", "nonlocal", "not", "or", "pass", "self", "with",
            ],
            control_flow: &[
                "await", "break", "case", "continue", "elif", "else", "except", "finally", "for",
                "if", "match", "raise", "return", "try", "while", "yield",
            ],
            types: &[
                "Any", "Callable", "Dict", "Exception", "List", "Mapping", "Optional", "Sequence",
                "Set", "Tuple", "Union", "bool", "bytearray", "bytes", "complex", "dict", "float",
                "frozenset", "int", "list", "object", "set", "str", "tuple", "type",
            ],
            constants: &["Ellipsis", "False", "None", "NotImplemented", "True"],
        },
        NativeLanguage::C => LangSpec {
            slash_comments: true,
            block_comments: true,
            nested_block_comments: false,
            hash_comments: false,
            html_comments: false,
            triple_double_strings: false,
            triple_single_strings: false,
            backtick_strings: false,
            backtick_escape: false,
            single_quote_strings: true,
            at_attributes: false,
            dollar_variables: false,
            jsx_or_html_tags: false,
            pascal_case_types: true,
            all_caps_constants: true,
            keywords: &[
                "_Alignas", "_Alignof", "_Atomic", "_Generic", "_Noreturn", "_Static_assert",
                "_Thread_local", "auto", "const", "enum", "extern", "inline", "register",
                "restrict", "signed", "sizeof", "static", "struct", "typedef", "union", "unsigned",
                "volatile",
            ],
            control_flow: &[
                "break", "case", "continue", "default", "do", "else", "for", "goto", "if",
                "return", "switch", "while",
            ],
            types: &[
                "FILE", "_Bool", "bool", "char", "double", "float", "int", "int16_t", "int32_t",
                "int64_t", "int8_t", "intptr_t", "long", "ptrdiff_t", "short", "size_t", "ssize_t",
                "uint16_t", "uint32_t", "uint64_t", "uint8_t", "uintptr_t", "void", "wchar_t",
            ],
            constants: &["EOF", "NULL", "false", "true"],
        },
        NativeLanguage::Cpp => LangSpec {
            slash_comments: true,
            block_comments: true,
            nested_block_comments: false,
            hash_comments: false,
            html_comments: false,
            triple_double_strings: false,
            triple_single_strings: false,
            backtick_strings: false,
            backtick_escape: false,
            single_quote_strings: true,
            at_attributes: false,
            dollar_variables: false,
            jsx_or_html_tags: false,
            pascal_case_types: true,
            all_caps_constants: true,
            keywords: &[
                "alignas", "alignof", "and", "asm", "auto", "class", "concept", "const",
                "const_cast", "consteval", "constexpr", "constinit", "decltype", "delete",
                "dynamic_cast", "enum", "explicit", "export", "extern", "final", "friend",
                "inline", "mutable", "namespace", "new", "noexcept", "not", "operator", "or",
                "override", "private", "protected", "public", "register", "reinterpret_cast",
                "requires", "signed", "sizeof", "static", "static_assert", "static_cast", "struct",
                "template", "this", "thread_local", "typedef", "typeid", "typename", "union",
                "unsigned", "using", "virtual", "volatile",
            ],
            control_flow: &[
                "break", "case", "catch", "co_await", "co_return", "co_yield", "continue",
                "default", "do", "else", "for", "goto", "if", "return", "switch", "throw", "try",
                "while",
            ],
            types: &[
                "FILE", "bool", "char", "char16_t", "char32_t", "char8_t", "double", "float",
                "int", "int16_t", "int32_t", "int64_t", "int8_t", "intptr_t", "long", "map",
                "optional", "ptrdiff_t", "set", "shared_ptr", "short", "size_t", "span", "ssize_t",
                "string", "string_view", "uint16_t", "uint32_t", "uint64_t", "uint8_t",
                "uintptr_t", "unique_ptr", "unordered_map", "variant", "vector", "void", "wchar_t",
            ],
            constants: &["EOF", "NULL", "false", "nullptr", "true"],
        },
        NativeLanguage::Java => LangSpec {
            slash_comments: true,
            block_comments: true,
            nested_block_comments: false,
            hash_comments: false,
            html_comments: false,
            triple_double_strings: true,
            triple_single_strings: false,
            backtick_strings: false,
            backtick_escape: false,
            single_quote_strings: true,
            at_attributes: true,
            dollar_variables: false,
            jsx_or_html_tags: false,
            pascal_case_types: true,
            all_caps_constants: true,
            keywords: &[
                "abstract", "assert", "class", "const", "enum", "extends", "final", "implements",
                "import", "instanceof", "interface", "native", "new", "package", "permits",
                "private", "protected", "public", "record", "sealed", "static", "strictfp",
                "super", "synchronized", "this", "throws", "transient", "var", "void", "volatile",
            ],
            control_flow: &[
                "break", "case", "catch", "continue", "default", "do", "else", "finally", "for",
                "if", "return", "switch", "throw", "try", "while", "yield",
            ],
            types: &[
                "Boolean", "Byte", "Character", "Double", "Exception", "Float", "Integer", "List",
                "Long", "Map", "Object", "Optional", "RuntimeException", "Set", "Short", "Stream",
                "String", "boolean", "byte", "char", "double", "float", "int", "long", "short",
            ],
            constants: &["false", "null", "true"],
        },
        NativeLanguage::Kotlin => LangSpec {
            slash_comments: true,
            block_comments: true,
            nested_block_comments: true,
            hash_comments: false,
            html_comments: false,
            triple_double_strings: true,
            triple_single_strings: false,
            backtick_strings: false,
            backtick_escape: false,
            single_quote_strings: true,
            at_attributes: true,
            dollar_variables: false,
            jsx_or_html_tags: false,
            pascal_case_types: true,
            all_caps_constants: true,
            keywords: &[
                "abstract", "actual", "annotation", "as", "by", "class", "companion", "const",
                "constructor", "crossinline", "data", "enum", "expect", "external", "final", "fun",
                "get", "import", "in", "infix", "init", "inline", "inner", "interface", "internal",
                "is", "lateinit", "noinline", "object", "open", "operator", "out", "override",
                "package", "private", "protected", "public", "reified", "sealed", "set", "super",
                "suspend", "tailrec", "this", "typealias", "val", "value", "var", "vararg",
                "where",
            ],
            control_flow: &[
                "break", "catch", "continue", "do", "else", "finally", "for", "if", "return",
                "throw", "try", "when", "while",
            ],
            types: &[
                "Any", "Array", "Boolean", "Byte", "Char", "Double", "Float", "Int", "List",
                "Long", "Map", "Nothing", "Set", "Short", "String", "Unit",
            ],
            constants: &["false", "null", "true"],
        },
        NativeLanguage::Swift => LangSpec {
            slash_comments: true,
            block_comments: true,
            nested_block_comments: true,
            hash_comments: false,
            html_comments: false,
            triple_double_strings: true,
            triple_single_strings: false,
            backtick_strings: false,
            backtick_escape: false,
            single_quote_strings: false,
            at_attributes: true,
            dollar_variables: false,
            jsx_or_html_tags: false,
            pascal_case_types: true,
            all_caps_constants: true,
            keywords: &[
                "actor", "any", "as", "associatedtype", "async", "class", "convenience", "deinit",
                "dynamic", "enum", "extension", "fileprivate", "final", "func", "get", "import",
                "in", "indirect", "infix", "init", "inout", "internal", "is", "lazy", "let",
                "mutating", "nonisolated", "nonmutating", "open", "operator", "optional",
                "override", "postfix", "prefix", "private", "protocol", "public", "required",
                "rethrows", "self", "set", "some", "static", "struct", "subscript", "super",
                "throws", "typealias", "unowned", "var", "weak", "where",
            ],
            control_flow: &[
                "await", "break", "case", "catch", "continue", "default", "defer", "do", "else",
                "fallthrough", "for", "guard", "if", "repeat", "return", "switch", "throw", "try",
                "while",
            ],
            types: &[
                "Any", "AnyObject", "Array", "Bool", "Character", "Dictionary", "Double", "Float",
                "Int", "Int32", "Int64", "Optional", "Result", "Self", "Set", "String", "UInt",
                "Void",
            ],
            constants: &["false", "nil", "true"],
        },
        NativeLanguage::Dart => LangSpec {
            slash_comments: true,
            block_comments: true,
            nested_block_comments: false,
            hash_comments: false,
            html_comments: false,
            triple_double_strings: true,
            triple_single_strings: true,
            backtick_strings: false,
            backtick_escape: false,
            single_quote_strings: true,
            at_attributes: true,
            dollar_variables: false,
            jsx_or_html_tags: false,
            pascal_case_types: true,
            all_caps_constants: true,
            keywords: &[
                "abstract", "as", "async", "base", "class", "const", "covariant", "deferred",
                "enum", "export", "extends", "extension", "external", "factory", "final", "get",
                "hide", "implements", "import", "in", "interface", "is", "late", "library",
                "mixin", "new", "on", "operator", "part", "required", "sealed", "set", "show",
                "static", "super", "sync", "this", "typedef", "var", "with",
            ],
            control_flow: &[
                "assert", "await", "break", "case", "catch", "continue", "default", "do", "else",
                "finally", "for", "if", "rethrow", "return", "switch", "throw", "try", "when",
                "while", "yield",
            ],
            types: &[
                "Future", "List", "Map", "Object", "Set", "Stream", "String", "bool", "double",
                "dynamic", "int", "num", "void",
            ],
            constants: &["false", "null", "true"],
        },
        NativeLanguage::Go => LangSpec {
            slash_comments: true,
            block_comments: true,
            nested_block_comments: false,
            hash_comments: false,
            html_comments: false,
            triple_double_strings: false,
            triple_single_strings: false,
            backtick_strings: true,
            backtick_escape: false,
            single_quote_strings: true,
            at_attributes: false,
            dollar_variables: false,
            jsx_or_html_tags: false,
            pascal_case_types: true,
            all_caps_constants: true,
            keywords: &[
                "chan", "const", "func", "import", "interface", "map", "package", "struct", "type",
                "var",
            ],
            control_flow: &[
                "break", "case", "continue", "default", "defer", "else", "fallthrough", "for",
                "go", "goto", "if", "range", "return", "select", "switch",
            ],
            types: &[
                "any", "bool", "byte", "comparable", "complex128", "complex64", "error", "float32",
                "float64", "int", "int16", "int32", "int64", "int8", "rune", "string", "uint",
                "uint16", "uint32", "uint64", "uint8", "uintptr",
            ],
            constants: &["false", "iota", "nil", "true"],
        },
        NativeLanguage::Zig => LangSpec {
            slash_comments: true,
            block_comments: false,
            nested_block_comments: false,
            hash_comments: false,
            html_comments: false,
            triple_double_strings: false,
            triple_single_strings: false,
            backtick_strings: false,
            backtick_escape: false,
            single_quote_strings: true,
            at_attributes: true,
            dollar_variables: false,
            jsx_or_html_tags: false,
            pascal_case_types: true,
            all_caps_constants: true,
            keywords: &[
                "addrspace", "align", "allowzero", "and", "asm", "callconv", "comptime", "const",
                "enum", "error", "export", "extern", "fn", "inline", "linksection", "noalias",
                "noinline", "nosuspend", "opaque", "or", "packed", "pub", "struct", "test",
                "threadlocal", "union", "usingnamespace", "var", "volatile",
            ],
            control_flow: &[
                "async", "await", "break", "catch", "continue", "defer", "else", "errdefer", "for",
                "if", "orelse", "resume", "return", "suspend", "switch", "try", "unreachable",
                "while",
            ],
            types: &[
                "anyerror", "anyframe", "anyopaque", "anytype", "bool", "c_int", "c_uint",
                "comptime_float", "comptime_int", "f128", "f16", "f32", "f64", "i128", "i16",
                "i32", "i64", "i8", "isize", "noreturn", "type", "u128", "u16", "u32", "u64",
                "u8", "usize", "void",
            ],
            constants: &["false", "null", "true", "undefined"],
        },
        NativeLanguage::Protobuf => LangSpec {
            slash_comments: true,
            block_comments: true,
            nested_block_comments: false,
            hash_comments: false,
            html_comments: false,
            triple_double_strings: false,
            triple_single_strings: false,
            backtick_strings: false,
            backtick_escape: false,
            single_quote_strings: true,
            at_attributes: false,
            dollar_variables: false,
            jsx_or_html_tags: false,
            pascal_case_types: true,
            all_caps_constants: true,
            keywords: &[
                "edition", "enum", "extend", "extensions", "group", "import", "map", "message",
                "oneof", "option", "optional", "package", "public", "repeated", "required",
                "reserved", "rpc", "service", "stream", "syntax", "weak",
            ],
            control_flow: &["returns", "to"],
            types: &[
                "bool", "bytes", "double", "fixed32", "fixed64", "float", "int32", "int64",
                "sfixed32", "sfixed64", "sint32", "sint64", "string", "uint32", "uint64",
            ],
            constants: &["false", "max", "true"],
        },
        NativeLanguage::Vue | NativeLanguage::Svelte => LangSpec {
            slash_comments: true,
            block_comments: true,
            nested_block_comments: false,
            hash_comments: false,
            html_comments: true,
            triple_double_strings: false,
            triple_single_strings: false,
            backtick_strings: true,
            backtick_escape: true,
            single_quote_strings: true,
            at_attributes: true,
            dollar_variables: true,
            jsx_or_html_tags: true,
            pascal_case_types: true,
            all_caps_constants: false,
            keywords: &[
                "async", "class", "const", "enum", "extends", "function", "interface", "let",
                "new", "readonly", "script", "setup", "style", "template", "this", "type", "var",
            ],
            control_flow: &[
                "await", "break", "case", "catch", "continue", "default", "each", "else", "export",
                "for", "from", "if", "import", "return", "switch", "then", "throw", "try", "while",
            ],
            types: &["any", "boolean", "number", "object", "string", "void"],
            constants: &["false", "null", "true", "undefined"],
        },
        NativeLanguage::Nix => LangSpec {
            slash_comments: false,
            block_comments: true,
            nested_block_comments: false,
            hash_comments: true,
            html_comments: false,
            triple_double_strings: false,
            triple_single_strings: false,
            backtick_strings: false,
            backtick_escape: false,
            single_quote_strings: false,
            at_attributes: false,
            dollar_variables: false,
            jsx_or_html_tags: false,
            pascal_case_types: false,
            all_caps_constants: false,
            keywords: &["builtins", "in", "inherit", "let", "or", "rec", "with"],
            control_flow: &["abort", "assert", "else", "if", "import", "then", "throw"],
            types: &["derivation", "pkgs", "stdenv"],
            constants: &["false", "null", "true"],
        },
        NativeLanguage::Hcl => LangSpec {
            slash_comments: true,
            block_comments: true,
            nested_block_comments: false,
            hash_comments: true,
            html_comments: false,
            triple_double_strings: false,
            triple_single_strings: false,
            backtick_strings: false,
            backtick_escape: false,
            single_quote_strings: false,
            at_attributes: false,
            dollar_variables: false,
            jsx_or_html_tags: false,
            pascal_case_types: false,
            all_caps_constants: true,
            keywords: &[
                "backend", "content", "data", "dynamic", "lifecycle", "locals", "module", "output",
                "provider", "required_providers", "resource", "terraform", "variable",
            ],
            control_flow: &["count", "for", "for_each", "if", "in"],
            types: &["any", "bool", "list", "map", "number", "object", "set", "string", "tuple"],
            constants: &["false", "null", "true"],
        },
        NativeLanguage::GraphQl => LangSpec {
            slash_comments: false,
            block_comments: false,
            nested_block_comments: false,
            hash_comments: true,
            html_comments: false,
            triple_double_strings: true,
            triple_single_strings: false,
            backtick_strings: false,
            backtick_escape: false,
            single_quote_strings: false,
            at_attributes: true,
            dollar_variables: true,
            jsx_or_html_tags: false,
            pascal_case_types: true,
            all_caps_constants: true,
            keywords: &[
                "directive", "enum", "extend", "fragment", "implements", "input", "interface",
                "mutation", "query", "repeatable", "scalar", "schema", "subscription", "type",
                "union",
            ],
            control_flow: &["on"],
            types: &["Boolean", "Float", "ID", "Int", "String"],
            constants: &["false", "null", "true"],
        },
        NativeLanguage::Scss | NativeLanguage::Less => LangSpec {
            slash_comments: true,
            block_comments: true,
            nested_block_comments: false,
            hash_comments: false,
            html_comments: false,
            triple_double_strings: false,
            triple_single_strings: false,
            backtick_strings: false,
            backtick_escape: false,
            single_quote_strings: true,
            at_attributes: true,
            dollar_variables: true,
            jsx_or_html_tags: false,
            pascal_case_types: false,
            all_caps_constants: false,
            keywords: &[
                "and", "from", "in", "not", "only", "or", "through", "to", "using", "with",
            ],
            control_flow: &["each", "else", "for", "if", "return", "while"],
            types: &[
                "absolute", "auto", "block", "fixed", "flex", "grid", "inherit", "initial",
                "inline", "none", "relative", "sticky",
            ],
            constants: &["false", "important", "null", "transparent", "true"],
        },
        NativeLanguage::Gradle => LangSpec {
            slash_comments: true,
            block_comments: true,
            nested_block_comments: false,
            hash_comments: false,
            html_comments: false,
            triple_double_strings: true,
            triple_single_strings: true,
            backtick_strings: false,
            backtick_escape: false,
            single_quote_strings: true,
            at_attributes: true,
            dollar_variables: true,
            jsx_or_html_tags: false,
            pascal_case_types: true,
            all_caps_constants: true,
            keywords: &[
                "allprojects", "android", "api", "apply", "buildTypes", "buildscript", "class",
                "classpath", "compileOnly", "def", "defaultConfig", "dependencies", "ext", "final",
                "id", "implementation", "import", "package", "plugins", "repositories",
                "runtimeOnly", "static", "subprojects", "task", "tasks", "testImplementation",
                "val", "var", "version",
            ],
            control_flow: &[
                "break", "case", "catch", "continue", "default", "else", "finally", "for", "if",
                "in", "return", "switch", "throw", "try", "while",
            ],
            types: &["Boolean", "Int", "List", "Map", "String", "boolean", "int", "void"],
            constants: &["false", "null", "true"],
        },
        // Fallback default (never reached because dedicated lexers handle the remaining variants)
        _ => LangSpec {
            slash_comments: true,
            block_comments: true,
            nested_block_comments: false,
            hash_comments: true,
            html_comments: false,
            triple_double_strings: false,
            triple_single_strings: false,
            backtick_strings: false,
            backtick_escape: false,
            single_quote_strings: true,
            at_attributes: false,
            dollar_variables: false,
            jsx_or_html_tags: false,
            pascal_case_types: false,
            all_caps_constants: false,
            keywords: &[],
            control_flow: &[],
            types: &[],
            constants: &["false", "null", "true"],
        },
    }
}

fn lex_code_line(lang: NativeLanguage, line: &str, state: &mut LexerState) -> Vec<SyntaxSpan> {
    let spec = lang_spec(lang);
    let mut spans = Vec::new();
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = continue_multiline_state(line, state, &mut spans);
    let mut expect_fn_name = false;
    let mut expect_type_name = false;

    while i < len {
        let b = bytes[i];

        // Skip ASCII whitespace
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        // Non-ASCII UTF-8 (Unicode identifiers or plain text)
        if b >= 0x80 {
            let start = i;
            let ch = line[i..].chars().next();
            if ch.is_some_and(|c| c.is_alphabetic()) {
                while i < len {
                    let Some(c) = line[i..].chars().next() else {
                        break;
                    };
                    if c.is_alphanumeric() || c == '_' {
                        i += c.len_utf8();
                    } else {
                        break;
                    }
                }
                push_safe_span(&mut spans, line, start..i, SyntaxRole::Variable);
            } else {
                i += ch.map_or(1, char::len_utf8);
            }
            continue;
        }

        // HTML/Vue/Svelte comments `<!-- ... -->`
        if spec.html_comments && line[i..].starts_with("<!--") {
            let start = i;
            if let Some(rel) = line[(i + 4)..].find("-->") {
                i = i + 4 + rel + 3;
                push_safe_span(&mut spans, line, start..i, SyntaxRole::Comment);
            } else {
                push_safe_span(&mut spans, line, start..len, SyntaxRole::Comment);
                *state = LexerState::HtmlComment;
                break;
            }
            continue;
        }

        // Line comment `//`
        if spec.slash_comments && i + 1 < len && b == b'/' && bytes[i + 1] == b'/' {
            push_safe_span(&mut spans, line, i..len, SyntaxRole::Comment);
            break;
        }

        // Zig multi-line string literal `\\...`
        if lang == NativeLanguage::Zig && i + 1 < len && b == b'\\' && bytes[i + 1] == b'\\' {
            push_safe_span(&mut spans, line, i..len, SyntaxRole::String);
            break;
        }

        // Block comment `/* ... */`
        if spec.block_comments && i + 1 < len && b == b'/' && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            let mut depth = 1u16;
            while i < len {
                if spec.nested_block_comments
                    && i + 1 < len
                    && bytes[i] == b'/'
                    && bytes[i + 1] == b'*'
                {
                    depth = depth.saturating_add(1);
                    i += 2;
                } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth = depth.saturating_sub(1);
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += char_len_at(line, i);
                }
            }
            push_safe_span(&mut spans, line, start..i, SyntaxRole::Comment);
            if depth > 0 {
                *state = LexerState::BlockComment {
                    depth,
                    nested: spec.nested_block_comments,
                };
                break;
            }
            continue;
        }

        // Hash comment `#` (Python, Nix, HCL, GraphQL)
        if spec.hash_comments && b == b'#' {
            push_safe_span(&mut spans, line, i..len, SyntaxRole::Comment);
            break;
        }

        // C / C++ preprocessor directives `#include`, `#define`, `#ifdef`, `#pragma`
        if matches!(lang, NativeLanguage::C | NativeLanguage::Cpp) && b == b'#' {
            let start = i;
            let mut j = i + 1;
            while j < len && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let dir_start = j;
            while j < len && is_ascii_ident_continue(bytes[j]) {
                j += 1;
            }
            if j > dir_start {
                let directive = &line[dir_start..j];
                push_safe_span(&mut spans, line, start..j, SyntaxRole::Attribute);
                i = j;
                if directive == "include" {
                    let mut k = i;
                    while k < len && bytes[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if k < len
                        && bytes[k] == b'<'
                        && let Some(rel) = line[(k + 1)..].find('>')
                    {
                        let end = k + 1 + rel + 1;
                        push_safe_span(&mut spans, line, k..end, SyntaxRole::String);
                        i = end;
                    }
                }
                continue;
            }
        }

        // Rust attributes `#[...]` / `#![...]`
        if lang == NativeLanguage::Rust && b == b'#' {
            let mut j = i + 1;
            if j < len && bytes[j] == b'!' {
                j += 1;
            }
            if j < len && bytes[j] == b'[' {
                let start = i;
                let end = scan_balanced_brackets(line, j, b'[', b']');
                push_safe_span(&mut spans, line, start..end, SyntaxRole::Attribute);
                i = end;
                continue;
            }
        }

        // Swift compiler directives `#available`, `#if`, `#endif`, `#selector`
        if lang == NativeLanguage::Swift && b == b'#' {
            let start = i;
            let mut j = i + 1;
            while j < len && is_ascii_ident_continue(bytes[j]) {
                j += 1;
            }
            if j > start + 1 {
                push_safe_span(&mut spans, line, start..j, SyntaxRole::Attribute);
                i = j;
                continue;
            }
        }

        // Rust raw/byte/c-string prefixes: `r"..."`, `r#"..."#`, `br#"..."#`, `b"..."`, `c"..."`
        if lang == NativeLanguage::Rust
            && matches!(b, b'r' | b'b' | b'c')
            && let Some((end, next_state)) = try_scan_rust_prefixed_string(line, i)
        {
            push_safe_span(&mut spans, line, i..end, SyntaxRole::String);
            if let Some(st) = next_state {
                *state = st;
                break;
            }
            i = end;
            continue;
        }

        // Python string prefixes: `r"..."`, `f'...'`, `b"..."`, `rf"""..."""`, etc.
        if lang == NativeLanguage::Python
            && matches!(b, b'r' | b'R' | b'f' | b'F' | b'b' | b'B' | b'u' | b'U')
            && let Some((end, next_state)) = try_scan_python_prefixed_string(line, i)
        {
            push_safe_span(&mut spans, line, i..end, SyntaxRole::String);
            if let Some(st) = next_state {
                *state = st;
                break;
            }
            i = end;
            continue;
        }

        // Nix multi-line indented string `''...''`
        if lang == NativeLanguage::Nix && i + 1 < len && b == b'\'' && bytes[i + 1] == b'\'' {
            let start = i;
            i += 2;
            let mut closed = false;
            while i < len {
                if i + 2 < len
                    && bytes[i] == b'\''
                    && bytes[i + 1] == b'\''
                    && bytes[i + 2] == b'\''
                {
                    i += 3;
                    continue;
                }
                if i + 1 < len && bytes[i] == b'\'' && bytes[i + 1] == b'\'' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += char_len_at(line, i);
            }
            push_safe_span(&mut spans, line, start..i, SyntaxRole::String);
            if !closed {
                *state = LexerState::NixIndentedString;
                break;
            }
            continue;
        }

        // Triple-quoted strings `"""..."""` or `'''...'''`
        if ((spec.triple_double_strings && b == b'"') || (spec.triple_single_strings && b == b'\''))
            && i + 2 < len
            && bytes[i + 1] == b
            && bytes[i + 2] == b
        {
            let start = i;
            let quote = b;
            i += 3;
            let mut closed = false;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 1;
                    i += char_len_at(line, i);
                    continue;
                }
                if i + 2 < len
                    && bytes[i] == quote
                    && bytes[i + 1] == quote
                    && bytes[i + 2] == quote
                {
                    i += 3;
                    closed = true;
                    break;
                }
                i += char_len_at(line, i);
            }
            push_safe_span(&mut spans, line, start..i, SyntaxRole::String);
            if !closed {
                *state = LexerState::TripleString {
                    quote,
                    escape: true,
                };
                break;
            }
            continue;
        }

        // Double-quoted string
        if b == b'"' {
            let start = i;
            i = scan_quoted_string(line, i, b'"', true);
            push_safe_span(&mut spans, line, start..i, SyntaxRole::String);
            continue;
        }

        // Backtick multi-line template / raw string
        if spec.backtick_strings && b == b'`' {
            let start = i;
            i += 1;
            let mut closed = false;
            while i < len {
                if spec.backtick_escape && bytes[i] == b'\\' && i + 1 < len {
                    i += 1;
                    i += char_len_at(line, i);
                    continue;
                }
                if bytes[i] == b'`' {
                    i += 1;
                    closed = true;
                    break;
                }
                i += char_len_at(line, i);
            }
            push_safe_span(&mut spans, line, start..i, SyntaxRole::String);
            if !closed {
                *state = LexerState::BacktickString {
                    escape: spec.backtick_escape,
                };
                break;
            }
            continue;
        }

        // Single-quoted string OR Rust char literal / lifetime
        if b == b'\'' {
            if lang == NativeLanguage::Rust {
                if let Some(end) = try_scan_rust_char_literal(line, i) {
                    push_safe_span(&mut spans, line, i..end, SyntaxRole::String);
                    i = end;
                    continue;
                }
                if i + 1 < len && (is_ascii_ident_start(bytes[i + 1]) || bytes[i + 1] == b'_') {
                    let start = i;
                    i += 1;
                    while i < len && is_ascii_ident_continue(bytes[i]) {
                        i += 1;
                    }
                    push_safe_span(&mut spans, line, start..i, SyntaxRole::Attribute);
                    continue;
                }
            } else if spec.single_quote_strings {
                let start = i;
                i = scan_quoted_string(line, i, b'\'', true);
                push_safe_span(&mut spans, line, start..i, SyntaxRole::String);
                continue;
            }
        }

        // Decorators / Annotations / Zig builtins / CSS at-rules `@foo`
        if spec.at_attributes && b == b'@' {
            let start = i;
            let mut j = i + 1;
            while j < len && (is_ascii_ident_continue(bytes[j]) || bytes[j] == b'-') {
                j += 1;
            }
            if j > start + 1 {
                let name = &line[(start + 1)..j];
                let role = if matches!(lang, NativeLanguage::Scss | NativeLanguage::Less)
                    && matches!(name, "if" | "else" | "each" | "for" | "while" | "return")
                {
                    SyntaxRole::ControlFlow
                } else {
                    SyntaxRole::Attribute
                };
                push_safe_span(&mut spans, line, start..j, role);
                i = j;
                continue;
            }
        }

        // `$var` variables (SCSS, GraphQL, Vue/Svelte, Gradle)
        if spec.dollar_variables && b == b'$' {
            let start = i;
            let mut j = i + 1;
            while j < len && (is_ascii_ident_continue(bytes[j]) || bytes[j] == b'-') {
                j += 1;
            }
            if j > start + 1 {
                push_safe_span(&mut spans, line, start..j, SyntaxRole::Variable);
                i = j;
                continue;
            }
        }

        // SCSS / Less hex color literal `#RGB` / `#RRGGBB`
        if matches!(lang, NativeLanguage::Scss | NativeLanguage::Less) && b == b'#' {
            let start = i;
            let mut j = i + 1;
            while j < len && bytes[j].is_ascii_hexdigit() {
                j += 1;
            }
            let hex_len = j - (start + 1);
            if matches!(hex_len, 3 | 4 | 6 | 8)
                && (j == len || !is_ascii_ident_continue(bytes[j]))
            {
                push_safe_span(&mut spans, line, start..j, SyntaxRole::Number);
                i = j;
                continue;
            }
        }

        // JSX / TSX / Vue / Svelte tag names `<Component` or `</Component`
        if spec.jsx_or_html_tags && b == b'<' {
            let mut j = i + 1;
            let is_closing = j < len && bytes[j] == b'/';
            if is_closing {
                j += 1;
            }
            if j < len && bytes[j].is_ascii_alphabetic() {
                push_safe_span(&mut spans, line, i..j, SyntaxRole::Punctuation);
                let tag_start = j;
                while j < len
                    && (is_ascii_ident_continue(bytes[j]) || bytes[j] == b'-' || bytes[j] == b'.')
                {
                    j += 1;
                }
                push_safe_span(&mut spans, line, tag_start..j, SyntaxRole::TypeName);
                i = j;
                continue;
            }
        }

        // Numbers (hex, bin, oct, float, scientific, underscores, CSS/Rust suffixes)
        if b.is_ascii_digit()
            || (b == b'.' && i + 1 < len && bytes[i + 1].is_ascii_digit())
        {
            let start = i;
            i = scan_number(bytes, i, matches!(lang, NativeLanguage::Scss | NativeLanguage::Less));
            push_safe_span(&mut spans, line, start..i, SyntaxRole::Number);
            continue;
        }

        // Identifiers, keywords, functions, macros, types, constants
        if is_ascii_ident_start(b) {
            let start = i;
            i += 1;
            while i < len
                && (is_ascii_ident_continue(bytes[i])
                    || (matches!(lang, NativeLanguage::Scss | NativeLanguage::Less)
                        && bytes[i] == b'-'))
            {
                i += 1;
            }
            let ident = &line[start..i];

            // Rust macro invocation `foo!`
            if lang == NativeLanguage::Rust
                && i < len
                && bytes[i] == b'!'
                && (i + 1 == len || bytes[i + 1] != b'=')
            {
                i += 1;
                push_safe_span(&mut spans, line, start..i, SyntaxRole::Attribute);
                continue;
            }

            let was_fn_decl = expect_fn_name;
            let was_type_decl = expect_type_name;
            expect_fn_name = false;
            expect_type_name = false;

            let role = if spec.control_flow.binary_search(&ident).is_ok() {
                SyntaxRole::ControlFlow
            } else if spec.keywords.binary_search(&ident).is_ok() {
                if matches!(ident, "fn" | "func" | "fun" | "function" | "def") {
                    expect_fn_name = true;
                } else if matches!(
                    ident,
                    "struct" | "enum" | "trait" | "class" | "interface" | "protocol" | "actor"
                        | "message" | "service" | "typealias" | "union" | "record"
                ) {
                    expect_type_name = true;
                }
                SyntaxRole::Keyword
            } else if spec.constants.binary_search(&ident).is_ok() {
                SyntaxRole::Constant
            } else if spec.types.binary_search(&ident).is_ok() {
                SyntaxRole::TypeName
            } else if was_fn_decl {
                SyntaxRole::Function
            } else if was_type_decl {
                SyntaxRole::TypeName
            } else if (matches!(lang, NativeLanguage::Scss | NativeLanguage::Less)
                && next_non_ws_byte(bytes, i) == Some(b':'))
                || (matches!(lang, NativeLanguage::Vue | NativeLanguage::Svelte)
                    && (ident.starts_with("v-")
                        || next_non_ws_byte(bytes, i) == Some(b'=')
                        || (i < len && bytes[i] == b':' && matches!(ident, "on" | "bind" | "use"))))
            {
                SyntaxRole::Attribute
            } else if next_non_ws_byte(bytes, i) == Some(b'(') {
                SyntaxRole::Function
            } else if spec.all_caps_constants && is_all_caps_constant(ident) {
                SyntaxRole::Constant
            } else if spec.pascal_case_types && is_pascal_case_type(ident) {
                SyntaxRole::TypeName
            } else {
                SyntaxRole::Variable
            };

            push_safe_span(&mut spans, line, start..i, role);
            continue;
        }

        // Multi-char & single-char operators and punctuation
        if let Some(op_len) = scan_operator_len(bytes, i) {
            push_safe_span(&mut spans, line, i..(i + op_len), SyntaxRole::Operator);
            i += op_len;
            continue;
        }
        if is_punctuation(b) {
            push_safe_span(&mut spans, line, i..(i + 1), SyntaxRole::Punctuation);
            i += 1;
            continue;
        }

        i += 1;
    }

    spans
}

// ============================================================================
// Dedicated Fast Lexers for Smali, TOML, INI, Dockerfile, CMake, Assembly,
// PowerShell, and JSONC
// ============================================================================

fn lex_smali_line(line: &str) -> Vec<SyntaxSpan> {
    let mut spans = Vec::new();
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b >= 0x80 {
            i += char_len_at(line, i);
            continue;
        }
        if b == b'#' {
            push_safe_span(&mut spans, line, i..len, SyntaxRole::Comment);
            break;
        }
        if b == b'"' {
            let start = i;
            i = scan_quoted_string(line, i, b'"', true);
            push_safe_span(&mut spans, line, start..i, SyntaxRole::String);
            continue;
        }
        if b == b'\'' {
            let start = i;
            i = scan_quoted_string(line, i, b'\'', true);
            push_safe_span(&mut spans, line, start..i, SyntaxRole::String);
            continue;
        }
        // Directives `.class`, `.method`, `.locals`, `.line`, `.annotation`
        if b == b'.' && i + 1 < len && bytes[i + 1].is_ascii_alphabetic() {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-' || bytes[i] == b'_') {
                i += 1;
            }
            let dir = &line[start..i];
            let role = match dir {
                ".class" | ".super" | ".source" | ".implements" | ".field" | ".method" | ".end" => {
                    SyntaxRole::Keyword
                }
                _ => SyntaxRole::Attribute,
            };
            push_safe_span(&mut spans, line, start..i, role);
            continue;
        }
        // Labels `:cond_0`, `:goto_1`, `:try_start_0`
        if b == b':' && i + 1 < len && is_ascii_ident_start(bytes[i + 1]) {
            let start = i;
            i += 1;
            while i < len && (is_ascii_ident_continue(bytes[i]) || bytes[i] == b'-') {
                i += 1;
            }
            push_safe_span(&mut spans, line, start..i, SyntaxRole::Constant);
            continue;
        }
        // Dalvik object/array type descriptors: `Lcom/example/Foo;`, `[B`, `[[Ljava/lang/String;`
        if b == b'L' || b == b'[' {
            if let Some(end) = try_scan_dalvik_type(bytes, i) {
                push_safe_span(&mut spans, line, i..end, SyntaxRole::TypeName);
                i = end;
                continue;
            }
            // Guard against O(L^2) blowup on long invalid `[[[[...` runs: if the entire
            // leading `[` run failed to start a valid Dalvik type, no suffix of it can either.
            if b == b'[' {
                let start = i;
                while i < len && bytes[i] == b'[' {
                    i += 1;
                }
                push_safe_span(&mut spans, line, start..i, SyntaxRole::Punctuation);
                continue;
            }
        }
        // Arrow operator `->`
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'>' {
            push_safe_span(&mut spans, line, i..(i + 2), SyntaxRole::Operator);
            i += 2;
            continue;
        }
        // Signed or unsigned hex / decimal number
        if b.is_ascii_digit()
            || (b == b'-' && i + 1 < len && bytes[i + 1].is_ascii_digit())
        {
            let start = i;
            if b == b'-' {
                i += 1;
            }
            i = scan_number(bytes, i, false);
            push_safe_span(&mut spans, line, start..i, SyntaxRole::Number);
            continue;
        }
        // Words: registers, access modifiers, opcodes, method/field names
        if is_ascii_ident_start(b) {
            let start = i;
            i += 1;
            while i < len
                && (is_ascii_ident_continue(bytes[i]) || bytes[i] == b'-' || bytes[i] == b'/')
            {
                i += 1;
            }
            let tok = &line[start..i];
            let role = if is_smali_register(tok) {
                SyntaxRole::Variable
            } else if is_smali_modifier(tok) {
                SyntaxRole::Keyword
            } else if is_smali_control_opcode(tok) {
                SyntaxRole::ControlFlow
            } else if is_smali_opcode(tok) || (i < len && bytes[i] == b'(') {
                SyntaxRole::Function
            } else if tok.len() == 1 && matches!(tok.as_bytes()[0], b'V' | b'Z' | b'B' | b'S' | b'C' | b'I' | b'J' | b'F' | b'D') {
                SyntaxRole::TypeName
            } else {
                SyntaxRole::Variable
            };
            push_safe_span(&mut spans, line, start..i, role);
            continue;
        }
        if is_punctuation(b) {
            push_safe_span(&mut spans, line, i..(i + 1), SyntaxRole::Punctuation);
            i += 1;
            continue;
        }
        if let Some(op_len) = scan_operator_len(bytes, i) {
            push_safe_span(&mut spans, line, i..(i + op_len), SyntaxRole::Operator);
            i += op_len;
            continue;
        }
        i += 1;
    }

    spans
}

fn try_scan_dalvik_type(bytes: &[u8], start: usize) -> Option<usize> {
    let len = bytes.len();
    let mut i = start;
    let mut had_array = false;
    while i < len && bytes[i] == b'[' {
        had_array = true;
        i += 1;
    }
    if i >= len {
        return None;
    }
    if bytes[i] == b'L' {
        let mut j = i + 1;
        let mut has_slash_or_ident = false;
        while j < len {
            let c = bytes[j];
            if c == b';' {
                return if has_slash_or_ident && j > i + 1 {
                    Some(j + 1)
                } else {
                    None
                };
            }
            if c.is_ascii_alphanumeric() || matches!(c, b'/' | b'_' | b'$' | b'-') {
                if c == b'/' || c == b'$' {
                    has_slash_or_ident = true;
                }
                j += 1;
            } else {
                return None;
            }
        }
        return None;
    }
    if had_array
        && matches!(bytes[i], b'Z' | b'B' | b'S' | b'C' | b'I' | b'J' | b'F' | b'D')
    {
        return Some(i + 1);
    }
    None
}

fn is_smali_register(tok: &str) -> bool {
    let b = tok.as_bytes();
    b.len() >= 2 && matches!(b[0], b'v' | b'p') && b[1..].iter().all(u8::is_ascii_digit)
}

fn is_smali_modifier(tok: &str) -> bool {
    matches!(
        tok,
        "public"
            | "private"
            | "protected"
            | "static"
            | "final"
            | "synchronized"
            | "bridge"
            | "varargs"
            | "native"
            | "abstract"
            | "strictfp"
            | "synthetic"
            | "constructor"
            | "declared-synchronized"
            | "volatile"
            | "transient"
            | "enum"
            | "annotation"
            | "interface"
            | "system"
            | "runtime"
            | "build"
    )
}

fn is_smali_control_opcode(tok: &str) -> bool {
    tok.starts_with("invoke-")
        || tok.starts_with("if-")
        || tok.starts_with("goto")
        || tok.starts_with("return")
        || matches!(tok, "throw" | "packed-switch" | "sparse-switch")
}

fn is_smali_opcode(tok: &str) -> bool {
    tok.starts_with("const")
        || tok.starts_with("move")
        || tok.starts_with("iget")
        || tok.starts_with("iput")
        || tok.starts_with("sget")
        || tok.starts_with("sput")
        || tok.starts_with("aget")
        || tok.starts_with("aput")
        || tok.starts_with("add-")
        || tok.starts_with("sub-")
        || tok.starts_with("mul-")
        || tok.starts_with("div-")
        || tok.starts_with("rem-")
        || tok.starts_with("and-")
        || tok.starts_with("or-")
        || tok.starts_with("xor-")
        || tok.starts_with("shl-")
        || tok.starts_with("shr-")
        || tok.starts_with("ushr-")
        || tok.starts_with("neg-")
        || tok.starts_with("not-")
        || tok.starts_with("cmp")
        || tok.starts_with("monitor-")
        || tok.starts_with("filled-new-array")
        || tok.contains("-to-")
        || matches!(
            tok,
            "nop"
                | "check-cast"
                | "instance-of"
                | "array-length"
                | "new-instance"
                | "new-array"
                | "fill-array-data"
        )
}

fn lex_toml_line(line: &str, state: &mut LexerState) -> Vec<SyntaxSpan> {
    let mut spans = Vec::new();
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = continue_multiline_state(line, state, &mut spans);
    let mut seen_eq = false;

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b >= 0x80 {
            i += char_len_at(line, i);
            continue;
        }
        if b == b'#' {
            push_safe_span(&mut spans, line, i..len, SyntaxRole::Comment);
            break;
        }
        // Table header `[section]` or `[[array.table]]` at start of line
        if !seen_eq && b == b'[' && spans.is_empty() {
            let open_end = if i + 1 < len && bytes[i + 1] == b'[' {
                i + 2
            } else {
                i + 1
            };
            push_safe_span(&mut spans, line, i..open_end, SyntaxRole::Punctuation);
            let close_pat = if open_end - i == 2 { "]]" } else { "]" };
            if let Some(rel) = line[open_end..].find(close_pat) {
                let header_end = open_end + rel;
                if header_end > open_end {
                    push_safe_span(&mut spans, line, open_end..header_end, SyntaxRole::TypeName);
                }
                let close_end = header_end + close_pat.len();
                push_safe_span(&mut spans, line, header_end..close_end, SyntaxRole::Punctuation);
                i = close_end;
                continue;
            }
        }
        // Triple-quoted strings `"""` / `'''`
        if (b == b'"' || b == b'\'') && i + 2 < len && bytes[i + 1] == b && bytes[i + 2] == b {
            let start = i;
            let quote = b;
            let escape = b == b'"';
            i += 3;
            let mut closed = false;
            while i < len {
                if escape && bytes[i] == b'\\' && i + 1 < len {
                    i += 1;
                    i += char_len_at(line, i);
                    continue;
                }
                if i + 2 < len
                    && bytes[i] == quote
                    && bytes[i + 1] == quote
                    && bytes[i + 2] == quote
                {
                    i += 3;
                    closed = true;
                    break;
                }
                i += char_len_at(line, i);
            }
            push_safe_span(&mut spans, line, start..i, SyntaxRole::String);
            if !closed {
                *state = LexerState::TripleString { quote, escape };
                break;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            let start = i;
            i = scan_quoted_string(line, i, b, b == b'"');
            let role = if !seen_eq && next_non_ws_byte(bytes, i) == Some(b'=') {
                SyntaxRole::Attribute
            } else {
                SyntaxRole::String
            };
            push_safe_span(&mut spans, line, start..i, role);
            continue;
        }
        if b == b'=' {
            seen_eq = true;
            push_safe_span(&mut spans, line, i..(i + 1), SyntaxRole::Operator);
            i += 1;
            continue;
        }
        // Numbers & ISO-8601 dates/times (`2026-12-28T09:00:00Z`)
        if seen_eq && (b.is_ascii_digit() || ((b == b'+' || b == b'-') && i + 1 < len && bytes[i + 1].is_ascii_digit())) {
            let start = i;
            i += 1;
            while i < len
                && (bytes[i].is_ascii_alphanumeric()
                    || matches!(bytes[i], b'_' | b'.' | b'-' | b':' | b'+'))
            {
                i += 1;
            }
            push_safe_span(&mut spans, line, start..i, SyntaxRole::Number);
            continue;
        }
        // Bare keys & booleans
        if bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-' {
            let start = i;
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-')
            {
                i += 1;
            }
            let word = &line[start..i];
            let role = if !seen_eq {
                SyntaxRole::Attribute
            } else if matches!(word, "true" | "false" | "inf" | "nan") {
                SyntaxRole::Constant
            } else if next_non_ws_byte(bytes, i) == Some(b'=') {
                // Inline table key `{ version = "1" }`
                SyntaxRole::Attribute
            } else {
                SyntaxRole::Variable
            };
            push_safe_span(&mut spans, line, start..i, role);
            continue;
        }
        if is_punctuation(b) {
            push_safe_span(&mut spans, line, i..(i + 1), SyntaxRole::Punctuation);
            i += 1;
            continue;
        }
        i += 1;
    }

    spans
}

fn lex_ini_line(line: &str) -> Vec<SyntaxSpan> {
    let mut spans = Vec::new();
    let trimmed = line.trim_start();
    let indent = line.len() - trimmed.len();
    if trimmed.is_empty() {
        return spans;
    }
    if trimmed.starts_with('#') || trimmed.starts_with(';') {
        push_safe_span(&mut spans, line, indent..line.len(), SyntaxRole::Comment);
        return spans;
    }
    if trimmed.starts_with('[')
        && let Some(close_rel) = trimmed.find(']')
    {
        let close_pos = indent + close_rel;
        push_safe_span(&mut spans, line, indent..(indent + 1), SyntaxRole::Punctuation);
        if close_pos > indent + 1 {
            push_safe_span(&mut spans, line, (indent + 1)..close_pos, SyntaxRole::TypeName);
        }
        push_safe_span(&mut spans, line, close_pos..(close_pos + 1), SyntaxRole::Punctuation);
        return spans;
    }

    if let Some(eq_rel) = trimmed.find(['=', ':']) {
        let eq_pos = indent + eq_rel;
        let key_end = line[..eq_pos].trim_end().len();
        if key_end > indent {
            push_safe_span(&mut spans, line, indent..key_end, SyntaxRole::Attribute);
        }
        push_safe_span(&mut spans, line, eq_pos..(eq_pos + 1), SyntaxRole::Operator);

        let val_raw = &line[(eq_pos + 1)..];
        let val_start = eq_pos + 1 + (val_raw.len() - val_raw.trim_start().len());
        let val = &line[val_start..];
        if !val.is_empty() {
            if val.starts_with('"') || val.starts_with('\'') {
                let end = scan_quoted_string(line, val_start, val.as_bytes()[0], true);
                push_safe_span(&mut spans, line, val_start..end, SyntaxRole::String);
                if let Some(hash) = line[end..].find('#') {
                    push_safe_span(&mut spans, line, (end + hash)..line.len(), SyntaxRole::Comment);
                }
            } else {
                let (val_part, comment_start) = match val.find(" #") {
                    Some(rel) => (&val[..rel], Some(val_start + rel + 1)),
                    None => (val, None),
                };
                let trimmed_val = val_part.trim_end();
                let val_end = val_start + trimmed_val.len();
                let mut lbuf = [0u8; 8];
                let role = if to_lower_stack(trimmed_val, &mut lbuf).is_some_and(|lower| {
                    matches!(lower, "true" | "false" | "yes" | "no" | "on" | "off" | "null")
                }) {
                    SyntaxRole::Constant
                } else if !trimmed_val.is_empty()
                    && trimmed_val
                        .bytes()
                        .all(|c| c.is_ascii_digit() || matches!(c, b'.' | b'-' | b'+'))
                    && trimmed_val.bytes().any(|c| c.is_ascii_digit())
                {
                    SyntaxRole::Number
                } else {
                    SyntaxRole::String
                };
                push_safe_span(&mut spans, line, val_start..val_end, role);
                if let Some(cstart) = comment_start {
                    push_safe_span(&mut spans, line, cstart..line.len(), SyntaxRole::Comment);
                }
            }
        }
    }

    spans
}

fn lex_dockerfile_line(line: &str) -> Vec<SyntaxSpan> {
    let mut spans = Vec::new();
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= len {
        return spans;
    }
    if bytes[i] == b'#' {
        push_safe_span(&mut spans, line, i..len, SyntaxRole::Comment);
        return spans;
    }

    // Leading instruction word (zero-alloc ASCII case-insensitive match)
    let word_start = i;
    while i < len && bytes[i].is_ascii_alphabetic() {
        i += 1;
    }
    let first_word_raw = &line[word_start..i];
    let mut fbuf = [0u8; 16];
    let is_from = first_word_raw.eq_ignore_ascii_case("FROM");
    let is_instr = to_lower_stack(first_word_raw, &mut fbuf).is_some_and(|w| {
        matches!(
            w,
            "from"
                | "run"
                | "cmd"
                | "label"
                | "maintainer"
                | "expose"
                | "env"
                | "add"
                | "copy"
                | "entrypoint"
                | "volume"
                | "user"
                | "workdir"
                | "arg"
                | "onbuild"
                | "stopsignal"
                | "healthcheck"
                | "shell"
        )
    });
    if is_instr && i > word_start {
        push_safe_span(&mut spans, line, word_start..i, SyntaxRole::Keyword);
    } else {
        i = word_start;
    }

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b >= 0x80 {
            i += char_len_at(line, i);
            continue;
        }
        if b == b'#' && i > 0 && bytes[i - 1].is_ascii_whitespace() {
            push_safe_span(&mut spans, line, i..len, SyntaxRole::Comment);
            break;
        }
        if b == b'"' || b == b'\'' {
            let start = i;
            i = scan_quoted_string(line, i, b, b == b'"');
            push_safe_span(&mut spans, line, start..i, SyntaxRole::String);
            continue;
        }
        // Flags `--from=builder`, `--chown=...`
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            let start = i;
            i += 2;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-' || bytes[i] == b'_') {
                i += 1;
            }
            push_safe_span(&mut spans, line, start..i, SyntaxRole::Attribute);
            continue;
        }
        // Env vars `$VAR` / `${VAR}`
        if b == b'$' {
            let start = i;
            i += 1;
            if i < len && bytes[i] == b'{' {
                while i < len && bytes[i] != b'}' {
                    i += char_len_at(line, i);
                }
                if i < len {
                    i += 1;
                }
            } else {
                while i < len && is_ascii_ident_continue(bytes[i]) {
                    i += 1;
                }
            }
            push_safe_span(&mut spans, line, start..i, SyntaxRole::Variable);
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            i = scan_number(bytes, i, false);
            push_safe_span(&mut spans, line, start..i, SyntaxRole::Number);
            continue;
        }
        if is_ascii_ident_start(b) {
            let start = i;
            while i < len && is_ascii_ident_continue(bytes[i]) {
                i += 1;
            }
            let word = &line[start..i];
            if word.eq_ignore_ascii_case("AS") && is_from {
                push_safe_span(&mut spans, line, start..i, SyntaxRole::ControlFlow);
            } else if i < len && bytes[i] == b'=' {
                push_safe_span(&mut spans, line, start..i, SyntaxRole::Variable);
            }
            continue;
        }
        if matches!(b, b'\\' | b'&' | b'|' | b'=') {
            let op_len = scan_operator_len(bytes, i).unwrap_or(1);
            push_safe_span(&mut spans, line, i..(i + op_len), SyntaxRole::Operator);
            i += op_len;
            continue;
        }
        if is_punctuation(b) {
            push_safe_span(&mut spans, line, i..(i + 1), SyntaxRole::Punctuation);
            i += 1;
            continue;
        }
        i += 1;
    }

    spans
}

fn lex_cmake_line(line: &str, state: &mut LexerState) -> Vec<SyntaxSpan> {
    let mut spans = Vec::new();
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = continue_multiline_state(line, state, &mut spans);

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b >= 0x80 {
            i += char_len_at(line, i);
            continue;
        }
        if b == b'#' {
            if line[i..].starts_with("#[[") {
                let start = i;
                if let Some(rel) = line[(i + 3)..].find("]]") {
                    i = i + 3 + rel + 2;
                    push_safe_span(&mut spans, line, start..i, SyntaxRole::Comment);
                    continue;
                }
                push_safe_span(&mut spans, line, start..len, SyntaxRole::Comment);
                *state = LexerState::CMakeComment;
                break;
            }
            push_safe_span(&mut spans, line, i..len, SyntaxRole::Comment);
            break;
        }
        if b == b'"' {
            let start = i;
            i = scan_quoted_string(line, i, b'"', true);
            push_safe_span(&mut spans, line, start..i, SyntaxRole::String);
            continue;
        }
        if b == b'$' && i + 1 < len && matches!(bytes[i + 1], b'{' | b'<' | b'E') {
            let start = i;
            let close = if bytes[i + 1] == b'<' { b'>' } else { b'}' };
            i += 2;
            while i < len && bytes[i] != close {
                i += char_len_at(line, i);
            }
            if i < len {
                i += 1;
            }
            push_safe_span(&mut spans, line, start..i, SyntaxRole::Variable);
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            i = scan_number(bytes, i, false);
            push_safe_span(&mut spans, line, start..i, SyntaxRole::Number);
            continue;
        }
        if is_ascii_ident_start(b) {
            let start = i;
            while i < len && is_ascii_ident_continue(bytes[i]) {
                i += 1;
            }
            let ident = &line[start..i];
            let mut lbuf = [0u8; 32];
            let role = if next_non_ws_byte(bytes, i) == Some(b'(') {
                match to_lower_stack(ident, &mut lbuf) {
                    Some(
                        "if" | "elseif" | "else" | "endif" | "foreach" | "endforeach" | "while"
                        | "endwhile" | "break" | "continue" | "return",
                    ) => SyntaxRole::ControlFlow,
                    Some(
                        "cmake_minimum_required"
                        | "project"
                        | "add_executable"
                        | "add_library"
                        | "target_link_libraries"
                        | "target_include_directories"
                        | "target_compile_definitions"
                        | "target_compile_options"
                        | "set"
                        | "unset"
                        | "option"
                        | "find_package"
                        | "function"
                        | "endfunction"
                        | "macro"
                        | "endmacro"
                        | "install"
                        | "include"
                        | "add_subdirectory"
                        | "message",
                    ) => SyntaxRole::Keyword,
                    _ => SyntaxRole::Function,
                }
            } else if is_all_caps_constant(ident) {
                SyntaxRole::Constant
            } else {
                SyntaxRole::Variable
            };
            push_safe_span(&mut spans, line, start..i, role);
            continue;
        }
        if is_punctuation(b) {
            push_safe_span(&mut spans, line, i..(i + 1), SyntaxRole::Punctuation);
            i += 1;
            continue;
        }
        i += 1;
    }

    spans
}

fn lex_assembly_line(line: &str, state: &mut LexerState) -> Vec<SyntaxSpan> {
    let mut spans = Vec::new();
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = continue_multiline_state(line, state, &mut spans);

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b >= 0x80 {
            i += char_len_at(line, i);
            continue;
        }
        if b == b';' || b == b'#' || (b == b'/' && i + 1 < len && bytes[i + 1] == b'/') {
            push_safe_span(&mut spans, line, i..len, SyntaxRole::Comment);
            break;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let start = i;
            if let Some(rel) = line[(i + 2)..].find("*/") {
                i = i + 2 + rel + 2;
                push_safe_span(&mut spans, line, start..i, SyntaxRole::Comment);
                continue;
            }
            push_safe_span(&mut spans, line, start..len, SyntaxRole::Comment);
            *state = LexerState::BlockComment {
                depth: 1,
                nested: false,
            };
            break;
        }
        if b == b'"' || b == b'\'' {
            let start = i;
            i = scan_quoted_string(line, i, b, true);
            push_safe_span(&mut spans, line, start..i, SyntaxRole::String);
            continue;
        }
        // AT&T register `%rax` or immediate `$0x10`
        if b == b'%' && i + 1 < len && bytes[i + 1].is_ascii_alphanumeric() {
            let start = i;
            i += 1;
            while i < len && bytes[i].is_ascii_alphanumeric() {
                i += 1;
            }
            push_safe_span(&mut spans, line, start..i, SyntaxRole::Variable);
            continue;
        }
        if b == b'$'
            && i + 1 < len
            && (bytes[i + 1].is_ascii_digit()
                || (bytes[i + 1] == b'-' && i + 2 < len && bytes[i + 2].is_ascii_digit()))
        {
            let start = i;
            i += 1;
            if bytes[i] == b'-' {
                i += 1;
            }
            i = scan_number(bytes, i, false);
            push_safe_span(&mut spans, line, start..i, SyntaxRole::Number);
            continue;
        }
        // Directive `.text`, `.globl` OR local label `.L0:`
        if b == b'.' && i + 1 < len && is_ascii_ident_start(bytes[i + 1]) {
            let start = i;
            i += 1;
            while i < len && is_ascii_ident_continue(bytes[i]) {
                i += 1;
            }
            let role = if i < len && bytes[i] == b':' {
                i += 1;
                SyntaxRole::Function
            } else {
                SyntaxRole::Attribute
            };
            push_safe_span(&mut spans, line, start..i, role);
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            i = scan_number(bytes, i, false);
            push_safe_span(&mut spans, line, start..i, SyntaxRole::Number);
            continue;
        }
        if is_ascii_ident_start(b) {
            let start = i;
            while i < len && is_ascii_ident_continue(bytes[i]) {
                i += 1;
            }
            if i < len && bytes[i] == b':' {
                i += 1;
                push_safe_span(&mut spans, line, start..i, SyntaxRole::Function);
                continue;
            }
            let mut lbuf = [0u8; 16];
            let role = match to_lower_stack(&line[start..i], &mut lbuf) {
                Some(word) if is_asm_register(word) => SyntaxRole::Variable,
                Some(word) if is_asm_control_mnemonic(word) => SyntaxRole::ControlFlow,
                Some(word) if is_asm_directive_word(word) => SyntaxRole::Attribute,
                Some(word) if is_asm_mnemonic(word) => SyntaxRole::Keyword,
                _ => SyntaxRole::Variable,
            };
            push_safe_span(&mut spans, line, start..i, role);
            continue;
        }
        if is_punctuation(b) {
            push_safe_span(&mut spans, line, i..(i + 1), SyntaxRole::Punctuation);
            i += 1;
            continue;
        }
        if let Some(op_len) = scan_operator_len(bytes, i) {
            push_safe_span(&mut spans, line, i..(i + op_len), SyntaxRole::Operator);
            i += op_len;
            continue;
        }
        i += 1;
    }

    spans
}

fn is_asm_register(w: &str) -> bool {
    if matches!(
        w,
        "rax" | "rbx" | "rcx" | "rdx" | "rsi" | "rdi" | "rbp" | "rsp" | "rip"
            | "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp"
            | "ax" | "bx" | "cx" | "dx" | "al" | "ah" | "bl" | "cl" | "dl"
            | "sp" | "lr" | "pc" | "fp" | "xzr" | "wzr" | "cpsr"
    ) {
        return true;
    }
    let b = w.as_bytes();
    (b.len() >= 2 && b.len() <= 3 && matches!(b[0], b'r' | b'x' | b'w' | b'v' | b'a' | b't' | b's') && b[1..].iter().all(u8::is_ascii_digit))
        || (w.starts_with("xmm") && w[3..].bytes().all(|c| c.is_ascii_digit()))
}

fn is_asm_control_mnemonic(w: &str) -> bool {
    matches!(
        w,
        "jmp" | "je" | "jne" | "jz" | "jnz" | "jg" | "jge" | "jl" | "jle" | "ja" | "jae"
            | "jb" | "jbe" | "call" | "ret" | "retn" | "syscall" | "sysret" | "int" | "svc"
            | "b" | "bl" | "blr" | "br" | "bx" | "blx" | "beq" | "bne" | "bgt" | "blt"
            | "cbz" | "cbnz" | "tbz" | "tbnz" | "jal" | "jalr" | "ecall"
    )
}

fn is_asm_directive_word(w: &str) -> bool {
    matches!(
        w,
        "section" | "segment" | "global" | "extern" | "db" | "dw" | "dd" | "dq" | "equ" | "bits"
    )
}

fn is_asm_mnemonic(w: &str) -> bool {
    matches!(
        w,
        "mov" | "movq" | "movl" | "movz" | "movk" | "movzx" | "movsx" | "lea" | "leaq"
            | "push" | "pop" | "add" | "sub" | "mul" | "imul" | "div" | "idiv" | "inc" | "dec"
            | "xor" | "and" | "or" | "not" | "neg" | "shl" | "shr" | "sar" | "rol" | "ror"
            | "cmp" | "test" | "nop" | "ldr" | "str" | "stp" | "ldp" | "adr" | "adrp"
            | "cmov" | "xchg" | "li" | "la" | "lw" | "sw" | "ld" | "sd" | "addi"
    )
}

fn lex_powershell_line(line: &str, state: &mut LexerState) -> Vec<SyntaxSpan> {
    let mut spans = Vec::new();
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = continue_multiline_state(line, state, &mut spans);

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b >= 0x80 {
            i += char_len_at(line, i);
            continue;
        }
        // Multi-line block comment `<# ... #>`
        if b == b'<' && i + 1 < len && bytes[i + 1] == b'#' {
            let start = i;
            if let Some(rel) = line[(i + 2)..].find("#>") {
                i = i + 2 + rel + 2;
                push_safe_span(&mut spans, line, start..i, SyntaxRole::Comment);
                continue;
            }
            push_safe_span(&mut spans, line, start..len, SyntaxRole::Comment);
            *state = LexerState::PowerShellComment;
            break;
        }
        if b == b'#' {
            push_safe_span(&mut spans, line, i..len, SyntaxRole::Comment);
            break;
        }
        // Here-string start `@"` or `@'` at end of line
        if b == b'@' && i + 1 < len && matches!(bytes[i + 1], b'"' | b'\'') {
            let quote = bytes[i + 1];
            if line[(i + 2)..].trim().is_empty() {
                push_safe_span(&mut spans, line, i..len, SyntaxRole::String);
                *state = LexerState::PowerShellHereString { quote };
                break;
            }
        }
        if b == b'"' || b == b'\'' {
            let start = i;
            i = scan_powershell_string(line, i, b);
            push_safe_span(&mut spans, line, start..i, SyntaxRole::String);
            continue;
        }
        // Variables `$foo`, `$env:PATH`, `${my var}`, `$true`
        if b == b'$' {
            let start = i;
            i += 1;
            if i < len && bytes[i] == b'{' {
                while i < len && bytes[i] != b'}' {
                    i += char_len_at(line, i);
                }
                if i < len {
                    i += 1;
                }
            } else {
                while i < len && (is_ascii_ident_continue(bytes[i]) || bytes[i] == b':') {
                    i += 1;
                }
            }
            let mut lbuf = [0u8; 8];
            let role = if to_lower_stack(&line[start..i], &mut lbuf)
                .is_some_and(|lower| matches!(lower, "$true" | "$false" | "$null"))
            {
                SyntaxRole::Constant
            } else {
                SyntaxRole::Variable
            };
            push_safe_span(&mut spans, line, start..i, role);
            continue;
        }
        // Type casts & attributes `[string]`, `[CmdletBinding()]`
        if b == b'[' {
            let start = i;
            let mut j = i + 1;
            while j < len && (is_ascii_ident_continue(bytes[j]) || bytes[j] == b'.') {
                j += 1;
            }
            if j > start + 1 && j < len && matches!(bytes[j], b']' | b'(' | b'[') {
                push_safe_span(&mut spans, line, start..(start + 1), SyntaxRole::Punctuation);
                let role = if bytes[j] == b'(' {
                    SyntaxRole::Attribute
                } else {
                    SyntaxRole::TypeName
                };
                push_safe_span(&mut spans, line, (start + 1)..j, role);
                i = j;
                continue;
            }
        }
        // PowerShell `-eq`, `-ne`, `-match` operators or `-Path` named parameters
        if b == b'-' && i + 1 < len && bytes[i + 1].is_ascii_alphabetic() {
            let start = i;
            i += 1;
            while i < len && is_ascii_ident_continue(bytes[i]) {
                i += 1;
            }
            let mut lbuf = [0u8; 16];
            let role = if to_lower_stack(&line[start..i], &mut lbuf).is_some_and(|lower| {
                matches!(
                    lower,
                    "-eq" | "-ne" | "-gt" | "-ge" | "-lt" | "-le" | "-like" | "-notlike"
                        | "-match" | "-notmatch" | "-contains" | "-notcontains" | "-in" | "-notin"
                        | "-replace" | "-split" | "-join" | "-and" | "-or" | "-xor" | "-not"
                        | "-band" | "-bor" | "-bxor" | "-bnot" | "-is" | "-isnot" | "-as" | "-f"
                )
            }) {
                SyntaxRole::Operator
            } else {
                SyntaxRole::Attribute
            };
            push_safe_span(&mut spans, line, start..i, role);
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            i = scan_number(bytes, i, false);
            push_safe_span(&mut spans, line, start..i, SyntaxRole::Number);
            continue;
        }
        if is_ascii_ident_start(b) {
            let start = i;
            while i < len && (is_ascii_ident_continue(bytes[i]) || bytes[i] == b'-') {
                i += 1;
            }
            let word = &line[start..i];
            let mut lbuf = [0u8; 16];
            let role = match to_lower_stack(word, &mut lbuf) {
                Some(
                    "if" | "elseif" | "else" | "switch" | "foreach" | "for" | "while" | "do"
                    | "until" | "return" | "break" | "continue" | "try" | "catch" | "finally"
                    | "throw" | "trap" | "exit",
                ) => SyntaxRole::ControlFlow,
                Some(
                    "function" | "filter" | "param" | "begin" | "process" | "end" | "class"
                    | "enum" | "using" | "in" | "workflow" | "data" | "dynamicparam" | "hidden"
                    | "static",
                ) => SyntaxRole::Keyword,
                _ if word.contains('-') || next_non_ws_byte(bytes, i) == Some(b'(') => {
                    // PowerShell Verb-Noun cmdlets (`Get-ChildItem`, `Write-Host`)
                    SyntaxRole::Function
                }
                _ => SyntaxRole::Variable,
            };
            push_safe_span(&mut spans, line, start..i, role);
            continue;
        }
        if let Some(op_len) = scan_operator_len(bytes, i) {
            push_safe_span(&mut spans, line, i..(i + op_len), SyntaxRole::Operator);
            i += op_len;
            continue;
        }
        if is_punctuation(b) {
            push_safe_span(&mut spans, line, i..(i + 1), SyntaxRole::Punctuation);
            i += 1;
            continue;
        }
        i += 1;
    }

    spans
}

fn scan_powershell_string(line: &str, start: usize, quote: u8) -> usize {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = start + 1;
    while i < len {
        if quote == b'"' && bytes[i] == b'`' && i + 1 < len {
            // PowerShell backtick escape inside double-quoted string
            i += 1;
            i += char_len_at(line, i);
            continue;
        }
        if bytes[i] == quote {
            if i + 1 < len && bytes[i + 1] == quote {
                i += 2;
                continue;
            }
            return i + 1;
        }
        i += char_len_at(line, i);
    }
    len
}

fn lex_json_line(line: &str, state: &mut LexerState, allow_comments: bool) -> Vec<SyntaxSpan> {
    let mut spans = Vec::new();
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = if allow_comments {
        continue_multiline_state(line, state, &mut spans)
    } else {
        0
    };

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b >= 0x80 {
            i += char_len_at(line, i);
            continue;
        }
        if allow_comments && b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            push_safe_span(&mut spans, line, i..len, SyntaxRole::Comment);
            break;
        }
        if allow_comments && b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let start = i;
            if let Some(rel) = line[(i + 2)..].find("*/") {
                i = i + 2 + rel + 2;
                push_safe_span(&mut spans, line, start..i, SyntaxRole::Comment);
                continue;
            }
            push_safe_span(&mut spans, line, start..len, SyntaxRole::Comment);
            *state = LexerState::BlockComment {
                depth: 1,
                nested: false,
            };
            break;
        }
        if b == b'"' {
            let start = i;
            i = scan_quoted_string(line, i, b'"', true);
            let role = if next_non_ws_byte(bytes, i) == Some(b':') {
                SyntaxRole::Attribute
            } else {
                SyntaxRole::String
            };
            push_safe_span(&mut spans, line, start..i, role);
            continue;
        }
        if b.is_ascii_digit() || (b == b'-' && i + 1 < len && bytes[i + 1].is_ascii_digit()) {
            let start = i;
            if b == b'-' {
                i += 1;
            }
            i = scan_number(bytes, i, false);
            push_safe_span(&mut spans, line, start..i, SyntaxRole::Number);
            continue;
        }
        if is_ascii_ident_start(b) {
            let start = i;
            while i < len && is_ascii_ident_continue(bytes[i]) {
                i += 1;
            }
            let word = &line[start..i];
            let role = if matches!(word, "true" | "false" | "null") {
                SyntaxRole::Constant
            } else if next_non_ws_byte(bytes, i) == Some(b':') {
                SyntaxRole::Attribute
            } else {
                SyntaxRole::Variable
            };
            push_safe_span(&mut spans, line, start..i, role);
            continue;
        }
        if is_punctuation(b) {
            push_safe_span(&mut spans, line, i..(i + 1), SyntaxRole::Punctuation);
            i += 1;
            continue;
        }
        i += 1;
    }

    spans
}

const SQL_CONTROL_FLOW: &[&str] = &[
    "case", "else", "end", "if", "loop", "return", "returning", "then", "when", "while",
];

const SQL_KEYWORDS: &[&str] = &[
    "add", "all", "alter", "analyze", "and", "as", "asc", "auto_increment", "autoincrement",
    "begin", "between", "by", "cascade", "charset", "check", "collate", "column", "commit",
    "constraint", "create", "cross", "database", "default", "delete", "desc", "distinct", "drop",
    "engine", "except", "exists", "explain", "foreign", "from", "full", "function", "grant",
    "group", "having", "ilike", "in", "index", "inner", "insert", "intersect", "into", "is",
    "join", "key", "left", "like", "limit", "not", "offset", "on", "or", "order", "outer",
    "pragma", "primary", "procedure", "recursive", "references", "replace", "restrict", "revoke",
    "right", "rollback", "schema", "select", "set", "table", "temp", "temporary", "transaction",
    "trigger", "truncate", "union", "unique", "update", "using", "values", "view", "where", "with",
];

const SQL_TYPES: &[&str] = &[
    "bigint", "bigserial", "binary", "blob", "bool", "boolean", "bytea", "char", "clob", "date",
    "datetime", "decimal", "double", "float", "int", "integer", "interval", "json", "jsonb",
    "numeric", "nvarchar", "real", "serial", "smallint", "text", "time", "timestamp", "tinyint",
    "uuid", "varbinary", "varchar",
];

const SQL_CONSTANTS: &[&str] = &[
    "current_date", "current_time", "current_timestamp", "false", "null", "true",
];

fn lex_sql_line(line: &str, state: &mut LexerState) -> Vec<SyntaxSpan> {
    let mut spans = Vec::new();
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = continue_multiline_state(line, state, &mut spans);

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b >= 0x80 {
            i += char_len_at(line, i);
            continue;
        }
        // `--` or `#` line comment
        if (b == b'-' && i + 1 < len && bytes[i + 1] == b'-') || b == b'#' {
            push_safe_span(&mut spans, line, i..len, SyntaxRole::Comment);
            break;
        }
        // Block comment `/* ... */`
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let start = i;
            if let Some(rel) = line[(i + 2)..].find("*/") {
                i = i + 2 + rel + 2;
                push_safe_span(&mut spans, line, start..i, SyntaxRole::Comment);
                continue;
            }
            push_safe_span(&mut spans, line, start..len, SyntaxRole::Comment);
            *state = LexerState::BlockComment {
                depth: 1,
                nested: false,
            };
            break;
        }
        // SQL single-quoted string with `''` or `\'` escapes
        if b == b'\'' {
            let start = i;
            i += 1;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 1;
                    i += char_len_at(line, i);
                    continue;
                }
                if bytes[i] == b'\'' {
                    if i + 1 < len && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += char_len_at(line, i);
            }
            push_safe_span(&mut spans, line, start..i, SyntaxRole::String);
            continue;
        }
        // Quoted SQL identifiers `"col"` or `` `table` ``
        if b == b'"' || b == b'`' {
            let start = i;
            i = scan_quoted_string(line, i, b, true);
            push_safe_span(&mut spans, line, start..i, SyntaxRole::Variable);
            continue;
        }
        // Numeric literals
        if b.is_ascii_digit() || (b == b'.' && i + 1 < len && bytes[i + 1].is_ascii_digit()) {
            let start = i;
            i = scan_number(bytes, i, false);
            push_safe_span(&mut spans, line, start..i, SyntaxRole::Number);
            continue;
        }
        // Identifiers & case-insensitive SQL keywords (zero heap alloc via stack buffer)
        if is_ascii_ident_start(b) {
            let start = i;
            i += 1;
            while i < len && is_ascii_ident_continue(bytes[i]) {
                i += 1;
            }
            let ident = &line[start..i];
            let mut lbuf = [0u8; 24];
            let role = if let Some(lower) = to_lower_stack(ident, &mut lbuf) {
                if SQL_CONTROL_FLOW.binary_search(&lower).is_ok() {
                    SyntaxRole::ControlFlow
                } else if SQL_KEYWORDS.binary_search(&lower).is_ok() {
                    SyntaxRole::Keyword
                } else if SQL_CONSTANTS.binary_search(&lower).is_ok() {
                    SyntaxRole::Constant
                } else if SQL_TYPES.binary_search(&lower).is_ok() {
                    SyntaxRole::TypeName
                } else if next_non_ws_byte(bytes, i) == Some(b'(') {
                    SyntaxRole::Function
                } else {
                    SyntaxRole::Variable
                }
            } else if next_non_ws_byte(bytes, i) == Some(b'(') {
                SyntaxRole::Function
            } else {
                SyntaxRole::Variable
            };
            push_safe_span(&mut spans, line, start..i, role);
            continue;
        }
        if let Some(op_len) = scan_operator_len(bytes, i) {
            push_safe_span(&mut spans, line, i..(i + op_len), SyntaxRole::Operator);
            i += op_len;
            continue;
        }
        if is_punctuation(b) {
            push_safe_span(&mut spans, line, i..(i + 1), SyntaxRole::Punctuation);
            i += 1;
            continue;
        }
        i += 1;
    }

    spans
}

/// Zero-allocation ASCII lowercase conversion into a caller-provided stack buffer.
#[inline]
fn to_lower_stack<'a, const N: usize>(s: &str, buf: &'a mut [u8; N]) -> Option<&'a str> {
    let bytes = s.as_bytes();
    if bytes.len() > N {
        return None;
    }
    for (dst, &src) in buf[..bytes.len()].iter_mut().zip(bytes) {
        *dst = src.to_ascii_lowercase();
    }
    std::str::from_utf8(&buf[..bytes.len()]).ok()
}

/// Scan Python prefixed strings such as `r"..."`, `f'...'`, `b"..."`, `rf"""..."""`.
fn try_scan_python_prefixed_string(
    line: &str,
    start: usize,
) -> Option<(usize, Option<LexerState>)> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = start;
    // Prefix is 1 or 2 ASCII letters from {r, f, b, u} (case-insensitive).
    let mut prefix_len = 0usize;
    while i < len
        && prefix_len < 2
        && matches!(
            bytes[i],
            b'r' | b'R' | b'f' | b'F' | b'b' | b'B' | b'u' | b'U'
        )
    {
        i += 1;
        prefix_len += 1;
    }
    if i >= len || !matches!(bytes[i], b'"' | b'\'') {
        return None;
    }
    let is_raw = bytes[start..i]
        .iter()
        .any(|&c| c == b'r' || c == b'R');
    let quote = bytes[i];
    if i + 2 < len && bytes[i + 1] == quote && bytes[i + 2] == quote {
        i += 3;
        while i < len {
            if !is_raw && bytes[i] == b'\\' && i + 1 < len {
                i += 1;
                i += char_len_at(line, i);
                continue;
            }
            if i + 2 < len
                && bytes[i] == quote
                && bytes[i + 1] == quote
                && bytes[i + 2] == quote
            {
                return Some((i + 3, None));
            }
            i += char_len_at(line, i);
        }
        return Some((
            len,
            Some(LexerState::TripleString {
                quote,
                escape: !is_raw,
            }),
        ));
    }
    let end = scan_quoted_string(line, i, quote, !is_raw);
    Some((end, None))
}

// ============================================================================
// Low-level UTF-8-Safe Scanning & Span Merging Helpers
// ============================================================================

#[inline]
fn char_len_at(s: &str, idx: usize) -> usize {
    s.get(idx..)
        .and_then(|tail| tail.chars().next())
        .map_or(1, char::len_utf8)
}

#[inline]
fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    let mut idx = max_bytes.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

#[inline]
fn is_ascii_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

#[inline]
fn is_ascii_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline]
fn is_punctuation(b: u8) -> bool {
    matches!(b, b'(' | b')' | b'[' | b']' | b'{' | b'}' | b';' | b',' | b'.' | b':')
}

fn next_non_ws_byte(bytes: &[u8], mut idx: usize) -> Option<u8> {
    while idx < bytes.len() {
        let b = bytes[idx];
        if !b.is_ascii_whitespace() {
            return Some(b);
        }
        idx += 1;
    }
    None
}

fn scan_quoted_string(line: &str, start: usize, quote: u8, allow_escape: bool) -> usize {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = start + 1;
    while i < len {
        if allow_escape && bytes[i] == b'\\' && i + 1 < len {
            i += 1;
            i += char_len_at(line, i);
            continue;
        }
        if bytes[i] == quote {
            return i + 1;
        }
        i += char_len_at(line, i);
    }
    len
}

fn try_scan_rust_prefixed_string(line: &str, start: usize) -> Option<(usize, Option<LexerState>)> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = start;

    let mut is_raw = false;
    match bytes[i] {
        b'r' => {
            is_raw = true;
            i += 1;
        }
        b'b' | b'c' => {
            i += 1;
            if i < len && bytes[i] == b'r' {
                is_raw = true;
                i += 1;
            } else if bytes[start] == b'b' && i < len && bytes[i] == b'\'' {
                // Byte char literal `b'x'`
                let end = scan_quoted_string(line, i, b'\'', true);
                return Some((end, None));
            }
        }
        _ => return None,
    }

    if is_raw {
        let hash_start = i;
        while i < len && bytes[i] == b'#' {
            i += 1;
        }
        let hashes = i - hash_start;
        if i < len && bytes[i] == b'"' {
            if let Some(end) = find_rust_raw_string_end(bytes, i + 1, hashes) {
                return Some((end, None));
            }
            return Some((len, Some(LexerState::RustRawString { hashes })));
        }
        None
    } else if i < len && bytes[i] == b'"' {
        let end = scan_quoted_string(line, i, b'"', true);
        Some((end, None))
    } else {
        None
    }
}

fn find_rust_raw_string_end(bytes: &[u8], mut i: usize, hashes: usize) -> Option<usize> {
    let len = bytes.len();
    while i < len {
        if bytes[i] == b'"' {
            let mut h = 0usize;
            while h < hashes && i + 1 + h < len && bytes[i + 1 + h] == b'#' {
                h += 1;
            }
            if h == hashes {
                return Some(i + 1 + hashes);
            }
        }
        i += 1;
    }
    None
}

fn try_scan_rust_char_literal(line: &str, start: usize) -> Option<usize> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = start + 1;
    if i >= len {
        return None;
    }
    if bytes[i] == b'\\' {
        i += 1;
        if i >= len {
            return None;
        }
        // Handle `\n`, `\x7F`, `\u{1F600}`
        if bytes[i] == b'u' && i + 1 < len && bytes[i + 1] == b'{' {
            i += 2;
            while i < len && bytes[i] != b'}' && bytes[i] != b'\'' {
                i += 1;
            }
            if i < len && bytes[i] == b'}' {
                i += 1;
            }
        } else if bytes[i] == b'x' && i + 2 < len {
            i += 3;
        } else {
            i += char_len_at(line, i);
        }
    } else if bytes[i] != b'\'' {
        i += char_len_at(line, i);
    } else {
        return None;
    }
    if i < len && bytes[i] == b'\'' {
        Some(i + 1)
    } else {
        None
    }
}

fn scan_balanced_brackets(line: &str, open_idx: usize, open: u8, close: u8) -> usize {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = open_idx + 1;
    let mut depth = 1usize;
    while i < len && depth > 0 {
        if bytes[i] == b'"' {
            i = scan_quoted_string(line, i, b'"', true);
            continue;
        }
        if bytes[i] == open {
            depth += 1;
            i += 1;
        } else if bytes[i] == close {
            depth -= 1;
            i += 1;
        } else {
            i += char_len_at(line, i);
        }
    }
    i
}

fn scan_number(bytes: &[u8], start: usize, allow_css_unit: bool) -> usize {
    let len = bytes.len();
    let mut i = start;
    if i >= len {
        return len;
    }

    if bytes[i] == b'0' && i + 1 < len {
        match bytes[i + 1] {
            b'x' | b'X' => {
                i += 2;
                while i < len && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
                    i += 1;
                }
                while i < len && is_ascii_ident_continue(bytes[i]) {
                    i += 1;
                }
                return i;
            }
            b'b' | b'B' => {
                i += 2;
                while i < len && matches!(bytes[i], b'0' | b'1' | b'_') {
                    i += 1;
                }
                while i < len && is_ascii_ident_continue(bytes[i]) {
                    i += 1;
                }
                return i;
            }
            b'o' | b'O' => {
                i += 2;
                while i < len && (matches!(bytes[i], b'0'..=b'7') || bytes[i] == b'_') {
                    i += 1;
                }
                while i < len && is_ascii_ident_continue(bytes[i]) {
                    i += 1;
                }
                return i;
            }
            _ => {}
        }
    }

    while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
        i += 1;
    }
    if i < len && bytes[i] == b'.' && (i + 1 < len && bytes[i + 1].is_ascii_digit()) {
        i += 1;
        while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
            i += 1;
        }
    }
    if i < len && matches!(bytes[i], b'e' | b'E') {
        let mut j = i + 1;
        if j < len && matches!(bytes[j], b'+' | b'-') {
            j += 1;
        }
        if j < len && bytes[j].is_ascii_digit() {
            i = j;
            while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                i += 1;
            }
        }
    }
    // Numeric suffixes (`u32`, `f64`, `L`, `px`, `rem`, `%`)
    if allow_css_unit && i < len && bytes[i] == b'%' {
        i += 1;
    } else if i < len && (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
        while i < len && is_ascii_ident_continue(bytes[i]) {
            i += 1;
        }
    }
    i
}

fn scan_operator_len(bytes: &[u8], i: usize) -> Option<usize> {
    let len = bytes.len();
    let b = bytes[i];
    if i + 2 < len {
        let tri = &bytes[i..(i + 3)];
        if matches!(
            tri,
            b"===" | b"!==" | b"..=" | b"..." | b"<<=" | b">>=" | b"??=" | b"&&=" | b"||="
        ) {
            return Some(3);
        }
    }
    if i + 1 < len {
        let duo = &bytes[i..(i + 2)];
        if matches!(
            duo,
            b"->" | b"=>" | b"::" | b".." | b"==" | b"!=" | b"<=" | b">=" | b"&&" | b"||"
                | b"+=" | b"-=" | b"*=" | b"/=" | b"%=" | b"&=" | b"|=" | b"^=" | b"<<" | b">>"
                | b"??" | b"?." | b":=" | b"**"
        ) {
            return Some(2);
        }
    }
    if matches!(
        b,
        b'+' | b'-' | b'*' | b'/' | b'%' | b'=' | b'!' | b'<' | b'>' | b'&' | b'|' | b'^' | b'~'
            | b'?'
    ) {
        return Some(1);
    }
    None
}

fn is_pascal_case_type(ident: &str) -> bool {
    let bytes = ident.as_bytes();
    bytes.len() >= 2
        && bytes[0].is_ascii_uppercase()
        && bytes.iter().any(u8::is_ascii_lowercase)
}

fn is_all_caps_constant(ident: &str) -> bool {
    let bytes = ident.as_bytes();
    bytes.len() >= 2
        && bytes.iter().any(u8::is_ascii_uppercase)
        && bytes
            .iter()
            .all(|&c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
}

#[inline]
fn push_safe_span(spans: &mut Vec<SyntaxSpan>, line: &str, range: Range<usize>, role: SyntaxRole) {
    if role == SyntaxRole::Plain
        || range.start >= range.end
        || range.end > line.len()
        || !line.is_char_boundary(range.start)
        || !line.is_char_boundary(range.end)
    {
        return;
    }
    push_merged_span(spans, range, role);
}

#[inline]
fn push_merged_span(spans: &mut Vec<SyntaxSpan>, range: Range<usize>, role: SyntaxRole) {
    if range.start >= range.end || role == SyntaxRole::Plain {
        return;
    }
    if let Some(last) = spans.last_mut() {
        if range.start < last.range.end {
            // Defensive invariant guard: never emit overlapping spans.
            return;
        }
        if last.role == role && last.range.end == range.start {
            last.range.end = range.end;
            return;
        }
    }
    spans.push(SyntaxSpan { range, role });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_strictly_sorted(label: &str, slice: &[&str]) {
        for w in slice.windows(2) {
            assert!(
                w[0] < w[1],
                "{label} is not strictly sorted: {:?} >= {:?}",
                w[0],
                w[1]
            );
        }
    }

    #[test]
    fn all_binary_searched_tables_are_strictly_sorted() {
        assert_strictly_sorted("KNOWN_SYNTECT_FALLBACK_EXTS", KNOWN_SYNTECT_FALLBACK_EXTS);
        assert_strictly_sorted("SQL_CONTROL_FLOW", SQL_CONTROL_FLOW);
        assert_strictly_sorted("SQL_KEYWORDS", SQL_KEYWORDS);
        assert_strictly_sorted("SQL_TYPES", SQL_TYPES);
        assert_strictly_sorted("SQL_CONSTANTS", SQL_CONSTANTS);

        for lang in NativeLanguage::ALL_CODE_SPECS {
            let spec = lang_spec(lang);
            assert_strictly_sorted(&format!("{lang:?}.keywords"), spec.keywords);
            assert_strictly_sorted(&format!("{lang:?}.control_flow"), spec.control_flow);
            assert_strictly_sorted(&format!("{lang:?}.types"), spec.types);
            assert_strictly_sorted(&format!("{lang:?}.constants"), spec.constants);
        }
    }

    #[test]
    fn unknown_extensions_never_match_known_syntect_table() {
        for ext in ["bin", "parquet", "png", "jpg", "apk", "wav", "mp3", "exe", "unknownext"] {
            assert!(
                KNOWN_SYNTECT_FALLBACK_EXTS.binary_search(&ext).is_err(),
                "binary/unknown ext `{ext}` must not be in KNOWN_SYNTECT_FALLBACK_EXTS"
            );
            assert_eq!(detect_language(Some(&format!("file.{ext}")), None), "plain");
        }
    }
}
