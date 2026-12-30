use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::ops::Range;

use serde::{Deserialize, Serialize};
use tree_sitter::{Language, Node, Parser};

use crate::error::{DiffError, Result};
use crate::rules::DiffImportance;
use crate::text_diff::DiffResult;

/// Maximum input size (4 MiB) accepted by the Tree-sitter AST semantic diff engine so
/// huge generated or minified bundles never stall the UI.
pub const MAX_AST_INPUT_BYTES: usize = 4 * 1024 * 1024;

thread_local! {
    /// Reusable per-thread Tree-sitter parser avoiding repeated `Parser::new()` + grammar setup.
    static TL_AST_PARSER: RefCell<(Option<AstLanguage>, Parser)> =
        RefCell::new((None, Parser::new()));
}

/// Programming and data languages supported by the Tree-sitter AST Semantic Diff engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AstLanguage {
    Rust,
    TypeScript,
    Tsx,
    JavaScript,
    Python,
    Json,
    C,
    Go,
}

impl AstLanguage {
    pub const ALL: [Self; 8] = [
        Self::Rust,
        Self::TypeScript,
        Self::Tsx,
        Self::JavaScript,
        Self::Python,
        Self::Json,
        Self::C,
        Self::Go,
    ];

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Rust => "Rust",
            Self::TypeScript => "TypeScript",
            Self::Tsx => "TSX",
            Self::JavaScript => "JavaScript",
            Self::Python => "Python",
            Self::Json => "JSON",
            Self::C => "C",
            Self::Go => "Go",
        }
    }

    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext.trim_start_matches('.').to_ascii_lowercase().as_str() {
            "rs" => Some(Self::Rust),
            "ts" | "mts" | "cts" => Some(Self::TypeScript),
            "tsx" => Some(Self::Tsx),
            "js" | "jsx" | "mjs" | "cjs" => Some(Self::JavaScript),
            "py" | "pyi" => Some(Self::Python),
            "json" => Some(Self::Json),
            "c" | "h" => Some(Self::C),
            "go" => Some(Self::Go),
            _ => None,
        }
    }

    pub fn from_language_id(id: &str) -> Option<Self> {
        match id.to_ascii_lowercase().as_str() {
            "rust" | "rs" => Some(Self::Rust),
            "typescript" | "ts" => Some(Self::TypeScript),
            "tsx" => Some(Self::Tsx),
            "javascript" | "js" | "jsx" => Some(Self::JavaScript),
            "python" | "py" => Some(Self::Python),
            "json" => Some(Self::Json),
            "c" => Some(Self::C),
            "go" | "golang" => Some(Self::Go),
            _ => None,
        }
    }

    pub fn from_path(path: &str) -> Option<Self> {
        let ext = std::path::Path::new(path).extension()?.to_str()?;
        Self::from_extension(ext)
    }

    pub fn tree_sitter_language(self) -> Language {
        match self {
            Self::Rust => tree_sitter_rust::LANGUAGE.into(),
            Self::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Self::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            Self::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
            Self::Python => tree_sitter_python::LANGUAGE.into(),
            Self::Json => tree_sitter_json::LANGUAGE.into(),
            Self::C => tree_sitter_c::LANGUAGE.into(),
            Self::Go => tree_sitter_go::LANGUAGE.into(),
        }
    }
}

/// Structural AST symbol category displayed in the outline sidebar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolKind {
    Function,
    Method,
    Struct,
    Enum,
    Trait,
    Impl,
    Class,
    Interface,
    TypeAlias,
    Const,
    Module,
    Import,
    Comment,
    JsonKey,
    Macro,
    Other,
}

/// Semantic change classification produced by AST diffing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticDeltaKind {
    Unchanged,
    Added,
    Removed,
    Modified,
    Moved,
    FormattingOnly,
    CommentOnly,
}

impl SemanticDeltaKind {
    pub const fn is_noise(self) -> bool {
        matches!(self, Self::Unchanged | Self::FormattingOnly | Self::CommentOnly)
    }
}

/// Parsed symbol extracted from a single file's Tree-sitter CST.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AstSymbol {
    pub name: String,
    pub qualified_name: String,
    pub kind: SymbolKind,
    /// 0-based line range `start..end` (end exclusive).
    pub line_range: Range<usize>,
    pub byte_range: Range<usize>,
    /// Canonical 128-bit structural AST digest (32 hex chars) omitting whitespace and comments.
    pub canonical_ast: String,
    /// Canonical 128-bit structural AST digest (32 hex chars) omitting whitespace, preserving comments.
    pub canonical_with_comments: String,
    pub raw_text: String,
    pub children: Vec<AstSymbol>,
}

/// Node in the hierarchical [`AstOutline`] tree emitted for the UI sidebar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AstOutlineNode {
    pub name: String,
    pub qualified_name: String,
    pub kind: SymbolKind,
    pub delta: SemanticDeltaKind,
    /// 0-based line range in the left document, if present.
    pub left_lines: Option<Range<usize>>,
    /// 0-based line range in the right document, if present.
    pub right_lines: Option<Range<usize>>,
    pub summary: String,
    pub children: Vec<AstOutlineNode>,
}

/// Flattened outline entry with indentation depth for virtualized sidebar lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlatOutlineItem {
    pub depth: usize,
    pub name: String,
    pub qualified_name: String,
    pub kind: SymbolKind,
    pub delta: SemanticDeltaKind,
    pub left_lines: Option<Range<usize>>,
    pub right_lines: Option<Range<usize>>,
    pub summary: String,
}

/// Hierarchical AST outline tree for the Left Dock sidebar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AstOutline {
    pub language: AstLanguage,
    pub roots: Vec<AstOutlineNode>,
}

impl AstOutline {
    /// Return a filtered copy of the outline omitting noise nodes according to options.
    pub fn filtered(&self, options: &AstDiffOptions) -> Self {
        let roots = filter_outline_nodes(&self.roots, options);
        Self {
            language: self.language,
            roots,
        }
    }

    /// Flatten the outline tree for virtualized UI rendering.
    pub fn flatten(&self, options: &AstDiffOptions) -> Vec<FlatOutlineItem> {
        let mut items = Vec::new();
        let filtered = self.filtered(options);
        flatten_nodes(&filtered.roots, 0, &mut items);
        items
    }
}

/// Controls which noise categories are hidden in AST Semantic Mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AstDiffOptions {
    pub hide_formatting_only: bool,
    pub hide_comment_only: bool,
    pub hide_unchanged: bool,
}

impl Default for AstDiffOptions {
    fn default() -> Self {
        Self {
            hide_formatting_only: true,
            hide_comment_only: true,
            hide_unchanged: false,
        }
    }
}

/// Summary statistics for an AST semantic diff.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AstDiffStats {
    pub total_symbols: usize,
    pub unchanged: usize,
    pub added: usize,
    pub removed: usize,
    pub modified: usize,
    pub moved: usize,
    pub formatting_only: usize,
    pub comment_only: usize,
}

impl AstDiffStats {
    pub const fn semantic_changes(&self) -> usize {
        self.added + self.removed + self.modified + self.moved
    }

    pub const fn noise_count(&self) -> usize {
        self.formatting_only + self.comment_only
    }
}

/// Complete output of [`ast_diff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AstDiffResult {
    pub language: AstLanguage,
    pub outline: AstOutline,
    pub stats: AstDiffStats,
    pub left_parse_errors: usize,
    pub right_parse_errors: usize,
    /// Whole-file semantic equivalence when ignoring formatting and comments.
    pub semantically_equal_ignoring_noise: bool,
    /// 0-based lines in the left file whose changes are exclusively formatting-only or comment-only.
    pub suppressed_left_lines: Vec<usize>,
    /// 0-based lines in the right file whose changes are exclusively formatting-only or comment-only.
    pub suppressed_right_lines: Vec<usize>,
}

impl AstDiffResult {
    /// Return the AST outline filtered according to `options` (e.g. hiding formatting/comment noise).
    pub fn visible_outline(&self, options: &AstDiffOptions) -> AstOutline {
        self.outline.filtered(options)
    }

    /// Return all flattened semantic deltas honoring `options`.
    pub fn visible_deltas(&self, options: &AstDiffOptions) -> Vec<FlatOutlineItem> {
        self.outline.flatten(options)
    }

    /// Apply AST Semantic Mode noise suppression to a line-level [`DiffResult`].
    ///
    /// Rows whose changed lines fall inside AST `FormattingOnly` or `CommentOnly` ranges
    /// (when hidden by `options`) are downgraded to [`DiffImportance::Unimportant`].
    pub fn apply_to_text_diff(&self, diff: &DiffResult, options: &AstDiffOptions) -> DiffResult {
        let mut out = diff.clone();
        if !options.hide_formatting_only && !options.hide_comment_only {
            return out;
        }

        let mut left_noise: HashSet<usize> = HashSet::new();
        let mut right_noise: HashSet<usize> = HashSet::new();
        collect_suppressed_lines(&self.outline.roots, options, &mut left_noise, &mut right_noise);

        let whole_file_noise = self.semantically_equal_ignoring_noise
            && options.hide_formatting_only
            && options.hide_comment_only;

        for row in &mut out.rows {
            if row.importance != DiffImportance::Important {
                continue;
            }
            if whole_file_noise {
                row.importance = DiffImportance::Unimportant;
                continue;
            }
            let left_ok = row.left_line.is_none_or(|l| left_noise.contains(&l));
            let right_ok = row.right_line.is_none_or(|r| right_noise.contains(&r));
            if (row.left_line.is_some() || row.right_line.is_some()) && left_ok && right_ok {
                row.importance = DiffImportance::Unimportant;
            }
        }

        for hunk in &mut out.hunks {
            let has_important = out.rows[hunk.row_range.clone()]
                .iter()
                .any(|r| r.importance == DiffImportance::Important);
            hunk.importance = if has_important {
                DiffImportance::Important
            } else {
                DiffImportance::Unimportant
            };
        }

        out.recompute_stats();
        out
    }
}

/// Parse source text with Tree-sitter and extract its hierarchical symbol list.
pub fn parse_symbols(
    source: &str,
    language: AstLanguage,
) -> Result<(Vec<AstSymbol>, usize, String)> {
    if source.len() > MAX_AST_INPUT_BYTES {
        return Err(DiffError::AstParseFailed {
            language: language.display_name().to_string(),
            reason: format!(
                "input size ({} bytes) exceeds AST limit ({} bytes)",
                source.len(),
                MAX_AST_INPUT_BYTES
            ),
        });
    }

    let tree = TL_AST_PARSER.with(|cell| -> Result<tree_sitter::Tree> {
        let mut guard = cell.borrow_mut();
        let (cached_lang, parser) = &mut *guard;
        parser.reset();
        if *cached_lang != Some(language) {
            parser
                .set_language(&language.tree_sitter_language())
                .map_err(|e| DiffError::AstParseFailed {
                    language: language.display_name().to_string(),
                    reason: e.to_string(),
                })?;
            *cached_lang = Some(language);
        }
        parser
            .parse(source, None)
            .ok_or_else(|| DiffError::AstParseFailed {
                language: language.display_name().to_string(),
                reason: "tree-sitter returned no parse tree".into(),
            })
    })?;

    let root = tree.root_node();
    let (node_hashes, parse_errors) = compute_cst_hashes_and_errors(root, source);
    let whole_hash = node_hashes.get(&root.id()).map_or(0u128, |&(no_c, _)| no_c);
    let whole_canonical = format_hash128(whole_hash);

    let mut symbols = Vec::new();
    extract_symbols_from_container(root, source, language, "", &node_hashes, &mut symbols);

    Ok((symbols, parse_errors, whole_canonical))
}

/// Perform a Tree-sitter AST semantic diff between `left` and `right` for `language`.
pub fn ast_diff(left: &str, right: &str, language: AstLanguage) -> Result<AstDiffResult> {
    let (left_syms, left_parse_errors, left_canonical) = parse_symbols(left, language)?;
    let (right_syms, right_parse_errors, right_canonical) = parse_symbols(right, language)?;

    let roots = diff_symbol_lists(&left_syms, &right_syms);
    let mut stats = AstDiffStats::default();
    accumulate_stats(&roots, &mut stats);

    let default_hide = AstDiffOptions {
        hide_formatting_only: true,
        hide_comment_only: true,
        hide_unchanged: false,
    };
    let mut left_noise_set = HashSet::new();
    let mut right_noise_set = HashSet::new();
    collect_suppressed_lines(&roots, &default_hide, &mut left_noise_set, &mut right_noise_set);

    let mut suppressed_left_lines: Vec<usize> = left_noise_set.into_iter().collect();
    suppressed_left_lines.sort_unstable();
    let mut suppressed_right_lines: Vec<usize> = right_noise_set.into_iter().collect();
    suppressed_right_lines.sort_unstable();

    let semantically_equal_ignoring_noise =
        left_canonical == right_canonical && left_parse_errors == 0 && right_parse_errors == 0;

    Ok(AstDiffResult {
        language,
        outline: AstOutline { language, roots },
        stats,
        left_parse_errors,
        right_parse_errors,
        semantically_equal_ignoring_noise,
        suppressed_left_lines,
        suppressed_right_lines,
    })
}

/// Convenience wrapper that detects the language from a file path or extension.
pub fn ast_diff_for_path(left: &str, right: &str, path_or_ext: &str) -> Result<AstDiffResult> {
    let lang = AstLanguage::from_path(path_or_ext)
        .or_else(|| AstLanguage::from_extension(path_or_ext))
        .or_else(|| AstLanguage::from_language_id(path_or_ext))
        .ok_or_else(|| DiffError::UnsupportedLanguage(path_or_ext.to_string()))?;
    ast_diff(left, right, lang)
}

// =============================================================================
// Tree-sitter Symbol Extraction
// =============================================================================

type NodeHashMap = HashMap<usize, (u128, u128)>;

fn extract_symbols_from_container(
    container: Node<'_>,
    source: &str,
    lang: AstLanguage,
    scope_prefix: &str,
    hashes: &NodeHashMap,
    out: &mut Vec<AstSymbol>,
) {
    let mut cursor = container.walk();
    for child in container.children(&mut cursor) {
        extract_node_symbol(child, source, lang, scope_prefix, hashes, out);
    }
}

fn extract_node_symbol(
    node: Node<'_>,
    source: &str,
    lang: AstLanguage,
    scope_prefix: &str,
    hashes: &NodeHashMap,
    out: &mut Vec<AstSymbol>,
) {
    match lang {
        AstLanguage::Rust => extract_rust_symbol(node, source, scope_prefix, hashes, out),
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => {
            extract_ts_js_symbol(node, None, source, lang, scope_prefix, hashes, out)
        }
        AstLanguage::Python => extract_python_symbol(node, None, source, scope_prefix, hashes, out),
        AstLanguage::Json => extract_json_symbol(node, source, scope_prefix, hashes, out),
        AstLanguage::C => extract_c_symbol(node, source, scope_prefix, hashes, out),
        AstLanguage::Go => extract_go_symbol(node, source, scope_prefix, hashes, out),
    }
}

fn extract_rust_symbol(
    node: Node<'_>,
    source: &str,
    scope_prefix: &str,
    hashes: &NodeHashMap,
    out: &mut Vec<AstSymbol>,
) {
    let kind_str = node.kind();
    match kind_str {
        "function_item" | "function_signature_item" => {
            let name = field_text(node, "name", source).unwrap_or_else(|| "fn".into());
            let sym_kind = if scope_prefix.is_empty() {
                SymbolKind::Function
            } else {
                SymbolKind::Method
            };
            out.push(make_symbol(node, source, name, sym_kind, scope_prefix, hashes, Vec::new()));
        }
        "struct_item" => {
            let name = field_text(node, "name", source).unwrap_or_else(|| "struct".into());
            out.push(make_symbol(node, source, name, SymbolKind::Struct, scope_prefix, hashes, Vec::new()));
        }
        "enum_item" => {
            let name = field_text(node, "name", source).unwrap_or_else(|| "enum".into());
            out.push(make_symbol(node, source, name, SymbolKind::Enum, scope_prefix, hashes, Vec::new()));
        }
        "trait_item" => {
            let name = field_text(node, "name", source).unwrap_or_else(|| "trait".into());
            let qname = qualify(scope_prefix, &name);
            let mut children = Vec::new();
            if let Some(body) = node.child_by_field_name("body") {
                extract_symbols_from_container(body, source, AstLanguage::Rust, &qname, hashes, &mut children);
            }
            out.push(make_symbol(node, source, name, SymbolKind::Trait, scope_prefix, hashes, children));
        }
        "impl_item" => {
            let ty = field_text(node, "type", source).unwrap_or_else(|| "_".into());
            let name = match field_text(node, "trait", source) {
                Some(tr) => format!("impl {tr} for {ty}"),
                None => format!("impl {ty}"),
            };
            let qname = qualify(scope_prefix, &name);
            let mut children = Vec::new();
            if let Some(body) = node.child_by_field_name("body") {
                extract_symbols_from_container(body, source, AstLanguage::Rust, &qname, hashes, &mut children);
            }
            out.push(make_symbol(node, source, name, SymbolKind::Impl, scope_prefix, hashes, children));
        }
        "type_item" => {
            let name = field_text(node, "name", source).unwrap_or_else(|| "type".into());
            out.push(make_symbol(node, source, name, SymbolKind::TypeAlias, scope_prefix, hashes, Vec::new()));
        }
        "const_item" | "static_item" => {
            let name = field_text(node, "name", source).unwrap_or_else(|| "const".into());
            out.push(make_symbol(node, source, name, SymbolKind::Const, scope_prefix, hashes, Vec::new()));
        }
        "mod_item" => {
            let name = field_text(node, "name", source).unwrap_or_else(|| "mod".into());
            let qname = qualify(scope_prefix, &name);
            let mut children = Vec::new();
            if let Some(body) = node.child_by_field_name("body") {
                extract_symbols_from_container(body, source, AstLanguage::Rust, &qname, hashes, &mut children);
            }
            out.push(make_symbol(node, source, name, SymbolKind::Module, scope_prefix, hashes, children));
        }
        "use_declaration" => {
            let name = compact_label(node_text(node, source), 64);
            out.push(make_symbol(node, source, name, SymbolKind::Import, scope_prefix, hashes, Vec::new()));
        }
        "macro_definition" => {
            let name = field_text(node, "name", source).unwrap_or_else(|| "macro".into());
            out.push(make_symbol(node, source, name, SymbolKind::Macro, scope_prefix, hashes, Vec::new()));
        }
        "line_comment" | "block_comment" => {
            let name = format!("comment@L{}", node.start_position().row + 1);
            out.push(make_symbol(node, source, name, SymbolKind::Comment, scope_prefix, hashes, Vec::new()));
        }
        _ => {}
    }
}

fn extract_ts_js_symbol(
    node: Node<'_>,
    wrapper: Option<Node<'_>>,
    source: &str,
    lang: AstLanguage,
    scope_prefix: &str,
    hashes: &NodeHashMap,
    out: &mut Vec<AstSymbol>,
) {
    let span_node = wrapper.unwrap_or(node);
    match node.kind() {
        "export_statement" => {
            if let Some(decl) = node.child_by_field_name("declaration") {
                // Pass `node` as wrapper so the symbol gets the `export` span & precomputed hash
                // in one pass without computing inner canonical text twice.
                extract_ts_js_symbol(decl, Some(span_node), source, lang, scope_prefix, hashes, out);
            }
        }
        "function_declaration" | "generator_function_declaration" => {
            let name = field_text(node, "name", source).unwrap_or_else(|| "function".into());
            out.push(make_symbol(span_node, source, name, SymbolKind::Function, scope_prefix, hashes, Vec::new()));
        }
        "method_definition" | "method_signature" => {
            let name = field_text(node, "name", source).unwrap_or_else(|| "method".into());
            out.push(make_symbol(span_node, source, name, SymbolKind::Method, scope_prefix, hashes, Vec::new()));
        }
        "class_declaration" | "abstract_class_declaration" => {
            let name = field_text(node, "name", source).unwrap_or_else(|| "class".into());
            let qname = qualify(scope_prefix, &name);
            let mut children = Vec::new();
            if let Some(body) = node.child_by_field_name("body") {
                extract_symbols_from_container(body, source, lang, &qname, hashes, &mut children);
            }
            out.push(make_symbol(span_node, source, name, SymbolKind::Class, scope_prefix, hashes, children));
        }
        "interface_declaration" => {
            let name = field_text(node, "name", source).unwrap_or_else(|| "interface".into());
            out.push(make_symbol(span_node, source, name, SymbolKind::Interface, scope_prefix, hashes, Vec::new()));
        }
        "type_alias_declaration" => {
            let name = field_text(node, "name", source).unwrap_or_else(|| "type".into());
            out.push(make_symbol(span_node, source, name, SymbolKind::TypeAlias, scope_prefix, hashes, Vec::new()));
        }
        "enum_declaration" => {
            let name = field_text(node, "name", source).unwrap_or_else(|| "enum".into());
            out.push(make_symbol(span_node, source, name, SymbolKind::Enum, scope_prefix, hashes, Vec::new()));
        }
        "lexical_declaration" | "variable_declaration" => {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if child.kind() == "variable_declarator" {
                    let name = field_text(child, "name", source).unwrap_or_else(|| "var".into());
                    let sym_kind = match child.child_by_field_name("value").map(|v| v.kind()) {
                        Some("arrow_function" | "function_expression" | "function") => {
                            SymbolKind::Function
                        }
                        _ => SymbolKind::Const,
                    };
                    out.push(make_symbol(span_node, source, name, sym_kind, scope_prefix, hashes, Vec::new()));
                }
            }
        }
        "import_statement" => {
            let name = compact_label(node_text(span_node, source), 64);
            out.push(make_symbol(span_node, source, name, SymbolKind::Import, scope_prefix, hashes, Vec::new()));
        }
        "comment" => {
            let name = format!("comment@L{}", span_node.start_position().row + 1);
            out.push(make_symbol(span_node, source, name, SymbolKind::Comment, scope_prefix, hashes, Vec::new()));
        }
        _ => {}
    }
}

fn extract_python_symbol(
    node: Node<'_>,
    wrapper: Option<Node<'_>>,
    source: &str,
    scope_prefix: &str,
    hashes: &NodeHashMap,
    out: &mut Vec<AstSymbol>,
) {
    let span_node = wrapper.unwrap_or(node);
    match node.kind() {
        "decorated_definition" => {
            if let Some(def) = node.child_by_field_name("definition") {
                extract_python_symbol(def, Some(span_node), source, scope_prefix, hashes, out);
            }
        }
        "function_definition" => {
            let name = field_text(node, "name", source).unwrap_or_else(|| "def".into());
            let sym_kind = if scope_prefix.is_empty() {
                SymbolKind::Function
            } else {
                SymbolKind::Method
            };
            out.push(make_symbol(span_node, source, name, sym_kind, scope_prefix, hashes, Vec::new()));
        }
        "class_definition" => {
            let name = field_text(node, "name", source).unwrap_or_else(|| "class".into());
            let qname = qualify(scope_prefix, &name);
            let mut children = Vec::new();
            if let Some(body) = node.child_by_field_name("body") {
                extract_symbols_from_container(body, source, AstLanguage::Python, &qname, hashes, &mut children);
            }
            out.push(make_symbol(span_node, source, name, SymbolKind::Class, scope_prefix, hashes, children));
        }
        "import_statement" | "import_from_statement" => {
            let name = compact_label(node_text(span_node, source), 64);
            out.push(make_symbol(span_node, source, name, SymbolKind::Import, scope_prefix, hashes, Vec::new()));
        }
        "comment" => {
            let name = format!("comment@L{}", span_node.start_position().row + 1);
            out.push(make_symbol(span_node, source, name, SymbolKind::Comment, scope_prefix, hashes, Vec::new()));
        }
        _ => {}
    }
}

fn extract_json_symbol(
    node: Node<'_>,
    source: &str,
    scope_prefix: &str,
    hashes: &NodeHashMap,
    out: &mut Vec<AstSymbol>,
) {
    match node.kind() {
        "object" => {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if child.kind() == "pair" {
                    extract_json_symbol(child, source, scope_prefix, hashes, out);
                }
            }
        }
        "pair" => {
            let raw_key = field_text(node, "key", source).unwrap_or_else(|| "key".into());
            let name = raw_key.trim_matches('"').to_string();
            let qname = qualify(scope_prefix, &name);
            let mut children = Vec::new();
            if let Some(val) = node.child_by_field_name("value")
                && val.kind() == "object"
            {
                extract_json_symbol(val, source, &qname, hashes, &mut children);
            }
            out.push(make_symbol(node, source, name, SymbolKind::JsonKey, scope_prefix, hashes, children));
        }
        "array" => {
            let mut cursor = node.walk();
            for (idx, child) in node.named_children(&mut cursor).enumerate() {
                let name = format!("[{idx}]");
                let qname = qualify(scope_prefix, &name);
                let mut children = Vec::new();
                if child.kind() == "object" {
                    extract_json_symbol(child, source, &qname, hashes, &mut children);
                }
                out.push(make_symbol(child, source, name, SymbolKind::JsonKey, scope_prefix, hashes, children));
            }
        }
        _ => {}
    }
}

fn extract_c_symbol(
    node: Node<'_>,
    source: &str,
    scope_prefix: &str,
    hashes: &NodeHashMap,
    out: &mut Vec<AstSymbol>,
) {
    match node.kind() {
        "function_definition" => {
            let name = node
                .child_by_field_name("declarator")
                .and_then(|d| find_first_identifier(d, source))
                .unwrap_or_else(|| "fn".into());
            out.push(make_symbol(node, source, name, SymbolKind::Function, scope_prefix, hashes, Vec::new()));
        }
        "struct_specifier" => {
            if node.child_by_field_name("body").is_some() {
                let name = field_text(node, "name", source).unwrap_or_else(|| "struct".into());
                out.push(make_symbol(node, source, name, SymbolKind::Struct, scope_prefix, hashes, Vec::new()));
            }
        }
        "enum_specifier" => {
            if node.child_by_field_name("body").is_some() {
                let name = field_text(node, "name", source).unwrap_or_else(|| "enum".into());
                out.push(make_symbol(node, source, name, SymbolKind::Enum, scope_prefix, hashes, Vec::new()));
            }
        }
        "type_definition" => {
            let name = node
                .child_by_field_name("declarator")
                .and_then(|d| find_first_identifier(d, source))
                .unwrap_or_else(|| "typedef".into());
            out.push(make_symbol(node, source, name, SymbolKind::TypeAlias, scope_prefix, hashes, Vec::new()));
        }
        "declaration" => {
            // Check for top-level `struct Foo { ... };` wrapped in a declaration.
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if matches!(child.kind(), "struct_specifier" | "enum_specifier")
                    && child.child_by_field_name("body").is_some()
                {
                    let name = field_text(child, "name", source).unwrap_or_else(|| child.kind().into());
                    let kind = if child.kind() == "struct_specifier" {
                        SymbolKind::Struct
                    } else {
                        SymbolKind::Enum
                    };
                    out.push(make_symbol(node, source, name, kind, scope_prefix, hashes, Vec::new()));
                    return;
                }
            }
        }
        "preproc_include" => {
            let name = compact_label(node_text(node, source), 64);
            out.push(make_symbol(node, source, name, SymbolKind::Import, scope_prefix, hashes, Vec::new()));
        }
        "preproc_def" | "preproc_function_def" => {
            let name = field_text(node, "name", source).unwrap_or_else(|| "define".into());
            out.push(make_symbol(node, source, name, SymbolKind::Macro, scope_prefix, hashes, Vec::new()));
        }
        "comment" => {
            let name = format!("comment@L{}", node.start_position().row + 1);
            out.push(make_symbol(node, source, name, SymbolKind::Comment, scope_prefix, hashes, Vec::new()));
        }
        _ => {}
    }
}

fn extract_go_symbol(
    node: Node<'_>,
    source: &str,
    scope_prefix: &str,
    hashes: &NodeHashMap,
    out: &mut Vec<AstSymbol>,
) {
    match node.kind() {
        "function_declaration" => {
            let name = field_text(node, "name", source).unwrap_or_else(|| "func".into());
            out.push(make_symbol(node, source, name, SymbolKind::Function, scope_prefix, hashes, Vec::new()));
        }
        "method_declaration" => {
            let method = field_text(node, "name", source).unwrap_or_else(|| "method".into());
            let recv = field_text(node, "receiver", source).unwrap_or_default();
            let name = if recv.is_empty() {
                method
            } else {
                format!("{recv}.{method}")
            };
            out.push(make_symbol(node, source, name, SymbolKind::Method, scope_prefix, hashes, Vec::new()));
        }
        "type_declaration" => {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if child.kind() == "type_spec" {
                    let name = field_text(child, "name", source).unwrap_or_else(|| "type".into());
                    let sym_kind = match child.child_by_field_name("type").map(|t| t.kind()) {
                        Some("struct_type") => SymbolKind::Struct,
                        Some("interface_type") => SymbolKind::Interface,
                        _ => SymbolKind::TypeAlias,
                    };
                    out.push(make_symbol(node, source, name, sym_kind, scope_prefix, hashes, Vec::new()));
                }
            }
        }
        "const_declaration" => {
            let name = compact_label(node_text(node, source), 48);
            out.push(make_symbol(node, source, name, SymbolKind::Const, scope_prefix, hashes, Vec::new()));
        }
        "import_declaration" => {
            let name = compact_label(node_text(node, source), 64);
            out.push(make_symbol(node, source, name, SymbolKind::Import, scope_prefix, hashes, Vec::new()));
        }
        "comment" => {
            let name = format!("comment@L{}", node.start_position().row + 1);
            out.push(make_symbol(node, source, name, SymbolKind::Comment, scope_prefix, hashes, Vec::new()));
        }
        _ => {}
    }
}

fn make_symbol(
    node: Node<'_>,
    source: &str,
    name: String,
    kind: SymbolKind,
    scope_prefix: &str,
    hashes: &NodeHashMap,
    children: Vec<AstSymbol>,
) -> AstSymbol {
    let (h_no, h_with) = hashes.get(&node.id()).copied().unwrap_or((0, 0));
    AstSymbol {
        qualified_name: qualify(scope_prefix, &name),
        name,
        kind,
        line_range: node_line_range(node),
        byte_range: node.start_byte()..node.end_byte(),
        canonical_ast: format_hash128(h_no),
        canonical_with_comments: format_hash128(h_with),
        raw_text: node_text(node, source).to_string(),
        children,
    }
}

fn qualify(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}::{name}")
    }
}

fn node_line_range(node: Node<'_>) -> Range<usize> {
    let start = node.start_position().row;
    let end_pos = node.end_position();
    let end = if end_pos.column == 0 && end_pos.row > start {
        end_pos.row
    } else {
        end_pos.row + 1
    };
    start..end
}

fn node_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    let start = node.start_byte().min(source.len());
    let end = node.end_byte().min(source.len());
    if start <= end && source.is_char_boundary(start) && source.is_char_boundary(end) {
        &source[start..end]
    } else {
        ""
    }
}

fn field_text(node: Node<'_>, field: &str, source: &str) -> Option<String> {
    node.child_by_field_name(field)
        .map(|n| node_text(n, source).trim().to_string())
        .filter(|s| !s.is_empty())
}

fn find_first_identifier(root: Node<'_>, source: &str) -> Option<String> {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if matches!(node.kind(), "identifier" | "type_identifier" | "field_identifier") {
            return Some(node_text(node, source).to_string());
        }
        let child_count = node.child_count();
        for idx in (0..child_count).rev() {
            if let Some(child) = node.child(idx) {
                stack.push(child);
            }
        }
    }
    None
}

fn compact_label(text: &str, max_chars: usize) -> String {
    let mut joined = String::with_capacity(text.len().min(max_chars + 4));
    let mut char_count = 0usize;
    let mut first = true;
    for word in text.split_whitespace() {
        if !first {
            if char_count + 1 > max_chars {
                break;
            }
            joined.push(' ');
            char_count += 1;
        }
        first = false;
        for ch in word.chars() {
            if char_count >= max_chars {
                let mut truncated: String = joined.chars().take(max_chars.saturating_sub(3)).collect();
                truncated.push_str("...");
                return truncated;
            }
            joined.push(ch);
            char_count += 1;
        }
    }
    joined
}

fn is_comment_kind(kind: &str) -> bool {
    matches!(kind, "comment" | "line_comment" | "block_comment")
}

#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[derive(Clone, Copy)]
struct Hash128 {
    h1: u64,
    h2: u64,
}

impl Hash128 {
    #[inline]
    fn new(tag: u64) -> Self {
        Self {
            h1: splitmix64(0x243F_6A88_85A3_08D3 ^ tag),
            h2: splitmix64(0x1319_8A2E_0370_7344 ^ tag.rotate_left(29)),
        }
    }

    #[inline]
    fn mix_u64(&mut self, v: u64) {
        self.h1 = splitmix64(self.h1 ^ v);
        self.h2 = splitmix64(self.h2.wrapping_add(v.rotate_left(17)));
    }

    #[inline]
    fn mix_u128(&mut self, v: u128) {
        self.mix_u64(v as u64);
        self.mix_u64((v >> 64) as u64);
    }

    #[inline]
    fn mix_bytes(&mut self, bytes: &[u8]) {
        self.mix_u64(bytes.len() as u64);
        let (chunks, rem) = bytes.as_chunks::<8>();
        for &chunk in chunks {
            self.mix_u64(u64::from_le_bytes(chunk));
        }
        if !rem.is_empty() {
            let mut tail = [0u8; 8];
            tail[..rem.len()].copy_from_slice(rem);
            self.mix_u64(u64::from_le_bytes(tail));
        }
    }

    #[inline]
    fn finish(mut self, end_tag: u64) -> u128 {
        self.mix_u64(end_tag);
        ((self.h2 as u128) << 64) | (self.h1 as u128)
    }
}

#[inline]
fn format_hash128(h: u128) -> String {
    format!("{h:032x}")
}

/// Compute 128-bit structural hashes (both comment-stripped and comment-preserving) for every
/// named node in the CST plus the total parse error count in a single iterative bottom-up pass.
///
/// Runs in O(N) time and zero call-stack recursion, replacing O(D*N) nested S-expression strings.
fn compute_cst_hashes_and_errors(root: Node<'_>, source: &str) -> (NodeHashMap, usize) {
    const TAG_COMMENT: u64 = 0xC000_0001_0000_0001;
    const TAG_LEAF: u64 = 0x1EAF_0002_0000_0002;
    const TAG_INTERNAL: u64 = 0x1A7E_0003_0000_0003;
    const TAG_END: u64 = 0xE0DF_0004_0000_0004;

    struct Frame {
        node_id: usize,
        is_named: bool,
        h_no: Hash128,
        h_with: Hash128,
        no_count: u64,
        with_count: u64,
    }

    let mut hashes: NodeHashMap = HashMap::with_capacity(64);
    let mut parse_errors = 0usize;
    let mut stack: Vec<Frame> = Vec::with_capacity(64);
    let mut cursor = root.walk();

    let deliver_to_parent = |stack: &mut Vec<Frame>, no_hash: Option<u128>, with_hash: u128| {
        if let Some(parent) = stack.last_mut() {
            if let Some(nh) = no_hash {
                parent.h_no.mix_u128(nh);
                parent.no_count += 1;
            }
            parent.h_with.mix_u128(with_hash);
            parent.with_count += 1;
        }
    };

    loop {
        let node = cursor.node();
        if node.is_error() || node.is_missing() {
            parse_errors += 1;
        }

        let kind = node.kind();
        if is_comment_kind(kind) {
            let mut hw = Hash128::new(TAG_COMMENT);
            hw.mix_bytes(kind.as_bytes());
            hw.mix_bytes(node_text(node, source).trim().as_bytes());
            let with_h = hw.finish(TAG_END);
            if node.is_named() {
                hashes.insert(node.id(), (0u128, with_h));
            }
            deliver_to_parent(&mut stack, None, with_h);
        } else if cursor.goto_first_child() {
            let mut h_no = Hash128::new(TAG_INTERNAL);
            h_no.mix_bytes(kind.as_bytes());
            let mut h_with = Hash128::new(TAG_INTERNAL);
            h_with.mix_bytes(kind.as_bytes());
            stack.push(Frame {
                node_id: node.id(),
                is_named: node.is_named(),
                h_no,
                h_with,
                no_count: 0,
                with_count: 0,
            });
            continue;
        } else {
            let mut hl = Hash128::new(TAG_LEAF);
            hl.mix_bytes(kind.as_bytes());
            hl.mix_bytes(node_text(node, source).as_bytes());
            let leaf_h = hl.finish(TAG_END);
            if node.is_named() {
                hashes.insert(node.id(), (leaf_h, leaf_h));
            }
            deliver_to_parent(&mut stack, Some(leaf_h), leaf_h);
        }

        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                debug_assert!(stack.is_empty());
                return (hashes, parse_errors);
            }
            if let Some(frame) = stack.pop() {
                let mut h_no = frame.h_no;
                h_no.mix_u64(frame.no_count);
                let no_h = h_no.finish(TAG_END);

                let mut h_with = frame.h_with;
                h_with.mix_u64(frame.with_count);
                let with_h = h_with.finish(TAG_END);

                if frame.is_named {
                    hashes.insert(frame.node_id, (no_h, with_h));
                }
                deliver_to_parent(&mut stack, Some(no_h), with_h);
            }
        }
    }
}

// =============================================================================
// Semantic Symbol Diffing & Move Detection
// =============================================================================

fn diff_symbol_lists(left: &[AstSymbol], right: &[AstSymbol]) -> Vec<AstOutlineNode> {
    // 1. Separate comments from structural symbols so comment-only edits are cleanly classified.
    let mut matched_right_for_left: Vec<Option<usize>> = vec![None; left.len()];
    let mut matched_left_for_right: Vec<Option<usize>> = vec![None; right.len()];

    // Match structural symbols by (qualified_name, kind, occurrence_index).
    let mut right_by_key: HashMap<(&str, SymbolKind, usize), usize> = HashMap::new();
    let mut right_occ: HashMap<(&str, SymbolKind), usize> = HashMap::new();
    for (r_idx, sym) in right.iter().enumerate() {
        if sym.kind == SymbolKind::Comment {
            continue;
        }
        let occ = right_occ.entry((sym.qualified_name.as_str(), sym.kind)).or_insert(0);
        right_by_key.insert((sym.qualified_name.as_str(), sym.kind, *occ), r_idx);
        *occ += 1;
    }

    let mut left_occ: HashMap<(&str, SymbolKind), usize> = HashMap::new();
    for (l_idx, sym) in left.iter().enumerate() {
        if sym.kind == SymbolKind::Comment {
            continue;
        }
        let occ = left_occ.entry((sym.qualified_name.as_str(), sym.kind)).or_insert(0);
        if let Some(&r_idx) = right_by_key.get(&(sym.qualified_name.as_str(), sym.kind, *occ)) {
            matched_right_for_left[l_idx] = Some(r_idx);
            matched_left_for_right[r_idx] = Some(l_idx);
        }
        *occ += 1;
    }

    // Match top-level comments by identical trimmed text first, then by position.
    let mut right_comments_by_text: HashMap<&str, Vec<usize>> = HashMap::new();
    for (r_idx, sym) in right.iter().enumerate() {
        if sym.kind == SymbolKind::Comment {
            right_comments_by_text
                .entry(sym.raw_text.trim())
                .or_default()
                .push(r_idx);
        }
    }
    for (l_idx, sym) in left.iter().enumerate() {
        if sym.kind != SymbolKind::Comment {
            continue;
        }
        if let Some(indices) = right_comments_by_text.get_mut(sym.raw_text.trim())
            && !indices.is_empty()
        {
            let r_idx = indices.remove(0);
            matched_right_for_left[l_idx] = Some(r_idx);
            matched_left_for_right[r_idx] = Some(l_idx);
        }
    }

    // Determine which matched structural symbols remained in relative order via LIS over right_idx.
    let matched_structural_pairs: Vec<(usize, usize)> = matched_right_for_left
        .iter()
        .enumerate()
        .filter_map(|(l_idx, r_opt)| {
            let r_idx = (*r_opt)?;
            if left[l_idx].kind == SymbolKind::Comment {
                None
            } else {
                Some((l_idx, r_idx))
            }
        })
        .collect();
    let in_order_lefts = lis_left_indices(&matched_structural_pairs);

    // Emit outline nodes preserving natural left-then-right ordering.
    let mut nodes: Vec<AstOutlineNode> = Vec::with_capacity(left.len() + right.len());
    let mut emitted_right: HashSet<usize> = HashSet::new();

    for (l_idx, l_sym) in left.iter().enumerate() {
        if let Some(r_idx) = matched_right_for_left[l_idx] {
            let r_sym = &right[r_idx];
            emitted_right.insert(r_idx);

            let children = diff_symbol_lists(&l_sym.children, &r_sym.children);
            let moved_order =
                l_sym.kind != SymbolKind::Comment && !in_order_lefts.contains(&l_idx);

            let (delta, summary) = classify_matched_symbol(l_sym, r_sym, moved_order);
            nodes.push(AstOutlineNode {
                name: r_sym.name.clone(),
                qualified_name: r_sym.qualified_name.clone(),
                kind: r_sym.kind,
                delta,
                left_lines: Some(l_sym.line_range.clone()),
                right_lines: Some(r_sym.line_range.clone()),
                summary,
                children,
            });
        } else {
            let delta = if l_sym.kind == SymbolKind::Comment {
                SemanticDeltaKind::CommentOnly
            } else {
                SemanticDeltaKind::Removed
            };
            let summary = if delta == SemanticDeltaKind::CommentOnly {
                format!("Comment removed (L{})", l_sym.line_range.start + 1)
            } else {
                format!(
                    "Removed (L{}..L{})",
                    l_sym.line_range.start + 1,
                    l_sym.line_range.end
                )
            };
            nodes.push(AstOutlineNode {
                name: l_sym.name.clone(),
                qualified_name: l_sym.qualified_name.clone(),
                kind: l_sym.kind,
                delta,
                left_lines: Some(l_sym.line_range.clone()),
                right_lines: None,
                summary,
                children: l_sym
                    .children
                    .iter()
                    .map(|c| symbol_only_node(c, true))
                    .collect(),
            });
        }
    }

    for (r_idx, r_sym) in right.iter().enumerate() {
        if emitted_right.contains(&r_idx) || matched_left_for_right[r_idx].is_some() {
            continue;
        }
        let delta = if r_sym.kind == SymbolKind::Comment {
            SemanticDeltaKind::CommentOnly
        } else {
            SemanticDeltaKind::Added
        };
        let summary = if delta == SemanticDeltaKind::CommentOnly {
            format!("Comment added (R{})", r_sym.line_range.start + 1)
        } else {
            format!(
                "Added (R{}..R{})",
                r_sym.line_range.start + 1,
                r_sym.line_range.end
            )
        };
        nodes.push(AstOutlineNode {
            name: r_sym.name.clone(),
            qualified_name: r_sym.qualified_name.clone(),
            kind: r_sym.kind,
            delta,
            left_lines: None,
            right_lines: Some(r_sym.line_range.clone()),
            summary,
            children: r_sym
                .children
                .iter()
                .map(|c| symbol_only_node(c, false))
                .collect(),
        });
    }

    nodes
}

fn classify_matched_symbol(
    left: &AstSymbol,
    right: &AstSymbol,
    moved_order: bool,
) -> (SemanticDeltaKind, String) {
    if left.kind == SymbolKind::Comment {
        if left.raw_text == right.raw_text {
            return (SemanticDeltaKind::Unchanged, "Unchanged".into());
        }
        return (SemanticDeltaKind::CommentOnly, "Comment modified".into());
    }

    if left.raw_text == right.raw_text {
        if moved_order {
            return (
                SemanticDeltaKind::Moved,
                format!(
                    "Moved L{} -> R{}",
                    left.line_range.start + 1,
                    right.line_range.start + 1
                ),
            );
        }
        return (SemanticDeltaKind::Unchanged, "Unchanged".into());
    }

    if left.canonical_with_comments == right.canonical_with_comments {
        if moved_order {
            return (
                SemanticDeltaKind::Moved,
                format!(
                    "Moved & reformatted L{} -> R{}",
                    left.line_range.start + 1,
                    right.line_range.start + 1
                ),
            );
        }
        return (SemanticDeltaKind::FormattingOnly, "Formatting only".into());
    }

    if left.canonical_ast == right.canonical_ast {
        if moved_order {
            return (
                SemanticDeltaKind::Moved,
                format!(
                    "Moved (comment edits) L{} -> R{}",
                    left.line_range.start + 1,
                    right.line_range.start + 1
                ),
            );
        }
        return (SemanticDeltaKind::CommentOnly, "Comment only".into());
    }

    let summary = if moved_order {
        format!(
            "Modified & relocated L{} -> R{}",
            left.line_range.start + 1,
            right.line_range.start + 1
        )
    } else {
        "Semantic body modified".into()
    };
    (SemanticDeltaKind::Modified, summary)
}

fn symbol_only_node(sym: &AstSymbol, is_removed: bool) -> AstOutlineNode {
    let delta = if sym.kind == SymbolKind::Comment {
        SemanticDeltaKind::CommentOnly
    } else if is_removed {
        SemanticDeltaKind::Removed
    } else {
        SemanticDeltaKind::Added
    };
    AstOutlineNode {
        name: sym.name.clone(),
        qualified_name: sym.qualified_name.clone(),
        kind: sym.kind,
        delta,
        left_lines: is_removed.then(|| sym.line_range.clone()),
        right_lines: (!is_removed).then(|| sym.line_range.clone()),
        summary: if is_removed {
            "Removed".into()
        } else {
            "Added".into()
        },
        children: sym
            .children
            .iter()
            .map(|c| symbol_only_node(c, is_removed))
            .collect(),
    }
}

/// Compute the set of `left_idx` belonging to the longest increasing subsequence of `right_idx`.
fn lis_left_indices(pairs: &[(usize, usize)]) -> HashSet<usize> {
    if pairs.is_empty() {
        return HashSet::new();
    }
    let mut tails: Vec<usize> = Vec::with_capacity(pairs.len());
    let mut prev: Vec<Option<usize>> = vec![None; pairs.len()];

    for (i, &(_, r_idx)) in pairs.iter().enumerate() {
        let pos = tails.partition_point(|&ti| pairs[ti].1 < r_idx);
        if pos > 0 {
            prev[i] = Some(tails[pos - 1]);
        }
        if pos == tails.len() {
            tails.push(i);
        } else {
            tails[pos] = i;
        }
    }

    let mut set = HashSet::with_capacity(tails.len());
    let mut cur = tails.last().copied();
    while let Some(idx) = cur {
        set.insert(pairs[idx].0);
        cur = prev[idx];
    }
    set
}

fn accumulate_stats(nodes: &[AstOutlineNode], stats: &mut AstDiffStats) {
    for node in nodes {
        stats.total_symbols += 1;
        match node.delta {
            SemanticDeltaKind::Unchanged => stats.unchanged += 1,
            SemanticDeltaKind::Added => stats.added += 1,
            SemanticDeltaKind::Removed => stats.removed += 1,
            SemanticDeltaKind::Modified => stats.modified += 1,
            SemanticDeltaKind::Moved => stats.moved += 1,
            SemanticDeltaKind::FormattingOnly => stats.formatting_only += 1,
            SemanticDeltaKind::CommentOnly => stats.comment_only += 1,
        }
        accumulate_stats(&node.children, stats);
    }
}

fn filter_outline_nodes(nodes: &[AstOutlineNode], options: &AstDiffOptions) -> Vec<AstOutlineNode> {
    let mut out = Vec::new();
    for node in nodes {
        let filtered_children = filter_outline_nodes(&node.children, options);
        let hidden = match node.delta {
            SemanticDeltaKind::FormattingOnly => options.hide_formatting_only,
            SemanticDeltaKind::CommentOnly => options.hide_comment_only,
            SemanticDeltaKind::Unchanged => options.hide_unchanged,
            _ => false,
        };
        if !hidden || !filtered_children.is_empty() {
            let mut cloned = node.clone();
            cloned.children = filtered_children;
            out.push(cloned);
        }
    }
    out
}

fn flatten_nodes(nodes: &[AstOutlineNode], depth: usize, out: &mut Vec<FlatOutlineItem>) {
    for node in nodes {
        out.push(FlatOutlineItem {
            depth,
            name: node.name.clone(),
            qualified_name: node.qualified_name.clone(),
            kind: node.kind,
            delta: node.delta,
            left_lines: node.left_lines.clone(),
            right_lines: node.right_lines.clone(),
            summary: node.summary.clone(),
        });
        flatten_nodes(&node.children, depth + 1, out);
    }
}

fn collect_suppressed_lines(
    nodes: &[AstOutlineNode],
    options: &AstDiffOptions,
    left_out: &mut HashSet<usize>,
    right_out: &mut HashSet<usize>,
) {
    for node in nodes {
        let suppress = (node.delta == SemanticDeltaKind::FormattingOnly
            && options.hide_formatting_only)
            || (node.delta == SemanticDeltaKind::CommentOnly && options.hide_comment_only);
        if suppress {
            if let Some(ref lr) = node.left_lines {
                for l in lr.clone() {
                    left_out.insert(l);
                }
            }
            if let Some(ref rr) = node.right_lines {
                for r in rr.clone() {
                    right_out.insert(r);
                }
            }
        }
        collect_suppressed_lines(&node.children, options, left_out, right_out);
    }
}
