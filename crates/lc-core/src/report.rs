use std::fmt::Write as _;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::CoreResult;
use crate::model::{DiffKind, ItemStatus, SessionKind};
use crate::theme::{ThemeId, ThemePalette};

/// High-level counts summarized at the top of an exported comparison report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportSummary {
    pub total_items: usize,
    pub equal: usize,
    pub added: usize,
    pub removed: usize,
    pub modified: usize,
    pub moved: usize,
    pub conflicts: usize,
}

/// A single diff line inside a text hunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportDiffLine {
    pub kind: DiffKind,
    pub old_line: Option<usize>,
    pub new_line: Option<usize>,
    pub content: String,
}

/// A contiguous hunk in a text comparison report (also used for unified patch output).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportTextHunk {
    pub old_start: usize,
    pub old_count: usize,
    pub new_start: usize,
    pub new_count: usize,
    #[serde(default)]
    pub context_header: Option<String>,
    pub lines: Vec<ReportDiffLine>,
}

/// A row in a folder comparison report section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportFolderEntry {
    pub relative_path: String,
    pub status: ItemStatus,
    pub left_size: Option<u64>,
    pub right_size: Option<u64>,
    pub detail: String,
}

/// A row in a table/CSV/Excel comparison report section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportTableRow {
    pub key: String,
    pub kind: DiffKind,
    pub cells: Vec<String>,
}

/// Structured section variants inside a [`ReportDocument`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ReportSection {
    TextDiff {
        left_path: String,
        right_path: String,
        hunks: Vec<ReportTextHunk>,
    },
    FolderEntries {
        entries: Vec<ReportFolderEntry>,
    },
    TableDiff {
        sheet_name: Option<String>,
        headers: Vec<String>,
        rows: Vec<ReportTableRow>,
    },
    KeyValueDiff {
        heading: String,
        rows: Vec<(String, String, String, DiffKind)>,
    },
}

/// Unified comparison report document passed to HTML, Markdown, JSON, and Unified Patch exporters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportDocument {
    pub title: String,
    pub kind: SessionKind,
    pub generated_at: DateTime<Utc>,
    pub left_label: String,
    pub right_label: String,
    pub summary: ReportSummary,
    pub sections: Vec<ReportSection>,
}

impl ReportDocument {
    pub fn new(
        title: impl Into<String>,
        kind: SessionKind,
        left_label: impl Into<String>,
        right_label: impl Into<String>,
    ) -> Self {
        Self {
            title: title.into(),
            kind,
            generated_at: Utc::now(),
            left_label: left_label.into(),
            right_label: right_label.into(),
            summary: ReportSummary::default(),
            sections: Vec::new(),
        }
    }
}

/// Export a self-contained HTML5 report with embedded Precision Graphite CSS (no external CDN assets).
pub fn export_html_report(doc: &ReportDocument) -> String {
    export_html_report_with_theme(doc, ThemeId::PrecisionLight.palette())
}

/// Export a self-contained HTML5 report styled with any [`ThemePalette`].
pub fn export_html_report_with_theme(doc: &ReportDocument, palette: ThemePalette) -> String {
    let mut out = String::with_capacity(4096);
    let _ = writeln!(out, "<!DOCTYPE html>");
    let _ = writeln!(out, "<html lang=\"en\">");
    let _ = writeln!(out, "<head>");
    let _ = writeln!(out, "  <meta charset=\"UTF-8\">");
    let _ = writeln!(
        out,
        "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">"
    );
    let _ = writeln!(out, "  <title>{}</title>", escape_html(&doc.title));
    let _ = writeln!(out, "  <style>");
    let _ = writeln!(
        out,
        "    :root {{ --bg: {}; --panel: {}; --editor: {}; --border: {}; --text: {}; --muted: {}; --accent: {}; --add-bg: {}; --add-fg: {}; --del-bg: {}; --del-fg: {}; --mod-bg: {}; --mod-fg: {}; --move-bg: {}; --move-fg: {}; --conflict-bg: {}; --conflict-fg: {}; }}",
        palette.window_bg.to_css(),
        palette.panel_bg.to_css(),
        palette.editor_bg.to_css(),
        palette.border.to_css(),
        palette.text_primary.to_css(),
        palette.text_secondary.to_css(),
        palette.accent.to_css(),
        palette.diff_add_bg.to_css(),
        palette.diff_add_fg.to_css(),
        palette.diff_del_bg.to_css(),
        palette.diff_del_fg.to_css(),
        palette.diff_mod_bg.to_css(),
        palette.diff_mod_fg.to_css(),
        palette.diff_move_bg.to_css(),
        palette.diff_move_fg.to_css(),
        palette.diff_conflict_bg.to_css(),
        palette.diff_conflict_fg.to_css(),
    );
    let _ = writeln!(
        out,
        "    * {{ box-sizing: border-box; }}
    body {{ margin: 0; padding: 24px; background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; font-size: 13px; line-height: 1.5; }}
    .container {{ max-width: 1280px; margin: 0 auto; }}
    header {{ background: var(--panel); border: 1px solid var(--border); border-radius: 6px; padding: 16px 20px; margin-bottom: 16px; }}
    h1 {{ margin: 0 0 8px 0; font-size: 18px; font-weight: 600; }}
    .meta {{ color: var(--muted); font-size: 12px; display: flex; flex-wrap: wrap; gap: 16px; }}
    .badges {{ display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; font-variant-numeric: tabular-nums; }}
    .badge {{ padding: 2px 8px; border-radius: 4px; border: 1px solid var(--border); font-size: 12px; font-weight: 500; }}
    .badge.add {{ background: var(--add-bg); color: var(--add-fg); }}
    .badge.del {{ background: var(--del-bg); color: var(--del-fg); }}
    .badge.mod {{ background: var(--mod-bg); color: var(--mod-fg); }}
    .badge.move {{ background: var(--move-bg); color: var(--move-fg); }}
    .badge.conflict {{ background: var(--conflict-bg); color: var(--conflict-fg); }}
    section {{ background: var(--panel); border: 1px solid var(--border); border-radius: 6px; margin-bottom: 16px; overflow: hidden; }}
    .section-head {{ padding: 10px 16px; border-bottom: 1px solid var(--border); font-weight: 600; font-size: 13px; }}
    table {{ width: 100%; border-collapse: collapse; font-variant-numeric: tabular-nums; }}
    th, td {{ padding: 6px 10px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
    th {{ background: var(--bg); color: var(--muted); font-weight: 600; font-size: 12px; }}
    .code-table {{ font-family: 'Cascadia Code', 'JetBrains Mono', Consolas, monospace; font-size: 12px; background: var(--editor); }}
    .code-table td {{ padding: 2px 8px; border-bottom: none; white-space: pre-wrap; word-break: break-all; }}
    .ln {{ width: 52px; text-align: right; color: var(--muted); user-select: none; border-right: 1px solid var(--border); }}
    .sig {{ width: 20px; text-align: center; user-select: none; font-weight: 600; }}
    .hunk-row td {{ background: var(--bg); color: var(--accent); padding: 4px 10px; border-top: 1px solid var(--border); border-bottom: 1px solid var(--border); }}
    tr.added {{ background: var(--add-bg); }}
    tr.added .sig {{ color: var(--add-fg); }}
    tr.removed {{ background: var(--del-bg); }}
    tr.removed .sig {{ color: var(--del-fg); }}
    tr.modified {{ background: var(--mod-bg); }}
    tr.modified .sig {{ color: var(--mod-fg); }}
    tr.moved {{ background: var(--move-bg); }}
    tr.moved .sig {{ color: var(--move-fg); }}
    tr.conflict {{ background: var(--conflict-bg); }}
    tr.conflict .sig {{ color: var(--conflict-fg); }}"
    );
    let _ = writeln!(out, "  </style>");
    let _ = writeln!(out, "</head>");
    let _ = writeln!(out, "<body>");
    let _ = writeln!(out, "<div class=\"container\">");
    let _ = writeln!(out, "  <header>");
    let _ = writeln!(out, "    <h1>{}</h1>", escape_html(&doc.title));
    let _ = writeln!(
        out,
        "    <div class=\"meta\"><span>Left: <strong>{}</strong></span><span>Right: <strong>{}</strong></span><span>Generated: {}</span></div>",
        escape_html(&doc.left_label),
        escape_html(&doc.right_label),
        doc.generated_at.to_rfc3339()
    );
    let _ = writeln!(out, "    <div class=\"badges\">");
    let _ = writeln!(
        out,
        "      <span class=\"badge\">Total: {}</span>",
        doc.summary.total_items
    );
    let _ = writeln!(
        out,
        "      <span class=\"badge\">Equal: {}</span>",
        doc.summary.equal
    );
    let _ = writeln!(
        out,
        "      <span class=\"badge add\">+ Added: {}</span>",
        doc.summary.added
    );
    let _ = writeln!(
        out,
        "      <span class=\"badge del\">- Removed: {}</span>",
        doc.summary.removed
    );
    let _ = writeln!(
        out,
        "      <span class=\"badge mod\">~ Modified: {}</span>",
        doc.summary.modified
    );
    if doc.summary.moved > 0 {
        let _ = writeln!(
            out,
            "      <span class=\"badge move\">Moved: {}</span>",
            doc.summary.moved
        );
    }
    if doc.summary.conflicts > 0 {
        let _ = writeln!(
            out,
            "      <span class=\"badge conflict\">Conflicts: {}</span>",
            doc.summary.conflicts
        );
    }
    let _ = writeln!(out, "    </div>");
    let _ = writeln!(out, "  </header>");

    for section in &doc.sections {
        match section {
            ReportSection::TextDiff {
                left_path,
                right_path,
                hunks,
            } => {
                let _ = writeln!(out, "  <section>");
                let _ = writeln!(
                    out,
                    "    <div class=\"section-head\">{} &harr; {}</div>",
                    escape_html(left_path),
                    escape_html(right_path)
                );
                let _ = writeln!(out, "    <table class=\"code-table\"><tbody>");
                for hunk in hunks {
                    let header_suffix = hunk
                        .context_header
                        .as_deref()
                        .map(|h| format!(" {}", escape_html(h)))
                        .unwrap_or_default();
                    let _ = writeln!(
                        out,
                        "      <tr class=\"hunk-row\"><td colspan=\"4\">@@ -{},{} +{},{} @@{}</td></tr>",
                        hunk.old_start, hunk.old_count, hunk.new_start, hunk.new_count, header_suffix
                    );
                    for line in &hunk.lines {
                        let (cls, sig) = diff_kind_html_class_and_sig(line.kind);
                        let old_ln = line.old_line.map(|n| n.to_string()).unwrap_or_default();
                        let new_ln = line.new_line.map(|n| n.to_string()).unwrap_or_default();
                        let _ = writeln!(
                            out,
                            "      <tr class=\"{cls}\"><td class=\"ln\">{old_ln}</td><td class=\"ln\">{new_ln}</td><td class=\"sig\">{sig}</td><td>{}</td></tr>",
                            escape_html(&line.content)
                        );
                    }
                }
                let _ = writeln!(out, "    </tbody></table>");
                let _ = writeln!(out, "  </section>");
            }
            ReportSection::FolderEntries { entries } => {
                let _ = writeln!(out, "  <section>");
                let _ = writeln!(out, "    <div class=\"section-head\">Folder Comparison</div>");
                let _ = writeln!(
                    out,
                    "    <table><thead><tr><th>Path</th><th>Status</th><th>Left Size</th><th>Right Size</th><th>Detail</th></tr></thead><tbody>"
                );
                for entry in entries {
                    let cls = item_status_html_class(entry.status);
                    let ls = entry
                        .left_size
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "-".into());
                    let rs = entry
                        .right_size
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "-".into());
                    let _ = writeln!(
                        out,
                        "      <tr class=\"{cls}\"><td>{}</td><td>{:?}</td><td>{ls}</td><td>{rs}</td><td>{}</td></tr>",
                        escape_html(&entry.relative_path),
                        entry.status,
                        escape_html(&entry.detail)
                    );
                }
                let _ = writeln!(out, "    </tbody></table>");
                let _ = writeln!(out, "  </section>");
            }
            ReportSection::TableDiff {
                sheet_name,
                headers,
                rows,
            } => {
                let heading = sheet_name
                    .as_deref()
                    .map(|s| format!("Table: {}", escape_html(s)))
                    .unwrap_or_else(|| "Table Comparison".into());
                let _ = writeln!(out, "  <section>");
                let _ = writeln!(out, "    <div class=\"section-head\">{heading}</div>");
                let _ = writeln!(out, "    <table><thead><tr><th>Key</th><th>Status</th>");
                for h in headers {
                    let _ = write!(out, "<th>{}</th>", escape_html(h));
                }
                let _ = writeln!(out, "</tr></thead><tbody>");
                for row in rows {
                    let (cls, _) = diff_kind_html_class_and_sig(row.kind);
                    let _ = write!(
                        out,
                        "      <tr class=\"{cls}\"><td>{}</td><td>{:?}</td>",
                        escape_html(&row.key),
                        row.kind
                    );
                    for c in &row.cells {
                        let _ = write!(out, "<td>{}</td>", escape_html(c));
                    }
                    let _ = writeln!(out, "</tr>");
                }
                let _ = writeln!(out, "    </tbody></table>");
                let _ = writeln!(out, "  </section>");
            }
            ReportSection::KeyValueDiff { heading, rows } => {
                let _ = writeln!(out, "  <section>");
                let _ = writeln!(
                    out,
                    "    <div class=\"section-head\">{}</div>",
                    escape_html(heading)
                );
                let _ = writeln!(
                    out,
                    "    <table><thead><tr><th>Key</th><th>Left</th><th>Right</th><th>Status</th></tr></thead><tbody>"
                );
                for (k, left, right, kind) in rows {
                    let (cls, _) = diff_kind_html_class_and_sig(*kind);
                    let _ = writeln!(
                        out,
                        "      <tr class=\"{cls}\"><td>{}</td><td>{}</td><td>{}</td><td>{:?}</td></tr>",
                        escape_html(k),
                        escape_html(left),
                        escape_html(right),
                        kind
                    );
                }
                let _ = writeln!(out, "    </tbody></table>");
                let _ = writeln!(out, "  </section>");
            }
        }
    }

    let _ = writeln!(out, "</div>");
    let _ = writeln!(out, "</body>");
    let _ = writeln!(out, "</html>");
    out
}

/// Export a clean GitHub-Flavored Markdown report.
pub fn export_markdown_report(doc: &ReportDocument) -> String {
    let mut out = String::with_capacity(2048);
    let _ = writeln!(out, "# {}\n", doc.title);
    let _ = writeln!(out, "- **Left**: `{}`", doc.left_label);
    let _ = writeln!(out, "- **Right**: `{}`", doc.right_label);
    let _ = writeln!(out, "- **Generated**: `{}`", doc.generated_at.to_rfc3339());
    let _ = writeln!(
        out,
        "- **Summary**: total={}, equal={}, added={}, removed={}, modified={}, moved={}, conflicts={}\n",
        doc.summary.total_items,
        doc.summary.equal,
        doc.summary.added,
        doc.summary.removed,
        doc.summary.modified,
        doc.summary.moved,
        doc.summary.conflicts,
    );

    for section in &doc.sections {
        match section {
            ReportSection::TextDiff {
                left_path,
                right_path,
                hunks,
            } => {
                let _ = writeln!(out, "## `{left_path}` <-> `{right_path}`\n");
                let _ = writeln!(out, "```diff");
                let _ = writeln!(out, "--- {left_path}");
                let _ = writeln!(out, "+++ {right_path}");
                for hunk in hunks {
                    write_unified_hunk(&mut out, hunk);
                }
                let _ = writeln!(out, "```\n");
            }
            ReportSection::FolderEntries { entries } => {
                let _ = writeln!(out, "## Folder Entries\n");
                let _ = writeln!(out, "| Path | Status | Left Size | Right Size | Detail |");
                let _ = writeln!(out, "| --- | --- | ---: | ---: | --- |");
                for entry in entries {
                    let ls = entry
                        .left_size
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "-".into());
                    let rs = entry
                        .right_size
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "-".into());
                    let _ = writeln!(
                        out,
                        "| `{}` | {:?} | {} | {} | {} |",
                        escape_md_cell(&entry.relative_path),
                        entry.status,
                        ls,
                        rs,
                        escape_md_cell(&entry.detail)
                    );
                }
                let _ = writeln!(out);
            }
            ReportSection::TableDiff {
                sheet_name,
                headers,
                rows,
            } => {
                let title = sheet_name.as_deref().unwrap_or("Table Diff");
                let _ = writeln!(out, "## {title}\n");
                let _ = write!(out, "| Key | Status |");
                for h in headers {
                    let _ = write!(out, " {} |", escape_md_cell(h));
                }
                let _ = writeln!(out);
                let _ = write!(out, "| --- | --- |");
                for _ in headers {
                    let _ = write!(out, " --- |");
                }
                let _ = writeln!(out);
                for row in rows {
                    let _ = write!(out, "| {} | {:?} |", escape_md_cell(&row.key), row.kind);
                    for c in &row.cells {
                        let _ = write!(out, " {} |", escape_md_cell(c));
                    }
                    let _ = writeln!(out);
                }
                let _ = writeln!(out);
            }
            ReportSection::KeyValueDiff { heading, rows } => {
                let _ = writeln!(out, "## {heading}\n");
                let _ = writeln!(out, "| Key | Left | Right | Status |");
                let _ = writeln!(out, "| --- | --- | --- | --- |");
                for (k, l, r, kind) in rows {
                    let _ = writeln!(
                        out,
                        "| `{}` | `{}` | `{}` | {:?} |",
                        escape_md_cell(k),
                        escape_md_cell(l),
                        escape_md_cell(r),
                        kind
                    );
                }
                let _ = writeln!(out);
            }
        }
    }

    out
}

/// Export pretty-printed deterministic JSON report.
pub fn export_json_report(doc: &ReportDocument) -> CoreResult<String> {
    Ok(serde_json::to_string_pretty(doc)?)
}

/// Export a standard POSIX / `git apply`-compatible Unified Diff patch for all `TextDiff` sections.
pub fn export_unified_patch(doc: &ReportDocument) -> String {
    let mut out = String::new();
    for section in &doc.sections {
        if let ReportSection::TextDiff {
            left_path,
            right_path,
            hunks,
        } = section
        {
            let _ = writeln!(out, "--- a/{}", left_path.trim_start_matches('/'));
            let _ = writeln!(out, "+++ b/{}", right_path.trim_start_matches('/'));
            for hunk in hunks {
                write_unified_hunk(&mut out, hunk);
            }
        }
    }
    out
}

fn write_unified_hunk(out: &mut String, hunk: &ReportTextHunk) {
    match hunk.context_header.as_deref() {
        Some(hdr) if !hdr.is_empty() => {
            let _ = writeln!(
                out,
                "@@ -{},{} +{},{} @@ {}",
                hunk.old_start, hunk.old_count, hunk.new_start, hunk.new_count, hdr
            );
        }
        _ => {
            let _ = writeln!(
                out,
                "@@ -{},{} +{},{} @@",
                hunk.old_start, hunk.old_count, hunk.new_start, hunk.new_count
            );
        }
    }
    for line in &hunk.lines {
        let prefix = match line.kind {
            DiffKind::Unchanged => ' ',
            DiffKind::Added => '+',
            DiffKind::Removed => '-',
            DiffKind::Modified => '~',
            DiffKind::Moved => ' ',
            DiffKind::Conflict => '!',
        };
        let _ = writeln!(out, "{prefix}{}", line.content);
    }
}

fn diff_kind_html_class_and_sig(kind: DiffKind) -> (&'static str, &'static str) {
    match kind {
        DiffKind::Unchanged => ("unchanged", " "),
        DiffKind::Added => ("added", "+"),
        DiffKind::Removed => ("removed", "-"),
        DiffKind::Modified => ("modified", "~"),
        DiffKind::Moved => ("moved", "&harr;"),
        DiffKind::Conflict => ("conflict", "!"),
    }
}

fn item_status_html_class(status: ItemStatus) -> &'static str {
    match status {
        ItemStatus::LeftOnly => "removed",
        ItemStatus::RightOnly => "added",
        ItemStatus::LeftNewer
        | ItemStatus::RightNewer
        | ItemStatus::Different
        | ItemStatus::BinaryDifferent => "modified",
        ItemStatus::Error => "conflict",
        _ => "unchanged",
    }
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn escape_md_cell(input: &str) -> String {
    input.replace('|', "\\|").replace('\n', " ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_doc() -> ReportDocument {
        let mut doc = ReportDocument::new(
            "Sample Diff <script>alert(1)</script>",
            SessionKind::TextCompare,
            "src/lib.rs (old)",
            "src/lib.rs (new)",
        );
        doc.summary = ReportSummary {
            total_items: 4,
            equal: 2,
            added: 1,
            removed: 1,
            modified: 0,
            moved: 0,
            conflicts: 0,
        };
        doc.sections.push(ReportSection::TextDiff {
            left_path: "src/lib.rs".into(),
            right_path: "src/lib.rs".into(),
            hunks: vec![ReportTextHunk {
                old_start: 1,
                old_count: 3,
                new_start: 1,
                new_count: 3,
                context_header: Some("fn greet()".into()),
                lines: vec![
                    ReportDiffLine {
                        kind: DiffKind::Unchanged,
                        old_line: Some(1),
                        new_line: Some(1),
                        content: "fn greet() {".into(),
                    },
                    ReportDiffLine {
                        kind: DiffKind::Removed,
                        old_line: Some(2),
                        new_line: None,
                        content: "    println!(\"old\");".into(),
                    },
                    ReportDiffLine {
                        kind: DiffKind::Added,
                        old_line: None,
                        new_line: Some(2),
                        content: "    println!(\"new\");".into(),
                    },
                    ReportDiffLine {
                        kind: DiffKind::Unchanged,
                        old_line: Some(3),
                        new_line: Some(3),
                        content: "}".into(),
                    },
                ],
            }],
        });
        doc
    }

    #[test]
    fn html_report_is_self_contained_and_escapes_xss() {
        let html = export_html_report(&sample_doc());
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("@@ -1,3 +1,3 @@ fn greet()"));
        assert!(html.contains("tr.added"));
    }

    #[test]
    fn markdown_json_and_unified_patch_exports() {
        let doc = sample_doc();

        let md = export_markdown_report(&doc);
        assert!(md.contains("```diff"));
        assert!(md.contains("-    println!(\"old\");"));
        assert!(md.contains("+    println!(\"new\");"));

        let json = export_json_report(&doc).unwrap();
        let decoded: ReportDocument = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, doc);

        let patch = export_unified_patch(&doc);
        assert!(patch.contains("--- a/src/lib.rs"));
        assert!(patch.contains("+++ b/src/lib.rs"));
        assert!(patch.contains("@@ -1,3 +1,3 @@ fn greet()"));
        assert!(patch.contains("-    println!(\"old\");"));
        assert!(patch.contains("+    println!(\"new\");"));
    }
}
