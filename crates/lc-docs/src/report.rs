//! Self-contained forensic report exporters (HTML5 with Precision Graphite / Warm Eye-Care
//! theme palettes, GitHub-Flavored Markdown, and deterministic JSON) for [`DocCompareReport`].

use std::fmt::Write as _;

use lc_core::{Locale, ThemeId, tr};
use lc_diff::{InlineSpan, InlineTag};

use crate::DocsResult;
use crate::diff::{DocBlockDiff, DocBlockStatus, DocCompareReport};

/// Export a self-contained HTML5 office/PDF forensic comparison report styled with `theme`
/// and localized in `locale` (zero external CDN assets, complete HTML XSS escaping).
pub fn export_doc_html(report: &DocCompareReport, theme: ThemeId, locale: Locale) -> String {
    let palette = theme.palette();
    let title = tr(locale, "doc.title");
    let lang_attr = locale.code();
    let is_zh = locale == Locale::ZhCn;

    let mut out = String::with_capacity(8192);
    let _ = writeln!(out, "<!DOCTYPE html>");
    let _ = writeln!(out, "<html lang=\"{lang_attr}\">");
    let _ = writeln!(out, "<head>");
    let _ = writeln!(out, "  <meta charset=\"UTF-8\">");
    let _ = writeln!(
        out,
        "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">"
    );
    let _ = writeln!(
        out,
        "  <title>{} — {} vs {}</title>",
        escape_html(title),
        escape_html(&report.left.file_name),
        escape_html(&report.right.file_name)
    );
    let _ = writeln!(out, "  <style>");
    let _ = writeln!(
        out,
        "    :root {{ --bg: {}; --panel: {}; --editor: {}; --border: {}; --text: {}; --muted: {}; --accent: {}; --danger: {}; --warn: {}; --ok: {}; --add-bg: {}; --add-inline: {}; --add-fg: {}; --del-bg: {}; --del-inline: {}; --del-fg: {}; --mod-bg: {}; --mod-fg: {}; }}",
        palette.window_bg.to_css(),
        palette.panel_bg.to_css(),
        palette.editor_bg.to_css(),
        palette.border.to_css(),
        palette.text_primary.to_css(),
        palette.text_secondary.to_css(),
        palette.accent.to_css(),
        palette.danger.to_css(),
        palette.warning.to_css(),
        palette.success.to_css(),
        palette.diff_add_bg.to_css(),
        palette.diff_add_inline_bg.to_css(),
        palette.diff_add_fg.to_css(),
        palette.diff_del_bg.to_css(),
        palette.diff_del_inline_bg.to_css(),
        palette.diff_del_fg.to_css(),
        palette.diff_mod_bg.to_css(),
        palette.diff_mod_fg.to_css(),
    );
    let _ = writeln!(
        out,
        "    * {{ box-sizing: border-box; }}
    body {{ margin: 0; padding: 24px; background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; font-size: 13px; line-height: 1.55; }}
    .container {{ max-width: 1340px; margin: 0 auto; }}
    header {{ background: var(--panel); border: 1px solid var(--border); border-radius: 6px; padding: 18px 20px; margin-bottom: 16px; }}
    h1 {{ margin: 0 0 8px 0; font-size: 19px; font-weight: 600; }}
    .meta {{ color: var(--muted); font-size: 12px; display: flex; flex-wrap: wrap; gap: 16px; }}
    .mono {{ font-family: 'Cascadia Code', 'JetBrains Mono', Consolas, monospace; font-size: 11.5px; word-break: break-all; }}
    .alert {{ margin-top: 12px; padding: 10px 14px; border-radius: 5px; border: 1px solid var(--warn); background: var(--mod-bg); color: var(--mod-fg); font-weight: 600; }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(165px, 1fr)); gap: 10px; margin-top: 14px; }}
    .kpi {{ background: var(--bg); border: 1px solid var(--border); border-radius: 5px; padding: 10px 12px; font-variant-numeric: tabular-nums; }}
    .kpi-label {{ color: var(--muted); font-size: 11px; }}
    .kpi-val {{ font-size: 15px; font-weight: 600; margin-top: 2px; }}
    section {{ background: var(--panel); border: 1px solid var(--border); border-radius: 6px; margin-bottom: 16px; overflow: hidden; }}
    .section-head {{ padding: 10px 16px; border-bottom: 1px solid var(--border); font-weight: 600; font-size: 13px; display: flex; justify-content: space-between; align-items: center; }}
    table {{ width: 100%; border-collapse: collapse; font-variant-numeric: tabular-nums; }}
    th, td {{ padding: 7px 10px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
    th {{ background: var(--bg); color: var(--muted); font-weight: 600; font-size: 12px; }}
    .block-cell {{ white-space: pre-wrap; word-break: break-word; width: 42%; background: var(--editor); }}
    .notes-box {{ margin-top: 6px; padding: 5px 8px; border-left: 3px solid var(--accent); background: var(--panel); font-size: 12px; color: var(--muted); }}
    .badge {{ display: inline-block; padding: 1px 7px; border-radius: 4px; font-size: 11px; font-weight: 600; border: 1px solid var(--border); }}
    .badge.add {{ background: var(--add-bg); color: var(--add-fg); }}
    .badge.del {{ background: var(--del-bg); color: var(--del-fg); }}
    .badge.mod {{ background: var(--mod-bg); color: var(--mod-fg); }}
    .badge.warn {{ background: var(--del-bg); color: var(--del-fg); border-color: var(--danger); }}
    tr.added td.block-cell {{ background: var(--add-bg); }}
    tr.removed td.block-cell {{ background: var(--del-bg); }}
    tr.modified td.block-cell {{ background: var(--mod-bg); }}
    tr.changed {{ background: var(--mod-bg); }}
    ins.w-ins {{ background: var(--add-inline); color: var(--add-fg); text-decoration: none; border-radius: 2px; padding: 0 2px; }}
    del.w-del {{ background: var(--del-inline); color: var(--del-fg); text-decoration: line-through; border-radius: 2px; padding: 0 2px; }}"
    );
    let _ = writeln!(out, "  </style>");
    let _ = writeln!(out, "</head>");
    let _ = writeln!(out, "<body>");
    let _ = writeln!(out, "<div class=\"container\">");

    // 1. Header & Chain-of-Custody
    let _ = writeln!(out, "  <header>");
    let _ = writeln!(out, "    <h1>{}</h1>", escape_html(title));
    let _ = writeln!(
        out,
        "    <div class=\"meta\"><span>{}: <strong>{}</strong> [{}] ({} B)</span><span>{}: <strong>{}</strong> [{}] ({} B)</span><span>{}: {}</span></div>",
        if is_zh { "左侧文档" } else { "Left Document" },
        escape_html(&report.left.file_name),
        report.left.format.as_str(),
        report.left.file_size,
        if is_zh { "右侧文档" } else { "Right Document" },
        escape_html(&report.right.file_name),
        report.right.format.as_str(),
        report.right.file_size,
        if is_zh { "生成时间" } else { "Generated" },
        report.generated_at.to_rfc3339()
    );
    let _ = writeln!(
        out,
        "    <div class=\"meta mono\" style=\"margin-top:6px;\"><span>L SHA-256: {}</span><span>R SHA-256: {}</span></div>",
        escape_html(&report.left_sha256),
        escape_html(&report.right_sha256)
    );
    let _ = writeln!(
        out,
        "    <div class=\"meta mono\" style=\"margin-top:2px;\"><span>L BLAKE3: {}</span><span>R BLAKE3: {}</span></div>",
        escape_html(&report.left_blake3),
        escape_html(&report.right_blake3)
    );

    if report.summary.forensic_tamper_flags > 0 {
        let _ = writeln!(
            out,
            "    <div class=\"alert\">[!] {} ({})</div>",
            if is_zh {
                "检测到关键元数据变更（作者 / 修改时间 / 生成器等取证属性发生变化）"
            } else {
                "Forensic Metadata Provenance Changes Detected (Author / ModDate / Producer modified)"
            },
            report.summary.forensic_tamper_flags
        );
    }

    let _ = writeln!(out, "    <div class=\"kpis\">");
    write_kpi(
        &mut out,
        if is_zh { "整体相似度" } else { "Overall Similarity" },
        &format!("{:.1}%", report.summary.overall_similarity * 100.0),
    );
    write_kpi(
        &mut out,
        if is_zh { "结构块统计" } else { "Block Changes" },
        &format!(
            "={} / ~{} / +{} / -{}",
            report.summary.equal_blocks,
            report.summary.modified_blocks,
            report.summary.added_blocks,
            report.summary.removed_blocks
        ),
    );
    write_kpi(
        &mut out,
        tr(locale, "doc.metadata"),
        &format!(
            "{} {}",
            report.summary.metadata_changed_count,
            if is_zh { "项变更" } else { "changed" }
        ),
    );
    write_kpi(
        &mut out,
        if is_zh { "修订痕迹 (w:ins/w:del)" } else { "Tracked Changes" },
        &format!(
            "L: {} / R: {}",
            report.summary.left_tracked_changes, report.summary.right_tracked_changes
        ),
    );
    write_kpi(
        &mut out,
        if is_zh { "审阅批注" } else { "Reviewer Comments" },
        &format!(
            "L: {} / R: {}",
            report.summary.left_comments, report.summary.right_comments
        ),
    );
    let _ = writeln!(out, "    </div>");
    let _ = writeln!(out, "  </header>");

    // 2. Metadata Diff Table
    let _ = writeln!(out, "  <section>");
    let _ = writeln!(
        out,
        "    <div class=\"section-head\"><span>{}</span><span>{} / {}</span></div>",
        escape_html(tr(locale, "doc.metadata")),
        report.summary.metadata_changed_count,
        report.metadata_diffs.len()
    );
    let _ = writeln!(out, "    <table>");
    let _ = writeln!(
        out,
        "      <thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead>",
        if is_zh { "属性" } else { "Property" },
        if is_zh { "左侧值" } else { "Left" },
        if is_zh { "右侧值" } else { "Right" },
        if is_zh { "状态" } else { "Status" }
    );
    let _ = writeln!(out, "      <tbody>");
    for m in &report.metadata_diffs {
        let row_cls = if m.changed { " class=\"changed\"" } else { "" };
        let status_badge = if m.forensic_flag {
            format!(
                "<span class=\"badge warn\">{}</span>",
                if is_zh { "取证告警" } else { "FORENSIC DIFF" }
            )
        } else if m.changed {
            format!(
                "<span class=\"badge mod\">{}</span>",
                if is_zh { "已修改" } else { "Changed" }
            )
        } else {
            format!(
                "<span class=\"badge\">{}</span>",
                if is_zh { "一致" } else { "Equal" }
            )
        };
        let _ = writeln!(
            out,
            "        <tr{row_cls}><td><strong>{}</strong></td><td>{}</td><td>{}</td><td>{}</td></tr>",
            escape_html(&m.key),
            escape_html(m.left.as_deref().unwrap_or("—")),
            escape_html(m.right.as_deref().unwrap_or("—")),
            status_badge
        );
    }
    let _ = writeln!(out, "      </tbody>");
    let _ = writeln!(out, "    </table>");
    let _ = writeln!(out, "  </section>");

    // 3. Structured Content Diff
    let _ = writeln!(out, "  <section>");
    let _ = writeln!(
        out,
        "    <div class=\"section-head\"><span>{}</span><span>{} blocks</span></div>",
        escape_html(tr(locale, "doc.text_diff")),
        report.block_diffs.len()
    );
    let _ = writeln!(out, "    <table>");
    let _ = writeln!(
        out,
        "      <thead><tr><th>#</th><th>{}</th><th>{}</th><th>{}</th></tr></thead>",
        if is_zh { "类型 / 状态" } else { "Block / Status" },
        escape_html(&report.left.file_name),
        escape_html(&report.right.file_name)
    );
    let _ = writeln!(out, "      <tbody>");
    for bd in &report.block_diffs {
        render_block_diff_row(&mut out, bd, is_zh);
    }
    let _ = writeln!(out, "      </tbody>");
    let _ = writeln!(out, "    </table>");
    let _ = writeln!(out, "  </section>");

    // 4. Tracked Changes & Comments Audit Section
    if report.summary.left_tracked_changes > 0
        || report.summary.right_tracked_changes > 0
        || report.summary.left_comments > 0
        || report.summary.right_comments > 0
    {
        let _ = writeln!(out, "  <section>");
        let _ = writeln!(
            out,
            "    <div class=\"section-head\"><span>{}</span></div>",
            if is_zh {
                "Word 修订记录 (w:ins / w:del) 与审阅批注"
            } else {
                "Word Tracked Changes (w:ins / w:del) & Reviewer Comments"
            }
        );
        if report.summary.left_tracked_changes > 0 || report.summary.right_tracked_changes > 0 {
            let _ = writeln!(out, "    <table>");
            let _ = writeln!(
                out,
                "      <thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead>",
                if is_zh { "来源" } else { "Side" },
                if is_zh { "类型" } else { "Kind" },
                if is_zh { "作者" } else { "Author" },
                if is_zh { "日期" } else { "Date" },
                if is_zh { "修订文本" } else { "Revision Text" }
            );
            let _ = writeln!(out, "      <tbody>");
            for tc in &report.tracked_changes_diff.left_only {
                write_tracked_change_row(&mut out, "Left Only", tc);
            }
            for tc in &report.tracked_changes_diff.common {
                write_tracked_change_row(&mut out, "Both", tc);
            }
            for tc in &report.tracked_changes_diff.right_only {
                write_tracked_change_row(&mut out, "Right Only", tc);
            }
            let _ = writeln!(out, "      </tbody>");
            let _ = writeln!(out, "    </table>");
        }
        if report.summary.left_comments > 0 || report.summary.right_comments > 0 {
            let _ = writeln!(out, "    <table>");
            let _ = writeln!(
                out,
                "      <thead><tr><th>{}</th><th>ID</th><th>{}</th><th>{}</th><th>{}</th></tr></thead>",
                if is_zh { "来源" } else { "Side" },
                if is_zh { "批注者" } else { "Author" },
                if is_zh { "日期" } else { "Date" },
                if is_zh { "批注内容" } else { "Comment" }
            );
            let _ = writeln!(out, "      <tbody>");
            for c in &report.comments_diff.left_only {
                write_comment_row(&mut out, "Left Only", c);
            }
            for c in &report.comments_diff.common {
                write_comment_row(&mut out, "Both", c);
            }
            for c in &report.comments_diff.right_only {
                write_comment_row(&mut out, "Right Only", c);
            }
            let _ = writeln!(out, "      </tbody>");
            let _ = writeln!(out, "    </table>");
        }
        let _ = writeln!(out, "  </section>");
    }

    let _ = writeln!(out, "</div>");
    let _ = writeln!(out, "</body>");
    let _ = writeln!(out, "</html>");
    out
}

/// Export a clean GitHub-Flavored Markdown comparison report.
pub fn export_doc_markdown(report: &DocCompareReport) -> String {
    let mut out = String::with_capacity(4096);
    let _ = writeln!(
        out,
        "# Office Document Forensic Comparison Report\n"
    );
    let _ = writeln!(
        out,
        "- **Left**: `{}` ({}, {} bytes)\n  - SHA-256: `{}`\n  - BLAKE3: `{}`",
        report.left.file_name,
        report.left.format.as_str(),
        report.left.file_size,
        report.left_sha256,
        report.left_blake3
    );
    let _ = writeln!(
        out,
        "- **Right**: `{}` ({}, {} bytes)\n  - SHA-256: `{}`\n  - BLAKE3: `{}`",
        report.right.file_name,
        report.right.format.as_str(),
        report.right.file_size,
        report.right_sha256,
        report.right_blake3
    );
    let _ = writeln!(
        out,
        "- **Generated**: `{}`",
        report.generated_at.to_rfc3339()
    );
    let _ = writeln!(
        out,
        "- **Overall Similarity**: `{:.1}%` | Blocks: `{} equal`, `{} modified`, `{} added`, `{} removed` | Metadata Changed: `{}` (Forensic Flags: `{}`)\n",
        report.summary.overall_similarity * 100.0,
        report.summary.equal_blocks,
        report.summary.modified_blocks,
        report.summary.added_blocks,
        report.summary.removed_blocks,
        report.summary.metadata_changed_count,
        report.summary.forensic_tamper_flags
    );

    let _ = writeln!(out, "## Forensic Metadata Diff\n");
    let _ = writeln!(out, "| Property | Left | Right | Status |");
    let _ = writeln!(out, "| --- | --- | --- | --- |");
    for m in &report.metadata_diffs {
        let status = if m.forensic_flag {
            "FORENSIC DIFF"
        } else if m.changed {
            "Changed"
        } else {
            "Equal"
        };
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} |",
            escape_md_cell(&m.key),
            escape_md_cell(m.left.as_deref().unwrap_or("—")),
            escape_md_cell(m.right.as_deref().unwrap_or("—")),
            status
        );
    }

    let _ = writeln!(out, "\n## Structured Content Diff\n");
    for bd in &report.block_diffs {
        let header_label = bd
            .label
            .as_deref()
            .unwrap_or_else(|| bd.kind.as_str());
        let _ = writeln!(
            out,
            "### Block #{} [{} — {}] ({:.0}%)",
            bd.index + 1,
            header_label,
            bd.status.as_str(),
            bd.similarity * 100.0
        );
        match bd.status {
            DocBlockStatus::Equal => {
                if let Some(txt) = &bd.left_text {
                    let _ = writeln!(out, "\n{}\n", txt);
                }
            }
            DocBlockStatus::Added => {
                if let Some(txt) = &bd.right_text {
                    let _ = writeln!(out, "\n> **+ Added**: {}\n", txt.replace('\n', "\n> "));
                }
            }
            DocBlockStatus::Removed => {
                if let Some(txt) = &bd.left_text {
                    let _ = writeln!(out, "\n> **- Removed**: {}\n", txt.replace('\n', "\n> "));
                }
            }
            DocBlockStatus::Modified => {
                if let Some(inline) = &bd.inline_diff {
                    let _ = writeln!(
                        out,
                        "\n- **Left**: {}\n- **Right**: {}\n",
                        render_spans_markdown(&inline.left_spans),
                        render_spans_markdown(&inline.right_spans)
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "\n- **Left**: {}\n- **Right**: {}\n",
                        bd.left_text.as_deref().unwrap_or(""),
                        bd.right_text.as_deref().unwrap_or("")
                    );
                }
            }
        }
        if bd.left_notes.is_some() || bd.right_notes.is_some() {
            let _ = writeln!(
                out,
                "- *Speaker Notes (Left)*: {}",
                bd.left_notes.as_deref().unwrap_or("—")
            );
            let _ = writeln!(
                out,
                "- *Speaker Notes (Right)*: {}\n",
                bd.right_notes.as_deref().unwrap_or("—")
            );
        }
    }

    if report.summary.left_tracked_changes > 0 || report.summary.right_tracked_changes > 0 {
        let _ = writeln!(out, "## Word Tracked Changes (w:ins / w:del)\n");
        let _ = writeln!(out, "| Side | Kind | Author | Date | Text |");
        let _ = writeln!(out, "| --- | --- | --- | --- | --- |");
        for (side, list) in [
            ("Left Only", &report.tracked_changes_diff.left_only),
            ("Both", &report.tracked_changes_diff.common),
            ("Right Only", &report.tracked_changes_diff.right_only),
        ] {
            for tc in list {
                let _ = writeln!(
                    out,
                    "| {} | {} | {} | {} | {} |",
                    side,
                    tc.kind.as_str(),
                    escape_md_cell(tc.author.as_deref().unwrap_or("—")),
                    escape_md_cell(tc.date.as_deref().unwrap_or("—")),
                    escape_md_cell(&tc.text)
                );
            }
        }
        let _ = writeln!(out);
    }

    if report.summary.left_comments > 0 || report.summary.right_comments > 0 {
        let _ = writeln!(out, "## Reviewer Comments\n");
        let _ = writeln!(out, "| Side | ID | Author | Date | Comment |");
        let _ = writeln!(out, "| --- | --- | --- | --- | --- |");
        for (side, list) in [
            ("Left Only", &report.comments_diff.left_only),
            ("Both", &report.comments_diff.common),
            ("Right Only", &report.comments_diff.right_only),
        ] {
            for c in list {
                let _ = writeln!(
                    out,
                    "| {} | {} | {} | {} | {} |",
                    side,
                    escape_md_cell(&c.id),
                    escape_md_cell(c.author.as_deref().unwrap_or("—")),
                    escape_md_cell(c.date.as_deref().unwrap_or("—")),
                    escape_md_cell(&c.text)
                );
            }
        }
    }

    out
}

/// Export a deterministic pretty-printed JSON serialization of [`DocCompareReport`].
pub fn export_doc_json(report: &DocCompareReport) -> DocsResult<String> {
    Ok(serde_json::to_string_pretty(report)?)
}

fn write_kpi(out: &mut String, label: &str, value: &str) {
    let _ = writeln!(
        out,
        "      <div class=\"kpi\"><div class=\"kpi-label\">{}</div><div class=\"kpi-val\">{}</div></div>",
        escape_html(label),
        escape_html(value)
    );
}

fn render_block_diff_row(out: &mut String, bd: &DocBlockDiff, is_zh: bool) {
    let (row_cls, badge_cls) = match bd.status {
        DocBlockStatus::Equal => ("", ""),
        DocBlockStatus::Modified => (" class=\"modified\"", " mod"),
        DocBlockStatus::Added => (" class=\"added\"", " add"),
        DocBlockStatus::Removed => (" class=\"removed\"", " del"),
    };

    let left_html = match (&bd.inline_diff, &bd.left_text) {
        (Some(inline), _) => render_spans_html(&inline.left_spans),
        (None, Some(txt)) => escape_html(txt),
        (None, None) => "<em>—</em>".to_string(),
    };
    let right_html = match (&bd.inline_diff, &bd.right_text) {
        (Some(inline), _) => render_spans_html(&inline.right_spans),
        (None, Some(txt)) => escape_html(txt),
        (None, None) => "<em>—</em>".to_string(),
    };

    let left_notes_html = match (&bd.notes_inline_diff, &bd.left_notes) {
        (Some(ni), Some(_)) => format!(
            "<div class=\"notes-box\"><strong>{}:</strong> {}</div>",
            if is_zh { "演讲者备注" } else { "Notes" },
            render_spans_html(&ni.left_spans)
        ),
        (None, Some(n)) => format!(
            "<div class=\"notes-box\"><strong>{}:</strong> {}</div>",
            if is_zh { "演讲者备注" } else { "Notes" },
            escape_html(n)
        ),
        _ => String::new(),
    };
    let right_notes_html = match (&bd.notes_inline_diff, &bd.right_notes) {
        (Some(ni), Some(_)) => format!(
            "<div class=\"notes-box\"><strong>{}:</strong> {}</div>",
            if is_zh { "演讲者备注" } else { "Notes" },
            render_spans_html(&ni.right_spans)
        ),
        (None, Some(n)) => format!(
            "<div class=\"notes-box\"><strong>{}:</strong> {}</div>",
            if is_zh { "演讲者备注" } else { "Notes" },
            escape_html(n)
        ),
        _ => String::new(),
    };

    let label = bd.label.as_deref().unwrap_or_else(|| bd.kind.as_str());
    let _ = writeln!(
        out,
        "        <tr{row_cls}><td>{}</td><td><div><span class=\"badge\">{kind}</span> <span class=\"badge{badge_cls}\">{status}</span></div><div class=\"meta\" style=\"margin-top:4px;\">{label}</div></td><td class=\"block-cell\">{left_html}{left_notes_html}</td><td class=\"block-cell\">{right_html}{right_notes_html}</td></tr>",
        bd.index + 1,
        kind = escape_html(bd.kind.as_str()),
        status = escape_html(bd.status.as_str()),
        label = escape_html(label),
    );
}

fn write_tracked_change_row(out: &mut String, side: &str, tc: &crate::model::TrackedChange) {
    let cls = match tc.kind {
        crate::model::RevisionKind::Insertion => "add",
        crate::model::RevisionKind::Deletion => "del",
    };
    let _ = writeln!(
        out,
        "        <tr><td>{}</td><td><span class=\"badge {cls}\">{}</span></td><td>{}</td><td>{}</td><td>{}</td></tr>",
        escape_html(side),
        escape_html(tc.kind.as_str()),
        escape_html(tc.author.as_deref().unwrap_or("—")),
        escape_html(tc.date.as_deref().unwrap_or("—")),
        escape_html(&tc.text)
    );
}

fn write_comment_row(out: &mut String, side: &str, c: &crate::model::DocComment) {
    let _ = writeln!(
        out,
        "        <tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
        escape_html(side),
        escape_html(&c.id),
        escape_html(c.author.as_deref().unwrap_or("—")),
        escape_html(c.date.as_deref().unwrap_or("—")),
        escape_html(&c.text)
    );
}

fn render_spans_html(spans: &[InlineSpan]) -> String {
    let mut out = String::new();
    for s in spans {
        let escaped = escape_html(&s.text);
        match s.tag {
            InlineTag::Equal => out.push_str(&escaped),
            InlineTag::Delete => {
                let _ = write!(out, "<del class=\"w-del\">{escaped}</del>");
            }
            InlineTag::Insert => {
                let _ = write!(out, "<ins class=\"w-ins\">{escaped}</ins>");
            }
        }
    }
    out
}

fn render_spans_markdown(spans: &[InlineSpan]) -> String {
    let mut out = String::new();
    for s in spans {
        match s.tag {
            InlineTag::Equal => out.push_str(&s.text),
            InlineTag::Delete => {
                let _ = write!(out, "~~{}~~", s.text);
            }
            InlineTag::Insert => {
                let _ = write!(out, "**{}**", s.text);
            }
        }
    }
    out.replace('\n', " / ")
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
            c => out.push(c),
        }
    }
    out
}

fn escape_md_cell(input: &str) -> String {
    input
        .replace('|', "\\|")
        .replace("\r\n", "<br>")
        .replace('\n', "<br>")
}
