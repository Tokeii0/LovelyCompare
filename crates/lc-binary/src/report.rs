//! Self-contained forensic report exporters (HTML5 with embedded Precision Graphite / Warm
//! Eye-Care theme palette, GitHub-Flavored Markdown, and deterministic JSON) for
//! [`BinaryCompareReport`].

use std::fmt::Write as _;

use lc_core::{DiffKind, Locale, ThemeId, tr};

use crate::BinaryResult;
use crate::diff::{BinaryCompareReport, ForensicRiskLevel};

/// Maximum non-IOC string diff rows rendered per side in HTML/Markdown reports to keep exports readable.
const MAX_REPORT_STRING_ROWS: usize = 80;
/// Maximum archive entry rows rendered in HTML reports.
const MAX_REPORT_ARCHIVE_ROWS: usize = 200;

/// Export a self-contained HTML5 binary & package forensic comparison report styled with
/// [`ThemeId`] and localized in [`Locale`] (zero external CDN assets, full XSS escaping).
pub fn export_binary_html(report: &BinaryCompareReport, theme: ThemeId, locale: Locale) -> String {
    let palette = theme.palette();
    let title = tr(locale, "binary.title");
    let title = if title.is_empty() {
        "Executable & Package Binary Forensics"
    } else {
        title
    };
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
        "    :root {{ --bg: {}; --panel: {}; --editor: {}; --border: {}; --text: {}; --muted: {}; --accent: {}; --danger: {}; --warn: {}; --ok: {}; --add-bg: {}; --add-fg: {}; --del-bg: {}; --del-fg: {}; --mod-bg: {}; --mod-fg: {}; }}",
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
        palette.diff_add_fg.to_css(),
        palette.diff_del_bg.to_css(),
        palette.diff_del_fg.to_css(),
        palette.diff_mod_bg.to_css(),
        palette.diff_mod_fg.to_css(),
    );
    let _ = writeln!(
        out,
        "    * {{ box-sizing: border-box; }}
    body {{ margin: 0; padding: 24px; background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; font-size: 13px; line-height: 1.5; }}
    .container {{ max-width: 1320px; margin: 0 auto; }}
    header {{ background: var(--panel); border: 1px solid var(--border); border-radius: 6px; padding: 18px 20px; margin-bottom: 16px; }}
    h1 {{ margin: 0 0 8px 0; font-size: 19px; font-weight: 600; }}
    .meta {{ color: var(--muted); font-size: 12px; display: flex; flex-wrap: wrap; gap: 16px; }}
    .mono {{ font-family: 'Cascadia Code', 'JetBrains Mono', Consolas, monospace; font-size: 12px; word-break: break-all; }}
    .alert {{ margin-top: 12px; padding: 10px 14px; border-radius: 5px; border: 1px solid var(--danger); background: var(--del-bg); color: var(--del-fg); font-weight: 600; }}
    .alert ul {{ margin: 6px 0 0 18px; padding: 0; font-weight: 400; }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 10px; margin-top: 14px; }}
    .kpi {{ background: var(--bg); border: 1px solid var(--border); border-radius: 5px; padding: 10px 12px; font-variant-numeric: tabular-nums; }}
    .kpi-label {{ color: var(--muted); font-size: 11px; }}
    .kpi-val {{ font-size: 15px; font-weight: 600; margin-top: 2px; }}
    section {{ background: var(--panel); border: 1px solid var(--border); border-radius: 6px; margin-bottom: 16px; overflow: hidden; }}
    .section-head {{ padding: 10px 16px; border-bottom: 1px solid var(--border); font-weight: 600; font-size: 13px; display: flex; justify-content: space-between; align-items: center; }}
    table {{ width: 100%; border-collapse: collapse; font-variant-numeric: tabular-nums; }}
    th, td {{ padding: 6px 10px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
    th {{ background: var(--bg); color: var(--muted); font-weight: 600; font-size: 12px; }}
    .badge {{ display: inline-block; padding: 1px 7px; border-radius: 4px; font-size: 11px; font-weight: 600; border: 1px solid var(--border); }}
    .badge.danger {{ background: var(--del-bg); color: var(--del-fg); border-color: var(--danger); }}
    .badge.warn {{ background: var(--mod-bg); color: var(--mod-fg); border-color: var(--warn); }}
    .badge.add {{ background: var(--add-bg); color: var(--add-fg); }}
    .badge.del {{ background: var(--del-bg); color: var(--del-fg); }}
    .badge.mod {{ background: var(--mod-bg); color: var(--mod-fg); }}
    tr.added {{ background: var(--add-bg); }}
    tr.removed {{ background: var(--del-bg); }}
    tr.modified {{ background: var(--mod-bg); }}"
    );
    let _ = writeln!(out, "  </style>");
    let _ = writeln!(out, "</head>");
    let _ = writeln!(out, "<body>");
    let _ = writeln!(out, "<div class=\"container\">");

    // 1. Header, Digests & Forensic Verdict
    let _ = writeln!(out, "  <header>");
    let _ = writeln!(out, "    <h1>{}</h1>", escape_html(title));
    let _ = writeln!(
        out,
        "    <div class=\"meta\"><span>{}: <strong>{}</strong> ({} / {})</span><span>{}: <strong>{}</strong> ({} / {})</span><span>{}: {}</span></div>",
        if is_zh { "左侧制品" } else { "Left Artifact" },
        escape_html(&report.left.file_name),
        escape_html(report.left.format.as_str()),
        format_bytes(report.left.file_size),
        if is_zh { "右侧制品" } else { "Right Artifact" },
        escape_html(&report.right.file_name),
        escape_html(report.right.format.as_str()),
        format_bytes(report.right.file_size),
        if is_zh { "生成时间" } else { "Generated" },
        report.generated_at.to_rfc3339()
    );
    let _ = writeln!(
        out,
        "    <div class=\"meta mono\" style=\"margin-top:6px;\"><span>L SHA-256: {}</span><span>R SHA-256: {}</span></div>",
        escape_html(&report.left.sha256),
        escape_html(&report.right.sha256)
    );
    let _ = writeln!(
        out,
        "    <div class=\"meta mono\" style=\"margin-top:4px;\"><span>L BLAKE3: {}</span><span>R BLAKE3: {}</span></div>",
        escape_html(&report.left.blake3),
        escape_html(&report.right.blake3)
    );

    if !report.verdict.risk_flags.is_empty() {
        let _ = writeln!(
            out,
            "    <div class=\"alert\">[{}] {}<ul>",
            escape_html(report.verdict.risk_level.as_str()),
            escape_html(&report.verdict.summary)
        );
        for flag in &report.verdict.risk_flags {
            let _ = writeln!(out, "      <li>{}</li>", escape_html(flag));
        }
        let _ = writeln!(out, "    </ul></div>");
    }

    let _ = writeln!(out, "    <div class=\"kpis\">");
    write_kpi(
        &mut out,
        if is_zh { "取证风险等级" } else { "Forensic Risk" },
        report.verdict.risk_level.as_str(),
    );
    write_kpi(
        &mut out,
        if is_zh { "体积变化" } else { "Size Delta" },
        &format_signed_bytes(report.size_delta),
    );
    write_kpi(
        &mut out,
        tr_fallback(locale, "binary.entropy", "Entropy"),
        &format!(
            "{:.2} -> {:.2} ({:+.2})",
            report.left.overall_entropy, report.right.overall_entropy, report.overall_entropy_delta
        ),
    );
    write_kpi(
        &mut out,
        if is_zh { "符号 Jaccard 相似度" } else { "Symbol Jaccard" },
        &format!("{:.1}%", report.verdict.symbol_jaccard * 100.0),
    );
    write_kpi(
        &mut out,
        if is_zh { "字符串 Jaccard 相似度" } else { "String Jaccard" },
        &format!("{:.1}%", report.verdict.string_jaccard * 100.0),
    );
    write_kpi(
        &mut out,
        if is_zh { "新增 IOC 指标" } else { "Added Forensic IOCs" },
        &report.strings_diff.added_iocs.len().to_string(),
    );
    let _ = writeln!(out, "    </div>");
    let _ = writeln!(out, "  </header>");

    // 2. Format & Security Metadata Diff
    if !report.metadata_diff.metadata_rows.is_empty() {
        let _ = writeln!(out, "  <section>");
        let _ = writeln!(
            out,
            "    <div class=\"section-head\"><span>{}</span><span>{}</span></div>",
            escape_html(tr_fallback(locale, "binary.overview", "Overview & Security Metadata")),
            escape_html(report.right.format.as_str())
        );
        let _ = writeln!(
            out,
            "    <table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
            if is_zh { "分类" } else { "Category" },
            if is_zh { "属性" } else { "Attribute" },
            if is_zh { "左侧" } else { "Left" },
            if is_zh { "右侧" } else { "Right" },
            if is_zh { "状态" } else { "Status" }
        );
        for row in &report.metadata_diff.metadata_rows {
            let cls = diff_kind_class(row.status);
            let sec_badge = if row.security_relevant && row.status != DiffKind::Unchanged {
                " <span class=\"badge danger\">SEC</span>"
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "      <tr class=\"{cls}\"><td>{}</td><td>{}{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{:?}</td></tr>",
                escape_html(&row.category),
                escape_html(&row.key),
                sec_badge,
                escape_html(&row.left),
                escape_html(&row.right),
                row.status
            );
        }
        let _ = writeln!(out, "    </tbody></table>");
        let _ = writeln!(out, "  </section>");
    }

    // 3. Sections & Shannon Entropy Diff
    if !report.section_diffs.is_empty() {
        let _ = writeln!(out, "  <section>");
        let _ = writeln!(
            out,
            "    <div class=\"section-head\"><span>{}</span><span>{} sections</span></div>",
            escape_html(tr_fallback(locale, "binary.sections", "Sections & Segments")),
            report.section_diffs.len()
        );
        let _ = writeln!(
            out,
            "    <table><thead><tr><th>Section</th><th>Status</th><th>Flags</th><th>Raw Size Delta</th><th>Left Entropy</th><th>Right Entropy</th><th>Packing</th></tr></thead><tbody>"
        );
        for s in &report.section_diffs {
            let cls = diff_kind_class(s.status);
            let flags = format!(
                "{} -> {}",
                s.left_flags.as_deref().unwrap_or("-"),
                s.right_flags.as_deref().unwrap_or("-")
            );
            let l_ent = s
                .left_entropy
                .map(|v| format!("{v:.2}"))
                .unwrap_or_else(|| "-".into());
            let r_ent = s
                .right_entropy
                .map(|v| format!("{v:.2}"))
                .unwrap_or_else(|| "-".into());
            let pack = if s.packing_alert {
                "<span class=\"badge danger\">PACKED (&ge;7.0)</span>"
            } else {
                "-"
            };
            let _ = writeln!(
                out,
                "      <tr class=\"{cls}\"><td class=\"mono\">{}</td><td>{:?}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td>{} ({:+.2})</td><td>{}</td></tr>",
                escape_html(&s.name),
                s.status,
                escape_html(&flags),
                escape_html(&format_signed_bytes(s.raw_size_delta)),
                escape_html(&l_ent),
                escape_html(&r_ent),
                s.entropy_delta,
                pack
            );
        }
        let _ = writeln!(out, "    </tbody></table>");
        let _ = writeln!(out, "  </section>");
    }

    // 4. Dependencies, Imports & Exports
    let has_imp_exp = !report.imports_diff.added_dependencies.is_empty()
        || !report.imports_diff.removed_dependencies.is_empty()
        || !report.imports_diff.added_imports.is_empty()
        || !report.imports_diff.removed_imports.is_empty()
        || !report.symbols_diff.added_exports.is_empty()
        || !report.symbols_diff.removed_exports.is_empty();
    if has_imp_exp {
        let _ = writeln!(out, "  <section>");
        let _ = writeln!(
            out,
            "    <div class=\"section-head\"><span>{} / {}</span><span>Deps +{} / -{} | Exports +{} / -{}</span></div>",
            escape_html(tr_fallback(locale, "binary.imports", "Imports")),
            escape_html(tr_fallback(locale, "binary.exports", "Exports")),
            report.imports_diff.added_dependencies.len(),
            report.imports_diff.removed_dependencies.len(),
            report.symbols_diff.added_exports.len(),
            report.symbols_diff.removed_exports.len()
        );
        let _ = writeln!(
            out,
            "    <table><thead><tr><th>Kind</th><th>Change</th><th>Library / Target</th><th>Symbol</th></tr></thead><tbody>"
        );
        for d in &report.imports_diff.added_dependencies {
            let _ = writeln!(
                out,
                "      <tr class=\"added\"><td>Dependency</td><td><span class=\"badge add\">+ Added</span></td><td class=\"mono\">{}</td><td>-</td></tr>",
                escape_html(d)
            );
        }
        for d in &report.imports_diff.removed_dependencies {
            let _ = writeln!(
                out,
                "      <tr class=\"removed\"><td>Dependency</td><td><span class=\"badge del\">- Removed</span></td><td class=\"mono\">{}</td><td>-</td></tr>",
                escape_html(d)
            );
        }
        for sym in &report.symbols_diff.added_exports {
            let _ = writeln!(
                out,
                "      <tr class=\"added\"><td>Export</td><td><span class=\"badge add\">+ Added</span></td><td>{}</td><td class=\"mono\">{}</td></tr>",
                escape_html(&sym.kind),
                escape_html(&sym.name)
            );
        }
        for sym in &report.symbols_diff.removed_exports {
            let _ = writeln!(
                out,
                "      <tr class=\"removed\"><td>Export</td><td><span class=\"badge del\">- Removed</span></td><td>{}</td><td class=\"mono\">{}</td></tr>",
                escape_html(&sym.kind),
                escape_html(&sym.name)
            );
        }
        for imp in report.imports_diff.added_imports.iter().take(60) {
            let _ = writeln!(
                out,
                "      <tr class=\"added\"><td>Import</td><td><span class=\"badge add\">+ Added</span></td><td class=\"mono\">{}</td><td class=\"mono\">{}</td></tr>",
                escape_html(&imp.library),
                escape_html(&imp.symbol)
            );
        }
        for imp in report.imports_diff.removed_imports.iter().take(60) {
            let _ = writeln!(
                out,
                "      <tr class=\"removed\"><td>Import</td><td><span class=\"badge del\">- Removed</span></td><td class=\"mono\">{}</td><td class=\"mono\">{}</td></tr>",
                escape_html(&imp.library),
                escape_html(&imp.symbol)
            );
        }
        let _ = writeln!(out, "    </tbody></table>");
        let _ = writeln!(out, "  </section>");
    }

    // 5. IPA Permissions / Entitlements Diff (when comparing IPAs)
    if let Some(ref ipa) = report.metadata_diff.ipa_diff
        && (!ipa.permission_diffs.is_empty() || !ipa.entitlement_diffs.is_empty())
    {
        let _ = writeln!(out, "  <section>");
        let _ = writeln!(
            out,
            "    <div class=\"section-head\"><span>iOS IPA Permissions &amp; Entitlements Diff</span><span>Perms: {} | Entitlements: {}</span></div>",
            ipa.permission_diffs.len(),
            ipa.entitlement_diffs.len()
        );
        let _ = writeln!(
            out,
            "    <table><thead><tr><th>Section</th><th>Key</th><th>Status</th><th>Left</th><th>Right</th></tr></thead><tbody>"
        );
        for d in &ipa.permission_diffs {
            let cls = diff_kind_class(d.status);
            let _ = writeln!(
                out,
                "      <tr class=\"{cls}\"><td>Privacy Permission</td><td class=\"mono\">{}</td><td>{:?}</td><td>{}</td><td>{}</td></tr>",
                escape_html(&d.key),
                d.status,
                escape_html(d.left_value.as_deref().unwrap_or("-")),
                escape_html(d.right_value.as_deref().unwrap_or("-"))
            );
        }
        for d in &ipa.entitlement_diffs {
            let cls = diff_kind_class(d.status);
            let _ = writeln!(
                out,
                "      <tr class=\"{cls}\"><td>Entitlement</td><td class=\"mono\">{}</td><td>{:?}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td></tr>",
                escape_html(&d.key),
                d.status,
                escape_html(d.left_value.as_deref().unwrap_or("-")),
                escape_html(d.right_value.as_deref().unwrap_or("-"))
            );
        }
        let _ = writeln!(out, "    </tbody></table>");
        let _ = writeln!(out, "  </section>");
    }

    // 6. JAR / WAR Classes & Manifest Diff
    if let Some(ref jar) = report.metadata_diff.jar_diff {
        let _ = writeln!(out, "  <section>");
        let _ = writeln!(
            out,
            "    <div class=\"section-head\"><span>Java JAR / WAR Class &amp; Manifest Diff</span><span>Classes: {} &rarr; {} (+{} / -{} / ~{})</span></div>",
            jar.left_class_count,
            jar.right_class_count,
            jar.added_classes.len(),
            jar.removed_classes.len(),
            jar.modified_classes.len()
        );
        let _ = writeln!(
            out,
            "    <table><thead><tr><th>Class</th><th>Status</th><th>JVM Target</th><th>Size Delta</th></tr></thead><tbody>"
        );
        for c in jar
            .added_classes
            .iter()
            .chain(jar.removed_classes.iter())
            .chain(jar.modified_classes.iter())
        {
            let cls = diff_kind_class(c.status);
            let jvm = format!(
                "{} -> {}",
                c.left_jdk.as_deref().unwrap_or("-"),
                c.right_jdk.as_deref().unwrap_or("-")
            );
            let _ = writeln!(
                out,
                "      <tr class=\"{cls}\"><td class=\"mono\">{}</td><td>{:?}</td><td>{}</td><td>{}</td></tr>",
                escape_html(&c.class_name),
                c.status,
                escape_html(&jvm),
                escape_html(&format_signed_bytes(c.size_delta))
            );
        }
        let _ = writeln!(out, "    </tbody></table>");
        let _ = writeln!(out, "  </section>");
    }

    // 7. Extracted Strings & Forensic IOC Diff
    if !report.strings_diff.added.is_empty() || !report.strings_diff.removed.is_empty() {
        let _ = writeln!(out, "  <section>");
        let _ = writeln!(
            out,
            "    <div class=\"section-head\"><span>{}</span><span>+{} / -{} (IOCs +{} / -{})</span></div>",
            escape_html(tr_fallback(locale, "binary.strings", "Extracted Strings & IOCs")),
            report.strings_diff.added.len(),
            report.strings_diff.removed.len(),
            report.strings_diff.added_iocs.len(),
            report.strings_diff.removed_iocs.len()
        );
        let _ = writeln!(
            out,
            "    <table><thead><tr><th>Change</th><th>IOC Tag</th><th>Encoding</th><th>String Value</th></tr></thead><tbody>"
        );
        // Always prioritize IOCs first
        for item in &report.strings_diff.added_iocs {
            let tag = item.ioc_kind.map(|k| k.as_str()).unwrap_or("IOC");
            let _ = writeln!(
                out,
                "      <tr class=\"added\"><td><span class=\"badge add\">+ Added</span></td><td><span class=\"badge danger\">{}</span></td><td>{}</td><td class=\"mono\">{}</td></tr>",
                escape_html(tag),
                item.encoding.as_str(),
                escape_html(&item.value)
            );
        }
        for item in &report.strings_diff.removed_iocs {
            let tag = item.ioc_kind.map(|k| k.as_str()).unwrap_or("IOC");
            let _ = writeln!(
                out,
                "      <tr class=\"removed\"><td><span class=\"badge del\">- Removed</span></td><td><span class=\"badge warn\">{}</span></td><td>{}</td><td class=\"mono\">{}</td></tr>",
                escape_html(tag),
                item.encoding.as_str(),
                escape_html(&item.value)
            );
        }
        for item in report
            .strings_diff
            .added
            .iter()
            .filter(|s| s.ioc_kind.is_none())
            .take(MAX_REPORT_STRING_ROWS)
        {
            let _ = writeln!(
                out,
                "      <tr class=\"added\"><td><span class=\"badge add\">+ Added</span></td><td>-</td><td>{}</td><td class=\"mono\">{}</td></tr>",
                item.encoding.as_str(),
                escape_html(&item.value)
            );
        }
        for item in report
            .strings_diff
            .removed
            .iter()
            .filter(|s| s.ioc_kind.is_none())
            .take(MAX_REPORT_STRING_ROWS)
        {
            let _ = writeln!(
                out,
                "      <tr class=\"removed\"><td><span class=\"badge del\">- Removed</span></td><td>-</td><td>{}</td><td class=\"mono\">{}</td></tr>",
                item.encoding.as_str(),
                escape_html(&item.value)
            );
        }
        let _ = writeln!(out, "    </tbody></table>");
        let _ = writeln!(out, "  </section>");
    }

    // 8. Package Archive Entries (IPA / JAR / WAR)
    if let Some(ref arch) = report.archive_diff {
        let _ = writeln!(out, "  <section>");
        let _ = writeln!(
            out,
            "    <div class=\"section-head\"><span>{}</span><span>+{} / -{} / ~{} / ={}</span></div>",
            escape_html(tr_fallback(locale, "binary.archive_entries", "Package Entries")),
            arch.added,
            arch.removed,
            arch.modified,
            arch.unchanged
        );
        let _ = writeln!(
            out,
            "    <table><thead><tr><th>Path</th><th>Category</th><th>Status</th><th>Size Delta</th></tr></thead><tbody>"
        );
        for e in arch.entries.iter().take(MAX_REPORT_ARCHIVE_ROWS) {
            let cls = diff_kind_class(e.status);
            let _ = writeln!(
                out,
                "      <tr class=\"{cls}\"><td class=\"mono\">{}</td><td>{}</td><td>{:?}</td><td>{}</td></tr>",
                escape_html(&e.path),
                escape_html(&e.category),
                e.status,
                escape_html(&format_signed_bytes(e.size_delta))
            );
        }
        let _ = writeln!(out, "    </tbody></table>");
        let _ = writeln!(out, "  </section>");
    }

    let _ = writeln!(out, "</div>");
    let _ = writeln!(out, "</body>");
    let _ = writeln!(out, "</html>");
    out
}

/// Export a clean GitHub-Flavored Markdown forensic comparison report.
pub fn export_binary_markdown(report: &BinaryCompareReport) -> String {
    let mut out = String::with_capacity(4096);
    let _ = writeln!(
        out,
        "# Binary Forensic Compare: `{}` vs `{}`\n",
        report.left.file_name, report.right.file_name
    );
    let _ = writeln!(out, "- **Generated**: `{}`", report.generated_at.to_rfc3339());
    let _ = writeln!(
        out,
        "- **Left**: `{}` ({}, {}, SHA-256: `{}`, BLAKE3: `{}`)",
        report.left.file_name,
        report.left.format.as_str(),
        format_bytes(report.left.file_size),
        report.left.sha256,
        report.left.blake3
    );
    let _ = writeln!(
        out,
        "- **Right**: `{}` ({}, {}, SHA-256: `{}`, BLAKE3: `{}`)",
        report.right.file_name,
        report.right.format.as_str(),
        format_bytes(report.right.file_size),
        report.right.sha256,
        report.right.blake3
    );
    let _ = writeln!(
        out,
        "- **Size Delta**: `{}` | **Entropy**: `{:.2} -> {:.2}` (`{:+.2}`)",
        format_signed_bytes(report.size_delta),
        report.left.overall_entropy,
        report.right.overall_entropy,
        report.overall_entropy_delta
    );
    let _ = writeln!(
        out,
        "- **Forensic Verdict**: `{}` — {}",
        risk_badge_md(report.verdict.risk_level),
        report.verdict.summary
    );
    let _ = writeln!(
        out,
        "- **Similarity**: Symbol Jaccard `{:.1}%`, String Jaccard `{:.1}%`, Overall `{:.1}%`\n",
        report.verdict.symbol_jaccard * 100.0,
        report.verdict.string_jaccard * 100.0,
        report.verdict.overall_similarity * 100.0
    );

    if !report.verdict.risk_flags.is_empty() {
        let _ = writeln!(out, "## Forensic Risk Alerts\n");
        for flag in &report.verdict.risk_flags {
            let _ = writeln!(out, "- **{}**", escape_md(flag));
        }
        let _ = writeln!(out);
    }

    if !report.metadata_diff.metadata_rows.is_empty() {
        let _ = writeln!(out, "## Format & Security Metadata\n");
        let _ = writeln!(out, "| Category | Attribute | Left | Right | Status |");
        let _ = writeln!(out, "| --- | --- | --- | --- | --- |");
        for row in &report.metadata_diff.metadata_rows {
            let _ = writeln!(
                out,
                "| {} | {} | `{}` | `{}` | {:?} |",
                escape_md(&row.category),
                escape_md(&row.key),
                escape_md(&row.left),
                escape_md(&row.right),
                row.status
            );
        }
        let _ = writeln!(out);
    }

    if !report.section_diffs.is_empty() {
        let _ = writeln!(out, "## Sections & Shannon Entropy\n");
        let _ = writeln!(
            out,
            "| Section | Status | Flags | Raw Size Delta | Left Entropy | Right Entropy | Packing Alert |"
        );
        let _ = writeln!(out, "| --- | --- | --- | ---: | ---: | ---: | --- |");
        for s in &report.section_diffs {
            let l_ent = s
                .left_entropy
                .map(|v| format!("{v:.2}"))
                .unwrap_or_else(|| "-".into());
            let r_ent = s
                .right_entropy
                .map(|v| format!("{v:.2}"))
                .unwrap_or_else(|| "-".into());
            let _ = writeln!(
                out,
                "| `{}` | {:?} | `{} -> {}` | `{}` | {} | {} | {} |",
                escape_md(&s.name),
                s.status,
                s.left_flags.as_deref().unwrap_or("-"),
                s.right_flags.as_deref().unwrap_or("-"),
                format_signed_bytes(s.raw_size_delta),
                l_ent,
                r_ent,
                if s.packing_alert { "PACKED" } else { "-" }
            );
        }
        let _ = writeln!(out);
    }

    if !report.imports_diff.added_dependencies.is_empty()
        || !report.imports_diff.removed_dependencies.is_empty()
    {
        let _ = writeln!(out, "## Dependencies Diff\n");
        for d in &report.imports_diff.added_dependencies {
            let _ = writeln!(out, "- `+ {}`", escape_md(d));
        }
        for d in &report.imports_diff.removed_dependencies {
            let _ = writeln!(out, "- `- {}`", escape_md(d));
        }
        let _ = writeln!(out);
    }

    if !report.symbols_diff.added_exports.is_empty()
        || !report.symbols_diff.removed_exports.is_empty()
    {
        let _ = writeln!(out, "## Exports & Symbols Diff\n");
        for s in &report.symbols_diff.added_exports {
            let _ = writeln!(out, "- `+ {}` ({})", escape_md(&s.name), s.kind);
        }
        for s in &report.symbols_diff.removed_exports {
            let _ = writeln!(out, "- `- {}` ({})", escape_md(&s.name), s.kind);
        }
        let _ = writeln!(out);
    }

    if let Some(ref ipa) = report.metadata_diff.ipa_diff
        && (!ipa.permission_diffs.is_empty() || !ipa.entitlement_diffs.is_empty())
    {
        let _ = writeln!(out, "## iOS IPA Permissions & Entitlements\n");
        let _ = writeln!(out, "| Kind | Key | Status | Left | Right |");
        let _ = writeln!(out, "| --- | --- | --- | --- | --- |");
        for d in &ipa.permission_diffs {
            let _ = writeln!(
                out,
                "| Permission | `{}` | {:?} | `{}` | `{}` |",
                escape_md(&d.key),
                d.status,
                escape_md(d.left_value.as_deref().unwrap_or("-")),
                escape_md(d.right_value.as_deref().unwrap_or("-"))
            );
        }
        for d in &ipa.entitlement_diffs {
            let _ = writeln!(
                out,
                "| Entitlement | `{}` | {:?} | `{}` | `{}` |",
                escape_md(&d.key),
                d.status,
                escape_md(d.left_value.as_deref().unwrap_or("-")),
                escape_md(d.right_value.as_deref().unwrap_or("-"))
            );
        }
        let _ = writeln!(out);
    }

    if let Some(ref jar) = report.metadata_diff.jar_diff {
        let _ = writeln!(out, "## Java JAR / WAR Classes & Manifest Diff\n");
        let _ = writeln!(
            out,
            "- Classes: `{}` -> `{}` (`+{}` / `-{}` / `~{}`)\n",
            jar.left_class_count,
            jar.right_class_count,
            jar.added_classes.len(),
            jar.removed_classes.len(),
            jar.modified_classes.len()
        );
        if !jar.manifest_diffs.is_empty() {
            let _ = writeln!(out, "| Manifest Key | Status | Left | Right |");
            let _ = writeln!(out, "| --- | --- | --- | --- |");
            for m in &jar.manifest_diffs {
                let _ = writeln!(
                    out,
                    "| `{}` | {:?} | `{}` | `{}` |",
                    escape_md(&m.key),
                    m.status,
                    escape_md(m.left_value.as_deref().unwrap_or("-")),
                    escape_md(m.right_value.as_deref().unwrap_or("-"))
                );
            }
            let _ = writeln!(out);
        }
    }

    if !report.strings_diff.added_iocs.is_empty() || !report.strings_diff.removed_iocs.is_empty() {
        let _ = writeln!(out, "## Forensic IOC Strings Diff\n");
        let _ = writeln!(out, "| Change | Kind | Encoding | Value |");
        let _ = writeln!(out, "| --- | --- | --- | --- |");
        for item in &report.strings_diff.added_iocs {
            let _ = writeln!(
                out,
                "| Added | {} | {} | `{}` |",
                item.ioc_kind.map(|k| k.as_str()).unwrap_or("IOC"),
                item.encoding.as_str(),
                escape_md(&item.value)
            );
        }
        for item in &report.strings_diff.removed_iocs {
            let _ = writeln!(
                out,
                "| Removed | {} | {} | `{}` |",
                item.ioc_kind.map(|k| k.as_str()).unwrap_or("IOC"),
                item.encoding.as_str(),
                escape_md(&item.value)
            );
        }
        let _ = writeln!(out);
    }

    out
}

/// Export deterministic pretty-printed JSON for [`BinaryCompareReport`].
pub fn export_binary_json(report: &BinaryCompareReport) -> BinaryResult<String> {
    Ok(serde_json::to_string_pretty(report)?)
}

fn tr_fallback<'a>(locale: Locale, key: &str, fallback: &'a str) -> &'a str {
    let looked = tr(locale, key);
    if looked.is_empty() { fallback } else { looked }
}

fn write_kpi(out: &mut String, label: &str, value: &str) {
    let _ = writeln!(
        out,
        "      <div class=\"kpi\"><div class=\"kpi-label\">{}</div><div class=\"kpi-val\">{}</div></div>",
        escape_html(label),
        escape_html(value)
    );
}

fn risk_badge_md(level: ForensicRiskLevel) -> &'static str {
    match level {
        ForensicRiskLevel::Identical => "IDENTICAL",
        ForensicRiskLevel::Low => "LOW",
        ForensicRiskLevel::Medium => "MEDIUM",
        ForensicRiskLevel::High => "HIGH",
        ForensicRiskLevel::Critical => "CRITICAL",
    }
}

fn diff_kind_class(kind: DiffKind) -> &'static str {
    match kind {
        DiffKind::Added => "added",
        DiffKind::Removed => "removed",
        DiffKind::Modified => "modified",
        _ => "unchanged",
    }
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn format_signed_bytes(delta: i64) -> String {
    let sign = if delta > 0 {
        "+"
    } else if delta < 0 {
        "-"
    } else {
        ""
    };
    format!("{sign}{}", format_bytes(delta.unsigned_abs()))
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

fn escape_md(input: &str) -> String {
    input
        .replace('|', "\\|")
        .replace('\r', "")
        .replace('\n', " ")
}
