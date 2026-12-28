//! Self-contained forensic report exporters (HTML5 with embedded Precision Graphite / Warm
//! Eye-Care theme palette, GitHub-Flavored Markdown, and deterministic JSON) for
//! [`ApkCompareReport`].

use std::fmt::Write as _;

use lc_core::{DiffKind, Locale, ThemeId, tr};

use crate::ApkResult;
use crate::diff::ApkCompareReport;
use crate::signature::ApkCertificateInfo;
use crate::smali::diff_smali_text;

/// Export a self-contained HTML5 Android APK forensic comparison report styled with the chosen
/// [`ThemeId`] and localized in [`Locale`] (zero external CDN assets, full XSS escaping).
pub fn export_apk_html(report: &ApkCompareReport, theme: ThemeId, locale: Locale) -> String {
    let palette = theme.palette();
    let title = tr(locale, "apk.title");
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
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; margin-top: 14px; }}
    .kpi {{ background: var(--bg); border: 1px solid var(--border); border-radius: 5px; padding: 10px 12px; font-variant-numeric: tabular-nums; }}
    .kpi-label {{ color: var(--muted); font-size: 11px; }}
    .kpi-val {{ font-size: 16px; font-weight: 600; margin-top: 2px; }}
    section {{ background: var(--panel); border: 1px solid var(--border); border-radius: 6px; margin-bottom: 16px; overflow: hidden; }}
    .section-head {{ padding: 10px 16px; border-bottom: 1px solid var(--border); font-weight: 600; font-size: 13px; display: flex; justify-content: space-between; align-items: center; }}
    table {{ width: 100%; border-collapse: collapse; font-variant-numeric: tabular-nums; }}
    th, td {{ padding: 6px 10px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
    th {{ background: var(--bg); color: var(--muted); font-weight: 600; font-size: 12px; }}
    .badge {{ display: inline-block; padding: 1px 7px; border-radius: 4px; font-size: 11px; font-weight: 600; border: 1px solid var(--border); }}
    .badge.danger {{ background: var(--del-bg); color: var(--del-fg); border-color: var(--danger); }}
    .badge.add {{ background: var(--add-bg); color: var(--add-fg); }}
    .badge.del {{ background: var(--del-bg); color: var(--del-fg); }}
    .badge.mod {{ background: var(--mod-bg); color: var(--mod-fg); }}
    tr.added {{ background: var(--add-bg); }}
    tr.removed {{ background: var(--del-bg); }}
    tr.modified {{ background: var(--mod-bg); }}
    details.smali {{ border-top: 1px solid var(--border); padding: 8px 14px; }}
    details.smali summary {{ cursor: pointer; font-weight: 600; }}
    pre.smali-code {{ margin: 8px 0 4px 0; padding: 10px 12px; background: var(--editor); border: 1px solid var(--border); border-radius: 4px; overflow-x: auto; font-family: 'Cascadia Code', 'JetBrains Mono', Consolas, monospace; font-size: 12px; line-height: 1.45; }}
    .smali-add {{ display: block; background: var(--add-bg); color: var(--add-fg); }}
    .smali-del {{ display: block; background: var(--del-bg); color: var(--del-fg); }}
    .smali-ctx {{ display: block; }}"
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
        "    <div class=\"meta\"><span>{}: <strong>{}</strong> ({})</span><span>{}: <strong>{}</strong> ({})</span><span>{}: {}</span></div>",
        if is_zh { "左侧 APK" } else { "Left APK" },
        escape_html(&report.left.file_name),
        format_bytes(report.left.file_size),
        if is_zh { "右侧 APK" } else { "Right APK" },
        escape_html(&report.right.file_name),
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

    if report.signature_diff.repackaging_alert {
        let _ = writeln!(
            out,
            "    <div class=\"alert\">[!] {} — {:?}</div>",
            escape_html(tr(locale, "apk.repackaging_alert")),
            report.signature_diff.status
        );
    }

    let _ = writeln!(out, "    <div class=\"kpis\">");
    write_kpi(
        &mut out,
        tr(locale, "apk.size_delta"),
        &format_signed_bytes(report.size_delta),
    );
    write_kpi(
        &mut out,
        if is_zh { "DEX 综合相似度" } else { "DEX Similarity" },
        &format!("{:.1}%", report.dex_diff.dex_similarity * 100.0),
    );
    write_kpi(
        &mut out,
        if is_zh { "Opcode 指纹相似度" } else { "Opcode Similarity" },
        &format!("{:.1}%", report.dex_diff.opcode_similarity * 100.0),
    );
    write_kpi(
        &mut out,
        if is_zh { "DEX 字符串 Jaccard" } else { "String Jaccard" },
        &format!("{:.1}%", report.dex_diff.string_similarity * 100.0),
    );
    write_kpi(
        &mut out,
        if is_zh { "新增危险权限" } else { "New Dangerous Perms" },
        &report.manifest_diff.new_dangerous_permissions.len().to_string(),
    );
    write_kpi(
        &mut out,
        if is_zh { "文件差异数" } else { "Archive Entry Diffs" },
        &format!(
            "+{} / -{} / ~{}",
            report.entry_summary.added,
            report.entry_summary.removed,
            report.entry_summary.modified
        ),
    );
    let _ = writeln!(out, "    </div>");
    let _ = writeln!(out, "  </header>");

    // 2. Signature & Certificates
    let _ = writeln!(out, "  <section>");
    let _ = writeln!(
        out,
        "    <div class=\"section-head\"><span>{}</span><span>{:?}</span></div>",
        escape_html(tr(locale, "apk.signature")),
        report.signature_diff.status
    );
    let _ = writeln!(
        out,
        "    <table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
        if is_zh { "侧别" } else { "Side" },
        if is_zh { "签名方案" } else { "Schemes" },
        if is_zh { "证书主体 (Subject)" } else { "Certificate Subject" },
        escape_html(tr(locale, "apk.cert_fingerprint"))
    );
    write_sig_row(
        &mut out,
        if is_zh { "左侧" } else { "Left" },
        &report.left.signature.active_schemes().join(", "),
        &report.left.signature.certificates,
    );
    write_sig_row(
        &mut out,
        if is_zh { "右侧" } else { "Right" },
        &report.right.signature.active_schemes().join(", "),
        &report.right.signature.certificates,
    );
    let _ = writeln!(out, "    </tbody></table>");
    let _ = writeln!(out, "  </section>");

    // 3. Manifest & Permissions
    let _ = writeln!(out, "  <section>");
    let _ = writeln!(
        out,
        "    <div class=\"section-head\"><span>{}</span></div>",
        escape_html(tr(locale, "apk.manifest"))
    );
    let _ = writeln!(
        out,
        "    <table><thead><tr><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
        if is_zh { "属性" } else { "Attribute" },
        if is_zh { "左侧" } else { "Left" },
        if is_zh { "右侧" } else { "Right" }
    );
    let lm = report.left.manifest.as_ref();
    let rm = report.right.manifest.as_ref();
    write_kv_row(
        &mut out,
        tr(locale, "apk.package_id"),
        lm.map(|m| m.package.as_str()).unwrap_or("-"),
        rm.map(|m| m.package.as_str()).unwrap_or("-"),
        report.manifest_diff.package_changed,
    );
    write_kv_row(
        &mut out,
        "versionCode / versionName",
        &format_version(lm),
        &format_version(rm),
        report.manifest_diff.version_code_changed || report.manifest_diff.version_name_changed,
    );
    write_kv_row(
        &mut out,
        tr(locale, "apk.sdk_levels"),
        &format_sdks(lm),
        &format_sdks(rm),
        report.manifest_diff.min_sdk_changed
            || report.manifest_diff.target_sdk_changed
            || report.manifest_diff.compile_sdk_changed,
    );
    write_kv_row(
        &mut out,
        "debuggable / allowBackup",
        &format_flags(lm),
        &format_flags(rm),
        report.manifest_diff.debuggable_changed || report.manifest_diff.allow_backup_changed,
    );
    let _ = writeln!(out, "    </tbody></table>");

    if !report.manifest_diff.added_permissions.is_empty()
        || !report.manifest_diff.removed_permissions.is_empty()
    {
        let _ = writeln!(
            out,
            "    <table><thead><tr><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
            escape_html(tr(locale, "apk.permissions")),
            if is_zh { "变更" } else { "Change" },
            if is_zh { "风险等级" } else { "Risk" }
        );
        for p in &report.manifest_diff.added_permissions {
            let risk = if p.dangerous {
                format!(
                    "<span class=\"badge danger\">{}</span>",
                    escape_html(tr(locale, "apk.dangerous_perm"))
                )
            } else {
                "Normal".to_string()
            };
            let _ = writeln!(
                out,
                "      <tr class=\"added\"><td class=\"mono\">{}</td><td><span class=\"badge add\">+ Added</span></td><td>{risk}</td></tr>",
                escape_html(&p.name)
            );
        }
        for p in &report.manifest_diff.removed_permissions {
            let risk = if p.dangerous {
                format!(
                    "<span class=\"badge danger\">{}</span>",
                    escape_html(tr(locale, "apk.dangerous_perm"))
                )
            } else {
                "Normal".to_string()
            };
            let _ = writeln!(
                out,
                "      <tr class=\"removed\"><td class=\"mono\">{}</td><td><span class=\"badge del\">- Removed</span></td><td>{risk}</td></tr>",
                escape_html(&p.name)
            );
        }
        let _ = writeln!(out, "    </tbody></table>");
    }

    if !report.manifest_diff.added_components.is_empty()
        || !report.manifest_diff.removed_components.is_empty()
        || !report.manifest_diff.modified_components.is_empty()
    {
        let _ = writeln!(
            out,
            "    <table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
            escape_html(tr(locale, "apk.components")),
            if is_zh { "类型" } else { "Kind" },
            if is_zh { "变更" } else { "Change" },
            if is_zh { "导出状态" } else { "Exported" }
        );
        for c in &report.manifest_diff.added_components {
            let exp = if c.is_effectively_exported() {
                format!(
                    "<span class=\"badge danger\">{}</span>",
                    escape_html(tr(locale, "apk.exported_components"))
                )
            } else {
                "false".to_string()
            };
            let _ = writeln!(
                out,
                "      <tr class=\"added\"><td class=\"mono\">{}</td><td>{}</td><td><span class=\"badge add\">+ Added</span></td><td>{exp}</td></tr>",
                escape_html(&c.name),
                c.kind.as_str()
            );
        }
        for c in &report.manifest_diff.removed_components {
            let _ = writeln!(
                out,
                "      <tr class=\"removed\"><td class=\"mono\">{}</td><td>{}</td><td><span class=\"badge del\">- Removed</span></td><td>{}</td></tr>",
                escape_html(&c.name),
                c.kind.as_str(),
                c.exported.map(|b| b.to_string()).unwrap_or_else(|| "unset".to_string())
            );
        }
        for mc in &report.manifest_diff.modified_components {
            let _ = writeln!(
                out,
                "      <tr class=\"modified\"><td class=\"mono\">{}</td><td>{}</td><td><span class=\"badge mod\">~ Modified</span></td><td>{:?} &rarr; {:?}</td></tr>",
                escape_html(&mc.name),
                mc.kind.as_str(),
                mc.left_exported,
                mc.right_exported
            );
        }
        let _ = writeln!(out, "    </tbody></table>");
    }
    let _ = writeln!(out, "  </section>");

    // 4. DEX Bytecode Diff
    let _ = writeln!(out, "  <section>");
    let _ = writeln!(
        out,
        "    <div class=\"section-head\"><span>{}</span><span>DEX: {} &rarr; {} | Classes: {} &rarr; {} | Methods: {} &rarr; {}</span></div>",
        escape_html(tr(locale, "apk.dex")),
        report.dex_diff.left_dex_count,
        report.dex_diff.right_dex_count,
        report.dex_diff.left_class_count,
        report.dex_diff.right_class_count,
        report.dex_diff.left_method_count,
        report.dex_diff.right_method_count
    );
    let _ = writeln!(
        out,
        "    <table><thead><tr><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
        if is_zh { "类名" } else { "Class" },
        if is_zh { "状态" } else { "Status" },
        if is_zh { "方法变更详情" } else { "Method Delta" }
    );
    for c in &report.dex_diff.added_classes {
        let _ = writeln!(
            out,
            "      <tr class=\"added\"><td class=\"mono\">{}</td><td><span class=\"badge add\">+ Added</span></td><td>-</td></tr>",
            escape_html(c)
        );
    }
    for c in &report.dex_diff.removed_classes {
        let _ = writeln!(
            out,
            "      <tr class=\"removed\"><td class=\"mono\">{}</td><td><span class=\"badge del\">- Removed</span></td><td>-</td></tr>",
            escape_html(c)
        );
    }
    for mc in &report.dex_diff.modified_classes {
        let detail = format!(
            "+{} / -{} / ~{} methods",
            mc.added_methods.len(),
            mc.removed_methods.len(),
            mc.modified_methods.len()
        );
        let _ = writeln!(
            out,
            "      <tr class=\"modified\"><td class=\"mono\">{}</td><td><span class=\"badge mod\">~ Modified</span></td><td>{}</td></tr>",
            escape_html(&mc.class_name),
            escape_html(&detail)
        );
    }
    let _ = writeln!(out, "    </tbody></table>");
    let smali_methods: Vec<_> = report
        .dex_diff
        .method_diffs
        .iter()
        .filter(|m| m.left_smali.is_some() || m.right_smali.is_some())
        .take(32)
        .collect();
    for m in smali_methods {
        let diff_lines = diff_smali_text(m.left_smali.as_deref(), m.right_smali.as_deref());
        let _ = writeln!(
            out,
            "    <details class=\"smali\"><summary class=\"mono\">[{:?}] {}::{}</summary><pre class=\"smali-code\">",
            m.status,
            escape_html(&m.class_name),
            escape_html(&m.method_key)
        );
        for line in diff_lines {
            let (cls, prefix) = match line.kind {
                DiffKind::Added => ("smali-add", "+ "),
                DiffKind::Removed => ("smali-del", "- "),
                _ => ("smali-ctx", "  "),
            };
            let _ = writeln!(
                out,
                "<span class=\"{cls}\">{prefix}{}</span>",
                escape_html(&line.text)
            );
        }
        let _ = writeln!(out, "</pre></details>");
    }
    let _ = writeln!(out, "  </section>");

    // 5. Native SO ABIs & Size Category Breakdown
    let _ = writeln!(out, "  <section>");
    let _ = writeln!(
        out,
        "    <div class=\"section-head\"><span>{}</span></div>",
        escape_html(tr(locale, "apk.abi_breakdown"))
    );
    let _ = writeln!(
        out,
        "    <table><thead><tr><th>ABI</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
        if is_zh { "左侧库数" } else { "Left Libs" },
        if is_zh { "右侧库数" } else { "Right Libs" },
        if is_zh { "体积变化" } else { "Size Delta" },
        if is_zh { "状态" } else { "Status" }
    );
    for abi in &report.native_lib_diff.abi_summaries {
        let cls = diff_kind_class(abi.status);
        let _ = writeln!(
            out,
            "      <tr class=\"{cls}\"><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{:?}</td></tr>",
            escape_html(&abi.abi),
            abi.left_lib_count,
            abi.right_lib_count,
            escape_html(&format_signed_bytes(abi.uncompressed_delta)),
            abi.status
        );
    }
    let _ = writeln!(out, "    </tbody></table>");
    let _ = writeln!(
        out,
        "    <table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
        if is_zh { "分类" } else { "Category" },
        if is_zh { "左侧文件数" } else { "Left Files" },
        if is_zh { "右侧文件数" } else { "Right Files" },
        if is_zh { "解压体积变化" } else { "Uncompressed Delta" }
    );
    for c in &report.category_deltas {
        let cls = if c.uncompressed_delta > 0 {
            "added"
        } else if c.uncompressed_delta < 0 {
            "removed"
        } else {
            "unchanged"
        };
        let _ = writeln!(
            out,
            "      <tr class=\"{cls}\"><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            c.category.as_str(),
            c.left_count,
            c.right_count,
            escape_html(&format_signed_bytes(c.uncompressed_delta))
        );
    }
    let _ = writeln!(out, "    </tbody></table>");
    let _ = writeln!(out, "  </section>");

    // 6. Archive Entries Diff
    let _ = writeln!(out, "  <section>");
    let _ = writeln!(
        out,
        "    <div class=\"section-head\"><span>{}</span><span>{} total</span></div>",
        escape_html(tr(locale, "apk.files_so")),
        report.entries.len()
    );
    let _ = writeln!(
        out,
        "    <table><thead><tr><th>Path</th><th>Category</th><th>Status</th><th>Left</th><th>Right</th><th>Delta</th></tr></thead><tbody>"
    );
    for e in &report.entries {
        let cls = diff_kind_class(e.status);
        let l_sz = e
            .left_uncompressed
            .map(format_bytes)
            .unwrap_or_else(|| "-".to_string());
        let r_sz = e
            .right_uncompressed
            .map(format_bytes)
            .unwrap_or_else(|| "-".to_string());
        let _ = writeln!(
            out,
            "      <tr class=\"{cls}\"><td class=\"mono\">{}</td><td>{}</td><td>{:?}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            escape_html(&e.path),
            e.category.as_str(),
            e.status,
            escape_html(&l_sz),
            escape_html(&r_sz),
            escape_html(&format_signed_bytes(e.size_delta))
        );
    }
    let _ = writeln!(out, "    </tbody></table>");
    let _ = writeln!(out, "  </section>");

    let _ = writeln!(out, "</div>");
    let _ = writeln!(out, "</body>");
    let _ = writeln!(out, "</html>");
    out
}

/// Export a clean GitHub-Flavored Markdown Android APK forensic comparison report.
pub fn export_apk_markdown(report: &ApkCompareReport) -> String {
    let mut out = String::with_capacity(4096);
    let _ = writeln!(
        out,
        "# Android APK Forensic Compare: `{}` vs `{}`\n",
        report.left.file_name, report.right.file_name
    );
    let _ = writeln!(out, "- **Generated**: `{}`", report.generated_at.to_rfc3339());
    let _ = writeln!(
        out,
        "- **Left APK**: `{}` ({}, SHA-256: `{}`)",
        report.left.file_name,
        format_bytes(report.left.file_size),
        report.left.sha256
    );
    let _ = writeln!(
        out,
        "- **Right APK**: `{}` ({}, SHA-256: `{}`)",
        report.right.file_name,
        format_bytes(report.right.file_size),
        report.right.sha256
    );
    let _ = writeln!(
        out,
        "- **Size Delta**: `{}` (uncompressed `{}`)",
        format_signed_bytes(report.size_delta),
        format_signed_bytes(report.uncompressed_size_delta)
    );
    let _ = writeln!(
        out,
        "- **DEX Forensic Similarity**: overall `{:.1}%` (opcode `{:.1}%`, string `{:.1}%`, class `{:.1}%`)",
        report.dex_diff.dex_similarity * 100.0,
        report.dex_diff.opcode_similarity * 100.0,
        report.dex_diff.string_similarity * 100.0,
        report.dex_diff.class_similarity * 100.0
    );
    let _ = writeln!(
        out,
        "- **Signature Verdict**: `{:?}` (Repackaging Alert: `{}`)\n",
        report.signature_diff.status, report.signature_diff.repackaging_alert
    );

    if !report.forensic_verdict.risk_flags.is_empty() {
        let _ = writeln!(out, "## Forensic Risk Alerts\n");
        for flag in &report.forensic_verdict.risk_flags {
            let _ = writeln!(out, "- **{}**", escape_md(flag));
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "## Signatures & Certificates\n");
    let _ = writeln!(out, "| Side | Schemes | Subject | SHA-256 Fingerprint |");
    let _ = writeln!(out, "| --- | --- | --- | --- |");
    write_md_sig_rows(&mut out, "Left", &report.left.signature.active_schemes().join(", "), &report.left.signature.certificates);
    write_md_sig_rows(&mut out, "Right", &report.right.signature.active_schemes().join(", "), &report.right.signature.certificates);
    let _ = writeln!(out);

    let _ = writeln!(out, "## AndroidManifest.xml Diff\n");
    let lm = report.left.manifest.as_ref();
    let rm = report.right.manifest.as_ref();
    let _ = writeln!(out, "| Field | Left | Right |");
    let _ = writeln!(out, "| --- | --- | --- |");
    let _ = writeln!(
        out,
        "| Package | `{}` | `{}` |",
        escape_md(lm.map(|m| m.package.as_str()).unwrap_or("-")),
        escape_md(rm.map(|m| m.package.as_str()).unwrap_or("-"))
    );
    let _ = writeln!(
        out,
        "| Version | `{}` | `{}` |",
        escape_md(&format_version(lm)),
        escape_md(&format_version(rm))
    );
    let _ = writeln!(
        out,
        "| SDK Levels | `{}` | `{}` |",
        escape_md(&format_sdks(lm)),
        escape_md(&format_sdks(rm))
    );
    let _ = writeln!(
        out,
        "| Flags | `{}` | `{}` |\n",
        escape_md(&format_flags(lm)),
        escape_md(&format_flags(rm))
    );

    if !report.manifest_diff.added_permissions.is_empty()
        || !report.manifest_diff.removed_permissions.is_empty()
    {
        let _ = writeln!(out, "### Permission Changes\n");
        let _ = writeln!(out, "| Permission | Change | Dangerous |");
        let _ = writeln!(out, "| --- | --- | --- |");
        for p in &report.manifest_diff.added_permissions {
            let _ = writeln!(
                out,
                "| `{}` | Added | {} |",
                escape_md(&p.name),
                if p.dangerous { "YES" } else { "no" }
            );
        }
        for p in &report.manifest_diff.removed_permissions {
            let _ = writeln!(
                out,
                "| `{}` | Removed | {} |",
                escape_md(&p.name),
                if p.dangerous { "YES" } else { "no" }
            );
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "## Multi-DEX Structural Diff\n");
    let _ = writeln!(
        out,
        "- DEX files: `{}` -> `{}` | Classes: `{}` -> `{}` | Methods: `{}` -> `{}`\n",
        report.dex_diff.left_dex_count,
        report.dex_diff.right_dex_count,
        report.dex_diff.left_class_count,
        report.dex_diff.right_class_count,
        report.dex_diff.left_method_count,
        report.dex_diff.right_method_count
    );
    if !report.dex_diff.added_classes.is_empty()
        || !report.dex_diff.removed_classes.is_empty()
        || !report.dex_diff.modified_classes.is_empty()
    {
        let _ = writeln!(out, "| Class | Status | Details |");
        let _ = writeln!(out, "| --- | --- | --- |");
        for c in &report.dex_diff.added_classes {
            let _ = writeln!(out, "| `{}` | Added | - |", escape_md(c));
        }
        for c in &report.dex_diff.removed_classes {
            let _ = writeln!(out, "| `{}` | Removed | - |", escape_md(c));
        }
        for mc in &report.dex_diff.modified_classes {
            let _ = writeln!(
                out,
                "| `{}` | Modified | +{} / -{} / ~{} methods |",
                escape_md(&mc.class_name),
                mc.added_methods.len(),
                mc.removed_methods.len(),
                mc.modified_methods.len()
            );
        }
        let _ = writeln!(out);
    }

    let md_smali_methods: Vec<_> = report
        .dex_diff
        .method_diffs
        .iter()
        .filter(|m| m.left_smali.is_some() || m.right_smali.is_some())
        .take(32)
        .collect();
    if !md_smali_methods.is_empty() {
        let _ = writeln!(out, "### Method-Level Smali Diffs\n");
        for m in md_smali_methods {
            let _ = writeln!(
                out,
                "#### `[{:?}] {}::{}`\n",
                m.status,
                escape_md(&m.class_name),
                escape_md(&m.method_key)
            );
            let _ = writeln!(out, "```diff");
            for line in diff_smali_text(m.left_smali.as_deref(), m.right_smali.as_deref()) {
                let prefix = match line.kind {
                    DiffKind::Added => "+ ",
                    DiffKind::Removed => "- ",
                    _ => "  ",
                };
                let _ = writeln!(out, "{prefix}{}", line.text);
            }
            let _ = writeln!(out, "```\n");
        }
    }

    if !report.native_lib_diff.abi_summaries.is_empty() {
        let _ = writeln!(out, "## Native `.so` ABI Breakdown\n");
        let _ = writeln!(out, "| ABI | Left Libs | Right Libs | Size Delta | Status |");
        let _ = writeln!(out, "| --- | ---: | ---: | ---: | --- |");
        for abi in &report.native_lib_diff.abi_summaries {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | `{}` | {:?} |",
                escape_md(&abi.abi),
                abi.left_lib_count,
                abi.right_lib_count,
                format_signed_bytes(abi.uncompressed_delta),
                abi.status
            );
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "## Category Size Breakdown\n");
    let _ = writeln!(out, "| Category | Left Files | Right Files | Uncompressed Delta |");
    let _ = writeln!(out, "| --- | ---: | ---: | ---: |");
    for c in &report.category_deltas {
        let _ = writeln!(
            out,
            "| {} | {} | {} | `{}` |",
            c.category.as_str(),
            c.left_count,
            c.right_count,
            format_signed_bytes(c.uncompressed_delta)
        );
    }
    let _ = writeln!(out);

    out
}

/// Export deterministic pretty-printed JSON for [`ApkCompareReport`].
pub fn export_apk_json(report: &ApkCompareReport) -> ApkResult<String> {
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

fn write_sig_row(out: &mut String, side: &str, schemes: &str, certs: &[ApkCertificateInfo]) {
    let scheme_label = if schemes.is_empty() { "Unsigned" } else { schemes };
    if certs.is_empty() {
        let _ = writeln!(
            out,
            "      <tr><td>{}</td><td>{}</td><td>-</td><td class=\"mono\">-</td></tr>",
            escape_html(side),
            escape_html(scheme_label)
        );
        return;
    }
    for cert in certs {
        let _ = writeln!(
            out,
            "      <tr><td>{}</td><td>{}</td><td>{}</td><td class=\"mono\">{}</td></tr>",
            escape_html(side),
            escape_html(scheme_label),
            escape_html(&cert.subject),
            escape_html(&cert.sha256_fingerprint)
        );
    }
}

fn write_md_sig_rows(out: &mut String, side: &str, schemes: &str, certs: &[ApkCertificateInfo]) {
    let scheme_label = if schemes.is_empty() { "Unsigned" } else { schemes };
    if certs.is_empty() {
        let _ = writeln!(out, "| {side} | `{scheme_label}` | - | - |");
        return;
    }
    for cert in certs {
        let _ = writeln!(
            out,
            "| {side} | `{}` | `{}` | `{}` |",
            escape_md(scheme_label),
            escape_md(&cert.subject),
            escape_md(&cert.sha256_fingerprint)
        );
    }
}

fn write_kv_row(out: &mut String, key: &str, left: &str, right: &str, changed: bool) {
    let cls = if changed { "modified" } else { "unchanged" };
    let _ = writeln!(
        out,
        "      <tr class=\"{cls}\"><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td></tr>",
        escape_html(key),
        escape_html(left),
        escape_html(right)
    );
}

fn format_version(m: Option<&crate::axml::ParsedManifest>) -> String {
    match m {
        Some(m) => format!(
            "{} ({})",
            m.version_code
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".to_string()),
            m.version_name.as_deref().unwrap_or("-")
        ),
        None => "-".to_string(),
    }
}

fn format_sdks(m: Option<&crate::axml::ParsedManifest>) -> String {
    match m {
        Some(m) => format!(
            "min={} target={} compile={}",
            m.min_sdk
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".to_string()),
            m.target_sdk
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".to_string()),
            m.compile_sdk
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".to_string()),
        ),
        None => "-".to_string(),
    }
}

fn format_flags(m: Option<&crate::axml::ParsedManifest>) -> String {
    match m {
        Some(m) => format!(
            "debuggable={} allowBackup={}",
            m.debuggable
                .map(|b| b.to_string())
                .unwrap_or_else(|| "unset".to_string()),
            m.allow_backup
                .map(|b| b.to_string())
                .unwrap_or_else(|| "unset".to_string()),
        ),
        None => "-".to_string(),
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
    let mag = delta.unsigned_abs();
    format!("{sign}{}", format_bytes(mag))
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
    input.replace('|', "\\|").replace('\n', " ")
}
