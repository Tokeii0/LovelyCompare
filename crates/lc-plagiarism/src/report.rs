//! Audit-grade forensic chain-of-custody report exporters (HTML5, Markdown, JSON, CSV).

use std::fmt::Write as _;

use lc_core::{Locale, ThemeId};

use crate::PlagiarismResult;
use crate::batch::{BatchMode, BatchSimilarityReport};
use crate::engine::PlagiarismRisk;
use crate::passages::MatchKind;

/// Export a self-contained, court/audit-grade HTML5 forensic plagiarism report styled with `theme`
/// and localized for `locale` (`zh-CN` or `en-US`), with zero external asset dependencies.
pub fn export_forensic_html(
    report: &BatchSimilarityReport,
    theme: ThemeId,
    locale: Locale,
) -> String {
    let p = theme.palette();
    let zh = locale == Locale::ZhCn;
    let html_lang = locale.code();

    let title = if zh {
        format!("代码查重与相似性取证审计报告 — {}", report.report_id)
    } else {
        format!("Forensic Code Plagiarism & Similarity Audit Report — {}", report.report_id)
    };

    let mut out = String::with_capacity(8192);
    let _ = writeln!(out, "<!DOCTYPE html>");
    let _ = writeln!(out, "<html lang=\"{html_lang}\">");
    let _ = writeln!(out, "<head>");
    let _ = writeln!(out, "  <meta charset=\"UTF-8\">");
    let _ = writeln!(
        out,
        "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">"
    );
    let _ = writeln!(out, "  <title>{}</title>", escape_html(&title));
    let _ = writeln!(out, "  <style>");
    let _ = writeln!(
        out,
        "    :root {{
      --bg: {}; --panel: {}; --editor: {}; --elevated: {}; --border: {};
      --text: {}; --muted: {}; --accent: {};
      --critical: {}; --high: {}; --moderate: {}; --low: {};
      --critical-bg: {}; --high-bg: {}; --moderate-bg: {}; --low-bg: {};
    }}",
        p.window_bg.to_css(),
        p.panel_bg.to_css(),
        p.editor_bg.to_css(),
        p.elevated_bg.to_css(),
        p.border.to_css(),
        p.text_primary.to_css(),
        p.text_secondary.to_css(),
        p.accent.to_css(),
        p.danger.to_css(),
        p.warning.to_css(),
        p.info.to_css(),
        p.success.to_css(),
        p.diff_del_bg.to_css(),
        p.diff_mod_bg.to_css(),
        p.diff_move_bg.to_css(),
        p.diff_add_bg.to_css(),
    );
    let _ = writeln!(
        out,
        "    * {{ box-sizing: border-box; }}
    body {{ margin: 0; padding: 24px; background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', 'Microsoft YaHei', sans-serif; font-size: 13px; line-height: 1.55; }}
    .container {{ max-width: 1360px; margin: 0 auto; }}
    header, section {{ background: var(--panel); border: 1px solid var(--border); border-radius: 8px; margin-bottom: 18px; overflow: hidden; }}
    header {{ padding: 20px 24px; }}
    h1 {{ margin: 0 0 8px 0; font-size: 20px; font-weight: 600; }}
    h2 {{ margin: 0; font-size: 14px; font-weight: 600; }}
    .section-head {{ padding: 12px 18px; border-bottom: 1px solid var(--border); background: var(--elevated); display: flex; justify-content: space-between; align-items: center; }}
    .meta {{ color: var(--muted); font-size: 12px; display: flex; flex-wrap: wrap; gap: 16px; }}
    .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; padding: 16px 18px; }}
    .card {{ background: var(--bg); border: 1px solid var(--border); border-radius: 6px; padding: 12px 14px; }}
    .card .label {{ font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }}
    .card .value {{ font-size: 22px; font-weight: 700; margin-top: 4px; font-variant-numeric: tabular-nums; }}
    .card.critical .value {{ color: var(--critical); }}
    .card.high .value {{ color: var(--high); }}
    .card.moderate .value {{ color: var(--moderate); }}
    .card.low .value {{ color: var(--low); }}
    table {{ width: 100%; border-collapse: collapse; font-variant-numeric: tabular-nums; }}
    th, td {{ padding: 8px 12px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
    th {{ background: var(--bg); color: var(--muted); font-weight: 600; font-size: 12px; }}
    code, pre {{ font-family: 'Cascadia Code', 'JetBrains Mono', Consolas, monospace; }}
    .hash {{ font-family: 'Cascadia Code', 'JetBrains Mono', Consolas, monospace; font-size: 11px; word-break: break-all; color: var(--muted); }}
    .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600; border: 1px solid var(--border); }}
    .badge.critical {{ background: var(--critical-bg); color: var(--critical); border-color: var(--critical); }}
    .badge.high {{ background: var(--high-bg); color: var(--high); border-color: var(--high); }}
    .badge.moderate {{ background: var(--moderate-bg); color: var(--moderate); border-color: var(--moderate); }}
    .badge.low {{ background: var(--low-bg); color: var(--low); border-color: var(--low); }}
    .pair-card {{ padding: 16px 18px; border-bottom: 1px solid var(--border); }}
    .pair-card:last-child {{ border-bottom: none; }}
    .pair-header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 8px; }}
    .pair-digests {{ font-size: 11px; color: var(--muted); margin-bottom: 12px; display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 8px; }}
    .passage {{ border: 1px solid var(--border); border-radius: 6px; margin-top: 10px; overflow: hidden; }}
    .passage-head {{ padding: 6px 12px; background: var(--bg); border-bottom: 1px solid var(--border); font-size: 12px; display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; }}
    .side-by-side {{ display: grid; grid-template-columns: 1fr 1fr; gap: 1px; background: var(--border); }}
    .pane {{ background: var(--editor); padding: 10px 12px; overflow-x: auto; }}
    .pane-title {{ font-size: 11px; color: var(--muted); margin-bottom: 6px; font-weight: 600; }}
    .pane pre {{ margin: 0; font-size: 12px; white-space: pre-wrap; word-break: break-word; }}
    .params-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 8px 16px; padding: 14px 18px; font-size: 12px; }}
    .param-row {{ display: flex; justify-content: space-between; border-bottom: 1px dashed var(--border); padding-bottom: 4px; }}
    a {{ color: var(--accent); text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    @media (max-width: 900px) {{ .side-by-side {{ grid-template-columns: 1fr; }} }}"
    );
    let _ = writeln!(out, "  </style>");
    let _ = writeln!(out, "</head>");
    let _ = writeln!(out, "<body>");
    let _ = writeln!(out, "<div class=\"container\">");

    // 1. Audit Header
    let _ = writeln!(out, "  <header>");
    let _ = writeln!(out, "    <h1>{}</h1>", escape_html(&title));
    let _ = writeln!(out, "    <div class=\"meta\">");
    let _ = writeln!(
        out,
        "      <span>{}: <strong>{}</strong></span>",
        if zh { "报告编号" } else { "Report ID" },
        escape_html(&report.report_id)
    );
    let _ = writeln!(
        out,
        "      <span>{}: <strong>{}</strong></span>",
        if zh { "UTC 生成时间" } else { "Generated (UTC)" },
        report.generated_at.to_rfc3339()
    );
    let _ = writeln!(
        out,
        "      <span>{}: <strong>{}</strong></span>",
        if zh { "分析模式" } else { "Mode" },
        mode_label(report.mode, zh)
    );
    let _ = writeln!(
        out,
        "      <span>{}: <strong>v{}</strong></span>",
        if zh { "引擎版本" } else { "Engine" },
        escape_html(&report.engine_version)
    );
    let _ = writeln!(
        out,
        "      <span>{}: <strong>{} ms</strong></span>",
        if zh { "耗时" } else { "Elapsed" },
        report.elapsed_ms
    );
    let _ = writeln!(out, "    </div>");
    let _ = writeln!(out, "  </header>");

    // 2. Risk Summary Cards
    let _ = writeln!(out, "  <section>");
    let _ = writeln!(
        out,
        "    <div class=\"section-head\"><h2>{}</h2><span>{}</span></div>",
        if zh { "风险概览" } else { "Risk Summary" },
        if zh {
            format!(
                "左侧 {} 文件 / 右侧 {} 文件 / 评估候选对 {}",
                report.left_file_count, report.right_file_count, report.candidate_pairs_evaluated
            )
        } else {
            format!(
                "Left {} files / Right {} files / {} candidate pairs evaluated",
                report.left_file_count, report.right_file_count, report.candidate_pairs_evaluated
            )
        }
    );
    let _ = writeln!(out, "    <div class=\"cards\">");
    write_card(
        &mut out,
        if zh { "命中总数" } else { "Flagged Pairs" },
        report.summary.total_matches,
        "",
    );
    write_card(
        &mut out,
        if zh { "极高风险 (>=80%)" } else { "Critical (>=80%)" },
        report.summary.critical,
        "critical",
    );
    write_card(
        &mut out,
        if zh { "高风险 (60-79%)" } else { "High (60-79%)" },
        report.summary.high,
        "high",
    );
    write_card(
        &mut out,
        if zh { "中等风险 (40-59%)" } else { "Moderate (40-59%)" },
        report.summary.moderate,
        "moderate",
    );
    write_card(
        &mut out,
        if zh { "低风险 (<40%)" } else { "Low (<40%)" },
        report.summary.low,
        "low",
    );
    let _ = writeln!(out, "    </div>");
    let _ = writeln!(out, "  </section>");

    // 3. Algorithm Parameters (Reproducibility)
    let _ = writeln!(out, "  <section>");
    let _ = writeln!(
        out,
        "    <div class=\"section-head\"><h2>{}</h2></div>",
        if zh {
            "算法与取证配置参数"
        } else {
            "Algorithm & Audit Parameters"
        }
    );
    let _ = writeln!(out, "    <div class=\"params-grid\">");
    write_param(
        &mut out,
        if zh { "报警阈值" } else { "Threshold" },
        &format!("{:.1}%", report.config.threshold * 100.0),
    );
    write_param(
        &mut out,
        if zh { "Winnowing K-gram" } else { "K-gram Size" },
        &report.config.kgram_size.to_string(),
    );
    write_param(
        &mut out,
        if zh { "Winnowing 窗口" } else { "Window Size" },
        &report.config.window_size.to_string(),
    );
    write_param(
        &mut out,
        if zh { "最小匹配 Token" } else { "Min Matched Tokens" },
        &report.config.min_matched_tokens.to_string(),
    );
    write_param(
        &mut out,
        if zh { "标识符规范化" } else { "Canonicalize Identifiers" },
        bool_label(report.config.canonicalize_identifiers, zh),
    );
    write_param(
        &mut out,
        if zh { "忽略注释" } else { "Ignore Comments" },
        bool_label(report.config.ignore_comments, zh),
    );
    write_param(
        &mut out,
        if zh { "忽略空白格式" } else { "Ignore Whitespace" },
        bool_label(report.config.ignore_whitespace, zh),
    );
    write_param(
        &mut out,
        if zh { "Tree-sitter AST 分析" } else { "Tree-sitter AST" },
        bool_label(report.config.enable_ast, zh),
    );
    let _ = writeln!(out, "    </div>");
    let _ = writeln!(out, "  </section>");

    // 4. Ranked Suspicious Pairs Table
    let _ = writeln!(out, "  <section>");
    let _ = writeln!(
        out,
        "    <div class=\"section-head\"><h2>{}</h2><span>{}</span></div>",
        if zh { "可疑相似对排行" } else { "Ranked Suspicious Pairs" },
        report.matches.len()
    );
    if report.matches.is_empty() {
        let _ = writeln!(
            out,
            "    <p style=\"padding: 16px 18px; color: var(--muted); margin: 0;\">{}</p>",
            if zh {
                "在当前阈值下未发现超过风险阈值的相似代码对。"
            } else {
                "No pairs exceeded the configured similarity threshold."
            }
        );
    } else {
        let _ = writeln!(out, "    <table>");
        let _ = writeln!(out, "      <thead><tr>");
        let _ = writeln!(out, "        <th>#</th>");
        let _ = writeln!(out, "        <th>{}</th>", if zh { "风险等级" } else { "Risk" });
        let _ = writeln!(out, "        <th>{}</th>", if zh { "综合分" } else { "Overall" });
        let _ = writeln!(out, "        <th>{}</th>", if zh { "指纹 Winnow" } else { "Winnow" });
        let _ = writeln!(out, "        <th>{}</th>", if zh { "AST 结构" } else { "AST" });
        let _ = writeln!(out, "        <th>{}</th>", if zh { "包含率 (L→R)" } else { "L in R" });
        let _ = writeln!(out, "        <th>{}</th>", if zh { "左侧源文件" } else { "Left Source" });
        let _ = writeln!(out, "        <th>{}</th>", if zh { "右侧目标文件" } else { "Right Target" });
        let _ = writeln!(out, "        <th>{}</th>", if zh { "匹配片段" } else { "Passages" });
        let _ = writeln!(out, "      </tr></thead>");
        let _ = writeln!(out, "      <tbody>");
        for (idx, m) in report.matches.iter().enumerate() {
            let rank = idx + 1;
            let risk_cls = risk_class(m.risk);
            let risk_lbl = if zh { m.risk.label_zh() } else { m.risk.label_en() };
            let _ = writeln!(out, "      <tr>");
            let _ = writeln!(out, "        <td><a href=\"#pair-{rank}\">{rank}</a></td>");
            let _ = writeln!(
                out,
                "        <td><span class=\"badge {risk_cls}\">{risk_lbl}</span></td>"
            );
            let _ = writeln!(
                out,
                "        <td><strong>{:.1}%</strong></td>",
                m.breakdown.overall * 100.0
            );
            let _ = writeln!(
                out,
                "        <td>{:.1}%</td>",
                m.breakdown.token_winnow * 100.0
            );
            let _ = writeln!(
                out,
                "        <td>{:.1}%</td>",
                m.breakdown.ast_structural * 100.0
            );
            let _ = writeln!(
                out,
                "        <td>{:.1}%</td>",
                m.breakdown.containment_left_in_right * 100.0
            );
            let _ = writeln!(out, "        <td><code>{}</code></td>", escape_html(&m.left_id));
            let _ = writeln!(out, "        <td><code>{}</code></td>", escape_html(&m.right_id));
            let _ = writeln!(
                out,
                "        <td>{} ({} tok / {} ln)</td>",
                m.passages.len(),
                m.breakdown.matched_tokens,
                m.breakdown.matched_lines
            );
            let _ = writeln!(out, "      </tr>");
        }
        let _ = writeln!(out, "      </tbody>");
        let _ = writeln!(out, "    </table>");
    }
    let _ = writeln!(out, "  </section>");

    // 5. Detailed Side-by-Side Matched Passages
    if !report.matches.is_empty() {
        let _ = writeln!(out, "  <section>");
        let _ = writeln!(
            out,
            "    <div class=\"section-head\"><h2>{}</h2></div>",
            if zh {
                "详细匹配片段对照（并排源码摘录）"
            } else {
                "Matched Passage Evidence (Side-by-Side Excerpts)"
            }
        );
        for (idx, m) in report.matches.iter().enumerate() {
            let rank = idx + 1;
            let risk_cls = risk_class(m.risk);
            let risk_lbl = if zh { m.risk.label_zh() } else { m.risk.label_en() };
            let _ = writeln!(out, "    <div class=\"pair-card\" id=\"pair-{rank}\">");
            let _ = writeln!(out, "      <div class=\"pair-header\">");
            let _ = writeln!(
                out,
                "        <div><strong>#{rank}</strong> <code>{}</code> &harr; <code>{}</code></div>",
                escape_html(&m.left_id),
                escape_html(&m.right_id)
            );
            let _ = writeln!(
                out,
                "        <div><span class=\"badge {risk_cls}\">{risk_lbl} {:.1}%</span></div>",
                m.breakdown.overall * 100.0
            );
            let _ = writeln!(out, "      </div>");
            let _ = writeln!(out, "      <div class=\"pair-digests\">");
            let _ = writeln!(
                out,
                "        <div><strong>Left SHA-256:</strong> <span class=\"hash\">{}</span><br><strong>Left BLAKE3:</strong> <span class=\"hash\">{}</span></div>",
                escape_html(&m.left_digest.sha256),
                escape_html(&m.left_digest.blake3)
            );
            let _ = writeln!(
                out,
                "        <div><strong>Right SHA-256:</strong> <span class=\"hash\">{}</span><br><strong>Right BLAKE3:</strong> <span class=\"hash\">{}</span></div>",
                escape_html(&m.right_digest.sha256),
                escape_html(&m.right_digest.blake3)
            );
            let _ = writeln!(out, "      </div>");

            for (p_idx, passage) in m.passages.iter().enumerate() {
                let _ = writeln!(out, "      <div class=\"passage\">");
                let _ = writeln!(
                    out,
                    "        <div class=\"passage-head\"><span><strong>{} #{}</strong> — L{}..L{} &harr; R{}..R{}</span><span>{} | {:.1}% | {} tokens</span></div>",
                    if zh { "匹配片段" } else { "Passage" },
                    p_idx + 1,
                    passage.left_start_line,
                    passage.left_end_line,
                    passage.right_start_line,
                    passage.right_end_line,
                    match_kind_label(passage.match_kind, zh),
                    passage.similarity * 100.0,
                    passage.matched_tokens
                );
                let _ = writeln!(out, "        <div class=\"side-by-side\">");
                let _ = writeln!(
                    out,
                    "          <div class=\"pane\"><div class=\"pane-title\">{} (L{}..=L{})</div><pre>{}</pre></div>",
                    escape_html(&m.left_id),
                    passage.left_start_line,
                    passage.left_end_line,
                    escape_html(&passage.left_excerpt)
                );
                let _ = writeln!(
                    out,
                    "          <div class=\"pane\"><div class=\"pane-title\">{} (R{}..=R{})</div><pre>{}</pre></div>",
                    escape_html(&m.right_id),
                    passage.right_start_line,
                    passage.right_end_line,
                    escape_html(&passage.right_excerpt)
                );
                let _ = writeln!(out, "        </div>");
                let _ = writeln!(out, "      </div>");
            }
            let _ = writeln!(out, "    </div>");
        }
        let _ = writeln!(out, "  </section>");
    }

    // 6. Cryptographic Chain-of-Custody Evidence Manifest
    let _ = writeln!(out, "  <section>");
    let _ = writeln!(
        out,
        "    <div class=\"section-head\"><h2>{}</h2><span>{} {}</span></div>",
        if zh {
            "加密证据完整性清单（SHA-256 & BLAKE3）"
        } else {
            "Cryptographic Evidence Integrity Manifest (SHA-256 & BLAKE3)"
        },
        report.evidence_manifest.len(),
        if zh { "项证据" } else { "artifacts" }
    );
    let _ = writeln!(out, "    <table>");
    let _ = writeln!(out, "      <thead><tr>");
    let _ = writeln!(out, "        <th>{}</th>", if zh { "归属" } else { "Side" });
    let _ = writeln!(out, "        <th>{}</th>", if zh { "文件 / 片段标识" } else { "Artifact ID" });
    let _ = writeln!(out, "        <th>{}</th>", if zh { "语言" } else { "Lang" });
    let _ = writeln!(out, "        <th>{}</th>", if zh { "字节 / 行数" } else { "Bytes / Lines" });
    let _ = writeln!(out, "        <th>SHA-256</th>");
    let _ = writeln!(out, "        <th>BLAKE3</th>");
    let _ = writeln!(out, "      </tr></thead>");
    let _ = writeln!(out, "      <tbody>");
    for ev in &report.evidence_manifest {
        let _ = writeln!(out, "      <tr>");
        let _ = writeln!(out, "        <td>{}</td>", escape_html(&ev.side));
        let _ = writeln!(out, "        <td><code>{}</code></td>", escape_html(&ev.id));
        let _ = writeln!(out, "        <td>{}</td>", ev.language.display_name());
        let _ = writeln!(
            out,
            "        <td>{} B / {} ln</td>",
            ev.digest.byte_len, ev.digest.line_count
        );
        let _ = writeln!(
            out,
            "        <td class=\"hash\">{}</td>",
            escape_html(&ev.digest.sha256)
        );
        let _ = writeln!(
            out,
            "        <td class=\"hash\">{}</td>",
            escape_html(&ev.digest.blake3)
        );
        let _ = writeln!(out, "      </tr>");
    }
    let _ = writeln!(out, "      </tbody>");
    let _ = writeln!(out, "    </table>");
    let _ = writeln!(out, "  </section>");

    let _ = writeln!(out, "</div>");
    let _ = writeln!(out, "</body>");
    let _ = writeln!(out, "</html>");
    out
}

/// Export a structured GitHub-Flavored Markdown forensic plagiarism report localized for `locale`.
pub fn export_forensic_markdown(report: &BatchSimilarityReport, locale: Locale) -> String {
    let zh = locale == Locale::ZhCn;
    let mut out = String::with_capacity(4096);

    if zh {
        let _ = writeln!(out, "# 代码查重与相似性取证审计报告");
    } else {
        let _ = writeln!(out, "# Forensic Code Plagiarism & Similarity Audit Report");
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "- **{}**: `{}`",
        if zh { "报告编号" } else { "Report ID" },
        report.report_id
    );
    let _ = writeln!(
        out,
        "- **{}**: `{}`",
        if zh { "UTC 生成时间" } else { "Generated (UTC)" },
        report.generated_at.to_rfc3339()
    );
    let _ = writeln!(
        out,
        "- **{}**: {}",
        if zh { "分析模式" } else { "Mode" },
        mode_label(report.mode, zh)
    );
    let _ = writeln!(
        out,
        "- **{}**: `lc-plagiarism v{}`",
        if zh { "引擎版本" } else { "Engine Version" },
        report.engine_version
    );
    let _ = writeln!(
        out,
        "- **{}**: {} ms",
        if zh { "分析耗时" } else { "Elapsed" },
        report.elapsed_ms
    );
    let _ = writeln!(out);

    // Parameters
    let _ = writeln!(
        out,
        "## {}",
        if zh {
            "算法与配置参数"
        } else {
            "Algorithm & Configuration Parameters"
        }
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "| Parameter | Value |");
    let _ = writeln!(out, "| --- | --- |");
    let _ = writeln!(out, "| Threshold | {:.1}% |", report.config.threshold * 100.0);
    let _ = writeln!(out, "| K-gram Size | {} |", report.config.kgram_size);
    let _ = writeln!(out, "| Window Size | {} |", report.config.window_size);
    let _ = writeln!(out, "| Min Matched Tokens | {} |", report.config.min_matched_tokens);
    let _ = writeln!(
        out,
        "| Canonicalize Identifiers | {} |",
        report.config.canonicalize_identifiers
    );
    let _ = writeln!(out, "| Ignore Comments | {} |", report.config.ignore_comments);
    let _ = writeln!(
        out,
        "| Ignore Whitespace | {} |",
        report.config.ignore_whitespace
    );
    let _ = writeln!(out, "| Enable AST | {} |", report.config.enable_ast);
    let _ = writeln!(out);

    // Risk Summary
    let _ = writeln!(
        out,
        "## {}",
        if zh { "风险统计汇总" } else { "Risk Summary" }
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Critical (>=80%) | High (60-79%) | Moderate (40-59%) | Low (<40%) | Total Flagged | Candidate Pairs |"
    );
    let _ = writeln!(out, "| ---: | ---: | ---: | ---: | ---: | ---: |");
    let _ = writeln!(
        out,
        "| {} | {} | {} | {} | {} | {} |",
        report.summary.critical,
        report.summary.high,
        report.summary.moderate,
        report.summary.low,
        report.summary.total_matches,
        report.candidate_pairs_evaluated
    );
    let _ = writeln!(out);

    // Ranked Suspicious Pairs
    let _ = writeln!(
        out,
        "## {}",
        if zh { "可疑相似对排行" } else { "Ranked Suspicious Pairs" }
    );
    let _ = writeln!(out);
    if report.matches.is_empty() {
        let _ = writeln!(
            out,
            "{}",
            if zh {
                "_未发现超过阈值的相似代码对。_"
            } else {
                "_No pairs exceeded the configured similarity threshold._"
            }
        );
    } else {
        let _ = writeln!(
            out,
            "| # | Risk | Overall | Winnow | AST | Line | L→R Containment | Matched Tokens | Left | Right |"
        );
        let _ = writeln!(
            out,
            "| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |"
        );
        for (idx, m) in report.matches.iter().enumerate() {
            let risk_lbl = if zh { m.risk.label_zh() } else { m.risk.label_en() };
            let _ = writeln!(
                out,
                "| {} | {} | {:.1}% | {:.1}% | {:.1}% | {:.1}% | {:.1}% | {} | `{}` | `{}` |",
                idx + 1,
                risk_lbl,
                m.breakdown.overall * 100.0,
                m.breakdown.token_winnow * 100.0,
                m.breakdown.ast_structural * 100.0,
                m.breakdown.line_similarity * 100.0,
                m.breakdown.containment_left_in_right * 100.0,
                m.breakdown.matched_tokens,
                escape_md_cell(&m.left_id),
                escape_md_cell(&m.right_id),
            );
        }
        let _ = writeln!(out);

        // Matched Passage Excerpts
        let _ = writeln!(
            out,
            "## {}",
            if zh { "匹配片段证据" } else { "Matched Passage Evidence" }
        );
        let _ = writeln!(out);
        for (idx, m) in report.matches.iter().enumerate() {
            let _ = writeln!(
                out,
                "### #{}: `{}` ↔ `{}` ({:.1}%)",
                idx + 1,
                m.left_id,
                m.right_id,
                m.breakdown.overall * 100.0
            );
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "- Left SHA-256: `{}` / BLAKE3: `{}`",
                m.left_digest.sha256, m.left_digest.blake3
            );
            let _ = writeln!(
                out,
                "- Right SHA-256: `{}` / BLAKE3: `{}`",
                m.right_digest.sha256, m.right_digest.blake3
            );
            let _ = writeln!(out);
            for (p_idx, p) in m.passages.iter().enumerate() {
                let _ = writeln!(
                    out,
                    "#### Passage {} — `L{}..=L{}` ↔ `R{}..=R{}` ({}, {:.1}%, {} tokens)",
                    p_idx + 1,
                    p.left_start_line,
                    p.left_end_line,
                    p.right_start_line,
                    p.right_end_line,
                    match_kind_label(p.match_kind, zh),
                    p.similarity * 100.0,
                    p.matched_tokens
                );
                let _ = writeln!(out);
                let _ = writeln!(out, "**Left (`L{}..=L{}`):**", p.left_start_line, p.left_end_line);
                let _ = writeln!(out, "```");
                let _ = writeln!(out, "{}", p.left_excerpt);
                let _ = writeln!(out, "```");
                let _ = writeln!(
                    out,
                    "**Right (`R{}..=R{}`):**",
                    p.right_start_line, p.right_end_line
                );
                let _ = writeln!(out, "```");
                let _ = writeln!(out, "{}", p.right_excerpt);
                let _ = writeln!(out, "```");
                let _ = writeln!(out);
            }
        }
    }

    // Cryptographic Evidence Manifest
    let _ = writeln!(
        out,
        "## {}",
        if zh {
            "加密证据完整性清单（SHA-256 & BLAKE3）"
        } else {
            "Cryptographic Evidence Manifest (SHA-256 & BLAKE3)"
        }
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "| Side | Artifact ID | Language | Bytes | Lines | SHA-256 | BLAKE3 |");
    let _ = writeln!(out, "| --- | --- | --- | ---: | ---: | --- | --- |");
    for ev in &report.evidence_manifest {
        let _ = writeln!(
            out,
            "| {} | `{}` | {} | {} | {} | `{}` | `{}` |",
            escape_md_cell(&ev.side),
            escape_md_cell(&ev.id),
            ev.language.display_name(),
            ev.digest.byte_len,
            ev.digest.line_count,
            ev.digest.sha256,
            ev.digest.blake3
        );
    }

    out
}

/// Export the full [`BatchSimilarityReport`] as pretty-printed JSON.
pub fn export_forensic_json(report: &BatchSimilarityReport) -> PlagiarismResult<String> {
    Ok(serde_json::to_string_pretty(report)?)
}

/// Export ranked suspicious matches as RFC 4180 CSV with full cryptographic hashes.
pub fn export_forensic_csv(report: &BatchSimilarityReport) -> String {
    let mut out = String::with_capacity(1024 + report.matches.len() * 256);
    let _ = writeln!(
        out,
        "rank,risk,overall_score,token_winnow,ast_structural,line_similarity,containment_left_in_right,containment_right_in_left,matched_tokens,matched_lines,passage_count,left_id,right_id,left_language,right_language,left_sha256,left_blake3,right_sha256,right_blake3"
    );

    for (idx, m) in report.matches.iter().enumerate() {
        let _ = writeln!(
            out,
            "{},{},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{},{},{},{},{},{},{},{},{},{},{}",
            idx + 1,
            csv_escape(m.risk.label_en()),
            m.breakdown.overall,
            m.breakdown.token_winnow,
            m.breakdown.ast_structural,
            m.breakdown.line_similarity,
            m.breakdown.containment_left_in_right,
            m.breakdown.containment_right_in_left,
            m.breakdown.matched_tokens,
            m.breakdown.matched_lines,
            m.passages.len(),
            csv_escape(&m.left_id),
            csv_escape(&m.right_id),
            csv_escape(m.left_language.display_name()),
            csv_escape(m.right_language.display_name()),
            csv_escape(&m.left_digest.sha256),
            csv_escape(&m.left_digest.blake3),
            csv_escape(&m.right_digest.sha256),
            csv_escape(&m.right_digest.blake3),
        );
    }
    out
}

fn write_card(out: &mut String, label: &str, value: usize, cls: &str) {
    let class_attr = if cls.is_empty() {
        "card".to_string()
    } else {
        format!("card {cls}")
    };
    let _ = writeln!(
        out,
        "      <div class=\"{class_attr}\"><div class=\"label\">{}</div><div class=\"value\">{value}</div></div>",
        escape_html(label)
    );
}

fn write_param(out: &mut String, key: &str, value: &str) {
    let _ = writeln!(
        out,
        "      <div class=\"param-row\"><span>{}</span><strong>{}</strong></div>",
        escape_html(key),
        escape_html(value)
    );
}

fn risk_class(risk: PlagiarismRisk) -> &'static str {
    match risk {
        PlagiarismRisk::Critical => "critical",
        PlagiarismRisk::High => "high",
        PlagiarismRisk::Moderate => "moderate",
        PlagiarismRisk::Low => "low",
    }
}

fn mode_label(mode: BatchMode, zh: bool) -> &'static str {
    match (mode, zh) {
        (BatchMode::SnippetVsCorpus, true) => "代码片段 vs 语料库查重",
        (BatchMode::SnippetVsCorpus, false) => "Snippet vs Corpus Scan",
        (BatchMode::CrossDirectoryMatrix, true) => "跨目录 N×M 批量矩阵查重",
        (BatchMode::CrossDirectoryMatrix, false) => "Cross-Directory N×M Matrix",
        (BatchMode::AllPairsPeerCorpus, true) => "语料库 N×N 两两互查",
        (BatchMode::AllPairsPeerCorpus, false) => "All-Pairs N×N Peer Corpus",
    }
}

fn match_kind_label(kind: MatchKind, zh: bool) -> &'static str {
    match (kind, zh) {
        (MatchKind::Exact, true) => "精确复制 (Exact)",
        (MatchKind::Exact, false) => "Exact",
        (MatchKind::RenamedIdentifiers, true) => "标识符重命名 (Renamed)",
        (MatchKind::RenamedIdentifiers, false) => "Renamed Identifiers",
        (MatchKind::StructuralAst, true) => "AST 结构相似 (Structural AST)",
        (MatchKind::StructuralAst, false) => "Structural AST",
    }
}

fn bool_label(v: bool, zh: bool) -> &'static str {
    match (v, zh) {
        (true, true) => "启用",
        (false, true) => "禁用",
        (true, false) => "Enabled",
        (false, false) => "Disabled",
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

fn csv_escape(field: &str) -> String {
    if field.contains([',', '"', '\n', '\r']) {
        let escaped = field.replace('"', "\"\"");
        format!("\"{escaped}\"")
    } else {
        field.to_string()
    }
}
