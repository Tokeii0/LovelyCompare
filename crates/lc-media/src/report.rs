//! Self-contained audio comparison report exporters (HTML5 with embedded inline SVG dual-track
//! waveform + theme palette, GitHub-Flavored Markdown, and deterministic JSON).

use std::fmt::Write as _;

use lc_core::{DiffKind, Locale, ThemeId, tr};

use crate::MediaResult;
use crate::diff::AudioCompareReport;

/// Export a self-contained HTML5 audio comparison report styled with [`ThemeId`] and localized
/// in [`Locale`] (zero external CDN assets, inline SVG dual-track waveform, full XSS escaping).
pub fn export_audio_html(report: &AudioCompareReport, theme: ThemeId, locale: Locale) -> String {
    let palette = theme.palette();
    let title = tr(locale, "audio.title");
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
        "    :root {{ --bg: {}; --panel: {}; --editor: {}; --border: {}; --text: {}; --muted: {}; --accent: {}; --add-bg: {}; --add-fg: {}; --del-bg: {}; --del-fg: {}; --mod-bg: {}; --mod-fg: {}; }}",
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
    );
    let _ = writeln!(
        out,
        "    * {{ box-sizing: border-box; }}
    body {{ margin: 0; padding: 24px; background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; font-size: 13px; line-height: 1.5; }}
    .container {{ max-width: 1280px; margin: 0 auto; }}
    header {{ background: var(--panel); border: 1px solid var(--border); border-radius: 6px; padding: 18px 20px; margin-bottom: 16px; }}
    h1 {{ margin: 0 0 8px 0; font-size: 19px; font-weight: 600; }}
    .meta {{ color: var(--muted); font-size: 12px; display: flex; flex-wrap: wrap; gap: 16px; }}
    .mono {{ font-family: 'Cascadia Code', 'JetBrains Mono', Consolas, monospace; font-size: 12px; word-break: break-all; }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(168px, 1fr)); gap: 10px; margin-top: 14px; }}
    .kpi {{ background: var(--bg); border: 1px solid var(--border); border-radius: 5px; padding: 10px 12px; font-variant-numeric: tabular-nums; }}
    .kpi-label {{ color: var(--muted); font-size: 11px; }}
    .kpi-val {{ font-size: 16px; font-weight: 600; margin-top: 2px; }}
    section {{ background: var(--panel); border: 1px solid var(--border); border-radius: 6px; margin-bottom: 16px; overflow: hidden; }}
    .section-head {{ padding: 10px 16px; border-bottom: 1px solid var(--border); font-weight: 600; font-size: 13px; display: flex; justify-content: space-between; align-items: center; }}
    .wave-box {{ padding: 12px 16px; background: var(--editor); }}
    table {{ width: 100%; border-collapse: collapse; font-variant-numeric: tabular-nums; }}
    th, td {{ padding: 6px 10px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
    th {{ background: var(--bg); color: var(--muted); font-weight: 600; font-size: 12px; }}
    tr.added {{ background: var(--add-bg); }}
    tr.removed {{ background: var(--del-bg); }}
    tr.modified {{ background: var(--mod-bg); }}"
    );
    let _ = writeln!(out, "  </style>");
    let _ = writeln!(out, "</head>");
    let _ = writeln!(out, "<body>");
    let _ = writeln!(out, "<div class=\"container\">");

    // Header & KPI summary
    let _ = writeln!(out, "  <header>");
    let _ = writeln!(out, "    <h1>{}</h1>", escape_html(title));
    let _ = writeln!(
        out,
        "    <div class=\"meta\"><span>{}: <strong>{}</strong> ({}, {:.2}s)</span><span>{}: <strong>{}</strong> ({}, {:.2}s)</span><span>{}: {}</span></div>",
        if is_zh { "左侧音频" } else { "Left Audio" },
        escape_html(&report.left.file_name),
        report.left.format.as_str(),
        report.left.duration_secs,
        if is_zh { "右侧音频" } else { "Right Audio" },
        escape_html(&report.right.file_name),
        report.right.format.as_str(),
        report.right.duration_secs,
        if is_zh { "生成时间" } else { "Generated" },
        report.generated_at.to_rfc3339()
    );
    let _ = writeln!(
        out,
        "    <div class=\"meta mono\" style=\"margin-top:6px;\"><span>L SHA-256: {}</span><span>R SHA-256: {}</span></div>",
        escape_html(&report.left.sha256),
        escape_html(&report.right.sha256)
    );

    let _ = writeln!(out, "    <div class=\"kpis\">");
    write_kpi(
        &mut out,
        if is_zh { "频谱余弦相似度" } else { "Spectral Similarity" },
        &format!("{:.2}%", report.spectral_similarity * 100.0),
    );
    write_kpi(
        &mut out,
        if is_zh { "波形相关性" } else { "Waveform Correlation" },
        &format!("{:.4}", report.waveform_correlation),
    );
    write_kpi(
        &mut out,
        if is_zh { "指纹相似度" } else { "Fingerprint Match" },
        &format!("{:.1}%", report.fingerprint_similarity * 100.0),
    );
    write_kpi(
        &mut out,
        if is_zh { "RMS 响度差" } else { "RMS Delta" },
        &format!("{:+.2} dB", report.rms_delta_db),
    );
    write_kpi(
        &mut out,
        if is_zh { "峰值电平差" } else { "Peak Delta" },
        &format!("{:+.2} dB", report.peak_delta_db),
    );
    write_kpi(
        &mut out,
        if is_zh { "时长差异" } else { "Duration Delta" },
        &format!("{:+.3} s", report.duration_delta_secs),
    );
    write_kpi(
        &mut out,
        if is_zh { "异常差异区段" } else { "Diff Segments" },
        &report.diff_segments.len().to_string(),
    );
    let _ = writeln!(out, "    </div>");
    let _ = writeln!(out, "  </header>");

    // Dual-track inline SVG waveform preview
    let _ = writeln!(out, "  <section>");
    let _ = writeln!(
        out,
        "    <div class=\"section-head\"><span>{}</span><span>{} bins</span></div>",
        escape_html(tr(locale, "audio.waveform")),
        report.left_waveform.bins.len()
    );
    let _ = writeln!(out, "    <div class=\"wave-box\">");
    let _ = writeln!(out, "{}", render_waveform_svg(report));
    let _ = writeln!(out, "    </div>");
    let _ = writeln!(out, "  </section>");

    // Technical Properties
    let _ = writeln!(out, "  <section>");
    let _ = writeln!(
        out,
        "    <div class=\"section-head\"><span>{}</span><span>Heatmap Diff: {:.2}% ({} px)</span></div>",
        if is_zh { "音频技术参数与响度" } else { "Technical Properties & Loudness" },
        report.heatmap_diff_percent,
        report.heatmap_diff_pixels
    );
    let _ = writeln!(
        out,
        "    <table><thead><tr><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
        if is_zh { "属性" } else { "Property" },
        if is_zh { "左侧" } else { "Left" },
        if is_zh { "右侧" } else { "Right" }
    );
    write_prop_row(&mut out, "Format / Codec", &format!("{} ({})", report.left.format.as_str(), report.left.codec), &format!("{} ({})", report.right.format.as_str(), report.right.codec));
    write_prop_row(&mut out, tr(locale, "audio.sample_rate"), &format!("{} Hz", report.left.sample_rate), &format!("{} Hz", report.right.sample_rate));
    write_prop_row(&mut out, tr(locale, "audio.channels"), &report.left.channels.to_string(), &report.right.channels.to_string());
    write_prop_row(&mut out, tr(locale, "audio.duration"), &format!("{:.3} s", report.left.duration_secs), &format!("{:.3} s", report.right.duration_secs));
    write_prop_row(&mut out, tr(locale, "audio.rms_db"), &format!("{:.2} dBFS", report.left_loudness.rms_db), &format!("{:.2} dBFS", report.right_loudness.rms_db));
    write_prop_row(&mut out, tr(locale, "audio.peak_db"), &format!("{:.2} dBFS", report.left_loudness.peak_db), &format!("{:.2} dBFS", report.right_loudness.peak_db));
    write_prop_row(&mut out, "Fingerprint (64-bit)", &report.left_fingerprint.hash_hex, &report.right_fingerprint.hash_hex);
    write_prop_row(&mut out, "BLAKE3", &report.left.blake3, &report.right.blake3);
    let _ = writeln!(out, "    </tbody></table>");
    let _ = writeln!(out, "  </section>");

    // Divergence Segments
    let _ = writeln!(out, "  <section>");
    let _ = writeln!(
        out,
        "    <div class=\"section-head\"><span>{}</span><span>{} segments</span></div>",
        if is_zh { "时频差异区段" } else { "Detected Acoustic Divergence Segments" },
        report.diff_segments.len()
    );
    let _ = writeln!(
        out,
        "    <table><thead><tr><th>Start</th><th>End</th><th>Kind</th><th>Peak Δ (dB)</th><th>Dominant Freq</th><th>Description</th></tr></thead><tbody>"
    );
    for seg in &report.diff_segments {
        let _ = writeln!(
            out,
            "      <tr class=\"modified\"><td>{:.3}s</td><td>{:.3}s</td><td>{}</td><td>{:.1} dB</td><td>{:.0} Hz</td><td>{}</td></tr>",
            seg.start_sec,
            seg.end_sec,
            escape_html(seg.kind.as_str()),
            seg.peak_delta_db,
            seg.dominant_freq_hz,
            escape_html(&seg.description)
        );
    }
    let _ = writeln!(out, "    </tbody></table>");
    let _ = writeln!(out, "  </section>");

    // Metadata Tag Diff
    let _ = writeln!(out, "  <section>");
    let _ = writeln!(
        out,
        "    <div class=\"section-head\"><span>{}</span><span>{} tags</span></div>",
        escape_html(tr(locale, "audio.metadata")),
        report.tag_diffs.len()
    );
    let _ = writeln!(
        out,
        "    <table><thead><tr><th>Tag</th><th>Left</th><th>Right</th><th>Status</th></tr></thead><tbody>"
    );
    for row in &report.tag_diffs {
        let cls = match row.kind {
            DiffKind::Added => "added",
            DiffKind::Removed => "removed",
            DiffKind::Modified => "modified",
            _ => "unchanged",
        };
        let _ = writeln!(
            out,
            "      <tr class=\"{cls}\"><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td>{:?}</td></tr>",
            escape_html(&row.key),
            escape_html(row.left.as_deref().unwrap_or("-")),
            escape_html(row.right.as_deref().unwrap_or("-")),
            row.kind
        );
    }
    let _ = writeln!(out, "    </tbody></table>");
    let _ = writeln!(out, "  </section>");

    let _ = writeln!(out, "</div>");
    let _ = writeln!(out, "</body>");
    let _ = writeln!(out, "</html>");
    out
}

/// Export a GitHub-Flavored Markdown report for an [`AudioCompareReport`].
pub fn export_audio_markdown(report: &AudioCompareReport) -> String {
    let mut out = String::with_capacity(4096);
    let _ = writeln!(
        out,
        "# Audio Forensic Compare: `{}` vs `{}`\n",
        report.left.file_name, report.right.file_name
    );
    let _ = writeln!(out, "- **Generated**: `{}`", report.generated_at.to_rfc3339());
    let _ = writeln!(
        out,
        "- **Left**: `{}` ({} / {}, {} Hz, {} ch, {:.3}s, SHA-256 `{}`)",
        report.left.file_name,
        report.left.format.as_str(),
        report.left.codec,
        report.left.sample_rate,
        report.left.channels,
        report.left.duration_secs,
        report.left.sha256
    );
    let _ = writeln!(
        out,
        "- **Right**: `{}` ({} / {}, {} Hz, {} ch, {:.3}s, SHA-256 `{}`)",
        report.right.file_name,
        report.right.format.as_str(),
        report.right.codec,
        report.right.sample_rate,
        report.right.channels,
        report.right.duration_secs,
        report.right.sha256
    );
    let _ = writeln!(
        out,
        "- **Spectral Cosine Similarity**: `{:.2}%`",
        report.spectral_similarity * 100.0
    );
    let _ = writeln!(
        out,
        "- **Waveform Correlation**: `{:.4}`",
        report.waveform_correlation
    );
    let _ = writeln!(
        out,
        "- **Fingerprint Similarity**: `{:.1}%` (`{}` vs `{}`)",
        report.fingerprint_similarity * 100.0,
        report.left_fingerprint.hash_hex,
        report.right_fingerprint.hash_hex
    );
    let _ = writeln!(
        out,
        "- **Loudness & Duration Delta**: RMS `{:+.2} dB`, Peak `{:+.2} dB`, Duration `{:+.3} s`\n",
        report.rms_delta_db, report.peak_delta_db, report.duration_delta_secs
    );

    let _ = writeln!(out, "## Detected Divergence Segments\n");
    if report.diff_segments.is_empty() {
        let _ = writeln!(out, "_No divergent acoustic segments detected._\n");
    } else {
        let _ = writeln!(
            out,
            "| Start (s) | End (s) | Kind | Peak Δ (dB) | Dominant Freq (Hz) | Description |"
        );
        let _ = writeln!(out, "| ---: | ---: | --- | ---: | ---: | --- |");
        for seg in &report.diff_segments {
            let _ = writeln!(
                out,
                "| {:.3} | {:.3} | {} | {:.1} | {:.0} | {} |",
                seg.start_sec,
                seg.end_sec,
                escape_md(seg.kind.as_str()),
                seg.peak_delta_db,
                seg.dominant_freq_hz,
                escape_md(&seg.description)
            );
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "## Audio Metadata Tags Diff\n");
    if report.tag_diffs.is_empty() {
        let _ = writeln!(out, "_No metadata tags present._\n");
    } else {
        let _ = writeln!(out, "| Key | Left | Right | Status |");
        let _ = writeln!(out, "| --- | --- | --- | --- |");
        for row in &report.tag_diffs {
            let _ = writeln!(
                out,
                "| `{}` | `{}` | `{}` | {:?} |",
                escape_md(&row.key),
                escape_md(row.left.as_deref().unwrap_or("-")),
                escape_md(row.right.as_deref().unwrap_or("-")),
                row.kind
            );
        }
        let _ = writeln!(out);
    }

    out
}

/// Export a deterministic pretty-printed JSON representation of [`AudioCompareReport`].
pub fn export_audio_json(report: &AudioCompareReport) -> MediaResult<String> {
    Ok(serde_json::to_string_pretty(report)?)
}

fn render_waveform_svg(report: &AudioCompareReport) -> String {
    let w = 960.0f64;
    let h = 140.0f64;
    let mid = h * 0.5;
    let mut svg = String::with_capacity(4096);
    let _ = writeln!(
        svg,
        "<svg viewBox=\"0 0 960 140\" width=\"100%\" height=\"140\" xmlns=\"http://www.w3.org/2000/svg\">"
    );
    let _ = writeln!(
        svg,
        "  <line x1=\"0\" y1=\"{mid:.1}\" x2=\"{w:.1}\" y2=\"{mid:.1}\" stroke=\"#666\" stroke-opacity=\"0.35\" stroke-width=\"1\"/>"
    );

    // Highlight diff segments behind waveforms
    let dur = report.left_waveform.duration_secs.max(1e-6);
    for seg in &report.diff_segments {
        let x0 = (seg.start_sec / dur).clamp(0.0, 1.0) * w;
        let x1 = (seg.end_sec / dur).clamp(0.0, 1.0) * w;
        let sw = (x1 - x0).max(2.0);
        let _ = writeln!(
            svg,
            "  <rect x=\"{x0:.1}\" y=\"0\" width=\"{sw:.1}\" height=\"{h:.1}\" fill=\"#e85d04\" fill-opacity=\"0.22\"/>"
        );
    }

    let step = w / report.left_waveform.bins.len().max(1) as f64;
    for (i, &(min_v, max_v)) in report.left_waveform.bins.iter().enumerate() {
        let x = i as f64 * step;
        let y1 = mid - (max_v as f64) * (mid - 6.0);
        let y2 = mid - (min_v as f64) * (mid - 6.0);
        let _ = writeln!(
            svg,
            "  <line x1=\"{x:.1}\" y1=\"{y1:.1}\" x2=\"{x:.1}\" y2=\"{y2:.1}\" stroke=\"#3b82f6\" stroke-opacity=\"0.75\" stroke-width=\"1.2\"/>"
        );
    }
    for (i, &(min_v, max_v)) in report.right_waveform.bins.iter().enumerate() {
        let x = i as f64 * step;
        let y1 = mid - (max_v as f64) * (mid - 6.0);
        let y2 = mid - (min_v as f64) * (mid - 6.0);
        let _ = writeln!(
            svg,
            "  <line x1=\"{x:.1}\" y1=\"{y1:.1}\" x2=\"{x:.1}\" y2=\"{y2:.1}\" stroke=\"#f97316\" stroke-opacity=\"0.65\" stroke-width=\"1.0\"/>"
        );
    }
    let _ = writeln!(svg, "</svg>");
    svg
}

fn write_kpi(out: &mut String, label: &str, value: &str) {
    let _ = writeln!(
        out,
        "      <div class=\"kpi\"><div class=\"kpi-label\">{}</div><div class=\"kpi-val\">{}</div></div>",
        escape_html(label),
        escape_html(value)
    );
}

fn write_prop_row(out: &mut String, key: &str, left: &str, right: &str) {
    let cls = if left == right { "unchanged" } else { "modified" };
    let _ = writeln!(
        out,
        "      <tr class=\"{cls}\"><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td></tr>",
        escape_html(key),
        escape_html(left),
        escape_html(right)
    );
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
