use std::f32::consts::PI;

use lc_core::{DiffKind, Locale, ThemeId};
use lc_media::{
    AudioCompareOptions, AudioCompareReport, AudioDiffKind, AudioFormat, AudioTags,
    build_demo_wav_pair, compare_audio_bytes, compare_audio_bytes_with_options,
    compare_audio_files, decode_audio_bytes, encode_pcm16_flac, encode_pcm16_ogg_flac,
    encode_pcm16_wav, export_audio_html, export_audio_json, export_audio_markdown,
    is_audio_extension, render_spectrogram_rgba,
};

fn sine_wave(freq_hz: f32, sample_rate: u32, duration_secs: f64, amplitude: f32) -> Vec<f32> {
    let n = (sample_rate as f64 * duration_secs).round() as usize;
    (0..n)
        .map(|i| {
            let t = i as f32 / sample_rate as f32;
            amplitude * (2.0 * PI * freq_hz * t).sin()
        })
        .collect()
}

#[test]
fn wav_flac_and_ogg_synthesis_decode_and_tag_extraction() {
    let sample_rate = 16_000u32;
    let samples = sine_wave(440.0, sample_rate, 0.5, 0.6);
    let tags = AudioTags {
        title: Some("A440 Reference Tone".to_string()),
        artist: Some("LovelyCompare Lab".to_string()),
        album: Some("Test Suite".to_string()),
        date: Some("2026".to_string()),
        encoder: Some("Pure-Rust Synth".to_string()),
        comment: Some("Lossless verification".to_string()),
        ..Default::default()
    };

    // 1. WAV synthesis & decode (also verify stereo downmix to mono)
    let stereo_samples: Vec<f32> = samples.iter().flat_map(|&s| [s, s]).collect();
    let wav_bytes = encode_pcm16_wav(&stereo_samples, sample_rate, 2, &tags);
    let wav = decode_audio_bytes("tone.wav", &wav_bytes).expect("decode WAV");
    assert_eq!(wav.metadata.format, AudioFormat::Wav);
    assert_eq!(wav.metadata.sample_rate, sample_rate);
    assert_eq!(wav.metadata.channels, 2);
    assert_eq!(wav.metadata.bits_per_sample, Some(16));
    assert_eq!(wav.samples.len(), samples.len());
    assert!((wav.metadata.duration_secs - 0.5).abs() < 1e-3);
    assert_eq!(wav.metadata.sha256.len(), 64);
    assert_eq!(wav.metadata.blake3.len(), 64);
    assert_eq!(wav.metadata.tags.title.as_deref(), Some("A440 Reference Tone"));
    assert_eq!(wav.metadata.tags.artist.as_deref(), Some("LovelyCompare Lab"));
    assert_eq!(wav.metadata.tags.album.as_deref(), Some("Test Suite"));
    assert_eq!(wav.metadata.tags.date.as_deref(), Some("2026"));
    assert_eq!(wav.metadata.tags.encoder.as_deref(), Some("Pure-Rust Synth"));
    assert_eq!(wav.metadata.tags.comment.as_deref(), Some("Lossless verification"));

    // 2. Native FLAC synthesis & decode
    let flac_bytes = encode_pcm16_flac(&samples, sample_rate, &tags);
    let flac = decode_audio_bytes("tone.flac", &flac_bytes).expect("decode FLAC");
    assert_eq!(flac.metadata.format, AudioFormat::Flac);
    assert_eq!(flac.metadata.sample_rate, sample_rate);
    assert_eq!(flac.metadata.channels, 1);
    assert_eq!(flac.samples.len(), samples.len());
    assert_eq!(flac.metadata.tags.title.as_deref(), Some("A440 Reference Tone"));
    assert_eq!(flac.metadata.tags.artist.as_deref(), Some("LovelyCompare Lab"));

    // 3. Ogg-FLAC (.ogg) synthesis & decode
    let ogg_bytes = encode_pcm16_ogg_flac(&samples, sample_rate, &tags);
    let ogg = decode_audio_bytes("tone.ogg", &ogg_bytes).expect("decode OGG");
    assert_eq!(ogg.metadata.format, AudioFormat::Ogg);
    assert_eq!(ogg.metadata.sample_rate, sample_rate);
    assert_eq!(ogg.metadata.channels, 1);
    assert_eq!(ogg.samples.len(), samples.len());
    assert_eq!(ogg.metadata.tags.title.as_deref(), Some("A440 Reference Tone"));

    // 4. Lossless cross-format comparison (WAV vs FLAC & FLAC vs OGG) -> near-identical
    let wav_vs_flac =
        compare_audio_bytes("tone.wav", &wav_bytes, "tone.flac", &flac_bytes).unwrap();
    assert!(
        wav_vs_flac.spectral_similarity > 0.9999,
        "expected ~1.0 spectral similarity, got {}",
        wav_vs_flac.spectral_similarity
    );
    assert!(wav_vs_flac.waveform_correlation > 0.9999);
    assert!(wav_vs_flac.diff_segments.is_empty());

    let flac_vs_ogg =
        compare_audio_bytes("tone.flac", &flac_bytes, "tone.ogg", &ogg_bytes).unwrap();
    assert!((flac_vs_ogg.spectral_similarity - 1.0).abs() < 1e-6);
    assert!((flac_vs_ogg.waveform_correlation - 1.0).abs() < 1e-6);
    assert!(flac_vs_ogg.diff_segments.is_empty());

    assert!(is_audio_extension("song.wav"));
    assert!(is_audio_extension("track.FLAC"));
    assert!(is_audio_extension("voice.ogg"));
    assert!(is_audio_extension("clip.mp3"));
    assert!(!is_audio_extension("data.parquet"));
}

#[test]
fn identical_audio_produces_perfect_similarity_and_empty_diff() {
    let (left_wav, _) = build_demo_wav_pair();
    let report =
        compare_audio_bytes("master_a.wav", &left_wav, "master_b.wav", &left_wav).unwrap();

    assert!(report.identical_audio);
    assert!((report.spectral_similarity - 1.0).abs() < 1e-9);
    assert!((report.waveform_correlation - 1.0).abs() < 1e-9);
    assert!((report.fingerprint_similarity - 1.0).abs() < 1e-9);
    assert!(report.rms_delta_db.abs() < 1e-9);
    assert!(report.peak_delta_db.abs() < 1e-9);
    assert!(report.duration_delta_secs.abs() < 1e-9);
    assert!(report.diff_segments.is_empty());
    assert_eq!(report.heatmap_diff_pixels, 0);
    assert!(report.heatmap_diff_percent.abs() < 1e-9);
    assert!(
        report
            .tag_diffs
            .iter()
            .all(|row| row.kind == DiffKind::Unchanged)
    );
}

#[test]
fn demo_wav_pair_detects_spliced_tone_burst_trimmed_tail_heatmap_and_tag_diffs() {
    let (left_wav, right_wav) = build_demo_wav_pair();
    let report =
        compare_audio_bytes("demo_left.wav", &left_wav, "demo_right.wav", &right_wav).unwrap();

    assert!(!report.identical_audio);
    assert_eq!(report.left_waveform.bins.len(), 512);
    assert_eq!(report.right_waveform.bins.len(), 512);
    assert!((report.left.duration_secs - 2.5).abs() < 0.01);
    assert!((report.right.duration_secs - 2.2).abs() < 0.01);
    assert!((report.duration_delta_secs - (-0.3)).abs() < 0.02);

    // Similarity strictly between 0 and 1 (shared melody outside 1.1s..1.6s and 2.2s..2.5s)
    assert!(report.spectral_similarity > 0.5 && report.spectral_similarity < 0.99);
    assert!(report.waveform_correlation > 0.4 && report.waveform_correlation < 0.99);

    // Spectrogram & Difference Heatmap RGBA buffer verification (256x256x4)
    assert_eq!(report.left_spectrogram.width, 256);
    assert_eq!(report.left_spectrogram.height, 256);
    assert_eq!(report.diff_heatmap.width, 256);
    assert_eq!(report.diff_heatmap.height, 256);
    assert_eq!(report.diff_heatmap.rgba.len(), 256 * 256 * 4);
    assert!(report.heatmap_diff_pixels > 100);
    assert!(report.heatmap_diff_percent > 0.1);

    // Verify heatmap highlights the 1.2kHz bin during the 1.1s..1.6s burst window
    let mid_burst_x = ((1.35 / 2.5) * 256.0) as u32;
    let freq_bin_1200 = ((1200.0f64 / 16_000.0) * 512.0).round() as u32;
    let y_1200 = 255 - freq_bin_1200;
    let burst_px = report.diff_heatmap.pixel(mid_burst_x, y_1200).unwrap();
    // Added energy renders in warm amber/orange/yellow -> high red channel relative to slate bg
    assert!(
        burst_px[0] >= 165 && burst_px[3] == 255,
        "expected warm added-energy pixel at 1.35s / 1200Hz, got {burst_px:?}"
    );

    // Single-track spectrogram RGBA helper check
    let left_spec_img = render_spectrogram_rgba(&report.left_spectrogram);
    assert_eq!(left_spec_img.rgba.len(), 256 * 256 * 4);

    // Exact divergence segment detection:
    // 1) Injected 1.2kHz tone burst covering ~1.1s..1.6s
    let burst_seg = report
        .diff_segments
        .iter()
        .find(|s| s.start_sec <= 1.15 && s.end_sec >= 1.55)
        .expect("expected divergence segment covering 1.1s..1.6s tone burst");
    assert!(
        (burst_seg.start_sec - 1.1).abs() < 0.08,
        "burst start_sec={} out of expected range",
        burst_seg.start_sec
    );
    assert!(
        (burst_seg.end_sec - 1.6).abs() < 0.08,
        "burst end_sec={} out of expected range",
        burst_seg.end_sec
    );
    assert!(
        (burst_seg.dominant_freq_hz - 1200.0).abs() < 120.0,
        "expected dominant_freq_hz near 1200 Hz, got {}",
        burst_seg.dominant_freq_hz
    );

    // 2) Trimmed tail segment covering ~2.2s..2.5s
    let tail_seg = report
        .diff_segments
        .iter()
        .find(|s| s.start_sec >= 2.1 && s.end_sec >= 2.45)
        .expect("expected trimmed tail divergence segment covering 2.2s..2.5s");
    assert_eq!(tail_seg.kind, AudioDiffKind::MutedOrTrimmed);

    // Tag diff verification
    let title_diff = report
        .tag_diffs
        .iter()
        .find(|r| r.key == "title")
        .expect("title tag diff");
    assert_eq!(title_diff.kind, DiffKind::Modified);

    let artist_diff = report
        .tag_diffs
        .iter()
        .find(|r| r.key == "artist")
        .expect("artist tag diff");
    assert_eq!(artist_diff.kind, DiffKind::Unchanged);

    let encoder_diff = report
        .tag_diffs
        .iter()
        .find(|r| r.key == "encoder")
        .expect("encoder tag diff");
    assert_eq!(encoder_diff.kind, DiffKind::Modified);

    let comment_diff = report
        .tag_diffs
        .iter()
        .find(|r| r.key == "comment")
        .expect("comment tag diff");
    assert_eq!(comment_diff.kind, DiffKind::Modified);
}

#[test]
fn different_sample_rates_and_disjoint_frequencies_behave_accurately() {
    let tags = AudioTags::default();
    let left_16k = encode_pcm16_wav(&sine_wave(440.0, 16_000, 1.0, 0.5), 16_000, 1, &tags);
    let right_32k_same = encode_pcm16_wav(&sine_wave(440.0, 32_000, 1.0, 0.5), 32_000, 1, &tags);
    let right_16k_other = encode_pcm16_wav(&sine_wave(3500.0, 16_000, 1.0, 0.5), 16_000, 1, &tags);

    let resampled_report =
        compare_audio_bytes("a_16k.wav", &left_16k, "a_32k.wav", &right_32k_same).unwrap();
    assert!(
        resampled_report.spectral_similarity > 0.97,
        "expected resampled same tone similarity > 0.97, got {}",
        resampled_report.spectral_similarity
    );

    let disjoint_report =
        compare_audio_bytes("a440.wav", &left_16k, "a3500.wav", &right_16k_other).unwrap();
    assert!(
        disjoint_report.spectral_similarity < 0.08,
        "expected disjoint tones spectral similarity < 0.08, got {}",
        disjoint_report.spectral_similarity
    );
    assert!(!disjoint_report.diff_segments.is_empty());
}

#[test]
fn file_compare_and_html_markdown_json_report_exports_with_xss_escaping() {
    let dir = tempfile::tempdir().unwrap();
    let left_path = dir.path().join("left_demo.wav");
    let right_path = dir.path().join("right_demo.wav");
    let (l_bytes, r_bytes) = build_demo_wav_pair();
    std::fs::write(&left_path, &l_bytes).unwrap();
    std::fs::write(&right_path, &r_bytes).unwrap();

    let mut report = compare_audio_files(&left_path, &right_path).unwrap();
    // Inject XSS probe into file name to ensure strict HTML escaping
    report.left.file_name = "<script>alert('xss')</script>.wav".to_string();

    let html_en = export_audio_html(&report, ThemeId::PrecisionLight, Locale::EnUs);
    assert!(html_en.starts_with("<!DOCTYPE html>"));
    assert!(html_en.contains("<svg viewBox="));
    assert!(html_en.contains("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;.wav"));
    assert!(!html_en.contains("<script>alert('xss')</script>"));
    assert!(html_en.contains("Spectral Similarity"));

    let html_zh = export_audio_html(&report, ThemeId::WarmPaper, Locale::ZhCn);
    assert!(html_zh.contains("lang=\"zh-CN\""));
    assert!(html_zh.contains("频谱余弦相似度"));

    let md = export_audio_markdown(&report);
    assert!(md.contains("# Audio Forensic Compare:"));
    assert!(md.contains("## Detected Divergence Segments"));
    assert!(md.contains("## Audio Metadata Tags Diff"));
    assert!(md.contains("Spectral Cosine Similarity"));

    // Use compact spectrogram for fast JSON round-trip test
    let small_opts = AudioCompareOptions {
        waveform_bins: 64,
        spectrogram_width: 32,
        spectrogram_height: 32,
        segment_delta_db_threshold: 12.0,
    };
    let compact = compare_audio_bytes_with_options(
        "l.wav",
        &l_bytes,
        "r.wav",
        &r_bytes,
        &small_opts,
    )
    .unwrap();
    let json = export_audio_json(&compact).unwrap();
    let parsed: AudioCompareReport = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.left.sha256, compact.left.sha256);
    assert_eq!(parsed.diff_segments.len(), compact.diff_segments.len());
    assert_eq!(parsed.diff_heatmap.rgba.len(), 32 * 32 * 4);
}

#[test]
fn empty_and_corrupt_audio_inputs_fail_gracefully_without_panicking() {
    assert!(decode_audio_bytes("empty.wav", &[]).is_err());
    assert!(decode_audio_bytes("garbage.wav", b"not an audio file at all").is_err());
    assert!(compare_audio_bytes("a.mp3", b"corrupt", "b.mp3", b"corrupt").is_err());
}
