use std::f32::consts::PI;

use lc_core::{DiffKind, Locale, ThemeId};
use lc_media::{
    AudioCompareOptions, AudioCompareReport, AudioDiffKind, AudioFormat, AudioTags,
    analyze_pcm_pair_fused, build_demo_wav_pair, build_waveform_track, compare_audio_bytes,
    compare_audio_bytes_with_options, compare_audio_files, compute_loudness_stats,
    compute_spectral_cosine_similarity, compute_spectral_cosine_similarity_linear,
    compute_stft_spectrogram, compute_stft_spectrogram_with_linear, compute_waveform_correlation,
    decode_audio_bytes, decode_audio_file, decode_audio_vec, detect_diff_segments,
    detect_diff_segments_from_frame_rms, detect_diff_segments_with_global_rms, encode_pcm16_flac,
    encode_pcm16_ogg_flac, encode_pcm16_wav, export_audio_html, export_audio_json,
    export_audio_markdown, is_audio_extension, render_spectrogram_rgba,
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
    assert!(decode_audio_vec("empty.wav", Vec::new()).is_err());
    assert!(decode_audio_bytes("garbage.wav", b"not an audio file at all").is_err());
    assert!(compare_audio_bytes("a.mp3", b"corrupt", "b.mp3", b"corrupt").is_err());

    let dir = tempfile::tempdir().unwrap();
    let empty_path = dir.path().join("empty.wav");
    std::fs::write(&empty_path, b"").unwrap();
    assert!(decode_audio_file(&empty_path).is_err());
}

#[test]
fn streaming_decode_audio_file_matches_decode_audio_bytes_and_vec() {
    let dir = tempfile::tempdir().unwrap();
    let sample_rate = 16_000u32;
    // Generate > 128 KiB payload so streaming 64 KiB hash/read spans multiple chunks
    let samples = sine_wave(523.25, sample_rate, 3.0, 0.7);
    let tags = AudioTags {
        title: Some("Streaming Parity Check".to_string()),
        artist: Some("LovelyCompare Lab".to_string()),
        album: Some("Performance Suite".to_string()),
        date: Some("2026".to_string()),
        encoder: Some("Pure-Rust Encoder".to_string()),
        comment: Some("Trailing RIFF INFO and Vorbis Comment parity".to_string()),
        ..Default::default()
    };

    let wav_bytes = encode_pcm16_wav(&samples, sample_rate, 1, &tags);
    let flac_bytes = encode_pcm16_flac(&samples, sample_rate, &tags);
    let ogg_bytes = encode_pcm16_ogg_flac(&samples, sample_rate, &tags);

    for (name, bytes) in [
        ("parity.wav", wav_bytes),
        ("parity.flac", flac_bytes),
        ("parity.ogg", ogg_bytes),
    ] {
        let path = dir.path().join(name);
        std::fs::write(&path, &bytes).unwrap();

        let from_file = decode_audio_file(&path).expect("streaming file decode");
        let from_bytes = decode_audio_bytes(name, &bytes).expect("bytes decode");
        let from_vec = decode_audio_vec(name, bytes).expect("owned vec decode");

        assert_eq!(from_file.metadata, from_bytes.metadata, "metadata mismatch for {name}");
        assert_eq!(from_file.samples, from_bytes.samples, "PCM mismatch for {name}");
        assert_eq!(from_vec.metadata, from_bytes.metadata, "vec metadata mismatch for {name}");
        assert_eq!(from_vec.samples, from_bytes.samples, "vec PCM mismatch for {name}");
    }
}

#[test]
fn fused_pcm_analysis_matches_standalone_functions_across_lengths_and_edge_cases() {
    let sample_rate = 16_000u32;
    let (left_wav, right_wav) = build_demo_wav_pair();
    let left_dec = decode_audio_bytes("left.wav", &left_wav).unwrap();
    let right_dec = decode_audio_bytes("right.wav", &right_wav).unwrap();

    // Case 1: Unequal lengths (left > right), demo pair
    // Case 2: Swapped unequal lengths (right > left)
    // Case 3: Equal lengths with DC offset + small AC component (tests Chan's numerical stability)
    let dc_left: Vec<f32> = (0..12_000)
        .map(|i| 0.75 + 1e-3 * (2.0 * PI * 220.0 * i as f32 / sample_rate as f32).sin())
        .collect();
    let dc_right: Vec<f32> = (0..12_000)
        .map(|i| 0.25 + 1e-3 * (2.0 * PI * 220.0 * i as f32 / sample_rate as f32).sin())
        .collect();
    // Case 4: Constant identical non-zero DC signal (var == 0 => correlation == 1.0)
    let const_sig = vec![0.3f32; 8_192];
    // Case 5: Tiny clip shorter than waveform_bins & spec_width (fallback path)
    let tiny_l = vec![0.1f32, -0.2, 0.4, -0.3, 0.05];
    let tiny_r = vec![0.1f32, -0.2, 0.2];

    struct Case<'a> {
        label: &'a str,
        left: &'a [f32],
        right: &'a [f32],
        wave_bins: usize,
        spec_w: usize,
    }

    let cases = [
        Case {
            label: "demo_left_longer",
            left: &left_dec.samples,
            right: &right_dec.samples,
            wave_bins: 512,
            spec_w: 256,
        },
        Case {
            label: "demo_right_longer",
            left: &right_dec.samples,
            right: &left_dec.samples,
            wave_bins: 512,
            spec_w: 256,
        },
        Case {
            label: "dc_plus_small_ac",
            left: &dc_left,
            right: &dc_right,
            wave_bins: 256,
            spec_w: 128,
        },
        Case {
            label: "constant_dc",
            left: &const_sig,
            right: &const_sig,
            wave_bins: 128,
            spec_w: 64,
        },
        Case {
            label: "tiny_clip",
            left: &tiny_l,
            right: &tiny_r,
            wave_bins: 64,
            spec_w: 32,
        },
        Case {
            label: "empty_pair",
            left: &[],
            right: &[],
            wave_bins: 64,
            spec_w: 32,
        },
    ];

    for Case {
        label,
        left: ls,
        right: rs,
        wave_bins,
        spec_w,
    } in cases
    {
        let common_len = ls.len().max(rs.len());
        let fused = analyze_pcm_pair_fused(ls, rs, sample_rate, wave_bins, spec_w);

        let exp_l_loud = compute_loudness_stats(ls);
        let exp_r_loud = compute_loudness_stats(rs);
        let exp_l_wave = build_waveform_track(ls, common_len, sample_rate, wave_bins);
        let exp_r_wave = build_waveform_track(rs, common_len, sample_rate, wave_bins);
        let exp_corr = compute_waveform_correlation(ls, rs);

        assert!(
            (fused.left_loudness.rms_linear - exp_l_loud.rms_linear).abs() < 1e-12,
            "{label}: left rms mismatch"
        );
        assert!(
            (fused.left_loudness.rms_db - exp_l_loud.rms_db).abs() < 1e-11,
            "{label}: left rms_db mismatch"
        );
        assert!(
            (fused.left_loudness.peak_linear - exp_l_loud.peak_linear).abs() < 1e-12,
            "{label}: left peak mismatch"
        );
        assert!(
            (fused.left_loudness.zero_crossing_rate - exp_l_loud.zero_crossing_rate).abs() < 1e-12,
            "{label}: left zcr mismatch"
        );
        assert!(
            (fused.left_loudness.dc_offset - exp_l_loud.dc_offset).abs() < 1e-12,
            "{label}: left dc mismatch"
        );
        assert!(
            (fused.left_loudness.silence_ratio - exp_l_loud.silence_ratio).abs() < 1e-12,
            "{label}: left silence mismatch"
        );

        assert!(
            (fused.aligned_right_loudness.rms_linear - exp_r_loud.rms_linear).abs() < 1e-12,
            "{label}: right rms mismatch"
        );
        assert!(
            (fused.aligned_right_loudness.zero_crossing_rate - exp_r_loud.zero_crossing_rate).abs()
                < 1e-12,
            "{label}: right zcr mismatch"
        );
        assert!(
            (fused.aligned_right_loudness.dc_offset - exp_r_loud.dc_offset).abs() < 1e-12,
            "{label}: right dc mismatch"
        );

        assert_eq!(fused.left_waveform.bins, exp_l_wave.bins, "{label}: left wave bins");
        assert_eq!(fused.right_waveform.bins, exp_r_wave.bins, "{label}: right wave bins");
        for (a, b) in fused.left_waveform.rms_bins.iter().zip(&exp_l_wave.rms_bins) {
            assert!((a - b).abs() < 1e-6, "{label}: left wave rms mismatch ({a} vs {b})");
        }
        for (a, b) in fused.right_waveform.rms_bins.iter().zip(&exp_r_wave.rms_bins) {
            assert!((a - b).abs() < 1e-6, "{label}: right wave rms mismatch ({a} vs {b})");
        }

        assert!(
            (fused.waveform_correlation - exp_corr).abs() < 1e-9,
            "{label}: corr mismatch ({} vs {})",
            fused.waveform_correlation,
            exp_corr
        );

        if label == "dc_plus_small_ac" || label == "constant_dc" {
            assert!(
                (fused.waveform_correlation - 1.0).abs() < 1e-9,
                "{label}: expected correlation 1.0, got {}",
                fused.waveform_correlation
            );
        }

        // Verify diff segments match across standalone, precomputed global_rms, and fused frame_rms
        let spec_h = 64usize;
        let l_spec = compute_stft_spectrogram(ls, common_len, sample_rate, spec_w, spec_h);
        let r_spec = compute_stft_spectrogram(rs, common_len, sample_rate, spec_w, spec_h);
        let seg_standalone = detect_diff_segments(ls, rs, &l_spec, &r_spec, sample_rate, 12.0);
        let seg_global = detect_diff_segments_with_global_rms(
            ls,
            rs,
            &l_spec,
            &r_spec,
            sample_rate,
            12.0,
            fused.global_rms,
        );
        let seg_fused = detect_diff_segments_from_frame_rms(
            &fused.frame_rms,
            fused.global_rms,
            &l_spec,
            &r_spec,
            common_len,
            sample_rate,
            12.0,
        );
        assert_eq!(seg_standalone, seg_global, "{label}: global_rms segments mismatch");
        assert_eq!(seg_standalone, seg_fused, "{label}: fused frame_rms segments mismatch");
    }
}

#[test]
fn cached_parallel_stft_and_linear_cosine_similarity_preserve_exact_parity() {
    let (left_wav, right_wav) = build_demo_wav_pair();
    let left_dec = decode_audio_bytes("left.wav", &left_wav).unwrap();
    let right_dec = decode_audio_bytes("right.wav", &right_wav).unwrap();
    let common_len = left_dec.samples.len().max(right_dec.samples.len());
    let sr = left_dec.metadata.sample_rate;

    // Test both sequential (width=8 < 16) and parallel (width=256 >= 16) STFT paths.
    for (w, h) in [(8usize, 64usize), (256usize, 256usize)] {
        let l_only = compute_stft_spectrogram(&left_dec.samples, common_len, sr, w, h);
        let l_lin = compute_stft_spectrogram_with_linear(&left_dec.samples, common_len, sr, w, h);
        let r_lin = compute_stft_spectrogram_with_linear(&right_dec.samples, common_len, sr, w, h);

        assert_eq!(l_only, l_lin.spectrogram, "db spectrogram parity for {w}x{h}");
        assert_eq!(l_lin.linear_magnitudes.len(), w * h);
        assert_eq!(r_lin.linear_magnitudes.len(), w * h);

        let sim_db = compute_spectral_cosine_similarity(&l_lin.spectrogram, &r_lin.spectrogram);
        let sim_lin = compute_spectral_cosine_similarity_linear(
            &l_lin.linear_magnitudes,
            &r_lin.linear_magnitudes,
        );
        assert!(
            (sim_db - sim_lin).abs() < 1e-6,
            "cosine similarity mismatch for {w}x{h}: db={sim_db} vs linear={sim_lin}"
        );

        let sim_self = compute_spectral_cosine_similarity_linear(
            &l_lin.linear_magnitudes,
            &l_lin.linear_magnitudes,
        );
        assert!((sim_self - 1.0).abs() < 1e-12);
    }

    // Parallel file compare matches byte compare (except generated_at timestamp)
    let dir = tempfile::tempdir().unwrap();
    let lp = dir.path().join("demo_l.wav");
    let rp = dir.path().join("demo_r.wav");
    std::fs::write(&lp, &left_wav).unwrap();
    std::fs::write(&rp, &right_wav).unwrap();

    let mut file_rep = compare_audio_files(&lp, &rp).unwrap();
    let byte_rep =
        compare_audio_bytes("demo_l.wav", &left_wav, "demo_r.wav", &right_wav).unwrap();
    file_rep.generated_at = byte_rep.generated_at;
    assert_eq!(file_rep, byte_rep);
}
