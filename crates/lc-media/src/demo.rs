//! Built-in pure-Rust WAV / FLAC / Ogg-FLAC synthesizer and demo pair generator for tests
//! and instant `AudioView` showcase without external media files.

use std::f32::consts::PI;

use crate::decoder::AudioTags;

/// Synthesize a realistic pair of valid 16-bit PCM WAV files for instant `AudioView` demo & tests:
/// - **Left** (`2.5s`, 16 kHz mono): clean multi-harmonic musical melody with RIFF `LIST/INFO` tags.
/// - **Right** (`2.2s`, 16 kHz mono): identical melody EXCEPT:
///   1. An injected `1200 Hz` tone burst between `1.1s` and `1.6s`
///   2. A trimmed tail after `2.2s` (`2.2s..2.5s` removed, `duration_delta_secs = -0.3s`)
///   3. Modified WAV `LIST/INFO` metadata tags (`title`, `encoder`, `comment`)
pub fn build_demo_wav_pair() -> (Vec<u8>, Vec<u8>) {
    let sample_rate = 16_000u32;
    let left_len = (sample_rate as f64 * 2.5) as usize;
    let right_len = (sample_rate as f64 * 2.2) as usize;

    let left_samples = synthesize_melody(left_len, sample_rate);
    let mut right_samples = left_samples[..right_len].to_vec();

    // Inject a prominent 1.2 kHz marker tone burst across 1.10s..1.60s.
    let burst_start = (1.10 * sample_rate as f64) as usize;
    let burst_end = (1.60 * sample_rate as f64) as usize;
    for (i, sample) in right_samples
        .iter_mut()
        .enumerate()
        .take(burst_end.min(right_len))
        .skip(burst_start)
    {
        let t = i as f32 / sample_rate as f32;
        let tone = 0.42 * (2.0 * PI * 1200.0 * t).sin();
        *sample = (*sample + tone).clamp(-0.98, 0.98);
    }

    let left_tags = AudioTags {
        title: Some("LovelyCompare Reference Master".to_string()),
        artist: Some("LovelyCompare Audio Lab".to_string()),
        album: Some("Acoustic Forensics Vol. 1".to_string()),
        date: Some("2026".to_string()),
        encoder: Some("LovelyCompare PCM Synth 1.0".to_string()),
        comment: Some("Original unedited 2.5s master track".to_string()),
        ..Default::default()
    };

    let right_tags = AudioTags {
        title: Some("LovelyCompare Master (Edited Cut)".to_string()),
        artist: Some("LovelyCompare Audio Lab".to_string()),
        album: Some("Acoustic Forensics Vol. 1".to_string()),
        date: Some("2026".to_string()),
        encoder: Some("LovelyCompare PCM Synth 2.0".to_string()),
        comment: Some("Injected 1.2kHz tone burst at 1.1s-1.6s and trimmed tail at 2.2s".to_string()),
        ..Default::default()
    };

    let left_wav = encode_pcm16_wav(&left_samples, sample_rate, 1, &left_tags);
    let right_wav = encode_pcm16_wav(&right_samples, sample_rate, 1, &right_tags);
    (left_wav, right_wav)
}

/// Encode normalized floating-point samples (`-1.0..=1.0`) into a valid RIFF PCM 16-bit WAV file
/// with optional `LIST/INFO` metadata tags.
pub fn encode_pcm16_wav(
    samples: &[f32],
    sample_rate: u32,
    channels: u16,
    tags: &AudioTags,
) -> Vec<u8> {
    let channels = channels.max(1);
    let bits_per_sample = 16u16;
    let block_align = channels * (bits_per_sample / 8);
    let byte_rate = sample_rate * block_align as u32;

    let mut data_bytes = Vec::with_capacity(samples.len() * 2);
    for &s in samples {
        let clamped = s.clamp(-1.0, 1.0);
        let pcm = (clamped * i16::MAX as f32).round() as i16;
        data_bytes.extend_from_slice(&pcm.to_le_bytes());
    }

    let info_chunk = build_riff_info_list_chunk(tags);
    let fmt_chunk_size = 16u32;
    let data_chunk_size = data_bytes.len() as u32;
    let data_pad = data_bytes.len() & 1;

    let riff_payload_size = 4u32
        + (8 + fmt_chunk_size)
        + (8 + data_chunk_size + data_pad as u32)
        + info_chunk.len() as u32;

    let mut out = Vec::with_capacity(8 + riff_payload_size as usize);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_payload_size.to_le_bytes());
    out.extend_from_slice(b"WAVE");

    // fmt  chunk
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&fmt_chunk_size.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM format = 1
    out.extend_from_slice(&channels.to_le_bytes());
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&block_align.to_le_bytes());
    out.extend_from_slice(&bits_per_sample.to_le_bytes());

    // data chunk
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_chunk_size.to_le_bytes());
    out.extend_from_slice(&data_bytes);
    if data_pad == 1 {
        out.push(0);
    }

    // Optional LIST/INFO metadata chunk
    out.extend_from_slice(&info_chunk);
    out
}

/// Encode mono PCM16 samples into a spec-compliant native lossless FLAC file (using verbatim
/// subframes + `VORBIS_COMMENT` metadata block) decodable by `symphonia` and standard FLAC tools.
pub fn encode_pcm16_flac(samples: &[f32], sample_rate: u32, tags: &AudioTags) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"fLaC");

    let streaminfo = build_flac_streaminfo(samples.len() as u64, sample_rate);
    let vorbis_comment = build_flac_vorbis_comment(tags);

    let has_tags = !vorbis_comment.is_empty();
    write_flac_meta_block(&mut out, 0, !has_tags, &streaminfo);
    if has_tags {
        write_flac_meta_block(&mut out, 4, true, &vorbis_comment);
    }

    let block_size = 1024usize;
    let pcm_i16: Vec<i16> = samples
        .iter()
        .map(|&s| (s.clamp(-1.0, 1.0) * i16::MAX as f32).round() as i16)
        .collect();

    for (frame_idx, chunk) in pcm_i16.chunks(block_size).enumerate() {
        let frame = encode_flac_verbatim_frame(chunk, frame_idx as u64, sample_rate);
        out.extend_from_slice(&frame);
    }

    out
}

/// Encode mono PCM16 samples into a valid Ogg-FLAC container (`.ogg`) with real `OggS` page
/// framing, CRC-32 checksums, native FLAC mapping header, `VORBIS_COMMENT` packet, and FLAC frames.
pub fn encode_pcm16_ogg_flac(samples: &[f32], sample_rate: u32, tags: &AudioTags) -> Vec<u8> {
    let serial = 0x4C43_4F47u32; // "LCOG"
    let mut out = Vec::new();
    let mut seq = 0u32;

    let streaminfo = build_flac_streaminfo(samples.len() as u64, sample_rate);
    let vorbis_comment = build_flac_vorbis_comment(tags);
    let num_header_packets = if vorbis_comment.is_empty() { 0u16 } else { 1u16 };

    // Packet 0 (BOS): Ogg-FLAC mapping header + STREAMINFO
    let mut bos_packet = Vec::with_capacity(9 + 4 + 34);
    bos_packet.push(0x7F);
    bos_packet.extend_from_slice(b"FLAC");
    bos_packet.push(1); // major version 1
    bos_packet.push(0); // minor version 0
    bos_packet.extend_from_slice(&num_header_packets.to_be_bytes());
    bos_packet.extend_from_slice(b"fLaC");
    write_flac_meta_block(&mut bos_packet, 0, num_header_packets == 0, &streaminfo);
    write_ogg_page(&mut out, 0x02, 0, serial, seq, &[&bos_packet]);
    seq += 1;

    // Packet 1 (optional): VORBIS_COMMENT metadata packet
    if !vorbis_comment.is_empty() {
        let mut vc_packet = Vec::with_capacity(4 + vorbis_comment.len());
        write_flac_meta_block(&mut vc_packet, 4, true, &vorbis_comment);
        write_ogg_page(&mut out, 0x00, 0, serial, seq, &[&vc_packet]);
        seq += 1;
    }

    let block_size = 1024usize;
    let pcm_i16: Vec<i16> = samples
        .iter()
        .map(|&s| (s.clamp(-1.0, 1.0) * i16::MAX as f32).round() as i16)
        .collect();
    let total_chunks = pcm_i16.chunks(block_size).len();
    let mut granule_pos = 0u64;

    for (frame_idx, chunk) in pcm_i16.chunks(block_size).enumerate() {
        let frame = encode_flac_verbatim_frame(chunk, frame_idx as u64, sample_rate);
        granule_pos += chunk.len() as u64;
        let flags = if frame_idx + 1 == total_chunks {
            0x04 // EOS
        } else {
            0x00
        };
        write_ogg_page(&mut out, flags, granule_pos, serial, seq, &[&frame]);
        seq += 1;
    }

    out
}

fn synthesize_melody(num_samples: usize, sample_rate: u32) -> Vec<f32> {
    let notes = [261.63f32, 329.63, 392.00, 523.25, 440.00]; // C4, E4, G4, C5, A4
    let mut out = Vec::with_capacity(num_samples);
    for i in 0..num_samples {
        let t = i as f32 / sample_rate as f32;
        let note_idx = ((t / 0.5) as usize).min(notes.len() - 1);
        let note_local_t = t - (note_idx as f32 * 0.5);
        let f0 = notes[note_idx];

        // Smooth attack/decay envelope per note.
        let env = (note_local_t / 0.03).min(1.0) * (1.0 - 0.35 * (note_local_t / 0.5)).max(0.25);
        let fundamental = 0.36 * (2.0 * PI * f0 * t).sin();
        let harmonic2 = 0.14 * (2.0 * PI * (2.0 * f0) * t).sin();
        let harmonic3 = 0.06 * (2.0 * PI * (3.0 * f0) * t).sin();
        out.push(((fundamental + harmonic2 + harmonic3) * env).clamp(-0.95, 0.95));
    }
    out
}

fn build_riff_info_list_chunk(tags: &AudioTags) -> Vec<u8> {
    let entries: [(&[u8; 4], Option<&str>); 6] = [
        (b"INAM", tags.title.as_deref()),
        (b"IART", tags.artist.as_deref()),
        (b"IPRD", tags.album.as_deref()),
        (b"ICRD", tags.date.as_deref()),
        (b"ISFT", tags.encoder.as_deref()),
        (b"ICMT", tags.comment.as_deref()),
    ];

    let mut payload = Vec::new();
    for (id, val) in entries {
        if let Some(text) = val
            && !text.is_empty()
        {
            let mut bytes = text.as_bytes().to_vec();
            bytes.push(0); // NUL-terminated ASCII/UTF-8 string per RIFF INFO convention
            payload.extend_from_slice(id);
            payload.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            payload.extend_from_slice(&bytes);
            if bytes.len() & 1 == 1 {
                payload.push(0);
            }
        }
    }

    if payload.is_empty() {
        return Vec::new();
    }

    let list_size = (4 + payload.len()) as u32;
    let mut chunk = Vec::with_capacity(12 + payload.len());
    chunk.extend_from_slice(b"LIST");
    chunk.extend_from_slice(&list_size.to_le_bytes());
    chunk.extend_from_slice(b"INFO");
    chunk.extend_from_slice(&payload);
    chunk
}

fn build_flac_streaminfo(total_samples: u64, sample_rate: u32) -> [u8; 34] {
    let mut info = [0u8; 34];
    let min_block = 1024u16;
    let max_block = 1024u16;
    info[0..2].copy_from_slice(&min_block.to_be_bytes());
    info[2..4].copy_from_slice(&max_block.to_be_bytes());
    // min/max frame size = 0 (unknown) -> bytes 4..10 remain 0
    // Pack: sample_rate (20 bits) | (channels - 1) (3 bits) | (bps - 1) (5 bits) | total_samples (36 bits)
    let sr = (sample_rate as u64) & 0xF_FFFF;
    let ch_minus_1 = 0u64; // mono
    let bps_minus_1 = 15u64; // 16-bit
    let samples = total_samples & 0xF_FFFF_FFFF;
    let packed: u64 = (sr << 44) | (ch_minus_1 << 41) | (bps_minus_1 << 36) | samples;
    info[10..18].copy_from_slice(&packed.to_be_bytes());
    // Bytes 18..34 = MD5 (zeroed = unset, valid per FLAC spec)
    info
}

fn build_flac_vorbis_comment(tags: &AudioTags) -> Vec<u8> {
    let mut pairs: Vec<String> = Vec::new();
    if let Some(v) = &tags.title {
        pairs.push(format!("TITLE={v}"));
    }
    if let Some(v) = &tags.artist {
        pairs.push(format!("ARTIST={v}"));
    }
    if let Some(v) = &tags.album {
        pairs.push(format!("ALBUM={v}"));
    }
    if let Some(v) = &tags.date {
        pairs.push(format!("DATE={v}"));
    }
    if let Some(v) = &tags.encoder {
        pairs.push(format!("ENCODER={v}"));
    }
    if let Some(v) = &tags.comment {
        pairs.push(format!("COMMENT={v}"));
    }
    if pairs.is_empty() {
        return Vec::new();
    }

    let vendor = b"LovelyCompare FLAC Synth";
    let mut out = Vec::new();
    out.extend_from_slice(&(vendor.len() as u32).to_le_bytes());
    out.extend_from_slice(vendor);
    out.extend_from_slice(&(pairs.len() as u32).to_le_bytes());
    for pair in pairs {
        out.extend_from_slice(&(pair.len() as u32).to_le_bytes());
        out.extend_from_slice(pair.as_bytes());
    }
    out
}

fn write_flac_meta_block(out: &mut Vec<u8>, block_type: u8, is_last: bool, payload: &[u8]) {
    let header_byte = (block_type & 0x7F) | if is_last { 0x80 } else { 0x00 };
    let len = payload.len() as u32;
    out.push(header_byte);
    out.push(((len >> 16) & 0xFF) as u8);
    out.push(((len >> 8) & 0xFF) as u8);
    out.push((len & 0xFF) as u8);
    out.extend_from_slice(payload);
}

fn encode_flac_verbatim_frame(samples: &[i16], frame_number: u64, sample_rate: u32) -> Vec<u8> {
    let mut frame = Vec::with_capacity(16 + samples.len() * 2);
    // Sync code (14 bits: 0b11111111111110) + reserved (0) + fixed blocksize strategy (0) -> 0xFFF8
    frame.push(0xFF);
    frame.push(0xF8);

    // Block size code: 0b0111 (16-bit explicit blocksize - 1 at end of header)
    // Sample rate code: 0b1101 (16-bit explicit sample rate in Hz at end of header)
    let sr_code: u8 = match sample_rate {
        8_000 => 0x04,
        16_000 => 0x05,
        22_050 => 0x06,
        24_000 => 0x07,
        32_000 => 0x08,
        44_100 => 0x09,
        48_000 => 0x0A,
        _ => 0x0D, // 16-bit Hz explicit
    };
    frame.push(0x70 | sr_code);
    // Channel assignment: 0b0000 (1 channel mono), Sample size: 0b100 (16-bit), reserved: 0 -> 0x08
    frame.push(0x08);

    // UTF-8 coded frame number
    write_flac_utf8_u64(&mut frame, frame_number);

    // 16-bit explicit (block_size - 1)
    let bs_minus_1 = (samples.len().saturating_sub(1)) as u16;
    frame.extend_from_slice(&bs_minus_1.to_be_bytes());

    if sr_code == 0x0D {
        frame.extend_from_slice(&(sample_rate as u16).to_be_bytes());
    }

    // Header CRC-8 (poly 0x07)
    let crc8 = flac_crc8(&frame);
    frame.push(crc8);

    // Subframe header: zero pad (1 bit = 0) + verbatim type (6 bits = 0b000001) + wasted bits flag (1 bit = 0) -> 0x02
    frame.push(0x02);

    // Verbatim 16-bit signed big-endian PCM samples
    for &s in samples {
        frame.extend_from_slice(&s.to_be_bytes());
    }

    // Frame CRC-16 (poly 0x8005)
    let crc16 = flac_crc16(&frame);
    frame.extend_from_slice(&crc16.to_be_bytes());
    frame
}

fn write_flac_utf8_u64(out: &mut Vec<u8>, value: u64) {
    if value < 0x80 {
        out.push(value as u8);
    } else if value < 0x800 {
        out.push(0xC0 | ((value >> 6) as u8));
        out.push(0x80 | ((value & 0x3F) as u8));
    } else if value < 0x1_0000 {
        out.push(0xE0 | ((value >> 12) as u8));
        out.push(0x80 | (((value >> 6) & 0x3F) as u8));
        out.push(0x80 | ((value & 0x3F) as u8));
    } else {
        out.push(0xF0 | ((value >> 18) as u8));
        out.push(0x80 | (((value >> 12) & 0x3F) as u8));
        out.push(0x80 | (((value >> 6) & 0x3F) as u8));
        out.push(0x80 | ((value & 0x3F) as u8));
    }
}

fn flac_crc8(data: &[u8]) -> u8 {
    let mut crc = 0u8;
    for &byte in data {
        crc ^= byte;
        for _ in 0..8 {
            if (crc & 0x80) != 0 {
                crc = (crc << 1) ^ 0x07;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

fn flac_crc16(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &byte in data {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x8005;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

fn write_ogg_page(
    out: &mut Vec<u8>,
    header_type: u8,
    granule_pos: u64,
    serial: u32,
    seq: u32,
    packets: &[&[u8]],
) {
    let mut lacing = Vec::new();
    let mut body = Vec::new();
    for pkt in packets {
        let mut remaining = pkt.len();
        while remaining >= 255 {
            lacing.push(255u8);
            remaining -= 255;
        }
        lacing.push(remaining as u8);
        body.extend_from_slice(pkt);
    }

    let page_start = out.len();
    out.extend_from_slice(b"OggS");
    out.push(0); // stream structure version 0
    out.push(header_type);
    out.extend_from_slice(&granule_pos.to_le_bytes());
    out.extend_from_slice(&serial.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // CRC placeholder
    out.push(lacing.len() as u8);
    out.extend_from_slice(&lacing);
    out.extend_from_slice(&body);

    let crc = ogg_crc32(&out[page_start..]);
    out[page_start + 22..page_start + 26].copy_from_slice(&crc.to_le_bytes());
}

fn ogg_crc32(data: &[u8]) -> u32 {
    let mut crc = 0u32;
    for &byte in data {
        crc ^= (byte as u32) << 24;
        for _ in 0..8 {
            if (crc & 0x8000_0000) != 0 {
                crc = (crc << 1) ^ 0x04C1_1DB7;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}
