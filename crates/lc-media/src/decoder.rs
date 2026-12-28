//! Pure-Rust multi-format audio decoder (WAV, MP3, FLAC, OGG/Vorbis) powered by `symphonia`.
//!
//! Decodes audio streams into normalized mono-mix `Vec<f32>` (`-1.0..=1.0`) while extracting
//! container/codec technical metadata, cryptographic digests (SHA-256 + BLAKE3), and standard
//! audio tags (ID3v1/ID3v2, Vorbis comments, FLAC metadata blocks, and RIFF `LIST/INFO` chunks).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{Cursor, ErrorKind};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use symphonia::core::audio::SampleBuffer;
use symphonia::core::codecs::{
    CODEC_TYPE_FLAC, CODEC_TYPE_MP3, CODEC_TYPE_NULL, CODEC_TYPE_PCM_F32BE, CODEC_TYPE_PCM_F32LE,
    CODEC_TYPE_PCM_F64BE, CODEC_TYPE_PCM_F64LE, CODEC_TYPE_PCM_S8, CODEC_TYPE_PCM_S16BE,
    CODEC_TYPE_PCM_S16LE, CODEC_TYPE_PCM_S24BE, CODEC_TYPE_PCM_S24LE, CODEC_TYPE_PCM_S32BE,
    CODEC_TYPE_PCM_S32LE, CODEC_TYPE_PCM_U8, CODEC_TYPE_PCM_U16LE, CODEC_TYPE_VORBIS, CodecType,
    DecoderOptions,
};
use symphonia::core::errors::Error as SymphoniaError;
use symphonia::core::formats::FormatOptions;
use symphonia::core::io::MediaSourceStream;
use symphonia::core::meta::{MetadataOptions, MetadataRevision, StandardTagKey};
use symphonia::core::probe::Hint;

use crate::{MediaError, MediaResult};

/// Supported container/encoding families handled by `lc-media`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioFormat {
    Wav,
    Mp3,
    Flac,
    Ogg,
    Unknown,
}

impl AudioFormat {
    /// Human-readable display label for UI badges and reports.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wav => "WAV",
            Self::Mp3 => "MP3",
            Self::Flac => "FLAC",
            Self::Ogg => "OGG",
            Self::Unknown => "Unknown",
        }
    }

    /// Infer audio format from a file extension or filename.
    pub fn from_extension(ext: &str) -> Self {
        let lower = ext.trim_start_matches('.').to_ascii_lowercase();
        match lower.as_str() {
            "wav" | "wave" => Self::Wav,
            "mp3" => Self::Mp3,
            "flac" => Self::Flac,
            "ogg" | "oga" | "opus" => Self::Ogg,
            _ => Self::Unknown,
        }
    }

    /// Detect format using magic bytes first, falling back to filename extension.
    pub fn detect(file_name: Option<&str>, bytes: &[u8]) -> Self {
        if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
            return Self::Wav;
        }
        if bytes.len() >= 4 && &bytes[0..4] == b"fLaC" {
            return Self::Flac;
        }
        if bytes.len() >= 4 && &bytes[0..4] == b"OggS" {
            return Self::Ogg;
        }
        if bytes.len() >= 3 && &bytes[0..3] == b"ID3" {
            return Self::Mp3;
        }
        if bytes.len() >= 2 && bytes[0] == 0xFF && (bytes[1] & 0xE0) == 0xE0 {
            return Self::Mp3;
        }
        if let Some(name) = file_name
            && let Some(ext) = Path::new(name).extension().and_then(|e| e.to_str())
        {
            return Self::from_extension(ext);
        }
        Self::Unknown
    }
}

/// Returns `true` if `path_or_ext` represents a supported audio file extension.
pub fn is_audio_extension(path_or_ext: &str) -> bool {
    let ext = Path::new(path_or_ext)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or(path_or_ext)
        .trim_start_matches('.')
        .to_ascii_lowercase();
    matches!(ext.as_str(), "wav" | "wave" | "mp3" | "flac" | "ogg" | "oga")
}

/// Standardized metadata tags extracted from ID3, Vorbis Comments, FLAC, or WAV RIFF `LIST/INFO`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioTags {
    pub title: Option<String>,
    pub artist: Option<String>,
    pub album: Option<String>,
    pub date: Option<String>,
    pub encoder: Option<String>,
    pub comment: Option<String>,
    #[serde(default)]
    pub extra: BTreeMap<String, String>,
}

impl AudioTags {
    /// Convert tags into an ordered key-value map for diffing and reporting.
    pub fn to_ordered_map(&self) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        if let Some(v) = &self.title {
            map.insert("title".to_string(), v.clone());
        }
        if let Some(v) = &self.artist {
            map.insert("artist".to_string(), v.clone());
        }
        if let Some(v) = &self.album {
            map.insert("album".to_string(), v.clone());
        }
        if let Some(v) = &self.date {
            map.insert("date".to_string(), v.clone());
        }
        if let Some(v) = &self.encoder {
            map.insert("encoder".to_string(), v.clone());
        }
        if let Some(v) = &self.comment {
            map.insert("comment".to_string(), v.clone());
        }
        for (k, v) in &self.extra {
            map.entry(k.clone()).or_insert_with(|| v.clone());
        }
        map
    }
}

/// Technical stream properties, cryptographic hashes, and metadata tags for a decoded audio file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AudioMetadata {
    pub file_name: String,
    pub file_size: u64,
    pub format: AudioFormat,
    pub codec: String,
    pub sample_rate: u32,
    pub channels: u16,
    pub bits_per_sample: Option<u32>,
    pub total_frames: u64,
    pub duration_secs: f64,
    pub bitrate_kbps: Option<u32>,
    pub sha256: String,
    pub blake3: String,
    pub tags: AudioTags,
}

/// Decoded audio track containing metadata and normalized mono-mix PCM samples in `-1.0..=1.0`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecodedAudio {
    pub metadata: AudioMetadata,
    /// Normalized mono-mix PCM samples clamped to `-1.0..=1.0` at `metadata.sample_rate`.
    pub samples: Vec<f32>,
}

/// Read and decode an audio file from disk into normalized mono-mix PCM samples and metadata.
pub fn decode_audio_file(path: impl AsRef<Path>) -> MediaResult<DecodedAudio> {
    let path = path.as_ref();
    let bytes = std::fs::read(path)?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::to_string)
        .unwrap_or_else(|| path.display().to_string());
    decode_audio_bytes(name, &bytes)
}

/// Decode an in-memory audio byte buffer into normalized mono-mix PCM samples and metadata.
pub fn decode_audio_bytes(file_name: impl Into<String>, bytes: &[u8]) -> MediaResult<DecodedAudio> {
    let file_name = file_name.into();
    if bytes.is_empty() {
        return Err(MediaError::InvalidAudio(format!(
            "audio stream '{file_name}' is empty"
        )));
    }

    let sha256 = sha256_hex(bytes);
    let blake3 = blake3::hash(bytes).to_hex().to_string();
    let format = AudioFormat::detect(Some(&file_name), bytes);

    let mut hint = Hint::new();
    if let Some(ext) = Path::new(&file_name).extension().and_then(|e| e.to_str()) {
        hint.with_extension(ext);
    } else {
        match format {
            AudioFormat::Wav => {
                hint.with_extension("wav");
            }
            AudioFormat::Mp3 => {
                hint.with_extension("mp3");
            }
            AudioFormat::Flac => {
                hint.with_extension("flac");
            }
            AudioFormat::Ogg => {
                hint.with_extension("ogg");
            }
            AudioFormat::Unknown => {}
        }
    }

    let cursor = Cursor::new(bytes.to_vec());
    let mss = MediaSourceStream::new(Box::new(cursor), Default::default());
    let mut probed = symphonia::default::get_probe()
        .format(
            &hint,
            mss,
            &FormatOptions::default(),
            &MetadataOptions::default(),
        )
        .map_err(|e| {
            MediaError::InvalidAudio(format!("failed to probe audio '{file_name}': {e}"))
        })?;

    let mut tags = AudioTags::default();
    if let Some(mut meta) = probed.metadata.get() {
        drain_metadata(&mut meta, &mut tags);
    }
    {
        let mut fmt_meta = probed.format.metadata();
        drain_metadata(&mut fmt_meta, &mut tags);
    }

    let track = probed
        .format
        .tracks()
        .iter()
        .find(|t| t.codec_params.codec != CODEC_TYPE_NULL)
        .ok_or_else(|| {
            MediaError::InvalidAudio(format!("no supported audio track found in '{file_name}'"))
        })?;

    let track_id = track.id;
    let codec_params = track.codec_params.clone();
    let codec_name = codec_display_name(codec_params.codec);
    let mut sample_rate = codec_params.sample_rate.unwrap_or(0);
    let mut channels = codec_params
        .channels
        .map(|c| c.count() as u16)
        .unwrap_or(0);
    let bits_per_sample = codec_params
        .bits_per_sample
        .or(codec_params.bits_per_coded_sample);

    let mut decoder = symphonia::default::get_codecs()
        .make(&codec_params, &DecoderOptions::default())
        .map_err(|e| {
            MediaError::Decode(format!(
                "unsupported codec '{codec_name}' in '{file_name}': {e}"
            ))
        })?;

    let estimated_frames = codec_params.n_frames.unwrap_or(0).min(8_000_000) as usize;
    let mut mono_samples = Vec::with_capacity(estimated_frames);
    let mut sample_buf: Option<SampleBuffer<f32>> = None;

    loop {
        let packet = match probed.format.next_packet() {
            Ok(pkt) => pkt,
            Err(SymphoniaError::IoError(err)) if err.kind() == ErrorKind::UnexpectedEof => break,
            Err(SymphoniaError::ResetRequired) => {
                decoder.reset();
                continue;
            }
            Err(err) => {
                if mono_samples.is_empty() {
                    return Err(MediaError::Decode(format!(
                        "packet read error in '{file_name}': {err}"
                    )));
                }
                break;
            }
        };

        if packet.track_id() != track_id {
            continue;
        }

        // Capture any mid-stream / chained metadata updates (e.g. Ogg comments or late ID3v1).
        {
            let mut fmt_meta = probed.format.metadata();
            drain_metadata(&mut fmt_meta, &mut tags);
        }

        match decoder.decode(&packet) {
            Ok(decoded) => {
                let spec = *decoded.spec();
                let ch_count = spec.channels.count().max(1);
                if sample_rate == 0 {
                    sample_rate = spec.rate;
                }
                if channels == 0 {
                    channels = ch_count as u16;
                }

                let needed_capacity = decoded.capacity() as u64;
                let needs_realloc = match &sample_buf {
                    Some(buf) => buf.capacity() < decoded.frames() * ch_count,
                    None => true,
                };
                if needs_realloc {
                    sample_buf = Some(SampleBuffer::<f32>::new(needed_capacity, spec));
                }

                if let Some(buf) = sample_buf.as_mut() {
                    buf.copy_interleaved_ref(decoded);
                    let interleaved = buf.samples();
                    if ch_count == 1 {
                        mono_samples.extend(interleaved.iter().map(|&s| sanitize_sample(s)));
                    } else {
                        let inv_ch = 1.0f32 / ch_count as f32;
                        for frame in interleaved.chunks_exact(ch_count) {
                            let sum: f32 = frame.iter().copied().sum();
                            mono_samples.push(sanitize_sample(sum * inv_ch));
                        }
                    }
                }
            }
            Err(SymphoniaError::DecodeError(_)) => {
                // Skip malformed frames if the rest of the stream is decodable.
                continue;
            }
            Err(SymphoniaError::IoError(err)) if err.kind() == ErrorKind::UnexpectedEof => break,
            Err(err) => {
                return Err(MediaError::Decode(format!(
                    "audio decode failed in '{file_name}': {err}"
                )));
            }
        }
    }

    // Drain any trailing metadata (e.g., RIFF LIST/INFO at end of WAV or ID3v1 at EOF).
    {
        let mut fmt_meta = probed.format.metadata();
        drain_metadata(&mut fmt_meta, &mut tags);
    }
    if format == AudioFormat::Wav {
        merge_riff_info_tags(bytes, &mut tags);
    }

    if sample_rate == 0 {
        return Err(MediaError::InvalidAudio(format!(
            "audio stream '{file_name}' reported invalid sample rate 0 Hz"
        )));
    }
    if channels == 0 {
        channels = 1;
    }

    let total_frames = mono_samples.len() as u64;
    let duration_secs = total_frames as f64 / sample_rate as f64;
    let bitrate_kbps = if duration_secs > 1e-6 {
        Some(((bytes.len() as f64 * 8.0) / (duration_secs * 1000.0)).round() as u32)
    } else {
        None
    };

    let metadata = AudioMetadata {
        file_name,
        file_size: bytes.len() as u64,
        format,
        codec: codec_name,
        sample_rate,
        channels,
        bits_per_sample,
        total_frames,
        duration_secs,
        bitrate_kbps,
        sha256,
        blake3,
        tags,
    };

    Ok(DecodedAudio {
        metadata,
        samples: mono_samples,
    })
}

fn sanitize_sample(sample: f32) -> f32 {
    if sample.is_finite() {
        sample.clamp(-1.0, 1.0)
    } else {
        0.0
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = sha2::Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn codec_display_name(codec: CodecType) -> String {
    match codec {
        CODEC_TYPE_PCM_U8 => "PCM U8".to_string(),
        CODEC_TYPE_PCM_S8 => "PCM S8".to_string(),
        CODEC_TYPE_PCM_S16LE => "PCM S16LE".to_string(),
        CODEC_TYPE_PCM_S16BE => "PCM S16BE".to_string(),
        CODEC_TYPE_PCM_U16LE => "PCM U16LE".to_string(),
        CODEC_TYPE_PCM_S24LE => "PCM S24LE".to_string(),
        CODEC_TYPE_PCM_S24BE => "PCM S24BE".to_string(),
        CODEC_TYPE_PCM_S32LE => "PCM S32LE".to_string(),
        CODEC_TYPE_PCM_S32BE => "PCM S32BE".to_string(),
        CODEC_TYPE_PCM_F32LE => "PCM F32LE".to_string(),
        CODEC_TYPE_PCM_F32BE => "PCM F32BE".to_string(),
        CODEC_TYPE_PCM_F64LE => "PCM F64LE".to_string(),
        CODEC_TYPE_PCM_F64BE => "PCM F64BE".to_string(),
        CODEC_TYPE_MP3 => "MP3".to_string(),
        CODEC_TYPE_FLAC => "FLAC".to_string(),
        CODEC_TYPE_VORBIS => "Vorbis".to_string(),
        other => format!("{other:?}"),
    }
}

fn drain_metadata(meta: &mut symphonia::core::meta::Metadata<'_>, tags: &mut AudioTags) {
    while let Some(rev) = meta.pop() {
        apply_metadata_revision(&rev, tags);
    }
    if let Some(rev) = meta.current() {
        apply_metadata_revision(rev, tags);
    }
}

fn apply_metadata_revision(rev: &MetadataRevision, tags: &mut AudioTags) {
    for tag in rev.tags() {
        let raw_value = tag.value.to_string();
        let value = raw_value.trim_matches('\0').trim().to_string();
        if value.is_empty() {
            continue;
        }
        match tag.std_key {
            Some(StandardTagKey::TrackTitle) => tags.title = Some(value),
            Some(StandardTagKey::Artist) => tags.artist = Some(value),
            Some(StandardTagKey::AlbumArtist | StandardTagKey::Performer) => {
                if tags.artist.is_none() {
                    tags.artist = Some(value);
                }
            }
            Some(StandardTagKey::Album) => tags.album = Some(value),
            Some(
                StandardTagKey::Date | StandardTagKey::ReleaseDate | StandardTagKey::OriginalDate,
            ) => tags.date = Some(value),
            Some(StandardTagKey::Encoder | StandardTagKey::EncodedBy) => {
                tags.encoder = Some(value)
            }
            Some(StandardTagKey::Comment | StandardTagKey::Description) => {
                tags.comment = Some(value)
            }
            _ => assign_raw_tag_key(&tag.key, value, tags),
        }
    }
}

fn assign_raw_tag_key(raw_key: &str, value: String, tags: &mut AudioTags) {
    let key = raw_key.trim().to_ascii_lowercase();
    match key.as_str() {
        "title" | "inam" | "tit2" => tags.title = Some(value),
        "artist" | "iart" | "tpe1" => tags.artist = Some(value),
        "album" | "iprd" | "talb" => tags.album = Some(value),
        "date" | "year" | "icrd" | "tdrc" | "tyer" => tags.date = Some(value),
        "encoder" | "software" | "isft" | "tsse" => tags.encoder = Some(value),
        "comment" | "description" | "icmt" | "comm" => tags.comment = Some(value),
        other if !other.is_empty() => {
            tags.extra.insert(other.to_string(), value);
        }
        _ => {}
    }
}

/// Lightweight RIFF `LIST/INFO` chunk reader ensuring WAV metadata tags are always preserved
/// regardless of whether the `LIST` chunk appears before or after the `data` chunk.
fn merge_riff_info_tags(bytes: &[u8], tags: &mut AudioTags) {
    if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return;
    }

    let mut pos = 12usize;
    while pos + 8 <= bytes.len() {
        let chunk_id = &bytes[pos..pos + 4];
        let chunk_size = u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        pos += 8;

        let end = pos.saturating_add(chunk_size).min(bytes.len());
        if chunk_id == b"LIST" && end >= pos + 4 && &bytes[pos..pos + 4] == b"INFO" {
            let mut sub = pos + 4;
            while sub + 8 <= end {
                let sub_id = &bytes[sub..sub + 4];
                let sub_size = u32::from_le_bytes([
                    bytes[sub + 4],
                    bytes[sub + 5],
                    bytes[sub + 6],
                    bytes[sub + 7],
                ]) as usize;
                sub += 8;
                let sub_end = sub.saturating_add(sub_size).min(end);
                let val = String::from_utf8_lossy(&bytes[sub..sub_end])
                    .trim_matches('\0')
                    .trim()
                    .to_string();
                if !val.is_empty() {
                    match sub_id {
                        b"INAM" if tags.title.is_none() => tags.title = Some(val),
                        b"IART" if tags.artist.is_none() => tags.artist = Some(val),
                        b"IPRD" if tags.album.is_none() => tags.album = Some(val),
                        b"ICRD" if tags.date.is_none() => tags.date = Some(val),
                        b"ISFT" if tags.encoder.is_none() => tags.encoder = Some(val),
                        b"ICMT" if tags.comment.is_none() => tags.comment = Some(val),
                        _ => {}
                    }
                }
                sub = sub_end + (sub_size & 1);
            }
        }
        pos = end + (chunk_size & 1);
    }
}
