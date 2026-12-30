use std::fs::{self, File};
use std::io::{Cursor, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use bzip2::Compression as BzCompression;
use bzip2::write::BzEncoder;
use flate2::Compression as GzCompression;
use flate2::write::GzEncoder;
use lc_core::{ComparisonMode, ItemStatus, VfsScheme, VfsUri};
use lc_vfs::{
    DeletePolicy, RarFs, ScanOptions, SevenZFs, TarFs, VfsError, VfsProvider, VfsRouter, ZipFs,
    ZipMutation, compare_folders_with_router, decode_zip_entry_name, decompress_single_stream,
    detect_archive_uri_by_magic, hash_vfs_file_blake3, promote_archive_uri,
};
use lzma_rust2::{XzOptions, XzWriter};
use ruzstd::encoding::{CompressionLevel as ZstdLevel, compress_to_vec as zstd_compress_to_vec};
use sevenz_rust2::{ArchiveEntry, ArchiveWriter};
use tempfile::tempdir;

fn build_sample_tar_bytes() -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut out);
        let mut add = |path: &str, data: &[u8]| {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(data.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_mtime(1_710_000_000);
            hdr.set_cksum();
            builder.append_data(&mut hdr, path, data).unwrap();
        };
        add("src/main.rs", b"fn main() { println!(\"hello tar\"); }\n");
        add("src/nested/util.rs", b"pub const ANSWER: u32 = 42;\n");
        add("README.md", b"# Universal Tar\n");
        builder.finish().unwrap();
    }
    out
}

fn add_tar_bytes(builder: &mut tar::Builder<&mut Vec<u8>>, path: &str, data: &[u8]) {
    let mut hdr = tar::Header::new_gnu();
    hdr.set_size(data.len() as u64);
    hdr.set_mode(0o644);
    hdr.set_mtime(1_710_000_000);
    hdr.set_cksum();
    builder.append_data(&mut hdr, path, data).unwrap();
}

/// Build a minimal valid uncompressed ZIP containing one entry with arbitrary raw filename bytes
/// (e.g., GBK/GB18030 without the UTF-8 flag bit 11).
fn build_raw_stored_zip(raw_name: &[u8], payload: &[u8]) -> Vec<u8> {
    let crc = crc32_ieee(payload);
    let size = payload.len() as u32;
    let name_len = raw_name.len() as u16;

    let mut out = Vec::new();
    // Local file header
    out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags (NO UTF-8 bit 11)
    out.extend_from_slice(&0u16.to_le_bytes()); // method: Stored
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0x5621u16.to_le_bytes()); // mod date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(raw_name);
    out.extend_from_slice(payload);

    let cd_offset = out.len() as u32;
    // Central directory header
    out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes()); // version made by (DOS)
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // method: Stored
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0x5621u16.to_le_bytes()); // mod date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out.extend_from_slice(&0u16.to_le_bytes()); // disk start
    out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // local header offset
    out.extend_from_slice(raw_name);

    let cd_size = (out.len() as u32) - cd_offset;
    // End of central directory record
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk num
    out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    out.extend_from_slice(&1u16.to_le_bytes()); // entries on disk
    out.extend_from_slice(&1u16.to_le_bytes()); // total entries
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn encode_rar5_vint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
    out
}

fn build_rar5_block(
    header_type: u64,
    header_flags: u64,
    data_size: Option<u64>,
    body_rest: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&encode_rar5_vint(header_type));
    body.extend_from_slice(&encode_rar5_vint(header_flags));
    if let Some(ds) = data_size {
        body.extend_from_slice(&encode_rar5_vint(ds));
    }
    body.extend_from_slice(body_rest);

    let size_vint = encode_rar5_vint(body.len() as u64);
    let mut crc_input = Vec::with_capacity(size_vint.len() + body.len());
    crc_input.extend_from_slice(&size_vint);
    crc_input.extend_from_slice(&body);
    let crc = crc32_ieee(&crc_input);

    let mut block = Vec::with_capacity(4 + crc_input.len());
    block.extend_from_slice(&crc.to_le_bytes());
    block.extend_from_slice(&crc_input);
    block
}

/// Build a valid RAR5 archive containing stored files (for pure-Rust RarFs end-to-end testing).
fn build_minimal_rar5_archive(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive = Vec::new();
    // RAR5 signature
    archive.extend_from_slice(&[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00]);

    // Main archive header (type 1, flags 0, archive flags 0)
    archive.extend_from_slice(&build_rar5_block(1, 0, None, &encode_rar5_vint(0)));

    // File headers (type 2, header_flags = 0x0002 (HFL_DATA))
    for &(name, data) in files {
        let mut fbody = Vec::new();
        // File flags: 0x0004 = CRC32 present
        fbody.extend_from_slice(&encode_rar5_vint(0x0004));
        // Unpacked size
        fbody.extend_from_slice(&encode_rar5_vint(data.len() as u64));
        // Attributes
        fbody.extend_from_slice(&encode_rar5_vint(0o644));
        // Data CRC32 (4 bytes LE)
        fbody.extend_from_slice(&crc32_ieee(data).to_le_bytes());
        // Compression info: version=0, solid=0, method=0 (store), dict=0 -> 0
        fbody.extend_from_slice(&encode_rar5_vint(0));
        // Host OS: 1 (Unix)
        fbody.extend_from_slice(&encode_rar5_vint(1));
        // Name length + UTF-8 name bytes
        fbody.extend_from_slice(&encode_rar5_vint(name.len() as u64));
        fbody.extend_from_slice(name.as_bytes());

        archive.extend_from_slice(&build_rar5_block(2, 0x0002, Some(data.len() as u64), &fbody));
        archive.extend_from_slice(data);
    }

    // End of archive header (type 5, flags 0, end flags 0)
    archive.extend_from_slice(&build_rar5_block(5, 0, None, &encode_rar5_vint(0)));
    archive
}

#[test]
fn tar_all_compression_formats_and_magic_detection() {
    let dir = tempdir().unwrap();
    let tar_bytes = build_sample_tar_bytes();

    // 1. Plain .tar
    let plain_tar = dir.path().join("sample.tar");
    fs::write(&plain_tar, &tar_bytes).unwrap();

    // 2. .tar.gz
    let tar_gz = dir.path().join("sample.tar.gz");
    {
        let mut enc = GzEncoder::new(File::create(&tar_gz).unwrap(), GzCompression::default());
        enc.write_all(&tar_bytes).unwrap();
        enc.finish().unwrap();
    }

    // 3. .tar.bz2
    let tar_bz2 = dir.path().join("sample.tar.bz2");
    {
        let mut enc = BzEncoder::new(File::create(&tar_bz2).unwrap(), BzCompression::default());
        enc.write_all(&tar_bytes).unwrap();
        enc.finish().unwrap();
    }

    // 4. .tar.xz
    let tar_xz = dir.path().join("sample.tar.xz");
    {
        let mut enc = XzWriter::new(File::create(&tar_xz).unwrap(), XzOptions::with_preset(1)).unwrap();
        enc.write_all(&tar_bytes).unwrap();
        enc.finish().unwrap();
    }

    // 5. .tar.zst + extensionless copy to test magic-bytes-first detection
    let zst_bytes = zstd_compress_to_vec(Cursor::new(&tar_bytes), ZstdLevel::Fastest);
    let tar_zst = dir.path().join("sample.tar.zst");
    let magic_only_zst = dir.path().join("opaque_blob_no_ext");
    fs::write(&tar_zst, &zst_bytes).unwrap();
    fs::write(&magic_only_zst, &zst_bytes).unwrap();

    let router = VfsRouter::new();
    let cancel = Arc::new(AtomicBool::new(false));
    let expected_hash = *blake3::hash(b"pub const ANSWER: u32 = 42;\n").as_bytes();

    for path in [
        &plain_tar,
        &tar_gz,
        &tar_bz2,
        &tar_xz,
        &tar_zst,
        &magic_only_zst,
    ] {
        let root = VfsUri::tar(path, "");
        let top = router.list_dir(&root).unwrap();
        let top_names: Vec<&str> = top.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(top_names, vec!["src", "README.md"], "failed on {path:?}");

        let util_uri = root.join("src/nested/util.rs");
        assert_eq!(
            router.read_bytes(&util_uri).unwrap(),
            b"pub const ANSWER: u32 = 42;\n",
            "read_bytes failed on {path:?}"
        );
        let h = hash_vfs_file_blake3(&router, &util_uri, &cancel).unwrap();
        assert_eq!(h, expected_hash, "streaming BLAKE3 failed on {path:?}");

        let meta = router.stat(&root.join("README.md")).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.size, 16);

        assert!(matches!(
            router.write_bytes(&util_uri, b"nope"),
            Err(VfsError::ReadOnly(_))
        ));
    }

    assert!(TarFs::new().capabilities().supports_streaming_read);
}

#[test]
fn single_file_compressed_fallback_and_decompress_stream_helper() {
    let dir = tempdir().unwrap();

    let html = b"<!doctype html><html><body>Hello compressed web</body></html>";
    let js = b"export const answer = 42;\n";
    let sql = b"CREATE TABLE users (id INT PRIMARY KEY, name TEXT);\n";
    let log = b"2026-12-29 INFO zstd single stream ok\n";

    // .html.gz
    let gz_path = dir.path().join("index.html.gz");
    let mut gz_buf = Vec::new();
    {
        let mut enc = GzEncoder::new(&mut gz_buf, GzCompression::default());
        enc.write_all(html).unwrap();
        enc.finish().unwrap();
    }
    fs::write(&gz_path, &gz_buf).unwrap();

    // .js.bz2
    let bz2_path = dir.path().join("app.js.bz2");
    let mut bz2_buf = Vec::new();
    {
        let mut enc = BzEncoder::new(&mut bz2_buf, BzCompression::default());
        enc.write_all(js).unwrap();
        enc.finish().unwrap();
    }
    fs::write(&bz2_path, &bz2_buf).unwrap();

    // .sql.xz
    let xz_path = dir.path().join("dump.sql.xz");
    let mut xz_buf = Vec::new();
    {
        let mut enc = XzWriter::new(&mut xz_buf, XzOptions::with_preset(1)).unwrap();
        enc.write_all(sql).unwrap();
        enc.finish().unwrap();
    }
    fs::write(&xz_path, &xz_buf).unwrap();

    // .log.zst
    let zst_path = dir.path().join("trace.log.zst");
    let zst_buf = zstd_compress_to_vec(Cursor::new(log), ZstdLevel::Fastest);
    fs::write(&zst_path, &zst_buf).unwrap();

    // Verify `decompress_single_stream` helper directly across all 4 formats + negative cases.
    assert_eq!(decompress_single_stream(&gz_buf).as_deref(), Some(html.as_slice()));
    assert_eq!(decompress_single_stream(&bz2_buf).as_deref(), Some(js.as_slice()));
    assert_eq!(decompress_single_stream(&xz_buf).as_deref(), Some(sql.as_slice()));
    assert_eq!(decompress_single_stream(&zst_buf).as_deref(), Some(log.as_slice()));
    assert_eq!(decompress_single_stream(b"plain uncompressed text"), None);
    assert_eq!(decompress_single_stream(&[0x1F, 0x8B, 0xFF, 0xFF]), None);

    // Verify TarFs single-file fallback exposes 1-entry virtual dir with stripped suffix.
    let router = VfsRouter::new();
    let cancel = Arc::new(AtomicBool::new(false));

    let cases: &[(&Path, &str, &[u8])] = &[
        (&gz_path, "index.html", html),
        (&bz2_path, "app.js", js),
        (&xz_path, "dump.sql", sql),
        (&zst_path, "trace.log", log),
    ];

    for &(path, expected_name, expected_data) in cases {
        let root = VfsUri::tar(path, "");
        let entries = router.list_dir(&root).unwrap();
        assert_eq!(entries.len(), 1, "expected 1-entry virtual dir for {path:?}");
        assert_eq!(entries[0].name, expected_name);
        assert!(entries[0].metadata.is_file());
        assert_eq!(entries[0].metadata.size, expected_data.len() as u64);

        let file_uri = root.join(expected_name);
        assert_eq!(router.read_bytes(&file_uri).unwrap(), expected_data);
        assert_eq!(
            hash_vfs_file_blake3(&router, &file_uri, &cancel).unwrap(),
            *blake3::hash(expected_data).as_bytes()
        );
    }
}

#[test]
fn zip_gbk_filename_decoding_cached_lookup_and_mutation_invalidation() {
    let dir = tempdir().unwrap();

    // Direct unit check on UTF-8 vs GBK/GB18030 decoding
    assert_eq!(decode_zip_entry_name("说明.txt".as_bytes()), "说明.txt");
    let (gbk_bytes, _, had_errors) = encoding_rs::GB18030.encode("目录/说明.txt");
    assert!(!had_errors);
    assert!(std::str::from_utf8(&gbk_bytes).is_err());
    assert_eq!(decode_zip_entry_name(&gbk_bytes), "目录/说明.txt");

    // Real ZIP file containing a GBK-encoded filename (no UTF-8 flag)
    let zip_path = dir.path().join("gbk_sample.zip");
    let raw_zip = build_raw_stored_zip(&gbk_bytes, "GBK 中文内容 OK".as_bytes());
    fs::write(&zip_path, raw_zip).unwrap();

    let zip_fs = ZipFs::new();
    let root = VfsUri::zip(&zip_path, "");

    let top = zip_fs.list_dir(&root).unwrap();
    assert_eq!(top.len(), 1);
    assert_eq!(top[0].name, "目录");
    assert!(top[0].metadata.is_dir());

    let sub = zip_fs.list_dir(&root.join("目录")).unwrap();
    assert_eq!(sub.len(), 1);
    assert_eq!(sub[0].name, "说明.txt");
    assert!(sub[0].metadata.is_file());

    let note_uri = root.join("目录/说明.txt");
    assert_eq!(zip_fs.read_bytes(&note_uri).unwrap(), "GBK 中文内容 OK".as_bytes());

    // Mutate via decoded UTF-8 path and verify cache invalidation immediately sees new bytes
    zip_fs.write_bytes(&note_uri, b"updated v2").unwrap();
    assert_eq!(zip_fs.read_bytes(&note_uri).unwrap(), b"updated v2");

    // Rename decoded Chinese entry and confirm old entry is gone
    let renamed_uri = root.join("目录/新说明.txt");
    zip_fs.rename(&note_uri, &renamed_uri).unwrap();
    assert!(!zip_fs.exists(&note_uri).unwrap());
    assert_eq!(zip_fs.read_bytes(&renamed_uri).unwrap(), b"updated v2");
}

#[test]
fn docker_oci_tar_virtual_merged_rootfs_with_whiteouts_and_direct_seek() {
    let dir = tempdir().unwrap();

    // Build Layer 1 (base layer)
    let mut layer1 = Vec::new();
    {
        let mut b = tar::Builder::new(&mut layer1);
        add_tar_bytes(&mut b, "etc/app.conf", b"mode = v1\n");
        add_tar_bytes(&mut b, "etc/obsolete.conf", b"should be deleted\n");
        add_tar_bytes(&mut b, "var/cache/old1.tmp", b"stale1");
        add_tar_bytes(&mut b, "var/cache/old2.tmp", b"stale2");
        add_tar_bytes(&mut b, "usr/bin/tool", b"ELF_TOOL_V1");
        b.finish().unwrap();
    }

    // Build Layer 2 (overrides + single whiteout + opaque dir whiteout)
    let mut layer2 = Vec::new();
    {
        let mut b = tar::Builder::new(&mut layer2);
        add_tar_bytes(&mut b, "etc/app.conf", b"mode = v2-overridden\n");
        add_tar_bytes(&mut b, "etc/.wh.obsolete.conf", b"");
        add_tar_bytes(&mut b, "var/cache/fresh.txt", b"fresh-after-opq");
        add_tar_bytes(&mut b, "var/cache/.wh..wh..opq", b"");
        b.finish().unwrap();
    }

    // Build Layer 3 (app code + hardlink to usr/bin/tool)
    let mut layer3 = Vec::new();
    {
        let mut b = tar::Builder::new(&mut layer3);
        add_tar_bytes(&mut b, "app/index.html", b"<h1>OCI Layer 3</h1>");
        let mut link_hdr = tar::Header::new_gnu();
        link_hdr.set_entry_type(tar::EntryType::Link);
        link_hdr.set_size(0);
        link_hdr.set_mode(0o755);
        link_hdr.set_cksum();
        b.append_link(&mut link_hdr, "usr/bin/tool-alias", "usr/bin/tool")
            .unwrap();
        b.finish().unwrap();
    }

    // Build a 4th gzipped layer to confirm non-tar/gzipped layers are skipped gracefully
    let mut gz_layer = Vec::new();
    {
        let mut enc = GzEncoder::new(&mut gz_layer, GzCompression::default());
        enc.write_all(&layer1).unwrap();
        enc.finish().unwrap();
    }

    let manifest_json = r#"[{
        "Config": "blobs/sha256/config",
        "RepoTags": ["demo:1.0"],
        "Layers": [
            "blobs/sha256/layer1",
            "blobs/sha256/layer2",
            "blobs/sha256/layer3",
            "blobs/sha256/layer4_gz"
        ]
    }]"#;

    let mut outer_tar = Vec::new();
    {
        let mut b = tar::Builder::new(&mut outer_tar);
        add_tar_bytes(&mut b, "manifest.json", manifest_json.as_bytes());
        add_tar_bytes(&mut b, "blobs/sha256/config", b"{}");
        add_tar_bytes(&mut b, "blobs/sha256/layer1", &layer1);
        add_tar_bytes(&mut b, "blobs/sha256/layer2", &layer2);
        add_tar_bytes(&mut b, "blobs/sha256/layer3", &layer3);
        add_tar_bytes(&mut b, "blobs/sha256/layer4_gz", &gz_layer);
        b.finish().unwrap();
    }

    let tar_path = dir.path().join("image.tar");
    fs::write(&tar_path, outer_tar).unwrap();

    let router = VfsRouter::new();
    let root = VfsUri::tar(&tar_path, "");
    let cancel = Arc::new(AtomicBool::new(false));

    // Root contains _oci_rootfs alongside blobs and manifest.json
    let root_entries = router.list_dir(&root).unwrap();
    let names: Vec<&str> = root_entries.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"_oci_rootfs"));
    assert!(names.contains(&"blobs"));
    assert!(names.contains(&"manifest.json"));

    // Overridden file from layer 2 wins
    let conf_uri = root.join("_oci_rootfs/etc/app.conf");
    assert_eq!(router.read_bytes(&conf_uri).unwrap(), b"mode = v2-overridden\n");
    assert_eq!(
        hash_vfs_file_blake3(&router, &conf_uri, &cancel).unwrap(),
        *blake3::hash(b"mode = v2-overridden\n").as_bytes()
    );

    // Whiteout removed etc/obsolete.conf (and .wh.* marker itself is not exposed)
    assert!(!router.exists(&root.join("_oci_rootfs/etc/obsolete.conf")).unwrap());
    let etc_names: Vec<String> = router
        .list_dir(&root.join("_oci_rootfs/etc"))
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(etc_names, vec!["app.conf"]);

    // Opaque directory whiteout cleared lower layer var/cache/old1.tmp & old2.tmp but kept fresh.txt
    let cache_names: Vec<String> = router
        .list_dir(&root.join("_oci_rootfs/var/cache"))
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(cache_names, vec!["fresh.txt"]);
    assert_eq!(
        router.read_bytes(&root.join("_oci_rootfs/var/cache/fresh.txt")).unwrap(),
        b"fresh-after-opq"
    );

    // Layer 3 file + hardlink resolution
    assert_eq!(
        router.read_bytes(&root.join("_oci_rootfs/app/index.html")).unwrap(),
        b"<h1>OCI Layer 3</h1>"
    );
    assert_eq!(
        router.read_bytes(&root.join("_oci_rootfs/usr/bin/tool-alias")).unwrap(),
        b"ELF_TOOL_V1"
    );

    // Gzipped layer remains accessible as a raw blob inside blobs/sha256/
    assert!(router.exists(&root.join("blobs/sha256/layer4_gz")).unwrap());
}

#[test]
fn rar_fs_provider_registration_read_and_error_handling() {
    let dir = tempdir().unwrap();
    let router = VfsRouter::new();

    // Provider registration & capabilities
    assert_eq!(RarFs::new().scheme(), VfsScheme::Rar);
    let rar_path = dir.path().join("pack.rar");
    let root = VfsUri::rar(&rar_path, "");
    let caps = router.capabilities_for(&root);
    assert!(caps.read);
    assert!(!caps.write && !caps.delete && !caps.rename);

    // Missing file returns NotFound
    assert!(matches!(router.list_dir(&root), Err(VfsError::NotFound(_))));

    // Corrupt RAR file returns VfsError::Archive
    let bad_rar = dir.path().join("corrupt.rar");
    fs::write(&bad_rar, b"not a valid rar file at all").unwrap();
    assert!(matches!(
        router.list_dir(&VfsUri::rar(&bad_rar, "")),
        Err(VfsError::Archive(_))
    ));

    // Valid stored RAR5 archive end-to-end browse, stat, read_bytes, and read-only enforcement
    let rar_bytes = build_minimal_rar5_archive(&[
        ("docs/readme.txt", b"Hello from pure-Rust RAR5!"),
        ("src/main.rs", b"fn main() {}\n"),
    ]);
    fs::write(&rar_path, rar_bytes).unwrap();

    let top = router.list_dir(&root).unwrap();
    let top_names: Vec<&str> = top.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(top_names, vec!["docs", "src"]);

    let readme_uri = root.join("docs/readme.txt");
    let meta = router.stat(&readme_uri).unwrap();
    assert!(meta.is_file());
    assert!(meta.readonly);
    assert_eq!(meta.size, 26);
    assert_eq!(
        router.read_bytes(&readme_uri).unwrap(),
        b"Hello from pure-Rust RAR5!"
    );
    assert_eq!(
        router.read_bytes(&root.join("src/main.rs")).unwrap(),
        b"fn main() {}\n"
    );

    // Read-only write guards
    assert!(matches!(
        router.write_bytes(&readme_uri, b"x"),
        Err(VfsError::ReadOnly(_))
    ));
    assert!(matches!(
        router.create_dir_all(&root.join("newdir")),
        Err(VfsError::ReadOnly(_))
    ));
    assert!(matches!(
        router.delete(&readme_uri, DeletePolicy::Permanent),
        Err(VfsError::ReadOnly(_))
    ));
    assert!(matches!(
        router.rename(&readme_uri, &root.join("docs/r2.txt")),
        Err(VfsError::ReadOnly(_))
    ));
}

#[test]
fn magic_byte_archive_detection_and_auto_promoting_folder_compare() {
    let dir = tempdir().unwrap();

    // Extensionless files for every supported archive signature
    let zip_blob = dir.path().join("blob_zip");
    fs::write(&zip_blob, build_raw_stored_zip(b"a.txt", b"1")).unwrap();
    assert!(matches!(
        detect_archive_uri_by_magic(&zip_blob),
        Some(VfsUri::Zip { .. })
    ));

    let sevenz_blob = dir.path().join("blob_7z");
    {
        let mut w = ArchiveWriter::create(&sevenz_blob).unwrap();
        w.push_archive_entry(ArchiveEntry::new_file("a.txt"), Some(Cursor::new(b"1")))
            .unwrap();
        w.finish().unwrap();
    }
    assert!(matches!(
        detect_archive_uri_by_magic(&sevenz_blob),
        Some(VfsUri::SevenZ { .. })
    ));

    let rar_blob = dir.path().join("blob_rar");
    fs::write(&rar_blob, build_minimal_rar5_archive(&[("a.txt", b"1")])).unwrap();
    assert!(matches!(
        detect_archive_uri_by_magic(&rar_blob),
        Some(VfsUri::Rar { .. })
    ));

    let tar_blob = dir.path().join("blob_sha256_deadbeef");
    fs::write(&tar_blob, build_sample_tar_bytes()).unwrap();
    assert!(matches!(
        detect_archive_uri_by_magic(&tar_blob),
        Some(VfsUri::Tar { .. })
    ));
    assert!(matches!(
        promote_archive_uri(&VfsUri::from_local_path(&tar_blob)),
        VfsUri::Tar { .. }
    ));

    let txt_file = dir.path().join("plain.txt");
    fs::write(&txt_file, b"just ordinary text").unwrap();
    assert!(detect_archive_uri_by_magic(&txt_file).is_none());
    assert!(matches!(
        promote_archive_uri(&VfsUri::from_local_path(&txt_file)),
        VfsUri::File { .. }
    ));

    // Directory stays File URI
    assert!(matches!(
        promote_archive_uri(&VfsUri::from_local_path(dir.path())),
        VfsUri::File { .. }
    ));

    // compare_folders_with_router auto-promotes two local `.tar` File URIs without NotADirectory!
    let mut left_bytes = Vec::new();
    {
        let mut b = tar::Builder::new(&mut left_bytes);
        add_tar_bytes(&mut b, "app/same.txt", b"identical");
        add_tar_bytes(&mut b, "app/changed.txt", b"left version");
        add_tar_bytes(&mut b, "app/left_only.txt", b"only on left");
        b.finish().unwrap();
    }
    let mut right_bytes = Vec::new();
    {
        let mut b = tar::Builder::new(&mut right_bytes);
        add_tar_bytes(&mut b, "app/same.txt", b"identical");
        add_tar_bytes(&mut b, "app/changed.txt", b"right version!");
        add_tar_bytes(&mut b, "app/right_only.txt", b"only on right");
        b.finish().unwrap();
    }

    let left_tar = dir.path().join("left_release.tar");
    let right_tar = dir.path().join("right_release.tar");
    fs::write(&left_tar, left_bytes).unwrap();
    fs::write(&right_tar, right_bytes).unwrap();

    let router = VfsRouter::new();
    let cancel = Arc::new(AtomicBool::new(false));
    let opts = ScanOptions::default()
        .with_mode(ComparisonMode::BinaryBlake3)
        .with_gitignore(false);

    let cmp = compare_folders_with_router(
        &VfsUri::from_local_path(&left_tar),
        &VfsUri::from_local_path(&right_tar),
        &router,
        &opts,
        |_| {},
        &cancel,
    )
    .unwrap();

    assert_eq!(cmp.left_root.scheme(), VfsScheme::Tar);
    assert_eq!(cmp.right_root.scheme(), VfsScheme::Tar);
    assert_eq!(cmp.counts.same, 1);
    assert_eq!(cmp.counts.left_only, 1);
    assert_eq!(cmp.counts.right_only, 1);
    assert_eq!(cmp.counts.different, 1);
    assert_eq!(
        cmp.root.find_by_path("app/same.txt").unwrap().status,
        ItemStatus::Equal
    );
}

#[test]
fn real_forensics_corpus_smoke_and_benchmarks() {
    let yb_web = Path::new(r"E:\相似性\样本\YB-web-1.0.tar");
    let jc_web = Path::new(r"E:\相似性\检材\JC-web-1.0.tar");
    let yb_db = Path::new(r"E:\相似性\样本\YB-db-1.0.tar");
    let sample_zip = Path::new(r"E:\相似性\样本\样本脱壳.zip");
    let sample_jar = Path::new(r"E:\相似性\样本\app.jar");

    if !yb_web.exists() {
        return;
    }

    let router = VfsRouter::new();
    let cancel = Arc::new(AtomicBool::new(false));

    // 1. Auto-promoted Docker/OCI compare: YB-web-1.0.tar vs JC-web-1.0.tar
    if jc_web.exists() {
        let t0 = Instant::now();
        let opts = ScanOptions::default()
            .with_mode(ComparisonMode::BinaryBlake3)
            .with_gitignore(false);
        let cmp = compare_folders_with_router(
            &VfsUri::from_local_path(yb_web),
            &VfsUri::from_local_path(jc_web),
            &router,
            &opts,
            |_| {},
            &cancel,
        )
        .unwrap();
        let elapsed_ms = t0.elapsed().as_millis();
        let rootfs = cmp
            .root
            .find_by_path("_oci_rootfs")
            .expect("_oci_rootfs must be populated for Docker/OCI tar");
        assert!(rootfs.is_dir);
        assert!(
            rootfs.counts.total_files > 100,
            "expected substantial OCI rootfs files, got {}",
            rootfs.counts.total_files
        );
        eprintln!(
            "[BENCH] YB-web-1.0.tar vs JC-web-1.0.tar: {} ms | total_files={} (_oci_rootfs files={}) | same={} diff={} left_only={} right_only={}",
            elapsed_ms,
            cmp.counts.total_files,
            rootfs.counts.total_files,
            cmp.counts.same,
            cmp.counts.different + cmp.counts.left_newer + cmp.counts.right_newer,
            cmp.counts.left_only,
            cmp.counts.right_only,
        );
        assert!(
            elapsed_ms < 2000,
            "YB-web vs JC-web compare took {} ms (budget < 2000 ms)",
            elapsed_ms
        );
    }

    // 2. GBK Chinese ZIP decoding: 样本脱壳.zip -> 说明.txt
    if sample_zip.exists() {
        let root = VfsUri::zip(sample_zip, "");
        let entries = router.list_dir(&root).unwrap();
        let names: Vec<String> = entries.iter().map(|e| e.name.clone()).collect();
        eprintln!("[BENCH] 样本脱壳.zip entries: {names:?}");
        assert!(
            names.iter().any(|n| n == "说明.txt"),
            "expected decoded GBK entry '说明.txt', got {names:?}"
        );
        let note_bytes = router.read_bytes(&root.join("说明.txt")).unwrap();
        assert!(!note_bytes.is_empty());
    }

    // 3. Large 798 MB uncompressed Docker/OCI tar indexing & full BinaryBlake3 compare: YB-db-1.0.tar vs JC-db-1.0.tar
    if yb_db.exists() {
        let root = VfsUri::tar(yb_db, "");
        let t_cold = Instant::now();
        let top = router.list_dir(&root).unwrap();
        let cold_ms = t_cold.elapsed().as_millis();
        let top_names: Vec<&str> = top.iter().map(|e| e.name.as_str()).collect();
        assert!(
            top_names.contains(&"_oci_rootfs"),
            "expected _oci_rootfs in YB-db-1.0.tar, got {top_names:?}"
        );
        let rootfs_top = router.list_dir(&root.join("_oci_rootfs")).unwrap();

        // Fresh uncached TarFs index with OS page cache warm (measures pure indexing overhead).
        let fresh_tar = TarFs::new();
        let t_warm = Instant::now();
        let _ = fresh_tar.list_dir(&root).unwrap();
        let warm_ms = t_warm.elapsed().as_millis();

        // Cached hit timing (O(1) Arc clone + Vec lookup).
        let t_cached = Instant::now();
        let _ = fresh_tar.list_dir(&root.join("_oci_rootfs")).unwrap();
        let cached_us = t_cached.elapsed().as_micros();

        eprintln!(
            "[BENCH] YB-db-1.0.tar (798 MB, 12 OCI layers) index: cold={} ms | warm={} ms | cached={} us | _oci_rootfs top entries={}",
            cold_ms,
            warm_ms,
            cached_us,
            rootfs_top.len()
        );
        assert!(
            warm_ms < 250,
            "YB-db-1.0.tar warm indexing took {} ms (budget < 250 ms in debug)",
            warm_ms
        );

        let jc_db = Path::new(r"E:\相似性\检材\JC-db-1.0.tar");
        if jc_db.exists() {
            let t_db = Instant::now();
            let opts = ScanOptions::default()
                .with_mode(ComparisonMode::BinaryBlake3)
                .with_gitignore(false);
            let cmp = compare_folders_with_router(
                &VfsUri::from_local_path(yb_db),
                &VfsUri::from_local_path(jc_db),
                &router,
                &opts,
                |_| {},
                &cancel,
            )
            .unwrap();
            let db_ms = t_db.elapsed().as_millis();
            eprintln!(
                "[BENCH] YB-db-1.0.tar vs JC-db-1.0.tar: {} ms | total_files={} | same={} diff={} left_only={} right_only={}",
                db_ms,
                cmp.counts.total_files,
                cmp.counts.same,
                cmp.counts.different + cmp.counts.left_newer + cmp.counts.right_newer,
                cmp.counts.left_only,
                cmp.counts.right_only,
            );
        }
    }

    // 4. 78 MB JAR cached TOC indexing: app.jar
    if sample_jar.exists() {
        let t0 = Instant::now();
        let root = VfsUri::zip(sample_jar, "");
        let top = router.list_dir(&root).unwrap();
        let elapsed_ms = t0.elapsed().as_millis();
        assert!(!top.is_empty());
        eprintln!(
            "[BENCH] app.jar (78 MB) index: {} ms | top entries={}",
            elapsed_ms,
            top.len()
        );
    }
}

#[test]
fn lazy_vfs_router_defers_remote_provider_init_across_clones() {
    let dir = tempdir().unwrap();
    let sample_file = dir.path().join("hello.txt");
    fs::write(&sample_file, b"hello lazy router").unwrap();

    let router = VfsRouter::new();
    let cloned = router.clone();

    // Neither router nor its clone should eagerly construct SFTP/WebDAV/S3 on creation.
    assert!(!router.is_sftp_initialized());
    assert!(!router.is_webdav_initialized());
    assert!(!router.is_s3_initialized());

    // Local & archive operations must NOT trigger remote provider initialization.
    let data = router
        .read_bytes(&VfsUri::from_local_path(&sample_file))
        .unwrap();
    assert_eq!(data, b"hello lazy router");
    assert!(!router.is_sftp_initialized());
    assert!(!router.is_webdav_initialized());
    assert!(!router.is_s3_initialized());

    // Accessing `webdav()` on one clone lazily initializes ONLY WebDAV and shares it via Arc.
    let wd_a = router.webdav();
    assert!(router.is_webdav_initialized());
    assert!(cloned.is_webdav_initialized());
    assert!(Arc::ptr_eq(wd_a, cloned.webdav()));
    assert!(!router.is_sftp_initialized());
    assert!(!router.is_s3_initialized());

    // Same for S3 and SFTP independently.
    let s3_a = cloned.s3();
    assert!(router.is_s3_initialized());
    assert!(Arc::ptr_eq(s3_a, router.s3()));
    assert!(!router.is_sftp_initialized());

    let sftp_a = router.sftp();
    assert!(cloned.is_sftp_initialized());
    assert!(Arc::ptr_eq(sftp_a, cloned.sftp()));
}

#[test]
fn single_pass_batch_hash_blake3_on_tar_gz_sevenz_and_rar() {
    let dir = tempdir().unwrap();
    let cancel = Arc::new(AtomicBool::new(false));

    // 1. Compressed `.tar.gz` with 200 pseudo-random payloads (verifies single-pass batch hashing
    //    both via direct `batch_hash_blake3` and full `compare_folders_with_router`).
    let mut tar_left = Vec::new();
    let mut tar_right = Vec::new();
    let mut expected_left: std::collections::HashMap<String, [u8; 32]> =
        std::collections::HashMap::new();
    let mut rel_paths: Vec<String> = Vec::new();
    {
        let mut bl = tar::Builder::new(&mut tar_left);
        let mut br = tar::Builder::new(&mut tar_right);
        for i in 0..200u32 {
            let rel = format!("pkg/mod_{:02}/file_{:03}.bin", i % 10, i);
            let mut payload = vec![0u8; 4096];
            let mut state = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1);
            for b in &mut payload {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (state >> 56) as u8;
            }
            expected_left.insert(rel.clone(), *blake3::hash(&payload).as_bytes());
            rel_paths.push(rel.clone());
            add_tar_bytes(&mut bl, &rel, &payload);
            if i == 42 || i == 150 {
                payload[100] ^= 0xFF; // same size, different bytes!
            }
            add_tar_bytes(&mut br, &rel, &payload);
        }
        bl.finish().unwrap();
        br.finish().unwrap();
    }

    let left_tgz = dir.path().join("left_200.tar.gz");
    let right_tgz = dir.path().join("right_200.tar.gz");
    for (path, raw) in [(&left_tgz, &tar_left), (&right_tgz, &tar_right)] {
        let mut enc = GzEncoder::new(File::create(path).unwrap(), GzCompression::fast());
        enc.write_all(raw).unwrap();
        enc.finish().unwrap();
    }

    let tar_fs = TarFs::new();
    let tgz_root = VfsUri::tar(&left_tgz, "");
    let batch = tar_fs
        .batch_hash_blake3(&tgz_root, &rel_paths, &cancel)
        .expect("compressed TAR must use batch_hash_blake3")
        .unwrap();
    assert_eq!(batch.len(), 200);
    for (k, expected) in &expected_left {
        assert_eq!(batch.get(k), Some(expected), "hash mismatch for {k}");
    }

    let router = VfsRouter::new();
    let t0 = Instant::now();
    let cmp = compare_folders_with_router(
        &VfsUri::from_local_path(&left_tgz),
        &VfsUri::from_local_path(&right_tgz),
        &router,
        &ScanOptions::default()
            .with_mode(ComparisonMode::BinaryBlake3)
            .with_gitignore(false),
        |_| {},
        &cancel,
    )
    .unwrap();
    let tgz_ms = t0.elapsed().as_millis();
    assert_eq!(cmp.counts.total_files, 200);
    assert_eq!(cmp.counts.same, 198);
    assert_eq!(cmp.counts.different, 2);
    eprintln!("[BENCH] 200-file .tar.gz vs .tar.gz single-pass compare: {tgz_ms} ms");

    // 2. Solid `.7z` single-pass `batch_hash_blake3`
    let sz_left = dir.path().join("left_solid.7z");
    let sz_right = dir.path().join("right_solid.7z");
    let mut sz_expected: std::collections::HashMap<String, [u8; 32]> =
        std::collections::HashMap::new();
    let mut sz_rels = Vec::new();
    {
        let mut wl = ArchiveWriter::create(&sz_left).unwrap();
        let mut wr = ArchiveWriter::create(&sz_right).unwrap();
        for i in 0..40u32 {
            let rel = format!("src/f_{i:02}.txt");
            let mut data = format!("7z solid payload #{i:02} — repeated content block!\n")
                .repeat(16)
                .into_bytes();
            sz_expected.insert(rel.clone(), *blake3::hash(&data).as_bytes());
            sz_rels.push(rel.clone());
            wl.push_archive_entry(ArchiveEntry::new_file(&rel), Some(Cursor::new(data.clone())))
                .unwrap();
            if i == 17 {
                data[0] ^= 0x01;
            }
            wr.push_archive_entry(ArchiveEntry::new_file(&rel), Some(Cursor::new(data)))
                .unwrap();
        }
        wl.finish().unwrap();
        wr.finish().unwrap();
    }
    let sz_fs = SevenZFs::new();
    let sz_batch = sz_fs
        .batch_hash_blake3(&VfsUri::seven_z(&sz_left, ""), &sz_rels, &cancel)
        .expect("SevenZFs must implement batch_hash_blake3")
        .unwrap();
    assert_eq!(sz_batch, sz_expected);

    let sz_cmp = compare_folders_with_router(
        &VfsUri::from_local_path(&sz_left),
        &VfsUri::from_local_path(&sz_right),
        &router,
        &ScanOptions::default()
            .with_mode(ComparisonMode::BinaryBlake3)
            .with_gitignore(false),
        |_| {},
        &cancel,
    )
    .unwrap();
    assert_eq!(sz_cmp.counts.same, 39);
    assert_eq!(sz_cmp.counts.different, 1);

    // 3. `.rar` ascending-index single-pass `batch_hash_blake3`
    let rar_path = dir.path().join("multi.rar");
    let rar_bytes = build_minimal_rar5_archive(&[
        ("z_last.txt", b"rar member one"),
        ("a_first.txt", b"rar member two"),
        ("nested/m_mid.txt", b"rar member three"),
    ]);
    fs::write(&rar_path, rar_bytes).unwrap();
    let rar_fs = RarFs::new();
    let rar_rels = vec![
        "nested/m_mid.txt".to_string(),
        "a_first.txt".to_string(),
        "z_last.txt".to_string(),
    ];
    let rar_batch = rar_fs
        .batch_hash_blake3(&VfsUri::rar(&rar_path, ""), &rar_rels, &cancel)
        .expect("RarFs must implement batch_hash_blake3")
        .unwrap();
    assert_eq!(
        rar_batch.get("z_last.txt"),
        Some(blake3::hash(b"rar member one").as_bytes())
    );
    assert_eq!(
        rar_batch.get("a_first.txt"),
        Some(blake3::hash(b"rar member two").as_bytes())
    );
    assert_eq!(
        rar_batch.get("nested/m_mid.txt"),
        Some(blake3::hash(b"rar member three").as_bytes())
    );
}

#[test]
fn zip_streaming_open_read_multi_method_and_3000_entry_compare() {
    use std::io::Read as _;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    let dir = tempdir().unwrap();
    let mixed_zip = dir.path().join("mixed_methods.zip");
    let stored_payload = b"stored ZIP content without deflate compression!".repeat(200);
    let deflated_payload = b"deflated ZIP streaming content repeated many times!\n".repeat(400);
    let bzip2_payload = b"bzip2 fallback ZIP entry verified via ZipArchive!\n".repeat(100);
    {
        let mut w = ZipWriter::new(File::create(&mixed_zip).unwrap());
        w.start_file(
            "stored.bin",
            SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
        )
        .unwrap();
        w.write_all(&stored_payload).unwrap();

        w.start_file(
            "dir/deflated.txt",
            SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
        )
        .unwrap();
        w.write_all(&deflated_payload).unwrap();

        w.start_file(
            "dir/empty.txt",
            SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
        )
        .unwrap();

        w.start_file(
            "fallback/bzip2.txt",
            SimpleFileOptions::default().compression_method(CompressionMethod::Bzip2),
        )
        .unwrap();
        w.write_all(&bzip2_payload).unwrap();
        w.finish().unwrap();
    }

    let zip_fs = ZipFs::new();
    assert!(zip_fs.capabilities().supports_streaming_read);

    for (inner, expected) in [
        ("stored.bin", stored_payload.as_slice()),
        ("dir/deflated.txt", deflated_payload.as_slice()),
        ("dir/empty.txt", b"".as_slice()),
        ("fallback/bzip2.txt", bzip2_payload.as_slice()),
    ] {
        let uri = VfsUri::zip(&mixed_zip, inner);
        let mut streamed = Vec::new();
        zip_fs
            .open_read(&uri)
            .unwrap()
            .read_to_end(&mut streamed)
            .unwrap();
        assert_eq!(streamed, expected, "open_read mismatch for {inner}");
        assert_eq!(zip_fs.read_bytes(&uri).unwrap(), expected);
    }

    // Synthetic 3,000-entry ZIP compare (audit #226 `syn_3000.zip` took 1,176 ms before O(1) seek!)
    let left_3000 = dir.path().join("syn_3000_l.zip");
    let right_3000 = dir.path().join("syn_3000_r.zip");
    {
        let mut wl = ZipWriter::new(File::create(&left_3000).unwrap());
        let mut wr = ZipWriter::new(File::create(&right_3000).unwrap());
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for i in 0..3000u32 {
            let name = format!("d{:02}/item_{:04}.txt", i % 30, i);
            let mut body = format!("entry #{i:04} payload ").repeat(48).into_bytes();
            wl.start_file(&name, opts).unwrap();
            wl.write_all(&body).unwrap();
            if i % 500 == 0 {
                body[0] = b'X';
            }
            wr.start_file(&name, opts).unwrap();
            wr.write_all(&body).unwrap();
        }
        wl.finish().unwrap();
        wr.finish().unwrap();
    }

    let router = VfsRouter::new();
    let cancel = Arc::new(AtomicBool::new(false));
    let t0 = Instant::now();
    let cmp = compare_folders_with_router(
        &VfsUri::from_local_path(&left_3000),
        &VfsUri::from_local_path(&right_3000),
        &router,
        &ScanOptions::default()
            .with_mode(ComparisonMode::BinaryBlake3)
            .with_gitignore(false),
        |_| {},
        &cancel,
    )
    .unwrap();
    let elapsed_ms = t0.elapsed().as_millis();
    assert_eq!(cmp.counts.total_files, 3000);
    assert_eq!(cmp.counts.same, 2994);
    assert_eq!(cmp.counts.different, 6);
    eprintln!("[BENCH] syn_3000.zip (3,000 entries x 2) BinaryBlake3 compare: {elapsed_ms} ms");
}

#[test]
fn archive_lru_cache_eviction_single_flight_and_zip_apply_batch() {
    use chrono::TimeZone;
    use rayon::prelude::*;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    let dir = tempdir().unwrap();

    // 1. Entry-count LRU eviction (retains MRU `a`, evicts LRU `b` when `c` arrives — no clear() cliff!)
    let tar_bytes = build_sample_tar_bytes();
    let tar_a = dir.path().join("a.tar");
    let tar_b = dir.path().join("b.tar");
    let tar_c = dir.path().join("c.tar");
    fs::write(&tar_a, &tar_bytes).unwrap();
    fs::write(&tar_b, &tar_bytes).unwrap();
    fs::write(&tar_c, &tar_bytes).unwrap();

    let tar_fs = TarFs::with_cache_limits(2, 64 * 1024 * 1024);
    let _ = tar_fs.list_dir(&VfsUri::tar(&tar_a, "")).unwrap();
    let _ = tar_fs.list_dir(&VfsUri::tar(&tar_b, "")).unwrap();
    assert_eq!(tar_fs.cached_archive_count(), 2);
    // Touch `a` so `b` becomes least-recently-used.
    let _ = tar_fs.stat(&VfsUri::tar(&tar_a, "README.md")).unwrap();
    // Insert `c` -> must evict `b` ONLY and keep both `a` and `c`!
    let _ = tar_fs.list_dir(&VfsUri::tar(&tar_c, "")).unwrap();
    assert_eq!(tar_fs.cached_archive_count(), 2);
    assert!(tar_fs.is_cached(&tar_a));
    assert!(!tar_fs.is_cached(&tar_b));
    assert!(tar_fs.is_cached(&tar_c));

    // 2. Byte-weighted eviction keeps footprint bounded when max_bytes is tiny.
    let tiny_byte_fs = TarFs::with_cache_limits(16, 1);
    let _ = tiny_byte_fs.list_dir(&VfsUri::tar(&tar_a, "")).unwrap();
    assert_eq!(tiny_byte_fs.cached_archive_count(), 1);
    let _ = tiny_byte_fs.list_dir(&VfsUri::tar(&tar_b, "")).unwrap();
    assert_eq!(tiny_byte_fs.cached_archive_count(), 1);
    assert!(!tiny_byte_fs.is_cached(&tar_a));
    assert!(tiny_byte_fs.is_cached(&tar_b));

    // 3. Concurrent single-flight indexing + reads on a cold archive across 8 threads.
    let cold_tar = TarFs::new();
    (0..8).into_par_iter().for_each(|_| {
        let data = cold_tar
            .read_bytes(&VfsUri::tar(&tar_a, "src/nested/util.rs"))
            .unwrap();
        assert_eq!(data, b"pub const ANSWER: u32 = 42;\n");
    });
    assert_eq!(cold_tar.cached_archive_count(), 1);

    // 4. `ZipFs::apply_batch` executes EnsureDir + UpsertFile + Rename + SetMtime + Delete in ONE repack!
    let batch_zip = dir.path().join("batch_ops.zip");
    {
        let mut w = ZipWriter::new(File::create(&batch_zip).unwrap());
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        w.start_file("keep.txt", opts).unwrap();
        w.write_all(b"keep me verbatim").unwrap();
        w.start_file("old_name.txt", opts).unwrap();
        w.write_all(b"will be renamed").unwrap();
        w.start_file("drop_dir/obsolete.txt", opts).unwrap();
        w.write_all(b"delete me").unwrap();
        w.start_file("replace.txt", opts).unwrap();
        w.write_all(b"v1").unwrap();
        w.finish().unwrap();
    }

    let zip_fs = ZipFs::new();
    // Prime cache first to verify cache invalidation before Windows atomic_replace_file!
    assert_eq!(
        zip_fs
            .read_bytes(&VfsUri::zip(&batch_zip, "keep.txt"))
            .unwrap(),
        b"keep me verbatim"
    );
    let ts = chrono::Utc.with_ymd_and_hms(2025, 8, 20, 10, 30, 0).unwrap();
    zip_fs
        .apply_batch(
            &batch_zip,
            vec![
                ZipMutation::EnsureDir {
                    path: "added_dir".into(),
                    mtime: ts,
                },
                ZipMutation::UpsertFile {
                    path: "added_dir/new.txt".into(),
                    data: b"fresh payload".to_vec(),
                    mtime: ts,
                },
                ZipMutation::UpsertFile {
                    path: "replace.txt".into(),
                    data: b"v2 updated".to_vec(),
                    mtime: ts,
                },
                ZipMutation::Rename {
                    from: "old_name.txt".into(),
                    to: "renamed.txt".into(),
                },
                ZipMutation::SetMtime {
                    path: "keep.txt".into(),
                    mtime: ts,
                },
                ZipMutation::Delete {
                    path: "drop_dir".into(),
                },
            ],
        )
        .unwrap();

    assert_eq!(
        zip_fs
            .read_bytes(&VfsUri::zip(&batch_zip, "keep.txt"))
            .unwrap(),
        b"keep me verbatim"
    );
    assert_eq!(
        zip_fs
            .stat(&VfsUri::zip(&batch_zip, "keep.txt"))
            .unwrap()
            .modified
            .unwrap()
            .timestamp(),
        ts.timestamp()
    );
    assert_eq!(
        zip_fs
            .read_bytes(&VfsUri::zip(&batch_zip, "renamed.txt"))
            .unwrap(),
        b"will be renamed"
    );
    assert_eq!(
        zip_fs
            .read_bytes(&VfsUri::zip(&batch_zip, "added_dir/new.txt"))
            .unwrap(),
        b"fresh payload"
    );
    assert_eq!(
        zip_fs
            .read_bytes(&VfsUri::zip(&batch_zip, "replace.txt"))
            .unwrap(),
        b"v2 updated"
    );
    assert!(!zip_fs.exists(&VfsUri::zip(&batch_zip, "old_name.txt")).unwrap());
    assert!(!zip_fs.exists(&VfsUri::zip(&batch_zip, "drop_dir/obsolete.txt")).unwrap());
}
