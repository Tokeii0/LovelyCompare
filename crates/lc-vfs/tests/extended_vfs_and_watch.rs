use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use chrono::{TimeZone, Utc};
use lc_vfs::{
    ComparisonMode, DeletePolicy, FtpCredentials, FtpFs, GitChangeCategory, S3Fs, ScanOptions,
    VfsProvider, VfsRouter, VfsScheme, VfsUri, WatchConfig, WebDavAuth, WebDavFs,
    compare_folders_with_router, compare_git_range, sign_aws_v4, start_folder_watch,
};
use sevenz_rust2::{ArchiveEntry, ArchiveWriter};
use tempfile::TempDir;

// ---------------------------------------------------------------------------
// 1. Pure-Rust 7z ArchiveFS
// ---------------------------------------------------------------------------

#[test]
fn seven_z_archive_browse_stat_read_and_cross_scheme_compare() {
    let tmp = TempDir::new().unwrap();
    let archive_path = tmp.path().join("release.7z");

    {
        let mut writer = ArchiveWriter::create(&archive_path).unwrap();
        let entry1 = ArchiveEntry::new_file("README.md");
        writer
            .push_archive_entry(entry1, Some(Cursor::new(b"# LovelyCompare 7z\n")))
            .unwrap();

        let entry2 = ArchiveEntry::new_file("src/main.rs");
        writer
            .push_archive_entry(entry2, Some(Cursor::new(b"fn main() { println!(\"7z\"); }\n")))
            .unwrap();

        let entry3 = ArchiveEntry::new_file("src/lib.rs");
        writer
            .push_archive_entry(entry3, Some(Cursor::new(b"pub const V: u32 = 1;\n")))
            .unwrap();

        writer.finish().unwrap();
    }

    let router = VfsRouter::new();
    let root_uri = VfsUri::seven_z(&archive_path, "");
    assert_eq!(root_uri.scheme(), VfsScheme::SevenZ);

    let root_entries = router.list_dir(&root_uri).unwrap();
    let names: Vec<&str> = root_entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["src", "README.md"]);
    assert!(root_entries[0].metadata.is_dir());
    assert!(root_entries[1].metadata.is_file());

    let src_entries = router.list_dir(&VfsUri::seven_z(&archive_path, "src")).unwrap();
    let src_names: Vec<&str> = src_entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(src_names, vec!["lib.rs", "main.rs"]);

    let main_uri = VfsUri::seven_z(&archive_path, "src/main.rs");
    let st = router.stat(&main_uri).unwrap();
    assert!(st.is_file());
    assert!(st.readonly);
    assert_eq!(st.size, b"fn main() { println!(\"7z\"); }\n".len() as u64);

    let content = router.read_bytes(&main_uri).unwrap();
    assert_eq!(content, b"fn main() { println!(\"7z\"); }\n");

    // Read-only mutation guard & missing file handling
    assert!(router.write_bytes(&main_uri, b"x").is_err());
    assert!(router.stat(&VfsUri::seven_z(&archive_path, "nope.txt")).is_err());

    // Cross-scheme comparison: 7z:// archive vs local directory
    let local_dir = tmp.path().join("local");
    fs::create_dir_all(local_dir.join("src")).unwrap();
    fs::write(local_dir.join("README.md"), b"# LovelyCompare 7z\n").unwrap();
    fs::write(
        local_dir.join("src/main.rs"),
        b"fn main() { println!(\"modified\"); }\n",
    )
    .unwrap();
    fs::write(local_dir.join("src/lib.rs"), b"pub const V: u32 = 1;\n").unwrap();

    let cancel = Arc::new(AtomicBool::new(false));
    let opts = ScanOptions::default().with_mode(ComparisonMode::BinaryBlake3);
    let cmp = compare_folders_with_router(
        &root_uri,
        &VfsUri::from_local_path(&local_dir),
        &router,
        &opts,
        |_| {},
        &cancel,
    )
    .unwrap();
    assert_eq!(cmp.counts.same, 2);
    assert_eq!(cmp.counts.different, 1);
}

// ---------------------------------------------------------------------------
// 2. Pure-Rust WebDAV (PROPFIND / GET / PUT / MKCOL / DELETE / MOVE)
// ---------------------------------------------------------------------------

struct MockHttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn read_mock_http_request(stream: &mut TcpStream) -> Option<MockHttpRequest> {
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).ok()? == 0 {
        return None;
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();

    let mut headers = BTreeMap::new();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if kl == "content-length" {
                content_length = val.parse().unwrap_or(0);
            }
            headers.insert(kl, val);
        }
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).ok()?;
    }
    Some(MockHttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) {
    let has_content_length = headers
        .iter()
        .any(|&(k, _)| k.eq_ignore_ascii_case("content-length"));
    let mut head = format!("HTTP/1.1 {status}\r\nConnection: close\r\n");
    if !has_content_length {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    for &(k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

#[test]
fn webdav_mock_server_propfind_get_put_mkcol_delete_move() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    // State: dirs + files map
    let dirs = Arc::new(Mutex::new(vec!["/".to_string(), "/docs".to_string()]));
    let files = Arc::new(Mutex::new({
        let mut m = BTreeMap::new();
        m.insert("/docs/hello.txt".to_string(), b"hello webdav".to_vec());
        m
    }));
    let saw_auth = Arc::new(Mutex::new(Vec::<String>::new()));

    let dirs_s = Arc::clone(&dirs);
    let files_s = Arc::clone(&files);
    let auth_s = Arc::clone(&saw_auth);

    listener.set_nonblocking(true).unwrap();
    let handle = thread::spawn(move || {
        while !stop_srv.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                    let Some(req) = read_mock_http_request(&mut stream) else {
                        continue;
                    };
                    if let Some(auth) = req.headers.get("authorization") {
                        auth_s.lock().unwrap().push(auth.clone());
                    }
                    let clean_path = {
                        let p = req.path.trim_end_matches('/');
                        if p.is_empty() { "/".to_string() } else { p.to_string() }
                    };

                    match req.method.as_str() {
                        "PROPFIND" => {
                            let depth = req
                                .headers
                                .get("depth")
                                .map(String::as_str)
                                .unwrap_or("0");
                            let d_guard = dirs_s.lock().unwrap();
                            let f_guard = files_s.lock().unwrap();

                            if let Some(data) = f_guard.get(&clean_path) {
                                let xml = format!(
                                    r#"<?xml version="1.0" encoding="utf-8"?>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>{clean_path}</d:href>
    <d:propstat>
      <d:prop>
        <d:resourcetype/>
        <d:getcontentlength>{}</d:getcontentlength>
        <d:getlastmodified>Tue, 29 Dec 2026 06:00:00 GMT</d:getlastmodified>
      </d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
  </d:response>
</d:multistatus>"#,
                                    data.len()
                                );
                                write_http_response(
                                    &mut stream,
                                    "207 Multi-Status",
                                    &[("Content-Type", "application/xml")],
                                    xml.as_bytes(),
                                );
                            } else if d_guard.contains(&clean_path) {
                                let mut responses = format!(
                                    r#"  <d:response>
    <d:href>{clean_path}/</d:href>
    <d:propstat>
      <d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
  </d:response>"#
                                );
                                if depth == "1" {
                                    let prefix = if clean_path == "/" {
                                        "/".to_string()
                                    } else {
                                        format!("{clean_path}/")
                                    };
                                    for d in d_guard.iter() {
                                        if d != &clean_path
                                            && let Some(rem) = d.strip_prefix(&prefix)
                                            && !rem.contains('/')
                                        {
                                            responses.push_str(&format!(
                                                r#"  <d:response>
    <d:href>{d}/</d:href>
    <d:propstat>
      <d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
  </d:response>"#
                                            ));
                                        }
                                    }
                                    for (fp, data) in f_guard.iter() {
                                        if let Some(rem) = fp.strip_prefix(&prefix)
                                            && !rem.contains('/')
                                        {
                                            responses.push_str(&format!(
                                                r#"  <d:response>
    <d:href>{fp}</d:href>
    <d:propstat>
      <d:prop>
        <d:resourcetype/>
        <d:getcontentlength>{}</d:getcontentlength>
      </d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
  </d:response>"#,
                                                data.len()
                                            ));
                                        }
                                    }
                                }
                                let xml = format!(
                                    r#"<?xml version="1.0" encoding="utf-8"?>
<d:multistatus xmlns:d="DAV:">
{responses}
</d:multistatus>"#
                                );
                                write_http_response(
                                    &mut stream,
                                    "207 Multi-Status",
                                    &[("Content-Type", "application/xml")],
                                    xml.as_bytes(),
                                );
                            } else {
                                write_http_response(&mut stream, "404 Not Found", &[], b"not found");
                            }
                        }
                        "GET" => {
                            let f_guard = files_s.lock().unwrap();
                            if let Some(data) = f_guard.get(&clean_path) {
                                write_http_response(&mut stream, "200 OK", &[], data);
                            } else {
                                write_http_response(&mut stream, "404 Not Found", &[], b"");
                            }
                        }
                        "PUT" => {
                            files_s.lock().unwrap().insert(clean_path, req.body);
                            write_http_response(&mut stream, "201 Created", &[], b"");
                        }
                        "MKCOL" => {
                            let mut d_guard = dirs_s.lock().unwrap();
                            if d_guard.contains(&clean_path) {
                                write_http_response(&mut stream, "405 Method Not Allowed", &[], b"");
                            } else {
                                d_guard.push(clean_path);
                                write_http_response(&mut stream, "201 Created", &[], b"");
                            }
                        }
                        "MOVE" => {
                            let dest = req
                                .headers
                                .get("destination")
                                .cloned()
                                .unwrap_or_default();
                            let dest_path = dest
                                .split_once("://")
                                .and_then(|(_, r)| r.find('/').map(|i| &r[i..]))
                                .unwrap_or(&dest)
                                .trim_end_matches('/')
                                .to_string();
                            let mut f_guard = files_s.lock().unwrap();
                            if let Some(data) = f_guard.remove(&clean_path) {
                                f_guard.insert(dest_path, data);
                                write_http_response(&mut stream, "201 Created", &[], b"");
                            } else {
                                write_http_response(&mut stream, "404 Not Found", &[], b"");
                            }
                        }
                        "DELETE" => {
                            let removed_f = files_s.lock().unwrap().remove(&clean_path).is_some();
                            let mut d_guard = dirs_s.lock().unwrap();
                            let before = d_guard.len();
                            d_guard.retain(|d| d != &clean_path);
                            if removed_f || d_guard.len() < before {
                                write_http_response(&mut stream, "204 No Content", &[], b"");
                            } else {
                                write_http_response(&mut stream, "404 Not Found", &[], b"");
                            }
                        }
                        _ => write_http_response(&mut stream, "405 Method Not Allowed", &[], b""),
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let dav = WebDavFs::new().with_auth(WebDavAuth::new("alice", "s3cr3t"));
    let router = VfsRouter::new().with_webdav(Arc::new(dav));

    let docs_uri = VfsUri::parse(&format!("webdav://alice@127.0.0.1:{port}/docs")).unwrap();
    let entries = router.list_dir(&docs_uri).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "hello.txt");
    assert_eq!(entries[0].metadata.size, 12);

    // GET
    let hello_uri = docs_uri.join("hello.txt");
    assert_eq!(router.read_bytes(&hello_uri).unwrap(), b"hello webdav");

    // STAT
    let st = router.stat(&hello_uri).unwrap();
    assert!(st.is_file());
    assert!(st.modified.is_some());

    // MKCOL + PUT + MOVE + DELETE
    let sub_uri = docs_uri.join("nested");
    router.create_dir_all(&sub_uri).unwrap();
    let draft_uri = sub_uri.join("draft.txt");
    router.write_bytes(&draft_uri, b"draft payload").unwrap();
    assert_eq!(router.read_bytes(&draft_uri).unwrap(), b"draft payload");

    let final_uri = sub_uri.join("final.txt");
    router.rename(&draft_uri, &final_uri).unwrap();
    assert_eq!(router.read_bytes(&final_uri).unwrap(), b"draft payload");
    assert!(router.stat(&draft_uri).is_err());

    router.delete(&final_uri, DeletePolicy::Permanent).unwrap();
    assert!(router.stat(&final_uri).is_err());

    // Confirm Basic auth header was sent
    assert!(
        saw_auth
            .lock()
            .unwrap()
            .iter()
            .all(|h| h.starts_with("Basic "))
    );

    stop.store(true, Ordering::Release);
    let _ = handle.join();
}

// ---------------------------------------------------------------------------
// 3. Pure-Rust S3 / OSS / MinIO with AWS Signature Version 4
// ---------------------------------------------------------------------------

#[test]
fn s3_sigv4_signature_and_mock_server_operations() {
    // Verify deterministic SigV4 signing vector structure
    let fixed_time = Utc.with_ymd_and_hms(2026, 12, 29, 6, 0, 0).unwrap();
    let sig = sign_aws_v4(
        "GET",
        "127.0.0.1:9000",
        "/demo-bucket",
        &[("list-type", "2"), ("delimiter", "/")],
        &[],
        b"",
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        None,
        "us-east-1",
        fixed_time,
    )
    .unwrap();
    assert_eq!(sig.amz_date, "20261229T060000Z");
    assert_eq!(
        sig.content_sha256,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert!(sig
        .authorization
        .starts_with("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261229/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let objects = Arc::new(Mutex::new({
        let mut m = BTreeMap::new();
        m.insert("alpha.txt".to_string(), b"s3 alpha content".to_vec());
        m.insert("sub/beta.json".to_string(), b"{\"ok\":true}".to_vec());
        m
    }));
    let saw_sigv4 = Arc::new(Mutex::new(0usize));

    let objs_s = Arc::clone(&objects);
    let sig_s = Arc::clone(&saw_sigv4);
    listener.set_nonblocking(true).unwrap();

    let handle = thread::spawn(move || {
        while !stop_srv.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                    let Some(req) = read_mock_http_request(&mut stream) else {
                        continue;
                    };
                    if req
                        .headers
                        .get("authorization")
                        .is_some_and(|a| a.starts_with("AWS4-HMAC-SHA256 "))
                        && req.headers.contains_key("x-amz-date")
                        && req.headers.contains_key("x-amz-content-sha256")
                    {
                        *sig_s.lock().unwrap() += 1;
                    }

                    let (path_only, query) = req
                        .path
                        .split_once('?')
                        .unwrap_or((req.path.as_str(), ""));
                    let stripped = path_only.trim_start_matches('/');
                    let (_bucket, key) = stripped.split_once('/').unwrap_or((stripped, ""));

                    match req.method.as_str() {
                        "GET" if query.contains("list-type=2") => {
                            let prefix = query
                                .split('&')
                                .find_map(|p| p.strip_prefix("prefix="))
                                .unwrap_or("")
                                .replace("%2F", "/");
                            let guard = objs_s.lock().unwrap();
                            let mut contents_xml = String::new();
                            let mut prefixes = std::collections::BTreeSet::new();
                            for (k, v) in guard.iter() {
                                if let Some(rem) = k.strip_prefix(&prefix) {
                                    if let Some((dir, _)) = rem.split_once('/') {
                                        prefixes.insert(format!("{prefix}{dir}/"));
                                    } else {
                                        contents_xml.push_str(&format!(
                                            "<Contents><Key>{k}</Key><Size>{}</Size><LastModified>2026-12-29T06:00:00Z</LastModified></Contents>",
                                            v.len()
                                        ));
                                    }
                                }
                            }
                            let mut cp_xml = String::new();
                            for p in prefixes {
                                cp_xml.push_str(&format!(
                                    "<CommonPrefixes><Prefix>{p}</Prefix></CommonPrefixes>"
                                ));
                            }
                            let xml = format!(
                                r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>demo-bucket</Name>
  <IsTruncated>false</IsTruncated>
  {contents_xml}
  {cp_xml}
</ListBucketResult>"#
                            );
                            write_http_response(
                                &mut stream,
                                "200 OK",
                                &[("Content-Type", "application/xml")],
                                xml.as_bytes(),
                            );
                        }
                        "HEAD" => {
                            let guard = objs_s.lock().unwrap();
                            if let Some(v) = guard.get(key) {
                                let len = v.len().to_string();
                                write_http_response(
                                    &mut stream,
                                    "200 OK",
                                    &[
                                        ("Content-Length", &len),
                                        ("Last-Modified", "Tue, 29 Dec 2026 06:00:00 GMT"),
                                    ],
                                    b"",
                                );
                            } else {
                                write_http_response(&mut stream, "404 Not Found", &[], b"");
                            }
                        }
                        "GET" => {
                            let guard = objs_s.lock().unwrap();
                            if let Some(v) = guard.get(key) {
                                write_http_response(&mut stream, "200 OK", &[], v);
                            } else {
                                write_http_response(&mut stream, "404 Not Found", &[], b"");
                            }
                        }
                        "PUT" => {
                            let mut guard = objs_s.lock().unwrap();
                            if let Some(src) = req.headers.get("x-amz-copy-source") {
                                let src_key = src
                                    .trim_start_matches('/')
                                    .split_once('/')
                                    .map(|(_, k)| k)
                                    .unwrap_or("");
                                if let Some(data) = guard.get(src_key).cloned() {
                                    guard.insert(key.to_string(), data);
                                    write_http_response(&mut stream, "200 OK", &[], b"<CopyObjectResult/>");
                                } else {
                                    write_http_response(&mut stream, "404 Not Found", &[], b"");
                                }
                            } else {
                                guard.insert(key.to_string(), req.body);
                                write_http_response(&mut stream, "200 OK", &[], b"");
                            }
                        }
                        "DELETE" => {
                            objs_s.lock().unwrap().remove(key);
                            write_http_response(&mut stream, "204 No Content", &[], b"");
                        }
                        _ => write_http_response(&mut stream, "405 Method Not Allowed", &[], b""),
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let endpoint = format!("http://127.0.0.1:{port}");
    let s3 = S3Fs::new()
        .with_credentials("AKIA_TEST_KEY", "SECRET_TEST_KEY")
        .with_region("us-east-1");
    let router = VfsRouter::new().with_s3(Arc::new(s3));

    // Endpoint supplied via URI `?endpoint=...` query param
    let bucket_uri =
        VfsUri::parse(&format!("s3://demo-bucket?endpoint={endpoint}")).unwrap();
    let root_entries = router.list_dir(&bucket_uri).unwrap();
    let names: Vec<&str> = root_entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["sub", "alpha.txt"]);
    assert!(root_entries[0].metadata.is_dir());
    assert!(root_entries[1].metadata.is_file());

    let alpha_uri = bucket_uri.join("alpha.txt");
    assert_eq!(router.read_bytes(&alpha_uri).unwrap(), b"s3 alpha content");
    assert_eq!(router.stat(&alpha_uri).unwrap().size, 16);

    // Regression: self-rename to identical (bucket, key, endpoint) must be a safe no-op
    router.rename(&alpha_uri, &alpha_uri).unwrap();
    assert_eq!(router.read_bytes(&alpha_uri).unwrap(), b"s3 alpha content");

    // Virtual prefix stat resolves as directory
    let sub_uri = bucket_uri.join("sub");
    assert!(router.stat(&sub_uri).unwrap().is_dir());

    // PUT + RENAME (CopyObject + DeleteObject) + DELETE
    let gamma_uri = bucket_uri.join("gamma.bin");
    router.write_bytes(&gamma_uri, b"0123456789").unwrap();
    assert_eq!(router.read_bytes(&gamma_uri).unwrap(), b"0123456789");

    let moved_uri = bucket_uri.join("gamma-moved.bin");
    router.rename(&gamma_uri, &moved_uri).unwrap();
    assert_eq!(router.read_bytes(&moved_uri).unwrap(), b"0123456789");
    assert!(router.stat(&gamma_uri).is_err());

    router.delete(&moved_uri, DeletePolicy::Permanent).unwrap();
    assert!(router.stat(&moved_uri).is_err());

    assert!(*saw_sigv4.lock().unwrap() >= 8);

    stop.store(true, Ordering::Release);
    let _ = handle.join();
}

// ---------------------------------------------------------------------------
// 4. Pure-Rust FTP / FTPS (`suppaftp`)
// ---------------------------------------------------------------------------

#[test]
fn ftp_mock_server_list_stat_read_write_mkdir_delete_rename() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let files = Arc::new(Mutex::new({
        let mut m = BTreeMap::new();
        m.insert("/hello.txt".to_string(), b"hello ftp world".to_vec());
        m
    }));
    let dirs = Arc::new(Mutex::new(vec!["/".to_string(), "/pub".to_string()]));

    let files_s = Arc::clone(&files);
    let dirs_s = Arc::clone(&dirs);
    listener.set_nonblocking(true).unwrap();

    let handle = thread::spawn(move || {
        while !stop_srv.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut ctrl, _)) => {
                    let _ = ctrl.set_nonblocking(false);
                    let _ = ctrl.set_read_timeout(Some(Duration::from_secs(3)));
                    let _ = ctrl.write_all(b"220 LovelyCompare Mock FTP Ready\r\n");

                    let mut reader = BufReader::new(ctrl.try_clone().unwrap());
                    let mut pasv_listener: Option<TcpListener> = None;
                    let mut rnfr_path: Option<String> = None;

                    loop {
                        let mut line = String::new();
                        match reader.read_line(&mut line) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                        let trimmed = line.trim();
                        let (cmd, arg) = match trimmed.split_once(' ') {
                            Some((c, a)) => (c.to_ascii_uppercase(), a.trim().to_string()),
                            None => (trimmed.to_ascii_uppercase(), String::new()),
                        };

                        match cmd.as_str() {
                            "USER" => {
                                let _ = ctrl.write_all(b"331 Password required\r\n");
                            }
                            "PASS" => {
                                let _ = ctrl.write_all(b"230 Logged in\r\n");
                            }
                            "TYPE" => {
                                let _ = ctrl.write_all(b"200 Type set to I\r\n");
                            }
                            "PASV" => {
                                let dl = TcpListener::bind("127.0.0.1:0").unwrap();
                                let p = dl.local_addr().unwrap().port();
                                let p1 = p / 256;
                                let p2 = p % 256;
                                pasv_listener = Some(dl);
                                let msg = format!(
                                    "227 Entering Passive Mode (127,0,0,1,{p1},{p2})\r\n"
                                );
                                let _ = ctrl.write_all(msg.as_bytes());
                                let _ = ctrl.flush();
                            }
                            "EPSV" => {
                                let dl = TcpListener::bind("127.0.0.1:0").unwrap();
                                let p = dl.local_addr().unwrap().port();
                                pasv_listener = Some(dl);
                                let msg = format!("229 Entering Extended Passive Mode (|||{p}|)\r\n");
                                let _ = ctrl.write_all(msg.as_bytes());
                                let _ = ctrl.flush();
                            }
                            "LIST" => {
                                let _ = ctrl.write_all(b"150 Opening ASCII data connection\r\n");
                                let _ = ctrl.flush();
                                if let Some(dl) = pasv_listener.take()
                                    && let Ok((mut data_sock, _)) = dl.accept()
                                {
                                    let f_guard = files_s.lock().unwrap();
                                    let d_guard = dirs_s.lock().unwrap();
                                    let mut listing = String::new();
                                    for d in d_guard.iter() {
                                        if d != "/" {
                                            let name = d.trim_start_matches('/');
                                            listing.push_str(&format!(
                                                "drwxr-xr-x 2 ftp ftp 0 Dec 29 06:00 {name}\r\n"
                                            ));
                                        }
                                    }
                                    for (fp, data) in f_guard.iter() {
                                        let name = fp.trim_start_matches('/');
                                        listing.push_str(&format!(
                                            "-rw-r--r-- 1 ftp ftp {} Dec 29 06:00 {name}\r\n",
                                            data.len()
                                        ));
                                    }
                                    let _ = data_sock.write_all(listing.as_bytes());
                                    let _ = data_sock.shutdown(std::net::Shutdown::Both);
                                }
                                let _ = ctrl.write_all(b"226 Transfer complete\r\n");
                                let _ = ctrl.flush();
                            }
                            "SIZE" => {
                                let guard = files_s.lock().unwrap();
                                if let Some(data) = guard.get(&arg) {
                                    let msg = format!("213 {}\r\n", data.len());
                                    let _ = ctrl.write_all(msg.as_bytes());
                                } else {
                                    let _ = ctrl.write_all(b"550 Not found\r\n");
                                }
                            }
                            "MDTM" => {
                                if files_s.lock().unwrap().contains_key(&arg) {
                                    let _ = ctrl.write_all(b"213 20261229060000\r\n");
                                } else {
                                    let _ = ctrl.write_all(b"550 Not found\r\n");
                                }
                            }
                            "CWD" => {
                                if dirs_s.lock().unwrap().contains(&arg) {
                                    let _ = ctrl.write_all(b"250 CWD successful\r\n");
                                } else {
                                    let _ = ctrl.write_all(b"550 Not a directory\r\n");
                                }
                            }
                            "RETR" => {
                                let maybe = files_s.lock().unwrap().get(&arg).cloned();
                                if let Some(data) = maybe {
                                    let _ = ctrl.write_all(b"150 Opening BINARY data connection\r\n");
                                    if let Some(dl) = pasv_listener.take()
                                        && let Ok((mut data_sock, _)) = dl.accept()
                                    {
                                        let _ = data_sock.write_all(&data);
                                    }
                                    let _ = ctrl.write_all(b"226 Transfer complete\r\n");
                                } else {
                                    let _ = ctrl.write_all(b"550 Not found\r\n");
                                }
                            }
                            "STOR" => {
                                let _ = ctrl.write_all(b"150 Ok to send data\r\n");
                                let mut buf = Vec::new();
                                if let Some(dl) = pasv_listener.take()
                                    && let Ok((mut data_sock, _)) = dl.accept()
                                {
                                    let _ = data_sock.read_to_end(&mut buf);
                                }
                                files_s.lock().unwrap().insert(arg, buf);
                                let _ = ctrl.write_all(b"226 Transfer complete\r\n");
                            }
                            "MKD" => {
                                let mut d_guard = dirs_s.lock().unwrap();
                                if !d_guard.contains(&arg) {
                                    d_guard.push(arg.clone());
                                }
                                let _ = ctrl.write_all(b"257 Directory created\r\n");
                            }
                            "RNFR" => {
                                rnfr_path = Some(arg);
                                let _ = ctrl.write_all(b"350 Ready for RNTO\r\n");
                            }
                            "RNTO" => {
                                let moved = if let Some(from) = rnfr_path.take() {
                                    let mut guard = files_s.lock().unwrap();
                                    if let Some(data) = guard.remove(&from) {
                                        guard.insert(arg, data);
                                        true
                                    } else {
                                        false
                                    }
                                } else {
                                    false
                                };
                                if moved {
                                    let _ = ctrl.write_all(b"250 Rename successful\r\n");
                                } else {
                                    let _ = ctrl.write_all(b"550 Rename failed\r\n");
                                }
                            }
                            "DELE" => {
                                if files_s.lock().unwrap().remove(&arg).is_some() {
                                    let _ = ctrl.write_all(b"250 Deleted\r\n");
                                } else {
                                    let _ = ctrl.write_all(b"550 Not found\r\n");
                                }
                            }
                            "RMD" => {
                                let mut d_guard = dirs_s.lock().unwrap();
                                let before = d_guard.len();
                                d_guard.retain(|d| d != &arg);
                                if d_guard.len() < before {
                                    let _ = ctrl.write_all(b"250 Removed directory\r\n");
                                } else {
                                    let _ = ctrl.write_all(b"550 Not found\r\n");
                                }
                            }
                            "QUIT" => {
                                let _ = ctrl.write_all(b"221 Goodbye\r\n");
                                break;
                            }
                            _ => {
                                let _ = ctrl.write_all(b"502 Not implemented\r\n");
                            }
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let ftp = FtpFs::new().with_credentials(FtpCredentials::new("tester", "pass123"));
    let router = VfsRouter::new().with_ftp(Arc::new(ftp));

    let root_uri = VfsUri::parse(&format!("ftp://tester@127.0.0.1:{port}/")).unwrap();
    let entries = router.list_dir(&root_uri).unwrap();
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["pub", "hello.txt"]);

    let hello_uri = root_uri.join("hello.txt");
    assert_eq!(router.read_bytes(&hello_uri).unwrap(), b"hello ftp world");
    let st = router.stat(&hello_uri).unwrap();
    assert!(st.is_file());
    assert_eq!(st.size, 15);
    assert!(st.modified.is_some());

    // Directory stat
    assert!(router.stat(&root_uri.join("pub")).unwrap().is_dir());

    // MKDIR + PUT + RENAME + DELETE
    let uploads = root_uri.join("uploads");
    router.create_dir_all(&uploads).unwrap();
    let put_uri = root_uri.join("note.txt");
    router.write_bytes(&put_uri, b"uploaded via ftp").unwrap();
    assert_eq!(router.read_bytes(&put_uri).unwrap(), b"uploaded via ftp");

    let renamed = root_uri.join("note2.txt");
    router.rename(&put_uri, &renamed).unwrap();
    assert_eq!(router.read_bytes(&renamed).unwrap(), b"uploaded via ftp");

    router.delete(&renamed, DeletePolicy::Permanent).unwrap();
    assert!(router.stat(&renamed).is_err());

    stop.store(true, Ordering::Release);
    let _ = handle.join();
}

// ---------------------------------------------------------------------------
// 5. Real-Time Watch Mode (`notify` + debounce + stop handle)
// ---------------------------------------------------------------------------

#[test]
fn realtime_folder_watch_triggers_debounced_rediff_and_stops_cleanly() {
    let tmp = TempDir::new().unwrap();
    let left = tmp.path().join("left");
    let right = tmp.path().join("right");
    fs::create_dir_all(&left).unwrap();
    fs::create_dir_all(&right).unwrap();
    fs::write(left.join("app.txt"), b"v1").unwrap();
    fs::write(right.join("app.txt"), b"v1").unwrap();

    let cfg = WatchConfig {
        debounce: Duration::from_millis(80),
        scan_options: ScanOptions::default().with_mode(ComparisonMode::BinaryBlake3),
        recursive: true,
    };
    let handle = start_folder_watch(left.clone(), right.clone(), cfg).unwrap();
    assert!(handle.is_running());

    // Give the OS watcher a brief moment to register handles before mutating files.
    thread::sleep(Duration::from_millis(80));
    fs::write(right.join("app.txt"), b"v2-changed").unwrap();
    fs::write(right.join("added.txt"), b"new file").unwrap();

    let event = handle
        .receiver()
        .recv_timeout(Duration::from_secs(5))
        .expect("expected debounced WatchEvent after file modification");
    assert!(!event.changed_paths.is_empty());
    assert!(
        event.diff_tree.counts.total_differences() >= 1,
        "expected detected diffs in watch snapshot, got {:?}",
        event.diff_tree.counts
    );

    handle.stop();
    assert!(!handle.is_running());
    drop(handle);
}

// ---------------------------------------------------------------------------
// 6. Git PR / Multi-Commit Range Semantic Review
// ---------------------------------------------------------------------------

fn run_git(repo: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(repo)
        .args(args)
        .env("GIT_AUTHOR_NAME", "LovelyCompare Tester")
        .env("GIT_AUTHOR_EMAIL", "tester@lovelycompare.local")
        .env("GIT_COMMITTER_NAME", "LovelyCompare Tester")
        .env("GIT_COMMITTER_EMAIL", "tester@lovelycompare.local")
        .status()
        .expect("git executable should be available in test environment");
    assert!(status.success(), "git {:?} failed", args);
}

#[test]
fn git_commit_range_review_classifies_all_five_semantic_categories() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path();

    run_git(repo, &["init", "-b", "main"]);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/engine.rs"), "pub fn add(a: i32, b: i32) -> i32 { a + b }\n").unwrap();
    fs::write(repo.join("src/style.rs"), "pub fn fmt_me(x: i32) -> i32 {\n    x * 2\n}\n").unwrap();
    fs::write(repo.join("src/legacy.rs"), "pub fn old_helper() {}\n").unwrap();
    fs::write(
        repo.join("src/old_util.rs"),
        "pub fn moved_helper(v: &str) -> usize { v.len() }\n",
    )
    .unwrap();
    fs::write(repo.join("src/unchanged.rs"), "pub const KEEP: bool = true;\n").unwrap();
    // >8 KiB UTF-8 file where a 3-byte CJK character straddles the 8192-byte sample boundary
    let mut cjk_base = "a".repeat(8191);
    cjk_base.push_str("中文测试\n");
    fs::write(repo.join("src/utf8_boundary.txt"), &cjk_base).unwrap();

    run_git(repo, &["add", "."]);
    run_git(repo, &["commit", "-m", "chore: initial baseline"]);
    run_git(repo, &["tag", "v1"]);

    // Commit 1 after v1: formatting-only + moved file + formatting-only change on >8 KiB UTF-8 boundary file
    fs::write(
        repo.join("src/style.rs"),
        "pub fn fmt_me( x: i32 ) -> i32 {   x * 2   }\n\n",
    )
    .unwrap();
    let mut cjk_head = "a".repeat(8191);
    cjk_head.push_str("  中文测试  \n\n");
    fs::write(repo.join("src/utf8_boundary.txt"), &cjk_head).unwrap();
    fs::create_dir_all(repo.join("src/utils")).unwrap();
    fs::rename(repo.join("src/old_util.rs"), repo.join("src/utils/util.rs")).unwrap();
    run_git(repo, &["add", "-A"]);
    run_git(repo, &["commit", "-m", "refactor: format style and move util"]);

    // Commit 2 after v1: logic modified + added + removed
    fs::write(
        repo.join("src/engine.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a.saturating_add(b) }\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/new_feature.rs"),
        "pub fn feature() -> &'static str { \"ultimate\" }\n",
    )
    .unwrap();
    fs::remove_file(repo.join("src/legacy.rs")).unwrap();
    run_git(repo, &["add", "-A"]);
    run_git(repo, &["commit", "-m", "feat: saturating add and cleanup legacy"]);

    let review = compare_git_range(repo, "v1", "HEAD").unwrap();
    assert_eq!(review.commits.len(), 2);
    assert_eq!(review.counts.total_files, 6);
    assert_eq!(review.counts.added, 1);
    assert_eq!(review.counts.removed, 1);
    assert_eq!(review.counts.formatting_only, 2);
    assert_eq!(review.counts.moved, 1);
    assert_eq!(review.counts.logic_modified, 1);

    let by_path: BTreeMap<&str, _> = review
        .files
        .iter()
        .map(|f| (f.path.as_str(), f))
        .collect();

    assert_eq!(by_path["src/new_feature.rs"].category, GitChangeCategory::Added);
    assert_eq!(by_path["src/legacy.rs"].category, GitChangeCategory::Removed);
    assert_eq!(
        by_path["src/style.rs"].category,
        GitChangeCategory::FormattingOnly
    );
    assert!(!by_path["src/utf8_boundary.txt"].is_binary);
    assert_eq!(
        by_path["src/utf8_boundary.txt"].category,
        GitChangeCategory::FormattingOnly
    );
    assert_eq!(
        by_path["src/utils/util.rs"].category,
        GitChangeCategory::Moved
    );
    assert_eq!(
        by_path["src/utils/util.rs"].previous_path.as_deref(),
        Some("src/old_util.rs")
    );
    assert_eq!(
        by_path["src/engine.rs"].category,
        GitChangeCategory::LogicModified
    );
    assert!(!by_path.contains_key("src/unchanged.rs"));
}
