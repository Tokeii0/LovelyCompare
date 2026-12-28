use std::fs::{self, File};
use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{TimeZone, Utc};
use flate2::Compression;
use flate2::write::GzEncoder;
use lc_core::{SftpAuthKind, SftpProfile, VfsScheme, VfsUri};
use lc_vfs::{
    ComparisonMode, DeletePolicy, GIT_REV_INDEX, GIT_REV_WORKTREE, GitFs, HostKeyPolicy, LocalFs,
    ScanOptions, SftpAuth, SftpFs, SshConfig, SystemTrashDeleter, TarFs, TrashDeleter, VfsError,
    VfsProvider, VfsRouter, ZipFs, compare_folders_with_router, normalize_remote_path,
};
use tempfile::tempdir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

/// Test deleter hook that records trashed paths and removes them inside tempdir
/// without polluting the host OS Recycle Bin.
#[derive(Default)]
struct RecordingTrashDeleter {
    trashed: Mutex<Vec<PathBuf>>,
}

impl RecordingTrashDeleter {
    fn paths(&self) -> Vec<PathBuf> {
        self.trashed.lock().unwrap().clone()
    }
}

impl TrashDeleter for RecordingTrashDeleter {
    fn move_to_trash(&self, path: &Path) -> lc_vfs::VfsResult<()> {
        self.trashed.lock().unwrap().push(path.to_path_buf());
        if path.is_dir() {
            fs::remove_dir_all(path).map_err(|e| VfsError::Trash(e.to_string()))
        } else {
            fs::remove_file(path).map_err(|e| VfsError::Trash(e.to_string()))
        }
    }
}

#[test]
fn local_fs_crud_recycle_bin_and_mtime() {
    let dir = tempdir().unwrap();
    let recorder = Arc::new(RecordingTrashDeleter::default());
    let local = LocalFs::with_trash_deleter(recorder.clone());

    assert_eq!(local.scheme(), VfsScheme::File);
    let caps = local.capabilities();
    assert!(caps.read && caps.write && caps.recycle_bin && caps.preserve_mtime);

    let sub_dir = VfsUri::from_local_path(dir.path().join("alpha/beta"));
    local.create_dir_all(&sub_dir).unwrap();
    assert!(local.stat(&sub_dir).unwrap().is_dir());

    let file_uri = sub_dir.join("notes.txt");
    local.write_bytes(&file_uri, b"hello lovelycompare").unwrap();
    assert_eq!(local.read_bytes(&file_uri).unwrap(), b"hello lovelycompare");

    // Set explicit modification time and confirm stat reflects it.
    let target_mtime = Utc.with_ymd_and_hms(2025, 6, 15, 12, 30, 0).unwrap();
    local.set_mtime(&file_uri, target_mtime).unwrap();
    let meta = local.stat(&file_uri).unwrap();
    assert!(meta.is_file());
    assert_eq!(meta.size, 19);
    assert_eq!(meta.modified.unwrap().timestamp(), target_mtime.timestamp());

    // Rename file
    let renamed_uri = sub_dir.join("renamed.txt");
    local.rename(&file_uri, &renamed_uri).unwrap();
    assert!(!local.exists(&file_uri).unwrap());
    assert!(local.exists(&renamed_uri).unwrap());

    // List directory
    let entries = local.list_dir(&sub_dir).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "renamed.txt");

    // Delete with RecycleBin policy goes through TrashDeleter hook.
    local.delete(&renamed_uri, DeletePolicy::RecycleBin).unwrap();
    assert!(!local.exists(&renamed_uri).unwrap());
    assert_eq!(recorder.paths().len(), 1);

    // Delete with Permanent policy bypasses TrashDeleter hook.
    let perm_uri = sub_dir.join("perm.txt");
    local.write_bytes(&perm_uri, b"bye").unwrap();
    local.delete(&perm_uri, DeletePolicy::Permanent).unwrap();
    assert!(!local.exists(&perm_uri).unwrap());
    assert_eq!(recorder.paths().len(), 1);

    // Exercise the real SystemTrashDeleter code path safely on a guaranteed-nonexistent path.
    let missing = dir.path().join("definitely_does_not_exist_987654.tmp");
    let sys_err = SystemTrashDeleter.move_to_trash(&missing);
    assert!(matches!(sys_err, Err(VfsError::Trash(_))));
}

#[test]
fn zip_fs_browse_modify_repack_roundtrip() {
    let dir = tempdir().unwrap();
    let zip_path = dir.path().join("bundle.zip");

    // Create initial ZIP with implicit intermediate directories (no explicit dir entries).
    {
        let file = File::create(&zip_path).unwrap();
        let mut writer = ZipWriter::new(file);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        writer.start_file("src/main.rs", opts).unwrap();
        writer.write_all(b"fn main() { println!(\"v1\"); }").unwrap();
        writer.start_file("src/nested/util.rs", opts).unwrap();
        writer.write_all(b"pub fn add(a: i32, b: i32) -> i32 { a + b }").unwrap();
        writer.start_file("README.md", opts).unwrap();
        writer.write_all(b"# Bundle").unwrap();
        writer.finish().unwrap();
    }

    let router = VfsRouter::new();
    let root = VfsUri::zip(&zip_path, "");

    // Transparent nested directory browsing
    let root_entries = router.list_dir(&root).unwrap();
    assert_eq!(root_entries.len(), 2);
    assert_eq!(root_entries[0].name, "src");
    assert!(root_entries[0].metadata.is_dir());
    assert_eq!(root_entries[1].name, "README.md");
    assert!(root_entries[1].metadata.is_file());

    let src_entries = router.list_dir(&root.join("src")).unwrap();
    assert_eq!(src_entries.len(), 2);
    assert_eq!(src_entries[0].name, "nested");
    assert!(src_entries[0].metadata.is_dir());
    assert_eq!(src_entries[1].name, "main.rs");

    assert_eq!(
        router.read_bytes(&root.join("src/nested/util.rs")).unwrap(),
        b"pub fn add(a: i32, b: i32) -> i32 { a + b }"
    );

    // Safe repack write-back: update existing file + add brand new file + add empty dir
    router
        .write_bytes(&root.join("src/main.rs"), b"fn main() { println!(\"v2\"); }")
        .unwrap();
    router
        .write_bytes(&root.join("docs/guide.md"), b"Guide content")
        .unwrap();
    router.create_dir_all(&root.join("empty_dir")).unwrap();

    assert_eq!(
        router.read_bytes(&root.join("src/main.rs")).unwrap(),
        b"fn main() { println!(\"v2\"); }"
    );
    assert_eq!(
        router.read_bytes(&root.join("docs/guide.md")).unwrap(),
        b"Guide content"
    );
    assert!(router.stat(&root.join("empty_dir")).unwrap().is_dir());

    // Rename subtree inside ZIP
    router
        .rename(&root.join("src/nested"), &root.join("src/helpers"))
        .unwrap();
    assert!(!router.exists(&root.join("src/nested/util.rs")).unwrap());
    assert_eq!(
        router.read_bytes(&root.join("src/helpers/util.rs")).unwrap(),
        b"pub fn add(a: i32, b: i32) -> i32 { a + b }"
    );

    // Delete file and directory subtree via repack
    router
        .delete(&root.join("README.md"), DeletePolicy::Permanent)
        .unwrap();
    assert!(!router.exists(&root.join("README.md")).unwrap());

    router
        .delete(&root.join("docs"), DeletePolicy::Permanent)
        .unwrap();
    assert!(!router.exists(&root.join("docs/guide.md")).unwrap());
    assert!(!router.exists(&root.join("docs")).unwrap());

    // Re-open with a fresh ZipFs instance to confirm persistence & archive validity
    let fresh_zip = ZipFs::new();
    let final_root = fresh_zip.list_dir(&root).unwrap();
    let names: Vec<&str> = final_root.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["empty_dir", "src"]);
}

#[test]
fn tar_and_tar_gz_browse_read_and_cross_scheme_compare() {
    let dir = tempdir().unwrap();
    let tar_gz_path = dir.path().join("release.tar.gz");
    let tar_path = dir.path().join("plain.tar");

    let build_tar = |writer: &mut dyn Write| {
        let mut builder = tar::Builder::new(writer);
        let mut add_file = |path: &str, data: &[u8]| {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_mtime(1_700_000_000);
            header.set_cksum();
            builder.append_data(&mut header, path, data).unwrap();
        };
        add_file("./app/config.toml", b"port = 8080\n");
        add_file("./app/sub/index.html", b"<h1>Hello</h1>");
        add_file("VERSION", b"1.2.3");
        builder.finish().unwrap();
    };

    // Write .tar.gz
    {
        let f = File::create(&tar_gz_path).unwrap();
        let mut gz = GzEncoder::new(f, Compression::default());
        build_tar(&mut gz);
        gz.finish().unwrap();
    }
    // Write plain .tar
    {
        let mut f = File::create(&tar_path).unwrap();
        build_tar(&mut f);
    }

    let router = VfsRouter::new();
    for archive in [&tar_gz_path, &tar_path] {
        let root = VfsUri::tar(archive, "");
        let root_entries = router.list_dir(&root).unwrap();
        let names: Vec<&str> = root_entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["app", "VERSION"]);

        let app_entries = router.list_dir(&root.join("app")).unwrap();
        let app_names: Vec<&str> = app_entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(app_names, vec!["sub", "config.toml"]);

        assert_eq!(
            router.read_bytes(&root.join("app/sub/index.html")).unwrap(),
            b"<h1>Hello</h1>"
        );
        let meta = router.stat(&root.join("VERSION")).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.size, 5);

        // Read-only enforcement
        assert!(matches!(
            router.write_bytes(&root.join("new.txt"), b"x"),
            Err(VfsError::ReadOnly(_))
        ));
    }

    // Cross-scheme compare: tar.gz vs matching local directory
    let local_dir = dir.path().join("extracted");
    fs::create_dir_all(local_dir.join("app/sub")).unwrap();
    fs::write(local_dir.join("app/config.toml"), b"port = 8080\n").unwrap();
    fs::write(local_dir.join("app/sub/index.html"), b"<h1>Changed</h1>").unwrap();
    fs::write(local_dir.join("VERSION"), b"1.2.3").unwrap();

    let opts = ScanOptions::default()
        .with_mode(ComparisonMode::BinaryBlake3)
        .with_gitignore(false);
    let cancel = Arc::new(AtomicBool::new(false));
    let cmp = compare_folders_with_router(
        &VfsUri::tar(&tar_gz_path, ""),
        &VfsUri::from_local_path(&local_dir),
        &router,
        &opts,
        |_| {},
        &cancel,
    )
    .unwrap();

    assert_eq!(cmp.counts.total_files, 3);
    assert_eq!(cmp.counts.same, 2);
    assert_eq!(cmp.counts.total_differences(), 1);
    let html_node = cmp.root.find_by_path("app/sub/index.html").unwrap();
    assert!(html_node.status.is_difference());
    assert_eq!(TarFs::new().scheme(), VfsScheme::Tar);
}

fn run_git(repo: &Path, args: &[&str]) {
    let output = Command::new("git")
        .args(args)
        .current_dir(repo)
        .env("GIT_AUTHOR_NAME", "Test User")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test User")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .expect("git executable must be available for GitFS integration tests");
    assert!(
        output.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn git_fs_branches_tags_commits_index_worktree_and_gitignore() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("sample_repo");
    fs::create_dir_all(&repo).unwrap();

    run_git(&repo, &["init", "-b", "main"]);
    run_git(&repo, &["config", "user.name", "Test User"]);
    run_git(&repo, &["config", "user.email", "test@example.com"]);

    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join(".gitignore"), "*.log\nbuild_out/\n").unwrap();
    fs::write(repo.join("src/lib.rs"), "pub fn version() -> u32 { 1 }\n").unwrap();
    fs::write(repo.join("README.md"), "Initial readme\n").unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "Initial commit"]);
    run_git(&repo, &["tag", "-a", "v1.0.0", "-m", "Release 1.0"]);

    // Second commit on main
    fs::write(repo.join("src/lib.rs"), "pub fn version() -> u32 { 2 }\n").unwrap();
    run_git(&repo, &["add", "src/lib.rs"]);
    run_git(&repo, &["commit", "-m", "Bump version to 2"]);

    // Create feature branch with divergent changes
    run_git(&repo, &["checkout", "-b", "feature/fast-scan"]);
    fs::write(repo.join("src/lib.rs"), "pub fn version() -> u32 { 3 }\n").unwrap();
    fs::write(repo.join("src/scanner.rs"), "pub fn scan() {}\n").unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "Add scanner module"]);

    // Stage a modification into INDEX (without committing)
    fs::write(repo.join("src/lib.rs"), "pub fn version() -> u32 { 4 }\n").unwrap();
    run_git(&repo, &["add", "src/lib.rs"]);

    // Modify WORKTREE further + create gitignored artifacts
    fs::write(repo.join("src/lib.rs"), "pub fn version() -> u32 { 5 }\n").unwrap();
    fs::write(repo.join("debug.log"), "ignored log").unwrap();
    fs::create_dir_all(repo.join("build_out")).unwrap();
    fs::write(repo.join("build_out/artifact.bin"), "ignored bin").unwrap();

    // Repository inspection APIs
    let discovered = GitFs::discover_repo(&repo.join("src")).unwrap();
    assert_eq!(
        discovered.canonicalize().unwrap(),
        repo.canonicalize().unwrap()
    );

    let summary = GitFs::summarize_repo(&repo, 10).unwrap();
    assert_eq!(summary.head_ref.as_deref(), Some("feature/fast-scan"));
    assert_eq!(summary.branches.len(), 2);
    assert!(summary.branches.iter().any(|b| b.name == "main" && !b.is_head));
    assert!(summary
        .branches
        .iter()
        .any(|b| b.name == "feature/fast-scan" && b.is_head));
    assert_eq!(summary.tags.len(), 1);
    assert_eq!(summary.tags[0].name, "v1.0.0");
    assert_eq!(summary.tags[0].message.as_deref(), Some("Release 1.0"));
    assert_eq!(summary.recent_commits.len(), 3);
    assert_eq!(summary.recent_commits[0].summary, "Add scanner module");

    // `.gitignore` verification
    assert!(GitFs::is_ignored(&repo, "debug.log", false).unwrap());
    assert!(GitFs::is_ignored(&repo, "build_out/artifact.bin", false).unwrap());
    assert!(!GitFs::is_ignored(&repo, "src/lib.rs", false).unwrap());

    // Virtual tree & blob reads across tag, branches, commit parent, INDEX, WORKTREE
    let router = VfsRouter::new();
    assert_eq!(
        router
            .read_bytes(&VfsUri::git(&repo, "v1.0.0", "src/lib.rs"))
            .unwrap(),
        b"pub fn version() -> u32 { 1 }\n"
    );
    assert_eq!(
        router
            .read_bytes(&VfsUri::git(&repo, "main", "src/lib.rs"))
            .unwrap(),
        b"pub fn version() -> u32 { 2 }\n"
    );
    assert_eq!(
        router
            .read_bytes(&VfsUri::git(&repo, "HEAD", "src/lib.rs"))
            .unwrap(),
        b"pub fn version() -> u32 { 3 }\n"
    );
    assert_eq!(
        router
            .read_bytes(&VfsUri::git(&repo, GIT_REV_INDEX, "src/lib.rs"))
            .unwrap(),
        b"pub fn version() -> u32 { 4 }\n"
    );
    assert_eq!(
        router
            .read_bytes(&VfsUri::git(&repo, GIT_REV_WORKTREE, "src/lib.rs"))
            .unwrap(),
        b"pub fn version() -> u32 { 5 }\n"
    );

    // WORKTREE directory listing respects `.gitignore` by default
    let wt_entries = router
        .list_dir(&VfsUri::git(&repo, GIT_REV_WORKTREE, ""))
        .unwrap();
    let wt_names: Vec<&str> = wt_entries.iter().map(|e| e.name.as_str()).collect();
    assert!(!wt_names.contains(&"debug.log"));
    assert!(!wt_names.contains(&"build_out"));
    assert!(wt_names.contains(&"src"));

    // Disabling gitignore on GitFs reveals ignored entries
    let unfiltered_git = GitFs::new().with_worktree_gitignore(false);
    let all_wt_entries = unfiltered_git
        .list_dir(&VfsUri::git(&repo, GIT_REV_WORKTREE, ""))
        .unwrap();
    let all_wt_names: Vec<&str> = all_wt_entries.iter().map(|e| e.name.as_str()).collect();
    assert!(all_wt_names.contains(&"debug.log"));
    assert!(all_wt_names.contains(&"build_out"));

    // Compare two Git branches directly using the parallel folder scanner
    let cancel = Arc::new(AtomicBool::new(false));
    let opts = ScanOptions::default().with_mode(ComparisonMode::BinaryBlake3);
    let branch_cmp = compare_folders_with_router(
        &VfsUri::git(&repo, "main", ""),
        &VfsUri::git(&repo, "feature/fast-scan", ""),
        &router,
        &opts,
        |_| {},
        &cancel,
    )
    .unwrap();

    assert_eq!(branch_cmp.counts.right_only, 1); // src/scanner.rs
    assert!(branch_cmp
        .root
        .find_by_path("src/lib.rs")
        .unwrap()
        .status
        .is_difference());
    assert_eq!(
        branch_cmp.root.find_by_path("README.md").unwrap().status,
        lc_core::ItemStatus::Equal
    );
}

#[test]
fn sftp_ssh_config_parsing_profile_resolution_and_safety() {
    let fake_home = Path::new("/home/alice");
    let ssh_config_text = r#"
# Global defaults appear later in precedence
Host prod-web
    HostName 10.20.30.40
    User deploy
    Port 2222
    IdentityFile ~/.ssh/prod_ed25519
    IdentitiesOnly yes
    ConnectTimeout 8

Host *.internal !bastion.internal
    User ops
    Port 2200
    IdentityFile ~/.ssh/internal_key

Host *
    User fallback_user
    Port 22
    IdentityFile ~/.ssh/default_key
"#;

    let cfg = SshConfig::parse(ssh_config_text, Some(fake_home));

    let prod = cfg.resolve("prod-web");
    assert_eq!(prod.hostname, "10.20.30.40");
    assert_eq!(prod.user.as_deref(), Some("deploy"));
    assert_eq!(prod.port, Some(2222));
    assert_eq!(prod.connect_timeout_secs, Some(8));
    assert!(prod.identities_only);
    assert_eq!(prod.identity_files[0], fake_home.join(".ssh/prod_ed25519"));

    // Wildcard match
    let db = cfg.resolve("db01.internal");
    assert_eq!(db.hostname, "db01.internal");
    assert_eq!(db.user.as_deref(), Some("ops"));
    assert_eq!(db.port, Some(2200));

    // Negated pattern falls through to `Host *`
    let bastion = cfg.resolve("bastion.internal");
    assert_eq!(bastion.user.as_deref(), Some("fallback_user"));
    assert_eq!(bastion.port, Some(22));

    // SftpFs profile + URI + ssh_config merging
    let sftp = SftpFs::with_ssh_config(cfg);
    sftp.set_host_key_policy(HostKeyPolicy::AcceptAny);
    sftp.set_connect_timeout(Duration::from_millis(500));

    let profile = SftpProfile {
        id: "p1".into(),
        name: "Staging".into(),
        host: "staging.example.com".into(),
        port: 2220,
        username: "ci".into(),
        default_path: "/srv/app".into(),
        auth: SftpAuthKind::PrivateKey {
            key_path: PathBuf::from("/keys/staging_ed25519"),
            passphrase_env: None,
        },
        use_ssh_config: true,
    };
    sftp.register_profile(profile);
    sftp.register_auth("prod-web", SftpAuth::Password("secret-pass".into()));

    let prod_uri = VfsUri::parse("sftp://prod-web/var/www").unwrap();
    let prod_conn = sftp.resolve_connection_config(&prod_uri).unwrap();
    assert_eq!(prod_conn.host, "10.20.30.40");
    assert_eq!(prod_conn.port, 2222);
    assert_eq!(prod_conn.username, "deploy");
    assert_eq!(prod_conn.connect_timeout, Duration::from_secs(8));
    assert!(prod_conn
        .auth_methods
        .contains(&SftpAuth::Password("secret-pass".into())));

    let staging_uri = VfsUri::parse("sftp://staging.example.com/srv/app/config.toml").unwrap();
    let staging_conn = sftp.resolve_connection_config(&staging_uri).unwrap();
    assert_eq!(staging_conn.port, 2220);
    assert_eq!(staging_conn.username, "ci");
    assert!(staging_conn.auth_methods.iter().any(|a| matches!(
        a,
        SftpAuth::PrivateKeyFile { key_path, .. } if key_path == Path::new("/keys/staging_ed25519")
    )));

    // Remote POSIX path normalization
    assert_eq!(normalize_remote_path("/srv//app/../etc/./nginx.conf"), "/srv/etc/nginx.conf");
    assert_eq!(normalize_remote_path(r"\var\log\app.log"), "/var/log/app.log");
    assert_eq!(normalize_remote_path("/"), "/");

    // Safety guard: SFTP refuses DeletePolicy::RecycleBin rather than silently deleting permanently
    let recycle_err = sftp.delete(&prod_uri, DeletePolicy::RecycleBin);
    assert!(matches!(
        recycle_err,
        Err(VfsError::Unsupported {
            scheme: VfsScheme::Sftp,
            ..
        })
    ));

    // Missing auth cleanly fails before network I/O
    let empty_sftp = SftpFs::with_ssh_config(SshConfig::parse(
        "Host noauth\n  IdentitiesOnly yes\n",
        Some(fake_home),
    ));
    let noauth_uri = VfsUri::parse("sftp://nobody@noauth:2222/tmp").unwrap();
    assert!(matches!(
        empty_sftp.test_connection(&noauth_uri),
        Err(VfsError::SshAuth(_))
    ));

    // Real TCP connect failure against an unused loopback port returns a clean VfsError::Sftp
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let unused_port = listener.local_addr().unwrap().port();
    drop(listener);

    let unreachable_sftp = SftpFs::with_ssh_config(SshConfig::default());
    unreachable_sftp.set_connect_timeout(Duration::from_secs(2));
    unreachable_sftp.register_auth("127.0.0.1", SftpAuth::Password("test".into()));
    let unreachable_uri = VfsUri::sftp(Some("tester".into()), "127.0.0.1", unused_port, "/");
    let conn_err = unreachable_sftp.test_connection(&unreachable_uri);
    assert!(matches!(conn_err, Err(VfsError::Sftp(_))));
}

#[test]
fn router_capabilities_cross_scheme_guards_and_archive_safety() {
    let dir = tempdir().unwrap();
    let router = VfsRouter::new();

    // Per-scheme capabilities via router
    let file_uri = VfsUri::from_local_path(dir.path().join("a.txt"));
    let zip_uri = VfsUri::zip(dir.path().join("a.zip"), "inner.txt");
    let tar_uri = VfsUri::tar(dir.path().join("a.tar.gz"), "inner.txt");
    let sftp_uri = VfsUri::sftp(Some("u".into()), "example.com", 22, "/a");
    let git_uri = VfsUri::git(dir.path(), "HEAD", "Cargo.toml");

    assert!(router.capabilities_for(&file_uri).recycle_bin);
    assert!(router.capabilities_for(&zip_uri).write);
    assert!(!router.capabilities_for(&zip_uri).recycle_bin);
    assert!(!router.capabilities_for(&tar_uri).write);
    assert!(router.capabilities_for(&sftp_uri).write);
    assert!(!router.capabilities_for(&sftp_uri).recycle_bin);
    assert!(!router.capabilities_for(&git_uri).write);

    // Cross-scheme rename is cleanly rejected
    assert!(matches!(
        router.rename(&file_uri, &zip_uri),
        Err(VfsError::Unsupported { .. })
    ));

    // Archive safety: parent traversal `..` and renaming directory into itself are rejected
    let traversal_uri = VfsUri::zip(dir.path().join("safe.zip"), "a/../../evil.txt");
    assert!(matches!(
        router.write_bytes(&traversal_uri, b"bad"),
        Err(VfsError::Archive(_))
    ));

    let valid_zip = dir.path().join("rename_guard.zip");
    router
        .write_bytes(&VfsUri::zip(&valid_zip, "dir/file.txt"), b"ok")
        .unwrap();
    assert!(matches!(
        router.rename(
            &VfsUri::zip(&valid_zip, "dir"),
            &VfsUri::zip(&valid_zip, "dir/sub")
        ),
        Err(VfsError::Archive(_))
    ));
}
