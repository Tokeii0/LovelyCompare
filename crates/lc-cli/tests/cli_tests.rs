use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use lc_cli::{
    CliOutcome, EXIT_DIFFERENCES, EXIT_ERROR, EXIT_OK, LaunchRequest, ReportDocument, SessionKind,
    VfsUri, run_cli_with_io,
};
use lc_core::ThemeId;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "lovelycompare-cli-test-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        self.write_bytes(rel, content.as_bytes())
    }

    fn write_bytes(&self, rel: &str, content: &[u8]) -> PathBuf {
        let p = self.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&p, content).expect("write fixture file");
        p
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn invoke(args: &[&str]) -> (CliOutcome, String, String) {
    let os_args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let outcome = run_cli_with_io(os_args, &mut stdout, &mut stderr);
    (
        outcome,
        String::from_utf8_lossy(&stdout).into_owned(),
        String::from_utf8_lossy(&stderr).into_owned(),
    )
}

#[test]
fn parses_home_help_version_and_usage_errors() {
    let (outcome, _, stderr) = invoke(&["lovelycompare"]);
    assert_eq!(outcome, CliOutcome::LaunchGui(LaunchRequest::Home));
    assert!(stderr.is_empty());

    let (help_out, stdout, _) = invoke(&["lovelycompare", "--help"]);
    assert_eq!(help_out, CliOutcome::Exit(EXIT_OK));
    assert!(stdout.contains("lovelycompare"));
    assert!(stdout.contains("report"));
    assert!(stdout.contains("git-setup"));
    assert!(stdout.contains("headless-merge"));

    let (ver_out, ver_stdout, _) = invoke(&["lovelycompare", "--version"]);
    assert_eq!(ver_out, CliOutcome::Exit(EXIT_OK));
    assert!(ver_stdout.contains("lovelycompare"));

    // Single positional path fails with exit code 2
    let (single_out, _, single_err) = invoke(&["lovelycompare", "only_one.rs"]);
    assert_eq!(single_out, CliOutcome::Exit(EXIT_ERROR));
    assert!(single_err.contains("expected two paths"));

    // Unknown flag fails with exit code 2
    let (bad_out, _, bad_err) = invoke(&["lovelycompare", "--not-a-real-flag"]);
    assert_eq!(bad_out, CliOutcome::Exit(EXIT_ERROR));
    assert!(!bad_err.is_empty());
}

#[test]
fn parses_compare_positional_mode_overrides_and_beyond_compare_flags() {
    // Beyond Compare single-dash & slash compatibility flags + POSIX paths untouched
    let (outcome, _, _) = invoke(&[
        "lovelycompare",
        "-solo",
        "-title1",
        "Left Label",
        "/title2=Right Label",
        "-ro",
        "/tmp/left.rs",
        "/tmp/right.rs",
    ]);
    assert_eq!(
        outcome,
        CliOutcome::LaunchGui(LaunchRequest::Compare {
            kind: SessionKind::TextCompare,
            left: VfsUri::from_local_path("/tmp/left.rs"),
            right: VfsUri::from_local_path("/tmp/right.rs"),
            left_title: Some("Left Label".into()),
            right_title: Some("Right Label".into()),
            left_readonly: true,
            right_readonly: true,
        })
    );

    // Per-side read-only flags & explicit mode override
    let (outcome2, _, _) = invoke(&[
        "lovelycompare",
        "--mode",
        "hex",
        "-lro",
        "a.txt",
        "b.txt",
    ]);
    assert_eq!(
        outcome2,
        CliOutcome::LaunchGui(LaunchRequest::Compare {
            kind: SessionKind::HexCompare,
            left: VfsUri::from_local_path("a.txt"),
            right: VfsUri::from_local_path("b.txt"),
            left_title: None,
            right_title: None,
            left_readonly: true,
            right_readonly: false,
        })
    );

    // Sync mode override
    let (sync_out, _, _) = invoke(&["lovelycompare", "--mode", "sync", "dir_a", "dir_b"]);
    assert!(matches!(
        sync_out,
        CliOutcome::LaunchGui(LaunchRequest::Compare {
            kind: SessionKind::FolderSync,
            ..
        })
    ));
}

#[test]
fn parses_all_merge_and_git_mergetool_argument_shapes() {
    // 1. Subcommand positional 4 args (git mergetool default)
    let (m1, _, _) = invoke(&[
        "lovelycompare",
        "merge",
        "local.rs",
        "remote.rs",
        "base.rs",
        "merged.rs",
    ]);
    assert_eq!(
        m1,
        CliOutcome::LaunchGui(LaunchRequest::Merge {
            left: VfsUri::from_local_path("local.rs"),
            right: VfsUri::from_local_path("remote.rs"),
            base: Some(VfsUri::from_local_path("base.rs")),
            output: Some(VfsUri::from_local_path("merged.rs")),
            left_title: None,
            right_title: None,
            base_title: None,
            output_title: None,
            readonly: false,
        })
    );

    // 2. Subcommand named -l/-r/-b/-o + titles
    let (m2, _, _) = invoke(&[
        "lovelycompare",
        "merge",
        "-l",
        "ours.rs",
        "-r",
        "theirs.rs",
        "-b",
        "anc.rs",
        "-o",
        "out.rs",
        "-title1",
        "Ours",
        "-title2",
        "Theirs",
        "-title3",
        "Base",
        "-title4",
        "Merged",
        "-ro",
    ]);
    assert_eq!(
        m2,
        CliOutcome::LaunchGui(LaunchRequest::Merge {
            left: VfsUri::from_local_path("ours.rs"),
            right: VfsUri::from_local_path("theirs.rs"),
            base: Some(VfsUri::from_local_path("anc.rs")),
            output: Some(VfsUri::from_local_path("out.rs")),
            left_title: Some("Ours".into()),
            right_title: Some("Theirs".into()),
            base_title: Some("Base".into()),
            output_title: Some("Merged".into()),
            readonly: true,
        })
    );

    // 3. Top-level --merge flag with -l/-r/-b/-o
    let (m3, _, _) = invoke(&[
        "lovelycompare",
        "--merge",
        "-l",
        "l.txt",
        "-r",
        "r.txt",
        "-b",
        "b.txt",
        "-o",
        "o.txt",
    ]);
    assert!(matches!(
        m3,
        CliOutcome::LaunchGui(LaunchRequest::Merge {
            base: Some(_),
            output: Some(_),
            ..
        })
    ));

    // 4. Positional 3 args + Beyond Compare -mergeoutput=
    let (m4, _, _) = invoke(&[
        "lovelycompare",
        "l.txt",
        "r.txt",
        "b.txt",
        "-mergeoutput=out.txt",
    ]);
    assert_eq!(
        m4,
        CliOutcome::LaunchGui(LaunchRequest::Merge {
            left: VfsUri::from_local_path("l.txt"),
            right: VfsUri::from_local_path("r.txt"),
            base: Some(VfsUri::from_local_path("b.txt")),
            output: Some(VfsUri::from_local_path("out.txt")),
            left_title: None,
            right_title: None,
            base_title: None,
            output_title: None,
            readonly: false,
        })
    );

    // 5. Positional 4 args directly
    let (m5, _, _) = invoke(&["lovelycompare", "l.txt", "r.txt", "b.txt", "out.txt"]);
    assert_eq!(m5, m4);

    // 6. git-diff subcommand
    let (gd, _, _) = invoke(&[
        "lovelycompare",
        "git-diff",
        "E:/Repo",
        "HEAD~1",
        "WORKTREE",
        "--path",
        "src/lib.rs",
    ]);
    assert_eq!(
        gd,
        CliOutcome::LaunchGui(LaunchRequest::GitCompare {
            repo: PathBuf::from("E:/Repo"),
            left_ref: "HEAD~1".into(),
            right_ref: "WORKTREE".into(),
            path_filter: Some("src/lib.rs".into()),
        })
    );
}

#[test]
fn auto_detects_session_kind_for_all_supported_types() {
    let dir = TempDirGuard::new("autodetect");
    let d1 = dir.join("folder_left");
    let d2 = dir.join("folder_right");
    fs::create_dir_all(&d1).unwrap();
    fs::create_dir_all(&d2).unwrap();

    let d1s = d1.to_string_lossy().into_owned();
    let d2s = d2.to_string_lossy().into_owned();

    let cases: Vec<(&str, &str, SessionKind)> = vec![
        (&d1s, &d2s, SessionKind::FolderCompare),
        ("a.rs", "b.rs", SessionKind::TextCompare),
        ("a.csv", "b.csv", SessionKind::TableCompare),
        ("a.xlsx", "b.xlsx", SessionKind::TableCompare),
        ("a.xlsb", "b.xlsb", SessionKind::TableCompare),
        ("a.json", "b.json", SessionKind::StructuredCompare),
        ("a.yaml", "b.yaml", SessionKind::StructuredCompare),
        ("a.toml", "b.toml", SessionKind::StructuredCompare),
        ("a.xml", "b.xml", SessionKind::StructuredCompare),
        ("a.png", "b.png", SessionKind::ImageCompare),
        ("a.bin", "b.bin", SessionKind::HexCompare),
        ("a.zip", "b.zip", SessionKind::FolderCompare),
        ("a.tar.zst", "b.tar.zst", SessionKind::FolderCompare),
        ("a.tar.xz", "b.tar.xz", SessionKind::FolderCompare),
        ("a.tar.bz2", "b.tar.bz2", SessionKind::FolderCompare),
        ("a.rar", "b.rar", SessionKind::FolderCompare),
        ("a.7z", "b.7z", SessionKind::FolderCompare),
        ("a.whl", "b.whl", SessionKind::FolderCompare),
        ("rar:///E:/left.rar", "rar:///E:/right.rar", SessionKind::FolderCompare),
        ("v1.apk", "v2.apk", SessionKind::ApkCompare),
        ("v1.aab", "v2.aab", SessionKind::ApkCompare),
        ("v1.xapk", "v2.xapk", SessionKind::ApkCompare),
        ("classes_v1.dex", "classes_v2.dex", SessionKind::ApkCompare),
    ];

    for (left, right, expected) in cases {
        let (out, _, err) = invoke(&["lovelycompare", left, right]);
        assert!(err.is_empty(), "unexpected error for {left}/{right}: {err}");
        match out {
            CliOutcome::LaunchGui(LaunchRequest::Compare { kind, .. }) => {
                assert_eq!(kind, expected, "wrong inferred kind for {left} vs {right}");
            }
            other => panic!("expected Compare for {left} vs {right}, got {other:?}"),
        }
    }
}

#[test]
fn headless_text_reports_html_md_json_patch_and_exit_codes() {
    let tmp = TempDirGuard::new("text-report");
    let same_a = tmp.write("same_a.rs", "fn main() {\n    println!(\"hi\");\n}\n");
    let same_b = tmp.write("same_b.rs", "fn main() {\n    println!(\"hi\");\n}\n");
    let diff_b = tmp.write(
        "diff_b.rs",
        "fn main() {\n    println!(\"hello lovelycompare\");\n    let x = 42;\n}\n",
    );

    let sa = same_a.to_string_lossy().into_owned();
    let sb = same_b.to_string_lossy().into_owned();
    let db = diff_b.to_string_lossy().into_owned();

    // 1. Identical files -> exit code 0
    let (eq_out, eq_json, _) = invoke(&["lovelycompare", "report", &sa, &sb, "--format", "json"]);
    assert_eq!(eq_out, CliOutcome::Exit(EXIT_OK));
    let eq_doc: ReportDocument = serde_json::from_str(&eq_json).expect("valid JSON report");
    assert_eq!(eq_doc.summary.added, 0);
    assert_eq!(eq_doc.summary.removed, 0);
    assert_eq!(eq_doc.summary.modified, 0);

    // 2. HTML report to file with WarmPaper theme -> exit code 1
    let html_path = tmp.join("out/report.html");
    let hp = html_path.to_string_lossy().into_owned();
    let (html_out, _, html_err) = invoke(&[
        "lovelycompare",
        "report",
        &sa,
        &db,
        "--format",
        "html",
        "--theme",
        "warm-paper",
        "--algo",
        "patience",
        "--output",
        &hp,
    ]);
    assert_eq!(html_out, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(html_err.contains("differences found"));
    let html = fs::read_to_string(&html_path).expect("read html report");
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains(&ThemeId::WarmPaper.palette().window_bg.to_css()));
    assert!(html.contains("hello lovelycompare"));

    // 3. Markdown report to stdout -> exit code 1
    let (md_out, md, _) = invoke(&["lovelycompare", "report", &sa, &db, "--format", "md"]);
    assert_eq!(md_out, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(md.contains("```diff"));
    assert!(md.contains("-    println!(\"hi\");"));
    assert!(md.contains("+    println!(\"hello lovelycompare\");"));

    // 4. JSON report -> exit code 1
    let (json_out, json_str, _) = invoke(&[
        "lovelycompare",
        "report",
        &sa,
        &db,
        "--format",
        "json",
        "--algo",
        "myers",
    ]);
    assert_eq!(json_out, CliOutcome::Exit(EXIT_DIFFERENCES));
    let doc: ReportDocument = serde_json::from_str(&json_str).expect("decode json report");
    assert_eq!(doc.kind, SessionKind::TextCompare);
    assert!(doc.summary.added + doc.summary.modified > 0);

    // 5. Unified Patch report -> exit code 1
    let (patch_out, patch, _) = invoke(&["lovelycompare", "report", &sa, &db, "--format", "patch"]);
    assert_eq!(patch_out, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(patch.contains("--- a/same_a.rs"));
    assert!(patch.contains("+++ b/diff_b.rs"));
    assert!(patch.contains("@@ -"));
    assert!(patch.contains("+    let x = 42;"));

    // 6. Missing file -> exit code 2
    let (missing_out, _, missing_err) = invoke(&[
        "lovelycompare",
        "report",
        &sa,
        "E:/nonexistent_path_for_lc_cli_test.rs",
        "--format",
        "md",
    ]);
    assert_eq!(missing_out, CliOutcome::Exit(EXIT_ERROR));
    assert!(!missing_err.is_empty());
}

#[test]
fn headless_folder_reports_identical_and_different_across_all_formats() {
    let tmp = TempDirGuard::new("folder-report");
    let left_same = tmp.join("same_l");
    let right_same = tmp.join("same_r");
    tmp.write("same_l/a.txt", "alpha\n");
    tmp.write("same_r/a.txt", "alpha\n");

    let ls = left_same.to_string_lossy().into_owned();
    let rs = right_same.to_string_lossy().into_owned();
    let (same_out, same_md, _) = invoke(&["lovelycompare", "report", &ls, &rs, "--format", "md"]);
    assert_eq!(same_out, CliOutcome::Exit(EXIT_OK));
    assert!(same_md.contains("| `a.txt` |"));

    // Now build two folders with equal, modified, left-only, and right-only files
    let left_diff = tmp.join("diff_l");
    let right_diff = tmp.join("diff_r");
    tmp.write("diff_l/common.txt", "unchanged\n");
    tmp.write("diff_r/common.txt", "unchanged\n");
    tmp.write("diff_l/mod.rs", "fn v() -> u32 { 1 }\n");
    tmp.write("diff_r/mod.rs", "fn v() -> u32 { 2 }\n");
    tmp.write("diff_l/only_left.txt", "old\n");
    tmp.write("diff_r/only_right.txt", "new\n");

    let ld = left_diff.to_string_lossy().into_owned();
    let rd = right_diff.to_string_lossy().into_owned();

    let (json_out, json_text, _) = invoke(&[
        "lovelycompare",
        "report",
        &ld,
        &rd,
        "--format",
        "json",
        "--mode",
        "folder",
    ]);
    assert_eq!(json_out, CliOutcome::Exit(EXIT_DIFFERENCES));
    let doc: ReportDocument = serde_json::from_str(&json_text).expect("folder json");
    assert_eq!(doc.kind, SessionKind::FolderCompare);
    assert_eq!(doc.summary.equal, 1);
    assert_eq!(doc.summary.modified, 1);
    assert_eq!(doc.summary.removed, 1);
    assert_eq!(doc.summary.added, 1);

    let (html_out, html_text, _) = invoke(&[
        "lovelycompare",
        "report",
        &ld,
        &rd,
        "--format",
        "html",
        "--theme",
        "precision-dark",
    ]);
    assert_eq!(html_out, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(html_text.contains("Folder Comparison"));
    assert!(html_text.contains("only_left.txt"));
    assert!(html_text.contains("only_right.txt"));

    let (patch_out, patch_text, _) = invoke(&[
        "lovelycompare",
        "report",
        &ld,
        &rd,
        "--format",
        "patch",
    ]);
    assert_eq!(patch_out, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(patch_text.contains("--- a/mod.rs"));
    assert!(patch_text.contains("-fn v() -> u32 { 1 }"));
    assert!(patch_text.contains("+fn v() -> u32 { 2 }"));
}

#[test]
fn headless_table_and_structured_reports() {
    let tmp = TempDirGuard::new("table-structured");

    // Table CSV: reordered rows with identical data match via --key-column id -> exit 0
    let csv_l = tmp.write("l.csv", "id,name,price\n1,Apple,1.50\n2,Pear,2.00\n");
    let csv_r_same = tmp.write("r_same.csv", "id,name,price\n2,Pear,2.00\n1,Apple,1.50\n");
    let csv_r_diff = tmp.write("r_diff.csv", "id,name,price\n1,Apple,1.75\n3,Plum,3.00\n");

    let cl = csv_l.to_string_lossy().into_owned();
    let crs = csv_r_same.to_string_lossy().into_owned();
    let crd = csv_r_diff.to_string_lossy().into_owned();

    let (t_same, _, _) = invoke(&[
        "lovelycompare",
        "report",
        &cl,
        &crs,
        "--format",
        "json",
        "--key-column",
        "id",
    ]);
    assert_eq!(t_same, CliOutcome::Exit(EXIT_OK));

    let (t_diff, t_md, _) = invoke(&[
        "lovelycompare",
        "report",
        &cl,
        &crd,
        "--format",
        "md",
        "--key-column",
        "id",
    ]);
    assert_eq!(t_diff, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(t_md.contains("1.50 -> 1.75"));

    // Structured JSON: key-order-only difference -> exit 0; type change -> exit 1
    let j_l = tmp.write("l.json", r#"{"b": 2, "a": 1, "port": 8080}"#);
    let j_r_same = tmp.write("r_same.json", r#"{"port": 8080, "a": 1, "b": 2}"#);
    let j_r_diff = tmp.write("r_diff.json", r#"{"b": 2, "a": 1, "port": "8080"}"#);

    let jl = j_l.to_string_lossy().into_owned();
    let jrs = j_r_same.to_string_lossy().into_owned();
    let jrd = j_r_diff.to_string_lossy().into_owned();

    let (s_same, _, _) = invoke(&["lovelycompare", "report", &jl, &jrs, "--format", "json"]);
    assert_eq!(s_same, CliOutcome::Exit(EXIT_OK));

    let (s_diff, s_json, _) = invoke(&["lovelycompare", "report", &jl, &jrd, "--format", "json"]);
    assert_eq!(s_diff, CliOutcome::Exit(EXIT_DIFFERENCES));
    let doc: ReportDocument = serde_json::from_str(&s_json).expect("structured json report");
    assert_eq!(doc.kind, SessionKind::StructuredCompare);
    assert!(doc.summary.modified >= 1);
}

#[test]
fn headless_merge_clean_conflict_and_auto_only() {
    let tmp = TempDirGuard::new("headless-merge");

    // 1. Clean 3-way auto-merge
    let base = tmp.write("base.txt", "line1\nline2\nline3\nline4\n");
    let left = tmp.write("left.txt", "line1_left\nline2\nline3\nline4\n");
    let right = tmp.write("right.txt", "line1\nline2\nline3\nline4_right\n");
    let out_clean = tmp.join("merged_clean.txt");

    let (res_clean, stdout_clean, _) = invoke(&[
        "lovelycompare",
        "headless-merge",
        &left.to_string_lossy(),
        &right.to_string_lossy(),
        &base.to_string_lossy(),
        &out_clean.to_string_lossy(),
    ]);
    assert_eq!(res_clean, CliOutcome::Exit(EXIT_OK));
    assert!(stdout_clean.contains("0 conflicts"));
    assert_eq!(
        fs::read_to_string(&out_clean).unwrap(),
        "line1_left\nline2\nline3\nline4_right\n"
    );

    // 2. Conflict without --auto-only -> writes diff3 markers and returns exit 1
    let c_left = tmp.write("c_left.txt", "header\nval = left\nfooter\n");
    let c_base = tmp.write("c_base.txt", "header\nval = base\nfooter\n");
    let c_right = tmp.write("c_right.txt", "header\nval = right\nfooter\n");
    let out_conflict = tmp.join("merged_conflict.txt");

    let (res_conf, _, stderr_conf) = invoke(&[
        "lovelycompare",
        "headless-merge",
        &c_left.to_string_lossy(),
        &c_right.to_string_lossy(),
        &c_base.to_string_lossy(),
        &out_conflict.to_string_lossy(),
    ]);
    assert_eq!(res_conf, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(stderr_conf.contains("1 unresolved conflict"));
    let written = fs::read_to_string(&out_conflict).unwrap();
    assert!(written.contains("<<<<<<< LOCAL"));
    assert!(written.contains("||||||| BASE"));
    assert!(written.contains("======="));
    assert!(written.contains(">>>>>>> REMOTE"));

    // 3. Conflict with --auto-only -> refuses to write output and returns exit 1
    let out_auto = tmp.join("merged_auto_only.txt");
    let (res_auto, _, stderr_auto) = invoke(&[
        "lovelycompare",
        "headless-merge",
        &c_left.to_string_lossy(),
        &c_right.to_string_lossy(),
        &c_base.to_string_lossy(),
        &out_auto.to_string_lossy(),
        "--auto-only",
    ]);
    assert_eq!(res_auto, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(stderr_auto.contains("--auto-only"));
    assert!(!out_auto.exists());
}

#[test]
fn git_setup_prints_commands_and_applies_to_temp_git_repo() {
    // 1. Print-only global preview with Windows path containing spaces
    let (out_print, stdout_print, stderr_print) = invoke(&[
        "lovelycompare",
        "git-setup",
        "--global",
        "--exe",
        r"C:\Program Files\LovelyCompare\lovelycompare.exe",
    ]);
    assert_eq!(out_print, CliOutcome::Exit(EXIT_OK));
    assert!(stderr_print.is_empty());
    assert!(stdout_print.contains("git config --global diff.tool lovelycompare"));
    assert!(stdout_print.contains("git config --global merge.tool lovelycompare"));
    assert!(stdout_print.contains("git config --global mergetool.lovelycompare.trustExitCode true"));
    assert!(
        stdout_print.contains("C:/Program Files/LovelyCompare/lovelycompare.exe"),
        "expected forward-slash normalized exe path in:\n{stdout_print}"
    );

    // 2. Real --apply inside an isolated temporary git repository
    let tmp = TempDirGuard::new("git-setup-apply");
    let init_status = Command::new("git")
        .arg("init")
        .current_dir(&tmp.path)
        .output()
        .expect("run git init");
    assert!(
        init_status.status.success(),
        "git init failed: {}",
        String::from_utf8_lossy(&init_status.stderr)
    );

    let repo_str = tmp.path.to_string_lossy().into_owned();
    let (apply_out, apply_stdout, apply_stderr) = invoke(&[
        "lovelycompare",
        "git-setup",
        "--apply",
        "--repo",
        &repo_str,
        "--exe",
        r"E:\LovelyCompare\target\release\lovelycompare.exe",
    ]);
    assert_eq!(
        apply_out,
        CliOutcome::Exit(EXIT_OK),
        "git-setup --apply failed: {apply_stderr}"
    );
    assert!(apply_stdout.contains("Applied LovelyCompare"));

    let read_git = |key: &str| -> String {
        let out = Command::new("git")
            .args(["config", "--local", "--get", key])
            .current_dir(&tmp.path)
            .output()
            .expect("git config --get");
        assert!(out.status.success(), "missing git config key {key}");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    assert_eq!(read_git("diff.tool"), "lovelycompare");
    assert_eq!(read_git("difftool.prompt"), "false");
    assert_eq!(
        read_git("difftool.lovelycompare.cmd"),
        "\"E:/LovelyCompare/target/release/lovelycompare.exe\" \"$LOCAL\" \"$REMOTE\""
    );
    assert_eq!(read_git("merge.tool"), "lovelycompare");
    assert_eq!(read_git("mergetool.prompt"), "false");
    assert_eq!(read_git("mergetool.keepBackup"), "false");
    assert_eq!(
        read_git("mergetool.lovelycompare.cmd"),
        "\"E:/LovelyCompare/target/release/lovelycompare.exe\" merge \"$LOCAL\" \"$REMOTE\" \"$BASE\" \"$MERGED\""
    );
    assert_eq!(read_git("mergetool.lovelycompare.trustExitCode"), "true");

    // 3. Verify non-git directory returns EXIT_ERROR (2) on --apply
    let non_git = TempDirGuard::new("non-git-dir");
    assert!(!Path::new(&non_git.join(".git")).exists());
    let (fail_out, _, fail_err) = invoke(&[
        "lovelycompare",
        "git-setup",
        "--apply",
        "--repo",
        &non_git.path.to_string_lossy(),
    ]);
    assert_eq!(fail_out, CliOutcome::Exit(EXIT_ERROR));
    assert!(fail_err.contains("git command failed"));
}

#[test]
fn structured_patch_auto_falls_back_to_text_and_headless_merge_missing_file_errors() {
    let tmp = TempDirGuard::new("edge-cases");
    let left_toml = tmp.write("a.toml", "name = \"app\"\nversion = \"1.0.0\"\n");
    let right_toml = tmp.write("b.toml", "name = \"app\"\nversion = \"2.0.0\"\n");

    // Auto-mode + --format patch on structured files produces a real unified diff patch
    let (patch_out, patch_text, _) = invoke(&[
        "lovelycompare",
        "report",
        &left_toml.to_string_lossy(),
        &right_toml.to_string_lossy(),
        "--format",
        "patch",
    ]);
    assert_eq!(patch_out, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(patch_text.contains("--- a/a.toml"));
    assert!(patch_text.contains("+++ b/b.toml"));
    assert!(patch_text.contains("-version = \"1.0.0\""));
    assert!(patch_text.contains("+version = \"2.0.0\""));

    // Explicit --mode structured + warm-charcoal HTML report on TOML
    let (html_out, html_text, _) = invoke(&[
        "lovelycompare",
        "report",
        &left_toml.to_string_lossy(),
        &right_toml.to_string_lossy(),
        "--format",
        "html",
        "--mode",
        "structured",
        "--theme",
        "warm-charcoal",
    ]);
    assert_eq!(html_out, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(html_text.contains(&ThemeId::WarmCharcoal.palette().window_bg.to_css()));
    assert!(html_text.contains("version"));

    // Headless merge missing input file -> EXIT_ERROR (2)
    let out_file = tmp.join("missing_out.txt");
    let (m_err_out, _, m_err) = invoke(&[
        "lovelycompare",
        "headless-merge",
        "E:/does_not_exist_left.txt",
        &right_toml.to_string_lossy(),
        &left_toml.to_string_lossy(),
        &out_file.to_string_lossy(),
    ]);
    assert_eq!(m_err_out, CliOutcome::Exit(EXIT_ERROR));
    assert!(!m_err.is_empty());

    // --merge without enough paths -> EXIT_ERROR (2)
    let (bad_merge, _, bad_merge_err) = invoke(&["lovelycompare", "--merge", "only_left.rs"]);
    assert_eq!(bad_merge, CliOutcome::Exit(EXIT_ERROR));
    assert!(bad_merge_err.contains("merge requires"));
}

#[test]
fn apk_subcommand_and_positional_apk_launch_apk_compare() {
    let (sub_out, _, sub_err) = invoke(&[
        "lovelycompare",
        "apk",
        "E:/builds/app_v1.apk",
        "E:/builds/app_v2.apk",
        "--left-title",
        "Release 1.0",
        "--right-title",
        "Repack 1.1",
        "--readonly",
    ]);
    assert!(sub_err.is_empty(), "unexpected stderr: {sub_err}");
    assert_eq!(
        sub_out,
        CliOutcome::LaunchGui(LaunchRequest::Compare {
            kind: SessionKind::ApkCompare,
            left: VfsUri::from_local_path("E:/builds/app_v1.apk"),
            right: VfsUri::from_local_path("E:/builds/app_v2.apk"),
            left_title: Some("Release 1.0".into()),
            right_title: Some("Repack 1.1".into()),
            left_readonly: true,
            right_readonly: true,
        })
    );

    // Positional `.apk` invocation auto-detects SessionKind::ApkCompare
    let (pos_out, _, pos_err) = invoke(&["lovelycompare", "a.apk", "b.apk"]);
    assert!(pos_err.is_empty(), "unexpected stderr: {pos_err}");
    assert_eq!(
        pos_out,
        CliOutcome::LaunchGui(LaunchRequest::Compare {
            kind: SessionKind::ApkCompare,
            left: VfsUri::from_local_path("a.apk"),
            right: VfsUri::from_local_path("b.apk"),
            left_title: None,
            right_title: None,
            left_readonly: false,
            right_readonly: false,
        })
    );
}

#[test]
fn headless_apk_reports_html_md_json_exit_codes_and_errors() {
    let tmp = TempDirGuard::new("apk-report");
    let (left_bytes, right_bytes) = lc_apk::build_demo_apk_pair();
    let left_apk = tmp.write_bytes("demo_v1.apk", &left_bytes);
    let right_apk = tmp.write_bytes("demo_v2.apk", &right_bytes);
    let left_copy = tmp.write_bytes("demo_v1_copy.apk", &left_bytes);

    let l_str = left_apk.to_string_lossy().into_owned();
    let r_str = right_apk.to_string_lossy().into_owned();
    let c_str = left_copy.to_string_lossy().into_owned();

    // 1. Auto-detected `.apk` HTML report (zh locale, precision-dark theme) -> EXIT_DIFFERENCES (1)
    let html_path = tmp.join("out/apk_diff.html");
    let (html_out, _, html_err) = invoke(&[
        "lovelycompare",
        "report",
        &l_str,
        &r_str,
        "--format",
        "html",
        "--theme",
        "precision-dark",
        "--locale",
        "zh",
        "--output",
        &html_path.to_string_lossy(),
    ]);
    assert_eq!(html_out, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(html_err.contains("differences found"), "stderr: {html_err}");
    let html_body = fs::read_to_string(&html_path).expect("read apk html report");
    assert!(html_body.contains("<!DOCTYPE html>"));
    assert!(html_body.contains(&ThemeId::PrecisionDark.palette().window_bg.to_css()));

    // 2. Explicit `--mode apk` Markdown report -> stdout, EXIT_DIFFERENCES (1)
    let (md_out, md_text, md_err) = invoke(&[
        "lovelycompare",
        "report",
        &l_str,
        &r_str,
        "--mode",
        "apk",
        "--format",
        "md",
    ]);
    assert_eq!(md_out, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(md_err.is_empty(), "unexpected stderr: {md_err}");
    assert!(md_text.contains("# Android APK Forensic Compare"));

    // 3. JSON report parses cleanly as `lc_apk::ApkCompareReport` with repackaging_alert = true
    let (json_out, json_text, json_err) = invoke(&[
        "lovelycompare",
        "report",
        &l_str,
        &r_str,
        "--format",
        "json",
    ]);
    assert_eq!(json_out, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(json_err.is_empty(), "unexpected stderr: {json_err}");
    let parsed: lc_apk::ApkCompareReport =
        serde_json::from_str(&json_text).expect("valid ApkCompareReport JSON");
    assert!(parsed.forensic_verdict.repackaging_alert);

    // 4. Identical APKs -> EXIT_OK (0)
    let (same_out, same_json, same_err) = invoke(&[
        "lovelycompare",
        "report",
        &l_str,
        &c_str,
        "--format",
        "json",
    ]);
    assert_eq!(same_out, CliOutcome::Exit(EXIT_OK));
    assert!(same_err.is_empty(), "unexpected stderr: {same_err}");
    let same_parsed: lc_apk::ApkCompareReport =
        serde_json::from_str(&same_json).expect("valid identical ApkCompareReport JSON");
    assert!(!same_parsed.forensic_verdict.repackaging_alert);

    // 5. Unsupported `--format patch` on APK -> EXIT_ERROR (2)
    let (patch_out, _, patch_err) = invoke(&[
        "lovelycompare",
        "report",
        &l_str,
        &r_str,
        "--mode",
        "apk",
        "--format",
        "patch",
    ]);
    assert_eq!(patch_out, CliOutcome::Exit(EXIT_ERROR));
    assert!(patch_err.contains("unified patch"));
}

#[test]
fn plagiarism_cli_snippet_batch_and_peer_modes_across_all_formats() {
    let tmp = TempDirGuard::new("plagiarism-cli");

    let original_fn = r#"
pub fn calculate_invoice_total(prices: &[f64], tax_rate: f64, discount: f64) -> f64 {
    let mut subtotal = 0.0;
    for &price in prices {
        if price > 0.0 {
            subtotal += price;
        }
    }
    let discounted = (subtotal - discount).max(0.0);
    let tax = discounted * tax_rate;
    let grand_total = discounted + tax;
    if grand_total > 10000.0 {
        grand_total * 0.98
    } else {
        grand_total
    }
}
"#;

    // Renamed variables + reformatted + altered comments copy
    let renamed_copy = r#"
// Completely rewritten comment header
pub fn compute_bill_sum(amounts: &[f64], vat: f64, rebate: f64) -> f64 {
    let mut acc = 0.0;
    for &item in amounts {
        if item > 0.0 {
            acc += item;
        }
    }
    let after_rebate = (acc - rebate).max(0.0);
    let duty = after_rebate * vat;
    let final_amount = after_rebate + duty;
    if final_amount > 10000.0 {
        final_amount * 0.98
    } else {
        final_amount
    }
}
"#;

    let unrelated_fn = r#"
pub struct RingBuffer<const N: usize> {
    data: [u8; N],
    head: usize,
    tail: usize,
}
impl<const N: usize> RingBuffer<N> {
    pub fn is_empty(&self) -> bool { self.head == self.tail }
    pub fn capacity(&self) -> usize { N }
}
"#;

    let snippet_file = tmp.write("suspect.rs", original_fn);
    let corpus_dir = tmp.join("corpus");
    tmp.write("corpus/copied_module.rs", renamed_copy);
    tmp.write("corpus/ring_buffer.rs", unrelated_fn);

    // 1. Snippet mode (file path) -> JSON, detects match -> EXIT_DIFFERENCES (1)
    let (snip_out, snip_json, snip_err) = invoke(&[
        "lovelycompare",
        "plagiarism",
        "--snippet",
        &snippet_file.to_string_lossy(),
        "--target",
        &corpus_dir.to_string_lossy(),
        "--threshold",
        "0.30",
        "--format",
        "json",
    ]);
    assert_eq!(snip_out, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(snip_err.is_empty(), "stderr: {snip_err}");
    let snip_report: lc_plagiarism::BatchSimilarityReport =
        serde_json::from_str(&snip_json).expect("valid plagiarism JSON report");
    assert!(
        !snip_report.matches.is_empty(),
        "expected snippet scan to match renamed copy"
    );
    assert!(snip_report.matches[0].right_id.contains("copied_module.rs"));

    // 2. Snippet mode (inline raw code) against unrelated file -> EXIT_OK (0)
    let clean_dir = tmp.join("clean_only");
    tmp.write("clean_only/ring_buffer.rs", unrelated_fn);
    let (clean_out, clean_csv, clean_err) = invoke(&[
        "lovelycompare",
        "plagiarism",
        "--snippet",
        original_fn,
        "--target",
        &clean_dir.to_string_lossy(),
        "--threshold",
        "0.50",
        "--format",
        "csv",
    ]);
    assert_eq!(clean_out, CliOutcome::Exit(EXIT_OK));
    assert!(clean_err.is_empty(), "stderr: {clean_err}");
    assert!(clean_csv.starts_with("rank,risk,overall_score"));

    // 3. Batch N×M directory mode -> HTML written to --output (zh locale, warm-paper theme)
    let left_dir = tmp.join("project_a");
    let right_dir = tmp.join("project_b");
    tmp.write("project_a/billing.rs", original_fn);
    tmp.write("project_b/nested/relocated_bill.rs", renamed_copy);
    let html_out_file = tmp.join("reports/plag_batch.html");

    let (batch_out, _, batch_err) = invoke(&[
        "lovelycompare",
        "plagiarism",
        &left_dir.to_string_lossy(),
        &right_dir.to_string_lossy(),
        "--threshold",
        "0.30",
        "--format",
        "html",
        "--theme",
        "warm-paper",
        "--locale",
        "zh",
        "--output",
        &html_out_file.to_string_lossy(),
    ]);
    assert_eq!(batch_out, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(batch_err.contains("match(es)"), "stderr: {batch_err}");
    let batch_html = fs::read_to_string(&html_out_file).expect("read batch html");
    assert!(batch_html.contains("<!DOCTYPE html>"));
    assert!(batch_html.contains(&ThemeId::WarmPaper.palette().window_bg.to_css()));
    assert!(batch_html.contains("代码查重与相似性取证审计报告"));

    // 4. Peer N×N mode -> Markdown stdout + --no-canonical / --no-ast flags exercise
    let peer_dir = tmp.join("submissions");
    tmp.write("submissions/alice.rs", original_fn);
    tmp.write("submissions/bob.rs", renamed_copy);
    tmp.write("submissions/charlie.rs", unrelated_fn);

    let (peer_out, peer_md, peer_err) = invoke(&[
        "lovelycompare",
        "plagiarism",
        "--peer",
        &peer_dir.to_string_lossy(),
        "--threshold",
        "0.30",
        "--format",
        "md",
        "--locale",
        "en",
    ]);
    assert_eq!(peer_out, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(peer_err.is_empty(), "stderr: {peer_err}");
    assert!(peer_md.contains("# Forensic Code Plagiarism"));
    assert!(peer_md.contains("alice.rs"));
    assert!(peer_md.contains("bob.rs"));

    // Verify `--no-canonical --no-ast` options parse & execute cleanly
    let (strict_out, strict_json, strict_err) = invoke(&[
        "lovelycompare",
        "plagiarism",
        "--peer",
        &peer_dir.to_string_lossy(),
        "--no-canonical",
        "--no-ast",
        "--threshold",
        "0.95",
        "--format",
        "json",
    ]);
    assert_eq!(strict_out, CliOutcome::Exit(EXIT_OK));
    assert!(strict_err.is_empty(), "stderr: {strict_err}");
    let strict_rep: lc_plagiarism::BatchSimilarityReport =
        serde_json::from_str(&strict_json).expect("valid strict JSON");
    assert!(!strict_rep.config.canonicalize_identifiers);
    assert!(!strict_rep.config.enable_ast);

    // 5. Validation errors -> EXIT_ERROR (2)
    let (bad_thresh, _, bad_thresh_err) = invoke(&[
        "lovelycompare",
        "plagiarism",
        &left_dir.to_string_lossy(),
        &right_dir.to_string_lossy(),
        "--threshold",
        "1.5",
    ]);
    assert_eq!(bad_thresh, CliOutcome::Exit(EXIT_ERROR));
    assert!(bad_thresh_err.contains("--threshold"));

    let (missing_dir, _, missing_err) = invoke(&[
        "lovelycompare",
        "plagiarism",
        "--peer",
        "E:/nonexistent_plagiarism_corpus_xyz",
    ]);
    assert_eq!(missing_dir, CliOutcome::Exit(EXIT_ERROR));
    assert!(!missing_err.is_empty());
}

fn decode_test_base64(input: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in input.as_bytes() {
        let val = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\r' | b'\n' | b' ' => continue,
            other => panic!("invalid base64 byte: {other}"),
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    out
}

#[test]
fn gui_launch_subcommands_for_sqlite_binary_doc_audio_and_auto_inference() {
    let cases = [
        ("sqlite", "a.db", "b.db", SessionKind::SqliteCompare),
        ("binary", "a.exe", "b.exe", SessionKind::BinaryCompare),
        ("doc", "a.docx", "b.docx", SessionKind::DocCompare),
        ("audio", "a.wav", "b.wav", SessionKind::AudioCompare),
    ];

    for (sub, l, r, expected_kind) in cases {
        let (outcome, _, stderr) = invoke(&[
            "lovelycompare",
            sub,
            l,
            r,
            "--left-title",
            "LeftPane",
            "--right-title",
            "RightPane",
            "--left-readonly",
        ]);
        assert!(stderr.is_empty(), "subcommand {sub} stderr: {stderr}");
        match outcome {
            CliOutcome::LaunchGui(LaunchRequest::Compare {
                kind,
                left_title,
                right_title,
                left_readonly,
                right_readonly,
                ..
            }) => {
                assert_eq!(kind, expected_kind);
                assert_eq!(left_title.as_deref(), Some("LeftPane"));
                assert_eq!(right_title.as_deref(), Some("RightPane"));
                assert!(left_readonly);
                assert!(!right_readonly);
            }
            other => panic!("expected Compare launch for {sub}, got {other:?}"),
        }
    }

    // Positional auto-inference for all new Ultimate extensions
    let auto_cases = [
        ("v1.sqlite3", "v2.sqlite3", SessionKind::SqliteCompare),
        ("app_v1.ipa", "app_v2.ipa", SessionKind::BinaryCompare),
        ("lib_v1.jar", "lib_v2.jar", SessionKind::BinaryCompare),
        ("spec_v1.pdf", "spec_v2.pdf", SessionKind::DocCompare),
        ("deck_v1.pptx", "deck_v2.pptx", SessionKind::DocCompare),
        ("mix_v1.flac", "mix_v2.flac", SessionKind::AudioCompare),
        ("events_v1.parquet", "events_v2.parquet", SessionKind::TableCompare),
        ("stream_v1.ndjson", "stream_v2.ndjson", SessionKind::TableCompare),
        ("dump_v1.sql", "dump_v2.sql", SessionKind::TableCompare),
        ("archive_v1.7z", "archive_v2.7z", SessionKind::FolderCompare),
    ];

    for (l, r, expected) in auto_cases {
        let (outcome, _, stderr) = invoke(&["lovelycompare", l, r]);
        assert!(stderr.is_empty(), "auto {l} vs {r} stderr: {stderr}");
        match outcome {
            CliOutcome::LaunchGui(LaunchRequest::Compare { kind, .. }) => {
                assert_eq!(kind, expected, "mismatch for {l} vs {r}");
            }
            other => panic!("expected Compare launch for {l} vs {r}, got {other:?}"),
        }
    }
}

#[test]
fn headless_sqlite_binary_doc_audio_and_bigdata_reports() {
    let tmp = TempDirGuard::new("ultimate-reports");

    // 1. SQLite forensic reports (HTML, MD, JSON, AND transactional SQL migration patch!)
    let (sql_l, sql_r) = lc_sqlite::build_demo_sqlite_pair().expect("demo sqlite pair");
    let db_left = tmp.write_bytes("left.db", &sql_l);
    let db_right = tmp.write_bytes("right.db", &sql_r);
    let db_html_out = tmp.join("out/sqlite.html");

    let (sq_html_code, _, sq_html_err) = invoke(&[
        "lovelycompare",
        "report",
        &db_left.to_string_lossy(),
        &db_right.to_string_lossy(),
        "--format",
        "html",
        "--theme",
        "warm-paper",
        "--locale",
        "zh",
        "--output",
        &db_html_out.to_string_lossy(),
    ]);
    assert_eq!(sq_html_code, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(sq_html_err.contains("differences found"));
    let sq_html = fs::read_to_string(&db_html_out).expect("read sqlite html");
    assert!(sq_html.contains("<!DOCTYPE html>"));

    let (sq_json_code, sq_json, sq_json_err) = invoke(&[
        "lovelycompare",
        "report",
        &db_left.to_string_lossy(),
        &db_right.to_string_lossy(),
        "--format",
        "json",
    ]);
    assert_eq!(sq_json_code, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(sq_json_err.is_empty(), "stderr: {sq_json_err}");
    let sq_parsed: lc_sqlite::SqliteCompareReport =
        serde_json::from_str(&sq_json).expect("valid SQLite JSON report");
    assert!(!sq_parsed.is_identical());

    let (sq_patch_code, sq_patch, sq_patch_err) = invoke(&[
        "lovelycompare",
        "report",
        &db_left.to_string_lossy(),
        &db_right.to_string_lossy(),
        "--format",
        "sql",
    ]);
    assert_eq!(sq_patch_code, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(sq_patch_err.is_empty(), "stderr: {sq_patch_err}");
    assert!(sq_patch.contains("BEGIN TRANSACTION;"));
    assert!(sq_patch.contains("COMMIT;"));

    // Identical SQLite pair -> EXIT_OK (0)
    let (sq_eq_code, _, _) = invoke(&[
        "lovelycompare",
        "report",
        &db_left.to_string_lossy(),
        &db_left.to_string_lossy(),
        "--format",
        "md",
    ]);
    assert_eq!(sq_eq_code, CliOutcome::Exit(EXIT_OK));

    // `--format sql` rejected cleanly on non-SQLite explicit mode
    let txt_a = tmp.write("a.txt", "alpha\n");
    let txt_b = tmp.write("b.txt", "beta\n");
    let (bad_sql_code, _, bad_sql_err) = invoke(&[
        "lovelycompare",
        "report",
        &txt_a.to_string_lossy(),
        &txt_b.to_string_lossy(),
        "--mode",
        "text",
        "--format",
        "sql",
    ]);
    assert_eq!(bad_sql_code, CliOutcome::Exit(EXIT_ERROR));
    assert!(bad_sql_err.contains("--format sql"));

    // 2. Binary forensic reports (PE .exe and Java .jar)
    let (pe_l, pe_r) = lc_binary::build_demo_pe_pair();
    let exe_left = tmp.write_bytes("service_v1.exe", &pe_l);
    let exe_right = tmp.write_bytes("service_v2.exe", &pe_r);

    let (bin_json_code, bin_json, bin_json_err) = invoke(&[
        "lovelycompare",
        "report",
        &exe_left.to_string_lossy(),
        &exe_right.to_string_lossy(),
        "--format",
        "json",
    ]);
    assert_eq!(bin_json_code, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(bin_json_err.is_empty(), "stderr: {bin_json_err}");
    let bin_rep: lc_binary::BinaryCompareReport =
        serde_json::from_str(&bin_json).expect("valid Binary JSON report");
    assert!(!bin_rep.verdict.identical_bytes);

    let (jar_l, jar_r) = lc_binary::build_demo_jar_pair();
    let jar_left = tmp.write_bytes("app_v1.jar", &jar_l);
    let jar_right = tmp.write_bytes("app_v2.jar", &jar_r);
    let (jar_md_code, jar_md, _) = invoke(&[
        "lovelycompare",
        "report",
        &jar_left.to_string_lossy(),
        &jar_right.to_string_lossy(),
        "--format",
        "md",
    ]);
    assert_eq!(jar_md_code, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(jar_md.contains("# "));

    let (bin_eq_code, _, _) = invoke(&[
        "lovelycompare",
        "report",
        &exe_left.to_string_lossy(),
        &exe_left.to_string_lossy(),
        "--format",
        "html",
    ]);
    assert_eq!(bin_eq_code, CliOutcome::Exit(EXIT_OK));

    // 3. Office & PDF document forensic reports (.docx and .pdf)
    let (docx_l, docx_r) = lc_docs::build_demo_docx_pair().expect("demo docx pair");
    let doc_left = tmp.write_bytes("contract_v1.docx", &docx_l);
    let doc_right = tmp.write_bytes("contract_v2.docx", &docx_r);

    let (doc_json_code, doc_json, doc_json_err) = invoke(&[
        "lovelycompare",
        "report",
        &doc_left.to_string_lossy(),
        &doc_right.to_string_lossy(),
        "--format",
        "json",
    ]);
    assert_eq!(doc_json_code, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(doc_json_err.is_empty(), "stderr: {doc_json_err}");
    let doc_rep: lc_docs::DocCompareReport =
        serde_json::from_str(&doc_json).expect("valid Doc JSON report");
    assert!(doc_rep.summary.total_blocks > 0);

    let (pdf_l, pdf_r) = lc_docs::build_demo_pdf_pair().expect("demo pdf pair");
    let pdf_left = tmp.write_bytes("filing_v1.pdf", &pdf_l);
    let pdf_right = tmp.write_bytes("filing_v2.pdf", &pdf_r);
    let (pdf_html_code, pdf_html, _) = invoke(&[
        "lovelycompare",
        "report",
        &pdf_left.to_string_lossy(),
        &pdf_right.to_string_lossy(),
        "--format",
        "html",
    ]);
    assert_eq!(pdf_html_code, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(pdf_html.contains("<!DOCTYPE html>"));

    let (pdf_eq_code, _, _) = invoke(&[
        "lovelycompare",
        "report",
        &pdf_left.to_string_lossy(),
        &pdf_left.to_string_lossy(),
        "--format",
        "md",
    ]);
    assert_eq!(pdf_eq_code, CliOutcome::Exit(EXIT_OK));

    // 4. Audio forensic reports (.wav)
    let (wav_l, wav_r) = lc_media::build_demo_wav_pair();
    let audio_left = tmp.write_bytes("master_v1.wav", &wav_l);
    let audio_right = tmp.write_bytes("master_v2.wav", &wav_r);

    let (aud_html_code, aud_html, aud_html_err) = invoke(&[
        "lovelycompare",
        "report",
        &audio_left.to_string_lossy(),
        &audio_right.to_string_lossy(),
        "--format",
        "html",
    ]);
    assert_eq!(aud_html_code, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(aud_html_err.is_empty(), "stderr: {aud_html_err}");
    assert!(aud_html.contains("<!DOCTYPE html>"));
    assert!(aud_html.contains("<svg"));

    let (aud_json_code, aud_json, _) = invoke(&[
        "lovelycompare",
        "report",
        &audio_left.to_string_lossy(),
        &audio_right.to_string_lossy(),
        "--format",
        "json",
    ]);
    assert_eq!(aud_json_code, CliOutcome::Exit(EXIT_DIFFERENCES));
    let aud_rep: lc_media::AudioCompareReport =
        serde_json::from_str(&aud_json).expect("valid Audio JSON report");
    assert!(!aud_rep.identical_audio);

    let (aud_eq_code, _, _) = invoke(&[
        "lovelycompare",
        "report",
        &audio_left.to_string_lossy(),
        &audio_left.to_string_lossy(),
        "--format",
        "md",
    ]);
    assert_eq!(aud_eq_code, CliOutcome::Exit(EXIT_OK));

    // 5. Big Data Table reports: real Apache Parquet (.parquet), NDJSON (.ndjson), SQL dump (.sql)
    // Two real uncompressed Apache Parquet fixtures:
    // left:  id=[1,2],   name=["Alice","Bob"],           score=[95.0, 88.5]
    // right: id=[1,2,3], name=["Alice","Robert","Carol"], score=[95.0, 91.0, 77.0]
    const PARQUET_LEFT_B64: &str = "UEFSMRUEFSAVIEwVBBUAEgAAAQAAAAAAAAACAAAAAAAAABUAFRIVEiwVBBUQFQYVBhwYCAIAAAAAAAAAGAgBAAAAAAAAABYAKAgCAAAAAAAAABgIAQAAAAAAAAAAAAACAAAABAEBAwIVBBUgFSBMFQQVABIAAAUAAABBbGljZQMAAABCb2IVABUSFRIsFQQVEBUGFQYcNgAoA0JvYhgFQWxpY2UAAAACAAAABAEBAwIVBBUgFSBMFQQVABIAAAAAAAAAwFdAAAAAAAAgVkAVABUSFRIsFQQVEBUGFQYcGAgAAAAAAMBXQBgIAAAAAAAgVkAWACgIAAAAAADAV0AYCAAAAAAAIFZAAAAAAgAAAAQBAQMCFQQZTDUAGAZzY2hlbWEVBgAVBCUCGAJpZAAVDCUCGARuYW1lJQBMHAAAABUKJQIYBXNjb3JlABYEGRwZPCYAHBUEGTUABhAZGAJpZBUAFgQWyAEWyAEmRCYIHBgIAgAAAAAAAAAYCAEAAAAAAAAAFgAoCAIAAAAAAAAAGAgBAAAAAAAAAAAZLBUEFQAVAgAVABUQFQIAPCkGGSYABAAAACYAHBUMGTUABhAZGARuYW1lFQAWBBaQARaQASaMAibQARw2ACgDQm9iGAVBbGljZQAZLBUEFQAVAgAVABUQFQIAPBYQGQYZJgAEAAAAJgAcFQoZNQAGEBkYBXNjb3JlFQAWBBbIARbIASacAybgAhwYCAAAAAAAwFdAGAgAAAAAACBWQBYAKAgAAAAAAMBXQBgIAAAAAAAgVkAAGSwVBBUAFQIAFQAVEBUCADwpBhkmAAQAAAAWoAQWBCYIFqAEABkcGAxBUlJPVzpzY2hlbWEYuAIvLy8vLytBQUFBQVFBQUFBQUFBS0FBd0FCZ0FGQUFnQUNnQUFBQUFCQkFBTUFBQUFDQUFJQUFBQUJBQUlBQUFBQkFBQUFBTUFBQUI0QUFBQU9BQUFBQVFBQUFDay8vLy9BQUFCQXhBQUFBQWNBQUFBQkFBQUFBQUFBQUFGQUFBQWMyTnZjbVVBQmdBSUFBWUFCZ0FBQUFBQUFnRFUvLy8vQUFBQkJSQUFBQUFjQUFBQUJBQUFBQUFBQUFBRUFBQUFibUZ0WlFBQUFBQUVBQVFBQkFBQUFCQUFGQUFJQUFZQUJ3QU1BQUFBRUFBUUFBQUFBQUFCQWhBQUFBQWNBQUFBQkFBQUFBQUFBQUFDQUFBQWFXUUFBQWdBREFBSUFBY0FDQUFBQUFBQUFBRkFBQUFBQUFBQUFBPT0AGCBwYXJxdWV0LWNwcC1hcnJvdyB2ZXJzaW9uIDIwLjAuMBk8HAAAHAAAHAAAANoCAABQQVIx";
    const PARQUET_RIGHT_B64: &str = "UEFSMRUEFTAVMEwVBhUAEgAAAQAAAAAAAAACAAAAAAAAAAMAAAAAAAAAFQAVFBUULBUGFRAVBhUGHBgIAwAAAAAAAAAYCAEAAAAAAAAAFgAoCAMAAAAAAAAAGAgBAAAAAAAAAAAAAAIAAAAGAQIDJAAVBBU4FThMFQYVABIAAAUAAABBbGljZQYAAABSb2JlcnQFAAAAQ2Fyb2wVABUUFRQsFQYVEBUGFQYcNgAoBlJvYmVydBgFQWxpY2UAAAACAAAABgECAyQAFQQVMBUwTBUGFQASAAAAAAAAAMBXQAAAAAAAwFZAAAAAAABAU0AVABUUFRQsFQYVEBUGFQYcGAgAAAAAAMBXQBgIAAAAAABAU0AWACgIAAAAAADAV0AYCAAAAAAAQFNAAAAAAgAAAAYBAgMkABUEGUw1ABgGc2NoZW1hFQYAFQQlAhgCaWQAFQwlAhgEbmFtZSUATBwAAAAVCiUCGAVzY29yZQAWBhkcGTwmABwVBBk1AAYQGRgCaWQVABYGFtoBFtoBJlQmCBwYCAMAAAAAAAAAGAgBAAAAAAAAABYAKAgDAAAAAAAAABgIAQAAAAAAAAAAGSwVBBUAFQIAFQAVEBUCADwpBhkmAAYAAAAmABwVDBk1AAYQGRgEbmFtZRUAFgYWsAEWsAEmtgIm4gEcNgAoBlJvYmVydBgFQWxpY2UAGSwVBBUAFQIAFQAVEBUCADwWIBkGGSYABgAAACYAHBUKGTUABhAZGAVzY29yZRUAFgYW2gEW2gEm3gMmkgMcGAgAAAAAAMBXQBgIAAAAAABAU0AWACgIAAAAAADAV0AYCAAAAAAAQFNAABksFQQVABUCABUAFRAVAgA8KQYZJgAGAAAAFuQEFgYmCBbkBAAZHBgMQVJST1c6c2NoZW1hGLgCLy8vLy8rQUFBQUFRQUFBQUFBQUtBQXdBQmdBRkFBZ0FDZ0FBQUFBQkJBQU1BQUFBQ0FBSUFBQUFCQUFJQUFBQUJBQUFBQU1BQUFCNEFBQUFPQUFBQUFRQUFBQ2svLy8vQUFBQkF4QUFBQUFjQUFBQUJBQUFBQUFBQUFBRkFBQUFjMk52Y21VQUJnQUlBQVlBQmdBQUFBQUFBZ0RVLy8vL0FBQUJCUkFBQUFBY0FBQUFCQUFBQUFBQUFBQUVBQUFBYm1GdFpRQUFBQUFFQUFRQUJBQUFBQkFBRkFBSUFBWUFCd0FNQUFBQUVBQVFBQUFBQUFBQkFoQUFBQUFjQUFBQUJBQUFBQUFBQUFBQ0FBQUFhV1FBQUFnQURBQUlBQWNBQ0FBQUFBQUFBQUZBQUFBQUFBQUFBQT09ABggcGFycXVldC1jcHAtYXJyb3cgdmVyc2lvbiAyMC4wLjAZPBwAABwAABwAAADdAgAAUEFSMQ==";

    let pq_left = tmp.write_bytes("metrics_v1.parquet", &decode_test_base64(PARQUET_LEFT_B64));
    let pq_right = tmp.write_bytes("metrics_v2.parquet", &decode_test_base64(PARQUET_RIGHT_B64));
    let (pq_code, pq_json, pq_err) = invoke(&[
        "lovelycompare",
        "report",
        &pq_left.to_string_lossy(),
        &pq_right.to_string_lossy(),
        "--key-column",
        "id",
        "--format",
        "json",
    ]);
    assert_eq!(pq_code, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(pq_err.is_empty(), "parquet stderr: {pq_err}");
    let pq_doc: ReportDocument = serde_json::from_str(&pq_json).expect("valid Parquet table JSON");
    assert_eq!(pq_doc.kind, SessionKind::TableCompare);
    assert_eq!(pq_doc.summary.equal, 1);
    assert_eq!(pq_doc.summary.modified, 1);
    assert_eq!(pq_doc.summary.added, 1);

    let nd_left = tmp.write(
        "logs_v1.ndjson",
        "{\"id\":1,\"status\":\"ok\"}\n{\"id\":2,\"status\":\"warn\"}\n",
    );
    let nd_right = tmp.write(
        "logs_v2.jsonl",
        "{\"id\":1,\"status\":\"ok\"}\n{\"id\":2,\"status\":\"error\"}\n",
    );
    let (nd_code, nd_md, nd_err) = invoke(&[
        "lovelycompare",
        "report",
        &nd_left.to_string_lossy(),
        &nd_right.to_string_lossy(),
        "--key-column",
        "id",
        "--format",
        "md",
    ]);
    assert_eq!(nd_code, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(nd_err.is_empty(), "ndjson stderr: {nd_err}");
    assert!(nd_md.contains("error"));

    let sql_dump_l = tmp.write(
        "dump_v1.sql",
        "CREATE TABLE items (id INT, name TEXT);\nINSERT INTO items VALUES (1, 'alpha'), (2, 'beta');\n",
    );
    let sql_dump_r = tmp.write(
        "dump_v2.sql",
        "CREATE TABLE items (id INT, name TEXT);\nINSERT INTO items VALUES (1, 'alpha'), (2, 'gamma');\n",
    );
    let (sql_dump_code, sql_dump_html, sql_dump_err) = invoke(&[
        "lovelycompare",
        "report",
        &sql_dump_l.to_string_lossy(),
        &sql_dump_r.to_string_lossy(),
        "--format",
        "html",
    ]);
    assert_eq!(sql_dump_code, CliOutcome::Exit(EXIT_DIFFERENCES));
    assert!(sql_dump_err.is_empty(), "sql dump stderr: {sql_dump_err}");
    assert!(sql_dump_html.contains("gamma"));
}

#[test]
fn declarative_toml_script_runner_executes_pipeline_and_enforces_sync_safety() {
    let tmp = TempDirGuard::new("script-runner");

    let (sql_l, sql_r) = lc_sqlite::build_demo_sqlite_pair().expect("demo sqlite pair");
    tmp.write_bytes("data/left.db", &sql_l);
    tmp.write_bytes("data/right.db", &sql_r);

    let code_a = r#"
pub fn compute_invoice(items: &[i64], rate: i64) -> i64 {
    let mut sum = 0;
    for &price in items {
        if price > 0 {
            sum += price * rate;
        }
    }
    sum / 100
}
"#;
    let code_b = r#"
pub fn calc_bill(entries: &[i64], pct: i64) -> i64 {
    let mut acc = 0;
    for &amt in entries {
        if amt > 0 {
            acc += amt * pct;
        }
    }
    acc / 100
}
"#;
    tmp.write("src_a/billing.rs", code_a);
    tmp.write("src_b/copied.rs", code_b);

    tmp.write("sync_left/new_file.txt", "fresh payload\n");
    tmp.write("sync_left/shared.txt", "same\n");
    tmp.write("sync_right/shared.txt", "same\n");

    let script_toml = r#"
name = "Nightly Forensic Pipeline"

[[step]]
name = "SQLite HTML Report"
kind = "report"
left = "data/left.db"
right = "data/right.db"
format = "html"
locale = "zh"
output = "artifacts/sqlite.html"

[[step]]
name = "SQLite Migration Patch"
kind = "sqlite_patch"
left = "data/left.db"
right = "data/right.db"
output = "artifacts/migrate.sql"

[[step]]
name = "Plagiarism Audit"
kind = "plagiarism"
left = "src_a"
right = "src_b"
threshold = 0.25
format = "json"
output = "artifacts/plag.json"

[[step]]
name = "Safe Dry-Run Sync"
kind = "sync"
left = "sync_left"
right = "sync_right"
direction = "update_left_to_right"
mode = "blake3"
dry_run = true
use_trash = true
"#;
    let script_file = tmp.write("pipeline.toml", script_toml);

    let (code, stdout, stderr) = invoke(&["lovelycompare", "script", &script_file.to_string_lossy()]);
    assert_eq!(code, CliOutcome::Exit(EXIT_OK), "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(stdout.contains("[1/4]"), "stdout:\n{stdout}");
    assert!(stdout.contains("[4/4]"), "stdout:\n{stdout}");
    assert!(stdout.contains("[DRY-RUN]"), "stdout:\n{stdout}");
    assert!(stdout.contains("succeeded=4/4"), "stdout:\n{stdout}");

    assert!(tmp.join("artifacts/sqlite.html").exists());
    let sql_patch = fs::read_to_string(tmp.join("artifacts/migrate.sql")).expect("read patch");
    assert!(sql_patch.contains("BEGIN TRANSACTION;"));
    let plag_json = fs::read_to_string(tmp.join("artifacts/plag.json")).expect("read plag json");
    let plag_rep: lc_plagiarism::BatchSimilarityReport =
        serde_json::from_str(&plag_json).expect("valid plag json");
    assert!(!plag_rep.matches.is_empty());

    // Dry-run safety guarantee: `sync_right/new_file.txt` MUST NOT have been written.
    assert!(!tmp.join("sync_right/new_file.txt").exists());

    // CLI `--dry-run` override blocks mutation even when TOML specifies `dry_run = false`
    let live_script = tmp.write(
        "live_sync.toml",
        r#"
name = "Live Sync"
[[step]]
name = "Copy Left to Right"
kind = "sync"
left = "sync_left"
right = "sync_right"
direction = "update_left_to_right"
dry_run = false
use_trash = true
"#,
    );
    let (override_code, override_out, _) = invoke(&[
        "lovelycompare",
        "script",
        &live_script.to_string_lossy(),
        "--dry-run",
    ]);
    assert_eq!(override_code, CliOutcome::Exit(EXIT_OK));
    assert!(override_out.contains("[DRY-RUN]"));
    assert!(!tmp.join("sync_right/new_file.txt").exists());

    // Executing without `--dry-run` applies the confirmed sync cleanly
    let (apply_code, apply_out, apply_err) =
        invoke(&["lovelycompare", "script", &live_script.to_string_lossy()]);
    assert_eq!(apply_code, CliOutcome::Exit(EXIT_OK), "stderr: {apply_err}");
    assert!(apply_out.contains("copied=1"), "stdout: {apply_out}");
    assert_eq!(
        fs::read_to_string(tmp.join("sync_right/new_file.txt")).expect("synced file"),
        "fresh payload\n"
    );

    // Invalid empty script fails with EXIT_ERROR (2)
    let empty_script = tmp.write("empty.toml", "name = 'Empty'\n");
    let (empty_code, _, empty_err) =
        invoke(&["lovelycompare", "script", &empty_script.to_string_lossy()]);
    assert_eq!(empty_code, CliOutcome::Exit(EXIT_ERROR));
    assert!(empty_err.contains("zero [[step]]"));
}

#[test]
fn headless_watch_mode_detects_change_and_exports_html() {
    let tmp = TempDirGuard::new("watch-mode");
    let left_dir = tmp.join("left");
    let right_dir = tmp.join("right");
    tmp.write("left/readme.txt", "v1\n");
    tmp.write("right/readme.txt", "v1\n");
    let html_out = tmp.join("watch_report.html");

    // 1. `--max-events 0` runs baseline snapshot + HTML export and exits immediately
    let (base_code, base_out, base_err) = invoke(&[
        "lovelycompare",
        "watch",
        &left_dir.to_string_lossy(),
        &right_dir.to_string_lossy(),
        "--mode",
        "blake3",
        "--export-html",
        &html_out.to_string_lossy(),
        "--max-events",
        "0",
    ]);
    assert_eq!(base_code, CliOutcome::Exit(EXIT_OK), "stderr: {base_err}");
    assert!(base_out.contains("[watch] baseline:"));
    assert!(base_out.contains("diffs=0"));
    assert!(html_out.exists());

    // 2. Live `--max-events 1` detects a real filesystem write from another thread
    let mutate_dir = right_dir.clone();
    let mutator = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(350));
        let _ = fs::write(mutate_dir.join("readme.txt"), "v2 updated\n");
        let _ = fs::write(mutate_dir.join("live_added.txt"), "new file\n");
    });

    let (watch_code, watch_out, watch_err) = invoke(&[
        "lovelycompare",
        "watch",
        &left_dir.to_string_lossy(),
        &right_dir.to_string_lossy(),
        "--debounce-ms",
        "80",
        "--mode",
        "blake3",
        "--export-html",
        &html_out.to_string_lossy(),
        "--max-events",
        "1",
    ]);
    let _ = mutator.join();

    assert_eq!(watch_code, CliOutcome::Exit(EXIT_OK), "stderr: {watch_err}");
    assert!(watch_out.contains("[watch #1"), "stdout:\n{watch_out}");
    let rendered = fs::read_to_string(&html_out).expect("read updated watch html");
    assert!(rendered.contains("<!DOCTYPE html>"));
    assert!(rendered.contains("live_added.txt"));

    // 3. Missing watch directory fails cleanly with EXIT_ERROR (2)
    let (bad_code, _, bad_err) = invoke(&[
        "lovelycompare",
        "watch",
        "E:/nonexistent_watch_dir_xyz_999",
        &right_dir.to_string_lossy(),
    ]);
    assert_eq!(bad_code, CliOutcome::Exit(EXIT_ERROR));
    assert!(bad_err.contains("does not exist"));
}
