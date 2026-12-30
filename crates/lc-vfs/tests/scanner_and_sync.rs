use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use chrono::{TimeZone, Utc};
use lc_core::{ComparisonMode, ComparisonRules, ItemStatus, SyncDirection, SyncOptions, VfsUri};
use lc_vfs::{
    FilterPreset, LocalFs, ScanFilterConfig, ScanOptions, ScanPhase, SyncActionKind, TrashDeleter,
    VfsError, VfsProvider, compare_folders, execute_sync, plan_sync,
};
use rayon::prelude::*;
use tempfile::tempdir;

#[derive(Default)]
struct RecordingTrash {
    deleted_paths: Mutex<Vec<PathBuf>>,
}

impl RecordingTrash {
    fn paths(&self) -> Vec<PathBuf> {
        self.deleted_paths.lock().unwrap().clone()
    }
}

impl TrashDeleter for RecordingTrash {
    fn move_to_trash(&self, path: &Path) -> lc_vfs::VfsResult<()> {
        self.deleted_paths.lock().unwrap().push(path.to_path_buf());
        if path.is_dir() {
            fs::remove_dir_all(path).map_err(|e| VfsError::Trash(e.to_string()))
        } else {
            fs::remove_file(path).map_err(|e| VfsError::Trash(e.to_string()))
        }
    }
}

fn write_with_mtime(vfs: &LocalFs, path: &Path, data: &[u8], unix_secs: i64) {
    let uri = VfsUri::from_local_path(path);
    vfs.write_bytes(&uri, data).unwrap();
    let ts = Utc.timestamp_opt(unix_secs, 0).unwrap();
    vfs.set_mtime(&uri, ts).unwrap();
}

#[test]
fn scanner_three_comparison_modes_and_filters() {
    let dir = tempdir().unwrap();
    let left = dir.path().join("left");
    let right = dir.path().join("right");
    fs::create_dir_all(&left).unwrap();
    fs::create_dir_all(&right).unwrap();

    let vfs = LocalFs::new();
    let t_old = 1_700_000_000;
    let t_new = 1_700_000_500;

    // 1. Exact identical file
    write_with_mtime(&vfs, &left.join("same.txt"), b"hello\n", t_old);
    write_with_mtime(&vfs, &right.join("same.txt"), b"hello\n", t_old);

    // 2. Same size + same timestamp, but DIFFERENT bytes (only caught by BLAKE3!)
    write_with_mtime(&vfs, &left.join("sneaky.bin"), b"ABCD1234", t_old);
    write_with_mtime(&vfs, &right.join("sneaky.bin"), b"ABCD9999", t_old);

    // 3. Same content, different timestamps -> ContentEqual in BLAKE3, LeftNewer in TimestampSize
    write_with_mtime(&vfs, &left.join("touched.txt"), b"identical body", t_new);
    write_with_mtime(&vfs, &right.join("touched.txt"), b"identical body", t_old);

    // 4. Text differing only in EOL, whitespace, comments, and case
    write_with_mtime(
        &vfs,
        &left.join("code.rs"),
        b"fn   Main() {\r\n    let x = 1; // left comment\r\n\r\n}\r\n",
        t_old,
    );
    write_with_mtime(
        &vfs,
        &right.join("code.rs"),
        b"fn main() {\n    let x = 1; // right comment\n}\n",
        t_old,
    );

    // 5. Orphan files
    write_with_mtime(&vfs, &left.join("sub/left_only.rs"), b"left", t_old);
    write_with_mtime(&vfs, &right.join("sub/right_only.rs"), b"right", t_old);

    // 6. Ignored via `.gitignore` and build artifacts
    fs::write(left.join(".gitignore"), "*.log\n").unwrap();
    fs::write(right.join(".gitignore"), "*.log\n").unwrap();
    write_with_mtime(&vfs, &left.join("app.log"), b"left log", t_old);
    write_with_mtime(&vfs, &left.join("target/debug/out.exe"), b"bin", t_old);

    let left_uri = VfsUri::from_local_path(&left);
    let right_uri = VfsUri::from_local_path(&right);
    let cancel = Arc::new(AtomicBool::new(false));

    // Mode A: TimestampSize with `.gitignore` & IgnoreBuildArtifacts
    let mut opts_ts = ScanOptions::default()
        .with_mode(ComparisonMode::TimestampSize)
        .with_preset(FilterPreset::IgnoreBuildArtifacts)
        .with_gitignore(true);
    opts_ts.filter.exclude_globs.push(".gitignore".into());

    let progress_hits = AtomicUsize::new(0);
    let res_ts = compare_folders(
        &left_uri,
        &right_uri,
        &vfs,
        &vfs,
        &opts_ts,
        |p| {
            if matches!(p.phase, ScanPhase::Completed | ScanPhase::Comparing) {
                progress_hits.fetch_add(1, Ordering::Relaxed);
            }
        },
        &cancel,
    )
    .unwrap();

    assert!(progress_hits.load(Ordering::Relaxed) >= 1);
    assert!(res_ts.root.find_by_path("app.log").is_none());
    assert!(res_ts.root.find_by_path("target/debug/out.exe").is_none());
    assert_eq!(res_ts.root.find_by_path("same.txt").unwrap().status, ItemStatus::Equal);
    assert_eq!(
        res_ts.root.find_by_path("sneaky.bin").unwrap().status,
        ItemStatus::Equal // TimestampSize trusts size+mtime
    );
    assert_eq!(
        res_ts.root.find_by_path("touched.txt").unwrap().status,
        ItemStatus::LeftNewer
    );
    assert_eq!(res_ts.counts.left_only, 1);
    assert_eq!(res_ts.counts.right_only, 1);

    // Mode B: BinaryBlake3 catches sneaky.bin AND recognizes touched.txt as ContentEqual!
    let opts_b3 = ScanOptions {
        rules: ComparisonRules {
            mode: ComparisonMode::BinaryBlake3,
            ..ComparisonRules::default()
        },
        filter: opts_ts.filter.clone(),
    };
    let res_b3 = compare_folders(&left_uri, &right_uri, &vfs, &vfs, &opts_b3, |_| {}, &cancel).unwrap();
    let sneaky = res_b3.root.find_by_path("sneaky.bin").unwrap();
    assert_eq!(sneaky.status, ItemStatus::BinaryDifferent);
    assert!(sneaky.left.as_ref().unwrap().blake3_hash.is_some());
    assert_ne!(
        sneaky.left.as_ref().unwrap().blake3_hash,
        sneaky.right.as_ref().unwrap().blake3_hash
    );
    assert_eq!(
        res_b3.root.find_by_path("touched.txt").unwrap().status,
        ItemStatus::ContentEqual
    );

    // Mode C: RulesBasedText ignores EOL, whitespace, blank lines, comments, and case
    let rules_text = ComparisonRules {
        mode: ComparisonMode::RulesBasedText,
        ignore_eol: true,
        ignore_whitespace: true,
        ignore_blank_lines: true,
        ignore_comments: true,
        ignore_case: true,
        ..ComparisonRules::default()
    };
    let opts_rules = ScanOptions {
        rules: rules_text,
        filter: ScanFilterConfig {
            preset: FilterPreset::SourceOnly,
            respect_gitignore: true,
            exclude_globs: vec![".gitignore".into()],
            ..Default::default()
        },
    };
    let res_rules =
        compare_folders(&left_uri, &right_uri, &vfs, &vfs, &opts_rules, |_| {}, &cancel).unwrap();
    // SourceOnly filters out sneaky.bin while keeping .rs and .txt
    assert!(res_rules.root.find_by_path("sneaky.bin").is_none());
    assert_eq!(
        res_rules.root.find_by_path("code.rs").unwrap().status,
        ItemStatus::ContentEqual
    );

    // Report export bridge works cleanly
    let report_entries = res_rules.to_report_entries();
    assert!(!report_entries.is_empty());

    // Cancellation immediately halts scan
    let cancelled = Arc::new(AtomicBool::new(true));
    let cancel_res = compare_folders(
        &left_uri,
        &right_uri,
        &vfs,
        &vfs,
        &opts_b3,
        |_| {},
        &cancelled,
    );
    assert!(matches!(cancel_res, Err(VfsError::Cancelled)));
}

#[test]
fn sync_dry_run_gate_update_mirror_twoway_and_recycle_bin() {
    let dir = tempdir().unwrap();
    let trash_hook = Arc::new(RecordingTrash::default());
    let vfs = LocalFs::with_trash_deleter(trash_hook.clone());
    let cancel = Arc::new(AtomicBool::new(false));
    let t_old = 1_700_000_000;
    let t_new = 1_700_000_600;

    // --- 1. UpdateLeftToRight + Mandatory Dry-Run Gate ---
    let l1 = dir.path().join("u_left");
    let r1 = dir.path().join("u_right");
    fs::create_dir_all(&l1).unwrap();
    fs::create_dir_all(&r1).unwrap();

    write_with_mtime(&vfs, &l1.join("new_left.txt"), b"from left", t_new);
    write_with_mtime(&vfs, &l1.join("shared.txt"), b"newer left version", t_new);
    write_with_mtime(&vfs, &r1.join("shared.txt"), b"older right version", t_old);
    write_with_mtime(&vfs, &l1.join("keep_right.txt"), b"older left", t_old);
    write_with_mtime(&vfs, &r1.join("keep_right.txt"), b"newer right", t_new);
    write_with_mtime(&vfs, &r1.join("right_orphan.txt"), b"orphan stays", t_old);

    let cmp1 = compare_folders(
        &VfsUri::from_local_path(&l1),
        &VfsUri::from_local_path(&r1),
        &vfs,
        &vfs,
        &ScanOptions::default().with_mode(ComparisonMode::BinaryBlake3),
        |_| {},
        &cancel,
    )
    .unwrap();

    let update_opts = SyncOptions {
        direction: SyncDirection::UpdateLeftToRight,
        use_trash: true,
        require_dry_run_preview: true,
        preserve_timestamps: true,
        delete_orphans: false,
    };

    let mut plan1 = plan_sync(&cmp1.root, &update_opts);
    assert_eq!(plan1.summary.copy_to_right, 1);
    assert_eq!(plan1.summary.update_right, 1);
    assert_eq!(plan1.summary.delete_right, 0);
    assert!(plan1.format_preview().contains("RecycleBin"));

    // Executing BEFORE confirming Dry-Run preview MUST fail and mutate nothing!
    let safety_err = execute_sync(&plan1, &vfs, &vfs, &update_opts, |_| {}, &cancel);
    assert!(matches!(safety_err, Err(VfsError::SyncSafetyViolation(_))));
    assert!(!r1.join("new_left.txt").exists());
    assert_eq!(fs::read(r1.join("shared.txt")).unwrap(), b"older right version");

    // Confirm Dry-Run preview and execute
    plan1.confirm_preview();
    let report1 = execute_sync(&plan1, &vfs, &vfs, &update_opts, |_| {}, &cancel).unwrap();
    assert_eq!(report1.copied, 1);
    assert_eq!(report1.updated, 1);
    assert_eq!(report1.deleted, 0);
    assert_eq!(report1.failed, 0);
    assert!(report1.used_recycle_bin);

    assert_eq!(fs::read(r1.join("new_left.txt")).unwrap(), b"from left");
    assert_eq!(fs::read(r1.join("shared.txt")).unwrap(), b"newer left version");
    assert_eq!(fs::read(r1.join("keep_right.txt")).unwrap(), b"newer right");
    assert!(r1.join("right_orphan.txt").exists());
    // Previous version of overwritten `shared.txt` went through Recycle Bin!
    assert!(trash_hook
        .paths()
        .iter()
        .any(|p| p.ends_with("shared.txt")));

    // --- 2. MirrorLeftToRight (deletes right orphans & nested dirs via Recycle Bin) ---
    let l2 = dir.path().join("m_left");
    let r2 = dir.path().join("m_right");
    fs::create_dir_all(&l2).unwrap();
    fs::create_dir_all(&r2).unwrap();

    write_with_mtime(&vfs, &l2.join("a.txt"), b"master", t_old);
    write_with_mtime(&vfs, &r2.join("a.txt"), b"diverged newer right", t_new);
    write_with_mtime(&vfs, &r2.join("stale/deep/old.txt"), b"delete me", t_old);

    let cmp2 = compare_folders(
        &VfsUri::from_local_path(&l2),
        &VfsUri::from_local_path(&r2),
        &vfs,
        &vfs,
        &ScanOptions::default().with_mode(ComparisonMode::BinaryBlake3),
        |_| {},
        &cancel,
    )
    .unwrap();

    let mirror_opts = SyncOptions {
        direction: SyncDirection::MirrorLeftToRight,
        use_trash: true,
        require_dry_run_preview: true,
        preserve_timestamps: true,
        delete_orphans: true,
    };
    let mut plan2 = plan_sync(&cmp2.root, &mirror_opts);
    assert_eq!(plan2.summary.update_right, 1);
    assert!(plan2.summary.delete_right >= 2); // file + stale dirs
    plan2.confirm_preview();

    let trash_before = trash_hook.paths().len();
    let report2 = execute_sync(&plan2, &vfs, &vfs, &mirror_opts, |_| {}, &cancel).unwrap();
    assert_eq!(report2.failed, 0);
    assert_eq!(report2.updated, 1);
    assert!(report2.deleted >= 2);
    assert_eq!(fs::read(r2.join("a.txt")).unwrap(), b"master");
    assert!(!r2.join("stale").exists());
    assert!(trash_hook.paths().len() > trash_before);

    // --- 3. TwoWay Sync (propagates both sides + detects conflict safely) ---
    let l3 = dir.path().join("tw_left");
    let r3 = dir.path().join("tw_right");
    fs::create_dir_all(&l3).unwrap();
    fs::create_dir_all(&r3).unwrap();

    write_with_mtime(&vfs, &l3.join("only_l.txt"), b"L", t_old);
    write_with_mtime(&vfs, &r3.join("only_r.txt"), b"R", t_old);
    write_with_mtime(&vfs, &l3.join("l_wins.txt"), b"L-new", t_new);
    write_with_mtime(&vfs, &r3.join("l_wins.txt"), b"R-old", t_old);
    write_with_mtime(&vfs, &l3.join("r_wins.txt"), b"L-old", t_old);
    write_with_mtime(&vfs, &r3.join("r_wins.txt"), b"R-new", t_new);
    // Same timestamp, different content -> Two-Way Conflict!
    write_with_mtime(&vfs, &l3.join("conflict.txt"), b"LEFT-CONFLICT", t_old);
    write_with_mtime(&vfs, &r3.join("conflict.txt"), b"RIGHT-CONFLICT", t_old);

    let cmp3 = compare_folders(
        &VfsUri::from_local_path(&l3),
        &VfsUri::from_local_path(&r3),
        &vfs,
        &vfs,
        &ScanOptions::default().with_mode(ComparisonMode::BinaryBlake3),
        |_| {},
        &cancel,
    )
    .unwrap();

    let tw_opts = SyncOptions {
        direction: SyncDirection::TwoWay,
        use_trash: false, // Test permanent overwrite path as well
        require_dry_run_preview: true,
        preserve_timestamps: true,
        delete_orphans: false,
    };
    let mut plan3 = plan_sync(&cmp3.root, &tw_opts);
    assert_eq!(plan3.summary.copy_to_right, 1);
    assert_eq!(plan3.summary.copy_to_left, 1);
    assert_eq!(plan3.summary.update_right, 1);
    assert_eq!(plan3.summary.update_left, 1);
    assert_eq!(plan3.summary.conflicts, 1);
    assert!(plan3
        .actions
        .iter()
        .any(|a| a.relative_path == "conflict.txt" && a.kind == SyncActionKind::Conflict));

    plan3.confirm_preview();
    let report3 = execute_sync(&plan3, &vfs, &vfs, &tw_opts, |_| {}, &cancel).unwrap();
    assert_eq!(report3.copied, 2);
    assert_eq!(report3.updated, 2);
    assert_eq!(report3.conflicts_skipped, 1);
    assert_eq!(report3.failed, 0);

    assert_eq!(fs::read(r3.join("only_l.txt")).unwrap(), b"L");
    assert_eq!(fs::read(l3.join("only_r.txt")).unwrap(), b"R");
    assert_eq!(fs::read(r3.join("l_wins.txt")).unwrap(), b"L-new");
    assert_eq!(fs::read(l3.join("r_wins.txt")).unwrap(), b"R-new");
    // Conflicted file untouched on both sides!
    assert_eq!(fs::read(l3.join("conflict.txt")).unwrap(), b"LEFT-CONFLICT");
    assert_eq!(fs::read(r3.join("conflict.txt")).unwrap(), b"RIGHT-CONFLICT");

    // --- 4. UpdateRightToLeft & MirrorRightToLeft ---
    let l4 = dir.path().join("rtl_left");
    let r4 = dir.path().join("rtl_right");
    fs::create_dir_all(&l4).unwrap();
    fs::create_dir_all(&r4).unwrap();

    write_with_mtime(&vfs, &l4.join("left_only.txt"), b"orphan-left", t_old);
    write_with_mtime(&vfs, &r4.join("right_only.txt"), b"from-right", t_new);
    write_with_mtime(&vfs, &l4.join("shared.txt"), b"old-left", t_old);
    write_with_mtime(&vfs, &r4.join("shared.txt"), b"new-right", t_new);

    let cmp4 = compare_folders(
        &VfsUri::from_local_path(&l4),
        &VfsUri::from_local_path(&r4),
        &vfs,
        &vfs,
        &ScanOptions::default().with_mode(ComparisonMode::BinaryBlake3),
        |_| {},
        &cancel,
    )
    .unwrap();

    // UpdateRightToLeft keeps left_only.txt intact while copying/updating from right
    let rtl_update = SyncOptions {
        direction: SyncDirection::UpdateRightToLeft,
        use_trash: true,
        require_dry_run_preview: false,
        preserve_timestamps: true,
        delete_orphans: false,
    };
    let plan4 = plan_sync(&cmp4.root, &rtl_update);
    assert_eq!(plan4.summary.copy_to_left, 1);
    assert_eq!(plan4.summary.update_left, 1);
    assert_eq!(plan4.summary.delete_left, 0);
    let rep4 = execute_sync(&plan4, &vfs, &vfs, &rtl_update, |_| {}, &cancel).unwrap();
    assert_eq!(rep4.copied, 1);
    assert_eq!(rep4.updated, 1);
    assert!(l4.join("left_only.txt").exists());
    assert_eq!(fs::read(l4.join("right_only.txt")).unwrap(), b"from-right");
    assert_eq!(fs::read(l4.join("shared.txt")).unwrap(), b"new-right");

    // MirrorRightToLeft removes left_only.txt via Recycle Bin
    let cmp4b = compare_folders(
        &VfsUri::from_local_path(&l4),
        &VfsUri::from_local_path(&r4),
        &vfs,
        &vfs,
        &ScanOptions::default().with_mode(ComparisonMode::BinaryBlake3),
        |_| {},
        &cancel,
    )
    .unwrap();
    let rtl_mirror = SyncOptions {
        direction: SyncDirection::MirrorRightToLeft,
        use_trash: true,
        require_dry_run_preview: true,
        preserve_timestamps: true,
        delete_orphans: true,
    };
    let mut plan4b = plan_sync(&cmp4b.root, &rtl_mirror);
    assert_eq!(plan4b.summary.delete_left, 1);
    plan4b.confirm_preview();
    let rep4b = execute_sync(&plan4b, &vfs, &vfs, &rtl_mirror, |_| {}, &cancel).unwrap();
    assert_eq!(rep4b.deleted, 1);
    assert!(!l4.join("left_only.txt").exists());

    // --- 5. Mid-execution Sync Cancellation ---
    let l5 = dir.path().join("cancel_left");
    let r5 = dir.path().join("cancel_right");
    fs::create_dir_all(&l5).unwrap();
    fs::create_dir_all(&r5).unwrap();
    for i in 0..5 {
        write_with_mtime(&vfs, &l5.join(format!("f{i}.txt")), b"payload", t_new);
    }
    let cmp5 = compare_folders(
        &VfsUri::from_local_path(&l5),
        &VfsUri::from_local_path(&r5),
        &vfs,
        &vfs,
        &ScanOptions::default().with_mode(ComparisonMode::TimestampSize),
        |_| {},
        &cancel,
    )
    .unwrap();
    let cancel_opts = SyncOptions {
        direction: SyncDirection::UpdateLeftToRight,
        use_trash: true,
        require_dry_run_preview: false,
        preserve_timestamps: false,
        delete_orphans: false,
    };
    let plan5 = plan_sync(&cmp5.root, &cancel_opts);
    assert_eq!(plan5.summary.copy_to_right, 5);
    let mid_cancel = Arc::new(AtomicBool::new(false));
    let cancel_clone = mid_cancel.clone();
    let rep5 = execute_sync(
        &plan5,
        &vfs,
        &vfs,
        &cancel_opts,
        |p| {
            if p.completed_actions >= 1 {
                cancel_clone.store(true, Ordering::Relaxed);
            }
        },
        &mid_cancel,
    )
    .unwrap();
    assert!(rep5.cancelled);
    assert!(rep5.copied < 5);
}

#[test]
fn rules_text_normalization_preserves_utf8_strings_and_strips_comments() {
    let rules = ComparisonRules {
        ignore_eol: true,
        ignore_comments: true,
        ignore_whitespace: true,
        ignore_blank_lines: true,
        ignore_case: false,
        ..ComparisonRules::default()
    };
    let left = "let msg = \"你好 // 不是注释\"; /* 块注释\n多行 */\r\nlet n = 42; // 尾注释\r\n";
    let right = "let   msg = \"你好 // 不是注释\";\nlet n = 42;\n";
    assert_eq!(
        lc_vfs::normalize_text_for_rules(left, &rules),
        lc_vfs::normalize_text_for_rules(right, &rules)
    );
}

#[test]
fn benchmark_10000_files_parallel_timestamp_and_blake3_scan() {
    let dir = tempdir().unwrap();
    let left = dir.path().join("bench_left");
    let right = dir.path().join("bench_right");

    const DIRS: usize = 100;
    const FILES_PER_DIR: usize = 100; // 100 * 100 = 10,000 files per side!

    // Populate 10,000 files per side in parallel so test setup is fast.
    (0..DIRS).into_par_iter().for_each(|d| {
        let ld = left.join(format!("dir_{d:03}"));
        let rd = right.join(format!("dir_{d:03}"));
        fs::create_dir_all(&ld).unwrap();
        fs::create_dir_all(&rd).unwrap();

        for f in 0..FILES_PER_DIR {
            let idx = d * FILES_PER_DIR + f;
            let fname = format!("file_{f:03}.txt");
            let payload = format!("LovelyCompare payload line for item #{idx:05}\n");

            if idx % 200 == 0 {
                // 50 left-only files
                fs::write(ld.join(&fname), payload.as_bytes()).unwrap();
            } else if idx % 200 == 1 {
                // 50 right-only files
                fs::write(rd.join(&fname), payload.as_bytes()).unwrap();
            } else if idx % 100 == 2 {
                // 100 modified files (same byte length to exercise full BLAKE3 hashing!)
                let right_payload = format!("LovelyCompare MODIFIED line for item #{idx:05}\n");
                fs::write(ld.join(&fname), payload.as_bytes()).unwrap();
                fs::write(rd.join(&fname), right_payload.as_bytes()).unwrap();
            } else {
                // 9,800 identical files
                fs::write(ld.join(&fname), payload.as_bytes()).unwrap();
                fs::write(rd.join(&fname), payload.as_bytes()).unwrap();
            }
        }
    });

    let vfs = LocalFs::new();
    let left_uri = VfsUri::from_local_path(&left);
    let right_uri = VfsUri::from_local_path(&right);
    let cancel = Arc::new(AtomicBool::new(false));

    // 1. TimestampSize parallel scan of 10,000 file pairs
    let ts_opts = ScanOptions {
        rules: ComparisonRules {
            mode: ComparisonMode::TimestampSize,
            timestamp_tolerance_secs: 5,
            respect_gitignore: false,
            exclude_patterns: Vec::new(),
            ..ComparisonRules::default()
        },
        filter: ScanFilterConfig {
            respect_gitignore: false,
            ..Default::default()
        },
    };
    let t0 = Instant::now();
    let ts_res =
        compare_folders(&left_uri, &right_uri, &vfs, &vfs, &ts_opts, |_| {}, &cancel).unwrap();
    let ts_ms = t0.elapsed().as_millis();

    assert_eq!(ts_res.counts.total_files, 10_000);
    assert_eq!(ts_res.counts.left_only, 50);
    assert_eq!(ts_res.counts.right_only, 50);

    // 2. BinaryBlake3 parallel streaming hash scan of 10,000 file pairs
    let b3_opts = ScanOptions {
        rules: ComparisonRules {
            mode: ComparisonMode::BinaryBlake3,
            timestamp_tolerance_secs: 5,
            respect_gitignore: false,
            exclude_patterns: Vec::new(),
            ..ComparisonRules::default()
        },
        filter: ScanFilterConfig {
            respect_gitignore: false,
            ..Default::default()
        },
    };
    let t1 = Instant::now();
    let b3_res =
        compare_folders(&left_uri, &right_uri, &vfs, &vfs, &b3_opts, |_| {}, &cancel).unwrap();
    let b3_ms = t1.elapsed().as_millis();

    assert_eq!(b3_res.counts.total_files, 10_000);
    assert_eq!(b3_res.counts.same, 9_800);
    assert_eq!(b3_res.counts.left_only, 50);
    assert_eq!(b3_res.counts.right_only, 50);
    assert_eq!(b3_res.counts.different, 100);
    assert_eq!(b3_res.rows.len(), 10_100); // 100 dirs + 10,000 files

    eprintln!(
        "[lc-vfs 10k-file benchmark] TimestampSize: {} ms | BinaryBlake3: {} ms (10,000 pairs, {} same, {} diff, {} L-only, {} R-only)",
        ts_ms,
        b3_ms,
        b3_res.counts.same,
        b3_res.counts.different,
        b3_res.counts.left_only,
        b3_res.counts.right_only
    );
}

#[test]
fn sync_batched_zip_mirror_and_streaming_archive_to_local_transfer() {
    use lc_vfs::{VfsRouter, compare_folders_with_router};
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    let dir = tempdir().unwrap();
    let src_dir = dir.path().join("src_tree");
    fs::create_dir_all(src_dir.join("sub")).unwrap();
    for i in 0..25u32 {
        fs::write(
            src_dir.join(format!("sub/file_{i:02}.txt")),
            format!("synced content #{i:02}\n"),
        )
        .unwrap();
    }
    fs::write(src_dir.join("keep.txt"), b"updated keep payload").unwrap();

    // Create target ZIP with 1 outdated file and an orphan implicit directory (`orphan_dir/old.txt`).
    let target_zip = dir.path().join("target.zip");
    {
        use std::io::Write as _;
        let mut w = ZipWriter::new(fs::File::create(&target_zip).unwrap());
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        w.start_file("keep.txt", opts).unwrap();
        w.write_all(b"old keep").unwrap();
        w.start_file("orphan_dir/old.txt", opts).unwrap();
        w.write_all(b"orphan to delete").unwrap();
        w.finish().unwrap();
    }

    let router = VfsRouter::new();
    let cancel = Arc::new(AtomicBool::new(false));
    let left_uri = VfsUri::from_local_path(&src_dir);
    let right_uri = VfsUri::zip(&target_zip, "");

    let cmp = compare_folders_with_router(
        &left_uri,
        &right_uri,
        &router,
        &ScanOptions::default()
            .with_mode(ComparisonMode::BinaryBlake3)
            .with_gitignore(false),
        |_| {},
        &cancel,
    )
    .unwrap();

    let mirror_opts = SyncOptions {
        direction: SyncDirection::MirrorLeftToRight,
        use_trash: false,
        require_dry_run_preview: true,
        preserve_timestamps: true,
        delete_orphans: true,
    };
    let mut plan = plan_sync(&cmp.root, &mirror_opts);
    plan.confirm_preview();

    let report = execute_sync(&plan, &router, &router, &mirror_opts, |_| {}, &cancel).unwrap();
    assert_eq!(report.failed, 0);
    assert_eq!(report.copied, 25);
    assert_eq!(report.updated, 1);
    assert!(report.deleted >= 1);

    // Re-compare after single-repack batch sync: ZERO differences!
    let after = compare_folders_with_router(
        &left_uri,
        &right_uri,
        &router,
        &ScanOptions::default()
            .with_mode(ComparisonMode::BinaryBlake3)
            .with_gitignore(false),
        |_| {},
        &cancel,
    )
    .unwrap();
    assert_eq!(after.counts.total_differences(), 0);
    assert_eq!(after.counts.same, 26);

    // Streaming archive -> local directory sync (exercises `open_read -> write_stream` + atomic update).
    let dst_dir = dir.path().join("dst_tree");
    fs::create_dir_all(&dst_dir).unwrap();
    fs::write(dst_dir.join("keep.txt"), b"stale local file").unwrap();

    let cmp2 = compare_folders_with_router(
        &right_uri,
        &VfsUri::from_local_path(&dst_dir),
        &router,
        &ScanOptions::default()
            .with_mode(ComparisonMode::BinaryBlake3)
            .with_gitignore(false),
        |_| {},
        &cancel,
    )
    .unwrap();
    let mut plan2 = plan_sync(&cmp2.root, &mirror_opts);
    plan2.confirm_preview();
    let rep2 = execute_sync(&plan2, &router, &router, &mirror_opts, |_| {}, &cancel).unwrap();
    assert_eq!(rep2.failed, 0);
    assert_eq!(rep2.copied, 25);
    assert_eq!(rep2.updated, 1);
    assert_eq!(
        fs::read(dst_dir.join("keep.txt")).unwrap(),
        b"updated keep payload"
    );

    // Binary probe in `RulesBasedText` mode distinguishes identical & differing binary files via streaming.
    let bin_l = dir.path().join("bin_l");
    let bin_r = dir.path().join("bin_r");
    fs::create_dir_all(&bin_l).unwrap();
    fs::create_dir_all(&bin_r).unwrap();
    let mut big_a = vec![0x5Au8; 32 * 1024];
    big_a[16] = 0x00; // NUL byte in first 8 KiB probe
    let mut big_b = big_a.clone();
    big_b[24 * 1024] = 0xFF; // differs AFTER 8 KiB probe!
    fs::write(bin_l.join("same.bin"), &big_a).unwrap();
    fs::write(bin_r.join("same.bin"), &big_a).unwrap();
    fs::write(bin_l.join("diff.bin"), &big_a).unwrap();
    fs::write(bin_r.join("diff.bin"), &big_b).unwrap();

    let rules_cmp = compare_folders(
        &VfsUri::from_local_path(&bin_l),
        &VfsUri::from_local_path(&bin_r),
        &router,
        &router,
        &ScanOptions::default()
            .with_mode(ComparisonMode::RulesBasedText)
            .with_gitignore(false),
        |_| {},
        &cancel,
    )
    .unwrap();
    assert_eq!(
        rules_cmp.root.find_by_path("same.bin").unwrap().status,
        ItemStatus::Equal
    );
    assert_eq!(
        rules_cmp.root.find_by_path("diff.bin").unwrap().status,
        ItemStatus::BinaryDifferent
    );
}
