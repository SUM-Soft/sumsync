//! Regression tests for GitHub Issue #133 (`LocalEndpoint` TOCTOU, lock-retry, scan/scale safety).
//!
//! Covers:
//! 1. Fail-closed handling on mid-scan vanished subdirectory (I10).
//! 2. Windows `retry_windows_lock` re-verifying `ExpectedEntryState` before every retry (I2/I12).
//! 3. Windows locked source files (`share_mode(0)`) retrying boundedly on `read_stream` / `compute_hash`
//!    and mapping sharing/lock violations away from `StorageError::Permanent`.
//! 4. Safe error-path temp cleanup refusing to unlink outside swapped symlink/junction ancestors (I12).
//! 5. Root-swap detection (symlink/junction/identity swap after `LocalEndpoint::new`) and
//!    concurrent ancestor-swap stress asserting zero outside-root touches.
//! 6. Same-size/same-mtime replacement detection via `expected_hash` (FAT32 volatile `file_id`)
//!    and full-precision `etag` (`mtime_ns`/`ctime_ns` / Windows `ChangeTime`).
//! 7. Deep nesting (600 nested directories) without stack overflow (iterative heap stack).

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sumsync_model::{
    EndpointCapabilities, ExpectedEntryState, HashAlgorithm, RelPath, VerifyPolicy,
};
#[cfg(windows)]
use sumsync_storage::LockRetryConfig;
use sumsync_storage::{
    CaseProbeOps, CheckpointCallback, LocalEndpoint, PreCommitHook, ScanResult, StorageEndpoint,
    StorageError, compute_bytes_hash,
};
use tokio::io::AsyncReadExt;

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "sumsync_i133_storage_{tag}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(LocalEndpoint::to_extended_path(&self.path));
    }
}

fn rp(s: &str) -> RelPath {
    RelPath::new(s).expect("valid RelPath")
}

#[cfg(windows)]
fn create_junction(link: &Path, target: &Path) -> bool {
    use std::process::Command;
    Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .is_ok_and(|o| o.status.success())
}

#[cfg(unix)]
fn create_dir_symlink(link: &Path, target: &Path) -> bool {
    std::os::unix::fs::symlink(target, link).is_ok()
}

#[cfg(windows)]
fn create_dir_link_best_effort(link: &Path, target: &Path) -> bool {
    create_junction(link, target) || std::os::windows::fs::symlink_dir(target, link).is_ok()
}

#[cfg(unix)]
fn create_dir_link_best_effort(link: &Path, target: &Path) -> bool {
    create_dir_symlink(link, target)
}

#[tokio::test]
async fn item1_mid_scan_rename_and_delete_fail_closed_instead_of_empty_dir() {
    let dir = TestDir::new("mid_scan_rename");
    let z_dir = dir.path().join("z_dir");
    let a_dir = dir.path().join("a_dir");
    fs::create_dir_all(&z_dir).unwrap();
    fs::write(z_dir.join("secret.txt"), b"important-data").unwrap();
    fs::create_dir_all(&a_dir).unwrap();

    // Stress concurrent `z_dir -> moved_dir` and `moved_dir -> z_dir` while scanning:
    // ANY completed `Ok(ScanResult::Full { snapshot, .. })` MUST NOT report `z_dir` as an empty
    // directory with zero `ScanIssue`s!
    let ep = LocalEndpoint::new("scan-race", dir.path()).expect("open endpoint");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let root_bg = dir.path().to_path_buf();
    let mutator = std::thread::spawn(move || {
        let mut flipped = false;
        while !stop_bg.load(Ordering::Relaxed) {
            let from = if flipped {
                root_bg.join("a_renamed")
            } else {
                root_bg.join("z_dir")
            };
            let to = if flipped {
                root_bg.join("z_dir")
            } else {
                root_bg.join("a_renamed")
            };
            if fs::rename(&from, &to).is_ok() {
                flipped = !flipped;
            }
            std::thread::yield_now();
        }
    });

    let z_rel = rp("z_dir");
    let z_child = rp("z_dir/secret.txt");
    let a_renamed = rp("a_renamed");
    let a_renamed_child = rp("a_renamed/secret.txt");
    let mut saw_transient_abort = false;

    for _ in 0..200 {
        match ep.scan(None).await {
            Ok(ScanResult::Full { snapshot, .. }) => {
                if snapshot.entries.contains_key(&z_rel) && !snapshot.entries.contains_key(&z_child)
                {
                    stop.store(true, Ordering::Relaxed);
                    let _ = mutator.join();
                    panic!(
                        "I10 violation: scan returned empty z_dir without aborting! issues={:?}",
                        snapshot.issues
                    );
                }
                if snapshot.entries.contains_key(&a_renamed)
                    && !snapshot.entries.contains_key(&a_renamed_child)
                {
                    stop.store(true, Ordering::Relaxed);
                    let _ = mutator.join();
                    panic!(
                        "I10 violation: scan returned empty a_renamed without aborting! issues={:?}",
                        snapshot.issues
                    );
                }
            }
            Ok(ScanResult::Delta(_)) => {
                stop.store(true, Ordering::Relaxed);
                let _ = mutator.join();
                panic!("unexpected delta scan result from LocalEndpoint");
            }
            Err(StorageError::Transient(_)) => {
                saw_transient_abort = true;
            }
            Err(other) => {
                stop.store(true, Ordering::Relaxed);
                let _ = mutator.join();
                panic!("unexpected scan error during mid-scan rename: {other:?}");
            }
        }
    }

    stop.store(true, Ordering::Relaxed);
    let _ = mutator.join();
    // Informative assertion: we don't fail if OS scheduling never hit the narrow window,
    // though on typical runs `saw_transient_abort` is frequently true.
    let _ = saw_transient_abort;
}

#[tokio::test]
async fn item5_root_swap_with_link_or_different_dir_is_rejected() {
    let parent = TestDir::new("root_swap");
    let root = parent.path().join("sync_root");
    let outside = parent.path().join("outside");
    let swapped = parent.path().join("sync_root_moved");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.txt"), b"outside-secret").unwrap();

    let ep = LocalEndpoint::new("root-swap", &root).expect("open endpoint");

    // 1. Replace root with a different real directory (different identity).
    fs::rename(&root, &swapped).unwrap();
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("fake.txt"), b"fake").unwrap();
    assert!(
        matches!(ep.scan(None).await, Err(StorageError::RootUnavailable(_))),
        "replacing root with a different directory must fail scan with RootUnavailable"
    );
    assert!(
        matches!(ep.probe_root().await, Err(StorageError::RootUnavailable(_))),
        "replacing root with a different directory must fail probe_root with RootUnavailable"
    );
    let probe_rel = rp(".sumsync.caseprobe.a");
    assert!(matches!(
        ep.probe_write(&probe_rel, b"x").await,
        Err(StorageError::RootUnavailable(_))
    ));
    assert!(matches!(
        ep.probe_read(&probe_rel).await,
        Err(StorageError::RootUnavailable(_))
    ));
    assert!(matches!(
        ep.probe_exists(&probe_rel).await,
        Err(StorageError::RootUnavailable(_))
    ));
    assert!(matches!(
        ep.probe_remove(&probe_rel).await,
        Err(StorageError::RootUnavailable(_))
    ));
    assert!(!root.join(".sumsync.caseprobe.a").exists());
    fs::remove_dir_all(&root).unwrap();

    // 2. Replace root with a symlink/junction pointing to `outside`.
    if create_dir_link_best_effort(&root, &outside) {
        let err = ep.stat(&rp("secret.txt")).await.unwrap_err();
        assert!(
            matches!(err, StorageError::RootUnavailable(_)),
            "replacing root with a symlink/junction must fail with RootUnavailable, got {err:?}"
        );
        assert!(
            matches!(ep.probe_root().await, Err(StorageError::RootUnavailable(_))),
            "replacing root with a symlink/junction must fail probe_root with RootUnavailable"
        );
        assert!(matches!(
            ep.probe_write(&probe_rel, b"x").await,
            Err(StorageError::RootUnavailable(_))
        ));
        assert!(matches!(
            ep.probe_read(&rp("secret.txt")).await,
            Err(StorageError::RootUnavailable(_))
        ));
        assert!(matches!(
            ep.probe_exists(&rp("secret.txt")).await,
            Err(StorageError::RootUnavailable(_))
        ));
        assert!(matches!(
            ep.probe_remove(&rp("secret.txt")).await,
            Err(StorageError::RootUnavailable(_))
        ));
        assert!(outside.join("secret.txt").exists());
        assert!(!outside.join(".sumsync.caseprobe.a").exists());
        let err = ep
            .write_stream(
                "op-escape",
                &rp("pwned.txt"),
                3,
                1_700_000_000_000,
                Box::pin(Cursor::new(&b"bad"[..])),
                Some(&ExpectedEntryState::absent()),
                VerifyPolicy::StreamHash,
                None,
                CheckpointCallback::noop(),
                PreCommitHook::noop(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::RootUnavailable(_)));
        assert!(!outside.join("pwned.txt").exists());
        let _ = fs::remove_dir(&root).or_else(|_| fs::remove_file(&root));
    }

    // Restore original root so TestDir drops cleanly.
    let _ = fs::rename(&swapped, &root);
}

#[tokio::test]
async fn item4_write_stream_ancestor_swap_does_not_unlink_outside_root() {
    let parent = TestDir::new("ws_ancestor_swap");
    let root = parent.path().join("root");
    let outside = parent.path().join("outside");
    let sub = root.join("sub");
    fs::create_dir_all(&sub).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let ep = LocalEndpoint::new("ws-swap", &root)
        .expect("open endpoint")
        .with_job_id("swapjob1");
    let target = rp("sub/file.txt");
    let temp_name = sumsync_storage::temp_file_name(ep.job8(), "op-swap");
    let outside_decoy = outside.join(&temp_name);
    fs::write(&outside_decoy, b"do-not-delete-outside").unwrap();

    let root_c = root.clone();
    let outside_c = outside.clone();
    let hook = PreCommitHook::new(move || {
        let sub_p = root_c.join("sub");
        let moved_p = root_c.join("sub_orig");
        let out_p = outside_c.clone();
        async move {
            fs::rename(&sub_p, &moved_p).unwrap();
            let linked = create_dir_link_best_effort(&sub_p, &out_p);
            assert!(linked, "failed to create dir symlink/junction in test");
            Ok(None)
        }
    });

    let err = ep
        .write_stream(
            "op-swap",
            &target,
            5,
            1_700_000_000_000,
            Box::pin(Cursor::new(&b"hello"[..])),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            hook,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, StorageError::PermissionDenied(_)),
        "expected PermissionDenied when ancestor was swapped to link, got {err:?}"
    );
    assert_eq!(
        fs::read(&outside_decoy).unwrap(),
        b"do-not-delete-outside",
        "error-path temp cleanup MUST NOT unlink decoy file outside root"
    );
    assert!(
        !outside.join("file.txt").exists(),
        "write_stream MUST NOT commit outside root"
    );

    // Clean up link before TestDir drop.
    let _ = fs::remove_dir(root.join("sub")).or_else(|_| fs::remove_file(root.join("sub")));
}

#[tokio::test]
async fn item6_expected_hash_rejects_same_size_same_mtime_replacement_on_volatile_endpoint() {
    let dir = TestDir::new("expected_hash_fat32");
    let path = dir.path().join("doc.bin");
    let v1 = b"AAAA1111";
    let v2 = b"BBBB2222";
    fs::write(&path, v1).unwrap();
    let v1_mtime = fs::metadata(&path).unwrap().modified().unwrap();

    // Simulate FAT32/exFAT: no file_id emitted.
    let ep = LocalEndpoint::new("fat32", dir.path())
        .expect("open endpoint")
        .with_volatile_file_ids(true);
    let rel = rp("doc.bin");
    let scanned = ep.stat(&rel).await.unwrap().expect("doc.bin exists");
    assert!(scanned.file_id.is_none());

    let mut expected = ExpectedEntryState::from_entry(&scanned);
    expected.expected_hash = Some(compute_bytes_hash(v1, HashAlgorithm::Blake3));
    // Clear etag to model FAT32 where same-tick write can keep identical timestamp/size/no ChangeTime.
    expected.etag = None;

    // In-place same-size overwrite preserving exact mtime.
    let f = fs::OpenOptions::new().write(true).open(&path).unwrap();
    {
        use std::io::Write;
        let mut f = f;
        f.write_all(v2).unwrap();
        f.set_modified(v1_mtime).unwrap();
    }

    let err = ep
        .write_stream(
            "op-overwrite",
            &rel,
            8,
            scanned.mtime_ms,
            Box::pin(Cursor::new(&b"CCCC3333"[..])),
            Some(&expected),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, StorageError::PreconditionFailed { .. }),
        "expected PreconditionFailed from expected_hash guard, got {err:?}"
    );
    assert_eq!(
        fs::read(&path).unwrap(),
        v2,
        "concurrent same-size/same-mtime edit MUST be preserved"
    );
}

#[tokio::test]
async fn item6_same_size_in_place_overwrite_updates_etag_revision() {
    let dir = TestDir::new("same_size_etag");
    let path = dir.path().join("doc.txt");
    let v1 = b"version1";
    let v2 = b"version2";
    fs::write(&path, v1).unwrap();
    let v1_mtime = fs::metadata(&path).unwrap().modified().unwrap();

    let ep = LocalEndpoint::new("local", dir.path()).expect("open endpoint");
    let rel = rp("doc.txt");
    let before = ep.stat(&rel).await.unwrap().expect("doc.txt exists");
    assert!(
        before.etag.is_some(),
        "LocalEndpoint must populate high-precision etag for regular files"
    );

    // Ensure distinct change-time tick where OS clock is coarse.
    std::thread::sleep(Duration::from_millis(5));
    let mut f = fs::OpenOptions::new().write(true).open(&path).unwrap();
    {
        use std::io::Write;
        f.write_all(v2).unwrap();
        f.set_modified(v1_mtime).unwrap();
    }
    drop(f);

    let after = ep.stat(&rel).await.unwrap().expect("doc.txt exists");
    assert_eq!(before.size, after.size);
    assert_eq!(before.mtime_ms, after.mtime_ms);
    assert_ne!(
        before.etag, after.etag,
        "same-size/same-mtime in-place edit MUST rotate local etag via ctime/ChangeTime"
    );

    let err = ep
        .write_stream(
            "op-stale",
            &rel,
            8,
            before.mtime_ms,
            Box::pin(Cursor::new(&b"version3"[..])),
            Some(&ExpectedEntryState::from_entry(&before)),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::PreconditionFailed { .. }));
    assert_eq!(fs::read(&path).unwrap(), v2);
}

#[tokio::test]
async fn item7_deeply_nested_tree_scans_and_cleans_temps_without_stack_overflow() {
    struct DeepCleanup<'a>(&'a Path);
    impl Drop for DeepCleanup<'_> {
        fn drop(&mut self) {
            let _ = LocalEndpoint::remove_dir_tree_nofollow(self.0, "versions", "deep");
        }
    }

    let dir = TestDir::new("deep_nest_600");
    let _cleanup = DeepCleanup(dir.path());
    let depth = 600usize;
    let mut segs: Vec<String> = Vec::with_capacity(depth + 2);
    segs.push("versions".to_owned());
    segs.push("deep".to_owned());
    for i in 0..depth {
        segs.push(format!("d{i}"));
    }
    let deep_dir = RelPath::from_segments(segs.iter().map(String::as_str))
        .expect("build 600-level deep RelPath");
    let leaf_rel = deep_dir.join_path(&rp("leaf.txt"));

    let ep = LocalEndpoint::new("deep", dir.path())
        .expect("open endpoint")
        .with_job_id("deepjob1");
    let temp_name = sumsync_storage::temp_file_name(ep.job8(), "op-deep");
    let temp_rel = deep_dir.join_path(&rp(&temp_name));

    ep.create_dir_all(&deep_dir)
        .await
        .expect("create 600-level deep directory via dirfd-safe API");
    ep.write_stream(
        "op-leaf",
        &leaf_rel,
        7,
        1_700_000_000_000,
        Box::pin(Cursor::new(&b"deep-ok"[..])),
        Some(&ExpectedEntryState::absent()),
        VerifyPolicy::StreamHash,
        None,
        CheckpointCallback::noop(),
        PreCommitHook::noop(),
    )
    .await
    .expect("write deep leaf via dirfd-safe API");
    ep.probe_write(&temp_rel, b"partial")
        .await
        .expect("write deep temp via dirfd-safe API");

    let ScanResult::Full { snapshot, .. } = ep.scan(None).await.expect("iterative scan succeeds")
    else {
        panic!("expected full scan");
    };
    assert!(
        snapshot.entries.len() > depth + 2,
        "expected at least {} entries in deep tree, got {}",
        depth + 3,
        snapshot.entries.len()
    );

    let removed = ep
        .cleanup_temp_files(None)
        .await
        .expect("iterative cleanup succeeds");
    assert_eq!(removed, 1);
    assert!(ep.stat(&temp_rel).await.expect("stat temp").is_none());
    assert!(ep.stat(&leaf_rel).await.expect("stat leaf").is_some());

    let removed_tree = LocalEndpoint::remove_dir_tree_nofollow(dir.path(), "versions", "deep")
        .expect("remove deep tree via dirfd-safe API");
    assert!(removed_tree);
}

#[cfg(windows)]
#[tokio::test]
async fn item2_windows_retry_lock_reverifies_expected_state_before_retry() {
    use std::io::{Seek, SeekFrom, Write};
    use std::os::windows::fs::OpenOptionsExt;

    let dir = TestDir::new("win_reverify_lock");
    let target_path = dir.path().join("target.txt");
    fs::write(&target_path, b"original-v1").unwrap();

    let retry = LockRetryConfig::new(20, Duration::from_millis(25), Duration::from_millis(80));
    let ep = LocalEndpoint::new("win-lock", dir.path())
        .expect("open endpoint")
        .with_lock_retry_config(retry);
    let rel = rp("target.txt");
    let initial = ep.stat(&rel).await.unwrap().expect("target exists");

    // Open target with share_mode(0) (exclusive handle) so initial MoveFileExW fails with
    // ERROR_ACCESS_DENIED/ERROR_SHARING_VIOLATION and enters retry backoff.
    let mut exclusive = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&target_path)
        .expect("open target exclusively");

    // Synchronize the mutator with Phase 4 (`PreCommitHook`) so slow Phase 3 `sync_all()` calls
    // under parallel CI load cannot let `modifier` race ahead of `verify_target()`.
    let (pre_commit_tx, pre_commit_rx) = std::sync::mpsc::channel();
    let hook = PreCommitHook::new(move || async move {
        let _ = pre_commit_tx.send(());
        Ok(None)
    });

    let modifier = std::thread::spawn(move || {
        if pre_commit_rx.recv_timeout(Duration::from_secs(5)).is_ok() {
            std::thread::sleep(Duration::from_millis(120));
        }
        exclusive.seek(SeekFrom::Start(0)).unwrap();
        exclusive.set_len(0).unwrap();
        exclusive.write_all(b"external-v2").unwrap();
        exclusive.flush().unwrap();
        exclusive.sync_all().unwrap();
        drop(exclusive);
    });

    let err = ep
        .write_stream(
            "op-overwrite-locked",
            &rel,
            11,
            initial.mtime_ms,
            Box::pin(Cursor::new(&b"sumsync-bad"[..])),
            Some(&ExpectedEntryState::from_entry(&initial)),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            hook,
        )
        .await
        .unwrap_err();
    modifier.join().unwrap();

    assert!(
        matches!(err, StorageError::PreconditionFailed { .. }),
        "retry_windows_lock MUST re-verify ExpectedEntryState and return PreconditionFailed, got {err:?}"
    );
    assert_eq!(
        fs::read(&target_path).unwrap(),
        b"external-v2",
        "external edits written under the exclusive lock MUST be preserved"
    );
}

#[cfg(windows)]
#[tokio::test]
async fn item3_windows_locked_source_retries_boundedly_on_read_and_hash() {
    use std::os::windows::fs::OpenOptionsExt;

    let dir = TestDir::new("win_locked_source");
    let src_path = dir.path().join("locked_src.txt");
    let payload = b"hello-after-unlock";
    fs::write(&src_path, payload).unwrap();

    let retry = LockRetryConfig::new(10, Duration::from_millis(20), Duration::from_millis(60));
    let ep = LocalEndpoint::new("win-src", dir.path())
        .expect("open endpoint")
        .with_lock_retry_config(retry);
    let rel = rp("locked_src.txt");

    // 1. Transient lock released mid-retry: read_stream succeeds cleanly.
    let lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&src_path)
        .expect("open source exclusively");
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(45));
        drop(lock);
    });
    let mut reader = ep
        .read_stream(&rel, 0)
        .await
        .expect("read_stream retries past transient lock");
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).await.unwrap();
    drop(reader);
    releaser.join().unwrap();
    assert_eq!(buf, payload);

    // 2. Persistent lock across all attempts: compute_hash returns TargetLocked (NOT Permanent).
    let short_retry = LockRetryConfig::new(3, Duration::from_millis(10), Duration::from_millis(20));
    let ep_short = ep.clone().with_lock_retry_config(short_retry);
    let _held = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&src_path)
        .expect("hold exclusive lock");
    let err = ep_short
        .compute_hash(&rel, HashAlgorithm::Blake3)
        .await
        .unwrap_err();
    assert!(
        matches!(err, StorageError::TargetLocked(_)),
        "persistently locked Windows source MUST return TargetLocked (not Permanent), got {err:?}"
    );
}

#[tokio::test]
async fn item1_mid_scan_delete_never_returns_empty_z_dir() {
    let parent = TestDir::new("mid_scan_delete");
    let root = parent.path().join("root");
    let z_dir = root.join("z_dir");
    let a_dir = root.join("a_dir");
    fs::create_dir_all(&a_dir).unwrap();
    fs::create_dir_all(&z_dir).unwrap();
    for i in 0..32 {
        fs::write(a_dir.join(format!("filler_{i:02}.txt")), b"scan-work").unwrap();
    }
    for i in 0..8 {
        fs::write(z_dir.join(format!("file_{i}.txt")), b"keep-me").unwrap();
    }

    let ep = LocalEndpoint::new("scan-del", &root).expect("open endpoint");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let root_bg = root.clone();
    let mutator = std::thread::spawn(move || {
        let mut present = true;
        let mut seq = 0u64;
        while !stop_bg.load(Ordering::Relaxed) {
            seq += 1;
            let z = root_bg.join("z_dir");
            let parked = root_bg.parent().unwrap().join(format!("z_trash_{seq}"));
            if present {
                // Move atomically outside the root first so `z_dir` never legitimately exists
                // empty while its children are being unlinked.
                if fs::rename(&z, &parked).is_ok() {
                    let _ = fs::remove_dir_all(&parked);
                    present = false;
                }
            } else if fs::create_dir_all(&parked).is_ok() {
                for i in 0..8 {
                    let _ = fs::write(parked.join(format!("file_{i}.txt")), b"keep-me");
                }
                if fs::rename(&parked, &z).is_ok() {
                    present = true;
                } else {
                    let _ = fs::remove_dir_all(&parked);
                }
            }
            std::thread::yield_now();
        }
    });

    let z_rel = rp("z_dir");
    let z_prefix = "z_dir/";
    for _ in 0..150 {
        match ep.scan(None).await {
            Ok(ScanResult::Full { snapshot, .. }) => {
                if snapshot.entries.contains_key(&z_rel) {
                    let child_count = snapshot
                        .entries
                        .keys()
                        .filter(|p| p.as_str().starts_with(z_prefix))
                        .count();
                    assert!(
                        child_count > 0,
                        "I10 violation: mid-scan delete returned empty z_dir without aborting! issues={:?}",
                        snapshot.issues
                    );
                }
            }
            Ok(ScanResult::Delta(_)) => {
                stop.store(true, Ordering::Relaxed);
                let _ = mutator.join();
                panic!("unexpected delta result");
            }
            Err(StorageError::Transient(_)) => {}
            Err(other) => {
                stop.store(true, Ordering::Relaxed);
                let _ = mutator.join();
                panic!("unexpected scan error during mid-scan delete: {other:?}");
            }
        }
    }

    stop.store(true, Ordering::Relaxed);
    let _ = mutator.join();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn item5_concurrent_ancestor_swap_stress_never_touches_outside_root() {
    let parent = TestDir::new("ancestor_swap_stress");
    let root = parent.path().join("root");
    let outside = parent.path().join("outside");
    let sub_real = root.join("sub_real");
    let sub = root.join("sub");
    fs::create_dir_all(&sub_real).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("sentinel.txt"), b"outside-untouched").unwrap();

    let ep = LocalEndpoint::new("stress", &root)
        .expect("open endpoint")
        .with_job_id("stress01");
    let temp_name = sumsync_storage::temp_file_name(ep.job8(), "op-temp");
    fs::write(outside.join(&temp_name), b"outside-temp-untouched").unwrap();

    fs::rename(&sub_real, &sub).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let root_bg = root.clone();
    let out_bg = outside.clone();
    let swapper = std::thread::spawn(move || {
        let mut is_link = false;
        while !stop_bg.load(Ordering::Relaxed) {
            let sub_p = root_bg.join("sub");
            let parked = root_bg.join("sub_real");
            if is_link {
                let _ = fs::remove_dir(&sub_p).or_else(|_| fs::remove_file(&sub_p));
                if fs::rename(&parked, &sub_p).is_ok() {
                    is_link = false;
                }
            } else if fs::rename(&sub_p, &parked).is_ok() {
                if create_dir_link_best_effort(&sub_p, &out_bg) {
                    is_link = true;
                } else {
                    let _ = fs::rename(&parked, &sub_p);
                }
            }
            std::thread::yield_now();
        }
        // Clean up any dangling link before thread exits.
        if is_link {
            let _ = fs::remove_dir(root_bg.join("sub"))
                .or_else(|_| fs::remove_file(root_bg.join("sub")));
        }
    });

    for i in 0..80 {
        let p = rp(&format!("sub/file_{i}.txt"));
        // On Unix, `write_stream` commits via `renameat` on verified dirfds (zero path-based swap
        // window). On Windows, Win32 `MoveFileExW` resolves source and destination in two separate
        // kernel lookups (documented residual race window in `docs/specs/storage.md` §4.1(4)), so
        // abort in `PreCommitHook` to still stress-test `open_temp_file_exclusive_contained` +
        // `cleanup_temp_verified` concurrently against the junction-swapper without racing
        // `MoveFileExW`.
        #[cfg(unix)]
        let hook = PreCommitHook::noop();
        #[cfg(windows)]
        let hook = PreCommitHook::new(|| async {
            Err(StorageError::Transient(
                "abort before MoveFileExW in Windows junction-swap stress test".to_owned(),
            ))
        });
        let _ = ep
            .write_stream(
                &format!("op-{i}"),
                &p,
                4,
                1_700_000_000_000,
                Box::pin(Cursor::new(&b"data"[..])),
                None,
                VerifyPolicy::StreamHash,
                None,
                CheckpointCallback::noop(),
                hook,
            )
            .await;
        let _ = ep.stat(&rp("sub/sentinel.txt")).await;
        // Win32 `fs::create_dir` has a documented residual path-based window between ancestor
        // verification and `CreateDirectoryW`; run the concurrent `create_dir_all` mutation stress
        // on Unix where `mkdirat` is dirfd-anchored.
        #[cfg(unix)]
        let _ = ep.create_dir_all(&rp("sub/nested")).await;
        let _ = ep.cleanup_temp_files(None).await;
        let _ = ep
            .delete_entry_if_unchanged(
                &rp("sub/sentinel.txt"),
                &ExpectedEntryState {
                    exists: true,
                    kind: Some(sumsync_model::EntryKind::File),
                    size: None,
                    mtime_ms: None,
                    file_id: None,
                    etag: None,
                    ctag: None,
                    expected_hash: None,
                },
            )
            .await;
    }

    stop.store(true, Ordering::Relaxed);
    let _ = swapper.join();

    // Assert zero outside-root files were created, modified, or deleted.
    assert_eq!(
        fs::read(outside.join("sentinel.txt")).unwrap(),
        b"outside-untouched",
        "concurrent ancestor swap MUST NOT delete or modify outside sentinel"
    );
    assert_eq!(
        fs::read(outside.join(&temp_name)).unwrap(),
        b"outside-temp-untouched",
        "concurrent ancestor swap MUST NOT unlink outside temp decoy"
    );
    assert!(
        !outside.join("nested").exists(),
        "concurrent ancestor swap MUST NOT create directory outside root"
    );
    let mut outside_entries: Vec<String> = fs::read_dir(&outside)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    outside_entries.sort();
    let mut expected_entries = vec!["sentinel.txt".to_owned(), temp_name];
    expected_entries.sort();
    assert_eq!(
        outside_entries, expected_entries,
        "concurrent ancestor swap MUST NOT create any extra files outside root"
    );
}

#[test]
fn remove_dir_tree_nofollow_rejects_traversal_segments_and_symlinked_root() {
    let parent = TestDir::new("rm_tree_guard");
    let outside = parent.path().join("outside");
    let outside_bucket = outside.join("versions").join("bucket");
    fs::create_dir_all(&outside_bucket).unwrap();
    fs::write(outside_bucket.join("keep.txt"), b"must-survive").unwrap();

    for bad in ["", ".", "..", "a/b", "a\\b", "bad\0name"] {
        assert!(
            matches!(
                LocalEndpoint::remove_dir_tree_nofollow(&outside, bad, "bucket"),
                Err(StorageError::Permanent(_))
            ),
            "expected Permanent error for folder_name={bad:?}"
        );
        assert!(
            matches!(
                LocalEndpoint::remove_dir_tree_nofollow(&outside, "versions", bad),
                Err(StorageError::Permanent(_))
            ),
            "expected Permanent error for bucket_name={bad:?}"
        );
    }

    let linked_root = parent.path().join("linked_root");
    if create_dir_link_best_effort(&linked_root, &outside) {
        let removed = LocalEndpoint::remove_dir_tree_nofollow(&linked_root, "versions", "bucket")
            .expect("symlinked root must fail closed without error");
        assert!(
            !removed,
            "remove_dir_tree_nofollow must refuse symlinked/junctioned root"
        );
    }
    assert_eq!(
        fs::read(outside_bucket.join("keep.txt")).unwrap(),
        b"must-survive"
    );
}

#[tokio::test]
async fn warm_case_insensitive_probe_detects_same_jiffy_external_file_and_hardlinks() {
    let dir = TestDir::new("warm_ci_external_and_hardlink");
    let orig = dir.path().join("alpha.txt");
    let link = dir.path().join("beta.txt");
    fs::write(&orig, b"shared-payload").unwrap();
    let has_hardlink = fs::hard_link(&orig, &link).is_ok();

    let caps = if cfg!(windows) {
        EndpointCapabilities::windows_ntfs()
    } else {
        EndpointCapabilities::macos_apfs()
    };
    let ep = LocalEndpoint::new("warm-ci", dir.path())
        .expect("open endpoint")
        .with_capabilities(caps);

    // Warm scan seeds `DirCaseSummary` for the root directory.
    let _ = ep.scan(None).await.expect("warm scan succeeds");

    // 1. Externally create a new file immediately after `scan()` (potentially within the same
    //    coarse filesystem timestamp tick / Linux 4 ms jiffy) and confirm `stat` + `read_stream`
    //    never falsely report it as absent.
    let ext_path = dir.path().join("same_jiffy_external.txt");
    fs::write(&ext_path, b"external-bytes").unwrap();

    let ext_rel = rp("same_jiffy_external.txt");
    let st = ep
        .stat(&ext_rel)
        .await
        .expect("stat external file ok")
        .expect("same-jiffy external file MUST be visible via stat()");
    assert_eq!(st.size, 14);

    let mut reader = ep
        .read_stream(&ext_rel, 0)
        .await
        .expect("read_stream external file ok");
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).await.unwrap();
    assert_eq!(buf, b"external-bytes");

    // 2. Both names of a hardlinked file (`st_nlink > 1`) MUST resolve cleanly on warm
    //    case-insensitive probes (macOS `F_GETPATH` can return another link's basename).
    if has_hardlink {
        for name in ["alpha.txt", "beta.txt"] {
            let rel = rp(name);
            let entry = ep
                .stat(&rel)
                .await
                .expect("stat hardlink ok")
                .unwrap_or_else(|| panic!("hardlink '{name}' MUST resolve via stat()"));
            assert_eq!(entry.size, 14);
        }
    }
}
