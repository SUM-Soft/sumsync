use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use sumsync_model::{
    CaseFoldingMode, EndpointCapabilities, EntryKind, ExpectedEntryState, FilterRules,
    HashAlgorithm, RelPath, ScanIssue, SymlinkPolicy, VerifyPolicy,
};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, LocalEndpoint, PreCommitHook, ScanOptions, ScanResult,
    StorageEndpoint, StorageError, TMP_PREFIX, case_file_name, compute_bytes_hash, job_prefix,
    swap_file_name, temp_file_name,
};
use tokio::io::AsyncReadExt;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn rel(path: &str) -> RelPath {
    RelPath::new(path).expect("valid RelPath")
}

fn stream_of(bytes: &'static [u8]) -> BoxAsyncRead {
    Box::pin(Cursor::new(bytes))
}

fn stream_vec(bytes: Vec<u8>) -> BoxAsyncRead {
    Box::pin(Cursor::new(bytes))
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "sumsync_local_{prefix}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let extended = LocalEndpoint::to_extended_path(&self.path);
        let _ = fs::remove_dir_all(&extended);
    }
}

/// Helper to create an OS symlink in tests; returns `false` ONLY on unprivileged Windows hosts
/// that lack Developer Mode / `SeCreateSymbolicLinkPrivilege` (`ERROR_PRIVILEGE_NOT_HELD`).
fn try_create_file_symlink(link: &Path, target: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).expect("create POSIX file symlink");
        true
    }
    #[cfg(windows)]
    {
        match std::os::windows::fs::symlink_file(target, link) {
            Ok(()) => true,
            Err(err) if err.raw_os_error() == Some(1314) => {
                eprintln!(
                    "SKIPPING Windows symlink assertion: ERROR_PRIVILEGE_NOT_HELD (enable Developer Mode or run elevated)"
                );
                false
            }
            Err(err) => panic!(
                "unexpected error creating Windows file symlink '{}' -> '{}': {err}",
                link.display(),
                target.display()
            ),
        }
    }
}

fn try_create_dir_symlink(link: &Path, target: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).expect("create POSIX dir symlink");
        true
    }
    #[cfg(windows)]
    {
        match std::os::windows::fs::symlink_dir(target, link) {
            Ok(()) => true,
            Err(err) if err.raw_os_error() == Some(1314) => {
                eprintln!(
                    "SKIPPING Windows dir symlink assertion: ERROR_PRIVILEGE_NOT_HELD (enable Developer Mode or run elevated)"
                );
                false
            }
            Err(err) => panic!(
                "unexpected error creating Windows dir symlink '{}' -> '{}': {err}",
                link.display(),
                target.display()
            ),
        }
    }
}

// ============================================================================
// 1. Atomic Writes, Durability, PreCommitHook, VerifyReadBack, & O_EXCL
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn atomic_write_durability_verify_readback_and_pre_commit_abort() {
    let dir = TempDir::new("atomic_write");
    let ep = LocalEndpoint::new("local", dir.path())
        .expect("open LocalEndpoint")
        .with_job_id("JobAlpha-1234");
    let job8 = job_prefix("JobAlpha-1234");

    ep.create_dir_all(&rel("nested/sub"))
        .await
        .expect("create nested dirs");

    let payload = b"SumSync atomic durable payload 0123456789";
    let expected_hash = compute_bytes_hash(payload, HashAlgorithm::Blake3);
    let target_mtime_ms: i64 = 1_700_000_123_000;

    // 1. Create new file with VerifyReadBack + exact mtime_ms
    let r1 = ep
        .write_stream(
            "op-create",
            &rel("nested/sub/doc.bin"),
            payload.len() as u64,
            target_mtime_ms,
            stream_of(payload),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(expected_hash.clone()),
        )
        .await
        .expect("atomic create succeeds");

    assert_eq!(r1.bytes_written, payload.len() as u64);
    assert_eq!(r1.verified_hash, Some(expected_hash.clone()));
    assert_eq!(r1.entry.size, payload.len() as u64);
    assert_eq!(r1.entry.mtime_ms, target_mtime_ms);
    assert_eq!(r1.entry.hash, Some(expected_hash.clone()));
    assert!(
        r1.entry.file_id.is_some(),
        "real ext4/NTFS/APFS root should emit stable file_id"
    );

    // Temp file must NOT remain after commit
    let tmp_name = temp_file_name(&job8, "op-create");
    assert!(!dir.path().join("nested/sub").join(&tmp_name).exists());

    // Stream read from offset 0 and non-zero offset + all 3 hash algorithms
    let mut reader = ep
        .read_stream(&rel("nested/sub/doc.bin"), 0)
        .await
        .expect("read offset 0");
    let mut read_all = Vec::new();
    reader.read_to_end(&mut read_all).await.unwrap();
    assert_eq!(read_all, payload);

    let mut reader_off = ep
        .read_stream(&rel("nested/sub/doc.bin"), 8)
        .await
        .expect("read offset 8");
    let mut read_tail = Vec::new();
    reader_off.read_to_end(&mut read_tail).await.unwrap();
    assert_eq!(read_tail, &payload[8..]);

    for alg in [
        HashAlgorithm::Blake3,
        HashAlgorithm::Sha256,
        HashAlgorithm::QuickXor,
    ] {
        let computed = ep
            .compute_hash(&rel("nested/sub/doc.bin"), alg)
            .await
            .expect("compute_hash");
        assert_eq!(computed, compute_bytes_hash(payload, alg));
    }

    // 2. PreCommitHook runs strictly AFTER temp flush/sync/mtime and BEFORE atomic rename;
    //    aborting inside PreCommitHook leaves live target untouched and cleans temp file.
    let ep_hook = ep.clone();
    let hook_ran = Arc::new(AtomicBool::new(false));
    let hook_flag = Arc::clone(&hook_ran);
    let updated = b"brand-new-content-not-committed";
    let updated_hash = compute_bytes_hash(updated, HashAlgorithm::Blake3);
    let orig_expected = ExpectedEntryState::from_entry(&r1.entry);

    let abort_err = ep
        .write_stream(
            "op-abort",
            &rel("nested/sub/doc.bin"),
            updated.len() as u64,
            1_700_000_555_000,
            stream_of(updated),
            Some(&orig_expected),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || async move {
                // Temp file must exist and hash cleanly during before_commit
                let tmp_hash = ep_hook
                    .compute_temp_hash(
                        "op-abort",
                        &rel("nested/sub/doc.bin"),
                        HashAlgorithm::Blake3,
                    )
                    .await
                    .expect("temp file must exist during before_commit");
                assert_eq!(tmp_hash, updated_hash);

                // Live target must STILL hold original bytes
                let live_hash = ep_hook
                    .compute_hash(&rel("nested/sub/doc.bin"), HashAlgorithm::Blake3)
                    .await
                    .expect("live target hash");
                assert_eq!(live_hash, expected_hash);

                hook_flag.store(true, Ordering::SeqCst);
                Err(StorageError::PreconditionFailed {
                    path: rel("nested/sub/doc.bin"),
                    reason: "source changed mid-read (I12a)".to_owned(),
                })
            }),
        )
        .await
        .unwrap_err();

    assert!(hook_ran.load(Ordering::SeqCst));
    assert!(matches!(abort_err, StorageError::PreconditionFailed { .. }));
    assert_eq!(
        fs::read(dir.path().join("nested/sub/doc.bin")).unwrap(),
        payload
    );
    assert!(
        !dir.path()
            .join("nested/sub")
            .join(temp_file_name(&job8, "op-abort"))
            .exists(),
        "aborted temp file must be cleaned up"
    );

    // 3. VerifyReadBack truly re-reads temp file from disk (catches post-write on-disk corruption!)
    let corrupt_temp_path = dir
        .path()
        .join("nested/sub")
        .join(temp_file_name(&job8, "op-corrupt"));
    let updated_hash_for_corrupt = compute_bytes_hash(updated, HashAlgorithm::Blake3);
    let corrupt_err = ep
        .write_stream(
            "op-corrupt",
            &rel("nested/sub/doc.bin"),
            updated.len() as u64,
            1_700_000_777_000,
            stream_of(updated),
            Some(&orig_expected),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || async move {
                // Simulate silent bit-rot / external tampering of temp file before commit
                fs::write(&corrupt_temp_path, b"CORRUPTED_ON_DISK_TEMP_FILE_XXX")
                    .expect("corrupt temp file on disk");
                Ok(Some(updated_hash_for_corrupt))
            }),
        )
        .await
        .unwrap_err();

    assert!(matches!(
        corrupt_err,
        StorageError::VerificationMismatch { .. }
    ));
    assert_eq!(
        fs::read(dir.path().join("nested/sub/doc.bin")).unwrap(),
        payload,
        "VerifyReadBack failure must NEVER overwrite target"
    );
    assert!(
        !dir.path()
            .join("nested/sub")
            .join(temp_file_name(&job8, "op-corrupt"))
            .exists(),
        "corrupted temp file must be removed"
    );

    // 4. O_EXCL check: pre-existing temp file with same op_id fails cleanly without clobbering
    let pre_existing_tmp = dir
        .path()
        .join("nested/sub")
        .join(temp_file_name(&job8, "op-excl"));
    fs::write(&pre_existing_tmp, b"sentinel").unwrap();

    let excl_err = ep
        .write_stream(
            "op-excl",
            &rel("nested/sub/other.bin"),
            4,
            1_700_000_888_000,
            stream_of(b"test"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(excl_err, StorageError::PreconditionFailed { .. }));
    assert_eq!(fs::read(&pre_existing_tmp).unwrap(), b"sentinel");

    // 5. Byte count mismatch fails with VerificationMismatch and removes temp file
    let size_err = ep
        .write_stream(
            "op-size-mismatch",
            &rel("nested/sub/short.bin"),
            100,
            1_700_000_999_000,
            stream_of(b"too short"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::SizeOnly,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        size_err,
        StorageError::VerificationMismatch { .. }
    ));
    assert!(!dir.path().join("nested/sub/short.bin").exists());
    assert!(
        !dir.path()
            .join("nested/sub")
            .join(temp_file_name(&job8, "op-size-mismatch"))
            .exists()
    );
}

// ============================================================================
// 2. Windows Sharing Violation Retry Backoff & TargetLocked
// ============================================================================

#[cfg(windows)]
#[tokio::test]
#[allow(clippy::too_many_lines, clippy::permissions_set_readonly_false)]
async fn windows_sharing_violation_retries_and_returns_target_locked_or_recovers() {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;
    use std::time::Duration;

    use sumsync_storage::LockRetryConfig;

    let dir = TempDir::new("win_lock");
    let target_rel = rel("locked.txt");
    let target_disk = dir.path().join("locked.txt");

    let ep_fast_fail = LocalEndpoint::new("win", dir.path())
        .unwrap()
        .with_job_id("winlock1")
        .with_lock_retry_config(LockRetryConfig::new(
            3,
            Duration::from_millis(5),
            Duration::from_millis(15),
        ));

    let r1 = ep_fast_fail
        .write_stream(
            "op-seed",
            &target_rel,
            2,
            1_700_000_000_000,
            stream_of(b"v1"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap();

    // Hold an exclusive Windows file handle (share_mode = 0) so MoveFileExW hits ERROR_SHARING_VIOLATION.
    let lock_handle = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&target_disk)
        .expect("acquire exclusive lock");

    let err = ep_fast_fail
        .write_stream(
            "op-locked",
            &target_rel,
            2,
            1_700_000_010_000,
            stream_of(b"v2"),
            Some(&ExpectedEntryState::from_entry(&r1.entry)),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();

    assert!(
        matches!(err, StorageError::TargetLocked(ref p) if p == &target_rel),
        "expected StorageError::TargetLocked, got {err:?}"
    );
    drop(lock_handle);

    // Original content preserved and temp file cleaned up
    assert_eq!(fs::read(&target_disk).unwrap(), b"v1");
    assert!(
        !dir.path()
            .join(temp_file_name(ep_fast_fail.job8(), "op-locked"))
            .exists()
    );

    // Transient lock released mid-backoff must succeed on retry
    let ep_recover = ep_fast_fail
        .clone()
        .with_lock_retry_config(LockRetryConfig::new(
            12,
            Duration::from_millis(15),
            Duration::from_millis(50),
        ));
    let transient_handle = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&target_disk)
        .expect("acquire transient lock");

    let releaser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(45));
        drop(transient_handle);
    });

    let r2 = ep_recover
        .write_stream(
            "op-recover",
            &target_rel,
            9,
            1_700_000_020_000,
            stream_of(b"recovered"),
            Some(&ExpectedEntryState::from_entry(&r1.entry)),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect("transient sharing lock should recover within retry window");

    releaser.join().unwrap();
    assert_eq!(r2.bytes_written, 9);
    assert_eq!(fs::read(&target_disk).unwrap(), b"recovered");

    // Genuinely read-only target must return PermissionDenied (not misclassified as TargetLocked)
    let mut perms = fs::metadata(&target_disk).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&target_disk, perms).unwrap();
    let ro_entry = ep_fast_fail
        .stat(&target_rel)
        .await
        .unwrap()
        .expect("read-only target exists");

    let ro_err = ep_fast_fail
        .write_stream(
            "op-ro",
            &target_rel,
            4,
            1_700_000_030_000,
            stream_of(b"fail"),
            Some(&ExpectedEntryState::from_entry(&ro_entry)),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    let mut perms_restore = fs::metadata(&target_disk).unwrap().permissions();
    perms_restore.set_readonly(false);
    fs::set_permissions(&target_disk, perms_restore).unwrap();
    assert!(
        matches!(ro_err, StorageError::PermissionDenied(_)),
        "read-only target should return PermissionDenied, got {ro_err:?}"
    );
}

#[cfg(windows)]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn windows_ntfs_junction_containment_and_cycle_guard() {
    use std::process::Command;

    let base = TempDir::new("win_junction");
    let root_dir = base.path().join("sync_root");
    let outside_dir = base.path().join("sync_root_outside");
    fs::create_dir_all(root_dir.join("real_dir")).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();
    fs::write(root_dir.join("real_dir/child.txt"), b"inside-junc").unwrap();
    fs::write(outside_dir.join("secret.txt"), b"outside-junc").unwrap();

    let mkjunction = |link: &Path, target: &Path| {
        let status = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .status()
            .expect("invoke mklink /J");
        assert!(status.success(), "mklink /J failed with {status}");
    };

    mkjunction(&root_dir.join("junc_inside"), &root_dir.join("real_dir"));
    mkjunction(&root_dir.join("junc_escape"), &outside_dir);
    mkjunction(&root_dir.join("real_dir").join("junc_cycle"), &root_dir);

    // 1. Skip: does not descend into any junction and refuses writes through escaping junction
    let ep_skip = LocalEndpoint::new("win_j_skip", &root_dir)
        .unwrap()
        .with_symlink_policy(SymlinkPolicy::Skip);
    let ScanResult::Full {
        snapshot: skip_snap,
        ..
    } = ep_skip.scan(None).await.unwrap()
    else {
        panic!("expected Full scan");
    };
    assert_eq!(
        skip_snap.entries[&rel("junc_inside")].kind,
        EntryKind::Symlink
    );
    assert!(
        !skip_snap
            .entries
            .contains_key(&rel("junc_inside/child.txt"))
    );
    assert!(
        !skip_snap
            .entries
            .contains_key(&rel("junc_escape/secret.txt"))
    );

    let write_escape = ep_skip
        .write_stream(
            "op-junc-esc",
            &rel("junc_escape/pwn.txt"),
            3,
            1_700_000_000_000,
            stream_of(b"pwn"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(write_escape, StorageError::PermissionDenied(_)));
    assert!(!outside_dir.join("pwn.txt").exists());

    // 2. Follow: resolves in-root junction, blocks escaping junction, stops cycle junction
    let ep_follow = LocalEndpoint::new("win_j_follow", &root_dir)
        .unwrap()
        .with_symlink_policy(SymlinkPolicy::Follow);
    let ScanResult::Full {
        snapshot: follow_snap,
        ..
    } = ep_follow
        .scan(None)
        .await
        .expect("Follow handles junctions + cycles")
    else {
        panic!("expected Full scan");
    };
    assert_eq!(
        follow_snap.entries[&rel("junc_inside")].kind,
        EntryKind::Directory
    );
    assert_eq!(
        follow_snap.entries[&rel("junc_inside/child.txt")].kind,
        EntryKind::File
    );
    assert_eq!(
        follow_snap.entries[&rel("junc_escape")].kind,
        EntryKind::Symlink
    );
    assert!(
        !follow_snap
            .entries
            .contains_key(&rel("junc_escape/secret.txt"))
    );
    assert_eq!(
        follow_snap.entries[&rel("real_dir/junc_cycle")].kind,
        EntryKind::Symlink
    );
    assert!(
        !follow_snap
            .entries
            .keys()
            .any(|p| p.is_descendant_of(&rel("real_dir/junc_cycle")))
    );
    let esc_read = ep_follow
        .read_stream(&rel("junc_escape/secret.txt"), 0)
        .await
        .err()
        .expect("escaping junction read must fail");
    assert!(matches!(esc_read, StorageError::PermissionDenied(_)));
    // Escaping junction ancestor must reject stat/read even for non-existent children (no existence oracle)
    assert!(matches!(
        ep_follow
            .stat(&rel("junc_escape/nonexistent.txt"))
            .await
            .unwrap_err(),
        StorageError::PermissionDenied(_)
    ));
    assert!(matches!(
        ep_follow
            .read_stream(&rel("junc_escape/nonexistent.txt"), 0)
            .await
            .err()
            .unwrap(),
        StorageError::PermissionDenied(_)
    ));
}

// ============================================================================
// 3. cleanup_temp_files Job Isolation (Never Touches .swap. or .case.)
// ============================================================================

#[tokio::test]
async fn cleanup_temp_files_only_removes_job_scoped_tmp_never_swap_or_case() {
    let dir = TempDir::new("cleanup_temps");
    let ep = LocalEndpoint::new("local", dir.path())
        .unwrap()
        .with_job_id("AlphaJob-9999");

    let job8 = job_prefix("AlphaJob-9999");
    let other_job8 = job_prefix("OtherJob-1111");

    fs::create_dir_all(dir.path().join("nested")).unwrap();

    let tmp_op1 = dir.path().join(temp_file_name(&job8, "op1"));
    let tmp_op2 = dir.path().join("nested").join(temp_file_name(&job8, "op2"));
    let tmp_other = dir.path().join(temp_file_name(&other_job8, "op1"));
    let swap_file = dir.path().join(swap_file_name(&job8, "op1"));
    let case_file = dir.path().join("nested").join(case_file_name(&job8, "op1"));
    let normal_file = dir.path().join("keep.txt");

    for f in [
        &tmp_op1,
        &tmp_op2,
        &tmp_other,
        &swap_file,
        &case_file,
        &normal_file,
    ] {
        fs::write(f, b"data").unwrap();
    }

    // Filtered cleanup removes ONLY op1 for this job
    assert_eq!(ep.cleanup_temp_files(Some("op1")).await.unwrap(), 1);
    assert!(!tmp_op1.exists());
    assert!(tmp_op2.exists());

    // Unfiltered cleanup removes remaining tmp for this job ONLY
    assert_eq!(ep.cleanup_temp_files(None).await.unwrap(), 1);
    assert!(!tmp_op2.exists());

    // Other job's tmp, .sumsync.swap.*, .sumsync.case.*, and regular files MUST remain untouched
    assert!(tmp_other.exists());
    assert!(swap_file.exists());
    assert!(case_file.exists());
    assert!(normal_file.exists());
}

#[tokio::test]
async fn cleanup_temp_file_targeted_safety_and_idempotence() {
    let dir = TempDir::new("cleanup_temp_single");
    let ep = LocalEndpoint::new("local", dir.path())
        .unwrap()
        .with_job_id("AlphaJob-9999");

    let job8 = job_prefix("AlphaJob-9999");
    let other_job8 = job_prefix("OtherJob-1111");

    let nested = dir.path().join("nested");
    let sibling = dir.path().join("sibling");
    fs::create_dir_all(&nested).unwrap();
    fs::create_dir_all(&sibling).unwrap();

    let tmp_op1 = nested.join(temp_file_name(&job8, "op1"));
    let tmp_op2 = nested.join(temp_file_name(&job8, "op2"));
    let tmp_sibling = sibling.join(temp_file_name(&job8, "op1"));
    let tmp_other = nested.join(temp_file_name(&other_job8, "op1"));
    let swap_file = nested.join(swap_file_name(&job8, "op1"));
    let case_file = nested.join(case_file_name(&job8, "op1"));
    let dir_tmp = nested.join(temp_file_name(&job8, "dir-op"));

    for f in [
        &tmp_op1,
        &tmp_op2,
        &tmp_sibling,
        &tmp_other,
        &swap_file,
        &case_file,
    ] {
        fs::write(f, b"data").unwrap();
    }
    fs::create_dir_all(&dir_tmp).unwrap();

    // Deletes only the exact temp in `nested/`, then idempotent Ok(false).
    assert!(
        ep.cleanup_temp_file(&rel("nested/file.txt"), "op1")
            .await
            .unwrap()
    );
    assert!(
        !ep.cleanup_temp_file(&rel("nested/file.txt"), "op1")
            .await
            .unwrap()
    );
    assert!(!tmp_op1.exists());
    assert!(tmp_op2.exists());
    assert!(tmp_sibling.exists());
    assert!(tmp_other.exists());
    assert!(swap_file.exists());
    assert!(case_file.exists());

    // Missing parent returns Ok(false).
    assert!(
        !ep.cleanup_temp_file(&rel("missing/file.txt"), "op1")
            .await
            .unwrap()
    );

    // Refuses non-regular directory at temp path.
    assert!(matches!(
        ep.cleanup_temp_file(&rel("nested/file.txt"), "dir-op")
            .await,
        Err(StorageError::PermissionDenied(_))
    ));
    assert!(dir_tmp.exists());

    // Refuses traversal / invalid op_id segments.
    for bad in ["", ".", "..", "../escape", "a/b"] {
        assert!(
            matches!(
                ep.cleanup_temp_file(&rel("nested/file.txt"), bad).await,
                Err(StorageError::Permanent(_))
            ),
            "expected Permanent for invalid op_id {bad:?}"
        );
    }

    // Refuses symlink temp file when the OS permits symlink creation.
    let outside = TempDir::new("cleanup_temp_outside");
    let outside_target = outside.path().join("secret.txt");
    fs::write(&outside_target, b"keep-me").unwrap();
    let sym_tmp = nested.join(temp_file_name(&job8, "sym-op"));
    let sym_created = {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside_target, &sym_tmp).is_ok()
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(&outside_target, &sym_tmp).is_ok()
        }
    };
    if sym_created {
        assert!(matches!(
            ep.cleanup_temp_file(&rel("nested/file.txt"), "sym-op")
                .await,
            Err(StorageError::PermissionDenied(_))
        ));
        assert!(outside_target.exists());
        assert_eq!(fs::read(&outside_target).unwrap(), b"keep-me");
    }
}

// ============================================================================
// 4. Conditional Preconditions, No-Clobber Move, & Directory Rules
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn no_clobber_move_and_directory_preconditions() {
    let dir = TempDir::new("move_delete");
    let ep = LocalEndpoint::new("local", dir.path())
        .unwrap()
        .with_job_id("movejob1");

    ep.create_dir_all(&rel("work")).await.unwrap();

    let r_a = ep
        .write_stream(
            "op-a",
            &rel("work/a.txt"),
            5,
            1_700_000_001_000,
            stream_of(b"alpha"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap();

    let r_occ = ep
        .write_stream(
            "op-occ",
            &rel("work/occupied.txt"),
            8,
            1_700_000_002_000,
            stream_of(b"occupied"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap();

    let src_expected = ExpectedEntryState::from_entry(&r_a.entry);

    // 1. No-clobber move onto existing file MUST fail with PreconditionFailed
    let clobber_err = ep
        .move_entry_if_unchanged(
            &rel("work/a.txt"),
            &rel("work/occupied.txt"),
            &src_expected,
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        clobber_err,
        StorageError::PreconditionFailed { .. }
    ));
    assert_eq!(fs::read(dir.path().join("work/a.txt")).unwrap(), b"alpha");
    assert_eq!(
        fs::read(dir.path().join("work/occupied.txt")).unwrap(),
        b"occupied"
    );

    // 2. Stale expected_source (wrong size) MUST fail with PreconditionFailed
    let mut stale = src_expected.clone();
    stale.size = Some(999);
    let stale_err = ep
        .move_entry_if_unchanged(
            &rel("work/a.txt"),
            &rel("work/b.txt"),
            &stale,
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap_err();
    assert!(matches!(stale_err, StorageError::PreconditionFailed { .. }));

    // 3. Valid no-clobber move succeeds and preserves file_id (I5)
    let moved = ep
        .move_entry_if_unchanged(
            &rel("work/a.txt"),
            &rel("work/b.txt"),
            &src_expected,
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("no-clobber move succeeds");
    assert_eq!(moved.file_id, r_a.entry.file_id);
    assert!(ep.stat(&rel("work/a.txt")).await.unwrap().is_none());
    assert_eq!(fs::read(dir.path().join("work/b.txt")).unwrap(), b"alpha");

    // 4. Directory delete refuses when non-empty, succeeds when empty even if size/mtime differ
    let dir_entry = ep
        .stat(&rel("work"))
        .await
        .unwrap()
        .expect("work dir exists");
    let mut dir_expected = ExpectedEntryState::from_entry(&dir_entry);
    // Deliberately inject bogus size & mtime_ms to confirm they are ignored for EntryKind::Directory
    dir_expected.size = Some(123_456);
    dir_expected.mtime_ms = Some(-999_999);

    let non_empty_err = ep
        .delete_entry_if_unchanged(&rel("work"), &dir_expected)
        .await
        .unwrap_err();
    assert!(matches!(
        non_empty_err,
        StorageError::PreconditionFailed { .. }
    ));

    // Moving directory into its own descendant fails cleanly
    let desc_err = ep
        .move_entry_if_unchanged(
            &rel("work"),
            &rel("work/inside"),
            &dir_expected,
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap_err();
    assert!(matches!(desc_err, StorageError::Permanent(_)));

    // Clean up children, then delete directory despite bogus size/mtime_ms
    ep.delete_entry_if_unchanged(&rel("work/b.txt"), &ExpectedEntryState::from_entry(&moved))
        .await
        .unwrap();
    ep.delete_entry_if_unchanged(
        &rel("work/occupied.txt"),
        &ExpectedEntryState::from_entry(&r_occ.entry),
    )
    .await
    .unwrap();
    ep.delete_entry_if_unchanged(&rel("work"), &dir_expected)
        .await
        .expect("empty dir delete succeeds ignoring size/mtime_ms");
    assert!(ep.stat(&rel("work")).await.unwrap().is_none());

    // Idempotent delete with absent() on missing path
    ep.delete_entry_if_unchanged(&rel("work"), &ExpectedEntryState::absent())
        .await
        .expect("idempotent absent delete");
}

// ============================================================================
// 5. Extended-Length Long Paths (> 260 Characters; Windows \\?\ Prefix)
// ============================================================================

#[tokio::test]
async fn extended_length_long_paths_over_260_chars_full_lifecycle() {
    let dir = TempDir::new("long_paths");
    let ep = LocalEndpoint::new("long", dir.path())
        .unwrap()
        .with_job_id("longpath1");

    #[cfg(windows)]
    {
        let root_str = ep.root().to_string_lossy();
        assert!(
            root_str.starts_with(r"\\?\"),
            "Windows LocalEndpoint root must use extended-length prefix, got '{root_str}'"
        );
    }

    // Build a > 320-character relative path (6 segments of 50 chars + 40-char file = 346+ chars).
    let seg = "a".repeat(50);
    let deep_dir_str = format!("{seg}/{seg}/{seg}/{seg}/{seg}/{seg}");
    let deep_dir = rel(&deep_dir_str);
    let deep_file = rel(&format!("{deep_dir_str}/{}", "f".repeat(40)));
    let moved_file = rel(&format!("{deep_dir_str}/{}", "m".repeat(40)));

    assert!(
        ep.root().to_string_lossy().len() + deep_file.as_str().len() > 320,
        "full path must exceed 260-char Win32 MAX_PATH"
    );

    ep.create_dir_all(&deep_dir)
        .await
        .expect("create_dir_all > 260 chars");

    let content = b"deep-long-path-verified-payload";
    let expected_hash = compute_bytes_hash(content, HashAlgorithm::Blake3);
    let receipt = ep
        .write_stream(
            "op-long",
            &deep_file,
            content.len() as u64,
            1_700_000_050_000,
            stream_of(content),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(expected_hash.clone()),
        )
        .await
        .expect("write_stream > 260 chars");
    assert_eq!(receipt.verified_hash, Some(expected_hash.clone()));

    let statted = ep
        .stat(&deep_file)
        .await
        .expect("stat > 260 chars")
        .expect("file exists");
    assert_eq!(statted.size, content.len() as u64);

    let mut reader = ep
        .read_stream(&deep_file, 0)
        .await
        .expect("read_stream > 260 chars");
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).await.unwrap();
    assert_eq!(buf, content);

    assert_eq!(
        ep.compute_hash(&deep_file, HashAlgorithm::Blake3)
            .await
            .expect("compute_hash > 260 chars"),
        expected_hash
    );

    // Scan includes the deep file cleanly
    let ScanResult::Full { snapshot, .. } = ep.scan(None).await.expect("scan > 260 chars") else {
        panic!("expected Full scan");
    };
    assert!(snapshot.entries.contains_key(&deep_file));

    // Move and delete on > 260 char paths
    let moved = ep
        .move_entry_if_unchanged(
            &deep_file,
            &moved_file,
            &ExpectedEntryState::from_entry(&statted),
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("move > 260 chars");
    ep.delete_entry_if_unchanged(&moved_file, &ExpectedEntryState::from_entry(&moved))
        .await
        .expect("delete > 260 chars");
    assert!(ep.stat(&moved_file).await.unwrap().is_none());
}

// ============================================================================
// 6. Unreadable Directory Barrier (PermissionDenied Continues Sibling Subtrees)
// ============================================================================

struct UnreadableDirGuard {
    path: PathBuf,
    armed: bool,
}

impl UnreadableDirGuard {
    #[allow(clippy::unnecessary_wraps)]
    fn lock(path: &Path) -> Option<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Root (uid == 0) bypasses DAC directory permissions on Linux/macOS.
            // SAFETY: `geteuid` has no preconditions and is always safe to call.
            if unsafe { libc::geteuid() } == 0 {
                eprintln!("SKIPPING unreadable dir barrier test: running as root (uid == 0)");
                return None;
            }
            fs::set_permissions(path, fs::Permissions::from_mode(0o000))
                .expect("chmod 000 private dir");
            Some(Self {
                path: path.to_path_buf(),
                armed: true,
            })
        }
        #[cfg(windows)]
        {
            use std::process::Command;
            let status = Command::new("icacls")
                .arg(path)
                .args(["/deny", "*S-1-1-0:(OI)(CI)(R)"])
                .status()
                .expect("invoke icacls /deny");
            assert!(status.success(), "icacls /deny failed with status {status}");
            Some(Self {
                path: path.to_path_buf(),
                armed: true,
            })
        }
    }
}

impl Drop for UnreadableDirGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o700));
        }
        #[cfg(windows)]
        {
            use std::process::Command;
            let _ = Command::new("icacls")
                .arg(&self.path)
                .args(["/remove:d", "*S-1-1-0"])
                .status();
        }
    }
}

#[tokio::test]
async fn unreadable_directory_emits_permission_denied_barrier_and_scans_siblings() {
    let dir = TempDir::new("perm_barrier");
    fs::create_dir_all(dir.path().join("alpha")).unwrap();
    fs::create_dir_all(dir.path().join("private")).unwrap();
    fs::create_dir_all(dir.path().join("zeta")).unwrap();

    fs::write(dir.path().join("alpha/visible.txt"), b"ok-a").unwrap();
    fs::write(dir.path().join("private/secret.txt"), b"hidden").unwrap();
    fs::write(dir.path().join("zeta/sibling.txt"), b"ok-z").unwrap();

    let private_path = dir.path().join("private");
    let Some(_guard) = UnreadableDirGuard::lock(&private_path) else {
        return;
    };

    let ep = LocalEndpoint::new("perm", dir.path()).unwrap();
    let ScanResult::Full { snapshot, .. } =
        ep.scan(None).await.expect("scan continues past barrier")
    else {
        panic!("expected Full scan");
    };

    assert!(
        snapshot.issues.iter().any(|issue| matches!(
            issue,
            ScanIssue::PermissionDenied {
                path,
                is_directory: true,
                ..
            } if path == &rel("private")
        )),
        "expected PermissionDenied directory barrier for 'private', got {:?}",
        snapshot.issues
    );

    assert!(
        !snapshot.entries.contains_key(&rel("private/secret.txt")),
        "unreadable directory children must not be enumerated"
    );
    assert!(
        snapshot.entries.contains_key(&rel("alpha/visible.txt")),
        "sibling subtree before barrier must be scanned"
    );
    assert!(
        snapshot.entries.contains_key(&rel("zeta/sibling.txt")),
        "sibling subtree after barrier must be scanned"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn posix_read_only_non_executable_dir_emits_directory_barrier_for_unsearchable_subtrees() {
    use std::os::unix::fs::PermissionsExt;

    struct RestoreMode(PathBuf);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        }
    }

    // Root (uid == 0) bypasses DAC directory permissions on Linux/macOS.
    // SAFETY: `geteuid` has no preconditions and is always safe to call.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("SKIPPING 0o400 barrier test: running as root (uid == 0)");
        return;
    }

    let dir = TempDir::new("posix_0400_barrier");
    let non_exec = dir.path().join("non_exec");
    let sub = non_exec.join("sub");
    fs::create_dir_all(&sub).unwrap();
    fs::write(sub.join("important.txt"), b"must-not-delete").unwrap();
    fs::write(dir.path().join("sibling.txt"), b"ok").unwrap();

    // `0o400` allows `read_dir` to list `"sub"` but denies `lstat("non_exec/sub")` with EACCES.
    fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o400)).unwrap();
    let _restore = RestoreMode(non_exec);

    let ep = LocalEndpoint::new("posix_0400", dir.path()).unwrap();
    let ScanResult::Full { snapshot, .. } = ep.scan(None).await.expect("scan succeeds") else {
        panic!("expected Full scan");
    };

    assert!(
        snapshot.issues.iter().any(|issue| matches!(
            issue,
            ScanIssue::PermissionDenied {
                path,
                is_directory: true,
                ..
            } if path == &rel("non_exec/sub")
        )),
        "0o400 child directory must emit is_directory: true barrier (I10), got {:?}",
        snapshot.issues
    );
    assert!(snapshot.entries.contains_key(&rel("sibling.txt")));
}

// ============================================================================
// 7. Filesystem-Specific file_id (POSIX Mount-Scoped ino, Windows FileId, FAT32 None)
// ============================================================================

#[tokio::test]
async fn filesystem_specific_file_id_and_volatile_fat32_none() {
    let dir = TempDir::new("file_id");
    fs::write(dir.path().join("one.txt"), b"111").unwrap();
    fs::write(dir.path().join("two.txt"), b"222").unwrap();

    let ep = LocalEndpoint::new("fid", dir.path()).unwrap();
    let one = ep.stat(&rel("one.txt")).await.unwrap().unwrap();
    let two = ep.stat(&rel("two.txt")).await.unwrap().unwrap();

    assert!(one.file_id.is_some());
    assert!(two.file_id.is_some());
    assert_ne!(one.file_id, two.file_id);

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let ino = fs::symlink_metadata(dir.path().join("one.txt"))
            .unwrap()
            .ino();
        assert_eq!(
            one.file_id.as_deref(),
            Some(ino.to_string().as_str()),
            "POSIX file_id must be mount-scoped ino without raw dev prefix"
        );
    }

    // Volatile FS mode (FAT32/exFAT) must emit file_id: None across stat, scan, and write_stream
    let fat_ep = LocalEndpoint::new("fat", dir.path())
        .unwrap()
        .with_capabilities(EndpointCapabilities::fat32_usb())
        .with_volatile_file_ids(true);

    let fat_stat = fat_ep.stat(&rel("one.txt")).await.unwrap().unwrap();
    assert!(fat_stat.file_id.is_none());

    let fat_write = fat_ep
        .write_stream(
            "op-fat",
            &rel("three.txt"),
            3,
            1_700_000_000_000,
            stream_of(b"333"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap();
    assert!(fat_write.entry.file_id.is_none());

    let ScanResult::Full { snapshot, .. } = fat_ep.scan(None).await.unwrap() else {
        panic!("expected Full scan");
    };
    assert!(snapshot.entries.values().all(|e| e.file_id.is_none()));

    // FAT32 does not support symlinks -> Unsupported
    let sym_err = fat_ep
        .create_symlink(&rel("lnk"), "one.txt", &ExpectedEntryState::absent())
        .await
        .unwrap_err();
    assert!(matches!(sym_err, StorageError::Unsupported { .. }));
}

// ============================================================================
// 8. Symlink Containment: Skip (+ O_NOFOLLOW), Follow (Containment + Cycle Guard), PreserveIfSupported
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn symlink_containment_skip_follow_cycle_guard_and_preserve() {
    let base = TempDir::new("symlinks");
    let root_dir = base.path().join("sync_root");
    // Sibling directory sharing string prefix with `sync_root` to test path-component containment!
    let prefix_outside_dir = base.path().join("sync_root_outside");
    fs::create_dir_all(root_dir.join("real_dir")).unwrap();
    fs::create_dir_all(&prefix_outside_dir).unwrap();

    fs::write(root_dir.join("inside.txt"), b"inside-secret").unwrap();
    fs::write(root_dir.join("real_dir/nested.txt"), b"nested-data").unwrap();
    fs::write(prefix_outside_dir.join("outside.txt"), b"OUTSIDE-FORBIDDEN").unwrap();

    // Create symlinks (skip gracefully only on unprivileged Windows hosts lacking symlink privilege)
    if !try_create_file_symlink(&root_dir.join("link_inside.txt"), Path::new("inside.txt")) {
        return;
    }
    assert!(try_create_file_symlink(
        &root_dir.join("link_escape.txt"),
        &prefix_outside_dir.join("outside.txt")
    ));
    assert!(try_create_dir_symlink(
        &root_dir.join("link_real_dir"),
        Path::new("real_dir")
    ));
    assert!(try_create_dir_symlink(
        &root_dir.join("link_escape_dir"),
        &prefix_outside_dir
    ));
    // Directory cycles inside root
    assert!(try_create_dir_symlink(
        &root_dir.join("real_dir/cycle_to_root"),
        Path::new("..")
    ));
    assert!(try_create_dir_symlink(
        &root_dir.join("real_dir/cycle_to_self"),
        Path::new(".")
    ));

    // --- A. SymlinkPolicy::Skip (+ O_NOFOLLOW / reparse-point guard) ---
    let ep_skip = LocalEndpoint::new("skip", &root_dir)
        .unwrap()
        .with_symlink_policy(SymlinkPolicy::Skip);

    let ScanResult::Full {
        snapshot: skip_snap,
        ..
    } = ep_skip.scan(None).await.unwrap()
    else {
        panic!("expected Full scan");
    };
    assert_eq!(skip_snap.entries[&rel("inside.txt")].kind, EntryKind::File);
    assert_eq!(
        skip_snap.entries[&rel("link_inside.txt")].kind,
        EntryKind::Symlink
    );
    assert_eq!(
        skip_snap.entries[&rel("link_escape.txt")].kind,
        EntryKind::Symlink
    );
    assert!(
        !skip_snap
            .entries
            .contains_key(&rel("link_real_dir/nested.txt")),
        "Skip policy must never descend into symlinked directories"
    );
    assert!(
        !skip_snap
            .entries
            .contains_key(&rel("link_escape_dir/outside.txt")),
        "Skip policy must never descend into escaping symlinked directories"
    );

    // O_NOFOLLOW defeats direct read/hash of symlinks and post-scan symlink swaps
    assert!(
        ep_skip
            .read_stream(&rel("link_inside.txt"), 0)
            .await
            .is_err()
    );
    assert!(
        ep_skip
            .read_stream(&rel("link_escape.txt"), 0)
            .await
            .is_err()
    );
    assert!(
        ep_skip
            .compute_hash(&rel("link_escape.txt"), HashAlgorithm::Blake3)
            .await
            .is_err()
    );
    // Refuses traversing symlinked directory ancestor on read or write
    let anc_write_err = ep_skip
        .write_stream(
            "op-escape",
            &rel("link_escape_dir/pwned.txt"),
            3,
            1_700_000_000_000,
            stream_of(b"pwn"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(anc_write_err, StorageError::PermissionDenied(_)));
    assert!(!prefix_outside_dir.join("pwned.txt").exists());

    // --- B. SymlinkPolicy::Follow (root-contained + (dev, ino) cycle guard + prefix-escape guard) ---
    let ep_follow = LocalEndpoint::new("follow", &root_dir)
        .unwrap()
        .with_symlink_policy(SymlinkPolicy::Follow);

    let ScanResult::Full {
        snapshot: follow_snap,
        ..
    } = ep_follow
        .scan(None)
        .await
        .expect("Follow scan terminates despite cycles")
    else {
        panic!("expected Full scan");
    };

    // In-root file symlink resolves to EntryKind::File and reads cleanly
    assert_eq!(
        follow_snap.entries[&rel("link_inside.txt")].kind,
        EntryKind::File
    );
    assert_eq!(
        follow_snap.entries[&rel("link_inside.txt")].size,
        b"inside-secret".len() as u64
    );
    let mut reader = ep_follow
        .read_stream(&rel("link_inside.txt"), 0)
        .await
        .expect("Follow reads contained symlink");
    let mut got = Vec::new();
    reader.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"inside-secret");

    // In-root dir symlink resolves to Directory and scans contained children
    assert_eq!(
        follow_snap.entries[&rel("link_real_dir")].kind,
        EntryKind::Directory
    );
    assert_eq!(
        follow_snap.entries[&rel("link_real_dir/nested.txt")].kind,
        EntryKind::File
    );

    // Cycle links are guarded (never recursed)
    assert_eq!(
        follow_snap.entries[&rel("real_dir/cycle_to_root")].kind,
        EntryKind::Symlink
    );
    assert_eq!(
        follow_snap.entries[&rel("real_dir/cycle_to_self")].kind,
        EntryKind::Symlink
    );
    assert!(
        !follow_snap
            .entries
            .keys()
            .any(|p| p.is_descendant_of(&rel("real_dir/cycle_to_root")))
    );

    // Escaping symlinks (including `sync_root_outside` prefix-confusion dir) are NEVER dereferenced
    assert_eq!(
        follow_snap.entries[&rel("link_escape.txt")].kind,
        EntryKind::Symlink
    );
    assert_eq!(
        follow_snap.entries[&rel("link_escape_dir")].kind,
        EntryKind::Symlink
    );
    assert!(
        !follow_snap
            .entries
            .contains_key(&rel("link_escape_dir/outside.txt"))
    );

    // Direct open/stat/hash on escaping symlink and escaping ancestor under Follow is strictly rejected
    let escape_stat_err = ep_follow.stat(&rel("link_escape.txt")).await.unwrap_err();
    assert!(matches!(escape_stat_err, StorageError::PermissionDenied(_)));
    let escape_missing_stat_err = ep_follow
        .stat(&rel("link_escape_dir/nonexistent.txt"))
        .await
        .unwrap_err();
    assert!(matches!(
        escape_missing_stat_err,
        StorageError::PermissionDenied(_)
    ));
    // Outside dangling symlink reached through an escaping dir symlink must also fail with PermissionDenied
    let _ = try_create_file_symlink(
        &prefix_outside_dir.join("dangling_outside.lnk"),
        Path::new("does_not_exist_anywhere"),
    );
    let escape_dangling_err = ep_follow
        .stat(&rel("link_escape_dir/dangling_outside.lnk"))
        .await
        .unwrap_err();
    assert!(matches!(
        escape_dangling_err,
        StorageError::PermissionDenied(_)
    ));
    let escape_read_err = ep_follow
        .read_stream(&rel("link_escape.txt"), 0)
        .await
        .err()
        .expect("escaping symlink read_stream must fail");
    assert!(matches!(escape_read_err, StorageError::PermissionDenied(_)));
    let escape_hash_err = ep_follow
        .compute_hash(&rel("link_escape.txt"), HashAlgorithm::Blake3)
        .await
        .unwrap_err();
    assert!(matches!(escape_hash_err, StorageError::PermissionDenied(_)));

    // cleanup_temp_files removes stranded `.sumsync.tmp.<job8>.sym_*` symlinks without touching normal symlinks
    let ep_sym_clean = LocalEndpoint::new("sym_clean", &root_dir)
        .unwrap()
        .with_job_id("symclean");
    let stranded_sym_tmp = root_dir.join(temp_file_name(ep_sym_clean.job8(), "sym_999_1"));
    assert!(try_create_file_symlink(
        &stranded_sym_tmp,
        Path::new("inside.txt")
    ));
    assert_eq!(ep_sym_clean.cleanup_temp_files(None).await.unwrap(), 1);
    assert!(fs::symlink_metadata(&stranded_sym_tmp).is_err());
    assert!(fs::symlink_metadata(root_dir.join("link_inside.txt")).is_ok());

    // --- C. SymlinkPolicy::PreserveIfSupported (`create_symlink` + conditional replace + delete) ---
    let ep_preserve = LocalEndpoint::new("preserve", &root_dir)
        .unwrap()
        .with_job_id("symjob01")
        .with_symlink_policy(SymlinkPolicy::PreserveIfSupported);

    let created = ep_preserve
        .create_symlink(
            &rel("managed.lnk"),
            "inside.txt",
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("create_symlink succeeds");
    assert_eq!(created.kind, EntryKind::Symlink);
    assert_eq!(created.symlink_target.as_deref(), Some("inside.txt"));

    // Absent precondition fails when symlink already exists
    let dup_err = ep_preserve
        .create_symlink(
            &rel("managed.lnk"),
            "other.txt",
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap_err();
    assert!(matches!(dup_err, StorageError::PreconditionFailed { .. }));

    // Conditional replacement updates target atomically
    let replaced = ep_preserve
        .create_symlink(
            &rel("managed.lnk"),
            "real_dir/nested.txt",
            &ExpectedEntryState::from_entry(&created),
        )
        .await
        .expect("conditional symlink replacement succeeds");
    assert_eq!(
        replaced.symlink_target.as_deref(),
        Some("real_dir/nested.txt")
    );

    // Non-symlink regular files still open normally while symlink refuses read_stream (O_NOFOLLOW)
    assert!(
        ep_preserve
            .read_stream(&rel("managed.lnk"), 0)
            .await
            .is_err()
    );
    let mut regular_reader = ep_preserve
        .read_stream(&rel("inside.txt"), 0)
        .await
        .expect("regular file opens under PreserveIfSupported");
    let mut regular_buf = Vec::new();
    regular_reader.read_to_end(&mut regular_buf).await.unwrap();
    assert_eq!(regular_buf, b"inside-secret");

    // Deleting symlink leaves its target file intact
    ep_preserve
        .delete_entry_if_unchanged(
            &rel("managed.lnk"),
            &ExpectedEntryState::from_entry(&replaced),
        )
        .await
        .expect("delete symlink succeeds");
    assert!(
        ep_preserve
            .stat(&rel("managed.lnk"))
            .await
            .unwrap()
            .is_none()
    );
    assert!(root_dir.join("real_dir/nested.txt").exists());
}

// ============================================================================
// 9. probe_root & RootUnavailable Handling
// ============================================================================

#[tokio::test]
async fn probe_root_and_missing_root_unavailable() {
    let missing =
        std::env::temp_dir().join(format!("sumsync_definitely_missing_{}", std::process::id()));
    let open_err = LocalEndpoint::new("missing", &missing).unwrap_err();
    assert!(matches!(open_err, StorageError::RootUnavailable(_)));

    let dir = TempDir::new("probe_root");
    let ep = LocalEndpoint::new("probe", dir.path()).unwrap();

    let info1 = ep.probe_root().await.expect("probe_root succeeds");
    let info2 = ep.probe_root().await.expect("probe_root stable");
    assert_ne!(info1.fingerprint, "");
    assert_eq!(info1, info2);

    // Remove root directory -> probe_root, scan, and stat must return RootUnavailable
    let root_copy = dir.path().to_path_buf();
    fs::remove_dir_all(&root_copy).unwrap();

    assert!(matches!(
        ep.probe_root().await.unwrap_err(),
        StorageError::RootUnavailable(_)
    ));
    assert!(matches!(
        ep.scan(None).await.unwrap_err(),
        StorageError::RootUnavailable(_)
    ));
    assert!(matches!(
        ep.stat(&rel("anything.txt")).await.unwrap_err(),
        StorageError::RootUnavailable(_)
    ));

    // Confirm large multi-chunk streaming (> 64 KiB buffer) works cleanly in a separate fresh root
    let big_dir = TempDir::new("streaming_large");
    let big_ep = LocalEndpoint::new("big", big_dir.path()).unwrap();
    let big_payload: Vec<u8> = (0..200_000usize)
        .map(|i| u8::try_from((i * 17 + 3) & 0xff).unwrap())
        .collect();
    let big_hash = compute_bytes_hash(&big_payload, HashAlgorithm::Blake3);
    let receipt = big_ep
        .write_stream(
            "op-big",
            &rel("large.bin"),
            big_payload.len() as u64,
            1_700_000_000_000,
            stream_vec(big_payload.clone()),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(big_hash.clone()),
        )
        .await
        .expect("multi-chunk streaming write");
    assert_eq!(receipt.verified_hash, Some(big_hash));
    assert_eq!(
        fs::read(big_dir.path().join("large.bin")).unwrap(),
        big_payload
    );
}

// ============================================================================
// 10. Regression Tests (VerifyReadBack + noop hook, ENOTDIR stat, Move replace/dir, Oversized stream)
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_verify_readback_noop_hook_enotdir_stat_and_move_replace_dir() {
    let dir = TempDir::new("regressions");
    let ep = LocalEndpoint::new("reg", dir.path())
        .unwrap()
        .with_job_id("regjob01");
    let job8 = ep.job8().to_owned();

    // 1. VerifyReadBack MUST catch on-disk temp corruption even when PreCommitHook returns Ok(None)
    let corrupt_tmp = dir.path().join(temp_file_name(&job8, "op-noop-corrupt"));
    let err = ep
        .write_stream(
            "op-noop-corrupt",
            &rel("integrity.bin"),
            12,
            1_700_000_000_000,
            stream_of(b"clean-bytes!"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || async move {
                fs::write(&corrupt_tmp, b"TAMPERED!!!!").expect("tamper temp file");
                Ok(None)
            }),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::VerificationMismatch { .. }));
    assert!(!dir.path().join("integrity.bin").exists());

    // 2. Oversized stream fails fast with VerificationMismatch and removes temp file
    let oversize_err = ep
        .write_stream(
            "op-oversize",
            &rel("oversize.bin"),
            4,
            1_700_000_000_000,
            stream_of(b"way more than four bytes"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        oversize_err,
        StorageError::VerificationMismatch { .. }
    ));
    assert!(!dir.path().join("oversize.bin").exists());
    assert!(
        !dir.path()
            .join(temp_file_name(&job8, "op-oversize"))
            .exists()
    );

    // 3. write_stream with absent() fails on existing file; concurrent target mutation during
    //    before_commit fails with PreconditionFailed without overwriting newer bytes.
    let seeded = ep
        .write_stream(
            "op-seed",
            &rel("file.txt"),
            2,
            1_700_000_001_000,
            stream_of(b"v1"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap();

    let dup_write = ep
        .write_stream(
            "op-dup",
            &rel("file.txt"),
            2,
            1_700_000_002_000,
            stream_of(b"v2"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(dup_write, StorageError::PreconditionFailed { .. }));

    let race_disk = dir.path().join("file.txt");
    let race_err = ep
        .write_stream(
            "op-race",
            &rel("file.txt"),
            2,
            1_700_000_003_000,
            stream_of(b"v2"),
            Some(&ExpectedEntryState::from_entry(&seeded.entry)),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || async move {
                fs::write(&race_disk, b"external-concurrent-edit").unwrap();
                Ok(None)
            }),
        )
        .await
        .unwrap_err();
    assert!(matches!(race_err, StorageError::PreconditionFailed { .. }));
    assert_eq!(
        fs::read(dir.path().join("file.txt")).unwrap(),
        b"external-concurrent-edit"
    );

    // 4. stat("existing_file/child.txt") returns Ok(None) (POSIX ENOTDIR / Windows NotFound parity)
    assert!(
        ep.stat(&rel("file.txt/child.txt"))
            .await
            .expect("stat under regular file must return Ok(None), not ENOTDIR error")
            .is_none()
    );
    ep.delete_entry_if_unchanged(&rel("file.txt/child.txt"), &ExpectedEntryState::absent())
        .await
        .expect("absent delete under regular file succeeds idempotently");

    // 5. move_entry_if_unchanged replacing an existing file (`expected_target.exists == true`)
    //    and moving a directory preserving file_id
    let current_file = ep.stat(&rel("file.txt")).await.unwrap().unwrap();
    let other = ep
        .write_stream(
            "op-other",
            &rel("other.txt"),
            5,
            1_700_000_004_000,
            stream_of(b"other"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap();
    let replaced = ep
        .move_entry_if_unchanged(
            &rel("other.txt"),
            &rel("file.txt"),
            &ExpectedEntryState::from_entry(&other.entry),
            &ExpectedEntryState::from_entry(&current_file),
        )
        .await
        .expect("move replacing existing target succeeds");
    assert_eq!(replaced.file_id, other.entry.file_id);
    assert_eq!(fs::read(dir.path().join("file.txt")).unwrap(), b"other");

    ep.create_dir_all(&rel("folder_a/sub")).await.unwrap();
    let dir_a = ep.stat(&rel("folder_a")).await.unwrap().unwrap();
    let moved_dir = ep
        .move_entry_if_unchanged(
            &rel("folder_a"),
            &rel("folder_b"),
            &ExpectedEntryState::from_entry(&dir_a),
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("directory move succeeds");
    assert_eq!(moved_dir.kind, EntryKind::Directory);
    assert_eq!(moved_dir.file_id, dir_a.file_id);
    assert!(ep.stat(&rel("folder_b/sub")).await.unwrap().is_some());
}

// ============================================================================
// 11. Step 3c: Real-FS NFC/NFD Lifecycle, Sparse Cache, & No-Duplicate Overwrite
// ============================================================================

fn raw_dir_basenames(dir: &Path) -> Vec<std::ffi::OsString> {
    let mut names: Vec<std::ffi::OsString> = fs::read_dir(LocalEndpoint::to_extended_path(dir))
        .expect("read_dir raw basenames")
        .map(|e| e.expect("dir entry").file_name())
        .collect();
    names.sort();
    names
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn real_fs_nfd_file_and_nested_dir_lifecycle_cold_and_warm() {
    use std::ffi::OsStr;

    let dir = TempDir::new("nfc_nfd_lifecycle");
    let nfd_dir = "Re\u{0301}sume\u{0301}";
    let nfd_file = "Cafe\u{0301}.txt";
    let nfd_target = "Nai\u{0308}ve.txt";
    let nfc_unicode = "Éclair.txt";

    // Create real raw NFD directory + NFD files + plain NFC & NFC-Unicode files directly on disk.
    let nfd_dir_disk = dir.path().join(nfd_dir);
    fs::create_dir_all(&nfd_dir_disk).expect("create NFD dir");
    fs::write(nfd_dir_disk.join(nfd_file), b"v1-nfd-payload").expect("create NFD file");
    fs::write(nfd_dir_disk.join(nfd_target), b"old-naive").expect("create NFD target");
    fs::write(dir.path().join("plain.txt"), b"plain-ascii").expect("create ASCII file");
    fs::write(dir.path().join(nfc_unicode), b"nfc-unicode").expect("create NFC unicode file");

    let nfc_dir_rel = rel("Résumé");
    let nfc_file_rel = rel("Résumé/Café.txt");
    let nfc_target_rel = rel("Résumé/Naïve.txt");

    // --- 1. Cold / pre-scan resolution (Startup Reconciliation path) ---
    let cold_ep = LocalEndpoint::new("cold", dir.path())
        .expect("open cold endpoint")
        .with_job_id("nfcjob01");
    assert!(
        cold_ep.raw_name_exceptions_snapshot().is_empty(),
        "cold endpoint must start with an empty sparse exception map"
    );

    let cold_stat = cold_ep
        .stat(&nfc_file_rel)
        .await
        .expect("cold stat succeeds")
        .expect("NFD file must resolve via NFC RelPath");
    assert_eq!(cold_stat.size, b"v1-nfd-payload".len() as u64);
    assert!(cold_stat.file_id.is_some());

    // Sparse exception map stores ONLY `raw != NFC` nodes (never plain NFC entries).
    let cold_exc = cold_ep.raw_name_exceptions_snapshot();
    assert_eq!(
        cold_exc
            .get(&nfc_dir_rel)
            .map(std::ffi::OsString::as_os_str),
        Some(OsStr::new(nfd_dir))
    );
    assert_eq!(
        cold_exc
            .get(&nfc_file_rel)
            .map(std::ffi::OsString::as_os_str),
        Some(OsStr::new(nfd_file))
    );
    assert!(!cold_exc.contains_key(&rel("plain.txt")));
    assert!(!cold_exc.contains_key(&rel(nfc_unicode)));

    // Fresh cold endpoint for read_stream, compute_hash, and absent() precondition guard.
    let cold_ep2 = LocalEndpoint::new("cold2", dir.path())
        .unwrap()
        .with_job_id("nfcjob02");
    {
        let mut reader = cold_ep2
            .read_stream(&nfc_file_rel, 0)
            .await
            .expect("cold read_stream resolves NFD");
        let mut got = Vec::new();
        reader.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"v1-nfd-payload");

        let mut reader_off = cold_ep2
            .read_stream(&nfc_file_rel, 3)
            .await
            .expect("cold read_stream offset resolves NFD");
        let mut tail = Vec::new();
        reader_off.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"nfd-payload");
    }

    assert_eq!(
        cold_ep2
            .compute_hash(&nfc_file_rel, HashAlgorithm::Blake3)
            .await
            .expect("cold compute_hash resolves NFD"),
        compute_bytes_hash(b"v1-nfd-payload", HashAlgorithm::Blake3)
    );

    // `expected_target.exists == false` MUST fail closed with PreconditionFailed on existing NFD sibling.
    let absent_write_err = cold_ep2
        .write_stream(
            "op-absent-nfd",
            &nfc_file_rel,
            3,
            1_700_000_010_000,
            stream_of(b"dup"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(absent_write_err, StorageError::PreconditionFailed { .. }),
        "expected PreconditionFailed on absent() with existing NFD sibling, got {absent_write_err:?}"
    );
    assert_eq!(
        fs::read(nfd_dir_disk.join(nfd_file)).unwrap(),
        b"v1-nfd-payload"
    );

    // Cold in-place overwrite on NFD file (pre-scan) replaces existing raw NFD path with zero duplicates.
    let cold_v1b = b"v1b-cold-overwrite";
    let cold_overwritten = cold_ep2
        .write_stream(
            "op-cold-overwrite-nfd",
            &nfc_file_rel,
            cold_v1b.len() as u64,
            1_700_000_012_000,
            stream_of(cold_v1b),
            Some(&ExpectedEntryState::from_entry(&cold_stat)),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(compute_bytes_hash(cold_v1b, HashAlgorithm::Blake3)),
        )
        .await
        .expect("cold in-place overwrite of NFD file succeeds");
    assert_eq!(fs::read(nfd_dir_disk.join(nfd_file)).unwrap(), cold_v1b);
    assert_eq!(
        raw_dir_basenames(&nfd_dir_disk)
            .iter()
            .filter(|n| n.to_string_lossy().starts_with("Caf"))
            .count(),
        1,
        "cold overwrite must NOT leave duplicate NFC+NFD siblings"
    );

    // Cold `move_entry_if_unchanged` on a fresh pre-scan endpoint resolves and moves NFD file cleanly.
    let cold_move_ep = LocalEndpoint::new("cold_move", dir.path())
        .unwrap()
        .with_job_id("nfcjob2b");
    let cold_moved = cold_move_ep
        .move_entry_if_unchanged(
            &nfc_file_rel,
            &rel("Résumé/temp_moved.txt"),
            &ExpectedEntryState::from_entry(&cold_overwritten.entry),
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("cold move of NFD file succeeds");
    assert_eq!(cold_moved.file_id, cold_overwritten.entry.file_id);
    // Restore NFD raw filename for the warm-cache lifecycle checks below.
    fs::rename(
        nfd_dir_disk.join("temp_moved.txt"),
        nfd_dir_disk.join(nfd_file),
    )
    .unwrap();

    // `create_dir_all` reuses existing NFD parent instead of creating a colliding NFC sibling dir.
    cold_ep2
        .create_dir_all(&rel("Résumé/sub"))
        .await
        .expect("create_dir_all reuses existing NFD dir");
    let root_names = raw_dir_basenames(dir.path());
    assert_eq!(
        root_names
            .iter()
            .filter(|n| n.to_string_lossy().starts_with('R'))
            .count(),
        1,
        "create_dir_all must NOT create duplicate NFC+NFD sibling directories: {root_names:?}"
    );
    assert!(nfd_dir_disk.join("sub").is_dir());

    // Newly created file inside NFD dir uses canonical NFC filename inside parent's raw NFD dir.
    let created_nfc = cold_ep2
        .write_stream(
            "op-create-nfc",
            &rel("Résumé/Créé.txt"),
            7,
            1_700_000_015_000,
            stream_of(b"new-nfc"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(compute_bytes_hash(b"new-nfc", HashAlgorithm::Blake3)),
        )
        .await
        .expect("create NFC file inside NFD parent dir");
    assert!(
        raw_dir_basenames(&nfd_dir_disk)
            .iter()
            .any(|n| n.as_os_str() == OsStr::new("Créé.txt")),
        "new file inside NFD dir must be created with canonical NFC basename"
    );
    assert!(
        !cold_ep2
            .raw_name_exceptions_snapshot()
            .contains_key(&rel("Résumé/Créé.txt")),
        "canonical NFC file must NOT be inserted into sparse raw_name_exceptions"
    );

    // --- 2. Warm-cache scan, in-place overwrite (no duplicate siblings), move, & delete ---
    let warm_ep = LocalEndpoint::new("warm", dir.path())
        .unwrap()
        .with_job_id("nfcjob03");
    let ScanResult::Full { snapshot, .. } = warm_ep.scan(None).await.expect("warm scan succeeds")
    else {
        panic!("expected Full scan");
    };
    assert!(snapshot.issues.is_empty(), "issues: {:?}", snapshot.issues);
    assert!(snapshot.entries.contains_key(&nfc_dir_rel));
    assert!(snapshot.entries.contains_key(&nfc_file_rel));
    assert!(snapshot.entries.contains_key(&nfc_target_rel));
    assert!(snapshot.entries.contains_key(&rel("Résumé/Créé.txt")));
    assert!(snapshot.entries.contains_key(&rel("plain.txt")));
    assert!(snapshot.entries.contains_key(&rel(nfc_unicode)));

    let warm_exc = warm_ep.raw_name_exceptions_snapshot();
    assert_eq!(
        warm_exc.len(),
        3,
        "sparse cache must contain ONLY the 3 NFD entries (Résumé, Café.txt, Naïve.txt), got {warm_exc:?}"
    );
    assert!(!warm_exc.contains_key(&rel("plain.txt")));
    assert!(!warm_exc.contains_key(&rel(nfc_unicode)));
    assert!(!warm_exc.contains_key(&rel("Résumé/Créé.txt")));

    // In-place overwrite via write_stream (also testing compute_temp_hash inside NFD dir)
    // MUST replace the existing raw NFD file atomically without leaving duplicate NFC+NFD siblings.
    let v2 = b"v2-nfd-overwritten";
    let v2_hash = compute_bytes_hash(v2, HashAlgorithm::Blake3);
    let ep_hook = warm_ep.clone();
    let v2_hash_for_hook = v2_hash.clone();
    let overwritten = warm_ep
        .write_stream(
            "op-overwrite-nfd",
            &nfc_file_rel,
            v2.len() as u64,
            1_700_000_020_000,
            stream_of(v2),
            Some(&ExpectedEntryState::from_entry(
                &snapshot.entries[&nfc_file_rel],
            )),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || async move {
                let tmp_h = ep_hook
                    .compute_temp_hash(
                        "op-overwrite-nfd",
                        &rel("Résumé/Café.txt"),
                        HashAlgorithm::Blake3,
                    )
                    .await
                    .expect("compute_temp_hash inside NFD directory succeeds");
                assert_eq!(tmp_h, v2_hash_for_hook);
                Ok(Some(v2_hash_for_hook))
            }),
        )
        .await
        .expect("in-place overwrite of NFD file succeeds");
    assert_eq!(overwritten.verified_hash, Some(v2_hash));
    assert_eq!(fs::read(nfd_dir_disk.join(nfd_file)).unwrap(), v2);

    let names_after_overwrite = raw_dir_basenames(&nfd_dir_disk);
    assert_eq!(
        names_after_overwrite
            .iter()
            .filter(|n| n.to_string_lossy().starts_with("Caf"))
            .count(),
        1,
        "overwrite MUST NOT leave duplicate NFC+NFD siblings: {names_after_overwrite:?}"
    );
    assert!(
        names_after_overwrite
            .iter()
            .any(|n| n.as_os_str() == OsStr::new(nfd_file)),
        "in-place overwrite replaces existing raw NFD path: {names_after_overwrite:?}"
    );

    // Move onto existing NFD target with absent() MUST fail closed with PreconditionFailed.
    let move_clobber_err = warm_ep
        .move_entry_if_unchanged(
            &rel("Résumé/Créé.txt"),
            &nfc_target_rel,
            &ExpectedEntryState::from_entry(&created_nfc.entry),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        move_clobber_err,
        StorageError::PreconditionFailed { .. }
    ));

    // Move replacing existing NFD target replaces it in-place (no duplicate NFC+NFD siblings).
    let moved_over_nfd = warm_ep
        .move_entry_if_unchanged(
            &rel("Résumé/Créé.txt"),
            &nfc_target_rel,
            &ExpectedEntryState::from_entry(&created_nfc.entry),
            &ExpectedEntryState::from_entry(&snapshot.entries[&nfc_target_rel]),
        )
        .await
        .expect("move replacing NFD target succeeds");
    assert_eq!(moved_over_nfd.file_id, created_nfc.entry.file_id);
    assert_eq!(fs::read(nfd_dir_disk.join(nfd_target)).unwrap(), b"new-nfc");
    assert_eq!(
        raw_dir_basenames(&nfd_dir_disk)
            .iter()
            .filter(|n| n.to_string_lossy().starts_with("Na"))
            .count(),
        1
    );

    // Move NFD source file to new canonical NFC name inside NFD dir.
    let moved = warm_ep
        .move_entry_if_unchanged(
            &nfc_file_rel,
            &rel("Résumé/final.txt"),
            &ExpectedEntryState::from_entry(&overwritten.entry),
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("move NFD file succeeds");
    assert_eq!(moved.file_id, overwritten.entry.file_id);
    assert!(warm_ep.stat(&nfc_file_rel).await.unwrap().is_none());
    assert!(
        !warm_ep
            .raw_name_exceptions_snapshot()
            .contains_key(&nfc_file_rel),
        "moved NFD source must be evicted from sparse cache"
    );

    // Delete NFD file from a cold (pre-scan) endpoint AND delete remaining entries + NFD dir.
    let cold_del_ep = LocalEndpoint::new("cold_del", dir.path()).unwrap();
    cold_del_ep
        .delete_entry_if_unchanged(
            &nfc_target_rel,
            &ExpectedEntryState::from_entry(&moved_over_nfd),
        )
        .await
        .expect("cold delete of NFD file succeeds");
    assert!(cold_del_ep.stat(&nfc_target_rel).await.unwrap().is_none());
    assert!(
        !cold_del_ep
            .raw_name_exceptions_snapshot()
            .contains_key(&nfc_target_rel)
    );

    warm_ep
        .delete_entry_if_unchanged(
            &rel("Résumé/final.txt"),
            &ExpectedEntryState::from_entry(&moved),
        )
        .await
        .unwrap();
    let sub_entry = warm_ep.stat(&rel("Résumé/sub")).await.unwrap().unwrap();
    warm_ep
        .delete_entry_if_unchanged(
            &rel("Résumé/sub"),
            &ExpectedEntryState::from_entry(&sub_entry),
        )
        .await
        .unwrap();
    let dir_entry = warm_ep.stat(&nfc_dir_rel).await.unwrap().unwrap();
    warm_ep
        .delete_entry_if_unchanged(&nfc_dir_rel, &ExpectedEntryState::from_entry(&dir_entry))
        .await
        .expect("delete empty NFD dir succeeds");
    assert!(warm_ep.stat(&nfc_dir_rel).await.unwrap().is_none());
    assert!(warm_ep.raw_name_exceptions_snapshot().is_empty());
}

// ============================================================================
// 12. Step 3c: Real-FS >1 NFC-Equivalent Siblings Fail-Closed (ext4 & NTFS)
// ============================================================================

#[cfg(not(target_os = "macos"))]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn real_fs_nfc_collision_emits_scan_issue_and_fails_closed_on_all_direct_ops() {
    let dir = TempDir::new("nfc_collision");
    let sub = dir.path().join("sub");
    fs::create_dir_all(&sub).unwrap();

    // 1. NFC/NFD pair: Café.txt vs Cafe\u{0301}.txt
    let composed_cafe = "Café.txt";
    let decomposed_cafe = "Cafe\u{0301}.txt";
    fs::write(sub.join(composed_cafe), b"nfc-cafe").unwrap();
    fs::write(sub.join(decomposed_cafe), b"nfd-cafe").unwrap();

    // 2. Kelvin sign vs ASCII K: K.txt (U+212A) vs K.txt
    let kelvin = "\u{212A}.txt";
    let ascii_k = "K.txt";
    fs::write(dir.path().join(kelvin), b"kelvin").unwrap();
    fs::write(dir.path().join(ascii_k), b"ascii-k").unwrap();

    // 3. Angstrom sign vs Å: Å.txt (U+212B) vs Å.txt (U+00C5)
    let angstrom = "\u{212B}.txt";
    let a_ring = "\u{00C5}.txt";
    fs::write(dir.path().join(angstrom), b"angstrom").unwrap();
    fs::write(dir.path().join(a_ring), b"a-ring").unwrap();

    // 4. Colliding parent directories: Dup_é/ vs Dup_e\u{0301}/
    fs::create_dir_all(dir.path().join("Dup_é")).unwrap();
    fs::create_dir_all(dir.path().join("Dup_e\u{0301}")).unwrap();
    fs::write(dir.path().join("Dup_é/child.txt"), b"c1").unwrap();
    fs::write(dir.path().join("Dup_e\u{0301}/child.txt"), b"c2").unwrap();

    // 5. Healthy non-colliding sibling
    fs::write(dir.path().join("healthy.txt"), b"ok").unwrap();

    // Confirm real host filesystem actually holds both siblings distinctly (must not silently collapse).
    assert_eq!(
        raw_dir_basenames(&sub).len(),
        2,
        "host ext4/NTFS must store NFC and NFD Café.txt as 2 distinct siblings"
    );

    let ep = LocalEndpoint::new("col", dir.path())
        .unwrap()
        .with_job_id("coljob01");
    let ScanResult::Full { snapshot, .. } = ep.scan(None).await.expect("scan succeeds") else {
        panic!("expected Full scan");
    };

    // Healthy entry is scanned; ALL colliding entries (and colliding dir children) are omitted.
    assert!(snapshot.entries.contains_key(&rel("healthy.txt")));
    assert!(!snapshot.entries.contains_key(&rel("sub/Café.txt")));
    assert!(!snapshot.entries.contains_key(&rel("K.txt")));
    assert!(!snapshot.entries.contains_key(&rel("Å.txt")));
    assert!(!snapshot.entries.contains_key(&rel("Dup_é")));
    assert!(!snapshot.entries.contains_key(&rel("Dup_é/child.txt")));

    for expected_path in [
        rel("sub/Café.txt"),
        rel("K.txt"),
        rel("Å.txt"),
        rel("Dup_é"),
    ] {
        assert!(
            snapshot.issues.iter().any(|issue| matches!(
                issue,
                ScanIssue::NormalizationCollision { normalized_path, raw_names }
                    if normalized_path == &expected_path && raw_names.len() == 2
            )),
            "expected NormalizationCollision for '{expected_path}', got {:?}",
            snapshot.issues
        );
    }

    // Verify ALL direct operations fail closed on BOTH warm (post-scan) AND cold (pre-scan) endpoints.
    let cold_ep = LocalEndpoint::new("col_cold", dir.path())
        .unwrap()
        .with_job_id("coljob02");
    let healthy_entry = ep.stat(&rel("healthy.txt")).await.unwrap().unwrap();
    let healthy_exp = ExpectedEntryState::from_entry(&healthy_entry);

    for target_ep in [&ep, &cold_ep] {
        for colliding in [
            rel("sub/Café.txt"),
            rel("K.txt"),
            rel("Å.txt"),
            rel("Dup_é/child.txt"),
        ] {
            assert!(
                matches!(
                    target_ep.stat(&colliding).await,
                    Err(StorageError::Permanent(_))
                ),
                "stat('{colliding}') must fail closed"
            );
            assert!(
                matches!(
                    target_ep.read_stream(&colliding, 0).await,
                    Err(StorageError::Permanent(_))
                ),
                "read_stream('{colliding}') must fail closed"
            );
            assert!(
                matches!(
                    target_ep
                        .compute_hash(&colliding, HashAlgorithm::Blake3)
                        .await,
                    Err(StorageError::Permanent(_))
                ),
                "compute_hash('{colliding}') must fail closed"
            );
            assert!(
                matches!(
                    target_ep
                        .write_stream(
                            "op-col-none",
                            &colliding,
                            1,
                            1_700_000_000_000,
                            stream_of(b"x"),
                            None,
                            VerifyPolicy::SizeOnly,
                            None,
                            CheckpointCallback::noop(),
                            PreCommitHook::noop(),
                        )
                        .await,
                    Err(StorageError::Permanent(_))
                ),
                "write_stream('{colliding}', None) must fail closed"
            );
            assert!(
                matches!(
                    target_ep
                        .write_stream(
                            "op-col-abs",
                            &colliding,
                            1,
                            1_700_000_000_000,
                            stream_of(b"x"),
                            Some(&ExpectedEntryState::absent()),
                            VerifyPolicy::SizeOnly,
                            None,
                            CheckpointCallback::noop(),
                            PreCommitHook::noop(),
                        )
                        .await,
                    Err(StorageError::Permanent(_))
                ),
                "write_stream('{colliding}', absent) must fail closed"
            );
            assert!(
                matches!(
                    target_ep
                        .move_entry_if_unchanged(
                            &colliding,
                            &rel("moved.txt"),
                            &ExpectedEntryState::absent(),
                            &ExpectedEntryState::absent(),
                        )
                        .await,
                    Err(StorageError::Permanent(_))
                ),
                "move from '{colliding}' must fail closed"
            );
            assert!(
                matches!(
                    target_ep
                        .move_entry_if_unchanged(
                            &rel("healthy.txt"),
                            &colliding,
                            &healthy_exp,
                            &ExpectedEntryState::absent(),
                        )
                        .await,
                    Err(StorageError::Permanent(_))
                ),
                "move into '{colliding}' must fail closed"
            );
            assert!(
                matches!(
                    target_ep
                        .delete_entry_if_unchanged(&colliding, &ExpectedEntryState::absent())
                        .await,
                    Err(StorageError::Permanent(_))
                ),
                "delete '{colliding}' must fail closed"
            );
            assert!(
                matches!(
                    target_ep.create_dir_all(&colliding).await,
                    Err(StorageError::Permanent(_))
                ),
                "create_dir_all('{colliding}') must fail closed"
            );
            assert!(
                matches!(
                    target_ep
                        .create_symlink(&colliding, "healthy.txt", &ExpectedEntryState::absent())
                        .await,
                    Err(StorageError::Permanent(_))
                ),
                "create_symlink('{colliding}') must fail closed"
            );
        }
    }

    // All colliding files on disk must remain completely untouched after every rejected op.
    assert_eq!(fs::read(sub.join(composed_cafe)).unwrap(), b"nfc-cafe");
    assert_eq!(fs::read(sub.join(decomposed_cafe)).unwrap(), b"nfd-cafe");
    assert_eq!(fs::read(dir.path().join(kelvin)).unwrap(), b"kelvin");
    assert_eq!(fs::read(dir.path().join(ascii_k)).unwrap(), b"ascii-k");
    assert_eq!(fs::read(dir.path().join(angstrom)).unwrap(), b"angstrom");
    assert_eq!(fs::read(dir.path().join(a_ring)).unwrap(), b"a-ring");
    assert_eq!(fs::read(dir.path().join("healthy.txt")).unwrap(), b"ok");
}

// ============================================================================
// 13. Step 3c: Windows NTFS (and Case-Insensitive FS) Anti-Aliasing Guard
// ============================================================================

#[cfg(any(windows, target_os = "macos"))]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn case_insensitive_fs_anti_aliasing_rejects_case_alias_and_protects_vacant_slots() {
    let dir = TempDir::new("case_alias");
    fs::write(dir.path().join("CAFÉ.txt"), b"upper-cafe").unwrap();
    fs::create_dir_all(dir.path().join("DOCS")).unwrap();
    fs::write(dir.path().join("DOCS/README.txt"), b"upper-readme").unwrap();
    fs::write(dir.path().join("other.txt"), b"other").unwrap();

    let ep = LocalEndpoint::new("case_fs", dir.path())
        .unwrap()
        .with_job_id("casejob1");
    assert!(
        !ep.capabilities().is_case_sensitive(),
        "Windows NTFS and default macOS APFS must report case-insensitive capabilities"
    );

    // 1. Exact-case lookups succeed.
    let upper_cafe = ep
        .stat(&rel("CAFÉ.txt"))
        .await
        .unwrap()
        .expect("exact CAFÉ.txt exists");
    let upper_readme = ep
        .stat(&rel("DOCS/README.txt"))
        .await
        .unwrap()
        .expect("exact DOCS/README.txt exists");
    let other_entry = ep.stat(&rel("other.txt")).await.unwrap().unwrap();

    // 2. Case-only aliases MUST NOT satisfy stat, read_stream, compute_hash, or delete!
    //    Tests both non-ASCII (read_dir path) and pure-ASCII (FindFirstFileW fast path on Windows),
    //    on both files AND ancestor directories.
    for alias in [
        rel("Café.txt"),
        rel("DOCS/readme.txt"),
        rel("docs/README.txt"),
        rel("docs/readme.txt"),
    ] {
        assert!(
            ep.stat(&alias).await.unwrap().is_none(),
            "case-only alias '{alias}' MUST NOT satisfy stat()"
        );
        assert!(
            ep.read_stream(&alias, 0).await.is_err(),
            "case-only alias '{alias}' MUST NOT satisfy read_stream()"
        );
        assert!(
            ep.compute_hash(&alias, HashAlgorithm::Blake3)
                .await
                .is_err(),
            "case-only alias '{alias}' MUST NOT satisfy compute_hash()"
        );
    }

    let del_cafe_err = ep
        .delete_entry_if_unchanged(
            &rel("Café.txt"),
            &ExpectedEntryState::from_entry(&upper_cafe),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        del_cafe_err,
        StorageError::PreconditionFailed { .. }
    ));
    assert_eq!(
        fs::read(dir.path().join("CAFÉ.txt")).unwrap(),
        b"upper-cafe"
    );

    let del_readme_err = ep
        .delete_entry_if_unchanged(
            &rel("DOCS/readme.txt"),
            &ExpectedEntryState::from_entry(&upper_readme),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        del_readme_err,
        StorageError::PreconditionFailed { .. }
    ));
    assert_eq!(
        fs::read(dir.path().join("DOCS/README.txt")).unwrap(),
        b"upper-readme"
    );

    // 3. Vacant-slot mutations (`expected_target.exists == false` or `None`) MUST fail closed
    //    with PreconditionFailed when a case-colliding sibling exists.
    for expected in [Some(ExpectedEntryState::absent()), None] {
        let write_cafe_err = ep
            .write_stream(
                "op-case-cafe",
                &rel("Café.txt"),
                5,
                1_700_000_000_000,
                stream_of(b"lower"),
                expected.as_ref(),
                VerifyPolicy::StreamHash,
                None,
                CheckpointCallback::noop(),
                PreCommitHook::noop(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(write_cafe_err, StorageError::PreconditionFailed { .. }),
            "write_stream('Café.txt') with case-colliding CAFÉ.txt must fail with PreconditionFailed, got {write_cafe_err:?}"
        );
        assert_eq!(
            fs::read(dir.path().join("CAFÉ.txt")).unwrap(),
            b"upper-cafe"
        );
    }

    let write_readme_err = ep
        .write_stream(
            "op-case-readme",
            &rel("DOCS/readme.txt"),
            5,
            1_700_000_000_000,
            stream_of(b"lower"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        write_readme_err,
        StorageError::PreconditionFailed { .. }
    ));
    assert_eq!(
        fs::read(dir.path().join("DOCS/README.txt")).unwrap(),
        b"upper-readme"
    );

    // create_dir_all with case-colliding dir sibling fails closed with PreconditionFailed.
    let mkdir_err = ep.create_dir_all(&rel("docs")).await.unwrap_err();
    assert!(matches!(mkdir_err, StorageError::PreconditionFailed { .. }));

    // Moving another file onto a case-colliding vacant slot fails closed with PreconditionFailed.
    let move_col_err = ep
        .move_entry_if_unchanged(
            &rel("other.txt"),
            &rel("Café.txt"),
            &ExpectedEntryState::from_entry(&other_entry),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        move_col_err,
        StorageError::PreconditionFailed { .. }
    ));
    assert_eq!(
        fs::read(dir.path().join("CAFÉ.txt")).unwrap(),
        b"upper-cafe"
    );
    assert_eq!(fs::read(dir.path().join("other.txt")).unwrap(), b"other");

    // Direct case-only rename on !supports_case_only_rename returns Unsupported.
    let case_move_err = ep
        .move_entry_if_unchanged(
            &rel("CAFÉ.txt"),
            &rel("Café.txt"),
            &ExpectedEntryState::from_entry(&upper_cafe),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap_err();
    assert!(matches!(case_move_err, StorageError::Unsupported { .. }));

    // I6 on real Windows NTFS (`UnicodeSimple`): Straße.txt and STRASSE.txt MUST NOT falsely collide.
    #[cfg(windows)]
    {
        fs::write(dir.path().join("Straße.txt"), b"eszett").unwrap();
        ep.write_stream(
            "op-strasse",
            &rel("STRASSE.txt"),
            7,
            1_700_000_000_000,
            stream_of(b"strasse"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect("Windows NTFS UnicodeSimple must allow Straße.txt and STRASSE.txt to coexist");
        assert_eq!(fs::read(dir.path().join("Straße.txt")).unwrap(), b"eszett");
        assert_eq!(
            fs::read(dir.path().join("STRASSE.txt")).unwrap(),
            b"strasse"
        );
    }
}

// ============================================================================
// 14. Step 3c: External Rename Race Caught by Post-Resolve file_id Precondition
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn external_rename_race_caught_by_post_resolve_file_id_precondition() {
    use std::time::Duration;

    let dir = TempDir::new("ext_rename_race");
    let nfd = "Cafe\u{0301}.txt";
    let nfc_rel = rel("Café.txt");
    let nfd_disk = dir.path().join(nfd);

    let initial_mtime_ms: u64 = 1_700_000_123_000;
    {
        let f = fs::File::create(&nfd_disk).unwrap();
        std::io::Write::write_all(&mut &f, b"v1-bytes").unwrap();
        f.set_modified(UNIX_EPOCH + Duration::from_millis(initial_mtime_ms))
            .unwrap();
    }

    let ep = LocalEndpoint::new("race", dir.path())
        .unwrap()
        .with_job_id("racejob1");
    let ScanResult::Full { snapshot, .. } = ep.scan(None).await.unwrap() else {
        panic!("expected Full scan");
    };
    let scanned = snapshot.entries[&nfc_rel].clone();
    assert!(
        scanned.file_id.is_some(),
        "real ext4/NTFS/APFS must emit stable file_id for race verification"
    );
    assert!(
        ep.raw_name_exceptions_snapshot().contains_key(&nfc_rel),
        "scan must warm sparse cache for NFD entry"
    );
    let expected_v1 = ExpectedEntryState::from_entry(&scanned);

    // Race A: External process renames original NFD file away (keeping its inode/FileId occupied)
    // and creates a brand-new file at the same NFD name with IDENTICAL size and IDENTICAL mtime_ms
    // so ONLY `file_id` differs.
    fs::rename(&nfd_disk, dir.path().join("archived_original.txt")).unwrap();
    {
        let f = fs::File::create(&nfd_disk).unwrap();
        std::io::Write::write_all(&mut &f, b"v2-bytes").unwrap();
        f.set_modified(UNIX_EPOCH + Duration::from_millis(initial_mtime_ms))
            .unwrap();
    }

    let after_replace = ep.stat(&nfc_rel).await.unwrap().unwrap();
    assert_eq!(after_replace.size, scanned.size);
    assert_eq!(after_replace.mtime_ms, scanned.mtime_ms);
    assert_ne!(
        after_replace.file_id, scanned.file_id,
        "replacement file must have a distinct OS file_id"
    );

    // Every conditional mutation MUST fail cleanly with PreconditionFailed via file_id check.
    let write_err = ep
        .write_stream(
            "op-race-write",
            &nfc_rel,
            8,
            1_700_000_200_000,
            stream_of(b"clobber!"),
            Some(&expected_v1),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(write_err, StorageError::PreconditionFailed { .. }));

    let move_err = ep
        .move_entry_if_unchanged(
            &nfc_rel,
            &rel("moved.txt"),
            &expected_v1,
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap_err();
    assert!(matches!(move_err, StorageError::PreconditionFailed { .. }));

    let del_err = ep
        .delete_entry_if_unchanged(&nfc_rel, &expected_v1)
        .await
        .unwrap_err();
    assert!(matches!(del_err, StorageError::PreconditionFailed { .. }));

    // Replacement file must remain completely untouched.
    assert_eq!(fs::read(&nfd_disk).unwrap(), b"v2-bytes");

    // Race B: External rename away leaving the slot vacant fails conditional ops and evicts cache.
    let expected_v2 = ExpectedEntryState::from_entry(&after_replace);
    fs::rename(&nfd_disk, dir.path().join("moved_elsewhere.txt")).unwrap();

    let del_gone_err = ep
        .delete_entry_if_unchanged(&nfc_rel, &expected_v2)
        .await
        .unwrap_err();
    assert!(matches!(
        del_gone_err,
        StorageError::PreconditionFailed { .. }
    ));
    assert!(ep.stat(&nfc_rel).await.unwrap().is_none());
    assert!(
        !ep.raw_name_exceptions_snapshot().contains_key(&nfc_rel),
        "stale exception-map entry must be evicted after external rename away"
    );

    // Race C (ext4 & NTFS): Stale-cache fallback when an NFD file is externally renamed in-place
    // to canonical NFC (`Cafe\u{0301}.txt` -> `Café.txt`), AND when replaced by a new NFC file
    // with the same size/mtime but a different `file_id`.
    #[cfg(not(target_os = "macos"))]
    {
        let decomposed_naive_disk = dir.path().join("Nai\u{0308}ve.txt");
        let composed_naive_disk = dir.path().join("Naïve.txt");
        let stale_rel = rel("Naïve.txt");
        {
            let f = fs::File::create(&decomposed_naive_disk).unwrap();
            std::io::Write::write_all(&mut &f, b"stale-v1").unwrap();
            f.set_modified(UNIX_EPOCH + Duration::from_millis(initial_mtime_ms))
                .unwrap();
        }
        let ScanResult::Full {
            snapshot: stale_snap,
            ..
        } = ep.scan(None).await.unwrap()
        else {
            panic!("expected Full scan");
        };
        let stale_entry = stale_snap.entries[&stale_rel].clone();
        assert!(
            ep.raw_name_exceptions_snapshot().contains_key(&stale_rel),
            "scan must warm NFD exception for Naïve.txt"
        );

        // External in-place NFD -> NFC rename (same file_id): resolver recovers via stale-cache
        // fallback and evicts the stale NFD exception since raw == NFC now.
        fs::rename(&decomposed_naive_disk, &composed_naive_disk).unwrap();
        let recovered = ep
            .stat(&stale_rel)
            .await
            .expect("stale-cache fallback succeeds")
            .expect("renamed NFC file must be found");
        assert_eq!(recovered.file_id, stale_entry.file_id);
        assert!(
            !ep.raw_name_exceptions_snapshot().contains_key(&stale_rel),
            "stale NFD exception must be evicted after fallback discovers canonical NFC file"
        );

        // Now warm NFD exception again, then externally rename away and place a DIFFERENT NFC file
        // with identical size & mtime: fallback must discover it AND file_id check must fail closed.
        fs::rename(&composed_naive_disk, &decomposed_naive_disk).unwrap();
        let ScanResult::Full {
            snapshot: rewarm_snap,
            ..
        } = ep.scan(None).await.unwrap()
        else {
            panic!("expected Full scan");
        };
        let rewarm_entry = rewarm_snap.entries[&stale_rel].clone();
        assert!(ep.raw_name_exceptions_snapshot().contains_key(&stale_rel));

        fs::rename(
            &decomposed_naive_disk,
            dir.path().join("kept_old_naive.txt"),
        )
        .unwrap();
        {
            let f = fs::File::create(&composed_naive_disk).unwrap();
            std::io::Write::write_all(&mut &f, b"stale-v2").unwrap();
            f.set_modified(UNIX_EPOCH + Duration::from_millis(initial_mtime_ms))
                .unwrap();
        }
        let stale_race_err = ep
            .delete_entry_if_unchanged(&stale_rel, &ExpectedEntryState::from_entry(&rewarm_entry))
            .await
            .unwrap_err();
        assert!(matches!(
            stale_race_err,
            StorageError::PreconditionFailed { .. }
        ));
        assert_eq!(fs::read(&composed_naive_disk).unwrap(), b"stale-v2");
        assert!(
            !ep.raw_name_exceptions_snapshot().contains_key(&stale_rel),
            "stale NFD exception must be evicted after fallback finds replacement NFC file"
        );
    }

    // Directory move preserves warm NFD descendant resolution via `remap_moved_subtree`.
    let nfd_parent_disk = dir.path().join("Re\u{0301}sume\u{0301}");
    fs::create_dir_all(&nfd_parent_disk).unwrap();
    fs::write(
        nfd_parent_disk.join("Cafe\u{0301}.txt"),
        b"inside-moved-dir",
    )
    .unwrap();
    let ScanResult::Full {
        snapshot: dir_snap, ..
    } = ep.scan(None).await.unwrap()
    else {
        panic!("expected Full scan");
    };
    let dir_entry = dir_snap.entries[&rel("Résumé")].clone();
    assert!(
        ep.raw_name_exceptions_snapshot()
            .contains_key(&rel("Résumé/Café.txt"))
    );
    let moved_dir = ep
        .move_entry_if_unchanged(
            &rel("Résumé"),
            &rel("Archive"),
            &ExpectedEntryState::from_entry(&dir_entry),
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("moving NFD dir succeeds");
    assert_eq!(moved_dir.file_id, dir_entry.file_id);
    let exc_after_dir_move = ep.raw_name_exceptions_snapshot();
    assert!(!exc_after_dir_move.contains_key(&rel("Résumé")));
    assert!(!exc_after_dir_move.contains_key(&rel("Résumé/Café.txt")));
    assert!(exc_after_dir_move.contains_key(&rel("Archive/Café.txt")));
    let moved_child = ep
        .stat(&rel("Archive/Café.txt"))
        .await
        .unwrap()
        .expect("NFD child inside moved directory resolves cleanly");
    assert_eq!(moved_child.size, b"inside-moved-dir".len() as u64);
}

// ============================================================================
// 15. Step 3c: macOS APFS NFC Lookup & Preserved Raw Creation Names
// ============================================================================

#[cfg(target_os = "macos")]
#[tokio::test]
async fn macos_apfs_preserves_raw_creation_names_and_enforces_unicode_full_guards() {
    use std::ffi::OsStr;

    let dir = TempDir::new("apfs_nfc");
    let resume_nfd = "Re\u{0301}sume\u{0301}";
    let cafe_nfd = "Cafe\u{0301}.txt";
    let eclair_nfc = "Éclair.txt";

    fs::create_dir_all(dir.path().join(resume_nfd)).unwrap();
    fs::write(dir.path().join(resume_nfd).join(cafe_nfd), b"apfs-nfd").unwrap();
    fs::write(dir.path().join(eclair_nfc), b"apfs-nfc").unwrap();

    // Verify real APFS preserved raw creation forms in directory listings.
    assert!(
        raw_dir_basenames(dir.path())
            .iter()
            .any(|n| n.as_os_str() == OsStr::new(resume_nfd))
    );
    assert!(
        raw_dir_basenames(&dir.path().join(resume_nfd))
            .iter()
            .any(|n| n.as_os_str() == OsStr::new(cafe_nfd))
    );
    assert!(
        raw_dir_basenames(dir.path())
            .iter()
            .any(|n| n.as_os_str() == OsStr::new(eclair_nfc))
    );

    let ep = LocalEndpoint::new("apfs", dir.path())
        .unwrap()
        .with_job_id("apfsjob1");
    let ScanResult::Full { snapshot, .. } = ep.scan(None).await.unwrap() else {
        panic!("expected Full scan");
    };
    assert!(snapshot.issues.is_empty(), "issues: {:?}", snapshot.issues);
    assert!(snapshot.entries.contains_key(&rel("Résumé/Café.txt")));
    assert!(snapshot.entries.contains_key(&rel("Éclair.txt")));

    let exc = ep.raw_name_exceptions_snapshot();
    assert_eq!(
        exc.get(&rel("Résumé")).map(std::ffi::OsString::as_os_str),
        Some(OsStr::new(resume_nfd))
    );
    assert_eq!(
        exc.get(&rel("Résumé/Café.txt"))
            .map(std::ffi::OsString::as_os_str),
        Some(OsStr::new(cafe_nfd))
    );
    assert!(
        !exc.contains_key(&rel("Éclair.txt")),
        "NFC file preserved as NFC on APFS must not enter sparse exception map"
    );

    // Under APFS conservative `UnicodeFull`, Straße.txt and STRASSE.txt case-collide.
    fs::write(dir.path().join("Straße.txt"), b"de").unwrap();
    let ss_err = ep
        .write_stream(
            "op-apfs-ss",
            &rel("STRASSE.txt"),
            2,
            1_700_000_000_000,
            stream_of(b"ss"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(ss_err, StorageError::PreconditionFailed { .. }));
}

// ============================================================================
// 16. Step 3d: Real-FS probe_root, Fingerprinting, & macOS APFS Dynamic Case Probing
// ============================================================================

struct ReadOnlyDirGuard {
    path: PathBuf,
    armed: bool,
}

impl ReadOnlyDirGuard {
    #[allow(clippy::unnecessary_wraps)]
    fn lock(path: &Path) -> Option<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Root (uid == 0) bypasses DAC directory permissions on Linux/macOS.
            // SAFETY: `geteuid` has no preconditions and is always safe to call.
            if unsafe { libc::geteuid() } == 0 {
                eprintln!("SKIPPING read-only root test: running as root (uid == 0)");
                return None;
            }
            fs::set_permissions(path, fs::Permissions::from_mode(0o555))
                .expect("chmod 0555 read-only root");
            Some(Self {
                path: path.to_path_buf(),
                armed: true,
            })
        }
        #[cfg(windows)]
        {
            use std::process::Command;
            let status = Command::new("icacls")
                .arg(path)
                .args(["/deny", "*S-1-1-0:(WD,AD)"])
                .status()
                .expect("invoke icacls /deny WD,AD");
            assert!(
                status.success(),
                "icacls /deny WD,AD failed with status {status}"
            );
            Some(Self {
                path: path.to_path_buf(),
                armed: true,
            })
        }
    }
}

impl Drop for ReadOnlyDirGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o700));
        }
        #[cfg(windows)]
        {
            use std::process::Command;
            let _ = Command::new("icacls")
                .arg(&self.path)
                .args(["/remove:d", "*S-1-1-0"])
                .status();
        }
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn probe_root_verifies_accessibility_fingerprints_and_platform_capabilities() {
    // 1. Opening a regular file (not a directory) as root must return RootUnavailable.
    let file_parent = TempDir::new("probe_file_root");
    let not_a_dir = file_parent.path().join("regular.txt");
    fs::write(&not_a_dir, b"not a directory").unwrap();
    assert!(matches!(
        LocalEndpoint::new("file_root", &not_a_dir).unwrap_err(),
        StorageError::RootUnavailable(_)
    ));

    // 2. Two distinct directories yield stable, non-empty, distinct fingerprints and `root_id: None`.
    let dir_a = TempDir::new("probe_a");
    let dir_b = TempDir::new("probe_b");
    let ep_a = LocalEndpoint::new("root_a", dir_a.path())
        .expect("open root_a")
        .with_job_id("probe-a");
    let ep_b = LocalEndpoint::new("root_b", dir_b.path())
        .expect("open root_b")
        .with_job_id("probe-b");

    #[cfg(target_os = "macos")]
    {
        assert_eq!(
            ep_a.capabilities(),
            EndpointCapabilities::macos_apfs(),
            "macOS APFS root must start on conservative UnicodeFull before probe_root"
        );
    }

    let info_a1 = ep_a.probe_root().await.expect("probe_root root_a #1");
    let info_a2 = ep_a.probe_root().await.expect("probe_root root_a #2");
    let info_b = ep_b.probe_root().await.expect("probe_root root_b");

    assert_ne!(info_a1.fingerprint, "");
    assert!(info_a1.root_id.is_none());
    assert_eq!(info_a1, info_a2);
    assert_ne!(
        info_a1.fingerprint, info_b.fingerprint,
        "distinct sync roots must produce distinct fingerprints"
    );

    // Zero probe temp files may remain in either root directory.
    assert!(
        raw_dir_basenames(dir_a.path()).is_empty(),
        "probe_root must leave zero temp files in dir_a"
    );
    assert!(
        raw_dir_basenames(dir_b.path()).is_empty(),
        "probe_root must leave zero temp files in dir_b"
    );

    // Platform-specific capability and fingerprint assertions.
    let caps_a = ep_a.capabilities();
    #[cfg(target_os = "linux")]
    {
        assert!(
            info_a1.fingerprint.starts_with("local:linux:"),
            "unexpected Linux fingerprint: {}",
            info_a1.fingerprint
        );
        assert_eq!(caps_a, EndpointCapabilities::linux_ext4());
        assert_eq!(caps_a.case_folding, CaseFoldingMode::None);
        assert!(caps_a.supports_case_only_rename);
        assert_eq!(caps_a.mtime_granularity_ms, 1);
        assert!(caps_a.supports_symlinks);
    }
    #[cfg(windows)]
    {
        assert!(
            info_a1.fingerprint.starts_with("local:win:"),
            "unexpected Windows fingerprint: {}",
            info_a1.fingerprint
        );
        assert_eq!(caps_a, EndpointCapabilities::windows_ntfs());
        assert_eq!(caps_a.case_folding, CaseFoldingMode::UnicodeSimple);
        assert!(!caps_a.supports_case_only_rename);
        assert_eq!(caps_a.mtime_granularity_ms, 1);
        assert!(caps_a.supports_symlinks);
    }
    #[cfg(target_os = "macos")]
    {
        assert!(
            info_a1.fingerprint.starts_with("local:macos:"),
            "unexpected macOS fingerprint: {}",
            info_a1.fingerprint
        );
        assert_eq!(caps_a.mtime_granularity_ms, 1);
        assert!(caps_a.supports_symlinks);
    }

    // 3. Unreadable root (chmod 000 / ACL deny Read) must fail probe_root with PermissionDenied.
    let unreadable_dir = TempDir::new("probe_unreadable");
    let unreadable_ep = LocalEndpoint::new("unreadable", unreadable_dir.path()).unwrap();
    if let Some(_guard) = UnreadableDirGuard::lock(unreadable_dir.path()) {
        let perm_err = unreadable_ep.probe_root().await.unwrap_err();
        assert!(
            matches!(perm_err, StorageError::PermissionDenied(_)),
            "expected PermissionDenied for unreadable root, got {perm_err:?}"
        );
    }

    // 4. Root replaced by a regular file after open must return RootUnavailable.
    let replaced_parent = TempDir::new("probe_replaced");
    let replaced_root = replaced_parent.path().join("target_root");
    fs::create_dir_all(&replaced_root).unwrap();
    let replaced_ep = LocalEndpoint::new("replaced", &replaced_root).unwrap();
    fs::remove_dir(&replaced_root).unwrap();
    fs::write(&replaced_root, b"now a file").unwrap();
    assert!(matches!(
        replaced_ep.probe_root().await.unwrap_err(),
        StorageError::RootUnavailable(_)
    ));
}

#[tokio::test]
async fn probe_root_on_read_only_root_succeeds_without_leftover_temps_and_falls_back_safely() {
    let dir = TempDir::new("probe_readonly");
    fs::write(dir.path().join("existing.txt"), b"keep").unwrap();

    let ep = LocalEndpoint::new("ro_probe", dir.path())
        .expect("open LocalEndpoint")
        .with_job_id("roprobe1");

    let Some(_ro_guard) = ReadOnlyDirGuard::lock(dir.path()) else {
        return;
    };

    let info = ep
        .probe_root()
        .await
        .expect("probe_root must succeed on a read-only root");
    assert_ne!(info.fingerprint, "");
    assert!(info.root_id.is_none());

    // Zero probe temp files may exist.
    let names = raw_dir_basenames(dir.path());
    assert!(
        !names
            .iter()
            .any(|n| n.to_string_lossy().starts_with(TMP_PREFIX)),
        "read-only probe_root must leave no temp files, found {names:?}"
    );

    // On macOS APFS, a read-only root cannot run the write probe and MUST stay conservatively on
    // `CaseFoldingMode::UnicodeFull` (`supports_case_only_rename == false`).
    #[cfg(target_os = "macos")]
    {
        assert_eq!(ep.capabilities().case_folding, CaseFoldingMode::UnicodeFull);
        assert!(!ep.capabilities().supports_case_only_rename);
        assert!(!ep.capabilities().is_case_sensitive());
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn macos_apfs_probe_root_dynamically_probes_case_sensitivity_and_cleans_up() {
    let dir = TempDir::new("apfs_dynamic_probe");
    let ep = LocalEndpoint::new("apfs_dyn", dir.path())
        .expect("open APFS LocalEndpoint")
        .with_job_id("apfsdyn1");

    // 1. Before probe_root, APFS root starts conservatively on `CaseFoldingMode::UnicodeFull`.
    assert_eq!(ep.capabilities(), EndpointCapabilities::macos_apfs());
    assert_eq!(ep.capabilities().case_folding, CaseFoldingMode::UnicodeFull);
    assert!(!ep.capabilities().supports_case_only_rename);

    // 2. Run probe_root on the writable APFS root.
    let info = ep.probe_root().await.expect("APFS probe_root succeeds");
    assert!(
        info.fingerprint.starts_with("local:macos:"),
        "expected macOS fingerprint, got {}",
        info.fingerprint
    );
    assert!(info.root_id.is_none());

    // Probe temp files MUST be removed immediately.
    let after_probe = raw_dir_basenames(dir.path());
    assert!(
        after_probe.is_empty(),
        "APFS probe_root must clean up all probe temp files, found {after_probe:?}"
    );

    // Independently observe host APFS volume case sensitivity in an isolated scratch dir.
    let check_dir = TempDir::new("apfs_case_oracle");
    let lower_oracle = check_dir.path().join("oracle_a");
    let upper_oracle = check_dir.path().join("oracle_A");
    let _f1 = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lower_oracle)
        .expect("create lower oracle");
    let volume_is_case_sensitive = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&upper_oracle)
        .is_ok();

    ep.write_stream(
        "op-apfs-upper",
        &rel("Readme.md"),
        5,
        1_700_000_000_000,
        stream_of(b"UPPER"),
        Some(&ExpectedEntryState::absent()),
        VerifyPolicy::StreamHash,
        None,
        CheckpointCallback::noop(),
        PreCommitHook::noop(),
    )
    .await
    .expect("write Readme.md");

    if volume_is_case_sensitive {
        assert_eq!(ep.capabilities().case_folding, CaseFoldingMode::None);
        assert!(ep.capabilities().supports_case_only_rename);
        assert!(ep.capabilities().is_case_sensitive());

        // Legitimate Readme.md / readme.md pair must NOT be falsely blocked on case-sensitive APFS.
        ep.write_stream(
            "op-apfs-lower",
            &rel("readme.md"),
            5,
            1_700_000_000_000,
            stream_of(b"lower"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect("case-sensitive APFS must allow Readme.md and readme.md to coexist");
    } else {
        assert_eq!(ep.capabilities().case_folding, CaseFoldingMode::UnicodeFull);
        assert!(!ep.capabilities().supports_case_only_rename);
        assert!(!ep.capabilities().is_case_sensitive());

        let err = ep
            .write_stream(
                "op-apfs-lower",
                &rel("readme.md"),
                5,
                1_700_000_000_000,
                stream_of(b"lower"),
                Some(&ExpectedEntryState::absent()),
                VerifyPolicy::StreamHash,
                None,
                CheckpointCallback::noop(),
                PreCommitHook::noop(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::PreconditionFailed { .. }));
    }

    // 3. Switching root to read-only MUST fall back conservatively to `CaseFoldingMode::UnicodeFull`.
    if let Some(_ro_guard) = ReadOnlyDirGuard::lock(dir.path()) {
        let info_ro = ep
            .probe_root()
            .await
            .expect("probe_root succeeds on read-only APFS root");
        assert_eq!(info_ro, info);
        assert_eq!(ep.capabilities().case_folding, CaseFoldingMode::UnicodeFull);
        assert!(!ep.capabilities().supports_case_only_rename);
        assert!(!ep.capabilities().is_case_sensitive());

        let names = raw_dir_basenames(dir.path());
        assert!(
            !names
                .iter()
                .any(|n| n.to_string_lossy().starts_with(TMP_PREFIX)),
            "read-only APFS probe_root must leave zero probe temp files: {names:?}"
        );
    }
}

// ============================================================================
// Scan Pruning of Excluded Directory Subtrees (issue #104, `docs/specs/storage.md` §4.3)
// ============================================================================

fn prune_options(exclude_globs: &[&str]) -> ScanOptions {
    let rules = FilterRules {
        exclude_globs: exclude_globs.iter().map(|g| (*g).to_owned()).collect(),
        ..FilterRules::default()
    }
    .compile(None)
    .expect("valid filter rules");
    ScanOptions::pruned_by(Arc::new(rules))
}

async fn full_scan(ep: &LocalEndpoint, options: &ScanOptions) -> sumsync_model::EndpointSnapshot {
    let ScanResult::Full { snapshot, .. } = ep
        .scan_with_options(None, options)
        .await
        .expect("scan succeeds")
    else {
        panic!("expected Full scan");
    };
    snapshot
}

#[tokio::test]
async fn scan_counts_each_listed_entry_once() {
    let dir = TempDir::new("discovered");
    fs::create_dir_all(dir.path().join("sub")).unwrap();
    for path in ["a.txt", "b.txt", "sub/c.txt"] {
        fs::write(dir.path().join(path), b"x").unwrap();
    }
    let ep = LocalEndpoint::new("discovered", dir.path()).unwrap();
    let discovered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let options = ScanOptions {
        discovered: Some(Arc::clone(&discovered)),
        ..ScanOptions::default()
    };

    full_scan(&ep, &options).await;

    assert_eq!(discovered.load(std::sync::atomic::Ordering::SeqCst), 4);
}

#[tokio::test]
async fn pruned_scan_skips_excluded_and_system_subtrees_on_real_fs() {
    let dir = TempDir::new("prune_scan");
    for (path, bytes) in [
        ("src/main.rs", b"fn main() {}".as_slice()),
        ("app/keep.txt", b"keep"),
        ("app/node_modules/pkg/index.js", b"module"),
        ("app/node_modules/locked/secret.js", b"secret"),
        ("vendor/lib.rs", b"lib"),
        (".sumsync-versions/2026/old.txt", b"old"),
    ] {
        let full = dir.path().join(path);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, bytes).unwrap();
    }
    let ep = LocalEndpoint::new("prune", dir.path()).unwrap();
    let options = prune_options(&["**/node_modules/**", "**/vendor"]);

    // An unreadable directory nested inside the excluded subtree (skipped when the test
    // runs as root, where directory permissions are not enforced).
    let locked = dir.path().join("app/node_modules/locked");
    let guard = UnreadableDirGuard::lock(&locked);

    let unpruned = full_scan(&ep, &ScanOptions::default()).await;
    assert!(unpruned.pruned_excluded_dirs.is_empty());
    assert!(
        unpruned
            .entries
            .contains_key(&rel("app/node_modules/pkg/index.js"))
    );
    assert!(
        unpruned
            .entries
            .contains_key(&rel(".sumsync-versions/2026/old.txt"))
    );
    if guard.is_some() {
        assert!(unpruned.issues.iter().any(|issue| matches!(
            issue,
            ScanIssue::PermissionDenied { path, is_directory: true, .. }
                if path == &rel("app/node_modules/locked")
        )));
    }

    let pruned = full_scan(&ep, &options).await;
    let paths: Vec<&str> = pruned.entries.keys().map(RelPath::as_str).collect();
    assert_eq!(
        paths,
        vec![
            ".sumsync-versions",
            "app",
            "app/keep.txt",
            "app/node_modules",
            "src",
            "src/main.rs",
            "vendor",
        ]
    );
    for dir_path in [".sumsync-versions", "app/node_modules", "vendor"] {
        assert_eq!(pruned.entries[&rel(dir_path)].kind, EntryKind::Directory);
    }
    assert_eq!(
        pruned.pruned_excluded_dirs,
        [rel("app/node_modules"), rel("vendor")]
            .into_iter()
            .collect()
    );
    // The unreadable directory inside the pruned subtree is never opened.
    assert!(pruned.issues.is_empty(), "{:?}", pruned.issues);

    // Bare entries of pruned directories match what an unpruned scan reports for them.
    for dir_path in [".sumsync-versions", "app/node_modules", "vendor"] {
        assert_eq!(
            pruned.entries[&rel(dir_path)].file_id,
            unpruned.entries[&rel(dir_path)].file_id
        );
    }
}

#[tokio::test]
async fn pruned_scan_under_follow_prunes_by_rel_path_not_symlink_target() {
    let dir = TempDir::new("prune_follow");
    let root = dir.path();
    for (path, bytes) in [
        ("node_modules/m.js", b"module".as_slice()),
        ("real_dir/inner.txt", b"inner"),
        ("src/main.rs", b"fn main() {}"),
        ("app/keep.txt", b"keep"),
    ] {
        let full = root.join(path);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, bytes).unwrap();
    }
    // A symlink outside any excluded directory pointing INTO one ...
    if !try_create_dir_symlink(&root.join("src/dep"), &root.join("node_modules")) {
        return;
    }
    // ... and a symlink whose own path is excluded pointing OUT to an in-scope directory.
    assert!(try_create_dir_symlink(
        &root.join("app/node_modules"),
        &root.join("real_dir")
    ));

    let ep = LocalEndpoint::new("prune_follow", root)
        .unwrap()
        .with_symlink_policy(SymlinkPolicy::Follow);
    let pruned = full_scan(&ep, &prune_options(&["**/node_modules/**"])).await;
    assert!(pruned.issues.is_empty(), "{:?}", pruned.issues);

    // `src/dep` is not excluded, so its dereferenced contents are in scope.
    assert_eq!(pruned.entries[&rel("src/dep")].kind, EntryKind::Directory);
    assert!(pruned.entries.contains_key(&rel("src/dep/m.js")));
    // The same directory reached through its excluded real path is pruned.
    assert!(!pruned.entries.contains_key(&rel("node_modules/m.js")));
    // The excluded symlink is emitted as a bare directory and never followed.
    assert_eq!(
        pruned.entries[&rel("app/node_modules")].kind,
        EntryKind::Directory
    );
    assert!(
        !pruned
            .entries
            .contains_key(&rel("app/node_modules/inner.txt"))
    );
    assert!(pruned.entries.contains_key(&rel("real_dir/inner.txt")));
    assert_eq!(
        pruned.pruned_excluded_dirs,
        [rel("app/node_modules"), rel("node_modules")]
            .into_iter()
            .collect()
    );
}

#[tokio::test]
async fn single_file_permission_denied_across_scan_compute_hash_and_read_stream() {
    // Ensure cleanup always restores permissions so TempDir::drop can remove the file.
    struct RestorePerm(PathBuf);
    impl Drop for RestorePerm {
        fn drop(&mut self) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o644));
            }
            #[cfg(windows)]
            {
                let user = std::env::var("USERNAME").unwrap_or_default();
                if !user.is_empty() {
                    let _ = std::process::Command::new("icacls")
                        .arg(&self.0)
                        .arg("/remove:d")
                        .arg(&user)
                        .output();
                }
            }
        }
    }

    let dir = TempDir::new("single_file_perm");
    let secret = dir.path().join("secret.txt");
    let ok_file = dir.path().join("ok.txt");
    fs::write(&secret, b"cannot-read-me").unwrap();
    fs::write(&ok_file, b"readable").unwrap();

    #[cfg(unix)]
    let applied = {
        use std::os::unix::fs::PermissionsExt;
        // Skip if running as root (chmod 000 is bypassed by CAP_DAC_OVERRIDE).
        let is_root = std::process::Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .is_some_and(|s| s.trim() == "0");
        if is_root {
            false
        } else {
            fs::set_permissions(&secret, fs::Permissions::from_mode(0o000)).is_ok()
        }
    };
    #[cfg(windows)]
    let applied = {
        let user = std::env::var("USERNAME").unwrap_or_default();
        if user.is_empty() {
            false
        } else {
            std::process::Command::new("icacls")
                .arg(&secret)
                .arg("/deny")
                .arg(format!("{user}:(R)"))
                .output()
                .is_ok_and(|o| o.status.success())
        }
    };
    #[cfg(not(any(unix, windows)))]
    let applied = false;

    if !applied {
        eprintln!("skipping single-file PermissionDenied test: ACL/chmod restriction unavailable");
        return;
    }

    let _guard = RestorePerm(secret.clone());

    let ep = LocalEndpoint::new("perm", dir.path()).unwrap();

    // 1. Scan still sees `ok.txt` (does not abort the whole root scan on a single unreadable file).
    let ScanResult::Full { snapshot, .. } = ep.scan(None).await.expect("scan succeeds") else {
        panic!("expected Full scan");
    };
    assert!(snapshot.entries.contains_key(&rel("ok.txt")));

    // 2. Pass-2 compute_hash fails closed with PermissionDenied.
    let hash_err = ep
        .compute_hash(&rel("secret.txt"), HashAlgorithm::Blake3)
        .await
        .unwrap_err();
    assert!(
        matches!(hash_err, StorageError::PermissionDenied(_)),
        "expected PermissionDenied from compute_hash, got {hash_err:?}"
    );

    // 3. read_stream fails closed with PermissionDenied.
    let Err(read_err) = ep.read_stream(&rel("secret.txt"), 0).await else {
        panic!("expected PermissionDenied from read_stream, got Ok");
    };
    assert!(
        matches!(read_err, StorageError::PermissionDenied(_)),
        "expected PermissionDenied from read_stream, got {read_err:?}"
    );
}

#[cfg(windows)]
#[tokio::test]
#[ignore = "requires elevated FAT32/exFAT VHDs via scripts/verify-vhd-case-soundness.ps1"]
async fn windows_vhd_local_endpoint_fat32_and_exfat_contract() {
    for (env_var, expected_fs) in [
        ("SUMSYNC_FAT32_TEST_ROOT", "FAT32"),
        ("SUMSYNC_EXFAT_TEST_ROOT", "exFAT"),
    ] {
        let Ok(root_str) = std::env::var(env_var) else {
            eprintln!("skipping {expected_fs} VHD LocalEndpoint check: {env_var} unset");
            continue;
        };
        let root = PathBuf::from(&root_str);
        assert!(
            root.exists(),
            "{expected_fs} root does not exist: {root_str}"
        );

        // Do NOT force fat32_usb() or volatile_file_ids(true) — exercise real
        // `GetVolumeInformationW` auto-detection inside `LocalEndpoint::probe_root()`.
        let ep = LocalEndpoint::new("vhd", &root)
            .expect("LocalEndpoint on VHD")
            .with_job_id("vhd-contract");
        let probe = ep.probe_root().await.expect("probe_root on VHD");
        assert_ne!(probe.fingerprint, "");

        let caps = ep.capabilities();
        assert_eq!(
            caps.mtime_granularity_ms, 2_000,
            "{expected_fs} VHD must auto-detect 2000ms mtime granularity"
        );

        let a = rel("vhd_test_a.txt");
        let b = rel("vhd_test_b.txt");
        let receipt_a = ep
            .write_stream(
                "vhd-w1",
                &a,
                5,
                1_700_000_000_000,
                stream_of(b"hello"),
                Some(&ExpectedEntryState::absent()),
                VerifyPolicy::StreamHash,
                None,
                CheckpointCallback::noop(),
                PreCommitHook::noop(),
            )
            .await
            .expect("write_stream a on VHD");
        assert!(
            receipt_a.entry.file_id.is_none(),
            "{expected_fs} VHD must auto-detect volatile file IDs and emit file_id: None"
        );

        // Create `b` and assert `rename_noreplace` (`expected_target = absent`) rejects collision.
        let receipt_b = ep
            .write_stream(
                "vhd-w2",
                &b,
                5,
                1_700_000_000_000,
                stream_of(b"world"),
                Some(&ExpectedEntryState::absent()),
                VerifyPolicy::StreamHash,
                None,
                CheckpointCallback::noop(),
                PreCommitHook::noop(),
            )
            .await
            .expect("write_stream b on VHD");
        let collide_err = ep
            .move_entry_if_unchanged(
                &a,
                &b,
                &ExpectedEntryState::from_entry(&receipt_a.entry),
                &ExpectedEntryState::absent(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(collide_err, StorageError::PreconditionFailed { .. }),
            "{expected_fs} VHD rename_noreplace must reject existing target, got {collide_err:?}"
        );
        ep.delete_entry_if_unchanged(&b, &ExpectedEntryState::from_entry(&receipt_b.entry))
            .await
            .expect("delete b before rename_noreplace");

        let moved = ep
            .move_entry_if_unchanged(
                &a,
                &b,
                &ExpectedEntryState::from_entry(&receipt_a.entry),
                &ExpectedEntryState::absent(),
            )
            .await
            .expect("rename_noreplace on VHD");
        assert!(moved.file_id.is_none());

        ep.delete_entry_if_unchanged(&b, &ExpectedEntryState::from_entry(&moved))
            .await
            .expect("cleanup on VHD");

        // Also exercise contained temp-file cleanup (`remove_temp_entry_contained`) on FAT32/exFAT.
        let orphan_tmp = root.join(temp_file_name(&job_prefix("vhd-contract"), "vhd_orphan"));
        fs::write(&orphan_tmp, b"tmp").expect("seed orphan temp on VHD");
        let removed = ep
            .cleanup_temp_files(Some("vhd_orphan"))
            .await
            .expect("cleanup_temp_files on VHD");
        assert_eq!(removed, 1, "{expected_fs} VHD must remove orphan temp file");
        assert!(!orphan_tmp.exists());
    }
}

#[tokio::test]
async fn interrupted_compute_hash_and_read_stream_release_handles_cleanly() {
    use tokio::io::AsyncReadExt as _;

    let dir = TempDir::new("interrupted-hash");
    let target = rel("large.bin");
    let data: Vec<u8> = (0usize..(2 * 1024 * 1024))
        .map(|i| u8::try_from(i.wrapping_mul(31) & 0xFF).unwrap_or(0))
        .collect();
    let expected = compute_bytes_hash(&data, HashAlgorithm::Blake3);
    fs::write(dir.path.join("large.bin"), &data).expect("seed large.bin");

    let ep = LocalEndpoint::new("int-hash", &dir.path).expect("LocalEndpoint");

    // 1. Mid-stream interruption of read_stream (mirroring cancelled read_back_hash):
    //    read a single chunk, drop the reader, then verify full hash and delete succeed cleanly.
    {
        let mut rd = ep.read_stream(&target, 0).await.expect("open read_stream");
        let mut chunk = vec![0u8; 64 * 1024];
        let n = rd.read(&mut chunk).await.expect("first chunk");
        assert!(n > 0);
        // Drop `rd` mid-stream before EOF.
    }

    // 2. Dropping a `compute_hash` future immediately (polling once then cancelling via select!)
    //    must not corrupt subsequent hashing or leave file handles locked on Windows.
    let _ = tokio::select! {
        biased;
        () = tokio::task::yield_now() => None,
        res = ep.compute_hash(&target, HashAlgorithm::Blake3) => Some(res),
    };

    let full_hash = ep
        .compute_hash(&target, HashAlgorithm::Blake3)
        .await
        .expect("compute_hash after interruption");
    assert_eq!(full_hash, expected);

    let entry = ep
        .stat(&target)
        .await
        .expect("stat")
        .expect("large.bin exists");
    ep.delete_entry_if_unchanged(&target, &ExpectedEntryState::from_entry(&entry))
        .await
        .expect("delete succeeds with no leaked handle");
}

// ============================================================================
// StorageEndpoint::list_dir & list_root_dir contract tests (issue #187)
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn local_endpoint_list_dir_and_list_root_dir_contract() {
    let dir = TempDir::new("list_dir_contract");
    fs::write(dir.path().join("top.txt"), b"hello").unwrap();
    fs::create_dir_all(dir.path().join("sub/nested")).unwrap();
    fs::write(dir.path().join("sub/a.txt"), b"alpha").unwrap();
    fs::write(dir.path().join("sub/nested/deep.txt"), b"deep").unwrap();
    fs::create_dir_all(dir.path().join("empty_dir")).unwrap();

    let ep = LocalEndpoint::new("list-dir-test", dir.path()).unwrap();

    // 1. Missing directory returns Ok(None).
    assert!(ep.list_dir(&rel("does_not_exist")).await.unwrap().is_none());
    assert!(ep.list_dir(&rel("sub/missing")).await.unwrap().is_none());

    // 2. Non-directory regular file returns Ok(None).
    assert!(ep.list_dir(&rel("top.txt")).await.unwrap().is_none());
    assert!(ep.list_dir(&rel("sub/a.txt")).await.unwrap().is_none());

    // 3. Non-recursive regular entries in `sub`: contains `sub/a.txt` and `sub/nested`, NOT `sub/nested/deep.txt`.
    let sub_entries = ep.list_dir(&rel("sub")).await.unwrap().expect("sub exists");
    let mut sub_names: Vec<(String, EntryKind)> = sub_entries
        .iter()
        .map(|e| (e.path.as_str().to_owned(), e.kind))
        .collect();
    sub_names.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        sub_names,
        vec![
            ("sub/a.txt".to_owned(), EntryKind::File),
            ("sub/nested".to_owned(), EntryKind::Directory),
        ]
    );

    // 4. Empty directory returns Ok(Some(vec![])).
    let empty_entries = ep
        .list_dir(&rel("empty_dir"))
        .await
        .unwrap()
        .expect("empty_dir exists");
    assert_eq!(empty_entries.len(), 0);

    // 5. list_root_dir lists immediate root entries non-recursively.
    let root_entries = ep.list_root_dir().await.unwrap();
    let mut root_names: Vec<(String, EntryKind)> = root_entries
        .iter()
        .map(|e| (e.path.as_str().to_owned(), e.kind))
        .collect();
    root_names.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        root_names,
        vec![
            ("empty_dir".to_owned(), EntryKind::Directory),
            ("sub".to_owned(), EntryKind::Directory),
            ("top.txt".to_owned(), EntryKind::File),
        ]
    );

    // 6. NFC collision fail-closed (`StorageError::Permanent`) when host FS allows NFC+NFD siblings.
    let nfc_dir = dir.path().join("nfc_box");
    fs::create_dir_all(&nfc_dir).unwrap();
    let composed_file = nfc_dir.join("Caf\u{00E9}.txt");
    let decomposed_file = nfc_dir.join("Cafe\u{0301}.txt");
    fs::write(&composed_file, b"nfc").unwrap();
    let wrote_distinct_nfd = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&decomposed_file)
    {
        Ok(mut f) => {
            use std::io::Write as _;
            let _ = f.write_all(b"nfd");
            true
        }
        Err(_) => false, // macOS APFS normalizes/collides at FS level
    };
    if wrote_distinct_nfd {
        let err = ep
            .list_dir(&rel("nfc_box"))
            .await
            .expect_err("NFC collision in list_dir must fail closed");
        assert!(
            matches!(err, StorageError::Permanent(_)),
            "expected Permanent on NFC collision, got {err:?}"
        );
    }

    // 7. Symlink handling: symlink child reported as EntryKind::Symlink without following;
    //    calling list_dir on a symlink-to-directory returns Ok(None); symlink ancestor returns PermissionDenied.
    let target_dir = dir.path().join("real_target");
    fs::create_dir_all(&target_dir).unwrap();
    fs::write(target_dir.join("secret.txt"), b"secret").unwrap();
    let link_dir = dir.path().join("sub/link_dir");
    #[cfg(unix)]
    let link_created = std::os::unix::fs::symlink(&target_dir, &link_dir).is_ok();
    #[cfg(windows)]
    let link_created = std::os::windows::fs::symlink_dir(&target_dir, &link_dir).is_ok();
    if link_created {
        let sub_with_link = ep.list_dir(&rel("sub")).await.unwrap().expect("sub exists");
        let link_entry = sub_with_link
            .iter()
            .find(|e| e.path == rel("sub/link_dir"))
            .expect("link_dir listed");
        assert_eq!(link_entry.kind, EntryKind::Symlink);
        assert!(
            ep.list_dir(&rel("sub/link_dir")).await.unwrap().is_none(),
            "list_dir on symlink-to-dir must return Ok(None) without following"
        );
        let anc_err = ep
            .list_dir(&rel("sub/link_dir/nested"))
            .await
            .expect_err("symlink ancestor must fail closed with PermissionDenied");
        assert!(matches!(anc_err, StorageError::PermissionDenied(_)));
    }

    // 8. PermissionDenied on unreadable directory (Unix non-root).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if unsafe { libc::geteuid() } != 0 {
            let locked = dir.path().join("unreadable");
            fs::create_dir_all(&locked).unwrap();
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
            let err = ep
                .list_dir(&rel("unreadable"))
                .await
                .expect_err("unreadable dir must return PermissionDenied");
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(matches!(err, StorageError::PermissionDenied(_)));
        }
    }
}

#[tokio::test]
async fn memory_endpoint_list_dir_and_list_root_dir_nfc_collision_and_semantics() {
    use sumsync_storage::MemoryEndpoint;

    let ep = MemoryEndpoint::linux_ext4("mem-list");
    ep.seed_file(&rel("top.txt"), &b"top"[..], 1_700_000_000_000)
        .unwrap();
    ep.seed_file(&rel("sub/a.txt"), &b"a"[..], 1_700_000_000_000)
        .unwrap();
    ep.seed_file(&rel("sub/nested/b.txt"), &b"b"[..], 1_700_000_000_000)
        .unwrap();
    ep.seed_raw_symlink(&["sub", "lnk"], "a.txt", 1_700_000_000_000)
        .unwrap();

    assert!(ep.list_dir(&rel("missing")).await.unwrap().is_none());
    assert!(ep.list_dir(&rel("top.txt")).await.unwrap().is_none());
    assert!(ep.list_dir(&rel("sub/lnk")).await.unwrap().is_none());

    let sub = ep.list_dir(&rel("sub")).await.unwrap().expect("sub");
    let mut sub_names: Vec<(String, EntryKind)> = sub
        .iter()
        .map(|e| (e.path.as_str().to_owned(), e.kind))
        .collect();
    sub_names.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        sub_names,
        vec![
            ("sub/a.txt".to_owned(), EntryKind::File),
            ("sub/lnk".to_owned(), EntryKind::Symlink),
            ("sub/nested".to_owned(), EntryKind::Directory),
        ]
    );

    let root = ep.list_root_dir().await.unwrap();
    let mut root_names: Vec<String> = root.iter().map(|e| e.path.as_str().to_owned()).collect();
    root_names.sort();
    assert_eq!(root_names, vec!["sub".to_owned(), "top.txt".to_owned()]);

    // Denied dir returns PermissionDenied.
    ep.simulate_permission_denied_dir(rel("sub"));
    assert!(matches!(
        ep.list_dir(&rel("sub")).await.unwrap_err(),
        StorageError::PermissionDenied(_)
    ));

    // NFC collision inside a subdirectory fails closed with StorageError::Permanent.
    let nfc_ep = MemoryEndpoint::linux_ext4("mem-nfc");
    nfc_ep
        .simulate_normalization_collision(Some(&rel("box")), "Caf\u{00E9}.txt", "Cafe\u{0301}.txt")
        .unwrap();
    assert!(matches!(
        nfc_ep.list_dir(&rel("box")).await.unwrap_err(),
        StorageError::Permanent(_)
    ));

    // NFC collision at root fails closed on list_root_dir with StorageError::Permanent.
    let nfc_root = MemoryEndpoint::linux_ext4("mem-nfc-root");
    nfc_root
        .simulate_normalization_collision(None, "Caf\u{00E9}.txt", "Cafe\u{0301}.txt")
        .unwrap();
    assert!(matches!(
        nfc_root.list_root_dir().await.unwrap_err(),
        StorageError::Permanent(_)
    ));
}
