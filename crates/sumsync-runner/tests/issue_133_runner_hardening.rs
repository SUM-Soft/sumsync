//! Runner-level regression tests for GitHub Issue #133:
//! - Source symlink retarget before `CreateSymlink` skips commit cleanly (I12).
//! - Post-scan pre-read source edit skips transfer instead of committing torn/stale bytes (I12).
//! - Windows locked source file (`share_mode(0)`) during `sync_endpoints` retries cleanly when
//!   released mid-backoff.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use sumsync_model::{
    CompareMethod, ConflictPolicy, EndpointCapabilities, EntryKind, ExecutionEvent,
    ExpectedEntryState, FileEntry, FilterRules, HashAlgorithm, JobConfig, RelPath, RootInfo,
    SafetyPolicy, SymlinkPolicy, SyncMode, VerifyPolicy, VersioningPolicy,
};
use sumsync_runner::{EventEmitter, SyncOptions, sync_endpoints};
use sumsync_state::{JobRecord, NewJob, StateStore};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, LocalEndpoint, MemoryEndpoint, PreCommitHook, ResumeContext,
    ScanResult, StorageEndpoint, StorageError, WriteReceipt,
};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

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
            "sumsync_i133_runner_{tag}_{}_{nanos}",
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

fn base_config(symlink_policy: SymlinkPolicy) -> JobConfig {
    JobConfig {
        mode: SyncMode::TwoWay,
        compare_method: CompareMethod::HashIfAvailable,
        conflict_policy: ConflictPolicy::MarkForReview,
        symlink_policy,
        verify_policy: VerifyPolicy::StreamHash,
        filters: FilterRules::default(),
        versioning: VersioningPolicy::PermanentDelete,
        safety: SafetyPolicy {
            max_delete_percent: Some(100.0),
            max_delete_count: Some(10_000),
            block_if_root_empty: false,
            allow_unattended_deletes: true,
            allow_non_atomic_overwrite: false,
        },
    }
}

fn create_job_mut(store: &mut StateStore, id: &str, cfg: JobConfig) -> JobRecord {
    store
        .create_job(&NewJob {
            job_id: id.to_owned(),
            name: format!("Test {id}"),
            left_endpoint_json: r#"{"type":"memory"}"#.to_owned(),
            right_endpoint_json: r#"{"type":"memory"}"#.to_owned(),
            config: cfg,
            now_ms: 1_700_000_000_000,
        })
        .expect("create job")
}

/// Wrapper endpoint that retargets a symlink on the source side right after the initial `scan()`,
/// immediately before `run_create_symlink_io` executes on the target side.
#[derive(Clone)]
struct RetargetBeforeCreateSymlink {
    inner: MemoryEndpoint,
    link_path: RelPath,
    new_target: String,
    retargeted: Arc<Mutex<bool>>,
}

#[async_trait]
impl StorageEndpoint for RetargetBeforeCreateSymlink {
    fn id(&self) -> &str {
        self.inner.id()
    }
    fn capabilities(&self) -> EndpointCapabilities {
        self.inner.capabilities()
    }
    async fn probe_root(&self) -> Result<RootInfo, StorageError> {
        self.inner.probe_root().await
    }
    async fn scan(&self, cursor: Option<&str>) -> Result<ScanResult, StorageError> {
        self.inner.scan(cursor).await
    }
    async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
        let mut done = self.retargeted.lock().await;
        if !*done && *path == self.link_path {
            *done = true;
            if let Some(existing) = self.inner.stat(path).await? {
                let _ = self
                    .inner
                    .create_symlink(
                        path,
                        &self.new_target,
                        &ExpectedEntryState::from_entry(&existing),
                    )
                    .await?;
            }
        }
        drop(done);
        self.inner.stat(path).await
    }
    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError> {
        self.inner.read_stream(path, offset).await
    }
    async fn write_stream(
        &self,
        op_id: &str,
        path: &RelPath,
        total_size: u64,
        mtime_ms: i64,
        stream: BoxAsyncRead,
        expected_target: Option<&ExpectedEntryState>,
        verify: VerifyPolicy,
        resume_ctx: Option<ResumeContext>,
        on_checkpoint: CheckpointCallback,
        before_commit: PreCommitHook,
    ) -> Result<WriteReceipt, StorageError> {
        self.inner
            .write_stream(
                op_id,
                path,
                total_size,
                mtime_ms,
                stream,
                expected_target,
                verify,
                resume_ctx,
                on_checkpoint,
                before_commit,
            )
            .await
    }
    async fn create_dir_all(&self, path: &RelPath) -> Result<(), StorageError> {
        self.inner.create_dir_all(path).await
    }
    async fn create_symlink(
        &self,
        path: &RelPath,
        target: &str,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        self.inner
            .create_symlink(path, target, expected_target)
            .await
    }
    async fn move_entry_if_unchanged(
        &self,
        from: &RelPath,
        to: &RelPath,
        expected_source: &ExpectedEntryState,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        self.inner
            .move_entry_if_unchanged(from, to, expected_source, expected_target)
            .await
    }
    async fn delete_entry_if_unchanged(
        &self,
        path: &RelPath,
        expected: &ExpectedEntryState,
    ) -> Result<(), StorageError> {
        self.inner.delete_entry_if_unchanged(path, expected).await
    }
    async fn cleanup_temp_files(&self, op_id_filter: Option<&str>) -> Result<usize, StorageError> {
        self.inner.cleanup_temp_files(op_id_filter).await
    }
    async fn compute_hash(
        &self,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<sumsync_model::ContentHash, StorageError> {
        self.inner.compute_hash(path, alg).await
    }
    async fn compute_temp_hash(
        &self,
        op_id: &str,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<sumsync_model::ContentHash, StorageError> {
        self.inner.compute_temp_hash(op_id, path, alg).await
    }
}

#[tokio::test]
async fn item6_create_symlink_skips_when_source_symlink_retargeted_before_write() {
    let mut store = StateStore::open_in_memory().expect("open state store");
    let job = create_job_mut(
        &mut store,
        "i133-symlink-retarget",
        base_config(SymlinkPolicy::PreserveIfSupported),
    );
    let shared_store = Arc::new(std::sync::Mutex::new(store));

    let left_raw = MemoryEndpoint::new("left", EndpointCapabilities::linux_ext4());
    let right = MemoryEndpoint::new("right", EndpointCapabilities::linux_ext4());
    left_raw
        .create_symlink(&rp("link"), "old_target.txt", &ExpectedEntryState::absent())
        .await
        .unwrap();

    let left = RetargetBeforeCreateSymlink {
        inner: left_raw.clone(),
        link_path: rp("link"),
        new_target: "new_target.txt".to_owned(),
        retargeted: Arc::new(Mutex::new(false)),
    };

    let events: Arc<std::sync::Mutex<Vec<ExecutionEvent>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let events_c = Arc::clone(&events);
    let opts = SyncOptions {
        cancel: CancellationToken::new(),
        emitter: EventEmitter::from_callback(move |ev| {
            events_c.lock().unwrap().push(ev);
        }),
        ..SyncOptions::default()
    };

    let _outcome = sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::new(left),
        Arc::new(right.clone()),
        opts,
    )
    .await
    .expect("sync completes cleanly with skipped symlink op");

    // Target MUST NOT have the stale `old_target.txt` symlink, and baseline MUST NOT be committed.
    assert!(
        right.stat(&rp("link")).await.unwrap().is_none(),
        "stale symlink target must NOT be written after source retarget"
    );
    let baseline = shared_store
        .lock()
        .unwrap()
        .get_baseline_entry(&job.job_id, &rp("link"))
        .unwrap();
    assert!(
        baseline.is_none(),
        "baseline must NOT be committed for retargeted symlink"
    );
    let saw_skip = events
        .lock()
        .unwrap()
        .iter()
        .any(|e| matches!(e, ExecutionEvent::SkippedConcurrentModification { .. }));
    assert!(
        saw_skip,
        "expected SkippedConcurrentModification event when source symlink was retargeted"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines, clippy::items_after_statements)]
async fn item6_post_scan_pre_read_same_size_same_mtime_source_edit_is_skipped() {
    let left_dir = TestDir::new("pre_read_left");
    let right_dir = TestDir::new("pre_read_right");
    let src_file = left_dir.path().join("data.bin");
    fs::write(&src_file, b"AAAA1111").unwrap();
    let orig_mtime = fs::metadata(&src_file).unwrap().modified().unwrap();

    let mut store = StateStore::open_in_memory().expect("open state store");
    let job = create_job_mut(
        &mut store,
        "i133-post-scan-edit",
        base_config(SymlinkPolicy::Skip),
    );
    let shared_store = Arc::new(std::sync::Mutex::new(store));

    let left_ep = LocalEndpoint::new("left", left_dir.path()).unwrap();
    let right_ep = LocalEndpoint::new("right", right_dir.path()).unwrap();

    // Wrap `left_ep` to perform an in-place same-size/same-mtime edit between `scan()` and `stat()`.
    #[derive(Clone)]
    struct EditAfterScan {
        inner: LocalEndpoint,
        file_path: PathBuf,
        orig_mtime: std::time::SystemTime,
        edited: Arc<Mutex<bool>>,
    }
    #[async_trait]
    impl StorageEndpoint for EditAfterScan {
        fn id(&self) -> &str {
            self.inner.id()
        }
        fn capabilities(&self) -> EndpointCapabilities {
            self.inner.capabilities()
        }
        async fn probe_root(&self) -> Result<RootInfo, StorageError> {
            self.inner.probe_root().await
        }
        async fn scan(&self, cursor: Option<&str>) -> Result<ScanResult, StorageError> {
            self.inner.scan(cursor).await
        }
        async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
            let mut done = self.edited.lock().await;
            if !*done && *path == rp("data.bin") {
                *done = true;
                std::thread::sleep(std::time::Duration::from_millis(5));
                use std::io::Write;
                let mut f = fs::OpenOptions::new()
                    .write(true)
                    .open(&self.file_path)
                    .unwrap();
                f.write_all(b"BBBB2222").unwrap();
                f.set_modified(self.orig_mtime).unwrap();
            }
            drop(done);
            self.inner.stat(path).await
        }
        async fn read_stream(
            &self,
            path: &RelPath,
            offset: u64,
        ) -> Result<BoxAsyncRead, StorageError> {
            self.inner.read_stream(path, offset).await
        }
        async fn write_stream(
            &self,
            op_id: &str,
            path: &RelPath,
            total_size: u64,
            mtime_ms: i64,
            stream: BoxAsyncRead,
            expected_target: Option<&ExpectedEntryState>,
            verify: VerifyPolicy,
            resume_ctx: Option<ResumeContext>,
            on_checkpoint: CheckpointCallback,
            before_commit: PreCommitHook,
        ) -> Result<WriteReceipt, StorageError> {
            self.inner
                .write_stream(
                    op_id,
                    path,
                    total_size,
                    mtime_ms,
                    stream,
                    expected_target,
                    verify,
                    resume_ctx,
                    on_checkpoint,
                    before_commit,
                )
                .await
        }
        async fn create_dir_all(&self, path: &RelPath) -> Result<(), StorageError> {
            self.inner.create_dir_all(path).await
        }
        async fn create_symlink(
            &self,
            path: &RelPath,
            target: &str,
            expected_target: &ExpectedEntryState,
        ) -> Result<FileEntry, StorageError> {
            self.inner
                .create_symlink(path, target, expected_target)
                .await
        }
        async fn move_entry_if_unchanged(
            &self,
            from: &RelPath,
            to: &RelPath,
            expected_source: &ExpectedEntryState,
            expected_target: &ExpectedEntryState,
        ) -> Result<FileEntry, StorageError> {
            self.inner
                .move_entry_if_unchanged(from, to, expected_source, expected_target)
                .await
        }
        async fn delete_entry_if_unchanged(
            &self,
            path: &RelPath,
            expected: &ExpectedEntryState,
        ) -> Result<(), StorageError> {
            self.inner.delete_entry_if_unchanged(path, expected).await
        }
        async fn cleanup_temp_files(
            &self,
            op_id_filter: Option<&str>,
        ) -> Result<usize, StorageError> {
            self.inner.cleanup_temp_files(op_id_filter).await
        }
        async fn compute_hash(
            &self,
            path: &RelPath,
            alg: HashAlgorithm,
        ) -> Result<sumsync_model::ContentHash, StorageError> {
            self.inner.compute_hash(path, alg).await
        }
        async fn compute_temp_hash(
            &self,
            op_id: &str,
            path: &RelPath,
            alg: HashAlgorithm,
        ) -> Result<sumsync_model::ContentHash, StorageError> {
            self.inner.compute_temp_hash(op_id, path, alg).await
        }
    }

    let wrapped_left = EditAfterScan {
        inner: left_ep,
        file_path: src_file.clone(),
        orig_mtime,
        edited: Arc::new(Mutex::new(false)),
    };

    let events: Arc<std::sync::Mutex<Vec<ExecutionEvent>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let events_c = Arc::clone(&events);
    let opts = SyncOptions {
        cancel: CancellationToken::new(),
        emitter: EventEmitter::from_callback(move |ev| {
            events_c.lock().unwrap().push(ev);
        }),
        ..SyncOptions::default()
    };

    let _outcome = sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::new(wrapped_left),
        Arc::new(right_ep),
        opts,
    )
    .await
    .expect("sync completes cleanly with skipped modified source");

    assert!(
        !right_dir.path().join("data.bin").exists(),
        "post-scan pre-read same-size/same-mtime edit MUST be skipped"
    );
    let saw_skip = events
        .lock()
        .unwrap()
        .iter()
        .any(|e| matches!(e, ExecutionEvent::SkippedConcurrentModification { .. }));
    assert!(saw_skip, "expected SkippedConcurrentModification event");
    let _ = EntryKind::File;
}

#[cfg(windows)]
#[tokio::test]
async fn item3_windows_sync_job_retries_transient_locked_source() {
    use std::os::windows::fs::OpenOptionsExt;
    use sumsync_storage::LockRetryConfig;

    let left_dir = TestDir::new("sync_lock_left");
    let right_dir = TestDir::new("sync_lock_right");
    let src_file = left_dir.path().join("busy.txt");
    fs::write(&src_file, b"payload-ok").unwrap();

    let mut store = StateStore::open_in_memory().expect("open state store");
    let job = create_job_mut(
        &mut store,
        "i133-win-locked-sync",
        base_config(SymlinkPolicy::Skip),
    );
    let shared_store = Arc::new(std::sync::Mutex::new(store));

    let left_ep = LocalEndpoint::new("left", left_dir.path())
        .unwrap()
        .with_lock_retry_config(LockRetryConfig::new(
            10,
            std::time::Duration::from_millis(20),
            std::time::Duration::from_millis(60),
        ));
    let right_ep = LocalEndpoint::new("right", right_dir.path()).unwrap();

    let lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&src_file)
        .unwrap();
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(45));
        drop(lock);
    });

    let _outcome = sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::new(left_ep),
        Arc::new(right_ep),
        SyncOptions::default(),
    )
    .await
    .expect("sync_endpoints retries past transient Windows source lock");
    releaser.join().unwrap();

    assert_eq!(
        fs::read(right_dir.path().join("busy.txt")).unwrap(),
        b"payload-ok"
    );
}

#[tokio::test]
#[allow(clippy::items_after_statements, clippy::too_many_lines)]
async fn item1_mid_scan_vanished_subdir_aborts_sync_with_zero_deletions_planned() {
    let left_dir = TestDir::new("mid_del_left");
    let right_dir = TestDir::new("mid_del_right");
    fs::create_dir_all(left_dir.path().join("z_dir")).unwrap();
    fs::write(left_dir.path().join("z_dir/secret.txt"), b"must-keep").unwrap();

    let mut store = StateStore::open_in_memory().expect("open state store");
    let job = create_job_mut(
        &mut store,
        "i133-mid-del-plan",
        base_config(SymlinkPolicy::Skip),
    );
    let shared_store = Arc::new(std::sync::Mutex::new(store));

    let left_ep = LocalEndpoint::new("left", left_dir.path()).unwrap();
    let right_ep = LocalEndpoint::new("right", right_dir.path()).unwrap();

    // Initial sync establishes baseline containing `z_dir` and `z_dir/secret.txt`.
    sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::new(left_ep.clone()),
        Arc::new(right_ep.clone()),
        SyncOptions::default(),
    )
    .await
    .expect("initial sync succeeds");
    assert!(right_dir.path().join("z_dir/secret.txt").exists());

    // Wrapper simulating a mid-scan vanished subdirectory abort (`StorageError::Transient`).
    #[derive(Clone)]
    struct FailScanTransient(LocalEndpoint);
    #[async_trait]
    impl StorageEndpoint for FailScanTransient {
        fn id(&self) -> &str {
            self.0.id()
        }
        fn capabilities(&self) -> EndpointCapabilities {
            self.0.capabilities()
        }
        async fn probe_root(&self) -> Result<RootInfo, StorageError> {
            self.0.probe_root().await
        }
        async fn scan(&self, _cursor: Option<&str>) -> Result<ScanResult, StorageError> {
            Err(StorageError::Transient(
                "subdirectory 'z_dir' vanished during scan; aborting to prevent false deletions (I10)".to_owned(),
            ))
        }
        async fn read_stream(
            &self,
            path: &RelPath,
            offset: u64,
        ) -> Result<BoxAsyncRead, StorageError> {
            self.0.read_stream(path, offset).await
        }
        async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
            self.0.stat(path).await
        }
        async fn write_stream(
            &self,
            op_id: &str,
            path: &RelPath,
            total_size: u64,
            mtime_ms: i64,
            stream: BoxAsyncRead,
            expected_target: Option<&ExpectedEntryState>,
            verify: VerifyPolicy,
            resume_ctx: Option<ResumeContext>,
            on_checkpoint: CheckpointCallback,
            before_commit: PreCommitHook,
        ) -> Result<WriteReceipt, StorageError> {
            self.0
                .write_stream(
                    op_id,
                    path,
                    total_size,
                    mtime_ms,
                    stream,
                    expected_target,
                    verify,
                    resume_ctx,
                    on_checkpoint,
                    before_commit,
                )
                .await
        }
        async fn create_dir_all(&self, path: &RelPath) -> Result<(), StorageError> {
            self.0.create_dir_all(path).await
        }
        async fn create_symlink(
            &self,
            path: &RelPath,
            target: &str,
            expected_target: &ExpectedEntryState,
        ) -> Result<FileEntry, StorageError> {
            self.0.create_symlink(path, target, expected_target).await
        }
        async fn move_entry_if_unchanged(
            &self,
            from: &RelPath,
            to: &RelPath,
            expected_source: &ExpectedEntryState,
            expected_target: &ExpectedEntryState,
        ) -> Result<FileEntry, StorageError> {
            self.0
                .move_entry_if_unchanged(from, to, expected_source, expected_target)
                .await
        }
        async fn delete_entry_if_unchanged(
            &self,
            path: &RelPath,
            expected: &ExpectedEntryState,
        ) -> Result<(), StorageError> {
            self.0.delete_entry_if_unchanged(path, expected).await
        }
        async fn cleanup_temp_files(
            &self,
            op_id_filter: Option<&str>,
        ) -> Result<usize, StorageError> {
            self.0.cleanup_temp_files(op_id_filter).await
        }
        async fn compute_hash(
            &self,
            path: &RelPath,
            alg: HashAlgorithm,
        ) -> Result<sumsync_model::ContentHash, StorageError> {
            self.0.compute_hash(path, alg).await
        }
        async fn compute_temp_hash(
            &self,
            op_id: &str,
            path: &RelPath,
            alg: HashAlgorithm,
        ) -> Result<sumsync_model::ContentHash, StorageError> {
            self.0.compute_temp_hash(op_id, path, alg).await
        }
    }

    let err = sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::new(FailScanTransient(left_ep)),
        Arc::new(right_ep),
        SyncOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("z_dir"),
        "expected Transient abort naming vanished z_dir, got {err}"
    );
    assert_eq!(
        fs::read(right_dir.path().join("z_dir/secret.txt")).unwrap(),
        b"must-keep",
        "zero deletions may be planned/executed under z_dir when scan fails closed"
    );
}
