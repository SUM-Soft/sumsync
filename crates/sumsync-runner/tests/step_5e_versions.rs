//! Step 5e integration & property-based test suite: version snapshot inspection and
//! atomic, read-back-verified restore (`docs/specs/cli.md` §11.4, `docs/specs/runner.md` §8.4,
//! Invariants I2, I4, I6, I12).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use proptest::prelude::*;
use sumsync_model::{
    ContentHash, EndpointCapabilities, EntryKind, ExpectedEntryState, FileEntry, HashAlgorithm,
    JobConfig, RelPath, RootInfo, Side, VerifyPolicy, VersioningPolicy,
};
use sumsync_runner::{
    EndpointConfig, ListVersionsOptions, OsJobLock, RestoreVersionOptions, RunnerError,
    SyncOptions, list_endpoint_versions, list_job_versions, restore_endpoint_version,
    restore_job_version, sync_endpoints, sync_job,
};
use sumsync_state::{JobRecord, NewJob, RunStatus, StateError, StateStore};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, LocalEndpoint, MemoryEndpoint, PreCommitHook, ResumeContext,
    ScanResult, StorageEndpoint, StorageError, WriteReceipt,
};
use tokio::io::AsyncReadExt;
use uuid::Uuid;

struct TempWorkspace {
    root: PathBuf,
    left: PathBuf,
    right: PathBuf,
    db_path: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("sumsync-step5e-{tag}-{}", Uuid::new_v4()));
        let left = root.join("left");
        let right = root.join("right");
        let db_path = root.join("state").join("state.db");
        fs::create_dir_all(&left).unwrap();
        fs::create_dir_all(&right).unwrap();
        Self {
            root,
            left,
            right,
            db_path,
        }
    }

    fn open_store(&self) -> Arc<Mutex<StateStore>> {
        Arc::new(Mutex::new(StateStore::open(&self.db_path).unwrap()))
    }

    fn create_local_job(
        &self,
        store: &Arc<Mutex<StateStore>>,
        name: &str,
        config: JobConfig,
    ) -> JobRecord {
        let job_id = Uuid::new_v4().to_string();
        let new_job = NewJob {
            job_id,
            name: name.to_owned(),
            config,
            left_endpoint_json: EndpointConfig::local(&self.left).to_json().unwrap(),
            right_endpoint_json: EndpointConfig::local(&self.right).to_json().unwrap(),
            now_ms: 1_700_000_000_000,
        };
        store.lock().unwrap().create_job(&new_job).unwrap()
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn rp(s: &str) -> RelPath {
    RelPath::new(s).unwrap()
}

fn write_file(base: &Path, rel: &str, bytes: &[u8]) {
    let full = base.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(full, bytes).unwrap();
}

fn create_mem_job(store: &Arc<Mutex<StateStore>>, name: &str, config: JobConfig) -> JobRecord {
    let new_job = NewJob {
        job_id: Uuid::new_v4().to_string(),
        name: name.to_owned(),
        config,
        left_endpoint_json: EndpointConfig::local("/virtual/left").to_json().unwrap(),
        right_endpoint_json: EndpointConfig::local("/virtual/right").to_json().unwrap(),
        now_ms: 1_700_000_000_000,
    };
    store.lock().unwrap().create_job(&new_job).unwrap()
}

async fn read_endpoint_bytes(ep: &dyn StorageEndpoint, path: &RelPath) -> Vec<u8> {
    let mut stream = ep.read_stream(path, 0).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    buf
}

fn seed_local_version_file(
    root: &Path,
    version_folder: &str,
    bucket: &str,
    op_id: &str,
    rel: &str,
    bytes: &[u8],
) -> PathBuf {
    let full = root.join(version_folder).join(bucket).join(op_id).join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&full, bytes).unwrap();
    full
}

/// Wrapper delegating all operations to a real [`LocalEndpoint`] while injecting a controlled
/// `write_stream` failure (used to verify real-OS `--overwrite` victim rollback).
struct FailingWriteEndpoint {
    inner: Arc<LocalEndpoint>,
}

#[async_trait]
impl StorageEndpoint for FailingWriteEndpoint {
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
        self.inner.stat(path).await
    }

    async fn list_dir(&self, path: &RelPath) -> Result<Option<Vec<FileEntry>>, StorageError> {
        self.inner.list_dir(path).await
    }

    async fn list_root_dir(&self) -> Result<Vec<FileEntry>, StorageError> {
        self.inner.list_root_dir().await
    }

    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError> {
        self.inner.read_stream(path, offset).await
    }

    async fn write_stream(
        &self,
        _op_id: &str,
        path: &RelPath,
        _total_size: u64,
        _mtime_ms: i64,
        _stream: BoxAsyncRead,
        _expected_target: Option<&ExpectedEntryState>,
        verify: VerifyPolicy,
        _resume_ctx: Option<ResumeContext>,
        _on_checkpoint: CheckpointCallback,
        _before_commit: PreCommitHook,
    ) -> Result<WriteReceipt, StorageError> {
        // Assert restore ALWAYS requests VerifyReadBack even on the failing path.
        assert_eq!(verify, VerifyPolicy::VerifyReadBack);
        Err(StorageError::VerificationMismatch {
            path: path.clone(),
            expected: "deadbeef".to_owned(),
            actual: "00000000".to_owned(),
        })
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
    ) -> Result<ContentHash, StorageError> {
        self.inner.compute_hash(path, alg).await
    }

    async fn compute_temp_hash(
        &self,
        op_id: &str,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        self.inner.compute_temp_hash(op_id, path, alg).await
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn same_second_multi_op_listing_ordering_and_filters() {
    let ws = TempWorkspace::new("same-sec-list");
    let store = ws.open_store();
    let job = ws.create_local_job(&store, "Versions-Job", JobConfig::default());

    let t0 = 1_765_026_123_000_i64; // 2025-12-06_13-02-03 UTC

    // Run 1 (baseline seed): alpha.txt, docs/beta.txt, docs/sub/gamma.txt.
    write_file(&ws.left, "alpha.txt", b"alpha-v1");
    write_file(&ws.left, "docs/beta.txt", b"beta-v1");
    write_file(&ws.left, "docs/sub/gamma.txt", b"gamma-v1");
    let r1 = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(t0 - 10_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r1.run.status, RunStatus::Completed);

    // Run 2 at `t0 + 100ms`: overwrite alpha.txt and delete docs/beta.txt on Right (two ops in
    // the exact same second + same run) AND overwrite docs/sub/gamma.txt on Left!
    write_file(&ws.left, "alpha.txt", b"alpha-v2-longer");
    fs::remove_file(ws.left.join("docs/beta.txt")).unwrap();
    write_file(&ws.right, "docs/sub/gamma.txt", b"gamma-v2-from-right");
    let r2 = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(t0 + 100),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);

    // Run 3 in the EXACT SAME SECOND (`t0 + 800ms`): overwrite alpha.txt again on Right with a
    // distinct byte length so `HashIfAvailable` never hits a same-size/same-tick fast-path on
    // coarser filesystem clocks (e.g. Windows NTFS ~15.6ms timer quantum).
    write_file(&ws.left, "alpha.txt", b"alpha-v3-newest-distinct-len");
    let r3 = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(t0 + 800),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r3.run.status, RunStatus::Completed);

    // List all snapshots across both sides (resolve by job_id too!).
    let all = {
        let guard = store.lock().unwrap();
        list_job_versions(&guard, &job.job_id, &ListVersionsOptions::default()).unwrap()
    };
    assert_eq!(all.job_id, job.job_id);
    assert_eq!(all.job_name, "Versions-Job");
    assert_eq!(all.version_folder, ".sumsync-versions");
    assert_eq!(all.snapshots.len(), 4, "got {:?}", all.snapshots);

    // Newest-first: Run 3's alpha.txt (`t0 + 800`, fencing_token=3) MUST appear BEFORE all Run 2
    // snapshots (`t0 + 100`, fencing_token=2), even though both share `2025-12-06_13-02-03`!
    assert_eq!(all.snapshots[0].run_id, r3.run.run_id);
    assert_eq!(all.snapshots[0].rel_path, rp("alpha.txt"));
    assert_eq!(all.snapshots[0].side, Side::Right);
    assert_eq!(all.snapshots[0].kind, EntryKind::File);
    assert_eq!(all.snapshots[0].size, b"alpha-v2-longer".len() as u64);
    assert_eq!(all.snapshots[0].timestamp, "2025-12-06_13-02-03");

    // All remaining 3 snapshots belong to Run 2 with distinct collision-free `op_id`s.
    let r2_snaps = &all.snapshots[1..];
    assert!(r2_snaps.iter().all(|s| s.run_id == r2.run.run_id));
    let distinct_op_ids: BTreeSet<&str> = r2_snaps.iter().map(|s| s.op_id.as_str()).collect();
    assert_eq!(distinct_op_ids.len(), 3);

    // Side filtering: Left has only `docs/sub/gamma.txt`; Right has 3 snapshots.
    let left_only = {
        let guard = store.lock().unwrap();
        list_job_versions(
            &guard,
            &job.name,
            &ListVersionsOptions {
                side: Some(Side::Left),
                path: None,
                ..ListVersionsOptions::default()
            },
        )
        .unwrap()
    };
    assert_eq!(left_only.snapshots.len(), 1);
    assert_eq!(left_only.snapshots[0].rel_path, rp("docs/sub/gamma.txt"));
    assert_eq!(left_only.snapshots[0].side, Side::Left);

    let right_only = {
        let guard = store.lock().unwrap();
        list_job_versions(
            &guard,
            &job.name,
            &ListVersionsOptions {
                side: Some(Side::Right),
                path: None,
                ..ListVersionsOptions::default()
            },
        )
        .unwrap()
    };
    assert_eq!(right_only.snapshots.len(), 3);
    assert!(right_only.snapshots.iter().all(|s| s.side == Side::Right));

    // Exact `--path alpha.txt` filtering returns Run 3 BEFORE Run 2 (newest-first).
    let alpha_only = {
        let guard = store.lock().unwrap();
        list_job_versions(
            &guard,
            &job.name,
            &ListVersionsOptions {
                side: None,
                path: Some(rp("alpha.txt")),
                ..ListVersionsOptions::default()
            },
        )
        .unwrap()
    };
    assert_eq!(alpha_only.snapshots.len(), 2);
    assert_eq!(alpha_only.snapshots[0].run_id, r3.run.run_id);
    assert_eq!(alpha_only.snapshots[1].run_id, r2.run.run_id);

    // Subtree `--path docs` matches `docs/beta.txt` and `docs/sub/gamma.txt`, NOT `alpha.txt`.
    let docs_tree = {
        let guard = store.lock().unwrap();
        list_job_versions(
            &guard,
            &job.name,
            &ListVersionsOptions {
                side: None,
                path: Some(rp("docs")),
                ..ListVersionsOptions::default()
            },
        )
        .unwrap()
    };
    assert_eq!(docs_tree.snapshots.len(), 2);
    let doc_paths: BTreeSet<RelPath> = docs_tree
        .snapshots
        .iter()
        .map(|s| s.rel_path.clone())
        .collect();
    assert_eq!(
        doc_paths,
        BTreeSet::from([rp("docs/beta.txt"), rp("docs/sub/gamma.txt")])
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn atomic_restore_keeps_history_intact_and_enforces_ambiguity_and_overwrite_guards() {
    let ws = TempWorkspace::new("restore-core");
    let store = ws.open_store();
    let job = ws.create_local_job(&store, "Restore-Job", JobConfig::default());

    let t1 = 1_765_026_100_000_i64; // 2025-12-06_13-01-40
    let t2 = 1_765_026_200_000_i64; // 2025-12-06_13-03-20

    // Seed snapshots of `shared.txt` on BOTH Left and Right, plus `deleted.txt` only on Right.
    let left_snap_file = seed_local_version_file(
        &ws.left,
        ".sumsync-versions",
        "2025-12-06_13-01-40_run-left",
        "op-l1",
        "shared.txt",
        b"from-left-snapshot",
    );
    let right_snap_old = seed_local_version_file(
        &ws.right,
        ".sumsync-versions",
        "2025-12-06_13-01-40_run-r1",
        "op-r1",
        "shared.txt",
        b"from-right-v1",
    );
    let right_snap_new = seed_local_version_file(
        &ws.right,
        ".sumsync-versions",
        "2025-12-06_13-03-20_run-r2",
        "op-r2",
        "shared.txt",
        b"from-right-v2",
    );
    let deleted_snap = seed_local_version_file(
        &ws.right,
        ".sumsync-versions",
        "2025-12-06_13-03-20_run-del",
        "op-del",
        "nested/deleted.txt",
        b"recovered-deleted-bytes",
    );

    // 1. Fail-closed when `--side` is omitted and snapshots exist on BOTH Left and Right.
    let ambig = restore_job_version(
        Arc::clone(&store),
        &job.name,
        RestoreVersionOptions::new(rp("shared.txt")),
    )
    .await
    .expect_err("must fail closed on cross-side ambiguity");
    assert!(
        matches!(
            ambig,
            RunnerError::AmbiguousVersionSide {
                left_count: 1,
                right_count: 2,
                ..
            }
        ),
        "unexpected error: {ambig:?}"
    );
    assert!(!ws.left.join("shared.txt").exists());
    assert!(!ws.right.join("shared.txt").exists());

    // 2. Unambiguous single-side restore (`nested/deleted.txt` only exists on Right) succeeds
    //    without `--side`, creates parent dirs, verifies read-back hash, and keeps snapshot intact!
    let restored_del = restore_job_version(
        Arc::clone(&store),
        &job.name,
        RestoreVersionOptions::new(rp("nested/deleted.txt")),
    )
    .await
    .unwrap();
    assert_eq!(restored_del.side, Side::Right);
    assert_eq!(restored_del.restored_to, rp("nested/deleted.txt"));
    assert_eq!(
        restored_del.bytes_written,
        b"recovered-deleted-bytes".len() as u64
    );
    assert!(restored_del.verified_hash.is_some());
    assert!(!restored_del.overwritten);
    assert!(restored_del.preserved_existing_path.is_none());
    assert!(restored_del.original_snapshot_intact);
    assert_eq!(
        fs::read(ws.right.join("nested/deleted.txt")).unwrap(),
        b"recovered-deleted-bytes"
    );
    // Original snapshot MUST remain intact on disk!
    assert_eq!(fs::read(&deleted_snap).unwrap(), b"recovered-deleted-bytes");

    // 3. Explicit `--side right` selects the strictly newer timestamp (`run-r2`), keeping history intact.
    let mut opts_right = RestoreVersionOptions::new(rp("shared.txt"));
    opts_right.side = Some(Side::Right);
    let res_r2 = restore_job_version(Arc::clone(&store), &job.name, opts_right)
        .await
        .unwrap();
    assert_eq!(res_r2.snapshot.run_id, "run-r2");
    assert_eq!(
        fs::read(ws.right.join("shared.txt")).unwrap(),
        b"from-right-v2"
    );
    assert_eq!(fs::read(&right_snap_new).unwrap(), b"from-right-v2");
    assert_eq!(fs::read(&right_snap_old).unwrap(), b"from-right-v1");

    // 4. Existing destination WITHOUT `--overwrite` MUST fail closed and leave file untouched.
    let mut no_overwrite = RestoreVersionOptions::new(rp("shared.txt"));
    no_overwrite.side = Some(Side::Right);
    no_overwrite.run_id = Some("run-r1".to_owned());
    let exists_err = restore_job_version(Arc::clone(&store), &job.name, no_overwrite)
        .await
        .expect_err("must fail closed when destination exists without --overwrite");
    assert!(
        matches!(
            exists_err,
            RunnerError::DestinationExists {
                side: Side::Right,
                ..
            }
        ),
        "unexpected error: {exists_err:?}"
    );
    assert_eq!(
        fs::read(ws.right.join("shared.txt")).unwrap(),
        b"from-right-v2"
    );

    // 5. With `--overwrite` and `--run-id run-r1`: preserves current `"from-right-v2"` into a
    //    fresh collision-free version slot and restores `"from-right-v1"` atomically!
    let mut overwrite_opts = RestoreVersionOptions::new(rp("shared.txt"));
    overwrite_opts.side = Some(Side::Right);
    overwrite_opts.run_id = Some("run-r1".to_owned());
    overwrite_opts.overwrite = true;
    overwrite_opts.now_ms_override = Some(t2 + 60_000);
    let res_ow = restore_job_version(Arc::clone(&store), &job.name, overwrite_opts)
        .await
        .unwrap();
    assert!(res_ow.overwritten);
    assert!(res_ow.original_snapshot_intact);
    let preserved_rel = res_ow
        .preserved_existing_path
        .as_ref()
        .expect("must record preserved backup slot");
    assert!(preserved_rel.as_str().starts_with(".sumsync-versions/"));
    assert!(preserved_rel.as_str().ends_with("/shared.txt"));
    assert_eq!(
        fs::read(ws.right.join("shared.txt")).unwrap(),
        b"from-right-v1"
    );
    assert_eq!(
        fs::read(ws.right.join(preserved_rel.as_str())).unwrap(),
        b"from-right-v2"
    );
    // Original `run-r1` and `left` snapshots remain untouched!
    assert_eq!(fs::read(&right_snap_old).unwrap(), b"from-right-v1");
    assert_eq!(fs::read(&left_snap_file).unwrap(), b"from-left-snapshot");

    // 6. Alternate destination `--to`: restores Left's snapshot into `alt/copy.txt` without
    //    touching `shared.txt` on Left.
    let mut alt_opts = RestoreVersionOptions::new(rp("shared.txt"));
    alt_opts.side = Some(Side::Left);
    alt_opts.to = Some(rp("alt/copy.txt"));
    alt_opts.now_ms_override = Some(t1 + 120_000);
    let res_alt = restore_job_version(Arc::clone(&store), &job.name, alt_opts)
        .await
        .unwrap();
    assert_eq!(res_alt.side, Side::Left);
    assert_eq!(res_alt.restored_to, rp("alt/copy.txt"));
    assert!(!ws.left.join("shared.txt").exists());
    assert_eq!(
        fs::read(ws.left.join("alt/copy.txt")).unwrap(),
        b"from-left-snapshot"
    );
    assert_eq!(fs::read(&left_snap_file).unwrap(), b"from-left-snapshot");

    // 7. Baseline isolation: SQLite `baseline_entries` and `sync_runs` remain completely untouched.
    let guard = store.lock().unwrap();
    assert_eq!(guard.count_baseline_entries(&job.job_id).unwrap(), 0);
    assert_eq!(guard.count_sync_runs(&job.job_id).unwrap(), 0);
}

#[tokio::test]
async fn within_side_run_id_and_op_id_ambiguity_and_validation_guards() {
    let ws = TempWorkspace::new("ambig-selection");
    let store = ws.open_store();
    let job = ws.create_local_job(&store, "Selection-Job", JobConfig::default());

    // Two ops in the SAME run and SAME second, plus another run sharing `op-shared`.
    seed_local_version_file(
        &ws.right,
        ".sumsync-versions",
        "2025-12-06_13-00-00_run-a",
        "op-shared",
        "note.txt",
        b"run-a-op-shared",
    );
    seed_local_version_file(
        &ws.right,
        ".sumsync-versions",
        "2025-12-06_13-00-00_run-a",
        "op-other",
        "note.txt",
        b"run-a-op-other",
    );
    seed_local_version_file(
        &ws.right,
        ".sumsync-versions",
        "2025-12-06_13-00-00_run-b",
        "op-shared",
        "note.txt",
        b"run-b-op-shared",
    );

    // 1. Omitting both `--run-id` and `--op-id` on untracked same-second tie -> AmbiguousVersionSelection.
    let mut opts_none = RestoreVersionOptions::new(rp("note.txt"));
    opts_none.side = Some(Side::Right);
    assert!(matches!(
        restore_job_version(Arc::clone(&store), &job.name, opts_none).await,
        Err(RunnerError::AmbiguousVersionSelection { .. })
    ));

    // 2. `--run-id run-a` without `--op-id` (2 ops in `run-a`) -> AmbiguousVersionSelection.
    let mut opts_run = RestoreVersionOptions::new(rp("note.txt"));
    opts_run.side = Some(Side::Right);
    opts_run.run_id = Some("run-a".to_owned());
    assert!(matches!(
        restore_job_version(Arc::clone(&store), &job.name, opts_run).await,
        Err(RunnerError::AmbiguousVersionSelection { matches: 2, .. })
    ));

    // 3. `--op-id op-shared` without `--run-id` (2 runs have `op-shared`) -> AmbiguousVersionSelection.
    let mut opts_op = RestoreVersionOptions::new(rp("note.txt"));
    opts_op.side = Some(Side::Right);
    opts_op.op_id = Some("op-shared".to_owned());
    assert!(matches!(
        restore_job_version(Arc::clone(&store), &job.name, opts_op).await,
        Err(RunnerError::AmbiguousVersionSelection { matches: 2, .. })
    ));

    // 4. Both `--run-id run-a` and `--op-id op-other` disambiguate cleanly!
    let mut opts_exact = RestoreVersionOptions::new(rp("note.txt"));
    opts_exact.side = Some(Side::Right);
    opts_exact.run_id = Some("run-a".to_owned());
    opts_exact.op_id = Some("op-other".to_owned());
    let ok = restore_job_version(Arc::clone(&store), &job.name, opts_exact)
        .await
        .unwrap();
    assert_eq!(ok.snapshot.run_id, "run-a");
    assert_eq!(ok.snapshot.op_id, "op-other");
    assert_eq!(
        fs::read(ws.right.join("note.txt")).unwrap(),
        b"run-a-op-other"
    );

    // 5. Traversal in `--run-id` / `--op-id` or reserved destination `--to` rejected upfront.
    let mut bad_run = RestoreVersionOptions::new(rp("note.txt"));
    bad_run.run_id = Some("../escape".to_owned());
    assert!(matches!(
        restore_job_version(Arc::clone(&store), &job.name, bad_run).await,
        Err(RunnerError::InvalidFlags(_))
    ));

    let mut bad_op = RestoreVersionOptions::new(rp("note.txt"));
    bad_op.op_id = Some("sub/op".to_owned());
    assert!(matches!(
        restore_job_version(Arc::clone(&store), &job.name, bad_op).await,
        Err(RunnerError::InvalidFlags(_))
    ));

    let mut reserved_dest = RestoreVersionOptions::new(rp("note.txt"));
    reserved_dest.side = Some(Side::Right);
    reserved_dest.run_id = Some("run-b".to_owned());
    reserved_dest.to = Some(rp(".sumsync-versions/injected.txt"));
    assert!(matches!(
        restore_job_version(Arc::clone(&store), &job.name, reserved_dest).await,
        Err(RunnerError::InvalidFlags(_))
    ));

    // 6. Missing snapshot -> VersionNotFound.
    let mut missing = RestoreVersionOptions::new(rp("does-not-exist.txt"));
    missing.side = Some(Side::Right);
    assert!(matches!(
        restore_job_version(Arc::clone(&store), &job.name, missing).await,
        Err(RunnerError::VersionNotFound { .. })
    ));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn overwrite_rollback_on_write_error_real_local_and_memory_endpoints() {
    // Subcase A: Real LocalEndpoint wrapped with injected VerifyReadBack write failure.
    {
        let ws = TempWorkspace::new("rollback-local");
        let store = ws.open_store();
        let job = ws.create_local_job(&store, "Rollback-Local", JobConfig::default());

        write_file(&ws.right, "doc.txt", b"live-important-bytes");
        let snap_path = seed_local_version_file(
            &ws.right,
            ".sumsync-versions",
            "2025-12-06_13-00-00_run-1",
            "op-1",
            "doc.txt",
            b"older-snapshot-bytes",
        );

        let real_ep = Arc::new(
            LocalEndpoint::new("right", &ws.right)
                .unwrap()
                .with_job_id(&job.job_id),
        );
        let failing_ep: Arc<dyn StorageEndpoint> =
            Arc::new(FailingWriteEndpoint { inner: real_ep });

        let mut opts = RestoreVersionOptions::new(rp("doc.txt"));
        opts.side = Some(Side::Right);
        opts.overwrite = true;
        opts.now_ms_override = Some(1_765_026_500_000);
        let err = restore_endpoint_version(Arc::clone(&store), &job, None, Some(failing_ep), opts)
            .await
            .expect_err("injected write error must fail restore");
        assert!(matches!(
            err,
            RunnerError::Storage(StorageError::VerificationMismatch { .. })
        ));

        // Live destination MUST have rolled back cleanly to exact prior bytes!
        assert_eq!(
            fs::read(ws.right.join("doc.txt")).unwrap(),
            b"live-important-bytes"
        );
        // Original snapshot MUST stay intact!
        assert_eq!(fs::read(&snap_path).unwrap(), b"older-snapshot-bytes");
        // Empty rollback backup bucket MUST have been cleaned up, leaving only `run-1`!
        let buckets: Vec<String> = fs::read_dir(ws.right.join(".sumsync-versions"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(buckets, vec!["2025-12-06_13-00-00_run-1"]);
    }

    // Subcase B: MemoryEndpoint mid-stream drop (`fail_after_bytes`) on BOTH atomic and
    // non-atomic endpoints, plus mid-read source mutation (`mutate_source_during_read`, I12).
    for atomic in [true, false] {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = create_mem_job(&store, "rollback-mem", JobConfig::default());
        let ep = Arc::new(if atomic {
            MemoryEndpoint::linux_ext4("right")
        } else {
            MemoryEndpoint::non_atomic_webdav("right")
        });
        let snap_path = rp(".sumsync-versions/2025-12-06_13-00-00_run-1/op-1/payload.bin");
        let snap_bytes = vec![0x5Au8; 1024];
        ep.seed_file(&snap_path, snap_bytes.clone(), 1_700_000_000_000)
            .unwrap();
        ep.seed_file(
            &rp("payload.bin"),
            b"live-payload-v2".as_slice(),
            1_700_000_001_000,
        )
        .unwrap();

        ep.fail_after_bytes(128);
        let mut opts = RestoreVersionOptions::new(rp("payload.bin"));
        opts.side = Some(Side::Right);
        opts.overwrite = true;
        opts.now_ms_override = Some(1_765_026_500_000);
        let err = restore_endpoint_version(
            Arc::clone(&store),
            &job,
            None,
            Some(Arc::clone(&ep) as Arc<dyn StorageEndpoint>),
            opts,
        )
        .await
        .expect_err("mid-stream drop must fail restore");
        assert!(matches!(err, RunnerError::Storage(_)));

        if atomic {
            // Atomic endpoint: `write_stream` never mutates `dest_path` before verified rename,
            // so strict no-clobber rollback restores `"live-payload-v2"` cleanly!
            assert_eq!(
                read_endpoint_bytes(ep.as_ref(), &rp("payload.bin")).await,
                b"live-payload-v2"
            );
        } else {
            // Non-atomic endpoint (Invariant I4(c)): rollback never deletes an occupied
            // `dest_path`, keeping `"live-payload-v2"` safely preserved inside `.sumsync-versions`!
            let snap_now = ep.snapshot().unwrap();
            let mut found_backup = false;
            for (p, e) in &snap_now.entries {
                if e.kind == EntryKind::File
                    && p.as_str().starts_with(".sumsync-versions/")
                    && p != &snap_path
                    && read_endpoint_bytes(ep.as_ref(), p).await == b"live-payload-v2"
                {
                    found_backup = true;
                    break;
                }
            }
            assert!(
                found_backup,
                "non-atomic mid-stream failure must keep prior destination safe in .sumsync-versions"
            );
        }
        // Original snapshot intact!
        assert_eq!(
            read_endpoint_bytes(ep.as_ref(), &snap_path).await,
            snap_bytes
        );
    }

    // Subcase C: Snapshot mutated mid-read (`PreCommitHook` TOCTOU guard, Invariant I12).
    {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = create_mem_job(&store, "toctou-snap", JobConfig::default());
        let ep = Arc::new(MemoryEndpoint::linux_ext4("right"));
        let snap_path = rp(".sumsync-versions/2025-12-06_13-00-00_run-1/op-1/data.txt");
        ep.seed_file(&snap_path, b"original-snap".as_slice(), 1_700_000_000_000)
            .unwrap();
        ep.seed_file(
            &rp("data.txt"),
            b"current-live".as_slice(),
            1_700_000_001_000,
        )
        .unwrap();
        ep.mutate_source_during_read(snap_path.clone(), 4, b"tampered-mid-read".as_slice());

        let mut opts = RestoreVersionOptions::new(rp("data.txt"));
        opts.side = Some(Side::Right);
        opts.overwrite = true;
        let err = restore_endpoint_version(
            Arc::clone(&store),
            &job,
            None,
            Some(Arc::clone(&ep) as Arc<dyn StorageEndpoint>),
            opts,
        )
        .await
        .expect_err("mid-read snapshot mutation must abort restore");
        assert!(matches!(
            err,
            RunnerError::Storage(StorageError::PreconditionFailed { .. })
        ));
        assert_eq!(
            read_endpoint_bytes(ep.as_ref(), &rp("data.txt")).await,
            b"current-live"
        );
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn symlink_containment_and_case_aliasing_guards() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let ws = TempWorkspace::new("containment");
        let store = ws.open_store();
        let job = ws.create_local_job(&store, "Contain-Job", JobConfig::default());

        let external_dir = ws.root.join("external_secrets");
        fs::create_dir_all(&external_dir).unwrap();
        let external_secret = external_dir.join("secret.txt");
        fs::write(&external_secret, b"top-secret-outside").unwrap();

        // 1. Real valid snapshot on Left so we can test destination symlink escapes and case aliasing.
        seed_local_version_file(
            &ws.left,
            ".sumsync-versions",
            "2025-12-06_13-00-00_run-ok",
            "op-ok",
            "good.txt",
            b"restorable-payload",
        );

        // 1a. Symlinked `.sumsync-versions` root on Right -> MUST fail closed with PermissionDenied!
        let right_versions_link = ws.right.join(".sumsync-versions");
        symlink(&external_dir, &right_versions_link).unwrap();
        let list_err = {
            let guard = store.lock().unwrap();
            list_job_versions(
                &guard,
                &job.name,
                &ListVersionsOptions {
                    side: Some(Side::Right),
                    path: None,
                    ..ListVersionsOptions::default()
                },
            )
            .expect_err("symlinked version root must fail closed")
        };
        assert!(matches!(
            list_err,
            RunnerError::Storage(StorageError::PermissionDenied(_))
        ));
        fs::remove_file(&right_versions_link).unwrap();

        // 1b. Symlinked run bucket, op dir, inner escape dir, and file symlink inside Left's versions.
        let versions_root = ws.left.join(".sumsync-versions");
        let ext_bucket = ws.root.join("ext_bucket");
        fs::create_dir_all(ext_bucket.join("op-x")).unwrap();
        fs::write(ext_bucket.join("op-x/leaked.txt"), b"leak").unwrap();
        symlink(
            &ext_bucket,
            versions_root.join("2025-12-06_14-00-00_evil-bucket"),
        )
        .unwrap();

        let op_dir = versions_root.join("2025-12-06_13-00-00_run-ok/op-ok");
        symlink(&external_dir, op_dir.join("escape_dir")).unwrap();
        symlink(&external_secret, op_dir.join("evil_file.txt")).unwrap();

        let listed = {
            let guard = store.lock().unwrap();
            list_job_versions(
                &guard,
                &job.name,
                &ListVersionsOptions {
                    side: Some(Side::Left),
                    path: None,
                    ..ListVersionsOptions::default()
                },
            )
            .unwrap()
        };
        // NEVER follows `evil-bucket` or `escape_dir`: neither `leaked.txt` nor
        // `escape_dir/secret.txt` may appear!
        assert!(
            !listed
                .snapshots
                .iter()
                .any(|s| s.rel_path.as_str().contains("leaked")
                    || s.rel_path.as_str().contains("secret.txt")),
            "symlink escaped version root: {:?}",
            listed.snapshots
        );
        // `evil_file.txt` is reported as `Symlink` (`size = 0`) without dereferencing, and
        // attempting to restore it MUST fail closed with `UnsupportedSnapshotKind`!
        let evil_snap = listed
            .snapshots
            .iter()
            .find(|s| s.rel_path == rp("evil_file.txt"))
            .expect("symlink snapshot entry should be visible as EntryKind::Symlink");
        assert_eq!(evil_snap.kind, EntryKind::Symlink);
        assert_eq!(evil_snap.size, 0);

        let mut restore_sym = RestoreVersionOptions::new(rp("evil_file.txt"));
        restore_sym.side = Some(Side::Left);
        assert!(matches!(
            restore_job_version(Arc::clone(&store), &job.name, restore_sym).await,
            Err(RunnerError::UnsupportedSnapshotKind {
                kind: EntryKind::Symlink,
                ..
            })
        ));

        let mut restore_through_dir = RestoreVersionOptions::new(rp("escape_dir/secret.txt"));
        restore_through_dir.side = Some(Side::Left);
        assert!(matches!(
            restore_job_version(Arc::clone(&store), &job.name, restore_through_dir).await,
            Err(RunnerError::VersionNotFound { .. })
        ));

        // 1c. Destination symlink ancestor (`linkdir -> external_dir`) MUST be rejected!
        symlink(&external_dir, ws.left.join("linkdir")).unwrap();
        let mut to_anc_link = RestoreVersionOptions::new(rp("good.txt"));
        to_anc_link.side = Some(Side::Left);
        to_anc_link.to = Some(rp("linkdir/pwned.txt"));
        let err_anc = restore_job_version(Arc::clone(&store), &job.name, to_anc_link)
            .await
            .expect_err("symlink ancestor destination must be rejected");
        assert!(matches!(
            err_anc,
            RunnerError::Storage(StorageError::PermissionDenied(_))
        ));
        assert!(!external_dir.join("pwned.txt").exists());

        // 1d. Destination leaf symlink (`victim_link -> external_secret`) MUST be rejected even with `--overwrite`!
        symlink(&external_secret, ws.left.join("victim_link")).unwrap();
        let mut to_leaf_link = RestoreVersionOptions::new(rp("good.txt"));
        to_leaf_link.side = Some(Side::Left);
        to_leaf_link.to = Some(rp("victim_link"));
        to_leaf_link.overwrite = true;
        let err_leaf = restore_job_version(Arc::clone(&store), &job.name, to_leaf_link)
            .await
            .expect_err("symlink leaf destination must be rejected even with --overwrite");
        assert!(matches!(
            err_leaf,
            RunnerError::Storage(StorageError::PermissionDenied(_))
        ));
        assert_eq!(fs::read(&external_secret).unwrap(), b"top-secret-outside");
    }

    // 2. Case-aliasing collision rejection on case-insensitive endpoints (Invariant I6):
    //    Tested on both `LocalEndpoint::with_capabilities(windows_ntfs())` and `MemoryEndpoint::windows_ntfs()`.
    {
        let ci_ws = TempWorkspace::new("case-alias-local");
        let ci_store = ci_ws.open_store();
        let ci_job = ci_ws.create_local_job(&ci_store, "CI-Local", JobConfig::default());
        write_file(&ci_ws.right, "readme.txt", b"lowercase-live");
        write_file(&ci_ws.right, "docs/existing.txt", b"dir-lowercase");
        seed_local_version_file(
            &ci_ws.right,
            ".sumsync-versions",
            "2025-12-06_13-00-00_run-1",
            "op-1",
            "Readme.txt",
            b"uppercase-snap",
        );

        let ci_ep: Arc<dyn StorageEndpoint> = Arc::new(
            LocalEndpoint::new("right", &ci_ws.right)
                .unwrap()
                .with_job_id(&ci_job.job_id)
                .with_capabilities(EndpointCapabilities::windows_ntfs()),
        );

        // Leaf case-aliasing collision rejected even with `--overwrite`!
        let mut leaf_ci = RestoreVersionOptions::new(rp("Readme.txt"));
        leaf_ci.side = Some(Side::Right);
        leaf_ci.overwrite = true;
        let err_leaf = restore_endpoint_version(
            Arc::clone(&ci_store),
            &ci_job,
            None,
            Some(Arc::clone(&ci_ep)),
            leaf_ci,
        )
        .await
        .expect_err("leaf case-aliasing collision must fail closed");
        assert!(matches!(
            err_leaf,
            RunnerError::Storage(StorageError::PreconditionFailed { .. })
        ));
        assert_eq!(
            fs::read(ci_ws.right.join("readme.txt")).unwrap(),
            b"lowercase-live"
        );

        // Ancestor case-aliasing collision (`Docs/out.txt` vs existing `docs/`) rejected!
        let mut anc_ci = RestoreVersionOptions::new(rp("Readme.txt"));
        anc_ci.side = Some(Side::Right);
        anc_ci.to = Some(rp("Docs/out.txt"));
        let err_anc = restore_endpoint_version(
            Arc::clone(&ci_store),
            &ci_job,
            None,
            Some(Arc::clone(&ci_ep)),
            anc_ci,
        )
        .await
        .expect_err("ancestor case-aliasing collision must fail closed");
        assert!(matches!(
            err_anc,
            RunnerError::Storage(StorageError::PreconditionFailed { .. })
        ));

        // Case-folded reserved folder (`--to .SUMSYNC-VERSIONS/x.txt`) rejected!
        let mut reserved_ci = RestoreVersionOptions::new(rp("Readme.txt"));
        reserved_ci.side = Some(Side::Right);
        reserved_ci.to = Some(rp(".SUMSYNC-VERSIONS/x.txt"));
        assert!(matches!(
            restore_endpoint_version(
                Arc::clone(&ci_store),
                &ci_job,
                None,
                Some(Arc::clone(&ci_ep)),
                reserved_ci,
            )
            .await,
            Err(RunnerError::InvalidFlags(_))
        ));
    }
}

#[tokio::test]
async fn restore_refuses_while_os_lock_or_sqlite_lease_held_and_supports_custom_version_folder() {
    let ws = TempWorkspace::new("locks-and-custom");
    let store = ws.open_store();
    let cfg = JobConfig {
        versioning: VersioningPolicy::MoveToTrashFolder {
            folder_name: ".archive".to_owned(),
            retention_days: 14,
        },
        ..JobConfig::default()
    };
    let job = ws.create_local_job(&store, "Archive-Job", cfg);

    seed_local_version_file(
        &ws.right,
        ".archive",
        "2025-12-06_13-00-00_run-1",
        "op-1",
        "doc.txt",
        b"archived-v1",
    );

    // 1. Holding Layer-1 OS lock -> `restore_job_version` MUST fail immediately with `JobAlreadyRunning`.
    let held_os_lock = {
        let guard = store.lock().unwrap();
        OsJobLock::acquire_for_store(&guard, &job.job_id)
            .unwrap()
            .unwrap()
    };
    let mut opts1 = RestoreVersionOptions::new(rp("doc.txt"));
    opts1.side = Some(Side::Right);
    let err_os = restore_job_version(Arc::clone(&store), &job.name, opts1)
        .await
        .expect_err("restore must fail when OS lock is held");
    assert!(matches!(err_os, RunnerError::JobAlreadyRunning { .. }));
    assert!(!ws.right.join("doc.txt").exists());
    drop(held_os_lock);

    // 2. Holding active SQLite `job_locks` lease -> `restore_job_version` MUST fail with `StateError::JobLocked`.
    let lease = store
        .lock()
        .unwrap()
        .acquire_lease(&job.job_id, "other-worker:999", 30_000, 1_765_026_123_000)
        .unwrap();
    let mut opts2 = RestoreVersionOptions::new(rp("doc.txt"));
    opts2.side = Some(Side::Right);
    let err_lease = restore_job_version(Arc::clone(&store), &job.name, opts2)
        .await
        .expect_err("restore must fail when active SQLite lease is held");
    assert!(matches!(
        err_lease,
        RunnerError::State(StateError::JobLocked { .. })
    ));
    assert!(!ws.right.join("doc.txt").exists());
    store.lock().unwrap().release_lease(&lease).unwrap();

    // 3. After lock & lease release, custom `.archive` folder lists and restores cleanly,
    //    and releases the OS lock cleanly afterwards so a follow-up OS lock succeeds.
    let listed = {
        let guard = store.lock().unwrap();
        list_job_versions(&guard, &job.name, &ListVersionsOptions::default()).unwrap()
    };
    assert_eq!(listed.version_folder, ".archive");
    assert_eq!(listed.snapshots.len(), 1);
    assert_eq!(listed.snapshots[0].rel_path, rp("doc.txt"));

    let mut opts3 = RestoreVersionOptions::new(rp("doc.txt"));
    opts3.side = Some(Side::Right);
    let ok = restore_job_version(Arc::clone(&store), &job.name, opts3)
        .await
        .unwrap();
    assert_eq!(ok.version_folder, ".archive");
    assert_eq!(fs::read(ws.right.join("doc.txt")).unwrap(), b"archived-v1");

    // OS lock must have been cleanly released.
    let reacquired = {
        let guard = store.lock().unwrap();
        OsJobLock::acquire_for_store(&guard, &job.job_id).unwrap()
    };
    assert!(reacquired.is_some());
}

#[tokio::test]
async fn empty_directory_snapshot_listed_and_rejected_on_restore() {
    let ws = TempWorkspace::new("empty-dir-snap");
    let store = ws.open_store();
    let job = ws.create_local_job(&store, "EmptyDir-Job", JobConfig::default());

    let empty_dir = ws
        .right
        .join(".sumsync-versions/2025-12-06_13-00-00_run-1/op-1/old_folder/empty_leaf");
    fs::create_dir_all(&empty_dir).unwrap();

    let listed = {
        let guard = store.lock().unwrap();
        list_job_versions(&guard, &job.name, &ListVersionsOptions::default()).unwrap()
    };
    // Only the empty leaf directory is emitted (NOT the non-empty intermediate `old_folder`).
    assert_eq!(listed.snapshots.len(), 1);
    assert_eq!(listed.snapshots[0].rel_path, rp("old_folder/empty_leaf"));
    assert_eq!(listed.snapshots[0].kind, EntryKind::Directory);
    assert_eq!(listed.snapshots[0].size, 0);

    let mut restore_dir = RestoreVersionOptions::new(rp("old_folder/empty_leaf"));
    restore_dir.side = Some(Side::Right);
    assert!(matches!(
        restore_job_version(Arc::clone(&store), &job.name, restore_dir).await,
        Err(RunnerError::UnsupportedSnapshotKind {
            kind: EntryKind::Directory,
            ..
        })
    ));
}

// -----------------------------------------------------------------------------
// Cycle 1 Review Regression Tests (R1–R5)
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum PostWriteTestMode {
    /// Skips invoking `before_commit`, writes target, returns `Ok(receipt)`.
    SkipBeforeCommit,
    /// Invokes `before_commit`, writes target, returns `verified_hash: None` (non-temp endpoint).
    OmitReceiptHashValid,
    /// Invokes `before_commit`, writes corrupted bytes to target, returns `verified_hash: None`.
    OmitReceiptHashCorrupt,
    /// Invokes `before_commit`, writes target, returns mismatched `bytes_written`.
    WrongBytesWritten,
}

struct PostWriteVerifyTestEndpoint {
    inner: Arc<MemoryEndpoint>,
    mode: PostWriteTestMode,
}

#[async_trait]
impl StorageEndpoint for PostWriteVerifyTestEndpoint {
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
        self.inner.stat(path).await
    }

    async fn list_dir(&self, path: &RelPath) -> Result<Option<Vec<FileEntry>>, StorageError> {
        self.inner.list_dir(path).await
    }

    async fn list_root_dir(&self) -> Result<Vec<FileEntry>, StorageError> {
        self.inner.list_root_dir().await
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
        mut stream: BoxAsyncRead,
        expected_target: Option<&ExpectedEntryState>,
        verify: VerifyPolicy,
        resume_ctx: Option<ResumeContext>,
        on_checkpoint: CheckpointCallback,
        before_commit: PreCommitHook,
    ) -> Result<WriteReceipt, StorageError> {
        assert_eq!(verify, VerifyPolicy::VerifyReadBack);
        match self.mode {
            PostWriteTestMode::SkipBeforeCommit => {
                // Drain stream and commit directly without running `before_commit`.
                let mut buf = Vec::new();
                stream.read_to_end(&mut buf).await.unwrap();
                let entry = self
                    .inner
                    .seed_file(path, buf, mtime_ms)
                    .map_err(|e| StorageError::Permanent(e.to_string()))?;
                Ok(WriteReceipt {
                    entry,
                    bytes_written: total_size,
                    verified_hash: None,
                })
            }
            PostWriteTestMode::OmitReceiptHashValid => {
                let mut receipt = self
                    .inner
                    .write_stream(
                        op_id,
                        path,
                        total_size,
                        mtime_ms,
                        stream,
                        expected_target,
                        VerifyPolicy::SizeOnly,
                        resume_ctx,
                        on_checkpoint,
                        before_commit,
                    )
                    .await?;
                receipt.verified_hash = None;
                Ok(receipt)
            }
            PostWriteTestMode::OmitReceiptHashCorrupt => {
                let mut buf = Vec::new();
                stream.read_to_end(&mut buf).await.unwrap();
                let _ = before_commit.run().await?;
                // Corrupt target payload after `before_commit` without verifying read-back.
                let mut corrupt = buf;
                if let Some(first) = corrupt.first_mut() {
                    *first ^= 0xFF;
                }
                let entry = self
                    .inner
                    .seed_file(path, corrupt, mtime_ms)
                    .map_err(|e| StorageError::Permanent(e.to_string()))?;
                Ok(WriteReceipt {
                    entry,
                    bytes_written: total_size,
                    verified_hash: None,
                })
            }
            PostWriteTestMode::WrongBytesWritten => {
                let mut receipt = self
                    .inner
                    .write_stream(
                        op_id,
                        path,
                        total_size,
                        mtime_ms,
                        stream,
                        expected_target,
                        VerifyPolicy::VerifyReadBack,
                        resume_ctx,
                        on_checkpoint,
                        before_commit,
                    )
                    .await?;
                receipt.bytes_written = total_size.saturating_sub(1);
                Ok(receipt)
            }
        }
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
    ) -> Result<ContentHash, StorageError> {
        self.inner.compute_hash(path, alg).await
    }

    async fn compute_temp_hash(
        &self,
        op_id: &str,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        self.inner.compute_temp_hash(op_id, path, alg).await
    }
}

#[tokio::test]
async fn regression_r1_post_write_verify_readback_enforces_before_commit_and_cleans_unverified_target()
 {
    let snap_rel = rp(".sumsync-versions/2025-12-06_13-00-00_run-1/op-1/doc.txt");

    // 1. Non-temp endpoint returning `verified_hash: None` with intact payload falls back to
    //    `compute_hash` / read-back and SUCCEEDS with verified BLAKE3 hash!
    {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = create_mem_job(&store, "r1-fallback-ok", JobConfig::default());
        let inner = Arc::new(MemoryEndpoint::linux_ext4("right"));
        inner
            .seed_file(&snap_rel, b"good-snap-bytes".as_slice(), 1_700_000_000_000)
            .unwrap();
        let ep: Arc<dyn StorageEndpoint> = Arc::new(PostWriteVerifyTestEndpoint {
            inner: Arc::clone(&inner),
            mode: PostWriteTestMode::OmitReceiptHashValid,
        });
        let mut opts = RestoreVersionOptions::new(rp("doc.txt"));
        opts.side = Some(Side::Right);
        let ok = restore_endpoint_version(Arc::clone(&store), &job, None, Some(ep), opts)
            .await
            .unwrap();
        let expected_hash = ContentHash::new(
            HashAlgorithm::Blake3,
            blake3::hash(b"good-snap-bytes").to_hex().to_string(),
        )
        .unwrap();
        assert_eq!(ok.verified_hash, Some(expected_hash));
        assert_eq!(
            read_endpoint_bytes(inner.as_ref(), &rp("doc.txt")).await,
            b"good-snap-bytes"
        );
    }

    // 2. Skipped `before_commit`, corrupted target (`verified_hash: None`), and mismatched
    //    `bytes_written` MUST ALL fail closed with `VerificationMismatch`, delete the unverified
    //    committed file, AND cleanly roll back `preserved_victim` on an atomic endpoint!
    for mode in [
        PostWriteTestMode::SkipBeforeCommit,
        PostWriteTestMode::OmitReceiptHashCorrupt,
        PostWriteTestMode::WrongBytesWritten,
    ] {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = create_mem_job(&store, "r1-fail-closed", JobConfig::default());
        let inner = Arc::new(MemoryEndpoint::linux_ext4("right"));
        inner
            .seed_file(&snap_rel, b"snap-bytes-123".as_slice(), 1_700_000_000_000)
            .unwrap();
        inner
            .seed_file(
                &rp("doc.txt"),
                b"prior-live-v2".as_slice(),
                1_700_000_001_000,
            )
            .unwrap();
        let ep: Arc<dyn StorageEndpoint> = Arc::new(PostWriteVerifyTestEndpoint {
            inner: Arc::clone(&inner),
            mode,
        });

        let mut opts = RestoreVersionOptions::new(rp("doc.txt"));
        opts.side = Some(Side::Right);
        opts.overwrite = true;
        opts.now_ms_override = Some(1_765_026_999_000);
        let err = restore_endpoint_version(Arc::clone(&store), &job, None, Some(ep), opts)
            .await
            .expect_err("unverified post-write state must fail closed");
        assert!(
            matches!(
                err,
                RunnerError::Storage(StorageError::VerificationMismatch { .. })
            ),
            "mode={mode:?} returned unexpected error: {err:?}"
        );
        // Prior live destination MUST have been rolled back cleanly!
        assert_eq!(
            read_endpoint_bytes(inner.as_ref(), &rp("doc.txt")).await,
            b"prior-live-v2",
            "mode={mode:?} failed to roll back preserved victim after unverified commit"
        );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeaseInjectPoint {
    OnReadStream,
    OnPreCommitStat,
}

struct LeaseInjectEndpoint {
    inner: Arc<MemoryEndpoint>,
    store: Arc<Mutex<StateStore>>,
    job_id: String,
    inject_point: LeaseInjectPoint,
    read_opened: std::sync::atomic::AtomicBool,
    lease_injected: std::sync::atomic::AtomicBool,
    mutations_after_lease: std::sync::atomic::AtomicUsize,
}

impl LeaseInjectEndpoint {
    fn inject_lease_once(&self) {
        if !self
            .lease_injected
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            self.store
                .lock()
                .unwrap()
                .acquire_lease(
                    &self.job_id,
                    "competing-worker:42",
                    30_000,
                    1_765_026_999_000,
                )
                .unwrap();
        }
    }
}

#[async_trait]
impl StorageEndpoint for LeaseInjectEndpoint {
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
        if self.inject_point == LeaseInjectPoint::OnPreCommitStat
            && self.read_opened.load(std::sync::atomic::Ordering::Acquire)
            && path.as_str().starts_with(".sumsync-versions/")
        {
            // Inject competing SQLite lease right inside `before_commit`'s post-EOF `stat`.
            self.inject_lease_once();
        }
        self.inner.stat(path).await
    }

    async fn list_dir(&self, path: &RelPath) -> Result<Option<Vec<FileEntry>>, StorageError> {
        self.inner.list_dir(path).await
    }

    async fn list_root_dir(&self) -> Result<Vec<FileEntry>, StorageError> {
        self.inner.list_root_dir().await
    }

    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError> {
        self.read_opened
            .store(true, std::sync::atomic::Ordering::Release);
        if self.inject_point == LeaseInjectPoint::OnReadStream {
            self.inject_lease_once();
        }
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
        if self
            .lease_injected
            .load(std::sync::atomic::Ordering::Acquire)
        {
            self.mutations_after_lease
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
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
        if self
            .lease_injected
            .load(std::sync::atomic::Ordering::Acquire)
        {
            self.mutations_after_lease
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
        self.inner.create_dir_all(path).await
    }

    async fn create_symlink(
        &self,
        path: &RelPath,
        target: &str,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        if self
            .lease_injected
            .load(std::sync::atomic::Ordering::Acquire)
        {
            self.mutations_after_lease
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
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
        if self
            .lease_injected
            .load(std::sync::atomic::Ordering::Acquire)
        {
            self.mutations_after_lease
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
        self.inner
            .move_entry_if_unchanged(from, to, expected_source, expected_target)
            .await
    }

    async fn delete_entry_if_unchanged(
        &self,
        path: &RelPath,
        expected: &ExpectedEntryState,
    ) -> Result<(), StorageError> {
        if self
            .lease_injected
            .load(std::sync::atomic::Ordering::Acquire)
        {
            self.mutations_after_lease
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
        self.inner.delete_entry_if_unchanged(path, expected).await
    }

    async fn cleanup_temp_files(&self, op_id_filter: Option<&str>) -> Result<usize, StorageError> {
        if self
            .lease_injected
            .load(std::sync::atomic::Ordering::Acquire)
        {
            self.mutations_after_lease
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
        self.inner.cleanup_temp_files(op_id_filter).await
    }

    async fn cleanup_temp_file(
        &self,
        target_path: &RelPath,
        op_id: &str,
    ) -> Result<bool, StorageError> {
        if self
            .lease_injected
            .load(std::sync::atomic::Ordering::Acquire)
        {
            self.mutations_after_lease
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
        self.inner.cleanup_temp_file(target_path, op_id).await
    }

    async fn compute_hash(
        &self,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        self.inner.compute_hash(path, alg).await
    }

    async fn compute_temp_hash(
        &self,
        op_id: &str,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        self.inner.compute_temp_hash(op_id, path, alg).await
    }
}

#[tokio::test]
async fn regression_r2_no_write_cleanup_or_rollback_mutations_after_active_sqlite_lease_detected() {
    for inject_point in [
        LeaseInjectPoint::OnReadStream,
        LeaseInjectPoint::OnPreCommitStat,
    ] {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = create_mem_job(&store, "r2-lease-fence", JobConfig::default());
        let inner = Arc::new(MemoryEndpoint::linux_ext4("right"));
        inner
            .seed_file(
                &rp(".sumsync-versions/2025-12-06_13-00-00_run-1/op-1/doc.txt"),
                b"snap-v1".as_slice(),
                1_700_000_000_000,
            )
            .unwrap();
        inner
            .seed_file(&rp("doc.txt"), b"live-v2".as_slice(), 1_700_000_001_000)
            .unwrap();

        let ep = Arc::new(LeaseInjectEndpoint {
            inner: Arc::clone(&inner),
            store: Arc::clone(&store),
            job_id: job.job_id.clone(),
            inject_point,
            read_opened: std::sync::atomic::AtomicBool::new(false),
            lease_injected: std::sync::atomic::AtomicBool::new(false),
            mutations_after_lease: std::sync::atomic::AtomicUsize::new(0),
        });

        let mut opts = RestoreVersionOptions::new(rp("doc.txt"));
        opts.side = Some(Side::Right);
        opts.overwrite = true;
        let err = restore_endpoint_version(
            Arc::clone(&store),
            &job,
            None,
            Some(Arc::clone(&ep) as Arc<dyn StorageEndpoint>),
            opts,
        )
        .await
        .expect_err("competing SQLite lease must abort restore before commit");
        assert!(
            matches!(err, RunnerError::State(StateError::JobLocked { .. })),
            "inject_point={inject_point:?}: expected JobLocked, got {err:?}"
        );
        assert_eq!(
            ep.mutations_after_lease
                .load(std::sync::atomic::Ordering::Acquire),
            0,
            "inject_point={inject_point:?}: must not invoke write_stream, cleanup_temp_files, or rollback mutations after active SQLite lease detected (I12)"
        );
        // Issue #131: on atomic endpoints, `versions restore --overwrite` backs up by copy and
        // NEVER vacates `doc.txt` — original live bytes remain intact at `doc.txt`.
        assert_eq!(
            read_endpoint_bytes(inner.as_ref(), &rp("doc.txt")).await,
            b"live-v2"
        );
    }
}

#[tokio::test]
async fn regression_r3_three_same_second_ops_in_same_run_with_one_untracked_fails_closed() {
    let ws = TempWorkspace::new("r3-three-ops");
    let store = ws.open_store();
    let job = ws.create_local_job(&store, "R3-Job", JobConfig::default());

    let ts = 1_765_026_123_000_i64; // 2025-12-06_13-02-03
    // Seed a real tracked sync run with 2 tracked ops (op_index 0 and 1) PLUS a 3rd untracked
    // op directory in the exact same run bucket!
    let run_id = "run-r3";
    {
        let mut guard = store.lock().unwrap();
        let lease = guard
            .acquire_lease(&job.job_id, "r3-owner", 30_000, ts)
            .unwrap();
        guard
            .start_sync_run(&lease, run_id, RunStatus::Running, ts)
            .unwrap();
        let mk_entry = |op_index: u64, op_id: &str| sumsync_state::NewJournalEntry {
            op_id: op_id.to_owned(),
            run_id: run_id.to_owned(),
            op_index,
            action_group_id: None,
            resumed_from_op_id: None,
            rel_path: rp("doc.txt"),
            action: sumsync_model::Action::Delete {
                side: Side::Right,
                path: rp("doc.txt"),
                kind: EntryKind::File,
                expected_target: ExpectedEntryState::absent(),
                pre_replace: false,
                action_group_id: None,
            },
            status: sumsync_model::JournalStatus::Done,
            source_pre_state: None,
            target_pre_state: None,
            expected_size: None,
            expected_hash: None,
            upload_session_url_enc: None,
            session_expires_ms: None,
            bytes_transferred: 0,
            total_bytes: 0,
            last_error: None,
            updated_at_ms: ts,
        };
        guard
            .insert_journal_entries(&lease, &[mk_entry(0, "op-0"), mk_entry(1, "op-1")])
            .unwrap();
        guard
            .update_sync_run(
                &lease,
                run_id,
                RunStatus::Completed,
                sumsync_state::SyncRunCounters::default(),
                Some(ts + 10),
                None,
            )
            .unwrap();
        guard.release_lease(&lease).unwrap();
    }

    let bucket = "2025-12-06_13-02-03_run-r3";
    seed_local_version_file(
        &ws.right,
        ".sumsync-versions",
        bucket,
        "op-0",
        "doc.txt",
        b"v0",
    );
    seed_local_version_file(
        &ws.right,
        ".sumsync-versions",
        bucket,
        "op-1",
        "doc.txt",
        b"v1",
    );
    seed_local_version_file(
        &ws.right,
        ".sumsync-versions",
        bucket,
        "op-untracked",
        "doc.txt",
        b"v-unknown",
    );

    // Without `--run-id`/`--op-id`, the 3rd untracked op (`journal_op_index: None`) MUST force
    // fail-closed `AmbiguousVersionSelection` rather than silently auto-selecting `op-1`!
    let mut opts = RestoreVersionOptions::new(rp("doc.txt"));
    opts.side = Some(Side::Right);
    let err = restore_job_version(Arc::clone(&store), &job.name, opts)
        .await
        .expect_err("untracked 3rd same-run op must fail closed");
    assert!(matches!(
        err,
        RunnerError::AmbiguousVersionSelection { matches: 3, .. }
    ));
}

#[tokio::test]
async fn regression_r4_endpoint_scan_fails_closed_on_version_root_scan_issues() {
    // 1. NormalizationCollision inside `.sumsync-versions` -> StorageError::Permanent.
    {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = create_mem_job(&store, "r4-nfc", JobConfig::default());
        let ep = Arc::new(MemoryEndpoint::linux_ext4("right"));
        ep.seed_raw_dir(
            &[".sumsync-versions", "2025-12-06_13-00-00_run-1", "op-1"],
            1_700_000_000_000,
        )
        .unwrap();
        let op_dir = rp(".sumsync-versions/2025-12-06_13-00-00_run-1/op-1");
        ep.simulate_normalization_collision(Some(&op_dir), "Caf\u{00e9}.txt", "Cafe\u{0301}.txt")
            .unwrap();

        let err = list_endpoint_versions(
            store.as_ref(),
            &job,
            None,
            Some(ep.as_ref()),
            &ListVersionsOptions::default(),
        )
        .await
        .expect_err("NFC collision inside version root must fail closed");
        assert!(matches!(
            err,
            RunnerError::Storage(StorageError::Permanent(_))
        ));
    }

    // 2. PermissionDenied barrier inside `.sumsync-versions` -> StorageError::PermissionDenied.
    {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = create_mem_job(&store, "r4-perm", JobConfig::default());
        let ep = Arc::new(MemoryEndpoint::linux_ext4("right"));
        ep.seed_file(
            &rp(".sumsync-versions/2025-12-06_13-00-00_run-1/op-1/doc.txt"),
            b"ok".as_slice(),
            1_700_000_000_000,
        )
        .unwrap();
        ep.simulate_permission_denied_dir(rp(".sumsync-versions/2025-12-06_13-00-00_run-1"));

        let err = list_endpoint_versions(
            store.as_ref(),
            &job,
            None,
            Some(ep.as_ref()),
            &ListVersionsOptions::default(),
        )
        .await
        .expect_err("PermissionDenied inside version root must fail closed");
        assert!(matches!(
            err,
            RunnerError::Storage(StorageError::PermissionDenied(_))
        ));
    }
}

#[tokio::test]
async fn regression_r5_upfront_reserved_dest_validation_before_lock_and_nfd_version_folder() {
    let ws = TempWorkspace::new("r5-upfront-nfd");
    let store = ws.open_store();
    // Configure custom version folder in decomposed NFD (`".Cafe\u{0301}"`); `ActiveVersioning`
    // writes canonical NFC (`".Café"`).
    let cfg = JobConfig {
        versioning: VersioningPolicy::MoveToTrashFolder {
            folder_name: ".Cafe\u{0301}".to_owned(),
            retention_days: 30,
        },
        ..JobConfig::default()
    };
    let job = ws.create_local_job(&store, "R5-NFD-Job", cfg);

    // 1. Default reserved destination (`.sumsync-versions/x.txt`) AND custom NFC-equivalent
    //    reserved destination (`".Café/x.txt"`) MUST fail upfront BEFORE creating `locks/<job_id>.lock`!
    for bad_to in [".sumsync-versions/evil.txt", ".Caf\u{00e9}/evil.txt"] {
        let mut opts = RestoreVersionOptions::new(rp("doc.txt"));
        opts.to = Some(rp(bad_to));
        let err = restore_job_version(Arc::clone(&store), &job.name, opts)
            .await
            .expect_err("reserved destination must fail upfront");
        assert!(matches!(err, RunnerError::InvalidFlags(_)));
    }
    let lock_path = ws
        .db_path
        .parent()
        .unwrap()
        .join("locks")
        .join(format!("{}.lock", job.job_id));
    assert!(
        !lock_path.exists(),
        "upfront reserved destination rejection must not create OS lock file"
    );

    // 2. Listing and restoring from the canonical NFC `.Café` folder works even when job config
    //    stores NFD `.Cafe\u{0301}`!
    seed_local_version_file(
        &ws.right,
        ".Caf\u{00e9}",
        "2025-12-06_13-00-00_run-nfd",
        "op-1",
        "doc.txt",
        b"nfd-folder-ok",
    );
    let listed = {
        let guard = store.lock().unwrap();
        list_job_versions(&guard, &job.name, &ListVersionsOptions::default()).unwrap()
    };
    assert_eq!(listed.version_folder, ".Caf\u{00e9}");
    assert_eq!(listed.snapshots.len(), 1);

    let mut ok_opts = RestoreVersionOptions::new(rp("doc.txt"));
    ok_opts.side = Some(Side::Right);
    let ok = restore_job_version(Arc::clone(&store), &job.name, ok_opts)
        .await
        .unwrap();
    assert_eq!(ok.version_folder, ".Caf\u{00e9}");
    assert_eq!(
        fs::read(ws.right.join("doc.txt")).unwrap(),
        b"nfd-folder-ok"
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConcurrentRaceFailureMode {
    PreconditionFailed,
    TransientBeforePrecondition,
    CancelledAfterRead,
}

struct ConcurrentDestCreateOnReadEndpoint {
    inner: Arc<MemoryEndpoint>,
    dest_path: RelPath,
    mode: ConcurrentRaceFailureMode,
    cancel: tokio_util::sync::CancellationToken,
    injected: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl StorageEndpoint for ConcurrentDestCreateOnReadEndpoint {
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
        self.inner.stat(path).await
    }

    async fn list_dir(&self, path: &RelPath) -> Result<Option<Vec<FileEntry>>, StorageError> {
        self.inner.list_dir(path).await
    }

    async fn list_root_dir(&self) -> Result<Vec<FileEntry>, StorageError> {
        self.inner.list_root_dir().await
    }

    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError> {
        // Simulate an external user creating a brand-new file at `dest_path` strictly AFTER
        // `--overwrite` moved the prior destination into `.sumsync-versions` and BEFORE
        // `write_stream` runs on a non-atomic endpoint!
        if !self
            .injected
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            self.inner
                .seed_file(
                    &self.dest_path,
                    b"concurrent-user-edit".as_slice(),
                    1_700_000_009_000,
                )
                .unwrap();
            match self.mode {
                ConcurrentRaceFailureMode::PreconditionFailed => {}
                ConcurrentRaceFailureMode::TransientBeforePrecondition => {
                    // Fail the immediately following `write_stream` call BEFORE its precondition check!
                    self.inner.fail_on_op_index(self.inner.op_count());
                }
                ConcurrentRaceFailureMode::CancelledAfterRead => {
                    self.cancel.cancel();
                }
            }
        }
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
    ) -> Result<ContentHash, StorageError> {
        self.inner.compute_hash(path, alg).await
    }

    async fn compute_temp_hash(
        &self,
        op_id: &str,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        self.inner.compute_temp_hash(op_id, path, alg).await
    }
}

#[tokio::test]
async fn regression_r6_non_atomic_concurrent_dest_preserved_across_all_failure_modes() {
    for mode in [
        ConcurrentRaceFailureMode::PreconditionFailed,
        ConcurrentRaceFailureMode::TransientBeforePrecondition,
        ConcurrentRaceFailureMode::CancelledAfterRead,
    ] {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = create_mem_job(&store, "r6-non-atomic-race", JobConfig::default());
        let inner = Arc::new(MemoryEndpoint::non_atomic_webdav("right"));
        let snap_path = rp(".sumsync-versions/2025-12-06_13-00-00_run-1/op-1/doc.txt");
        inner
            .seed_file(&snap_path, b"older-snap-v1".as_slice(), 1_700_000_000_000)
            .unwrap();
        inner
            .seed_file(
                &rp("doc.txt"),
                b"prior-live-v2".as_slice(),
                1_700_000_001_000,
            )
            .unwrap();

        let cancel = tokio_util::sync::CancellationToken::new();
        let ep: Arc<dyn StorageEndpoint> = Arc::new(ConcurrentDestCreateOnReadEndpoint {
            inner: Arc::clone(&inner),
            dest_path: rp("doc.txt"),
            mode,
            cancel: cancel.clone(),
            injected: std::sync::atomic::AtomicBool::new(false),
        });

        let mut opts = RestoreVersionOptions::new(rp("doc.txt"));
        opts.side = Some(Side::Right);
        opts.overwrite = true;
        opts.now_ms_override = Some(1_765_026_900_000);
        opts.cancel = cancel;
        let err = restore_endpoint_version(Arc::clone(&store), &job, None, Some(ep), opts)
            .await
            .expect_err("concurrent destination race must fail restore");
        match mode {
            ConcurrentRaceFailureMode::PreconditionFailed => assert!(
                matches!(
                    err,
                    RunnerError::Storage(StorageError::PreconditionFailed { .. })
                ),
                "mode={mode:?}: expected PreconditionFailed, got {err:?}"
            ),
            ConcurrentRaceFailureMode::TransientBeforePrecondition => assert!(
                matches!(err, RunnerError::Storage(StorageError::Transient(_))),
                "mode={mode:?}: expected Transient, got {err:?}"
            ),
            ConcurrentRaceFailureMode::CancelledAfterRead => assert!(
                matches!(err, RunnerError::Cancelled),
                "mode={mode:?}: expected Cancelled, got {err:?}"
            ),
        }

        // Concurrently created user file at `doc.txt` MUST survive untouched (Invariant I2)!
        assert_eq!(
            read_endpoint_bytes(inner.as_ref(), &rp("doc.txt")).await,
            b"concurrent-user-edit",
            "mode={mode:?}: concurrent user edit at dest_path was lost!"
        );
        // Original snapshot stays intact!
        assert_eq!(
            read_endpoint_bytes(inner.as_ref(), &snap_path).await,
            b"older-snap-v1"
        );
        // Overwritten prior live bytes (`"prior-live-v2"`) remain safely preserved in `.sumsync-versions`!
        let snap_now = inner.snapshot().unwrap();
        let mut found_backup = false;
        for (p, e) in &snap_now.entries {
            if e.kind == EntryKind::File
                && p.as_str().starts_with(".sumsync-versions/")
                && p != &snap_path
                && read_endpoint_bytes(inner.as_ref(), p).await == b"prior-live-v2"
            {
                found_backup = true;
                break;
            }
        }
        assert!(
            found_backup,
            "mode={mode:?}: prior live destination must remain safely preserved in .sumsync-versions when rollback cannot clobber concurrent edit"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn regression_r7_local_bucket_and_op_id_nfc_collisions_fail_closed_and_nfd_filters_match() {
    let ws = TempWorkspace::new("r7-nfc-bucket-op");
    let store = ws.open_store();
    let job = ws.create_local_job(&store, "R7-NFC-Job", JobConfig::default());

    let composed_bucket = "2025-12-06_13-00-00_run-Caf\u{00e9}";
    let decomposed_bucket = "2025-12-06_13-00-00_run-Cafe\u{0301}";

    // 1. Two sibling `<run_bucket>` dirs normalizing to the same NFC name -> fail closed!
    seed_local_version_file(
        &ws.right,
        ".sumsync-versions",
        composed_bucket,
        "op-1",
        "doc.txt",
        b"nfc",
    );
    let nfd_dir = ws
        .right
        .join(".sumsync-versions")
        .join(decomposed_bucket)
        .join("op-1");
    fs::create_dir_all(&nfd_dir).unwrap();
    // Skip duplicate-collision assertions only on NFC-normalizing filesystems (e.g. macOS APFS)
    // where creating NFD aliases the existing NFC directory.
    let fs_preserves_distinct_nfd = fs::read_dir(ws.right.join(".sumsync-versions"))
        .unwrap()
        .count()
        == 2;
    if fs_preserves_distinct_nfd {
        fs::write(nfd_dir.join("doc.txt"), b"nfd").unwrap();
        let list_err = {
            let guard = store.lock().unwrap();
            list_job_versions(&guard, &job.name, &ListVersionsOptions::default())
                .expect_err("NFC colliding run buckets must fail closed")
        };
        assert!(matches!(
            list_err,
            RunnerError::Storage(StorageError::Permanent(_))
        ));
        let mut restore_opts = RestoreVersionOptions::new(rp("doc.txt"));
        restore_opts.side = Some(Side::Right);
        let restore_err = restore_job_version(Arc::clone(&store), &job.name, restore_opts)
            .await
            .expect_err("NFC colliding run buckets must fail closed on restore");
        assert!(matches!(
            restore_err,
            RunnerError::Storage(StorageError::Permanent(_))
        ));

        // Remove colliding NFD bucket, then create NFC vs NFD colliding `<op_id>` siblings!
        fs::remove_dir_all(ws.right.join(".sumsync-versions").join(decomposed_bucket)).unwrap();
        seed_local_version_file(
            &ws.right,
            ".sumsync-versions",
            composed_bucket,
            "op-Caf\u{00e9}",
            "doc.txt",
            b"op-nfc",
        );
        seed_local_version_file(
            &ws.right,
            ".sumsync-versions",
            composed_bucket,
            "op-Cafe\u{0301}",
            "doc.txt",
            b"op-nfd",
        );
        let op_list_err = {
            let guard = store.lock().unwrap();
            list_job_versions(&guard, &job.name, &ListVersionsOptions::default())
                .expect_err("NFC colliding op_id dirs must fail closed")
        };
        assert!(matches!(
            op_list_err,
            RunnerError::Storage(StorageError::Permanent(_))
        ));

        // Remove the colliding NFC op_id so only NFD `op-Cafe\u{0301}` remains, then verify
        // restoring with NFD `--run-id` and NFC `--op-id` succeeds cleanly!
        fs::remove_dir_all(
            ws.right
                .join(".sumsync-versions")
                .join(composed_bucket)
                .join("op-Caf\u{00e9}"),
        )
        .unwrap();
        let mut ok_opts = RestoreVersionOptions::new(rp("doc.txt"));
        ok_opts.side = Some(Side::Right);
        ok_opts.run_id = Some("run-Cafe\u{0301}".to_owned());
        ok_opts.op_id = Some("op-Caf\u{00e9}".to_owned());
        let ok = restore_job_version(Arc::clone(&store), &job.name, ok_opts)
            .await
            .unwrap();
        assert_eq!(ok.snapshot.run_id, "run-Caf\u{00e9}");
        assert_eq!(ok.snapshot.op_id, "op-Caf\u{00e9}");
        assert_eq!(fs::read(ws.right.join("doc.txt")).unwrap(), b"op-nfd");
    }
}

// -----------------------------------------------------------------------------
// Property-Based Verification (Invariants I2, I4, I6)
// -----------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// Invariant I2 (Zero Silent Data Loss): Across arbitrary multi-version histories and
    /// sequences of restores (with/without `--overwrite` and `--to`), every historical snapshot
    /// AND every overwritten live byte payload MUST survive intact on the endpoint, and original
    /// snapshot files MUST never be deleted or mutated.
    #[test]
    fn prop_i2_version_restore_never_loses_snapshot_or_overwritten_bytes(
        versions in prop::collection::vec(prop::collection::vec(any::<u8>(), 1..128), 2..5),
        live_bytes in prop::collection::vec(any::<u8>(), 1..128),
        restore_steps in prop::collection::vec((0usize..5, any::<bool>(), any::<bool>()), 1..6),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
            let job = create_mem_job(&store, "prop-i2", JobConfig::default());
            let left = Arc::new(MemoryEndpoint::linux_ext4("left"));
            let right = Arc::new(MemoryEndpoint::linux_ext4("right"));

            let base_ts = 1_765_000_000_000_i64;
            let mut expected_blobs: Vec<Vec<u8>> = Vec::new();
            let mut snap_paths: Vec<(String, RelPath, Vec<u8>)> = Vec::new();

            // Generate genuine version snapshots via sequential sync overwrites (tagging each
            // version with its index so every iteration mutates content hash deterministically).
            for (idx, payload) in versions.iter().enumerate() {
                let ts = base_ts + i64::try_from(idx).unwrap() * 5_000;
                let mut distinct_payload = payload.clone();
                distinct_payload.push(u8::try_from(idx).unwrap());
                left.seed_file(&rp("item.bin"), distinct_payload.clone(), ts)
                    .unwrap();
                let res = sync_endpoints(
                    Arc::clone(&store),
                    &job,
                    Arc::clone(&left) as Arc<dyn StorageEndpoint>,
                    Arc::clone(&right) as Arc<dyn StorageEndpoint>,
                    SyncOptions {
                        now_ms_override: Some(ts),
                        ..SyncOptions::default()
                    },
                )
                .await
                .unwrap();
                prop_assert_eq!(res.run.status, RunStatus::Completed);
            }

            // Record every initial version snapshot path & bytes on Right.
            let initial_list = list_endpoint_versions(
                store.as_ref(),
                &job,
                None,
                Some(right.as_ref()),
                &ListVersionsOptions {
                    side: Some(Side::Right),
                    path: Some(rp("item.bin")),
                    ..ListVersionsOptions::default()
                },
            )
            .await
            .unwrap();
            prop_assert!(!initial_list.snapshots.is_empty());
            for snap in &initial_list.snapshots {
                let bucket = format!("{}_{}", snap.timestamp, snap.run_id);
                let full_p = RelPath::from_segments([".sumsync-versions", bucket.as_str(), snap.op_id.as_str()])
                    .unwrap()
                    .join_path(&snap.rel_path);
                let bytes = read_endpoint_bytes(right.as_ref(), &full_p).await;
                expected_blobs.push(bytes.clone());
                snap_paths.push((snap.run_id.clone(), full_p, bytes));
            }

            // Replace Right's live `item.bin` with fresh `live_bytes` (the pre-restore live state
            // that `--overwrite` must preserve in a fresh collision-free version slot).
            right
                .seed_file(&rp("item.bin"), live_bytes.clone(), base_ts + 99_000)
                .unwrap();
            expected_blobs.push(live_bytes);

            // Execute arbitrary restore steps.
            for (step_idx, (pick, overwrite, use_alt)) in restore_steps.into_iter().enumerate() {
                let chosen = &initial_list.snapshots[pick % initial_list.snapshots.len()];
                let mut opts = RestoreVersionOptions::new(rp("item.bin"));
                opts.side = Some(Side::Right);
                opts.run_id = Some(chosen.run_id.clone());
                opts.op_id = Some(chosen.op_id.clone());
                opts.overwrite = overwrite;
                if use_alt {
                    opts.to = Some(rp(&format!("restored_{step_idx}.bin")));
                }
                opts.now_ms_override =
                    Some(base_ts + 200_000 + i64::try_from(step_idx).unwrap() * 2_000);

                let res = restore_endpoint_version(
                    Arc::clone(&store),
                    &job,
                    None,
                    Some(Arc::clone(&right) as Arc<dyn StorageEndpoint>),
                    opts,
                )
                .await;

                if !overwrite && !use_alt {
                    let is_dest_exists = matches!(res, Err(RunnerError::DestinationExists { .. }));
                    prop_assert!(is_dest_exists, "expected DestinationExists, got {:?}", res);
                } else {
                    let ok = res.unwrap();
                    prop_assert!(ok.original_snapshot_intact);
                }
            }

            // 1. Every original snapshot path MUST still exist with identical bytes!
            for (_, full_p, orig_bytes) in &snap_paths {
                let actual = read_endpoint_bytes(right.as_ref(), full_p).await;
                prop_assert_eq!(&actual, orig_bytes);
            }

            // 2. Every historical & overwritten byte blob MUST exist somewhere on Right!
            let snap_now = right.snapshot().unwrap();
            let mut surviving_blobs = Vec::new();
            for (p, entry) in &snap_now.entries {
                if entry.kind == EntryKind::File {
                    surviving_blobs.push(read_endpoint_bytes(right.as_ref(), p).await);
                }
            }
            for blob in &expected_blobs {
                prop_assert!(
                    surviving_blobs.iter().any(|b| b == blob),
                    "Invariant I2 violated: lost byte payload of len {}",
                    blob.len()
                );
            }
            Ok(())
        })?;
    }

    /// Invariant I4 (Mid-Stream Drop & Rollback Safety): Injecting `fail_after_bytes(cut)` at any
    /// offset strictly less than snapshot size during `--overwrite` restore MUST fail cleanly,
    /// NEVER corrupt the destination, ALWAYS roll back the prior destination bytes, and leave
    /// zero orphan `.sumsync.tmp.*` files.
    #[test]
    fn prop_i4_mid_stream_drop_rolls_back_cleanly(
        snap_payload in prop::collection::vec(any::<u8>(), 16..512),
        live_payload in prop::collection::vec(any::<u8>(), 1..256),
        cut_ratio in 0usize..100,
        atomic in any::<bool>(),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
            let job = create_mem_job(&store, "prop-i4", JobConfig::default());
            let ep = Arc::new(if atomic {
                MemoryEndpoint::linux_ext4("right")
            } else {
                MemoryEndpoint::non_atomic_webdav("right")
            });

            let snap_path = rp(".sumsync-versions/2025-12-06_13-00-00_run-1/op-1/data.bin");
            ep.seed_file(&snap_path, snap_payload.clone(), 1_700_000_000_000)
                .unwrap();
            ep.seed_file(&rp("data.bin"), live_payload.clone(), 1_700_000_001_000)
                .unwrap();

            let cut = ((snap_payload.len() - 1) * cut_ratio / 100) as u64;
            ep.fail_after_bytes(cut);

            let mut opts = RestoreVersionOptions::new(rp("data.bin"));
            opts.side = Some(Side::Right);
            opts.overwrite = true;
            opts.now_ms_override = Some(1_765_026_900_000);

            let res = restore_endpoint_version(
                Arc::clone(&store),
                &job,
                None,
                Some(Arc::clone(&ep) as Arc<dyn StorageEndpoint>),
                opts,
            )
            .await;
            prop_assert!(res.is_err());

            // Invariant I4(b)/(c):
            // - On atomic endpoints, prior destination MUST be rolled back verbatim to `data.bin`.
            // - On non-atomic endpoints, strict no-clobber rollback never deletes an occupied
            //   `data.bin`, and prior destination bytes MUST remain safely preserved in
            //   `.sumsync-versions` (or rolled back to `data.bin`).
            let final_snap = ep.snapshot().unwrap();
            if atomic {
                let after_live = read_endpoint_bytes(ep.as_ref(), &rp("data.bin")).await;
                prop_assert_eq!(after_live, live_payload);
            } else {
                let mut found_live = false;
                for (p, e) in &final_snap.entries {
                    if e.kind == EntryKind::File
                        && p != &snap_path
                        && read_endpoint_bytes(ep.as_ref(), p).await == live_payload
                    {
                        found_live = true;
                        break;
                    }
                }
                prop_assert!(
                    found_live,
                    "non-atomic mid-stream failure lost prior destination bytes (I2/I4)"
                );
            }

            // Original snapshot MUST remain intact.
            let after_snap = read_endpoint_bytes(ep.as_ref(), &snap_path).await;
            prop_assert_eq!(after_snap, snap_payload);

            // Zero temp files left behind.
            prop_assert!(
                !final_snap
                    .entries
                    .keys()
                    .any(|p| p.as_str().contains(".sumsync.tmp.")),
                "stray temp files remained after failed restore"
            );
            Ok(())
        })?;
    }

    /// Invariant I6 (Case-Aliasing Containment): Restoring a path that differs only in ASCII case
    /// from an existing file on a case-insensitive endpoint (`windows_ntfs` / `macos_apfs`) MUST
    /// always fail closed (even with `--overwrite`) without modifying the existing file.
    #[test]
    fn prop_i6_case_aliasing_restore_always_rejected_on_case_insensitive_endpoints(
        stem in "[a-z]{3,10}",
        use_macos in any::<bool>(),
        overwrite in any::<bool>(),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
            let job = create_mem_job(&store, "prop-i6", JobConfig::default());
            let ep = Arc::new(if use_macos {
                MemoryEndpoint::macos_apfs("right")
            } else {
                MemoryEndpoint::windows_ntfs("right")
            });

            let lower_name = format!("{stem}.txt");
            let upper_name = format!("{}.txt", stem.to_ascii_uppercase());
            let snap_path = rp(&format!(
                ".sumsync-versions/2025-12-06_13-00-00_run-1/op-1/{upper_name}"
            ));
            ep.seed_file(&snap_path, b"upper-snap".as_slice(), 1_700_000_000_000)
                .unwrap();
            ep.seed_file(&rp(&lower_name), b"lower-live".as_slice(), 1_700_000_001_000)
                .unwrap();

            let mut opts = RestoreVersionOptions::new(rp(&upper_name));
            opts.side = Some(Side::Right);
            opts.overwrite = overwrite;

            let res = restore_endpoint_version(
                Arc::clone(&store),
                &job,
                None,
                Some(Arc::clone(&ep) as Arc<dyn StorageEndpoint>),
                opts,
            )
            .await;
            let is_case_err = matches!(
                res,
                Err(RunnerError::Storage(StorageError::PreconditionFailed { .. }))
            );
            prop_assert!(
                is_case_err,
                "expected case-aliasing PreconditionFailed, got {:?}",
                res
            );
            // Existing lowercase sibling MUST remain untouched!
            let live_after = read_endpoint_bytes(ep.as_ref(), &rp(&lower_name)).await;
            prop_assert_eq!(live_after, b"lower-live");
            Ok(())
        })?;
    }
}
