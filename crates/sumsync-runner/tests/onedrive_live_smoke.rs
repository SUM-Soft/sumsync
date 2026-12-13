//! Opt-in live smoke test against a real Microsoft Personal OneDrive account (`Issue #66`).
//!
//! # Safety & Gating
//! - Marked `#[ignore]` AND explicitly gated behind `SUMSYNC_ONEDRIVE_LIVE_TEST=1` (skipped by
//!   default on local runs, PRs, and forks).
//! - Refuses empty or drive-root `SUMSYNC_ONEDRIVE_LIVE_ROOT` values (defaults to
//!   `_sumsync-live-smoke-tests`).
//! - Creates a unique per-run subfolder `run-<uuid>` inside `SUMSYNC_ONEDRIVE_LIVE_ROOT` and
//!   unconditionally cleans up all created items and the per-run folder even on failure.
//! - NEVER logs access tokens, refresh tokens, or upload session URLs.
//!
//! # Environment Variables
//! - `SUMSYNC_ONEDRIVE_LIVE_TEST=1` (required)
//! - `SUMSYNC_ONEDRIVE_LIVE_REFRESH_TOKEN` (recommended; used with [`OAuthTokenProvider`])
//! - `SUMSYNC_ONEDRIVE_LIVE_ACCESS_TOKEN` (optional short-lived bearer convenience alternative)
//! - `SUMSYNC_ONEDRIVE_CLIENT_ID` (optional; defaults to [`DEFAULT_SUMSOFT_CLIENT_ID`])
//! - `SUMSYNC_ONEDRIVE_TENANT` (optional; defaults to `consumers`)
//! - `SUMSYNC_ONEDRIVE_LIVE_ROOT` (optional; defaults to `_sumsync-live-smoke-tests`)

use std::collections::HashMap;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use secrecy::SecretString;
use sumsync_engine::PlanOptions;
use sumsync_model::{
    CompareMethod, ConflictPolicy, EntryKind, ExpectedEntryState, FilterRules, JobConfig, RelPath,
    SafetyPolicy, SymlinkPolicy, SyncMode, VerifyPolicy, VersioningPolicy,
};
use sumsync_onedrive::{
    AccessTokenProvider, DEFAULT_SUMSOFT_CLIENT_ID, OAuthClient, OAuthConfig, OAuthTokenProvider,
    OneDriveEndpoint, OneDriveEndpointConfig, QuickXorHash, StaticTokenProvider, TENANT_CONSUMERS,
    UPLOAD_CHUNK_ALIGNMENT, refresh_token_secret_key, validate_onedrive_path,
};
use sumsync_runner::{
    EndpointConfig, EventEmitter, SyncOptions, UploadSessionCipher, plan_job_with_endpoints,
    sync_job_with_endpoints,
};
use sumsync_state::{NewJob, RunStatus, StateStore};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, LocalEndpoint, PreCommitHook, SecretStore, StorageEndpoint,
    StorageError,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const DEFAULT_LIVE_ROOT: &str = "_sumsync-live-smoke-tests";
const LIVE_ACCOUNT_NAME: &str = "live-smoke";

struct InMemorySecretStore {
    secrets: Mutex<HashMap<String, SecretString>>,
}

impl InMemorySecretStore {
    fn new() -> Self {
        Self {
            secrets: Mutex::new(HashMap::new()),
        }
    }
}

#[async_trait]
impl SecretStore for InMemorySecretStore {
    async fn get_secret(&self, key: &str) -> Result<Option<SecretString>, StorageError> {
        Ok(self.secrets.lock().unwrap().get(key).cloned())
    }

    async fn set_secret(&self, key: &str, value: SecretString) -> Result<(), StorageError> {
        self.secrets.lock().unwrap().insert(key.to_owned(), value);
        Ok(())
    }

    async fn delete_secret(&self, key: &str) -> Result<(), StorageError> {
        self.secrets.lock().unwrap().remove(key);
        Ok(())
    }
}

struct TempLocalDir(PathBuf);

impl TempLocalDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "sumsync_od_live_smoke_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).expect("create local temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempLocalDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn rel(p: &str) -> RelPath {
    RelPath::new(p).expect("valid RelPath")
}

fn resolve_live_root() -> Result<RelPath, String> {
    let raw = match std::env::var("SUMSYNC_ONEDRIVE_LIVE_ROOT") {
        Ok(val) => val,
        Err(_) => DEFAULT_LIVE_ROOT.to_owned(),
    };
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Err(
            "SUMSYNC_ONEDRIVE_LIVE_ROOT must not be empty or the drive root; specify a dedicated subfolder such as '_sumsync-live-smoke-tests'"
                .to_owned(),
        );
    }
    let path = RelPath::new(trimmed)
        .map_err(|err| format!("invalid SUMSYNC_ONEDRIVE_LIVE_ROOT '{trimmed}': {err}"))?;
    validate_onedrive_path(&path, EntryKind::Directory, 0).map_err(|err| {
        format!("invalid OneDrive folder name in SUMSYNC_ONEDRIVE_LIVE_ROOT: {err}")
    })?;
    Ok(path)
}

async fn build_live_token_provider() -> Result<Arc<dyn AccessTokenProvider>, String> {
    if let Ok(refresh_token) = std::env::var("SUMSYNC_ONEDRIVE_LIVE_REFRESH_TOKEN") {
        let trimmed = refresh_token.trim();
        if !trimmed.is_empty() {
            let client_id = std::env::var("SUMSYNC_ONEDRIVE_CLIENT_ID")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| DEFAULT_SUMSOFT_CLIENT_ID.to_owned());
            let tenant = std::env::var("SUMSYNC_ONEDRIVE_TENANT")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| TENANT_CONSUMERS.to_owned());

            let oauth_cfg = OAuthConfig::personal()
                .with_client_id(client_id)
                .with_tenant(tenant);
            oauth_cfg
                .validate()
                .map_err(|err| format!("invalid live OAuthConfig: {err}"))?;
            let oauth =
                OAuthClient::new(oauth_cfg).map_err(|err| format!("create OAuthClient: {err}"))?;

            let store = Arc::new(InMemorySecretStore::new());
            let key = refresh_token_secret_key(LIVE_ACCOUNT_NAME)
                .map_err(|err| format!("refresh token secret key: {err}"))?;
            store
                .set_secret(&key, SecretString::from(trimmed.to_owned()))
                .await
                .map_err(|err| format!("seed in-memory refresh token: {err}"))?;

            let provider = OAuthTokenProvider::new(LIVE_ACCOUNT_NAME, oauth, store)
                .map_err(|err| format!("create OAuthTokenProvider: {err}"))?;
            return Ok(Arc::new(provider));
        }
    }

    if let Ok(access_token) = std::env::var("SUMSYNC_ONEDRIVE_LIVE_ACCESS_TOKEN") {
        let trimmed = access_token.trim();
        if !trimmed.is_empty() {
            return Ok(Arc::new(StaticTokenProvider::new(trimmed.to_owned())));
        }
    }

    Err(
        "live smoke test requires SUMSYNC_ONEDRIVE_LIVE_REFRESH_TOKEN (or SUMSYNC_ONEDRIVE_LIVE_ACCESS_TOKEN)"
            .to_owned(),
    )
}

struct CleanupNode<'a> {
    parent_id: Option<&'a str>,
    name: &'a str,
    kind: EntryKind,
}

async fn cleanup_run_folder(
    drive_ep: &OneDriveEndpoint,
    run_folder: &RelPath,
) -> Result<(), String> {
    let Some(root_entry) = drive_ep
        .stat(run_folder)
        .await
        .map_err(|err| format!("stat cleanup folder '{run_folder}': {err}"))?
    else {
        return Ok(());
    };
    let Some(root_id) = root_entry.file_id.clone() else {
        return Err(format!("missing file_id for '{run_folder}'"));
    };

    let descendants = drive_ep
        .enumerate_subtree_by_id(&root_id)
        .await
        .map_err(|err| format!("enumerate cleanup subtree '{run_folder}': {err}"))?;

    // Build parent -> child map to reconstruct paths relative to `run_folder`.
    let by_id: HashMap<&str, CleanupNode<'_>> = descendants
        .iter()
        .filter(|d| !d.deleted)
        .filter_map(|d| {
            let meta = d.metadata.as_ref()?;
            Some((
                d.item_id.as_str(),
                CleanupNode {
                    parent_id: d.parent_id.as_deref(),
                    name: d.name.as_str(),
                    kind: meta.kind,
                },
            ))
        })
        .collect();

    let mut paths_to_delete: Vec<(usize, RelPath, EntryKind)> = Vec::new();
    for (&id, node) in &by_id {
        let mut segs = Vec::new();
        let mut cur = id;
        let mut ok = false;
        for _ in 0..64 {
            let Some(cur_node) = by_id.get(cur) else {
                break;
            };
            segs.push(cur_node.name);
            match cur_node.parent_id {
                Some(pid) if pid == root_id => {
                    ok = true;
                    break;
                }
                Some(pid) => cur = pid,
                None => break,
            }
        }
        if ok {
            segs.reverse();
            if let Ok(rel_child) = RelPath::from_segments(segs) {
                let full = run_folder.join_path(&rel_child);
                let depth = full.segments().count();
                paths_to_delete.push((depth, full, node.kind));
            }
        }
    }

    // Delete files before directories, deepest paths first.
    paths_to_delete.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| {
                let a_is_dir = a.2 == EntryKind::Directory;
                let b_is_dir = b.2 == EntryKind::Directory;
                a_is_dir.cmp(&b_is_dir)
            })
            .then_with(|| a.1.cmp(&b.1))
    });

    for (_, path, _) in paths_to_delete {
        if let Ok(Some(live)) = drive_ep.stat(&path).await {
            let expected = ExpectedEntryState::from_entry(&live);
            drive_ep
                .delete_entry_if_unchanged(&path, &expected)
                .await
                .map_err(|err| format!("delete cleanup item '{path}': {err}"))?;
        }
    }

    // Finally delete the per-run folder itself.
    if let Ok(Some(live_root)) = drive_ep.stat(run_folder).await {
        let expected = ExpectedEntryState::from_entry(&live_root);
        drive_ep
            .delete_entry_if_unchanged(run_folder, &expected)
            .await
            .map_err(|err| format!("delete cleanup folder '{run_folder}': {err}"))?;
    }

    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn run_live_smoke_scenario(
    token_provider: Arc<dyn AccessTokenProvider>,
    run_folder: &RelPath,
) -> Result<(), String> {
    let tmp = TempLocalDir::new();
    let local_dir = tmp.path().join("local");
    fs::create_dir_all(&local_dir).map_err(|e| format!("create local_dir: {e}"))?;
    let db_path = tmp.path().join("state.db");

    // 1. Seed local files: text, 0-byte, nested, and multi-chunk (> 320 KiB).
    let chunked_payload: Vec<u8> = (0..(UPLOAD_CHUNK_ALIGNMENT + 12_345))
        .map(|i| u8::try_from((i * 31 + 7) & 0xFF).unwrap_or(0))
        .collect();
    fs::write(
        local_dir.join("hello.txt"),
        b"Hello OneDrive Personal from SumSync!",
    )
    .unwrap();
    fs::write(local_dir.join("empty.txt"), b"").unwrap();
    fs::create_dir_all(local_dir.join("sub")).unwrap();
    fs::write(local_dir.join("sub/nested.txt"), b"nested payload").unwrap();
    fs::write(local_dir.join("chunked.bin"), &chunked_payload).unwrap();

    let od_cfg = OneDriveEndpointConfig::personal_root("right")
        .with_root_path(run_folder.clone())
        .with_upload_chunk_size(UPLOAD_CHUNK_ALIGNMENT);
    let od_ep = Arc::new(
        OneDriveEndpoint::new(od_cfg, token_provider)
            .map_err(|e| format!("create OneDriveEndpoint: {e}"))?,
    );
    let od_arc: Arc<dyn StorageEndpoint> = od_ep.clone();

    let mut store = StateStore::open(&db_path).map_err(|e| format!("open state db: {e}"))?;
    let config = JobConfig {
        mode: SyncMode::TwoWay,
        compare_method: CompareMethod::HashIfAvailable,
        conflict_policy: ConflictPolicy::MarkForReview,
        symlink_policy: SymlinkPolicy::Skip,
        verify_policy: VerifyPolicy::StreamHash,
        filters: FilterRules::default(),
        versioning: VersioningPolicy::PermanentDelete,
        safety: SafetyPolicy {
            max_delete_percent: Some(100.0),
            max_delete_count: Some(1_000),
            block_if_root_empty: false,
            allow_unattended_deletes: true,
            allow_non_atomic_overwrite: false,
        },
    };
    let job = store
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "live-smoke-job".to_owned(),
            config,
            left_endpoint_json: EndpointConfig::local(&local_dir)
                .to_json()
                .map_err(|e| e.to_string())?,
            right_endpoint_json: EndpointConfig::onedrive(
                LIVE_ACCOUNT_NAME,
                Some(run_folder.clone()),
            )
            .to_json()
            .map_err(|e| e.to_string())?,
            now_ms: 1_700_000_000_000,
        })
        .map_err(|e| format!("create job: {e}"))?;
    let shared_store = Arc::new(Mutex::new(store));

    let local_arc: Arc<dyn StorageEndpoint> = Arc::new(
        LocalEndpoint::new("left", &local_dir)
            .map_err(|e| format!("LocalEndpoint: {e}"))?
            .with_job_id(&job.job_id)
            .with_symlink_policy(SymlinkPolicy::Skip),
    );
    let cipher = Arc::new(UploadSessionCipher::generate().map_err(|e| e.to_string())?);

    // 2. Run 1: Initial full sync (uploads 0-byte, small, nested, and multi-chunk files).
    let out1 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&od_arc),
        SyncOptions {
            session_protector: Some(Arc::clone(&cipher) as _),
            ..SyncOptions::default()
        },
    )
    .await
    .map_err(|e| format!("Run 1 sync failed: {e}"))?;
    if out1.run.status != RunStatus::Completed || out1.actions_failed != 0 {
        return Err(format!("Run 1 did not complete cleanly: {:?}", out1.run));
    }

    // Verify QuickXorHash on real Microsoft Graph for the multi-chunk upload!
    let remote_chunked = od_ep
        .stat(&rel("chunked.bin"))
        .await
        .map_err(|e| format!("stat chunked.bin: {e}"))?
        .ok_or_else(|| "chunked.bin missing on OneDrive after Run 1".to_owned())?;
    let expected_qx = QuickXorHash::digest(&chunked_payload);
    if remote_chunked.hash.as_ref() != Some(&expected_qx) {
        return Err(format!(
            "chunked.bin QuickXorHash mismatch: expected {:?}, got {:?}",
            Some(expected_qx),
            remote_chunked.hash
        ));
    }

    // 3. Immediate re-plan via incremental `/delta` MUST yield 0 actions (Invariant I1).
    {
        let ro_store = StateStore::open(&db_path).map_err(|e| format!("open ro store: {e}"))?;
        let plan1 = plan_job_with_endpoints(
            &ro_store,
            &job,
            local_arc.as_ref(),
            od_arc.as_ref(),
            PlanOptions::default(),
            &CancellationToken::new(),
            &EventEmitter::noop(),
        )
        .await
        .map_err(|e| format!("Plan after Run 1 failed: {e}"))?;
        if !plan1.diff_plan.actions.is_empty() {
            return Err(format!(
                "I1 failed: expected 0 actions after Run 1, got {:?}",
                plan1.diff_plan.actions
            ));
        }
    }

    // 4. Remote create + Local rename + Local delete -> Run 2 incremental delta sync!
    let remote_bytes = b"created directly on real Personal OneDrive".to_vec();
    let stream: BoxAsyncRead = Box::pin(Cursor::new(remote_bytes.clone()));
    let _ = od_ep
        .write_stream(
            &Uuid::new_v4().to_string(),
            &rel("from_remote.txt"),
            remote_bytes.len() as u64,
            1_700_000_500_000,
            stream,
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .map_err(|e| format!("remote write_stream failed: {e}"))?;

    fs::rename(
        local_dir.join("hello.txt"),
        local_dir.join("hello_renamed.txt"),
    )
    .map_err(|e| format!("local rename: {e}"))?;
    fs::remove_file(local_dir.join("empty.txt")).map_err(|e| format!("local delete: {e}"))?;

    let out2 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&od_arc),
        SyncOptions {
            session_protector: Some(Arc::clone(&cipher) as _),
            ..SyncOptions::default()
        },
    )
    .await
    .map_err(|e| format!("Run 2 sync failed: {e}"))?;
    if out2.run.status != RunStatus::Completed || out2.actions_failed != 0 {
        return Err(format!("Run 2 did not complete cleanly: {:?}", out2.run));
    }

    let downloaded =
        fs::read(local_dir.join("from_remote.txt")).map_err(|e| format!("read downloaded: {e}"))?;
    if downloaded != remote_bytes {
        return Err("downloaded from_remote.txt content mismatch".to_owned());
    }
    if od_ep
        .stat(&rel("hello_renamed.txt"))
        .await
        .map_err(|e| e.to_string())?
        .is_none()
    {
        return Err("hello_renamed.txt missing on OneDrive after Run 2".to_owned());
    }
    if od_ep
        .stat(&rel("empty.txt"))
        .await
        .map_err(|e| e.to_string())?
        .is_some()
    {
        return Err("empty.txt still exists on OneDrive after delete".to_owned());
    }

    // 5. Final idempotency check (I1).
    let ro_store = StateStore::open(&db_path).map_err(|e| format!("open ro store: {e}"))?;
    let plan2 = plan_job_with_endpoints(
        &ro_store,
        &job,
        local_arc.as_ref(),
        od_arc.as_ref(),
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .map_err(|e| format!("Final plan failed: {e}"))?;
    if !plan2.diff_plan.actions.is_empty() {
        return Err(format!(
            "I1 failed after Run 2: expected 0 actions, got {:?}",
            plan2.diff_plan.actions
        ));
    }

    Ok(())
}

#[tokio::test]
#[ignore = "opt-in live Personal OneDrive smoke test; set SUMSYNC_ONEDRIVE_LIVE_TEST=1"]
async fn live_personal_onedrive_smoke_test() {
    if std::env::var("SUMSYNC_ONEDRIVE_LIVE_TEST").as_deref() != Ok("1") {
        eprintln!(
            "Skipping live Personal OneDrive smoke test (set SUMSYNC_ONEDRIVE_LIVE_TEST=1 to enable)."
        );
        return;
    }

    let live_root = resolve_live_root().expect("valid SUMSYNC_ONEDRIVE_LIVE_ROOT");
    let token_provider = build_live_token_provider()
        .await
        .expect("live OneDrive token provider");

    let run_folder = live_root.join_path(&rel(&format!("run-{}", Uuid::new_v4())));
    let drive_ep = OneDriveEndpoint::new(
        OneDriveEndpointConfig::personal_root("live-admin"),
        Arc::clone(&token_provider),
    )
    .expect("create admin OneDriveEndpoint");

    drive_ep
        .create_dir_all(&run_folder)
        .await
        .expect("create isolated live smoke test folder");

    let test_res = run_live_smoke_scenario(Arc::clone(&token_provider), &run_folder).await;
    let cleanup_res = cleanup_run_folder(&drive_ep, &run_folder).await;

    if let Err(cleanup_err) = cleanup_res {
        panic!(
            "live smoke cleanup failed for '{run_folder}': {cleanup_err} (test_res={test_res:?})"
        );
    }
    if let Err(test_err) = test_res {
        panic!("live Personal OneDrive smoke test failed: {test_err}");
    }
}
