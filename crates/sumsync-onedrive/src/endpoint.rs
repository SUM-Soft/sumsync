//! `OneDriveEndpoint` implementing [`StorageEndpoint`] (`docs/specs/onedrive.md` §5.2).
//!
//! Implements [`StorageEndpoint::id`], [`StorageEndpoint::capabilities`],
//! [`StorageEndpoint::probe_root`], DAG-clean [`StorageEndpoint::scan`] (`/delta`),
//! [`StorageEndpoint::enumerate_subtree_by_id`], [`StorageEndpoint::stat`],
//! [`StorageEndpoint::read_stream`], 0-byte and resumable 320 KiB chunked
//! [`StorageEndpoint::write_stream`] (with final-chunk source guard, per-chunk
//! `session_expires_ms` refresh, and post-upload `QuickXorHash` verification),
//! [`StorageEndpoint::create_dir_all`], [`StorageEndpoint::move_entry_if_unchanged`],
//! [`StorageEndpoint::delete_entry_if_unchanged`], [`StorageEndpoint::compute_hash`],
//! and explicit [`StorageEndpoint::create_symlink`] unsupported rejection.

use std::fmt;
use std::fmt::Write as _;
use std::sync::Arc;

use async_trait::async_trait;
use reqwest::StatusCode;
use secrecy::SecretString;
use serde::Deserialize;
use sumsync_model::{
    ContentHash, DeltaItem, EndpointCapabilities, EntryKind, ExpectedEntryState, FileEntry,
    HashAlgorithm, RelPath, RootInfo, VerifyPolicy,
};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, PreCommitHook, ResumeContext, ScanOptions, ScanResult,
    StorageEndpoint, StorageError, WriteReceipt,
};

use crate::delta::{
    enumerate_subtree, list_dir_entries, list_root_dir_entries, scan_delta, stat_path,
};
use crate::folder_cache::FolderIdCache;
use crate::http::{AccessTokenProvider, GraphClient, GraphClientConfig, GraphRequest};
use crate::mutations::{self, UploadSession};
use crate::retry::Sleeper;
use crate::upload::{self, DEFAULT_UPLOAD_CHUNK_SIZE, validate_upload_chunk_size};
use crate::validate::{utf16_len, validate_onedrive_path};

/// Returns the canonical OneDrive Personal [`EndpointCapabilities`] preset with `root_prefix_len`
/// configured for full-path UTF-16 validation (`docs/specs/onedrive.md` §5.2).
pub fn onedrive_personal_capabilities(root_prefix_len: usize) -> EndpointCapabilities {
    let mut caps = EndpointCapabilities::onedrive_business();
    caps.root_prefix_len = root_prefix_len;
    caps
}

/// Configuration for constructing a [`OneDriveEndpoint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OneDriveEndpointConfig {
    /// Stable human-readable identifier returned by [`StorageEndpoint::id`].
    pub id: String,
    /// Optional explicit Graph `drive_id` (`None` targets `/me/drive` for Personal OneDrive).
    pub drive_id: Option<String>,
    /// Optional subfolder root inside the drive (`None` syncs from the drive root).
    pub root_path: Option<RelPath>,
    /// Underlying Microsoft Graph HTTP client settings.
    pub graph: GraphClientConfig,
    /// Initial chunk size in bytes for resumable non-empty uploads.
    ///
    /// Must be a positive multiple of `320 KiB` (default `32 * 320 KiB = 10 MiB`, adapting
    /// downward to `4 * 320 KiB = 1.28 MiB` on throttling or transient failures).
    pub upload_chunk_size: usize,
}

impl OneDriveEndpointConfig {
    /// Creates a Personal OneDrive configuration syncing the drive root (`/me/drive/root`).
    pub fn personal_root(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            drive_id: None,
            root_path: None,
            graph: GraphClientConfig::default(),
            upload_chunk_size: DEFAULT_UPLOAD_CHUNK_SIZE,
        }
    }

    /// Configures a subfolder sync root inside the OneDrive drive.
    #[must_use]
    pub fn with_root_path(mut self, root_path: RelPath) -> Self {
        self.root_path = Some(root_path);
        self
    }

    /// Configures an explicit Graph `drive_id` (e.g., for Business / SharePoint drives).
    #[must_use]
    pub fn with_drive_id(mut self, drive_id: impl Into<String>) -> Self {
        self.drive_id = Some(drive_id.into());
        self
    }

    /// Replaces the Graph HTTP client configuration.
    #[must_use]
    pub fn with_graph_config(mut self, graph: GraphClientConfig) -> Self {
        self.graph = graph;
        self
    }

    /// Overrides the per-request HTTP timeout on the underlying [`GraphClientConfig`] (whole-request
    /// timeout for JSON metadata calls; per-read idle timeout for streaming transfers).
    #[must_use]
    pub const fn with_request_timeout(mut self, request_timeout: std::time::Duration) -> Self {
        self.graph.request_timeout = request_timeout;
        self
    }

    /// Overrides the maximum retry attempts on the underlying [`GraphClientConfig`] (`0` executes a
    /// single attempt with zero retries; default: `5`) without modifying timeouts, backoff delays,
    /// concurrency, or other fields.
    #[must_use]
    pub const fn with_max_retries(mut self, max_retries: u32) -> Self {
        self.graph.max_retries = max_retries;
        self
    }

    /// Configures the initial chunk size in bytes for resumable uploads (must be a positive
    /// multiple of `320 KiB`, up to `60 MiB`).
    #[must_use]
    pub fn with_upload_chunk_size(mut self, chunk_size: usize) -> Self {
        self.upload_chunk_size = chunk_size;
        self
    }
}

/// Microsoft OneDrive storage endpoint backed by Microsoft Graph v1.0.
///
/// # DAG Contract
/// `sumsync-onedrive` depends ONLY on `sumsync-model` and `sumsync-storage` and NEVER
/// depends on `sumsync-state`.
pub struct OneDriveEndpoint {
    id: String,
    drive_id: Option<String>,
    root_path: Option<RelPath>,
    capabilities: EndpointCapabilities,
    upload_chunk_size: usize,
    client: GraphClient,
    folder_cache: FolderIdCache,
}

impl fmt::Debug for OneDriveEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OneDriveEndpoint")
            .field("id", &self.id)
            .field("drive_id", &self.drive_id)
            .field("root_path", &self.root_path)
            .field("root_prefix_len", &self.capabilities.root_prefix_len)
            .field("upload_chunk_size", &self.upload_chunk_size)
            .field("client", &self.client)
            .finish_non_exhaustive()
    }
}

impl OneDriveEndpoint {
    /// Creates a new [`OneDriveEndpoint`] using the default production sleeper.
    pub fn new(
        config: OneDriveEndpointConfig,
        token_provider: Arc<dyn AccessTokenProvider>,
    ) -> Result<Self, StorageError> {
        let client = GraphClient::new(config.graph.clone(), token_provider)?;
        Self::from_client(config, client)
    }

    /// Creates a new [`OneDriveEndpoint`] with an injected [`Sleeper`] for deterministic testing.
    pub fn with_sleeper(
        config: OneDriveEndpointConfig,
        token_provider: Arc<dyn AccessTokenProvider>,
        sleeper: Arc<dyn Sleeper>,
    ) -> Result<Self, StorageError> {
        let client = GraphClient::with_sleeper(config.graph.clone(), token_provider, sleeper)?;
        Self::from_client(config, client)
    }

    fn from_client(
        config: OneDriveEndpointConfig,
        client: GraphClient,
    ) -> Result<Self, StorageError> {
        if config.id.trim().is_empty() {
            return Err(StorageError::Permanent(
                "OneDriveEndpointConfig::id must not be empty".to_owned(),
            ));
        }

        let _ = validate_upload_chunk_size(config.upload_chunk_size)?;

        let root_prefix_len = if let Some(root_path) = &config.root_path {
            validate_onedrive_path(root_path, EntryKind::Directory, 0)?;
            utf16_len(root_path.as_str())
        } else {
            0
        };

        let capabilities = onedrive_personal_capabilities(root_prefix_len);

        Ok(Self {
            id: config.id,
            drive_id: config.drive_id,
            root_path: config.root_path,
            capabilities,
            upload_chunk_size: config.upload_chunk_size,
            client,
            folder_cache: FolderIdCache::new(),
        })
    }

    /// Returns a reference to the underlying [`GraphClient`].
    pub fn client(&self) -> &GraphClient {
        &self.client
    }

    /// Attaches a cooperative [`tokio_util::sync::CancellationToken`] so retry/throttle backoffs,
    /// concurrency waits, in-flight HTTP calls, and multi-chunk transfers stop promptly while
    /// preserving checkpointed upload sessions (**I4d**).
    #[must_use]
    pub fn with_cancel_token(mut self, cancel: tokio_util::sync::CancellationToken) -> Self {
        self.client = self.client.with_cancel_token(cancel);
        self
    }

    /// Returns the configured drive ID, if an explicit drive was specified.
    pub fn drive_id(&self) -> Option<&str> {
        self.drive_id.as_deref()
    }

    /// Returns the configured subfolder root path, if syncing a subfolder rather than drive root.
    pub fn root_path(&self) -> Option<&RelPath> {
        self.root_path.as_ref()
    }

    /// Builds the Graph drive prefix (`/me/drive` or `/drives/{drive_id}`).
    pub(crate) fn drive_prefix(&self) -> String {
        match &self.drive_id {
            Some(drive_id) => format!("/drives/{}", percent_encode_segment(drive_id)),
            None => "/me/drive".to_owned(),
        }
    }

    /// Updates `fileSystemInfo.lastModifiedDateTime` via `PATCH /items/{id}` with
    /// `If-Match: <eTag>`, returning the updated [`FileEntry`] with its refreshed `eTag`.
    pub async fn patch_mtime_if_match(
        &self,
        item_id: &str,
        path: &RelPath,
        mtime_ms: i64,
        etag: &str,
    ) -> Result<FileEntry, StorageError> {
        let drive_prefix = self.drive_prefix();
        mutations::patch_mtime_if_match(&self.client, &drive_prefix, item_id, path, mtime_ms, etag)
            .await
    }

    /// Creates a Microsoft Graph resumable upload session (`POST .../createUploadSession`) with
    /// verified `If-Match` / `conflictBehavior: "fail"` precondition plumbing (consumed by
    /// milestone 6e chunked uploads).
    pub async fn create_upload_session(
        &self,
        path: &RelPath,
        total_size: u64,
        mtime_ms: i64,
        expected_target: &ExpectedEntryState,
    ) -> Result<UploadSession, StorageError> {
        let drive_prefix = self.drive_prefix();
        mutations::create_upload_session(
            &self.client,
            &drive_prefix,
            self.root_path.as_ref(),
            self.capabilities.root_prefix_len,
            path,
            total_size,
            mtime_ms,
            expected_target,
        )
        .await
    }

    /// Queries an active resumable upload session via pre-authenticated `GET <uploadUrl>`,
    /// returning `Ok(None)` when the session has expired (`404`/`410`) or completed.
    pub async fn query_upload_session(
        &self,
        upload_url: &SecretString,
    ) -> Result<Option<UploadSession>, StorageError> {
        upload::query_upload_session(&self.client, upload_url, None).await
    }

    /// Cancels an active resumable upload session via pre-authenticated `DELETE <uploadUrl>`.
    ///
    /// Idempotent on `404 Not Found` and `410 Gone`.
    pub async fn cancel_upload_session(
        &self,
        upload_url: &SecretString,
    ) -> Result<(), StorageError> {
        upload::cancel_upload_session(&self.client, upload_url, None).await
    }

    /// Resolves metadata for `path`, falling back to [`StorageEndpoint::stat`] whenever `cached`
    /// is a file whose optional `cTag` was omitted (e.g. OneDrive for Business `/delta` feeds).
    ///
    /// Missing `cTag` is NEVER treated as unchanged (`docs/specs/onedrive.md` §5.2).
    pub async fn resolve_entry_with_ctag(
        &self,
        path: &RelPath,
        cached: Option<&FileEntry>,
    ) -> Result<Option<FileEntry>, StorageError> {
        if let Some(entry) = cached
            && (entry.kind == EntryKind::Directory
                || entry.ctag.as_deref().is_some_and(|ct| !ct.is_empty()))
        {
            return Ok(Some(entry.clone()));
        }
        self.stat(path).await
    }

    fn unsupported(&self, op: &str) -> StorageError {
        StorageError::Unsupported {
            endpoint: self.id.clone(),
            op: op.to_owned(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct ProbeDriveItem {
    #[serde(default)]
    id: String,
    #[serde(default)]
    folder: Option<serde_json::Value>,
    #[serde(default)]
    deleted: Option<serde_json::Value>,
    #[serde(rename = "parentReference", default)]
    parent_reference: Option<ProbeParentReference>,
}

#[derive(Debug, Deserialize)]
struct ProbeParentReference {
    #[serde(rename = "driveId", default)]
    drive_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ProbeDriveResponse {
    #[serde(default)]
    id: String,
}

#[async_trait]
impl StorageEndpoint for OneDriveEndpoint {
    fn id(&self) -> &str {
        &self.id
    }

    fn capabilities(&self) -> EndpointCapabilities {
        self.capabilities.clone()
    }

    async fn probe_root(&self) -> Result<RootInfo, StorageError> {
        let drive_prefix = self.drive_prefix();
        let target = match &self.root_path {
            Some(root_path) => {
                validate_onedrive_path(root_path, EntryKind::Directory, 0)?;
                format!(
                    "{drive_prefix}/root:/{}:?$select=id,name,folder,deleted,parentReference",
                    encode_rel_path(root_path)
                )
            }
            None => format!("{drive_prefix}/root?$select=id,name,folder,deleted,parentReference"),
        };

        let mut req = GraphRequest::get(target);
        if let Some(path) = &self.root_path {
            req = req.with_context_path(path.clone());
        }

        let resp = self.client.send_raw(req).await?;
        if resp.status == StatusCode::NOT_FOUND {
            let desc = self
                .root_path
                .as_ref()
                .map_or_else(|| "drive root".to_owned(), ToString::to_string);
            return Err(StorageError::RootUnavailable(format!(
                "OneDrive root '{desc}' not found (HTTP 404)"
            )));
        }

        let resp = resp.into_result(self.root_path.as_ref())?;
        let item: ProbeDriveItem = resp.json()?;

        if item.id.trim().is_empty() {
            return Err(StorageError::RootUnavailable(
                "OneDrive root probe returned an empty item id".to_owned(),
            ));
        }
        if item.deleted.is_some() {
            return Err(StorageError::RootUnavailable(
                "OneDrive root item is marked deleted".to_owned(),
            ));
        }
        if item.folder.is_none() {
            return Err(StorageError::RootUnavailable(
                "OneDrive root target is not a folder".to_owned(),
            ));
        }

        let resolved_drive_id = if let Some(drive_id) = item
            .parent_reference
            .and_then(|p| p.drive_id)
            .filter(|id| !id.trim().is_empty())
            .or_else(|| self.drive_id.clone())
        {
            drive_id
        } else {
            let drive_resp = self
                .client
                .send_raw(GraphRequest::get(format!("{drive_prefix}?$select=id")))
                .await?;
            if drive_resp.status == StatusCode::NOT_FOUND {
                return Err(StorageError::RootUnavailable(
                    "OneDrive drive not found (HTTP 404)".to_owned(),
                ));
            }
            let drive: ProbeDriveResponse = drive_resp.into_result(None)?.json()?;
            if drive.id.trim().is_empty() {
                return Err(StorageError::RootUnavailable(
                    "OneDrive drive probe returned an empty drive id".to_owned(),
                ));
            }
            drive.id
        };

        self.folder_cache.set_root_item_id(item.id.clone());

        Ok(RootInfo {
            fingerprint: format!("onedrive:{resolved_drive_id}:{}", item.id),
            root_id: Some(item.id),
        })
    }

    async fn scan(&self, cursor: Option<&str>) -> Result<ScanResult, StorageError> {
        self.scan_with_options(cursor, &ScanOptions::default())
            .await
    }

    async fn scan_with_options(
        &self,
        cursor: Option<&str>,
        options: &ScanOptions,
    ) -> Result<ScanResult, StorageError> {
        let drive_prefix = self.drive_prefix();
        let batch = scan_delta(&self.client, &drive_prefix, cursor, options).await?;
        self.folder_cache.apply_delta_batch(&batch);
        Ok(ScanResult::Delta(batch))
    }

    async fn enumerate_subtree_by_id(&self, item_id: &str) -> Result<Vec<DeltaItem>, StorageError> {
        let drive_prefix = self.drive_prefix();
        enumerate_subtree(&self.client, &drive_prefix, item_id).await
    }

    async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
        let drive_prefix = self.drive_prefix();
        stat_path(&self.client, &drive_prefix, self.root_path.as_ref(), path).await
    }

    async fn list_dir(&self, path: &RelPath) -> Result<Option<Vec<FileEntry>>, StorageError> {
        let drive_prefix = self.drive_prefix();
        list_dir_entries(&self.client, &drive_prefix, self.root_path.as_ref(), path).await
    }

    async fn list_root_dir(&self) -> Result<Vec<FileEntry>, StorageError> {
        let drive_prefix = self.drive_prefix();
        list_root_dir_entries(&self.client, &drive_prefix, self.root_path.as_ref()).await
    }

    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError> {
        let drive_prefix = self.drive_prefix();
        mutations::read_stream(
            &self.client,
            &drive_prefix,
            self.root_path.as_ref(),
            path,
            offset,
        )
        .await
    }

    async fn write_stream(
        &self,
        _op_id: &str,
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
        let drive_prefix = self.drive_prefix();
        if total_size == 0 {
            return mutations::write_empty_file(
                &self.client,
                &drive_prefix,
                self.root_path.as_ref(),
                self.capabilities.root_prefix_len,
                path,
                mtime_ms,
                stream,
                expected_target,
                before_commit,
            )
            .await;
        }
        upload::write_chunked_file(
            &self.client,
            &drive_prefix,
            self.root_path.as_ref(),
            self.capabilities.root_prefix_len,
            self.upload_chunk_size,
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
        let _ = self.create_dir_all_with_entry(path).await?;
        Ok(())
    }

    async fn create_dir_all_with_entry(&self, path: &RelPath) -> Result<FileEntry, StorageError> {
        let drive_prefix = self.drive_prefix();
        mutations::create_dir_all_with_entry(
            &self.client,
            &drive_prefix,
            self.root_path.as_ref(),
            self.capabilities.root_prefix_len,
            &self.folder_cache,
            path,
        )
        .await
    }

    async fn create_symlink(
        &self,
        _path: &RelPath,
        _target: &str,
        _expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        Err(self.unsupported("create_symlink"))
    }

    async fn move_entry_if_unchanged(
        &self,
        from: &RelPath,
        to: &RelPath,
        expected_source: &ExpectedEntryState,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        let drive_prefix = self.drive_prefix();
        mutations::move_entry(
            &self.client,
            &self.id,
            &drive_prefix,
            self.root_path.as_ref(),
            &self.capabilities,
            &self.folder_cache,
            from,
            to,
            expected_source,
            expected_target,
        )
        .await
    }

    async fn delete_entry_if_unchanged(
        &self,
        path: &RelPath,
        expected: &ExpectedEntryState,
    ) -> Result<(), StorageError> {
        let drive_prefix = self.drive_prefix();
        mutations::delete_entry(
            &self.client,
            &drive_prefix,
            self.root_path.as_ref(),
            &self.folder_cache,
            path,
            expected,
        )
        .await
    }

    async fn cleanup_temp_files(&self, _op_id_filter: Option<&str>) -> Result<usize, StorageError> {
        Err(self.unsupported("cleanup_temp_files"))
    }

    async fn cleanup_temp_file(
        &self,
        _target_path: &RelPath,
        _op_id: &str,
    ) -> Result<bool, StorageError> {
        // OneDrive uses Graph upload sessions and never stages `.sumsync.tmp.*` data files.
        Ok(false)
    }

    async fn compute_hash(
        &self,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        let drive_prefix = self.drive_prefix();
        mutations::compute_hash(
            &self.client,
            &self.id,
            &drive_prefix,
            self.root_path.as_ref(),
            path,
            alg,
        )
        .await
    }

    async fn compute_temp_hash(
        &self,
        _op_id: &str,
        _path: &RelPath,
        _alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        Err(self.unsupported("compute_temp_hash"))
    }
}

/// Percent-encodes a single URI path segment per RFC 3986 unreserved characters
/// (`ALPHA / DIGIT / "-" / "." / "_" / "~"`).
pub(crate) fn percent_encode_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Percent-encodes each segment of a [`RelPath`] while preserving `/` separators.
pub(crate) fn encode_rel_path(path: &RelPath) -> String {
    path.segments()
        .map(percent_encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}
