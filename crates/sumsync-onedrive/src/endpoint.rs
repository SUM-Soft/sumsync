//! `OneDriveEndpoint` implementing [`StorageEndpoint`] (`docs/specs/onedrive.md` §5.2).
//!
//! Implements [`StorageEndpoint::id`], [`StorageEndpoint::capabilities`],
//! [`StorageEndpoint::probe_root`], DAG-clean [`StorageEndpoint::scan`] (`/delta`),
//! [`StorageEndpoint::enumerate_subtree_by_id`], and [`StorageEndpoint::stat`].
//! Remaining transfer/mutation operations are stubbed with [`StorageError::Unsupported`] for
//! milestones 6d–6e.

use std::fmt;
use std::fmt::Write as _;
use std::sync::Arc;

use async_trait::async_trait;
use reqwest::StatusCode;
use serde::Deserialize;
use sumsync_model::{
    ContentHash, DeltaItem, EndpointCapabilities, EntryKind, ExpectedEntryState, FileEntry,
    HashAlgorithm, RelPath, RootInfo, VerifyPolicy,
};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, PreCommitHook, ResumeContext, ScanResult, StorageEndpoint,
    StorageError, WriteReceipt,
};

use crate::delta::{enumerate_subtree, scan_delta, stat_path};
use crate::http::{AccessTokenProvider, GraphClient, GraphClientConfig, GraphRequest};
use crate::retry::Sleeper;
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
}

impl OneDriveEndpointConfig {
    /// Creates a Personal OneDrive configuration syncing the drive root (`/me/drive/root`).
    pub fn personal_root(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            drive_id: None,
            root_path: None,
            graph: GraphClientConfig::default(),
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
    client: GraphClient,
}

impl fmt::Debug for OneDriveEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OneDriveEndpoint")
            .field("id", &self.id)
            .field("drive_id", &self.drive_id)
            .field("root_path", &self.root_path)
            .field("root_prefix_len", &self.capabilities.root_prefix_len)
            .field("client", &self.client)
            .finish()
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
            client,
        })
    }

    /// Returns a reference to the underlying [`GraphClient`].
    pub fn client(&self) -> &GraphClient {
        &self.client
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

        Ok(RootInfo {
            fingerprint: format!("onedrive:{resolved_drive_id}:{}", item.id),
            root_id: Some(item.id),
        })
    }

    async fn scan(&self, cursor: Option<&str>) -> Result<ScanResult, StorageError> {
        let drive_prefix = self.drive_prefix();
        let batch = scan_delta(&self.client, &drive_prefix, cursor).await?;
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

    async fn read_stream(
        &self,
        _path: &RelPath,
        _offset: u64,
    ) -> Result<BoxAsyncRead, StorageError> {
        Err(self.unsupported("read_stream"))
    }

    async fn write_stream(
        &self,
        _op_id: &str,
        _path: &RelPath,
        _total_size: u64,
        _mtime_ms: i64,
        _stream: BoxAsyncRead,
        _expected_target: Option<&ExpectedEntryState>,
        _verify: VerifyPolicy,
        _resume_ctx: Option<ResumeContext>,
        _on_checkpoint: CheckpointCallback,
        _before_commit: PreCommitHook,
    ) -> Result<WriteReceipt, StorageError> {
        Err(self.unsupported("write_stream"))
    }

    async fn create_dir_all(&self, _path: &RelPath) -> Result<(), StorageError> {
        Err(self.unsupported("create_dir_all"))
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
        _from: &RelPath,
        _to: &RelPath,
        _expected_source: &ExpectedEntryState,
        _expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        Err(self.unsupported("move_entry_if_unchanged"))
    }

    async fn delete_entry_if_unchanged(
        &self,
        _path: &RelPath,
        _expected: &ExpectedEntryState,
    ) -> Result<(), StorageError> {
        Err(self.unsupported("delete_entry_if_unchanged"))
    }

    async fn cleanup_temp_files(&self, _op_id_filter: Option<&str>) -> Result<usize, StorageError> {
        Err(self.unsupported("cleanup_temp_files"))
    }

    async fn compute_hash(
        &self,
        _path: &RelPath,
        _alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        Err(self.unsupported("compute_hash"))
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
