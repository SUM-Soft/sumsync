//! In-process pure-Rust mock SMB2/3 backend for deterministic cross-platform unit and E2E tests
//! (`docs/specs/remote.md` §8.3, §8.4.4, §8.5).
//!
//! Simulates share availability, authentication, case-sensitive vs. case-insensitive lookups,
//! `FileRenameInformation(ReplaceIfExists)` atomic replace vs. rejection, transient and persistent
//! `STATUS_SHARING_VIOLATION` / `STATUS_FILE_LOCK_CONFLICT` locks, unreadable subdirectories
//! (**I10**), NFC/NFD sibling collisions, read-back corruption, and mid-stream transfer drops.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Cursor;
use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;
use smb2::types::status::NtStatus;
use sumsync_model::{ContentHash, HashAlgorithm, RelPath};
use sumsync_storage::{BoxAsyncRead, ContentHasher, SecretStore, StorageError};
use tokio::io::AsyncReadExt;

use crate::common::{RemoteProtocol, RemoteSecretField, RetryPolicy, remote_secret_key};
pub use crate::smb::client::SmbDirEntry;
use crate::smb::client::{
    STREAM_CHUNK_SIZE, SmbMeta, SmbSessionFactory, SmbSessionOps, map_nt_status,
};
use crate::smb::{SmbEndpoint, SmbEndpointConfig, validate_smb_config};

/// Behavioral knobs for [`MockSmbBackend`].
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct MockSmbConfig {
    /// Expected password (if `Some`, connection verifies the `SecretStore` value).
    pub expected_password: Option<String>,
    /// Whether the simulated share is case-sensitive (`false` = Windows/macOS SMB default).
    pub case_sensitive: bool,
    /// Whether `FileRenameInformation(ReplaceIfExists = true)` succeeds.
    pub supports_atomic_replace: bool,
    /// Whether the share itself is reachable.
    pub share_available: bool,
    /// Optional fault: reject `list_dir` with `STATUS_ACCESS_DENIED` for these share-relative paths.
    pub denied_dirs: HashSet<String>,
    /// Optional fault: corrupt bytes returned by `compute_file_hash` (tests `VerifyReadBack`).
    pub corrupt_hash_reads: bool,
    /// Optional fault: fail `write_temp_exclusive` after this many bytes.
    pub fail_after_bytes: Option<u64>,
    /// Optional fault: simulate `STATUS_SHARING_VIOLATION` on the next `N` calls targeting `path`.
    pub transient_sharing_violations: HashMap<String, usize>,
    /// Optional fault: permanently fail calls targeting `path` with `STATUS_FILE_LOCK_CONFLICT`.
    pub locked_paths: HashSet<String>,
    /// Optional fault: simulate `STATUS_NETWORK_NAME_DELETED` when listing these directories
    /// (mid-scan share disconnect).
    pub disconnect_on_list_dir: HashSet<String>,
    /// Optional fault: return `Ok(None)` when listing these directories (simulates a subdirectory
    /// that vanished mid-scan after appearing in its parent listing).
    pub vanish_on_list_dir: HashSet<String>,
    /// Extra raw directory entries injected verbatim into `list_dir` responses (keyed by
    /// share-relative directory path), bypassing separator normalization so tests can simulate
    /// malicious server-returned `..\escape` / `../escape` names.
    pub raw_dir_entries: HashMap<String, Vec<SmbDirEntry>>,
}

impl Default for MockSmbConfig {
    fn default() -> Self {
        Self {
            expected_password: None,
            case_sensitive: false,
            supports_atomic_replace: true,
            share_available: true,
            denied_dirs: HashSet::new(),
            corrupt_hash_reads: false,
            fail_after_bytes: None,
            transient_sharing_violations: HashMap::new(),
            locked_paths: HashSet::new(),
            disconnect_on_list_dir: HashSet::new(),
            vanish_on_list_dir: HashSet::new(),
            raw_dir_entries: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone)]
enum Node {
    Dir { is_link: bool },
    File { data: Vec<u8>, mtime_ms: i64 },
}

#[derive(Debug)]
struct Inner {
    config: MockSmbConfig,
    /// Raw share-relative path -> node (`""` is implicit share root directory).
    nodes: BTreeMap<String, Node>,
    /// Total number of `rename` calls observed (for assertions).
    rename_calls: usize,
    /// Total number of `stat` calls observed (for RPC-counting assertions).
    stat_calls: usize,
    /// Total number of `list_dir` calls observed (for RPC-counting assertions).
    list_dir_calls: usize,
    /// Total number of `TargetLocked` retries triggered.
    sharing_violation_hits: usize,
    /// Total number of `MockSmbFactory::connect` calls observed.
    connect_calls: usize,
    /// Remaining simulated transient TCP connect failures before succeeding.
    transient_connect_failures: usize,
    /// Remaining simulated transient disconnect errors on idempotent ops before succeeding.
    transient_disconnect_ops: usize,
    /// Current number of concurrent `list_dir` calls in flight.
    in_flight_list_dir: usize,
    /// Peak concurrent `list_dir` calls observed since last reset.
    peak_in_flight_list_dir: usize,
    /// Optional per-directory delay applied inside `list_dir` (for deterministic ordering /
    /// cancellation tests).
    list_dir_delays: HashMap<String, std::time::Duration>,
    /// Optional barrier waited on by matching directories inside `list_dir` (deterministic
    /// concurrency proof without timer flakiness).
    list_dir_barrier: Option<(HashSet<String>, Arc<tokio::sync::Barrier>)>,
}

impl Inner {
    fn normalize_lookup(&self, path: &str) -> String {
        let trimmed = path.trim_matches(['/', '\\']).replace('\\', "/");
        if self.config.case_sensitive {
            trimmed
        } else {
            trimmed.to_lowercase()
        }
    }

    fn resolve_key(&self, path: &str) -> Option<String> {
        let cleaned = path.trim_matches(['/', '\\']).replace('\\', "/");
        if cleaned.is_empty() {
            return Some(String::new());
        }
        if self.nodes.contains_key(&cleaned) {
            return Some(cleaned);
        }
        if !self.config.case_sensitive {
            let needle = cleaned.to_lowercase();
            return self
                .nodes
                .keys()
                .find(|k| self.normalize_lookup(k) == needle)
                .cloned();
        }
        None
    }

    fn check_lock(
        &mut self,
        path: &str,
        logical_path: Option<&RelPath>,
    ) -> Result<(), StorageError> {
        let norm = self.normalize_lookup(path);
        if self.config.locked_paths.contains(path) || self.config.locked_paths.contains(&norm) {
            self.sharing_violation_hits += 1;
            return Err(map_nt_status(
                NtStatus::FILE_LOCK_CONFLICT,
                format!("STATUS_FILE_LOCK_CONFLICT on '{path}'"),
                logical_path,
            ));
        }
        let matching_key = if self.config.transient_sharing_violations.contains_key(path) {
            Some(path.to_owned())
        } else if self.config.transient_sharing_violations.contains_key(&norm) {
            Some(norm)
        } else {
            None
        };
        if let Some(key) = matching_key
            && let Some(remaining) = self.config.transient_sharing_violations.get_mut(&key)
            && *remaining > 0
        {
            *remaining -= 1;
            self.sharing_violation_hits += 1;
            return Err(map_nt_status(
                NtStatus::SHARING_VIOLATION,
                format!("STATUS_SHARING_VIOLATION on '{path}'"),
                logical_path,
            ));
        }
        Ok(())
    }
}

/// Shareable handle to the in-memory mock SMB2/3 server.
#[derive(Debug, Clone)]
pub struct MockSmbBackend {
    inner: Arc<Mutex<Inner>>,
}

impl MockSmbBackend {
    /// Creates a new in-memory SMB2/3 backend with `config`.
    #[must_use]
    pub fn new(config: MockSmbConfig) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                config,
                nodes: BTreeMap::new(),
                rename_calls: 0,
                stat_calls: 0,
                list_dir_calls: 0,
                sharing_violation_hits: 0,
                connect_calls: 0,
                transient_connect_failures: 0,
                transient_disconnect_ops: 0,
                in_flight_list_dir: 0,
                peak_in_flight_list_dir: 0,
                list_dir_delays: HashMap::new(),
                list_dir_barrier: None,
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Seeds a directory at `path` (and all missing parent directories).
    pub fn seed_dir(&self, path: &str) {
        let cleaned = path.trim_matches(['/', '\\']).replace('\\', "/");
        if cleaned.is_empty() {
            return;
        }
        let mut inner = self.lock();
        let mut prefix = String::new();
        for seg in cleaned.split('/') {
            if seg.is_empty() {
                continue;
            }
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            inner
                .nodes
                .entry(prefix.clone())
                .or_insert(Node::Dir { is_link: false });
        }
    }

    /// Seeds a directory symlink/junction (`is_directory && is_link`) at `path`.
    pub fn seed_dir_link(&self, path: &str) {
        let cleaned = path.trim_matches(['/', '\\']).replace('\\', "/");
        if let Some((parent, _)) = cleaned.rsplit_once('/') {
            self.seed_dir(parent);
        }
        self.lock()
            .nodes
            .insert(cleaned, Node::Dir { is_link: true });
    }

    /// Configures a mid-scan `RootUnavailable` fault when listing `dir_path`.
    pub fn disconnect_on_list_dir(&self, dir_path: &str) {
        let cleaned = dir_path.trim_matches(['/', '\\']).replace('\\', "/");
        self.lock().config.disconnect_on_list_dir.insert(cleaned);
    }

    /// Configures `list_dir(dir_path)` to return `Ok(None)` (vanished subdirectory mid-scan).
    pub fn vanish_on_list_dir(&self, dir_path: &str) {
        let cleaned = dir_path.trim_matches(['/', '\\']).replace('\\', "/");
        self.lock().config.vanish_on_list_dir.insert(cleaned);
    }

    /// Injects a verbatim raw directory entry returned by `list_dir(dir_path)` (e.g. `..\escape`
    /// or `../escape`) without normalizing path separators.
    pub fn inject_raw_dir_entry(&self, dir_path: &str, entry: SmbDirEntry) {
        let cleaned = dir_path.trim_matches(['/', '\\']).replace('\\', "/");
        self.lock()
            .config
            .raw_dir_entries
            .entry(cleaned)
            .or_default()
            .push(entry);
    }

    /// Removes a directory (and its subtree) directly from the mock server to simulate a vanished
    /// subdirectory mid-scan.
    pub fn remove_dir_raw(&self, dir_path: &str) {
        let cleaned = dir_path.trim_matches(['/', '\\']).replace('\\', "/");
        let prefix = format!("{cleaned}/");
        self.lock()
            .nodes
            .retain(|k, _| k != &cleaned && !k.starts_with(&prefix));
    }

    /// Updates `fail_after_bytes` at runtime (for multi-phase E2E recovery tests).
    pub fn set_fail_after_bytes(&self, limit: Option<u64>) {
        self.lock().config.fail_after_bytes = limit;
    }

    /// Updates `supports_atomic_replace` at runtime.
    pub fn set_supports_atomic_replace(&self, supported: bool) {
        self.lock().config.supports_atomic_replace = supported;
    }

    /// Seeds a file at `path` with exact raw bytes and `mtime_ms` (creating parent dirs).
    pub fn seed_file(&self, path: &str, data: Vec<u8>, mtime_ms: i64) {
        let cleaned = path.trim_matches(['/', '\\']).replace('\\', "/");
        if let Some((parent, _)) = cleaned.rsplit_once('/') {
            self.seed_dir(parent);
        }
        let mut inner = self.lock();
        let key = inner.resolve_key(&cleaned).unwrap_or(cleaned);
        inner.nodes.insert(key, Node::File { data, mtime_ms });
    }

    /// Reads raw file contents directly from the mock server.
    #[must_use]
    pub fn get_file(&self, path: &str) -> Option<Vec<u8>> {
        let inner = self.lock();
        let key = inner.resolve_key(path)?;
        match inner.nodes.get(&key) {
            Some(Node::File { data, .. }) => Some(data.clone()),
            _ => None,
        }
    }

    /// Lists every raw share-relative path currently stored in the mock server.
    #[must_use]
    pub fn all_paths(&self) -> Vec<String> {
        self.lock().nodes.keys().cloned().collect()
    }

    /// Toggles share availability (simulating an unmounted/offline NAS share — **I8**).
    pub fn set_share_available(&self, available: bool) {
        self.lock().config.share_available = available;
    }

    /// Marks `path` as permanently locked (`STATUS_FILE_LOCK_CONFLICT`).
    pub fn set_locked(&self, path: &str, locked: bool) {
        let mut inner = self.lock();
        let norm = inner.normalize_lookup(path);
        if locked {
            inner.config.locked_paths.insert(norm);
        } else {
            inner.config.locked_paths.remove(&norm);
        }
    }

    /// Adds a transient `STATUS_SHARING_VIOLATION` count for `path`.
    pub fn set_transient_sharing_violations(&self, path: &str, count: usize) {
        let mut inner = self.lock();
        let norm = inner.normalize_lookup(path);
        inner
            .config
            .transient_sharing_violations
            .insert(norm, count);
    }

    /// Marks `dir_path` as unreadable (`STATUS_ACCESS_DENIED` — **I10**).
    pub fn deny_dir(&self, dir_path: &str) {
        let mut inner = self.lock();
        let cleaned = dir_path.trim_matches(['/', '\\']).replace('\\', "/");
        inner.config.denied_dirs.insert(cleaned);
    }

    /// Returns the count of `STATUS_SHARING_VIOLATION` / `STATUS_FILE_LOCK_CONFLICT` hits.
    #[must_use]
    pub fn sharing_violation_hits(&self) -> usize {
        self.lock().sharing_violation_hits
    }

    /// Returns the count of rename calls observed.
    #[must_use]
    pub fn rename_calls(&self) -> usize {
        self.lock().rename_calls
    }

    /// Returns the count of `stat` calls observed.
    #[must_use]
    pub fn stat_calls(&self) -> usize {
        self.lock().stat_calls
    }

    /// Returns the count of `list_dir` calls observed.
    #[must_use]
    pub fn list_dir_calls(&self) -> usize {
        self.lock().list_dir_calls
    }

    /// Resets the `stat`, `list_dir`, and `rename` RPC counters.
    pub fn reset_rpc_counters(&self) {
        let mut inner = self.lock();
        inner.stat_calls = 0;
        inner.list_dir_calls = 0;
        inner.rename_calls = 0;
        inner.peak_in_flight_list_dir = 0;
    }

    /// Returns the peak number of concurrent `list_dir` calls observed since last reset.
    #[must_use]
    pub fn peak_in_flight_list_dir(&self) -> usize {
        self.lock().peak_in_flight_list_dir
    }

    /// Sets an artificial async delay for `list_dir(dir_path)` (normalized share-relative path).
    pub fn set_list_dir_delay(&self, dir_path: &str, delay: std::time::Duration) {
        let cleaned = dir_path.trim_matches(['/', '\\']).replace('\\', "/");
        self.lock().list_dir_delays.insert(cleaned, delay);
    }

    /// Configures a barrier waited on by `list_dir` for every path in `dirs`, proving concurrent
    /// dispatch deterministically without relying on timer slack.
    pub fn set_list_dir_barrier<I, S>(&self, dirs: I, barrier: Arc<tokio::sync::Barrier>)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let set = dirs
            .into_iter()
            .map(|d| d.as_ref().trim_matches(['/', '\\']).replace('\\', "/"))
            .collect();
        self.lock().list_dir_barrier = Some((set, barrier));
    }

    /// Returns the count of factory `connect()` calls observed.
    #[must_use]
    pub fn connect_calls(&self) -> usize {
        self.lock().connect_calls
    }

    /// Configures the next `count` `connect()` calls to fail with `StorageError::Transient`.
    pub fn set_transient_connect_failures(&self, count: usize) {
        self.lock().transient_connect_failures = count;
    }

    /// Configures the next `count` idempotent session ops (`stat`, `list_dir`, `create_dir`,
    /// `read_stream`) to fail with `StorageError::Transient`.
    pub fn set_transient_disconnect_ops(&self, count: usize) {
        self.lock().transient_disconnect_ops = count;
    }

    /// Builds an [`SmbEndpoint`] wired to this in-memory backend (zero-delay retries by default).
    ///
    /// # Errors
    /// Returns [`StorageError::Permanent`] if `config` fails SMB config validation.
    pub fn build_endpoint(
        &self,
        id: impl Into<String>,
        config: SmbEndpointConfig,
    ) -> Result<SmbEndpoint, StorageError> {
        let base_path = validate_smb_config(&config)?;
        let password_secret_key = remote_secret_key(
            RemoteProtocol::Smb,
            RemoteSecretField::Password,
            &config.profile_name,
        )
        .map_err(|err| StorageError::Permanent(err.to_string()))?;

        let retry_policy = RetryPolicy {
            max_retries: 3,
            base_delay: std::time::Duration::ZERO,
            max_delay: std::time::Duration::ZERO,
            request_timeout: std::time::Duration::from_secs(5),
            connect_timeout: std::time::Duration::from_secs(5),
        };
        let factory: Arc<dyn SmbSessionFactory> = Arc::new(MockSmbFactory {
            backend: self.clone(),
            secret_store: Arc::clone(&config.secret_store),
            password_secret_key: password_secret_key.clone(),
        });

        Ok(SmbEndpoint::from_factory(
            id,
            config,
            base_path,
            factory,
            retry_policy,
        ))
    }
}

struct MockSmbFactory {
    backend: MockSmbBackend,
    secret_store: Arc<dyn SecretStore>,
    password_secret_key: String,
}

#[async_trait]
impl SmbSessionFactory for MockSmbFactory {
    async fn connect(&self) -> Result<Arc<dyn SmbSessionOps>, StorageError> {
        let secret = self
            .secret_store
            .get_secret(&self.password_secret_key)
            .await?;
        let (expected_pw, share_available, fail_transient) = {
            let mut inner = self.backend.lock();
            inner.connect_calls += 1;
            let fail = if inner.transient_connect_failures > 0 {
                inner.transient_connect_failures -= 1;
                true
            } else {
                false
            };
            (
                inner.config.expected_password.clone(),
                inner.config.share_available,
                fail,
            )
        };
        if fail_transient {
            return Err(StorageError::Transient(
                "simulated transient SMB TCP reset during connect".to_owned(),
            ));
        }
        if !share_available {
            return Err(map_nt_status(
                NtStatus::BAD_NETWORK_NAME,
                "STATUS_BAD_NETWORK_NAME".to_owned(),
                None,
            ));
        }
        if let Some(expected) = expected_pw {
            match secret {
                Some(pw) if secrecy::ExposeSecret::expose_secret(&pw) == expected => {}
                Some(_) => {
                    return Err(map_nt_status(
                        NtStatus::LOGON_FAILURE,
                        "STATUS_LOGON_FAILURE".to_owned(),
                        None,
                    ));
                }
                None => {
                    return Err(StorageError::PermissionDenied(
                        "SMB password missing from secret store".to_owned(),
                    ));
                }
            }
        }
        Ok(Arc::new(self.backend.clone()))
    }
}

#[async_trait]
impl SmbSessionOps for MockSmbBackend {
    async fn stat(
        &self,
        path: &str,
        _logical_path: Option<&RelPath>,
    ) -> Result<Option<SmbMeta>, StorageError> {
        let mut inner = self.lock();
        inner.stat_calls += 1;
        if !inner.config.share_available {
            return Err(StorageError::RootUnavailable(
                "share unavailable".to_owned(),
            ));
        }
        if inner.transient_disconnect_ops > 0 {
            inner.transient_disconnect_ops -= 1;
            return Err(StorageError::Transient(
                "simulated transient SMB disconnect during stat".to_owned(),
            ));
        }
        let cleaned = path.trim_matches(['/', '\\']).replace('\\', "/");
        if cleaned.is_empty() {
            return Ok(Some(SmbMeta {
                is_directory: true,
                is_link: false,
                size: 0,
                mtime_ms: 0,
            }));
        }
        let Some(key) = inner.resolve_key(&cleaned) else {
            return Ok(None);
        };
        Ok(inner.nodes.get(&key).map(|node| match node {
            Node::Dir { is_link } => SmbMeta {
                is_directory: true,
                is_link: *is_link,
                size: 0,
                mtime_ms: 0,
            },
            Node::File { data, mtime_ms } => SmbMeta {
                is_directory: false,
                is_link: false,
                size: data.len() as u64,
                mtime_ms: *mtime_ms,
            },
        }))
    }

    #[allow(clippy::too_many_lines)]
    async fn list_dir(&self, dir_path: &str) -> Result<Option<Vec<SmbDirEntry>>, StorageError> {
        struct InFlightGuard {
            inner: Arc<Mutex<Inner>>,
        }
        impl Drop for InFlightGuard {
            fn drop(&mut self) {
                let mut inner = self
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                inner.in_flight_list_dir = inner.in_flight_list_dir.saturating_sub(1);
            }
        }

        let cleaned = dir_path.trim_matches(['/', '\\']).replace('\\', "/");
        let (delay, barrier) = {
            let mut inner = self.lock();
            inner.list_dir_calls += 1;
            inner.in_flight_list_dir += 1;
            if inner.in_flight_list_dir > inner.peak_in_flight_list_dir {
                inner.peak_in_flight_list_dir = inner.in_flight_list_dir;
            }
            let delay = inner.list_dir_delays.get(&cleaned).copied();
            let barrier = inner.list_dir_barrier.as_ref().and_then(|(dirs, b)| {
                if dirs.contains(&cleaned) {
                    Some(Arc::clone(b))
                } else {
                    None
                }
            });
            (delay, barrier)
        };
        let _in_flight = InFlightGuard {
            inner: Arc::clone(&self.inner),
        };

        if let Some(b) = barrier {
            b.wait().await;
        }
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }

        let mut inner = self.lock();
        if !inner.config.share_available {
            return Err(StorageError::RootUnavailable(
                "share unavailable".to_owned(),
            ));
        }
        if inner.transient_disconnect_ops > 0 {
            inner.transient_disconnect_ops -= 1;
            return Err(StorageError::Transient(
                "simulated transient SMB disconnect during list_dir".to_owned(),
            ));
        }
        if inner.config.disconnect_on_list_dir.contains(&cleaned) {
            return Err(StorageError::RootUnavailable(format!(
                "STATUS_NETWORK_NAME_DELETED listing '{cleaned}'"
            )));
        }
        if inner.config.vanish_on_list_dir.contains(&cleaned) {
            return Ok(None);
        }
        if inner.config.denied_dirs.contains(&cleaned) {
            return Err(StorageError::PermissionDenied(format!(
                "STATUS_ACCESS_DENIED listing '{cleaned}'"
            )));
        }
        if !cleaned.is_empty() {
            let Some(key) = inner.resolve_key(&cleaned) else {
                return Ok(None);
            };
            if !matches!(inner.nodes.get(&key), Some(Node::Dir { .. })) {
                return Err(StorageError::RootUnavailable(format!(
                    "'{cleaned}' is not a directory"
                )));
            }
        }
        let resolved_dir = inner.resolve_key(&cleaned).unwrap_or(cleaned);
        let prefix = if resolved_dir.is_empty() {
            String::new()
        } else {
            format!("{resolved_dir}/")
        };

        let mut out = Vec::new();
        for (key, node) in &inner.nodes {
            let rest = if prefix.is_empty() {
                key.as_str()
            } else if let Some(rest) = key.strip_prefix(&prefix) {
                rest
            } else {
                continue;
            };
            if rest.is_empty() || rest.contains('/') {
                continue;
            }
            out.push(match node {
                Node::Dir { is_link } => SmbDirEntry {
                    name: rest.to_owned(),
                    is_directory: true,
                    is_link: *is_link,
                    size: 0,
                    mtime_ms: 0,
                },
                Node::File { data, mtime_ms } => SmbDirEntry {
                    name: rest.to_owned(),
                    is_directory: false,
                    is_link: false,
                    size: data.len() as u64,
                    mtime_ms: *mtime_ms,
                },
            });
        }
        if let Some(extra) = inner.config.raw_dir_entries.get(&resolved_dir) {
            out.extend(extra.iter().cloned());
        }
        Ok(Some(out))
    }

    async fn read_stream(
        &self,
        path: &str,
        offset: u64,
        logical_path: &RelPath,
    ) -> Result<BoxAsyncRead, StorageError> {
        let mut inner = self.lock();
        if !inner.config.share_available {
            return Err(StorageError::RootUnavailable(
                "share unavailable".to_owned(),
            ));
        }
        inner.check_lock(path, Some(logical_path))?;
        let Some(key) = inner.resolve_key(path) else {
            return Err(StorageError::Permanent(format!("file not found: '{path}'")));
        };
        let Some(Node::File { data, .. }) = inner.nodes.get(&key) else {
            return Err(StorageError::Permanent(format!(
                "'{path}' is not a regular file"
            )));
        };
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        if start > data.len() {
            return Err(StorageError::Permanent(format!(
                "read offset {offset} exceeds file length {}",
                data.len()
            )));
        }
        Ok(Box::pin(Cursor::new(data[start..].to_vec())) as BoxAsyncRead)
    }

    async fn read_bounded(&self, path: &str, max_bytes: u64) -> Result<Vec<u8>, StorageError> {
        let inner = self.lock();
        if !inner.config.share_available {
            return Err(StorageError::RootUnavailable(
                "share unavailable".to_owned(),
            ));
        }
        let Some(key) = inner.resolve_key(path) else {
            return Err(StorageError::Permanent(format!("file not found: '{path}'")));
        };
        match inner.nodes.get(&key) {
            Some(Node::File { data, .. }) => {
                if data.len() as u64 > max_bytes {
                    return Err(StorageError::Permanent(format!(
                        "probe file '{path}' exceeds the {max_bytes}-byte budget"
                    )));
                }
                Ok(data.clone())
            }
            Some(Node::Dir { .. }) => Err(StorageError::PermissionDenied(format!(
                "refusing to read non-regular or symlink probe path '{path}'"
            ))),
            None => Err(StorageError::Permanent(format!("file not found: '{path}'"))),
        }
    }

    async fn write_direct(&self, path: &str, data: &[u8]) -> Result<(), StorageError> {
        let mut inner = self.lock();
        if !inner.config.share_available {
            return Err(StorageError::RootUnavailable(
                "share unavailable".to_owned(),
            ));
        }
        let cleaned = path.trim_matches(['/', '\\']).replace('\\', "/");
        if inner.config.denied_dirs.contains("") {
            return Err(StorageError::PermissionDenied("read-only root".to_owned()));
        }
        if let Some(existing_key) = inner.resolve_key(&cleaned) {
            return match inner.nodes.get(&existing_key) {
                Some(Node::Dir { is_link: true }) => Err(StorageError::PermissionDenied(format!(
                    "refusing to write through reparse-point probe path '{path}'"
                ))),
                _ => Err(StorageError::PreconditionFailed {
                    path: RelPath::new(cleaned.rsplit('/').next().unwrap_or(&cleaned))
                        .unwrap_or_else(|_| RelPath::new("probe").expect("static RelPath")),
                    reason: format!("probe file '{path}' already exists (exclusive create)"),
                }),
            };
        }
        inner.nodes.insert(
            cleaned,
            Node::File {
                data: data.to_vec(),
                mtime_ms: 0,
            },
        );
        Ok(())
    }

    async fn write_temp_exclusive(
        &self,
        temp_path: &str,
        total_size: u64,
        mtime_ms: i64,
        mut stream: BoxAsyncRead,
        streaming_alg: Option<HashAlgorithm>,
        logical_path: &RelPath,
    ) -> Result<(u64, Option<ContentHash>), StorageError> {
        let cleaned = temp_path.trim_matches(['/', '\\']).replace('\\', "/");
        let fail_after = {
            let inner = self.lock();
            if !inner.config.share_available {
                return Err(StorageError::RootUnavailable(
                    "share unavailable".to_owned(),
                ));
            }
            if inner.resolve_key(&cleaned).is_some() {
                return Err(StorageError::PreconditionFailed {
                    path: logical_path.clone(),
                    reason: format!("temp file '{temp_path}' already exists"),
                });
            }
            inner.config.fail_after_bytes
        };

        let mut hasher = streaming_alg.map(ContentHasher::new);
        let mut buf = Vec::new();
        let mut chunk = vec![0u8; STREAM_CHUNK_SIZE];
        loop {
            let n = stream.read(&mut chunk).await.map_err(|err| {
                StorageError::Transient(format!("source read error for '{logical_path}': {err}"))
            })?;
            if n == 0 {
                break;
            }
            if let Some(limit) = fail_after
                && buf.len() as u64 + n as u64 > limit
            {
                return Err(StorageError::Transient(format!(
                    "injected mid-stream drop after {limit} bytes"
                )));
            }
            if buf.len() as u64 + n as u64 > total_size {
                return Err(StorageError::VerificationMismatch {
                    path: logical_path.clone(),
                    expected: format!("{total_size} bytes"),
                    actual: format!("at least {} bytes", buf.len() + n),
                });
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(ref mut h) = hasher {
                h.update(&chunk[..n]);
            }
        }
        if buf.len() as u64 != total_size {
            return Err(StorageError::VerificationMismatch {
                path: logical_path.clone(),
                expected: format!("{total_size} bytes"),
                actual: format!("{} bytes", buf.len()),
            });
        }

        let mut inner = self.lock();
        let rounded_mtime_ms = mtime_ms.div_euclid(1_000) * 1_000;
        let bytes_written = buf.len() as u64;
        inner.nodes.insert(
            cleaned,
            Node::File {
                data: buf,
                mtime_ms: rounded_mtime_ms,
            },
        );
        Ok((bytes_written, hasher.map(ContentHasher::finalize)))
    }

    async fn create_dir(&self, path: &str) -> Result<(), StorageError> {
        let mut inner = self.lock();
        if !inner.config.share_available {
            return Err(StorageError::RootUnavailable(
                "share unavailable".to_owned(),
            ));
        }
        let cleaned = path.trim_matches(['/', '\\']).replace('\\', "/");
        if inner.resolve_key(&cleaned).is_some() {
            return Err(map_nt_status(
                NtStatus::OBJECT_NAME_COLLISION,
                "STATUS_OBJECT_NAME_COLLISION".to_owned(),
                None,
            ));
        }
        inner.nodes.insert(cleaned, Node::Dir { is_link: false });
        Ok(())
    }

    async fn rename(
        &self,
        from: &str,
        to: &str,
        replace_if_exists: bool,
        logical_path: Option<&RelPath>,
    ) -> Result<(), StorageError> {
        let mut inner = self.lock();
        inner.rename_calls += 1;
        if !inner.config.share_available {
            return Err(StorageError::RootUnavailable(
                "share unavailable".to_owned(),
            ));
        }
        inner.check_lock(from, logical_path)?;
        inner.check_lock(to, logical_path)?;

        let from_clean = from.trim_matches(['/', '\\']).replace('\\', "/");
        let to_clean = to.trim_matches(['/', '\\']).replace('\\', "/");

        let Some(from_key) = inner.resolve_key(&from_clean) else {
            return Err(StorageError::Permanent(format!(
                "rename source '{from_clean}' not found"
            )));
        };

        let existing_to_key = inner.resolve_key(&to_clean);
        let is_same_entry = existing_to_key.as_deref() == Some(from_key.as_str());

        if let Some(ref to_key) = existing_to_key
            && !is_same_entry
        {
            if !replace_if_exists {
                return Err(map_nt_status(
                    NtStatus::OBJECT_NAME_COLLISION,
                    format!("STATUS_OBJECT_NAME_COLLISION renaming to '{to_clean}'"),
                    logical_path,
                ));
            }
            if !inner.config.supports_atomic_replace {
                return Err(map_nt_status(
                    NtStatus::OBJECT_NAME_COLLISION,
                    format!("server rejected ReplaceIfExists renaming to '{to_clean}'"),
                    logical_path,
                ));
            }
            if matches!(inner.nodes.get(to_key), Some(Node::Dir { .. })) {
                return Err(map_nt_status(
                    NtStatus::OBJECT_NAME_COLLISION,
                    "cannot replace directory".to_owned(),
                    logical_path,
                ));
            }
            inner.nodes.remove(to_key);
        }

        let Some(node) = inner.nodes.remove(&from_key) else {
            return Err(StorageError::Permanent(format!(
                "rename source '{from_clean}' vanished"
            )));
        };
        let is_dir = matches!(node, Node::Dir { .. });
        inner.nodes.insert(to_clean.clone(), node);

        if is_dir {
            let old_prefix = format!("{from_key}/");
            let children: Vec<(String, Node)> = inner
                .nodes
                .keys()
                .filter(|k| k.starts_with(&old_prefix))
                .cloned()
                .collect::<Vec<_>>()
                .into_iter()
                .filter_map(|k| inner.nodes.remove(&k).map(|n| (k, n)))
                .collect();
            for (old_key, child) in children {
                let suffix = &old_key[old_prefix.len()..];
                inner.nodes.insert(format!("{to_clean}/{suffix}"), child);
            }
        }
        Ok(())
    }

    async fn delete_file(
        &self,
        path: &str,
        logical_path: Option<&RelPath>,
    ) -> Result<(), StorageError> {
        let mut inner = self.lock();
        if !inner.config.share_available {
            return Err(StorageError::RootUnavailable(
                "share unavailable".to_owned(),
            ));
        }
        inner.check_lock(path, logical_path)?;
        let Some(key) = inner.resolve_key(path) else {
            return Err(StorageError::Permanent(format!("file not found: '{path}'")));
        };
        if matches!(inner.nodes.get(&key), Some(Node::Dir { is_link: true })) {
            return Err(StorageError::PermissionDenied(format!(
                "refusing to delete symlink/reparse point '{path}'"
            )));
        }
        if matches!(inner.nodes.get(&key), Some(Node::Dir { .. })) {
            return Err(StorageError::Permanent(format!("'{path}' is a directory")));
        }
        inner.nodes.remove(&key);
        Ok(())
    }

    async fn delete_dir(
        &self,
        path: &str,
        logical_path: Option<&RelPath>,
    ) -> Result<(), StorageError> {
        let mut inner = self.lock();
        if !inner.config.share_available {
            return Err(StorageError::RootUnavailable(
                "share unavailable".to_owned(),
            ));
        }
        inner.check_lock(path, logical_path)?;
        let Some(key) = inner.resolve_key(path) else {
            return Err(StorageError::Permanent(format!(
                "directory not found: '{path}'"
            )));
        };
        if !matches!(inner.nodes.get(&key), Some(Node::Dir { .. })) {
            return Err(StorageError::Permanent(format!(
                "'{path}' is not a directory"
            )));
        }
        let prefix = format!("{key}/");
        if inner.nodes.keys().any(|k| k.starts_with(&prefix)) {
            return Err(map_nt_status(
                NtStatus::DIRECTORY_NOT_EMPTY,
                format!("STATUS_DIRECTORY_NOT_EMPTY on '{path}'"),
                logical_path,
            ));
        }
        inner.nodes.remove(&key);
        Ok(())
    }

    async fn compute_file_hash(
        &self,
        path: &str,
        alg: HashAlgorithm,
        logical_path: &RelPath,
    ) -> Result<ContentHash, StorageError> {
        let inner = self.lock();
        if !inner.config.share_available {
            return Err(StorageError::RootUnavailable(
                "share unavailable".to_owned(),
            ));
        }
        let Some(key) = inner.resolve_key(path) else {
            return Err(StorageError::Permanent(format!("file not found: '{path}'")));
        };
        let Some(Node::File { data, .. }) = inner.nodes.get(&key) else {
            return Err(StorageError::Permanent(format!(
                "'{path}' is not a regular file"
            )));
        };
        let mut hasher = ContentHasher::new(alg);
        if inner.config.corrupt_hash_reads {
            hasher.update(b"CORRUPTED");
        } else {
            hasher.update(data);
        }
        let _ = logical_path;
        Ok(hasher.finalize())
    }
}
