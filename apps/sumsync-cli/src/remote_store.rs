//! Non-secret remote profile registry (`<state_dir>/remotes.json`) for `sumsync remote`
//! commands (`docs/specs/remote.md` §8.2.2).
//!
//! Persists ONLY non-secret connection metadata atomically in owner-only
//! `<state_dir>/remotes.json` (`0600` on Unix; protected owner-only DACL on Windows, using
//! the same `create_new_owner_only_file_handle` + atomic rename pattern as `accounts.json`),
//! keeping `accounts.json` (OAuth accounts) 100% backward-compatible.
//!
//! **ZERO secret material** (passwords, secret access keys, key passphrases) ever appears in
//! `remotes.json`, SQLite job rows, stdout, stderr, or logs — secrets live exclusively in the
//! active `SecretStore` under versioned keys
//! (`sumsync:remote:<proto>:<field>:v1:<name>`, see `sumsync_remote::common::remote_secret_key`).

use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser};
use sumsync_remote::{
    DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_CONNECT_TIMEOUT_SECS, DEFAULT_HTTP_READ_TIMEOUT_MS,
    DEFAULT_HTTP_READ_TIMEOUT_SECS, DEFAULT_MAX_RETRIES, DEFAULT_REQUEST_TIMEOUT_MS,
    DEFAULT_REQUEST_TIMEOUT_SECS, RemoteProtocol, validate_connect_timeout_secs,
    validate_max_retries, validate_request_timeout_secs,
};
use sumsync_state::permissions::{
    check_not_symlink_or_reparse_dir, create_new_owner_only_file_handle, ensure_owner_only_dir,
    open_no_follow_regular_file_read, open_owner_only_lock_file, restrict_open_file_permissions,
};
use uuid::Uuid;

use crate::auth_store::state_dir_for_db;
use crate::commands::CliError;

/// Filename of the non-secret remote profile registry inside the state directory.
pub const REMOTES_FILENAME: &str = "remotes.json";

/// Filename of the exclusive OS lockfile serializing `remotes.json` read-modify-write sequences.
pub const REMOTES_LOCK_FILENAME: &str = "remotes.lock";

/// Default SFTP port (`docs/specs/remote.md` §8.2.2).
pub const DEFAULT_SFTP_PORT: u16 = 22;

/// Default SMB2/3 port (`docs/specs/remote.md` §8.2.2).
pub const DEFAULT_SMB_PORT: u16 = 445;

const REGISTRY_FORMAT_VERSION: u8 = 1;

/// SFTP authentication method (non-secret; the password itself lives in the `SecretStore`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SftpAuthMethod {
    /// OpenSSH/PEM private key file (path only; optional passphrase in the `SecretStore`).
    KeyFile,
    /// Local OpenSSH agent (`SSH_AUTH_SOCK`, named pipe, or Pageant).
    SshAgent,
    /// Password retrieved from the `SecretStore`.
    Password,
}

/// `known_hosts` verification policy for SFTP host keys (`docs/specs/remote.md` §8.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KnownHostsPolicy {
    /// Strict verification against the existing `known_hosts` file (default; fails closed).
    #[default]
    Strict,
    /// Trust-on-first-use: pin previously unseen host keys atomically on first connection.
    AcceptNew,
}

/// Non-secret SFTP connection metadata (`docs/specs/remote.md` §8.2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SftpRemoteConfig {
    /// Remote host name or address.
    pub host: String,
    /// SSH port (default: 22).
    pub port: u16,
    /// SSH username.
    pub username: String,
    /// Optional base path on the remote host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_path: Option<String>,
    /// Authentication method (secret material never appears here).
    pub auth_method: SftpAuthMethod,
    /// Optional OpenSSH/PEM private key path (path only, never key material).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key_path: Option<String>,
    /// Host-key verification policy (default: `strict`).
    #[serde(default)]
    pub known_hosts_policy: KnownHostsPolicy,
    /// Optional explicit `known_hosts` path (defaults to `<state_dir>/known_hosts`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_hosts_path: Option<String>,
}

/// Non-secret WebDAV connection metadata (`docs/specs/remote.md` §8.2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebDavRemoteConfig {
    /// WebDAV endpoint URL (`https://` required by default; loopback `http://` or explicit
    /// `allow_insecure_http` for LAN/CI).
    pub endpoint_url: String,
    /// Optional username (absent for anonymous/tokenless test endpoints).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Optional base path inside the endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_path: Option<String>,
    /// Allow plain `http://` (default: `false`).
    pub allow_insecure_http: bool,
}

/// Non-secret S3 connection metadata (`docs/specs/remote.md` §8.2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct S3RemoteConfig {
    /// Optional custom endpoint URL (required for MinIO/R2/B2/Garage/Hetzner; absent for AWS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_url: Option<String>,
    /// AWS region (or S3-compatible region label).
    pub region: String,
    /// Bucket name.
    pub bucket: String,
    /// Optional key prefix inside the bucket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_prefix: Option<String>,
    /// S3 access key ID (non-secret identifier; the secret access key lives in the `SecretStore`).
    pub access_key_id: String,
    /// Use path-style addressing (default: `false` for AWS / opt-in for S3-compatible).
    pub path_style: bool,
    /// Allow plain `http://` (default: `false`).
    pub allow_insecure_http: bool,
}

/// Non-secret SMB2/3 connection metadata (`docs/specs/remote.md` §8.2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmbRemoteConfig {
    /// SMB host name or address.
    pub host: String,
    /// SMB port (default: 445).
    pub port: u16,
    /// Share name.
    pub share: String,
    /// Optional domain (NT domain or workgroup).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// SMB username.
    pub username: String,
    /// Optional base path inside the share.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_path: Option<String>,
    /// Require SMB3 transport encryption (default: `false`).
    pub require_encryption: bool,
    /// Require SMB3 message signing (default: `true`).
    pub require_signing: bool,
}

/// Per-protocol non-secret connection metadata stored in `remotes.json`.
///
/// Serializes untagged (the flat per-protocol `config` object of the `docs/specs/remote.md`
/// §8.2.2 wire format); deserialization is handled by [`RemoteProfileRecord`]'s custom
/// `Deserialize` impl, which selects the variant from the declared `protocol` field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum RemoteConfig {
    /// SFTP configuration.
    Sftp(SftpRemoteConfig),
    /// WebDAV configuration.
    WebDav(WebDavRemoteConfig),
    /// S3 configuration.
    S3(S3RemoteConfig),
    /// SMB2/3 configuration.
    Smb(SmbRemoteConfig),
}

impl RemoteConfig {
    /// Returns the canonical protocol identifier matching this configuration.
    #[must_use]
    pub const fn protocol_id(&self) -> &'static str {
        match self {
            Self::Sftp(_) => "sftp",
            Self::WebDav(_) => "webdav",
            Self::S3(_) => "s3",
            Self::Smb(_) => "smb",
        }
    }
}

/// Non-secret metadata persisted for a remote profile in `<state_dir>/remotes.json`.
///
/// Contains **ZERO** secret material (no passwords, secret access keys, or key passphrases).
/// The wire format matches `docs/specs/remote.md` §8.2.2 exactly: `config` is a flat
/// per-protocol object selected by the top-level `protocol` field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteProfileRecord {
    /// Logical remote profile name (`[A-Za-z0-9._-]{1,64}`, unique across protocols).
    pub name: String,
    /// Canonical protocol identifier (`sftp`, `webdav`, `s3`, or `smb`).
    pub protocol: String,
    /// Secret store backend where this profile's secrets live (`os-keyring` or
    /// `encrypted-vault`).
    pub secret_backend: String,
    /// Unix epoch milliseconds when the profile was created.
    pub created_at_ms: i64,
    /// Optional per-profile connect/session-establishment timeout in seconds (`1..=600`).
    /// Omitted in `remotes.json` when `None` (uses the shared `30s` default) for backward
    /// compatibility with existing `remotes.json` files.
    pub connect_timeout_secs: Option<u64>,
    /// Optional per-profile request / idle-read timeout in seconds (`1..=3600`).
    /// Omitted in `remotes.json` when `None` (uses the backend default: `30s` for SFTP/SMB,
    /// `60s` for WebDAV/S3) for backward compatibility with existing `remotes.json` files.
    pub request_timeout_secs: Option<u64>,
    /// Optional per-profile maximum retry attempts (`0..=20`; `0` disables retries).
    /// Omitted in `remotes.json` when `None` (uses the shared default of `3`) for backward
    /// compatibility with existing `remotes.json` files.
    pub max_retries: Option<u32>,
    /// Per-protocol non-secret connection metadata.
    pub config: RemoteConfig,
}

/// Internal wire helper mirroring one `remotes.json` record (config kept as raw JSON so
/// [`RemoteProfileRecord`] can select the typed variant from the declared `protocol`).
#[derive(Debug, Serialize, Deserialize)]
struct RemoteRecordWire {
    name: String,
    protocol: String,
    secret_backend: String,
    created_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    connect_timeout_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    request_timeout_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_retries: Option<u32>,
    config: serde_json::Value,
}

impl Serialize for RemoteProfileRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = RemoteRecordWire {
            name: self.name.clone(),
            protocol: self.protocol.clone(),
            secret_backend: self.secret_backend.clone(),
            created_at_ms: self.created_at_ms,
            connect_timeout_secs: self.connect_timeout_secs,
            request_timeout_secs: self.request_timeout_secs,
            max_retries: self.max_retries,
            config: serde_json::to_value(&self.config).map_err(ser::Error::custom)?,
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for RemoteProfileRecord {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = RemoteRecordWire::deserialize(deserializer)?;
        if let Some(secs) = wire.connect_timeout_secs {
            validate_connect_timeout_secs(secs).map_err(|err| {
                de::Error::custom(format!(
                    "remote profile '{}' has invalid connect_timeout_secs: {err}",
                    wire.name
                ))
            })?;
        }
        if let Some(secs) = wire.request_timeout_secs {
            validate_request_timeout_secs(secs).map_err(|err| {
                de::Error::custom(format!(
                    "remote profile '{}' has invalid request_timeout_secs: {err}",
                    wire.name
                ))
            })?;
        }
        if let Some(count) = wire.max_retries {
            validate_max_retries(count).map_err(|err| {
                de::Error::custom(format!(
                    "remote profile '{}' has invalid max_retries: {err}",
                    wire.name
                ))
            })?;
        }
        let protocol = RemoteProtocol::from_protocol_str(&wire.protocol).ok_or_else(|| {
            de::Error::custom(format!(
                "remote profile '{}' declares unsupported protocol '{}'",
                wire.name, wire.protocol
            ))
        })?;
        let config = match protocol {
            RemoteProtocol::Sftp => RemoteConfig::Sftp(
                serde_json::from_value(wire.config)
                    .map_err(|err| de::Error::custom(format!("invalid sftp config: {err}")))?,
            ),
            RemoteProtocol::WebDav => RemoteConfig::WebDav(
                serde_json::from_value(wire.config)
                    .map_err(|err| de::Error::custom(format!("invalid webdav config: {err}")))?,
            ),
            RemoteProtocol::S3 => RemoteConfig::S3(
                serde_json::from_value(wire.config)
                    .map_err(|err| de::Error::custom(format!("invalid s3 config: {err}")))?,
            ),
            RemoteProtocol::Smb => RemoteConfig::Smb(
                serde_json::from_value(wire.config)
                    .map_err(|err| de::Error::custom(format!("invalid smb config: {err}")))?,
            ),
        };
        Ok(Self {
            name: wire.name,
            protocol: wire.protocol,
            secret_backend: wire.secret_backend,
            created_at_ms: wire.created_at_ms,
            connect_timeout_secs: wire.connect_timeout_secs,
            request_timeout_secs: wire.request_timeout_secs,
            max_retries: wire.max_retries,
            config,
        })
    }
}

impl RemoteProfileRecord {
    /// Returns the typed [`RemoteProtocol`] for this record, failing closed on an unknown
    /// protocol identifier.
    pub fn protocol_kind(&self) -> Result<RemoteProtocol, CliError> {
        RemoteProtocol::from_protocol_str(&self.protocol).ok_or_else(|| {
            CliError::Usage(format!(
                "remote profile '{}' declares unsupported protocol '{}' (expected sftp, webdav, s3, or smb)",
                self.name, self.protocol
            ))
        })
    }

    /// Returns the effective connect timeout in seconds for this profile (persisted
    /// `connect_timeout_secs` when set, otherwise [`DEFAULT_CONNECT_TIMEOUT_SECS`] = `30`).
    #[must_use]
    pub fn effective_connect_timeout_secs(&self) -> u64 {
        self.connect_timeout_secs
            .unwrap_or(DEFAULT_CONNECT_TIMEOUT_SECS)
    }

    /// Resolves the effective connect timeout [`Duration`] with precedence:
    /// CLI `--connect-timeout` override > profile `connect_timeout_secs` > `30s` default
    /// ([`DEFAULT_CONNECT_TIMEOUT_MS`]).
    ///
    /// Fails closed if either the CLI override or the profile value is outside `1..=600` seconds.
    pub fn effective_connect_timeout(
        &self,
        cli_override_secs: Option<u64>,
    ) -> Result<Duration, CliError> {
        if let Some(secs) = cli_override_secs {
            return validate_connect_timeout_secs(secs).map_err(CliError::RemoteConfig);
        }
        if let Some(secs) = self.connect_timeout_secs {
            return validate_connect_timeout_secs(secs).map_err(CliError::RemoteConfig);
        }
        Ok(Duration::from_millis(DEFAULT_CONNECT_TIMEOUT_MS))
    }

    /// Returns the backend's default per-request / idle-read timeout in seconds
    /// (`30s` for SFTP/SMB RPCs, `60s` for WebDAV/S3 HTTP idle reads).
    #[must_use]
    pub const fn default_request_timeout_secs(&self) -> u64 {
        match self.config {
            RemoteConfig::Sftp(_) | RemoteConfig::Smb(_) => DEFAULT_REQUEST_TIMEOUT_SECS,
            RemoteConfig::WebDav(_) | RemoteConfig::S3(_) => DEFAULT_HTTP_READ_TIMEOUT_SECS,
        }
    }

    /// Returns the effective per-request / idle-read timeout in seconds for this profile
    /// (persisted `request_timeout_secs` when set, otherwise the backend's default).
    #[must_use]
    pub fn effective_request_timeout_secs(&self) -> u64 {
        self.request_timeout_secs
            .unwrap_or_else(|| self.default_request_timeout_secs())
    }

    /// Resolves the effective per-request / idle-read timeout [`Duration`] with precedence:
    /// CLI `--request-timeout` override > profile `request_timeout_secs` > backend default
    /// (`30s` for SFTP/SMB, `60s` for WebDAV/S3).
    ///
    /// Fails closed if either the CLI override or the profile value is outside `1..=3600` seconds.
    pub fn effective_request_timeout(
        &self,
        cli_override_secs: Option<u64>,
    ) -> Result<Duration, CliError> {
        if let Some(secs) = cli_override_secs {
            return validate_request_timeout_secs(secs).map_err(CliError::RemoteConfig);
        }
        if let Some(secs) = self.request_timeout_secs {
            return validate_request_timeout_secs(secs).map_err(CliError::RemoteConfig);
        }
        let default_ms = match self.config {
            RemoteConfig::Sftp(_) | RemoteConfig::Smb(_) => DEFAULT_REQUEST_TIMEOUT_MS,
            RemoteConfig::WebDav(_) | RemoteConfig::S3(_) => DEFAULT_HTTP_READ_TIMEOUT_MS,
        };
        Ok(Duration::from_millis(default_ms))
    }

    /// Returns the effective maximum retry count for this profile (persisted `max_retries`
    /// when set, otherwise [`DEFAULT_MAX_RETRIES`] = `3`).
    #[must_use]
    pub fn effective_max_retries(&self) -> u32 {
        self.max_retries.unwrap_or(DEFAULT_MAX_RETRIES)
    }

    /// Resolves the effective maximum retry count with precedence:
    /// CLI `--max-retries` override > profile `max_retries` > `3` default ([`DEFAULT_MAX_RETRIES`]).
    ///
    /// Fails closed if either the CLI override or the profile value exceeds `20`.
    pub fn resolve_max_retries(&self, cli_override: Option<u32>) -> Result<u32, CliError> {
        if let Some(count) = cli_override {
            return validate_max_retries(count).map_err(CliError::RemoteConfig);
        }
        if let Some(count) = self.max_retries {
            return validate_max_retries(count).map_err(CliError::RemoteConfig);
        }
        Ok(DEFAULT_MAX_RETRIES)
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct RemotesRegistryFile {
    version: u8,
    remotes: Vec<RemoteProfileRecord>,
}

/// Returns the path to the non-secret remote profile registry
/// (`<state_dir>/remotes.json`).
#[must_use]
pub fn remotes_registry_path(state_db_path: &Path) -> PathBuf {
    state_dir_for_db(state_db_path).join(REMOTES_FILENAME)
}

/// Acquires the exclusive OS lockfile (`<state_dir>/remotes.lock`) serializing `remotes.json`
/// read-modify-write operations and duplicate-name checks across processes and threads.
pub fn acquire_remotes_lock(state_db_path: &Path) -> Result<File, CliError> {
    let state_dir = state_dir_for_db(state_db_path);
    ensure_owner_only_dir(&state_dir)?;
    let lock_path = state_dir.join(REMOTES_LOCK_FILENAME);
    let (file, existed) = open_owner_only_lock_file(&lock_path)?;
    file.lock()?;
    if existed || cfg!(unix) {
        restrict_open_file_permissions(&file)?;
    }
    Ok(file)
}

/// Loads all non-secret remote profile records from `<state_dir>/remotes.json`.
///
/// Opens `remotes.json` directly without following symlinks or reparse points (`O_NOFOLLOW` on
/// Unix; `FILE_FLAG_OPEN_REPARSE_POINT` + handle verification on Windows) to eliminate any
/// `lstat` -> read TOCTOU window.
pub fn load_remotes(state_db_path: &Path) -> Result<Vec<RemoteProfileRecord>, CliError> {
    let state_dir = state_dir_for_db(state_db_path);
    if !check_not_symlink_or_reparse_dir(&state_dir)? {
        return Ok(Vec::new());
    }

    let path = state_dir.join(REMOTES_FILENAME);
    let mut file = match open_no_follow_regular_file_read(&path) {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            return Err(CliError::Io(io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "refusing to read symlinked or inaccessible remotes registry at '{}': {err}",
                    path.display()
                ),
            )));
        }
        Err(err) => return Err(CliError::Io(err)),
    };

    let mut raw = String::new();
    file.read_to_string(&mut raw)?;
    let file: RemotesRegistryFile = serde_json::from_str(&raw)?;
    if file.version != REGISTRY_FORMAT_VERSION {
        return Err(CliError::Usage(format!(
            "unsupported remotes registry version {} in '{}' (expected {REGISTRY_FORMAT_VERSION})",
            file.version,
            path.display()
        )));
    }
    Ok(file.remotes)
}

/// Inserts a new remote profile record atomically in `<state_dir>/remotes.json` while holding
/// the exclusive `<state_dir>/remotes.lock` OS lockfile.
///
/// Profile names are unique across protocols (so `remote show/remove/test <name>` is
/// unambiguous); duplicate names are rejected under the lock.
#[cfg(test)]
pub fn insert_remote(state_db_path: &Path, entry: RemoteProfileRecord) -> Result<(), CliError> {
    let _lock = acquire_remotes_lock(state_db_path)?;
    insert_remote_locked(state_db_path, entry)
}

/// Inserts a new remote profile record while the caller ALREADY holds [`acquire_remotes_lock`].
pub(crate) fn insert_remote_locked(
    state_db_path: &Path,
    entry: RemoteProfileRecord,
) -> Result<(), CliError> {
    if let Some(secs) = entry.connect_timeout_secs {
        validate_connect_timeout_secs(secs).map_err(CliError::RemoteConfig)?;
    }
    if let Some(secs) = entry.request_timeout_secs {
        validate_request_timeout_secs(secs).map_err(CliError::RemoteConfig)?;
    }
    if let Some(count) = entry.max_retries {
        validate_max_retries(count).map_err(CliError::RemoteConfig)?;
    }
    let mut remotes = load_remotes(state_db_path)?;
    if remotes.iter().any(|r| r.name == entry.name) {
        return Err(CliError::Usage(format!(
            "remote profile '{}' already exists; remove it first with `sumsync remote remove {}` or choose a different --name",
            entry.name, entry.name
        )));
    }
    remotes.push(entry);
    remotes.sort_by(|a, b| a.name.cmp(&b.name));
    save_remotes_atomic(state_db_path, &remotes)
}

/// Finds one remote profile record by name.
pub fn find_remote(
    state_db_path: &Path,
    name: &str,
) -> Result<Option<RemoteProfileRecord>, CliError> {
    Ok(load_remotes(state_db_path)?
        .into_iter()
        .find(|record| record.name == name))
}

/// Removes a remote profile record atomically from `<state_dir>/remotes.json` while holding
/// the exclusive `<state_dir>/remotes.lock` OS lockfile.
///
/// Returns `true` if a record was removed, or `false` if no matching record existed.
pub fn remove_remote(state_db_path: &Path, name: &str) -> Result<bool, CliError> {
    let _lock = acquire_remotes_lock(state_db_path)?;
    let mut remotes = load_remotes(state_db_path)?;
    let before = remotes.len();
    remotes.retain(|record| record.name != name);
    if remotes.len() == before {
        return Ok(false);
    }
    save_remotes_atomic(state_db_path, &remotes)?;
    Ok(true)
}

fn save_remotes_atomic(
    state_db_path: &Path,
    remotes: &[RemoteProfileRecord],
) -> Result<(), CliError> {
    let state_dir = state_dir_for_db(state_db_path);
    ensure_owner_only_dir(&state_dir)?;

    let target = remotes_registry_path(state_db_path);
    if let Ok(meta) = fs::symlink_metadata(&target)
        && meta.file_type().is_symlink()
    {
        return Err(CliError::Io(io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "refusing to overwrite symlinked remotes registry at '{}'",
                target.display()
            ),
        )));
    }

    let payload = RemotesRegistryFile {
        version: REGISTRY_FORMAT_VERSION,
        remotes: remotes.to_vec(),
    };
    let json = serde_json::to_vec_pretty(&payload)?;

    let temp_path = state_dir.join(format!(".remotes.tmp.{}", Uuid::new_v4()));
    let write_res = (|| -> io::Result<()> {
        let mut file = create_new_owner_only_file_handle(&temp_path)?;
        file.write_all(&json)?;
        file.write_all(b"\n")?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&temp_path);
        return Err(CliError::Io(err));
    }

    if let Err(err) = fs::rename(&temp_path, &target) {
        let _ = fs::remove_file(&temp_path);
        return Err(CliError::Io(err));
    }

    #[cfg(unix)]
    {
        let dir_handle = fs::File::open(&state_dir)?;
        dir_handle.sync_all()?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record(name: &str, protocol: &str) -> RemoteProfileRecord {
        RemoteProfileRecord {
            name: name.to_owned(),
            protocol: protocol.to_owned(),
            secret_backend: "os-keyring".to_owned(),
            created_at_ms: 1_766_000_000_000,
            connect_timeout_secs: None,
            request_timeout_secs: None,
            max_retries: None,
            config: RemoteConfig::Sftp(SftpRemoteConfig {
                host: "nas.local".to_owned(),
                port: DEFAULT_SFTP_PORT,
                username: "backup".to_owned(),
                base_path: Some("/volume1/sync".to_owned()),
                auth_method: SftpAuthMethod::KeyFile,
                private_key_path: Some("/home/user/.ssh/id_ed25519".to_owned()),
                known_hosts_policy: KnownHostsPolicy::Strict,
                known_hosts_path: None,
            }),
        }
    }

    #[test]
    fn wire_format_matches_spec_example() {
        let record = sample_record("home-nas", "sftp");
        let json = serde_json::to_value(&record).unwrap();
        assert_eq!(json["name"], "home-nas");
        assert_eq!(json["protocol"], "sftp");
        assert_eq!(json["secret_backend"], "os-keyring");
        assert_eq!(json["created_at_ms"], 1_766_000_000_000_i64);
        // `config` is a flat per-protocol object (no discriminant tag inside).
        assert_eq!(json["config"]["host"], "nas.local");
        assert_eq!(json["config"]["port"], 22);
        assert_eq!(json["config"]["username"], "backup");
        assert_eq!(json["config"]["base_path"], "/volume1/sync");
        assert_eq!(json["config"]["auth_method"], "key_file");
        assert_eq!(json["config"]["known_hosts_policy"], "strict");
        assert!(json["config"].get("kind").is_none());

        // Round-trips back to an identical record and omits timeout/retry fields when `None`.
        assert!(json.get("connect_timeout_secs").is_none());
        assert!(json.get("request_timeout_secs").is_none());
        assert!(json.get("max_retries").is_none());
        let restored: RemoteProfileRecord = serde_json::from_value(json).unwrap();
        assert_eq!(restored, record);
        assert_eq!(restored.effective_connect_timeout_secs(), 30);
        assert_eq!(
            restored.effective_connect_timeout(None).unwrap(),
            Duration::from_secs(30)
        );
        assert_eq!(restored.effective_request_timeout_secs(), 30);
        assert_eq!(
            restored.effective_request_timeout(None).unwrap(),
            Duration::from_secs(30)
        );
        assert_eq!(restored.effective_max_retries(), 3);
        assert_eq!(restored.resolve_max_retries(None).unwrap(), 3);
    }

    #[test]
    fn max_retries_backward_compat_defaults_roundtrip_validation_and_precedence() {
        // Legacy remotes.json record without `max_retries` loads cleanly with default = 3.
        let legacy: RemoteProfileRecord = serde_json::from_value(serde_json::json!({
            "name": "legacy-nas",
            "protocol": "sftp",
            "secret_backend": "os-keyring",
            "created_at_ms": 1_766_000_000_000_i64,
            "config": {
                "host": "nas.local",
                "port": 22,
                "username": "backup",
                "auth_method": "ssh_agent",
                "known_hosts_policy": "strict"
            }
        }))
        .unwrap();
        assert_eq!(legacy.max_retries, None);
        assert_eq!(legacy.effective_max_retries(), 3);
        assert_eq!(legacy.resolve_max_retries(None).unwrap(), 3);
        assert_eq!(legacy.resolve_max_retries(Some(0)).unwrap(), 0);
        assert_eq!(legacy.resolve_max_retries(Some(20)).unwrap(), 20);
        assert!(legacy.resolve_max_retries(Some(21)).is_err());

        // Round-trip with explicit `max_retries = 0` and `max_retries = 10` + CLI precedence.
        for count in [0_u32, 10, 20] {
            let mut custom = sample_record("retry-nas", "sftp");
            custom.max_retries = Some(count);
            let serialized = serde_json::to_value(&custom).unwrap();
            assert_eq!(serialized["max_retries"], count);
            let restored: RemoteProfileRecord = serde_json::from_value(serialized).unwrap();
            assert_eq!(restored.max_retries, Some(count));
            assert_eq!(restored.effective_max_retries(), count);
            assert_eq!(restored.resolve_max_retries(None).unwrap(), count);
            assert_eq!(restored.resolve_max_retries(Some(7)).unwrap(), 7);
            assert_eq!(restored.resolve_max_retries(Some(0)).unwrap(), 0);
            assert!(restored.resolve_max_retries(Some(21)).is_err());
        }

        // Corrupted/tampered remotes.json with >20 fails closed on load.
        let dir =
            std::env::temp_dir().join(format!("sumsync-remote-max-retries-bad-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("state.db");
        for bad in [21_u32, 999_u32] {
            let tampered = format!(
                r#"{{"version":1,"remotes":[{{"name":"bad","protocol":"sftp","secret_backend":"os-keyring","created_at_ms":1,"max_retries":{bad},"config":{{"host":"nas.local","port":22,"username":"u","auth_method":"ssh_agent","known_hosts_policy":"strict"}}}}]}}"#
            );
            fs::write(dir.join(REMOTES_FILENAME), tampered).unwrap();
            let err = load_remotes(&db_path).expect_err("tampered max_retries must fail");
            assert!(
                err.to_string().contains("max_retries"),
                "unexpected error for {bad}: {err}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn request_timeout_backward_compat_defaults_roundtrip_validation_and_precedence() {
        // Legacy remotes.json records without `request_timeout_secs` load cleanly and preserve
        // protocol-specific defaults (30s for SFTP/SMB, 60s for WebDAV/S3).
        let legacy_sftp: RemoteProfileRecord = serde_json::from_value(serde_json::json!({
            "name": "legacy-sftp",
            "protocol": "sftp",
            "secret_backend": "os-keyring",
            "created_at_ms": 1_766_000_000_000_i64,
            "config": {
                "host": "nas.local",
                "port": 22,
                "username": "backup",
                "auth_method": "ssh_agent",
                "known_hosts_policy": "strict"
            }
        }))
        .unwrap();
        assert_eq!(legacy_sftp.request_timeout_secs, None);
        assert_eq!(legacy_sftp.effective_request_timeout_secs(), 30);
        assert_eq!(
            legacy_sftp.effective_request_timeout(None).unwrap(),
            Duration::from_secs(30)
        );

        let legacy_dav: RemoteProfileRecord = serde_json::from_value(serde_json::json!({
            "name": "legacy-dav",
            "protocol": "webdav",
            "secret_backend": "os-keyring",
            "created_at_ms": 1_766_000_000_000_i64,
            "config": {
                "endpoint_url": "https://dav.example.com",
                "allow_insecure_http": false
            }
        }))
        .unwrap();
        assert_eq!(legacy_dav.request_timeout_secs, None);
        assert_eq!(legacy_dav.effective_request_timeout_secs(), 60);
        assert_eq!(
            legacy_dav.effective_request_timeout(None).unwrap(),
            Duration::from_secs(60)
        );

        let legacy_s3: RemoteProfileRecord = serde_json::from_value(serde_json::json!({
            "name": "legacy-s3",
            "protocol": "s3",
            "secret_backend": "os-keyring",
            "created_at_ms": 1_766_000_000_000_i64,
            "config": {
                "region": "us-east-1",
                "bucket": "b",
                "access_key_id": "AKIA",
                "path_style": false,
                "allow_insecure_http": false
            }
        }))
        .unwrap();
        assert_eq!(legacy_s3.effective_request_timeout_secs(), 60);
        assert_eq!(
            legacy_s3.effective_request_timeout(None).unwrap(),
            Duration::from_secs(60)
        );

        let legacy_smb: RemoteProfileRecord = serde_json::from_value(serde_json::json!({
            "name": "legacy-smb",
            "protocol": "smb",
            "secret_backend": "os-keyring",
            "created_at_ms": 1_766_000_000_000_i64,
            "config": {
                "host": "nas.local",
                "port": 445,
                "share": "data",
                "username": "u",
                "require_encryption": false,
                "require_signing": true
            }
        }))
        .unwrap();
        assert_eq!(legacy_smb.effective_request_timeout_secs(), 30);
        assert_eq!(
            legacy_smb.effective_request_timeout(None).unwrap(),
            Duration::from_secs(30)
        );

        // Round-trip with explicit `request_timeout_secs` and precedence.
        let mut custom = sample_record("slow-nas", "sftp");
        custom.request_timeout_secs = Some(240);
        let serialized = serde_json::to_value(&custom).unwrap();
        assert_eq!(serialized["request_timeout_secs"], 240);
        let restored: RemoteProfileRecord = serde_json::from_value(serialized).unwrap();
        assert_eq!(restored.request_timeout_secs, Some(240));
        assert_eq!(restored.effective_request_timeout_secs(), 240);
        assert_eq!(
            restored.effective_request_timeout(None).unwrap(),
            Duration::from_secs(240)
        );
        assert_eq!(
            restored.effective_request_timeout(Some(45)).unwrap(),
            Duration::from_secs(45)
        );
        assert!(restored.effective_request_timeout(Some(0)).is_err());
        assert!(restored.effective_request_timeout(Some(3_601)).is_err());

        // Corrupted/tampered remotes.json with 0 or >3600 fails closed on load.
        let dir =
            std::env::temp_dir().join(format!("sumsync-remote-req-timeout-bad-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("state.db");
        for bad in [0_u64, 3_601_u64] {
            let tampered = format!(
                r#"{{"version":1,"remotes":[{{"name":"bad","protocol":"sftp","secret_backend":"os-keyring","created_at_ms":1,"request_timeout_secs":{bad},"config":{{"host":"nas.local","port":22,"username":"u","auth_method":"ssh_agent","known_hosts_policy":"strict"}}}}]}}"#
            );
            fs::write(dir.join(REMOTES_FILENAME), tampered).unwrap();
            let err = load_remotes(&db_path).expect_err("tampered request_timeout_secs must fail");
            assert!(
                err.to_string().contains("request_timeout_secs"),
                "unexpected error for {bad}: {err}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn connect_timeout_backward_compat_roundtrip_validation_and_precedence() {
        // Legacy remotes.json record without `connect_timeout_secs` loads cleanly.
        let legacy_json = serde_json::json!({
            "name": "legacy-nas",
            "protocol": "sftp",
            "secret_backend": "os-keyring",
            "created_at_ms": 1_766_000_000_000_i64,
            "config": {
                "host": "nas.local",
                "port": 22,
                "username": "backup",
                "auth_method": "ssh_agent",
                "known_hosts_policy": "strict"
            }
        });
        let legacy: RemoteProfileRecord = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(legacy.connect_timeout_secs, None);
        assert_eq!(legacy.effective_connect_timeout_secs(), 30);
        assert_eq!(
            legacy.effective_connect_timeout(None).unwrap(),
            Duration::from_secs(30)
        );
        assert_eq!(
            legacy.effective_connect_timeout(Some(75)).unwrap(),
            Duration::from_secs(75)
        );

        // Round-trip with explicit `connect_timeout_secs`.
        let mut custom = sample_record("slow-nas", "sftp");
        custom.connect_timeout_secs = Some(90);
        let serialized = serde_json::to_value(&custom).unwrap();
        assert_eq!(serialized["connect_timeout_secs"], 90);
        let restored: RemoteProfileRecord = serde_json::from_value(serialized).unwrap();
        assert_eq!(restored.connect_timeout_secs, Some(90));
        assert_eq!(restored.effective_connect_timeout_secs(), 90);
        // Precedence: CLI override > profile setting > 30s default.
        assert_eq!(
            restored.effective_connect_timeout(None).unwrap(),
            Duration::from_secs(90)
        );
        assert_eq!(
            restored.effective_connect_timeout(Some(15)).unwrap(),
            Duration::from_secs(15)
        );
        // Invalid CLI override fails closed.
        assert!(restored.effective_connect_timeout(Some(0)).is_err());
        assert!(restored.effective_connect_timeout(Some(601)).is_err());

        // Corrupted/tampered remotes.json with 0 or >600 fails closed on load.
        let dir =
            std::env::temp_dir().join(format!("sumsync-remote-timeout-bad-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("state.db");
        for bad in [0_u64, 601_u64] {
            let tampered = format!(
                r#"{{"version":1,"remotes":[{{"name":"bad","protocol":"sftp","secret_backend":"os-keyring","created_at_ms":1,"connect_timeout_secs":{bad},"config":{{"host":"nas.local","port":22,"username":"u","auth_method":"ssh_agent","known_hosts_policy":"strict"}}}}]}}"#
            );
            fs::write(dir.join(REMOTES_FILENAME), tampered).unwrap();
            let err = load_remotes(&db_path).expect_err("tampered connect_timeout_secs must fail");
            assert!(
                err.to_string().contains("connect_timeout_secs"),
                "unexpected error for {bad}: {err}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_unknown_protocol_and_mismatched_config() {
        let mut json = serde_json::to_value(sample_record("x", "sftp")).unwrap();
        json["protocol"] = serde_json::Value::from("ftp");
        let err = serde_json::from_value::<RemoteProfileRecord>(json).unwrap_err();
        assert!(err.to_string().contains("unsupported protocol"));

        // Declared protocol `smb` with an SFTP-shaped config fails closed.
        let mut json2 = serde_json::to_value(sample_record("x", "sftp")).unwrap();
        json2["protocol"] = serde_json::Value::from("smb");
        assert!(serde_json::from_value::<RemoteProfileRecord>(json2).is_err());
    }

    #[test]
    fn concurrent_insert_remote_preserves_distinct_and_rejects_duplicate_names() {
        let dir = std::env::temp_dir().join(format!("sumsync-remote-lock-{}", Uuid::new_v4()));
        let db_path = dir.join("state.db");

        // Distinct names written concurrently must ALL survive.
        let count = 12usize;
        std::thread::scope(|s| {
            let handles: Vec<_> = (0..count)
                .map(|idx| {
                    let db = db_path.clone();
                    s.spawn(move || {
                        insert_remote(&db, sample_record(&format!("nas-{idx:02}"), "sftp"))
                            .expect("distinct concurrent insert_remote must succeed");
                    })
                })
                .collect();
            for h in handles {
                h.join().unwrap();
            }
        });
        let loaded = load_remotes(&db_path).unwrap();
        assert_eq!(loaded.len(), count);

        // Duplicate name inserts run concurrently: EXACTLY ONE succeeds, rest fail closed.
        let dup_results: Vec<bool> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..6)
                .map(|_| {
                    let db = db_path.clone();
                    s.spawn(move || insert_remote(&db, sample_record("dup-nas", "sftp")).is_ok())
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(dup_results.iter().filter(|ok| **ok).count(), 1);
        let final_loaded = load_remotes(&db_path).unwrap();
        assert_eq!(
            final_loaded.iter().filter(|r| r.name == "dup-nas").count(),
            1
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_remotes_rejects_truncated_or_corrupted_json() {
        let dir = std::env::temp_dir().join(format!("sumsync-remote-corrupt-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("state.db");
        fs::write(
            dir.join(REMOTES_FILENAME),
            b"{\"version\":1,\"remotes\":[{\"name\":\"a",
        )
        .unwrap();

        assert!(load_remotes(&db_path).is_err());
        assert!(insert_remote(&db_path, sample_record("b", "sftp")).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_remotes_json_and_state_dir() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!("sumsync-remote-sym-{}", Uuid::new_v4()));
        let state_dir = root.join("state");
        let real_dir = root.join("real");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&real_dir).unwrap();

        // Symlinked `remotes.json` must fail closed on read and insert.
        let decoy = real_dir.join("decoy.json");
        fs::write(&decoy, r#"{"version":1,"remotes":[]}"#).unwrap();
        symlink(&decoy, state_dir.join(REMOTES_FILENAME)).unwrap();
        let db_path = state_dir.join("state.db");
        assert!(load_remotes(&db_path).is_err());
        assert!(insert_remote(&db_path, sample_record("x", "sftp")).is_err());

        // Symlinked `state_dir` must fail closed on read and insert.
        let linked_state = root.join("linked-state");
        symlink(&real_dir, &linked_state).unwrap();
        let linked_db = linked_state.join("state.db");
        assert!(load_remotes(&linked_db).is_err());
        assert!(insert_remote(&linked_db, sample_record("x", "sftp")).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[test]
    fn rejects_junction_state_dir_on_windows() {
        let root = std::env::temp_dir().join(format!("sumsync-remote-junc-{}", Uuid::new_v4()));
        let real_dir = root.join("real");
        let junction_dir = root.join("junction-state");
        fs::create_dir_all(&real_dir).unwrap();

        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction_dir.to_string_lossy(),
                &real_dir.to_string_lossy(),
            ])
            .status()
            .expect("invoke mklink /J");
        assert!(status.success(), "mklink /J failed");

        let db_path = junction_dir.join("state.db");
        let err_load = load_remotes(&db_path).expect_err("junction state_dir must fail on load");
        assert!(
            err_load.to_string().contains("reparse") || err_load.to_string().contains("symlink")
        );
        let err_insert = insert_remote(&db_path, sample_record("x", "sftp"))
            .expect_err("junction state_dir must fail on insert");
        assert!(
            err_insert.to_string().contains("reparse")
                || err_insert.to_string().contains("symlink")
        );

        let _ = fs::remove_dir(&junction_dir);
        let _ = fs::remove_dir_all(&root);
    }
}
