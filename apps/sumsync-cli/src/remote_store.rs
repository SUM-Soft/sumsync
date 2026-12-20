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

use std::fs;
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser};
use sumsync_remote::RemoteProtocol;
use sumsync_state::permissions::{create_new_owner_only_file_handle, ensure_owner_only_dir};
use uuid::Uuid;

use crate::auth_store::state_dir_for_db;
use crate::commands::CliError;

/// Filename of the non-secret remote profile registry inside the state directory.
pub const REMOTES_FILENAME: &str = "remotes.json";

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
    config: serde_json::Value,
}

impl Serialize for RemoteProfileRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = RemoteRecordWire {
            name: self.name.clone(),
            protocol: self.protocol.clone(),
            secret_backend: self.secret_backend.clone(),
            created_at_ms: self.created_at_ms,
            config: serde_json::to_value(&self.config).map_err(ser::Error::custom)?,
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for RemoteProfileRecord {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = RemoteRecordWire::deserialize(deserializer)?;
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

/// Loads all non-secret remote profile records from `<state_dir>/remotes.json`.
pub fn load_remotes(state_db_path: &Path) -> Result<Vec<RemoteProfileRecord>, CliError> {
    let path = remotes_registry_path(state_db_path);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(CliError::Io(err)),
    };
    if meta.file_type().is_symlink() {
        return Err(CliError::Io(io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "refusing to read symlinked remotes registry at '{}'",
                path.display()
            ),
        )));
    }

    let raw = fs::read_to_string(&path)?;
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

/// Inserts a new remote profile record atomically in `<state_dir>/remotes.json`.
///
/// Profile names are unique across protocols (so `remote show/remove/test <name>` is
/// unambiguous); callers MUST verify no record with the same name exists first via
/// [`find_remote`].
pub fn insert_remote(state_db_path: &Path, entry: RemoteProfileRecord) -> Result<(), CliError> {
    let mut remotes = load_remotes(state_db_path)?;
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

/// Removes a remote profile record atomically from `<state_dir>/remotes.json`.
///
/// Returns `true` if a record was removed, or `false` if no matching record existed.
pub fn remove_remote(state_db_path: &Path, name: &str) -> Result<bool, CliError> {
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
    if let Ok(meta) = fs::symlink_metadata(&target) {
        if meta.file_type().is_symlink() {
            return Err(CliError::Io(io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "refusing to overwrite symlinked remotes registry at '{}'",
                    target.display()
                ),
            )));
        }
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

        // Round-trips back to an identical record.
        let restored: RemoteProfileRecord = serde_json::from_value(json).unwrap();
        assert_eq!(restored, record);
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
}
