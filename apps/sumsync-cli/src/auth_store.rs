//! Non-secret account metadata registry (`accounts.json`), [`SecretStore`] backend selection
//! (OS keyring vs headless encrypted local vault), and best-effort browser launcher for
//! `sumsync auth` commands (`docs/specs/security.md` §9.1–§9.2).

use std::fs;
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sumsync_runner::{DaemonUnlockSource, EncryptedFileSecretStore, VaultError};
use sumsync_state::permissions::{create_new_owner_only_file_handle, ensure_owner_only_dir};
use sumsync_storage::{OsKeyringSecretStore, SecretStore};
use uuid::Uuid;

use crate::commands::CliError;

/// Canonical provider identifier for Microsoft OneDrive accounts.
pub const PROVIDER_ONEDRIVE: &str = "onedrive";

/// Secret backend label for the OS-native keyring (`OsKeyringSecretStore`).
pub const SECRET_BACKEND_OS_KEYRING: &str = "os-keyring";

/// Secret backend label for the encrypted local vault (`EncryptedFileSecretStore`).
pub const SECRET_BACKEND_ENCRYPTED_VAULT: &str = "encrypted-vault";

const ACCOUNTS_FILENAME: &str = "accounts.json";
const DEFAULT_VAULT_FILENAME: &str = "vault.ssv";
const REGISTRY_FORMAT_VERSION: u8 = 1;

/// Non-secret metadata persisted for an authenticated remote account in `<state_dir>/accounts.json`.
///
/// Contains **ZERO** secret material (no access tokens, refresh tokens, passwords, or session URLs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthAccountMetadata {
    /// Logical SumSync account name (e.g. `default`, `home`, `work`).
    pub name: String,
    /// Provider identifier (e.g. `onedrive`).
    pub provider: String,
    /// Microsoft identity tenant segment (`consumers`, `common`, `organizations`, or tenant ID).
    pub tenant: String,
    /// Application (client) ID used during authentication.
    pub client_id: String,
    /// Identity authority base URL (without trailing slash).
    pub authority_url: String,
    /// Requested/granted least-privilege OAuth scopes.
    pub scopes: Vec<String>,
    /// Secret store backend where the refresh token was persisted (`os-keyring` or `encrypted-vault`).
    pub secret_backend: String,
    /// Unix epoch milliseconds when the account last completed interactive authentication.
    pub last_authenticated_at_ms: i64,
    /// Unix epoch milliseconds when the initial access token expires (advisory metadata only).
    pub access_token_expires_at_ms: i64,
}

#[derive(Debug, Serialize, Deserialize)]
struct AccountsRegistryFile {
    version: u8,
    accounts: Vec<AuthAccountMetadata>,
}

/// Resolved [`SecretStore`] handle and human-readable backend metadata.
pub struct ResolvedSecretStore {
    pub store: Arc<dyn SecretStore>,
    pub backend_name: &'static str,
}

/// Returns the parent directory of `state_db_path` (defaulting to `.` if bare filename).
pub fn state_dir_for_db(state_db_path: &Path) -> PathBuf {
    state_db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

/// Returns the path to the non-secret account metadata registry (`<state_dir>/accounts.json`).
pub fn accounts_registry_path(state_db_path: &Path) -> PathBuf {
    state_dir_for_db(state_db_path).join(ACCOUNTS_FILENAME)
}

/// Returns the default encrypted local vault path (`<state_dir>/vault.ssv`).
pub fn default_vault_path(state_db_path: &Path) -> PathBuf {
    state_dir_for_db(state_db_path).join(DEFAULT_VAULT_FILENAME)
}

/// Selects and opens the active [`SecretStore`] backend:
/// 1. Explicit `--keyfile <path>` -> [`EncryptedFileSecretStore`]
/// 2. Headless `DaemonUnlockSource::auto()` (`$CREDENTIALS_DIRECTORY/sumsync-vault-key` or
///    `$SUMSYNC_KEYFILE`) -> [`EncryptedFileSecretStore`]
/// 3. Explicit `--vault <path>` without any unlock source -> fails closed with actionable usage error
/// 4. Desktop default -> [`OsKeyringSecretStore`] (Windows Credential Manager / macOS Keychain / Linux Secret Service)
pub fn resolve_secret_store(
    state_db_path: &Path,
    vault_override: Option<&Path>,
    keyfile_override: Option<&Path>,
) -> Result<ResolvedSecretStore, CliError> {
    let vault_path =
        vault_override.map_or_else(|| default_vault_path(state_db_path), Path::to_path_buf);

    if let Some(keyfile) = keyfile_override {
        let source = DaemonUnlockSource::keyfile(keyfile);
        let store = EncryptedFileSecretStore::open(&vault_path, &source)?;
        return Ok(ResolvedSecretStore {
            store: Arc::new(store),
            backend_name: SECRET_BACKEND_ENCRYPTED_VAULT,
        });
    }

    let auto_source = DaemonUnlockSource::auto();
    match auto_source.resolve_path() {
        Ok(_) => {
            let store = EncryptedFileSecretStore::open(&vault_path, &auto_source)?;
            return Ok(ResolvedSecretStore {
                store: Arc::new(store),
                backend_name: SECRET_BACKEND_ENCRYPTED_VAULT,
            });
        }
        Err(VaultError::NoUnlockSourceConfigured) => {}
        Err(err) => return Err(CliError::Vault(err)),
    }

    if vault_override.is_some() {
        return Err(CliError::Usage(
            "an encrypted vault path (--vault / SUMSYNC_VAULT_PATH) was specified without an unlock source; pass --keyfile <PATH>, set $SUMSYNC_KEYFILE, or provide systemd $CREDENTIALS_DIRECTORY/sumsync-vault-key".to_owned(),
        ));
    }

    Ok(ResolvedSecretStore {
        store: Arc::new(OsKeyringSecretStore::new()),
        backend_name: SECRET_BACKEND_OS_KEYRING,
    })
}

/// Loads all non-secret account metadata records from `<state_dir>/accounts.json`.
pub fn load_accounts(state_db_path: &Path) -> Result<Vec<AuthAccountMetadata>, CliError> {
    let path = accounts_registry_path(state_db_path);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(CliError::Io(err)),
    };
    if meta.file_type().is_symlink() {
        return Err(CliError::Io(io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "refusing to read symlinked accounts registry at '{}'",
                path.display()
            ),
        )));
    }

    let raw = fs::read_to_string(&path)?;
    let file: AccountsRegistryFile = serde_json::from_str(&raw)?;
    if file.version != REGISTRY_FORMAT_VERSION {
        return Err(CliError::Usage(format!(
            "unsupported accounts registry version {} in '{}' (expected {REGISTRY_FORMAT_VERSION})",
            file.version,
            path.display()
        )));
    }
    Ok(file.accounts)
}

/// Inserts or updates a non-secret account metadata entry atomically in `<state_dir>/accounts.json`.
pub fn upsert_account(state_db_path: &Path, entry: AuthAccountMetadata) -> Result<(), CliError> {
    let mut accounts = load_accounts(state_db_path)?;
    if let Some(existing) = accounts
        .iter_mut()
        .find(|a| a.provider == entry.provider && a.name == entry.name)
    {
        *existing = entry;
    } else {
        accounts.push(entry);
    }
    accounts.sort_by(|a, b| {
        a.provider
            .cmp(&b.provider)
            .then_with(|| a.name.cmp(&b.name))
    });
    save_accounts_atomic(state_db_path, &accounts)
}

/// Removes a non-secret account metadata entry atomically from `<state_dir>/accounts.json`.
///
/// Returns `true` if an entry was removed, or `false` if no matching entry existed.
pub fn remove_account(state_db_path: &Path, provider: &str, name: &str) -> Result<bool, CliError> {
    let mut accounts = load_accounts(state_db_path)?;
    let before = accounts.len();
    accounts.retain(|a| !(a.provider == provider && a.name == name));
    if accounts.len() == before {
        return Ok(false);
    }
    save_accounts_atomic(state_db_path, &accounts)?;
    Ok(true)
}

fn save_accounts_atomic(
    state_db_path: &Path,
    accounts: &[AuthAccountMetadata],
) -> Result<(), CliError> {
    let state_dir = state_dir_for_db(state_db_path);
    ensure_owner_only_dir(&state_dir)?;

    let target = accounts_registry_path(state_db_path);
    if let Ok(meta) = fs::symlink_metadata(&target) {
        if meta.file_type().is_symlink() {
            return Err(CliError::Io(io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "refusing to overwrite symlinked accounts registry at '{}'",
                    target.display()
                ),
            )));
        }
    }

    let payload = AccountsRegistryFile {
        version: REGISTRY_FORMAT_VERSION,
        accounts: accounts.to_vec(),
    };
    let json = serde_json::to_vec_pretty(&payload)?;

    let temp_path = state_dir.join(format!(".accounts.tmp.{}", Uuid::new_v4()));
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

/// Attempts to open an HTTPS (or loopback HTTP) authorization URL in the user's default desktop
/// browser without blocking. Returns `true` if the launcher process spawned successfully.
pub fn try_open_browser(url: &str) -> bool {
    let safe_scheme = url.starts_with("https://")
        || url.starts_with("http://127.0.0.1:")
        || url.starts_with("http://localhost:");
    if !safe_scheme {
        return false;
    }

    #[cfg(windows)]
    let mut cmd = {
        let mut c = Command::new("rundll32.exe");
        c.args(["url.dll,FileProtocolHandler", url]);
        c
    };

    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = Command::new("open");
        c.arg(url);
        c
    };

    #[cfg(all(unix, not(target_os = "macos")))]
    let mut cmd = {
        let mut c = Command::new("xdg-open");
        c.arg(url);
        c
    };

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .is_ok()
}
