//! Shared credential store abstraction (`SecretStore`), in-memory test backend
//! (`MemorySecretStore`), and OS keyring backend (`OsKeyringSecretStore`).

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use secrecy::{ExposeSecret, SecretString};
use zeroize::{Zeroize, Zeroizing};

use crate::error::StorageError;

/// Default OS keyring service identifier for SumSync credentials.
pub const DEFAULT_KEYRING_SERVICE: &str = "com.sumsoftsolutions.sumsync";

/// Shared credential store abstraction (implemented once in `sumsync-storage` for OS keyring
/// and headless encrypted keyfile vault) used by `sumsync-onedrive`, `sumsync-remote`, and
/// `sumsync-runner`.
#[async_trait]
pub trait SecretStore: Send + Sync {
    /// Retrieves a secret by opaque `key`, or `Ok(None)` if not present.
    async fn get_secret(&self, key: &str) -> Result<Option<SecretString>, StorageError>;

    /// Stores or replaces a secret under opaque `key`.
    async fn set_secret(&self, key: &str, value: SecretString) -> Result<(), StorageError>;

    /// Deletes any secret stored under opaque `key` (idempotent if absent).
    async fn delete_secret(&self, key: &str) -> Result<(), StorageError>;
}

/// OS-native keyring [`SecretStore`] backed by the `keyring` crate:
/// - **Windows:** Windows Credential Manager (`CredReadW` / `CredWriteW` / `CredDeleteW`)
/// - **macOS:** Apple Keychain (`Security.framework`)
/// - **Linux:** Freedesktop Secret Service (GNOME Keyring / KDE Wallet via pure-Rust D-Bus)
///
/// All blocking OS keyring calls execute on Tokio's blocking thread pool (`spawn_blocking`)
/// and are serialized per store instance to avoid Windows Credential Manager concurrent-write
/// races. Raw UTF-8 secret bytes are stored via `set_secret`/`get_secret` (doubling capacity
/// under Windows Credential Manager's 2,560-byte blob limit compared to UTF-16 `set_password`).
///
/// Its [`fmt::Debug`] implementation never prints stored secrets.
#[derive(Clone)]
pub struct OsKeyringSecretStore {
    service: String,
    io_lock: Arc<Mutex<()>>,
}

impl Default for OsKeyringSecretStore {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for OsKeyringSecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OsKeyringSecretStore")
            .field("service", &self.service)
            .finish_non_exhaustive()
    }
}

impl OsKeyringSecretStore {
    /// Creates an [`OsKeyringSecretStore`] using [`DEFAULT_KEYRING_SERVICE`].
    pub fn new() -> Self {
        Self {
            service: DEFAULT_KEYRING_SERVICE.to_owned(),
            io_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Creates an [`OsKeyringSecretStore`] targeting a custom OS keyring service name.
    pub fn with_service(service: impl Into<String>) -> Result<Self, StorageError> {
        let service = service.into();
        validate_keyring_identifier("service", &service)?;
        Ok(Self {
            service,
            io_lock: Arc::new(Mutex::new(())),
        })
    }

    /// Returns the OS keyring service identifier.
    pub fn service(&self) -> &str {
        &self.service
    }
}

#[async_trait]
impl SecretStore for OsKeyringSecretStore {
    async fn get_secret(&self, key: &str) -> Result<Option<SecretString>, StorageError> {
        validate_keyring_identifier("key", key)?;
        let service = self.service.clone();
        let key = key.to_owned();
        let io_lock = Arc::clone(&self.io_lock);

        tokio::task::spawn_blocking(move || {
            let _guard = io_lock.lock().map_err(|_| {
                StorageError::Permanent("OS keyring store lock poisoned".to_owned())
            })?;
            let entry = keyring::Entry::new(&service, &key).map_err(map_keyring_error)?;
            match entry.get_secret() {
                Ok(raw_bytes) => {
                    let raw = Zeroizing::new(raw_bytes);
                    let utf8 = String::from_utf8(raw.to_vec()).map_err(|err| {
                        let mut bad_bytes = err.into_bytes();
                        bad_bytes.zeroize();
                        StorageError::Permanent(
                            "OS keyring secret entry is not valid UTF-8".to_owned(),
                        )
                    })?;
                    let secret_str = Zeroizing::new(utf8);
                    Ok(Some(SecretString::from(secret_str.as_str())))
                }
                Err(keyring::Error::NoEntry) => Ok(None),
                Err(err) => Err(map_keyring_error(err)),
            }
        })
        .await
        .map_err(|err| StorageError::Permanent(format!("OS keyring worker task failed: {err}")))?
    }

    async fn set_secret(&self, key: &str, value: SecretString) -> Result<(), StorageError> {
        validate_keyring_identifier("key", key)?;
        let service = self.service.clone();
        let key = key.to_owned();
        let io_lock = Arc::clone(&self.io_lock);

        tokio::task::spawn_blocking(move || {
            let _guard = io_lock.lock().map_err(|_| {
                StorageError::Permanent("OS keyring store lock poisoned".to_owned())
            })?;
            let entry = keyring::Entry::new(&service, &key).map_err(map_keyring_error)?;
            entry
                .set_secret(value.expose_secret().as_bytes())
                .map_err(map_keyring_error)
        })
        .await
        .map_err(|err| StorageError::Permanent(format!("OS keyring worker task failed: {err}")))?
    }

    async fn delete_secret(&self, key: &str) -> Result<(), StorageError> {
        validate_keyring_identifier("key", key)?;
        let service = self.service.clone();
        let key = key.to_owned();
        let io_lock = Arc::clone(&self.io_lock);

        tokio::task::spawn_blocking(move || {
            let _guard = io_lock.lock().map_err(|_| {
                StorageError::Permanent("OS keyring store lock poisoned".to_owned())
            })?;
            let entry = keyring::Entry::new(&service, &key).map_err(map_keyring_error)?;
            match entry.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                Err(err) => Err(map_keyring_error(err)),
            }
        })
        .await
        .map_err(|err| StorageError::Permanent(format!("OS keyring worker task failed: {err}")))?
    }
}

fn validate_keyring_identifier(label: &str, value: &str) -> Result<(), StorageError> {
    if value.trim().is_empty() {
        return Err(StorageError::Permanent(format!(
            "OS keyring {label} must not be empty"
        )));
    }
    if value.contains('\0') {
        return Err(StorageError::Permanent(format!(
            "OS keyring {label} must not contain NUL bytes"
        )));
    }
    Ok(())
}

/// Maps `keyring::Error` into [`StorageError`] without ever echoing secret bytes.
pub(crate) fn map_keyring_error(err: keyring::Error) -> StorageError {
    match err {
        keyring::Error::NoStorageAccess(inner) => StorageError::PermissionDenied(format!(
            "OS keyring is unavailable or locked ({inner}). On headless systems without a desktop keyring, configure an encrypted local vault via --keyfile, $SUMSYNC_KEYFILE, or systemd LoadCredential=sumsync-vault-key."
        )),
        keyring::Error::PlatformFailure(inner) => StorageError::Permanent(format!(
            "OS keyring platform error ({inner}). If running in a headless environment, configure an encrypted local vault via --keyfile or $SUMSYNC_KEYFILE."
        )),
        keyring::Error::BadEncoding(mut bytes) => {
            bytes.zeroize();
            StorageError::Permanent("OS keyring secret entry is not valid UTF-8".to_owned())
        }
        keyring::Error::TooLong(attr, limit) => StorageError::Permanent(format!(
            "OS keyring attribute '{attr}' exceeds platform length limit ({limit} bytes)"
        )),
        keyring::Error::Invalid(attr, reason) => {
            StorageError::Permanent(format!("invalid OS keyring attribute '{attr}': {reason}"))
        }
        keyring::Error::Ambiguous(_) => StorageError::Permanent(
            "OS keyring returned multiple ambiguous credentials for key".to_owned(),
        ),
        keyring::Error::NoEntry => {
            StorageError::Permanent("OS keyring credential entry not found".to_owned())
        }
        other => StorageError::Permanent(format!("OS keyring error: {other}")),
    }
}

/// In-memory [`SecretStore`] implementation for tests and chaos simulations.
///
/// Redacts all stored values in its [`fmt::Debug`] implementation.
#[derive(Default)]
pub struct MemorySecretStore {
    secrets: Mutex<HashMap<String, SecretString>>,
}

impl MemorySecretStore {
    /// Creates an empty in-memory secret store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl fmt::Debug for MemorySecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self
            .secrets
            .lock()
            .map(|guard| guard.len())
            .unwrap_or_default();
        f.debug_struct("MemorySecretStore")
            .field("entry_count", &count)
            .finish()
    }
}

#[async_trait]
impl SecretStore for MemorySecretStore {
    async fn get_secret(&self, key: &str) -> Result<Option<SecretString>, StorageError> {
        let guard = self
            .secrets
            .lock()
            .map_err(|_| StorageError::Permanent("memory secret store lock poisoned".to_owned()))?;
        Ok(guard.get(key).cloned())
    }

    async fn set_secret(&self, key: &str, value: SecretString) -> Result<(), StorageError> {
        let mut guard = self
            .secrets
            .lock()
            .map_err(|_| StorageError::Permanent("memory secret store lock poisoned".to_owned()))?;
        guard.insert(key.to_owned(), value);
        Ok(())
    }

    async fn delete_secret(&self, key: &str) -> Result<(), StorageError> {
        let mut guard = self
            .secrets
            .lock()
            .map_err(|_| StorageError::Permanent("memory secret store lock poisoned".to_owned()))?;
        guard.remove(key);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn os_keyring_store_validates_identifiers_and_redacts_errors() {
        let store = OsKeyringSecretStore::new();
        assert_eq!(store.service(), DEFAULT_KEYRING_SERVICE);
        assert!(format!("{store:?}").contains(DEFAULT_KEYRING_SERVICE));

        assert!(OsKeyringSecretStore::with_service("").is_err());
        assert!(OsKeyringSecretStore::with_service("bad\0svc").is_err());

        assert!(store.get_secret("").await.is_err());
        assert!(store.get_secret("bad\0key").await.is_err());
        assert!(
            store
                .set_secret("   ", SecretString::from("secret"))
                .await
                .is_err()
        );
        assert!(store.delete_secret("bad\0key").await.is_err());

        // BadEncoding error MUST NEVER leak raw secret bytes.
        let secret_bytes = b"SUPER_SECRET_RAW_TOKEN_12345".to_vec();
        let mapped = map_keyring_error(keyring::Error::BadEncoding(secret_bytes));
        assert!(!mapped.to_string().contains("SUPER_SECRET_RAW_TOKEN_12345"));

        // NoStorageAccess maps to PermissionDenied with headless vault guidance.
        let denied = map_keyring_error(keyring::Error::NoStorageAccess(Box::new(
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "dbus absent"),
        )));
        match denied {
            StorageError::PermissionDenied(msg) => {
                assert!(msg.contains("SUMSYNC_KEYFILE"));
                assert!(msg.contains("LoadCredential"));
            }
            other => panic!("expected PermissionDenied, got {other:?}"),
        }
    }
}
