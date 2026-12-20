//! Header-authenticated AEAD `ChaCha20-Poly1305` upload-session envelope and keyring
//! (`docs/specs/security.md` §9.3).
//!
//! # Wire Format
//!
//! ```text
//! version (1B = 0x01) || key_id (4B u32 BE) || nonce (12B CSPRNG) || ciphertext || poly1305_tag (16B)
//! ```
//!
//! # Mandatory Associated Data (AAD)
//!
//! ```text
//! "sumsync:transfer_journal:upload_session_url:v1:" || version (1B) || key_id (4B BE) || ":" || job_id || ":" || run_id || ":" || op_id
//! ```
//!
//! where `job_id`, `run_id`, and `op_id` are validated canonical lowercase hyphenated UUIDs
//! (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`) to prevent delimiter injection and cross-job,
//! cross-run, or cross-op ciphertext transplantation.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::sync::RwLock;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sumsync_storage::SecretStore;
use thiserror::Error;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::error::RunnerError;
use crate::executor::UploadSessionProtector;

/// Current binary envelope version byte (`0x01`).
pub const UPLOAD_SESSION_ENVELOPE_VERSION: u8 = 0x01;

/// Fixed domain-separation prefix for §9.3 upload-session AAD.
pub const UPLOAD_SESSION_AAD_PREFIX: &[u8] = b"sumsync:transfer_journal:upload_session_url:v1:";

/// ChaCha20-Poly1305 key length in bytes (256-bit key).
pub const UPLOAD_SESSION_KEY_LEN: usize = 32;

/// ChaCha20-Poly1305 nonce length in bytes (96-bit CSPRNG nonce).
pub const UPLOAD_SESSION_NONCE_LEN: usize = 12;

/// Poly1305 authentication tag length in bytes (128-bit tag).
pub const UPLOAD_SESSION_TAG_LEN: usize = 16;

/// Envelope header length in bytes: `version (1B) || key_id (4B BE)`.
pub const UPLOAD_SESSION_HEADER_LEN: usize = 1 + 4;

/// Minimum valid envelope length in bytes: header (5B) + nonce (12B) + tag (16B).
pub const UPLOAD_SESSION_MIN_ENVELOPE_LEN: usize =
    UPLOAD_SESSION_HEADER_LEN + UPLOAD_SESSION_NONCE_LEN + UPLOAD_SESSION_TAG_LEN;

/// Default [`SecretStore`] key used to persist a serialized [`UploadSessionCipher`] keyring.
pub const UPLOAD_SESSION_KEYRING_SECRET_KEY: &str = "sumsync:upload_session_keyring:v1";

const KEYRING_FORMAT_VERSION: u8 = 1;
const INITIAL_KEY_ID: u32 = 1;
const CANONICAL_UUID_LEN: usize = 36;

/// Typed errors returned by [`UploadSessionCipher`] and envelope helpers.
///
/// Error messages never include raw keys, nonces, plaintext upload session URLs, or raw
/// serialized keyring payloads.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// One of `job_id`, `run_id`, or `op_id` was not a canonical lowercase hyphenated UUID.
    #[error("invalid canonical lowercase hyphenated UUID for '{field}'")]
    InvalidUuid {
        /// Identifier field name (`"job_id"`, `"run_id"`, or `"op_id"`).
        field: &'static str,
    },

    /// Provided key slice did not have the required 32-byte length.
    #[error("invalid key length: expected {expected} bytes, got {actual}")]
    InvalidKeyLength {
        /// Required key length in bytes.
        expected: usize,
        /// Supplied key length in bytes.
        actual: usize,
    },

    /// Key rotation cannot advance past `u32::MAX`.
    #[error("upload session key_id space exhausted (active key_id is u32::MAX)")]
    KeyIdExhausted,

    /// Envelope referenced a `key_id` that is not retained in this cipher's keyring.
    #[error("unknown upload session encryption key_id {key_id}")]
    UnknownKeyId {
        /// Key identifier read from the envelope header.
        key_id: u32,
    },

    /// Attempted to retire or prune the currently active encryption key.
    #[error("cannot retire currently active upload session key_id {key_id}")]
    CannotRetireActiveKey {
        /// Currently active key identifier.
        key_id: u32,
    },

    /// Envelope header declared an unsupported format version.
    #[error(
        "unsupported upload session envelope version 0x{found:02x} (expected 0x{expected:02x})"
    )]
    UnsupportedEnvelopeVersion {
        /// Version byte found in the envelope header.
        found: u8,
        /// Supported envelope version byte.
        expected: u8,
    },

    /// Envelope was shorter than the minimum header + nonce + authentication tag size.
    #[error("upload session envelope too short: {actual} bytes (minimum {minimum})")]
    EnvelopeTooShort {
        /// Supplied envelope length in bytes.
        actual: usize,
        /// Minimum valid envelope length in bytes.
        minimum: usize,
    },

    /// `reencrypt_for_adoption` requires a distinct target `run_id` and `op_id`.
    #[error("resumable adoption requires a new run_id and new op_id distinct from the prior row")]
    SameAdoptionTarget,

    /// AEAD encryption failed.
    #[error("upload session AEAD encryption failed")]
    EncryptionFailed,

    /// AEAD authentication or decryption failed (tampered header, nonce, ciphertext, tag, or AAD).
    #[error("upload session AEAD decryption/authentication failed")]
    DecryptionFailed,

    /// Decrypted plaintext was not valid UTF-8.
    #[error("decrypted upload session URL is not valid UTF-8")]
    InvalidUtf8,

    /// Operating system CSPRNG failed.
    #[error("OS CSPRNG failure: {0}")]
    RngFailed(String),

    /// Serialized keyring payload was malformed or unsupported (redacted).
    #[error("upload session keyring serialization error: {0}")]
    Serialization(String),

    /// Keyring state did not contain its declared `active_key_id` or contained out-of-range IDs.
    #[error("invalid keyring state: active key_id {active_key_id} is missing or out of bounds")]
    InvalidKeyringState {
        /// Declared active key identifier.
        active_key_id: u32,
    },

    /// Internal lock was poisoned by a panic in another thread.
    #[error("upload session cipher lock poisoned")]
    LockPoisoned,
}

/// Unauthenticated envelope header parsed from the leading 5 bytes of an upload-session blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeHeader {
    /// Envelope version byte (`0x01`).
    pub version: u8,
    /// Key identifier (`u32` big-endian) selecting the decryption key in the keyring.
    pub key_id: u32,
}

/// Result of [`UploadSessionCipher::reencrypt_for_adoption`].
///
/// Custom [`fmt::Debug`] redacts both the plaintext upload session URL and encrypted envelope
/// bytes.
pub struct AdoptedUploadSession {
    /// Newly encrypted envelope bound to `(job_id, new_run_id, new_op_id)` with a fresh random
    /// 12-byte nonce and the cipher's current active `key_id`.
    pub envelope: Vec<u8>,
    /// Decrypted upload session URL wrapped in [`SecretString`] for immediate resume use.
    pub upload_session_url: SecretString,
    /// Active `key_id` used to seal `envelope`.
    pub key_id: u32,
}

impl fmt::Debug for AdoptedUploadSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdoptedUploadSession")
            .field("key_id", &self.key_id)
            .field("envelope_len", &self.envelope.len())
            .field("upload_session_url", &"<redacted>")
            .finish()
    }
}

struct KeyringState {
    active_key_id: u32,
    keys: BTreeMap<u32, Zeroizing<[u8; UPLOAD_SESSION_KEY_LEN]>>,
}

/// Header-authenticated AEAD `ChaCha20-Poly1305` cipher with multi-key rotation and
/// `resumable` adoption re-encryption for `transfer_journal.upload_session_url_enc`
/// (`docs/specs/security.md` §9.3).
///
/// All raw 256-bit key material is stored in [`Zeroizing`] buffers and wiped on drop or key
/// retirement. Its [`fmt::Debug`] implementation redacts all secret key material.
pub struct UploadSessionCipher {
    state: RwLock<KeyringState>,
}

impl fmt::Debug for UploadSessionCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.state.read() {
            Ok(guard) => {
                let key_ids: Vec<u32> = guard.keys.keys().copied().collect();
                f.debug_struct("UploadSessionCipher")
                    .field("active_key_id", &guard.active_key_id)
                    .field("retained_key_ids", &key_ids)
                    .field("keys", &"<redacted>")
                    .finish()
            }
            Err(_) => f
                .debug_struct("UploadSessionCipher")
                .field("state", &"<poisoned>")
                .finish(),
        }
    }
}

impl UploadSessionCipher {
    /// Generates a new cipher with a freshly sampled 256-bit OS CSPRNG key at `key_id = 1`.
    pub fn generate() -> Result<Self, CryptoError> {
        let key = generate_random_key()?;
        Ok(Self::from_key(INITIAL_KEY_ID, key))
    }

    /// Creates a cipher initialized with a single 256-bit key at `key_id`.
    pub fn from_key(key_id: u32, key: Zeroizing<[u8; UPLOAD_SESSION_KEY_LEN]>) -> Self {
        let mut keys = BTreeMap::new();
        keys.insert(key_id, key);
        Self {
            state: RwLock::new(KeyringState {
                active_key_id: key_id,
                keys,
            }),
        }
    }

    /// Creates a cipher from a raw 32-byte key slice at `key_id`.
    pub fn from_key_bytes(key_id: u32, key_bytes: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; UPLOAD_SESSION_KEY_LEN] =
            key_bytes
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyLength {
                    expected: UPLOAD_SESSION_KEY_LEN,
                    actual: key_bytes.len(),
                })?;
        let key = Zeroizing::new(arr);
        Ok(Self::from_key(key_id, key))
    }

    /// Creates a cipher from an explicit `active_key_id` and retained decryption keyring.
    ///
    /// Rejects keyrings where `active_key_id` is absent or where any retained `key_id` exceeds
    /// `active_key_id` (preserving strictly monotonic key rotation IDs).
    pub fn from_keyring(
        active_key_id: u32,
        keys: BTreeMap<u32, Zeroizing<[u8; UPLOAD_SESSION_KEY_LEN]>>,
    ) -> Result<Self, CryptoError> {
        if !keys.contains_key(&active_key_id) || keys.keys().any(|&id| id > active_key_id) {
            return Err(CryptoError::InvalidKeyringState { active_key_id });
        }
        Ok(Self {
            state: RwLock::new(KeyringState {
                active_key_id,
                keys,
            }),
        })
    }

    /// Returns the currently active `key_id` used for new encryptions.
    pub fn active_key_id(&self) -> Result<u32, CryptoError> {
        let guard = self.state.read().map_err(|_| CryptoError::LockPoisoned)?;
        Ok(guard.active_key_id)
    }

    /// Returns all currently retained key identifiers in ascending order (always includes
    /// [`Self::active_key_id`]).
    pub fn retained_key_ids(&self) -> Result<Vec<u32>, CryptoError> {
        let guard = self.state.read().map_err(|_| CryptoError::LockPoisoned)?;
        Ok(guard.keys.keys().copied().collect())
    }

    /// Rotates to a newly generated 256-bit CSPRNG key, incrementing `active_key_id` by 1 while
    /// retaining prior keys for decrypting in-flight `resumable` rows until superseded/cleared.
    pub fn rotate_key(&self) -> Result<u32, CryptoError> {
        let new_key = generate_random_key()?;
        self.rotate_with_key(new_key)
    }

    /// Rotates to an explicit 256-bit key, incrementing `active_key_id` by 1 while retaining
    /// prior keys for decrypting in-flight `resumable` rows.
    pub fn rotate_with_key(
        &self,
        new_key: Zeroizing<[u8; UPLOAD_SESSION_KEY_LEN]>,
    ) -> Result<u32, CryptoError> {
        let mut guard = self.state.write().map_err(|_| CryptoError::LockPoisoned)?;
        let next_key_id = guard
            .active_key_id
            .checked_add(1)
            .ok_or(CryptoError::KeyIdExhausted)?;
        guard.keys.insert(next_key_id, new_key);
        guard.active_key_id = next_key_id;
        Ok(next_key_id)
    }

    /// Retires and zeroizes a specific historical `key_id`, refusing to drop the active key.
    ///
    /// Returns `Ok(true)` if the key existed and was removed, or `Ok(false)` if it was already
    /// absent.
    pub fn retire_key(&self, key_id: u32) -> Result<bool, CryptoError> {
        let mut guard = self.state.write().map_err(|_| CryptoError::LockPoisoned)?;
        if key_id == guard.active_key_id {
            return Err(CryptoError::CannotRetireActiveKey { key_id });
        }
        Ok(guard.keys.remove(&key_id).is_some())
    }

    /// Drops and zeroizes every historical key whose `key_id` is neither `active_key_id` nor
    /// present in `in_use_key_ids` (e.g. collected via [`Self::inspect_envelope_header`] over
    /// all remaining `resumable` rows).
    ///
    /// Returns the removed `key_id`s in ascending order.
    pub fn prune_unused_keys(
        &self,
        in_use_key_ids: &HashSet<u32>,
    ) -> Result<Vec<u32>, CryptoError> {
        let mut guard = self.state.write().map_err(|_| CryptoError::LockPoisoned)?;
        let active = guard.active_key_id;
        let to_remove: Vec<u32> = guard
            .keys
            .keys()
            .copied()
            .filter(|id| *id != active && !in_use_key_ids.contains(id))
            .collect();
        for id in &to_remove {
            guard.keys.remove(id);
        }
        Ok(to_remove)
    }

    /// Parses the leading 5-byte `(version, key_id)` envelope header without decrypting.
    ///
    /// Rejects truncated envelopes (`< 33` bytes) and unsupported envelope versions (`!= 0x01`).
    pub fn inspect_envelope_header(envelope: &[u8]) -> Result<EnvelopeHeader, CryptoError> {
        if envelope.len() < UPLOAD_SESSION_MIN_ENVELOPE_LEN {
            return Err(CryptoError::EnvelopeTooShort {
                actual: envelope.len(),
                minimum: UPLOAD_SESSION_MIN_ENVELOPE_LEN,
            });
        }
        let version = envelope[0];
        if version != UPLOAD_SESSION_ENVELOPE_VERSION {
            return Err(CryptoError::UnsupportedEnvelopeVersion {
                found: version,
                expected: UPLOAD_SESSION_ENVELOPE_VERSION,
            });
        }
        let key_id = u32::from_be_bytes([envelope[1], envelope[2], envelope[3], envelope[4]]);
        Ok(EnvelopeHeader { version, key_id })
    }

    /// Encrypts `upload_session_url` under the current active key using a fresh 12-byte CSPRNG
    /// nonce and header-authenticated AAD bound to `(job_id, run_id, op_id)`.
    pub fn encrypt(
        &self,
        job_id: &str,
        run_id: &str,
        op_id: &str,
        upload_session_url: &SecretString,
    ) -> Result<Vec<u8>, CryptoError> {
        let (envelope, _key_id) =
            self.encrypt_inner(job_id, run_id, op_id, upload_session_url, None)?;
        Ok(envelope)
    }

    /// Decrypts and authenticates `envelope` against `(job_id, run_id, op_id)` AAD using the
    /// key identified by the envelope's `key_id` header.
    pub fn decrypt(
        &self,
        job_id: &str,
        run_id: &str,
        op_id: &str,
        envelope: &[u8],
    ) -> Result<SecretString, CryptoError> {
        // Validate UUIDs up front so delimiter injection or malformed identifiers always fail.
        validate_canonical_uuid("job_id", job_id)?;
        validate_canonical_uuid("run_id", run_id)?;
        validate_canonical_uuid("op_id", op_id)?;

        let header = Self::inspect_envelope_header(envelope)?;
        let aad = build_upload_session_aad(header.version, header.key_id, job_id, run_id, op_id)?;

        let nonce_bytes: [u8; UPLOAD_SESSION_NONCE_LEN] = envelope
            [UPLOAD_SESSION_HEADER_LEN..UPLOAD_SESSION_HEADER_LEN + UPLOAD_SESSION_NONCE_LEN]
            .try_into()
            .map_err(|_| CryptoError::EnvelopeTooShort {
                actual: envelope.len(),
                minimum: UPLOAD_SESSION_MIN_ENVELOPE_LEN,
            })?;
        let ciphertext_and_tag = &envelope[UPLOAD_SESSION_HEADER_LEN + UPLOAD_SESSION_NONCE_LEN..];

        let plaintext = {
            let guard = self.state.read().map_err(|_| CryptoError::LockPoisoned)?;
            let key_material = guard
                .keys
                .get(&header.key_id)
                .ok_or(CryptoError::UnknownKeyId {
                    key_id: header.key_id,
                })?;
            let cipher = ChaCha20Poly1305::new(&Key::from(**key_material));
            let nonce = Nonce::from(nonce_bytes);
            let raw_plaintext = cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: ciphertext_and_tag,
                        aad: &aad,
                    },
                )
                .map_err(|_| CryptoError::DecryptionFailed)?;
            Zeroizing::new(raw_plaintext)
        };

        let utf8 = match String::from_utf8(plaintext.to_vec()) {
            Ok(s) => s,
            Err(err) => {
                // Zeroize the rejected buffer before dropping.
                let _wiped = Zeroizing::new(err.into_bytes());
                return Err(CryptoError::InvalidUtf8);
            }
        };
        Ok(SecretString::from(utf8))
    }

    /// Re-encrypts a prior run's `resumable` envelope for adoption into `(new_run_id, new_op_id)`.
    ///
    /// Decrypts `old_envelope` under `(job_id, old_run_id, old_op_id)` (supporting retained
    /// rotated keys), then re-encrypts the plaintext under the current `active_key_id`, a fresh
    /// random 12-byte CSPRNG nonce (distinct from the prior nonce), and the new
    /// `(job_id, new_run_id, new_op_id)` AAD (`docs/specs/security.md` §9.3,
    /// `docs/specs/state.md` §7.4).
    pub fn reencrypt_for_adoption(
        &self,
        job_id: &str,
        old_run_id: &str,
        old_op_id: &str,
        old_envelope: &[u8],
        new_run_id: &str,
        new_op_id: &str,
    ) -> Result<AdoptedUploadSession, CryptoError> {
        validate_canonical_uuid("job_id", job_id)?;
        validate_canonical_uuid("run_id", old_run_id)?;
        validate_canonical_uuid("op_id", old_op_id)?;
        validate_canonical_uuid("run_id", new_run_id)?;
        validate_canonical_uuid("op_id", new_op_id)?;

        if old_run_id == new_run_id || old_op_id == new_op_id {
            return Err(CryptoError::SameAdoptionTarget);
        }

        let upload_session_url = self.decrypt(job_id, old_run_id, old_op_id, old_envelope)?;
        let old_nonce: [u8; UPLOAD_SESSION_NONCE_LEN] = old_envelope
            [UPLOAD_SESSION_HEADER_LEN..UPLOAD_SESSION_HEADER_LEN + UPLOAD_SESSION_NONCE_LEN]
            .try_into()
            .map_err(|_| CryptoError::EnvelopeTooShort {
                actual: old_envelope.len(),
                minimum: UPLOAD_SESSION_MIN_ENVELOPE_LEN,
            })?;

        let (envelope, key_id) = self.encrypt_inner(
            job_id,
            new_run_id,
            new_op_id,
            &upload_session_url,
            Some(&old_nonce),
        )?;

        Ok(AdoptedUploadSession {
            envelope,
            upload_session_url,
            key_id,
        })
    }

    /// Serializes the full active + retained keyring into a redacted [`SecretString`] suitable
    /// for persistence in any [`SecretStore`].
    pub fn to_secret_string(&self) -> Result<SecretString, CryptoError> {
        let guard = self.state.read().map_err(|_| CryptoError::LockPoisoned)?;
        let mut encoded_keys = BTreeMap::new();
        for (&key_id, key_bytes) in &guard.keys {
            encoded_keys.insert(key_id.to_string(), encode_hex(key_bytes.as_slice()));
        }
        let payload = SerializedKeyring {
            version: KEYRING_FORMAT_VERSION,
            active_key_id: guard.active_key_id,
            keys: encoded_keys,
        };
        let json = serde_json::to_string(&payload).map_err(|_| {
            CryptoError::Serialization("failed to serialize upload session keyring".to_owned())
        })?;
        // `payload` drops here and zeroizes every temporary hex key string.
        Ok(SecretString::from(json))
    }

    /// Deserializes and validates an [`UploadSessionCipher`] keyring from a [`SecretString`].
    pub fn from_secret_string(secret: &SecretString) -> Result<Self, CryptoError> {
        let payload: SerializedKeyring =
            serde_json::from_str(secret.expose_secret()).map_err(|_| {
                CryptoError::Serialization("malformed upload session keyring JSON".to_owned())
            })?;

        if payload.version != KEYRING_FORMAT_VERSION {
            return Err(CryptoError::Serialization(format!(
                "unsupported upload session keyring version {}",
                payload.version
            )));
        }
        if payload.keys.is_empty() {
            return Err(CryptoError::Serialization(
                "upload session keyring contains no keys".to_owned(),
            ));
        }

        let mut decoded_keys: BTreeMap<u32, Zeroizing<[u8; UPLOAD_SESSION_KEY_LEN]>> =
            BTreeMap::new();
        for (raw_id, hex_key) in &payload.keys {
            let key_id: u32 = raw_id.parse().map_err(|_| {
                CryptoError::Serialization("invalid key_id in serialized keyring".to_owned())
            })?;
            if key_id.to_string() != *raw_id {
                return Err(CryptoError::Serialization(
                    "non-canonical key_id representation in serialized keyring".to_owned(),
                ));
            }
            let decoded = decode_hex_key(hex_key)?;
            if decoded_keys.insert(key_id, decoded).is_some() {
                return Err(CryptoError::Serialization(
                    "duplicate key_id in serialized keyring".to_owned(),
                ));
            }
        }

        Self::from_keyring(payload.active_key_id, decoded_keys)
    }

    /// Loads the persisted [`UploadSessionCipher`] keyring from `store` under
    /// [`UPLOAD_SESSION_KEYRING_SECRET_KEY`], returning `Ok(None)` if not yet initialized.
    pub async fn load_from_store(store: &dyn SecretStore) -> Result<Option<Self>, RunnerError> {
        Self::load_from_store_with_key(store, UPLOAD_SESSION_KEYRING_SECRET_KEY).await
    }

    /// Loads a persisted [`UploadSessionCipher`] keyring from `store` under `secret_key`.
    pub async fn load_from_store_with_key(
        store: &dyn SecretStore,
        secret_key: &str,
    ) -> Result<Option<Self>, RunnerError> {
        let Some(secret) = store.get_secret(secret_key).await? else {
            return Ok(None);
        };
        let cipher = Self::from_secret_string(&secret)?;
        Ok(Some(cipher))
    }

    /// Persists this cipher's active + retained keyring into `store` under
    /// [`UPLOAD_SESSION_KEYRING_SECRET_KEY`].
    pub async fn save_to_store(&self, store: &dyn SecretStore) -> Result<(), RunnerError> {
        self.save_to_store_with_key(store, UPLOAD_SESSION_KEYRING_SECRET_KEY)
            .await
    }

    /// Persists this cipher's active + retained keyring into `store` under `secret_key`.
    pub async fn save_to_store_with_key(
        &self,
        store: &dyn SecretStore,
        secret_key: &str,
    ) -> Result<(), RunnerError> {
        let secret = self.to_secret_string()?;
        store.set_secret(secret_key, secret).await?;
        Ok(())
    }

    /// Loads the keyring from `store` under [`UPLOAD_SESSION_KEYRING_SECRET_KEY`], or generates
    /// and persists a fresh `key_id = 1` keyring when absent.
    pub async fn load_or_generate_in_store(store: &dyn SecretStore) -> Result<Self, RunnerError> {
        if let Some(existing) = Self::load_from_store(store).await? {
            return Ok(existing);
        }
        let fresh = Self::generate()?;
        fresh.save_to_store(store).await?;
        Ok(fresh)
    }

    fn encrypt_inner(
        &self,
        job_id: &str,
        run_id: &str,
        op_id: &str,
        upload_session_url: &SecretString,
        avoid_nonce: Option<&[u8; UPLOAD_SESSION_NONCE_LEN]>,
    ) -> Result<(Vec<u8>, u32), CryptoError> {
        validate_canonical_uuid("job_id", job_id)?;
        validate_canonical_uuid("run_id", run_id)?;
        validate_canonical_uuid("op_id", op_id)?;

        let mut nonce_bytes = generate_random_nonce()?;
        if let Some(previous) = avoid_nonce {
            while &nonce_bytes == previous {
                nonce_bytes = generate_random_nonce()?;
            }
        }

        let (key_id, ciphertext) = {
            let guard = self.state.read().map_err(|_| CryptoError::LockPoisoned)?;
            let active_key_id = guard.active_key_id;
            let key_material = guard
                .keys
                .get(&active_key_id)
                .ok_or(CryptoError::InvalidKeyringState { active_key_id })?;
            let aad = build_upload_session_aad(
                UPLOAD_SESSION_ENVELOPE_VERSION,
                active_key_id,
                job_id,
                run_id,
                op_id,
            )?;
            let cipher = ChaCha20Poly1305::new(&Key::from(**key_material));
            let nonce = Nonce::from(nonce_bytes);
            let ct = cipher
                .encrypt(
                    &nonce,
                    Payload {
                        msg: upload_session_url.expose_secret().as_bytes(),
                        aad: &aad,
                    },
                )
                .map_err(|_| CryptoError::EncryptionFailed)?;
            (active_key_id, ct)
        };

        let mut envelope = Vec::with_capacity(
            UPLOAD_SESSION_HEADER_LEN + UPLOAD_SESSION_NONCE_LEN + ciphertext.len(),
        );
        envelope.push(UPLOAD_SESSION_ENVELOPE_VERSION);
        envelope.extend_from_slice(&key_id.to_be_bytes());
        envelope.extend_from_slice(&nonce_bytes);
        envelope.extend_from_slice(&ciphertext);
        Ok((envelope, key_id))
    }
}

impl UploadSessionProtector for UploadSessionCipher {
    fn seal(
        &self,
        job_id: &str,
        run_id: &str,
        op_id: &str,
        upload_session_url: &SecretString,
    ) -> Result<Vec<u8>, RunnerError> {
        self.encrypt(job_id, run_id, op_id, upload_session_url)
            .map_err(RunnerError::from)
    }

    fn unseal(
        &self,
        job_id: &str,
        run_id: &str,
        op_id: &str,
        envelope: &[u8],
    ) -> Result<SecretString, RunnerError> {
        self.decrypt(job_id, run_id, op_id, envelope)
            .map_err(RunnerError::from)
    }
}

/// Strictly validates that `value` is a canonical lowercase hyphenated UUID
/// (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
///
/// Rejects uppercase hex, braced, URN, non-hyphenated, whitespace-padded, or delimiter-injected
/// strings to prevent AAD ambiguity and cross-field smuggling.
pub fn validate_canonical_uuid(field: &'static str, value: &str) -> Result<Uuid, CryptoError> {
    let bytes = value.as_bytes();
    if bytes.len() != CANONICAL_UUID_LEN {
        return Err(CryptoError::InvalidUuid { field });
    }
    for (idx, &byte) in bytes.iter().enumerate() {
        let is_hyphen = matches!(idx, 8 | 13 | 18 | 23);
        if is_hyphen {
            if byte != b'-' {
                return Err(CryptoError::InvalidUuid { field });
            }
        } else if !matches!(byte, b'0'..=b'9' | b'a'..=b'f') {
            return Err(CryptoError::InvalidUuid { field });
        }
    }
    Uuid::parse_str(value).map_err(|_| CryptoError::InvalidUuid { field })
}

/// Builds the exact mandatory §9.3 AEAD Associated Data (AAD) byte string:
///
/// `"sumsync:transfer_journal:upload_session_url:v1:" || version (1B) || key_id (4B BE) || ":" || job_id || ":" || run_id || ":" || op_id`
pub fn build_upload_session_aad(
    version: u8,
    key_id: u32,
    job_id: &str,
    run_id: &str,
    op_id: &str,
) -> Result<Vec<u8>, CryptoError> {
    validate_canonical_uuid("job_id", job_id)?;
    validate_canonical_uuid("run_id", run_id)?;
    validate_canonical_uuid("op_id", op_id)?;

    let mut aad = Vec::with_capacity(
        UPLOAD_SESSION_AAD_PREFIX.len()
            + UPLOAD_SESSION_HEADER_LEN
            + 3
            + job_id.len()
            + run_id.len()
            + op_id.len(),
    );
    aad.extend_from_slice(UPLOAD_SESSION_AAD_PREFIX);
    aad.push(version);
    aad.extend_from_slice(&key_id.to_be_bytes());
    aad.push(b':');
    aad.extend_from_slice(job_id.as_bytes());
    aad.push(b':');
    aad.extend_from_slice(run_id.as_bytes());
    aad.push(b':');
    aad.extend_from_slice(op_id.as_bytes());
    Ok(aad)
}

#[derive(Serialize, Deserialize)]
struct SerializedKeyring {
    version: u8,
    active_key_id: u32,
    keys: BTreeMap<String, String>,
}

impl Drop for SerializedKeyring {
    fn drop(&mut self) {
        for hex_key in self.keys.values_mut() {
            hex_key.zeroize();
        }
    }
}

fn generate_random_key() -> Result<Zeroizing<[u8; UPLOAD_SESSION_KEY_LEN]>, CryptoError> {
    let mut key = Zeroizing::new([0u8; UPLOAD_SESSION_KEY_LEN]);
    getrandom::fill(key.as_mut()).map_err(|err| CryptoError::RngFailed(err.to_string()))?;
    Ok(key)
}

fn generate_random_nonce() -> Result<[u8; UPLOAD_SESSION_NONCE_LEN], CryptoError> {
    let mut nonce = [0u8; UPLOAD_SESSION_NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|err| CryptoError::RngFailed(err.to_string()))?;
    Ok(nonce)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

fn decode_hex_key(hex: &str) -> Result<Zeroizing<[u8; UPLOAD_SESSION_KEY_LEN]>, CryptoError> {
    let bytes = hex.as_bytes();
    if bytes.len() != UPLOAD_SESSION_KEY_LEN * 2 {
        return Err(CryptoError::Serialization(
            "serialized key has invalid hex length".to_owned(),
        ));
    }
    let mut out = Zeroizing::new([0u8; UPLOAD_SESSION_KEY_LEN]);
    for (idx, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0]).ok_or_else(|| {
            CryptoError::Serialization("serialized key contains non-hex character".to_owned())
        })?;
        let lo = hex_nibble(chunk[1]).ok_or_else(|| {
            CryptoError::Serialization("serialized key contains non-hex character".to_owned())
        })?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const JOB_ID: &str = "11111111-1111-4111-8111-111111111111";
    const RUN_ID_1: &str = "22222222-2222-4222-8222-222222222222";
    const OP_ID_1: &str = "33333333-3333-4333-8333-333333333333";
    const RUN_ID_2: &str = "44444444-4444-4444-8444-444444444444";
    const OP_ID_2: &str = "55555555-5555-4555-8555-555555555555";

    #[test]
    fn aad_layout_matches_section_9_3_verbatim() {
        let aad = build_upload_session_aad(0x01, 0x0102_0304, JOB_ID, RUN_ID_1, OP_ID_1).unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(b"sumsync:transfer_journal:upload_session_url:v1:");
        expected.push(0x01);
        expected.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
        expected.push(b':');
        expected.extend_from_slice(JOB_ID.as_bytes());
        expected.push(b':');
        expected.extend_from_slice(RUN_ID_1.as_bytes());
        expected.push(b':');
        expected.extend_from_slice(OP_ID_1.as_bytes());
        assert_eq!(aad, expected);
        assert_eq!(aad.len(), 163);
    }

    #[test]
    fn canonical_uuid_validation_rejects_non_canonical_and_delimiter_injection() {
        assert!(validate_canonical_uuid("job_id", JOB_ID).is_ok());

        let invalid_cases = [
            "",
            "not-a-uuid",
            "11111111-1111-4111-8111-11111111111A", // uppercase
            "11111111111141118111111111111111",     // unhyphenated
            "{11111111-1111-4111-8111-111111111111}", // braced
            "urn:uuid:11111111-1111-4111-8111-111111111111", // URN
            "11111111-1111-4111-8111-111111111111:extra", // colon injection
            "11111111:1111-4111-8111-111111111111", // colon in hyphen slot
            " 11111111-1111-4111-8111-111111111111", // leading whitespace
            "11111111-1111-4111-8111-111111111111\n", // trailing newline
            "11111111-1111-4111-8111-11111111111g", // non-hex
        ];
        for bad in invalid_cases {
            assert_eq!(
                validate_canonical_uuid("job_id", bad),
                Err(CryptoError::InvalidUuid { field: "job_id" }),
                "must reject invalid UUID {bad:?}"
            );
        }
    }

    #[test]
    fn round_trip_and_wire_layout() {
        let cipher = UploadSessionCipher::from_key(7, Zeroizing::new([0x42; 32]));
        let url = SecretString::from("https://graph.microsoft.com/v1.0/uploadSession?sig=secret");
        let envelope = cipher.encrypt(JOB_ID, RUN_ID_1, OP_ID_1, &url).unwrap();

        assert_eq!(
            envelope.len(),
            UPLOAD_SESSION_MIN_ENVELOPE_LEN + url.expose_secret().len()
        );
        assert_eq!(envelope[0], UPLOAD_SESSION_ENVELOPE_VERSION);
        assert_eq!(&envelope[1..5], &7u32.to_be_bytes());
        assert!(!envelope.windows(6).any(|w| w == b"secret"));

        let header = UploadSessionCipher::inspect_envelope_header(&envelope).unwrap();
        assert_eq!(
            header,
            EnvelopeHeader {
                version: 0x01,
                key_id: 7,
            }
        );

        let decrypted = cipher
            .decrypt(JOB_ID, RUN_ID_1, OP_ID_1, &envelope)
            .unwrap();
        assert_eq!(decrypted.expose_secret(), url.expose_secret());
    }

    #[test]
    fn reencrypt_for_adoption_rejects_same_run_or_same_op() {
        let cipher = UploadSessionCipher::generate().unwrap();
        let url = SecretString::from("https://upload.example.test/session/abc");
        let env = cipher.encrypt(JOB_ID, RUN_ID_1, OP_ID_1, &url).unwrap();

        assert_eq!(
            cipher
                .reencrypt_for_adoption(JOB_ID, RUN_ID_1, OP_ID_1, &env, RUN_ID_1, OP_ID_2)
                .unwrap_err(),
            CryptoError::SameAdoptionTarget
        );
        assert_eq!(
            cipher
                .reencrypt_for_adoption(JOB_ID, RUN_ID_1, OP_ID_1, &env, RUN_ID_2, OP_ID_1)
                .unwrap_err(),
            CryptoError::SameAdoptionTarget
        );

        let adopted = cipher
            .reencrypt_for_adoption(JOB_ID, RUN_ID_1, OP_ID_1, &env, RUN_ID_2, OP_ID_2)
            .unwrap();
        assert_ne!(adopted.envelope, env);
        assert_ne!(&adopted.envelope[5..17], &env[5..17]);
        assert_eq!(
            adopted.upload_session_url.expose_secret(),
            url.expose_secret()
        );
        assert_eq!(
            cipher
                .decrypt(JOB_ID, RUN_ID_2, OP_ID_2, &adopted.envelope)
                .unwrap()
                .expose_secret(),
            url.expose_secret()
        );
        assert_eq!(
            cipher
                .decrypt(JOB_ID, RUN_ID_1, OP_ID_1, &adopted.envelope)
                .unwrap_err(),
            CryptoError::DecryptionFailed
        );
    }

    #[test]
    fn key_id_exhaustion_at_u32_max() {
        let cipher = UploadSessionCipher::from_key(u32::MAX, Zeroizing::new([0xAA; 32]));
        assert_eq!(
            cipher.rotate_key().unwrap_err(),
            CryptoError::KeyIdExhausted
        );
    }

    #[test]
    fn serialized_keyring_rejects_non_canonical_and_out_of_bounds_key_ids() {
        let bad_non_canonical = SecretString::from(format!(
            r#"{{"version":1,"active_key_id":1,"keys":{{"01":"{}"}}}}"#,
            "11".repeat(32)
        ));
        assert!(matches!(
            UploadSessionCipher::from_secret_string(&bad_non_canonical),
            Err(CryptoError::Serialization(_))
        ));

        let bad_future_key = SecretString::from(format!(
            r#"{{"version":1,"active_key_id":1,"keys":{{"1":"{}","2":"{}"}}}}"#,
            "11".repeat(32),
            "22".repeat(32)
        ));
        assert_eq!(
            UploadSessionCipher::from_secret_string(&bad_future_key).unwrap_err(),
            CryptoError::InvalidKeyringState { active_key_id: 1 }
        );
    }
}
