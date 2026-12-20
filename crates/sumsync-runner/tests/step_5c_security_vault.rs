//! Step 5c Integration & Property Tests (`docs/specs/security.md` §9.2–§9.3, Issue #40):
//!
//! 1. Header-authenticated AEAD `ChaCha20-Poly1305` upload-session envelopes (`UploadSessionCipher`)
//! 2. Key rotation, retirement/pruning, and cross-run `resumable` adoption re-encryption
//! 3. End-to-end Step 5b + Step 5c `sync_endpoints` resumable adoption across key rotation,
//!    vault reload, and historical key pruning
//! 4. Headless `DaemonUnlockSource` (`LoadCredential=`, `SUMSYNC_KEYFILE`, explicit keyfile, `Auto`)
//! 5. Defensive keyfile & vault I/O (symlinks, non-regular files, Unix `0600`/`0400` permissions,
//!    undersized/oversized bounds, tampered headers/ciphertexts, atomic updates)
//! 6. Secret redaction (`Debug` / `Display` / on-disk ciphertext hygiene)
//! 7. `proptest` suites for AEAD envelope and encrypted vault invariants

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use proptest::prelude::*;
use secrecy::{ExposeSecret, SecretString};
use sumsync_model::{
    ContentHash, DeltaItem, EndpointCapabilities, ExpectedEntryState, FileEntry, HashAlgorithm,
    JobConfig, JournalStatus, RelPath, RootInfo, SyncMode, VerifyPolicy, VersioningPolicy,
};
use sumsync_runner::crypto::{
    UPLOAD_SESSION_ENVELOPE_VERSION, UPLOAD_SESSION_HEADER_LEN, UPLOAD_SESSION_MIN_ENVELOPE_LEN,
    UPLOAD_SESSION_NONCE_LEN, UPLOAD_SESSION_TAG_LEN, build_upload_session_aad,
};
use sumsync_runner::{
    CryptoError, DEFAULT_SYSTEMD_CREDENTIAL_NAME, DaemonUnlockSource, EncryptedFileSecretStore,
    EnvelopeHeader, KEYFILE_ENV, MAX_KEYFILE_BYTES, MAX_VAULT_FILE_BYTES, MIN_KEYFILE_BYTES,
    SYSTEMD_CREDENTIALS_DIR_ENV, SyncOptions, UnlockSourceKind, UploadSessionCipher,
    UploadSessionProtector, VAULT_FORMAT_VERSION, VAULT_MAGIC, VaultError, VaultMasterKey,
    sync_endpoints,
};
use sumsync_state::{NewJob, RunStatus, StateStore};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, MemoryEndpoint, MemorySecretStore, PreCommitHook,
    ResumeContext, ScanResult, SecretStore, StorageEndpoint, StorageError, WriteReceipt,
};
use tokio::io::AsyncReadExt;
use uuid::Uuid;
use zeroize::Zeroizing;

// ============================================================================
// Shared Test Helpers
// ============================================================================

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("sumsync-5c-{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).expect("create test temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_file_with_mode(path: &Path, bytes: &[u8], unix_mode: u32) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, bytes).expect("write test file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(unix_mode))
            .expect("set test file unix mode");
    }
    #[cfg(windows)]
    {
        if (unix_mode & !0o600) == 0 {
            sumsync_state::permissions::restrict_path_owner_only(path)
                .expect("harden Windows test file DACL");
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = unix_mode;
    }
}

fn make_env_lookup(vars: &[(&str, OsString)]) -> impl FnMut(&str) -> Option<OsString> {
    let map: HashMap<String, OsString> = vars
        .iter()
        .map(|(k, v)| ((*k).to_owned(), v.clone()))
        .collect();
    move |key: &str| map.get(key).cloned()
}

fn uuid_str() -> String {
    Uuid::new_v4().to_string()
}

fn rel(path: &str) -> RelPath {
    RelPath::new(path).expect("valid RelPath")
}

async fn read_endpoint_bytes(ep: &dyn StorageEndpoint, path: &RelPath) -> Vec<u8> {
    let mut reader = ep.read_stream(path, 0).await.expect("read_stream");
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).await.expect("read_to_end");
    buf
}

/// Resumable-upload wrapper over [`MemoryEndpoint`] used for end-to-end Step 5b + Step 5c
/// integration testing with real [`UploadSessionCipher`] AEAD sealing/unsealing.
struct ResumableCipherEndpoint {
    inner: Arc<MemoryEndpoint>,
    fail_after_bytes: Mutex<Option<u64>>,
    sessions: Mutex<BTreeMap<String, Vec<u8>>>,
    next_session_id: AtomicUsize,
    session_expires_ms: i64,
    resumed_calls: AtomicUsize,
}

impl ResumableCipherEndpoint {
    fn new(inner: Arc<MemoryEndpoint>, session_expires_ms: i64) -> Self {
        Self {
            inner,
            fail_after_bytes: Mutex::new(None),
            sessions: Mutex::new(BTreeMap::new()),
            next_session_id: AtomicUsize::new(1),
            session_expires_ms,
            resumed_calls: AtomicUsize::new(0),
        }
    }

    fn arm_fail_after_bytes(&self, limit: u64) {
        *self.fail_after_bytes.lock().unwrap() = Some(limit);
    }

    fn resumed_call_count(&self) -> usize {
        self.resumed_calls.load(Ordering::Acquire)
    }
}

impl fmt::Debug for ResumableCipherEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResumableCipherEndpoint")
            .field("id", &self.inner.id())
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl StorageEndpoint for ResumableCipherEndpoint {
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
        mut on_checkpoint: CheckpointCallback,
        before_commit: PreCommitHook,
    ) -> Result<WriteReceipt, StorageError> {
        let (session_url, mut buf) = if let Some(rctx) = resume_ctx {
            self.resumed_calls.fetch_add(1, Ordering::AcqRel);
            let url_key = rctx.upload_session_url.expose_secret().to_owned();
            let saved = self
                .sessions
                .lock()
                .unwrap()
                .get(&url_key)
                .cloned()
                .ok_or_else(|| StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: "resumable session not found".to_owned(),
                })?;
            assert_eq!(
                saved.len() as u64,
                rctx.bytes_transferred,
                "resumed offset must match stored session prefix"
            );
            (rctx.upload_session_url, saved)
        } else {
            let sid = self.next_session_id.fetch_add(1, Ordering::AcqRel);
            let url = SecretString::from(format!(
                "https://upload.sumsync.test/sessions/{sid}?sig=secret-session-{sid}"
            ));
            (url, Vec::new())
        };

        let url_key = session_url.expose_secret().to_owned();
        let fail_limit = self.fail_after_bytes.lock().unwrap().take();

        let mut chunk = vec![0u8; 256];
        let mut streamed_this_call = 0u64;
        loop {
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|e| StorageError::Transient(e.to_string()))?;
            if n == 0 {
                break;
            }
            if let Some(limit) = fail_limit
                && streamed_this_call.saturating_add(n as u64) >= limit
            {
                let take = usize::try_from(limit.saturating_sub(streamed_this_call))
                    .unwrap_or(0)
                    .min(n);
                buf.extend_from_slice(&chunk[..take]);
                self.sessions
                    .lock()
                    .unwrap()
                    .insert(url_key.clone(), buf.clone());
                on_checkpoint
                    .call(ResumeContext {
                        upload_session_url: session_url.clone(),
                        bytes_transferred: buf.len() as u64,
                        session_expires_ms: self.session_expires_ms,
                    })
                    .await?;
                return Err(StorageError::Transient(format!(
                    "simulated mid-stream drop after {limit} bytes"
                )));
            }
            buf.extend_from_slice(&chunk[..n]);
            streamed_this_call = streamed_this_call.saturating_add(n as u64);
            self.sessions
                .lock()
                .unwrap()
                .insert(url_key.clone(), buf.clone());
            on_checkpoint
                .call(ResumeContext {
                    upload_session_url: session_url.clone(),
                    bytes_transferred: buf.len() as u64,
                    session_expires_ms: self.session_expires_ms,
                })
                .await?;
        }

        self.sessions.lock().unwrap().remove(&url_key);
        let full_reader: BoxAsyncRead = Box::pin(Cursor::new(buf));
        self.inner
            .write_stream(
                op_id,
                path,
                total_size,
                mtime_ms,
                full_reader,
                expected_target,
                verify,
                None,
                CheckpointCallback::noop(),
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

    async fn enumerate_subtree_by_id(
        &self,
        folder_file_id: &str,
    ) -> Result<Vec<DeltaItem>, StorageError> {
        self.inner.enumerate_subtree_by_id(folder_file_id).await
    }

    async fn compute_hash(
        &self,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        self.inner.compute_hash(path, alg).await
    }

    async fn cleanup_temp_files(&self, op_id: Option<&str>) -> Result<usize, StorageError> {
        self.inner.cleanup_temp_files(op_id).await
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

// ============================================================================
// 1. AEAD Envelope Round-Trip, Nonce Uniqueness & Exhaustive Tamper Rejection
// ============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn aead_roundtrip_nonce_uniqueness_and_tamper_rejection() {
    let job_id = uuid_str();
    let run_id = uuid_str();
    let op_id = uuid_str();
    let other_job_id = uuid_str();
    let other_run_id = uuid_str();
    let other_op_id = uuid_str();

    let cipher = UploadSessionCipher::generate().unwrap();
    assert_eq!(cipher.active_key_id().unwrap(), 1);
    let url = SecretString::from(
        "https://sn3302.up.1drv.com/up/fe6987415ace7X4e1eF866337?authkey=!SecretToken_99",
    );

    // Nonce uniqueness across 64 identical encryptions.
    let mut seen_nonces = HashSet::new();
    let mut seen_envelopes = HashSet::new();
    let mut sample_envelope = Vec::new();
    for _ in 0..64 {
        let env = cipher.encrypt(&job_id, &run_id, &op_id, &url).unwrap();
        assert_eq!(env[0], UPLOAD_SESSION_ENVELOPE_VERSION);
        assert_eq!(&env[1..5], &1u32.to_be_bytes());
        assert_eq!(
            env.len(),
            UPLOAD_SESSION_MIN_ENVELOPE_LEN + url.expose_secret().len()
        );
        let nonce: [u8; UPLOAD_SESSION_NONCE_LEN] = env
            [UPLOAD_SESSION_HEADER_LEN..UPLOAD_SESSION_HEADER_LEN + UPLOAD_SESSION_NONCE_LEN]
            .try_into()
            .unwrap();
        assert!(seen_nonces.insert(nonce), "duplicate CSPRNG nonce detected");
        assert!(seen_envelopes.insert(env.clone()));
        let dec = cipher.decrypt(&job_id, &run_id, &op_id, &env).unwrap();
        assert_eq!(dec.expose_secret(), url.expose_secret());
        sample_envelope = env;
    }

    // Tampered version byte -> UnsupportedEnvelopeVersion.
    for bad_ver in [0x00u8, 0x02, 0xFF] {
        let mut tampered = sample_envelope.clone();
        tampered[0] = bad_ver;
        assert_eq!(
            cipher
                .decrypt(&job_id, &run_id, &op_id, &tampered)
                .unwrap_err(),
            CryptoError::UnsupportedEnvelopeVersion {
                found: bad_ver,
                expected: UPLOAD_SESSION_ENVELOPE_VERSION,
            }
        );
    }

    // Tampered key_id to unknown key -> UnknownKeyId.
    {
        let mut tampered = sample_envelope.clone();
        tampered[1..5].copy_from_slice(&999u32.to_be_bytes());
        assert_eq!(
            cipher
                .decrypt(&job_id, &run_id, &op_id, &tampered)
                .unwrap_err(),
            CryptoError::UnknownKeyId { key_id: 999 }
        );
    }

    // Tampered key_id to ANOTHER valid key (even with IDENTICAL raw key bytes!) MUST fail
    // authentication, proving header `key_id` is cryptographically bound inside AAD.
    {
        let same_raw_key = [0x77u8; 32];
        let mut keys = BTreeMap::new();
        keys.insert(1, Zeroizing::new(same_raw_key));
        keys.insert(2, Zeroizing::new(same_raw_key));
        let dual_same_cipher = UploadSessionCipher::from_keyring(2, keys).unwrap();
        let env_k2 = dual_same_cipher
            .encrypt(&job_id, &run_id, &op_id, &url)
            .unwrap();
        assert_eq!(
            UploadSessionCipher::inspect_envelope_header(&env_k2).unwrap(),
            EnvelopeHeader {
                version: 0x01,
                key_id: 2,
            }
        );

        let mut swapped_to_k1 = env_k2.clone();
        swapped_to_k1[1..5].copy_from_slice(&1u32.to_be_bytes());
        assert_eq!(
            dual_same_cipher
                .decrypt(&job_id, &run_id, &op_id, &swapped_to_k1)
                .unwrap_err(),
            CryptoError::DecryptionFailed,
            "swapping key_id in header must fail AAD auth even when raw key bytes match"
        );
    }

    // Tampered job_id, run_id, op_id, or cross-field swaps -> DecryptionFailed.
    assert_eq!(
        cipher
            .decrypt(&other_job_id, &run_id, &op_id, &sample_envelope)
            .unwrap_err(),
        CryptoError::DecryptionFailed
    );
    assert_eq!(
        cipher
            .decrypt(&job_id, &other_run_id, &op_id, &sample_envelope)
            .unwrap_err(),
        CryptoError::DecryptionFailed
    );
    assert_eq!(
        cipher
            .decrypt(&job_id, &run_id, &other_op_id, &sample_envelope)
            .unwrap_err(),
        CryptoError::DecryptionFailed
    );
    assert_eq!(
        cipher
            .decrypt(&job_id, &op_id, &run_id, &sample_envelope)
            .unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // Tampered nonce, ciphertext, or Poly1305 tag at EVERY byte position -> DecryptionFailed.
    for idx in UPLOAD_SESSION_HEADER_LEN..sample_envelope.len() {
        let mut tampered = sample_envelope.clone();
        tampered[idx] ^= 0x01;
        assert_eq!(
            cipher
                .decrypt(&job_id, &run_id, &op_id, &tampered)
                .unwrap_err(),
            CryptoError::DecryptionFailed,
            "flipping byte at offset {idx} must fail AEAD authentication"
        );
    }

    // Truncated envelopes -> EnvelopeTooShort.
    for len in [0usize, 1, 4, 5, 16, 17, 32] {
        assert_eq!(
            cipher
                .decrypt(&job_id, &run_id, &op_id, &sample_envelope[..len])
                .unwrap_err(),
            CryptoError::EnvelopeTooShort {
                actual: len,
                minimum: UPLOAD_SESSION_MIN_ENVELOPE_LEN,
            }
        );
    }

    // Valid AEAD envelope carrying invalid UTF-8 bytes -> InvalidUtf8.
    {
        let raw_key = [0x33u8; 32];
        let fixed_cipher = UploadSessionCipher::from_key(1, Zeroizing::new(raw_key));
        let aad = build_upload_session_aad(0x01, 1, &job_id, &run_id, &op_id).unwrap();
        let raw_cipher = ChaCha20Poly1305::new(&Key::from(raw_key));
        let nonce_bytes = [0x99u8; UPLOAD_SESSION_NONCE_LEN];
        let ct = raw_cipher
            .encrypt(
                &Nonce::from(nonce_bytes),
                Payload {
                    msg: &[0xFF, 0xFE, 0xFD][..],
                    aad: &aad,
                },
            )
            .unwrap();
        let mut env = Vec::new();
        env.push(0x01);
        env.extend_from_slice(&1u32.to_be_bytes());
        env.extend_from_slice(&nonce_bytes);
        env.extend_from_slice(&ct);
        assert_eq!(
            fixed_cipher
                .decrypt(&job_id, &run_id, &op_id, &env)
                .unwrap_err(),
            CryptoError::InvalidUtf8
        );
    }
}

// ============================================================================
// 2. Key Rotation, Key Pruning & Cross-Run Adoption Re-Encryption
// ============================================================================

#[test]
fn key_rotation_adoption_reencryption_and_key_pruning_lifecycle() {
    let job_id = uuid_str();
    let run1 = uuid_str();
    let op1 = uuid_str();
    let run2 = uuid_str();
    let op2 = uuid_str();
    let run3 = uuid_str();
    let op3 = uuid_str();

    let cipher = UploadSessionCipher::generate().unwrap();
    let url = SecretString::from("https://graph.microsoft.com/v1.0/uploadSession/abc-123");

    // Seal under key_id = 1.
    let env_run1 = cipher.encrypt(&job_id, &run1, &op1, &url).unwrap();
    assert_eq!(
        UploadSessionCipher::inspect_envelope_header(&env_run1)
            .unwrap()
            .key_id,
        1
    );

    // Rotate 1 -> 2 -> 3; historical keys 1 and 2 remain retained for in-flight rows.
    assert_eq!(cipher.rotate_key().unwrap(), 2);
    assert_eq!(cipher.rotate_key().unwrap(), 3);
    assert_eq!(cipher.active_key_id().unwrap(), 3);
    assert_eq!(cipher.retained_key_ids().unwrap(), vec![1, 2, 3]);

    // Prior key_id = 1 envelope still decrypts under Run 1's AAD.
    assert_eq!(
        cipher
            .decrypt(&job_id, &run1, &op1, &env_run1)
            .unwrap()
            .expose_secret(),
        url.expose_secret()
    );

    // Adoption re-encrypts from key_id = 1 / (run1, op1) -> active key_id = 3 / (run2, op2).
    let adopted = cipher
        .reencrypt_for_adoption(&job_id, &run1, &op1, &env_run1, &run2, &op2)
        .unwrap();
    assert_eq!(adopted.key_id, 3);
    assert_eq!(
        UploadSessionCipher::inspect_envelope_header(&adopted.envelope)
            .unwrap()
            .key_id,
        3
    );
    assert_ne!(
        &adopted.envelope
            [UPLOAD_SESSION_HEADER_LEN..UPLOAD_SESSION_HEADER_LEN + UPLOAD_SESSION_NONCE_LEN],
        &env_run1[UPLOAD_SESSION_HEADER_LEN..UPLOAD_SESSION_HEADER_LEN + UPLOAD_SESSION_NONCE_LEN],
        "adoption must use a fresh random 12-byte nonce"
    );
    assert_eq!(
        adopted.upload_session_url.expose_secret(),
        url.expose_secret()
    );
    assert_eq!(
        cipher
            .decrypt(&job_id, &run2, &op2, &adopted.envelope)
            .unwrap()
            .expose_secret(),
        url.expose_secret()
    );
    assert_eq!(
        cipher
            .decrypt(&job_id, &run1, &op1, &adopted.envelope)
            .unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // Refuses to retire active key_id = 3.
    assert_eq!(
        cipher.retire_key(3).unwrap_err(),
        CryptoError::CannotRetireActiveKey { key_id: 3 }
    );

    // Suppose one resumable row still uses key_id = 2 while key_id = 1 has none left.
    let mut still_in_use = HashSet::new();
    still_in_use.insert(2);
    let pruned = cipher.prune_unused_keys(&still_in_use).unwrap();
    assert_eq!(pruned, vec![1]);
    assert_eq!(cipher.retained_key_ids().unwrap(), vec![2, 3]);
    assert_eq!(
        cipher.decrypt(&job_id, &run1, &op1, &env_run1).unwrap_err(),
        CryptoError::UnknownKeyId { key_id: 1 }
    );

    // Retire remaining unused historical key 2 once all rows are cleared.
    let pruned_final = cipher.prune_unused_keys(&HashSet::new()).unwrap();
    assert_eq!(pruned_final, vec![2]);
    assert_eq!(cipher.retained_key_ids().unwrap(), vec![3]);
    assert!(!cipher.retire_key(2).unwrap());

    // Adopted envelope on active key_id = 3 still adopts forward cleanly.
    let adopted2 = cipher
        .reencrypt_for_adoption(&job_id, &run2, &op2, &adopted.envelope, &run3, &op3)
        .unwrap();
    assert_eq!(adopted2.key_id, 3);
    assert_eq!(
        cipher
            .decrypt(&job_id, &run3, &op3, &adopted2.envelope)
            .unwrap()
            .expose_secret(),
        url.expose_secret()
    );
}

// ============================================================================
// 3. End-to-End Integration: Encrypted Vault + Rotated Cipher + sync_endpoints
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn e2e_encrypted_vault_key_rotation_and_resumable_adoption_in_sync_endpoints() {
    let dir = TestDir::new("e2e-adopt");
    let creds_dir = dir.path().join("systemd-creds");
    let cred_path = creds_dir.join(DEFAULT_SYSTEMD_CREDENTIAL_NAME);
    write_file_with_mode(
        &cred_path,
        b"0123456789abcdef0123456789abcdef_systemd_key!",
        0o400,
    );

    let vault_path = dir.path().join("vault").join("secrets.vault");
    let unlock = DaemonUnlockSource::auto();
    let env_vars = vec![(
        SYSTEMD_CREDENTIALS_DIR_ENV,
        creds_dir.as_os_str().to_owned(),
    )];

    let vault =
        EncryptedFileSecretStore::open_with_env(&vault_path, &unlock, make_env_lookup(&env_vars))
            .unwrap();
    let cipher_v1 = Arc::new(vault.load_or_create_upload_session_cipher().unwrap());
    assert_eq!(cipher_v1.active_key_id().unwrap(), 1);

    // Set up job with canonical lowercase UUID `job_id` and resumable target endpoint.
    let job_id = uuid_str();
    let mut store = StateStore::open_in_memory().unwrap();
    let cfg = JobConfig {
        mode: SyncMode::Mirror,
        versioning: VersioningPolicy::PermanentDelete,
        ..JobConfig::default()
    };
    let job = store
        .create_job(&NewJob {
            job_id: job_id.clone(),
            name: "step5c-e2e".to_owned(),
            left_endpoint_json: r#"{"kind":"local","path":"/tmp/left"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/tmp/right"}"#.to_owned(),
            config: cfg,
            now_ms: 1_000,
        })
        .unwrap();
    let shared_store = Arc::new(Mutex::new(store));

    let payload = b"SumSync Step 5c AEAD resumable upload payload across key rotation!".repeat(64);
    let left_mem = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    left_mem
        .seed_file(&rel("archive.bin"), payload.clone(), 1_700_000_000_000)
        .unwrap();
    let right_mem = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::linux_ext4(),
    ));
    let right_resumable = Arc::new(ResumableCipherEndpoint::new(
        Arc::clone(&right_mem),
        2_000_000_000_000,
    ));

    let left_ep: Arc<dyn StorageEndpoint> = left_mem;
    let right_ep: Arc<dyn StorageEndpoint> =
        Arc::clone(&right_resumable) as Arc<dyn StorageEndpoint>;

    // Run 1: fails mid-upload after 1024 bytes, persisting a real `key_id = 1` AEAD envelope.
    right_resumable.arm_fail_after_bytes(1024);
    let protector_v1: Arc<dyn UploadSessionProtector> = cipher_v1.clone();
    let out1 = sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&left_ep),
        Arc::clone(&right_ep),
        SyncOptions {
            now_ms_override: Some(10_000),
            session_protector: Some(protector_v1),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(out1.run.status, RunStatus::Failed);

    let (run1_op_id, run1_enc, run1_url) = {
        let guard = shared_store.lock().unwrap();
        let ops = guard
            .list_journal_entries_for_run(&out1.run.run_id)
            .unwrap();
        assert_eq!(ops.len(), 1);
        let row = &ops[0];
        assert_eq!(row.status, JournalStatus::ReconcileRequired);
        assert_eq!(row.bytes_transferred, 1024);
        let enc = row
            .upload_session_url_enc
            .clone()
            .expect("interrupted chunked upload must carry AEAD envelope");
        assert!(
            !enc.windows(6).any(|w| w == b"https:"),
            "plaintext session URL must never appear in SQLite blob"
        );
        assert!(
            !enc.windows(14).any(|w| w == b"secret-session"),
            "session token must never appear in SQLite blob"
        );
        assert_eq!(
            UploadSessionCipher::inspect_envelope_header(&enc).unwrap(),
            EnvelopeHeader {
                version: UPLOAD_SESSION_ENVELOPE_VERSION,
                key_id: 1,
            }
        );
        let unsealed = cipher_v1
            .decrypt(&job_id, &row.run_id, &row.op_id, &enc)
            .unwrap();
        assert!(
            unsealed
                .expose_secret()
                .starts_with("https://upload.sumsync.test/sessions/")
        );
        (row.op_id.clone(), enc, unsealed.expose_secret().to_owned())
    };

    // Rotate key 1 -> 2, save to encrypted vault, drop handles, and reopen from disk.
    assert_eq!(cipher_v1.rotate_key().unwrap(), 2);
    vault.save_upload_session_cipher(&cipher_v1).unwrap();
    drop(vault);
    drop(cipher_v1);

    let reopened_vault =
        EncryptedFileSecretStore::open_with_env(&vault_path, &unlock, make_env_lookup(&env_vars))
            .unwrap();
    let cipher_v2 = Arc::new(
        reopened_vault
            .load_upload_session_cipher()
            .unwrap()
            .expect("keyring must persist across vault reopen"),
    );
    assert_eq!(cipher_v2.active_key_id().unwrap(), 2);
    assert_eq!(cipher_v2.retained_key_ids().unwrap(), vec![1, 2]);

    // Run 2: adopts Run 1's `key_id = 1` row, re-encrypts under `key_id = 2` + fresh nonce +
    // Run 2 AAD, marks Run 1 `Superseded` with `NULL`, and drops after another 1024 bytes so we
    // can inspect Run 2's freshly re-encrypted SQLite BLOB directly!
    right_resumable.arm_fail_after_bytes(1024);
    let protector_v2: Arc<dyn UploadSessionProtector> = cipher_v2.clone();
    let out2 = sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&left_ep),
        Arc::clone(&right_ep),
        SyncOptions {
            now_ms_override: Some(20_000),
            session_protector: Some(protector_v2),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(out2.run.status, RunStatus::Failed);
    assert_eq!(right_resumable.resumed_call_count(), 1);

    let (run2_op_id, in_use_key_ids) = {
        let guard = shared_store.lock().unwrap();
        let old_row = guard.get_journal_entry(&run1_op_id).unwrap().unwrap();
        assert_eq!(old_row.status, JournalStatus::Superseded);
        assert!(old_row.upload_session_url_enc.is_none());

        let run2_ops = guard
            .list_journal_entries_for_run(&out2.run.run_id)
            .unwrap();
        assert_eq!(run2_ops.len(), 1);
        let op2 = &run2_ops[0];
        assert_eq!(op2.resumed_from_op_id.as_deref(), Some(run1_op_id.as_str()));
        assert_eq!(op2.status, JournalStatus::ReconcileRequired);
        assert_eq!(op2.bytes_transferred, 2048);

        let enc2 = op2
            .upload_session_url_enc
            .as_deref()
            .expect("Run 2 interrupted upload must carry re-encrypted envelope");
        assert_eq!(
            UploadSessionCipher::inspect_envelope_header(enc2).unwrap(),
            EnvelopeHeader {
                version: UPLOAD_SESSION_ENVELOPE_VERSION,
                key_id: 2,
            }
        );
        assert_ne!(
            &enc2[UPLOAD_SESSION_HEADER_LEN..UPLOAD_SESSION_HEADER_LEN + UPLOAD_SESSION_NONCE_LEN],
            &run1_enc
                [UPLOAD_SESSION_HEADER_LEN..UPLOAD_SESSION_HEADER_LEN + UPLOAD_SESSION_NONCE_LEN],
            "adopted Run 2 envelope must carry a fresh random 12-byte nonce"
        );
        // Decrypts with Run 2's AAD to the exact same upload session URL, and rejects Run 1's AAD.
        assert_eq!(
            cipher_v2
                .decrypt(&job_id, &out2.run.run_id, &op2.op_id, enc2)
                .unwrap()
                .expose_secret(),
            run1_url
        );
        assert_eq!(
            cipher_v2
                .decrypt(&job_id, &out1.run.run_id, &run1_op_id, enc2)
                .unwrap_err(),
            CryptoError::DecryptionFailed
        );

        let mut in_use = HashSet::new();
        for status in [JournalStatus::Resumable, JournalStatus::ReconcileRequired] {
            for r in guard
                .list_journal_entries_by_status(&job_id, status)
                .unwrap()
            {
                if let Some(ref blob) = r.upload_session_url_enc {
                    in_use.insert(
                        UploadSessionCipher::inspect_envelope_header(blob)
                            .unwrap()
                            .key_id,
                    );
                }
            }
        }
        (op2.op_id.clone(), in_use)
    };

    // Because Run 1 was superseded and Run 2 migrated to key_id = 2, key_id = 1 is now safe to prune!
    assert_eq!(in_use_key_ids, HashSet::from([2]));
    let pruned = cipher_v2.prune_unused_keys(&in_use_key_ids).unwrap();
    assert_eq!(pruned, vec![1]);
    reopened_vault
        .save_upload_session_cipher(&cipher_v2)
        .unwrap();
    drop(reopened_vault);
    drop(cipher_v2);

    // Reload pruned vault (only key_id = 2 remains) and complete upload in Run 3!
    let final_vault =
        EncryptedFileSecretStore::open_with_env(&vault_path, &unlock, make_env_lookup(&env_vars))
            .unwrap();
    let cipher_pruned = Arc::new(final_vault.load_upload_session_cipher().unwrap().unwrap());
    assert_eq!(cipher_pruned.retained_key_ids().unwrap(), vec![2]);
    assert_eq!(
        cipher_pruned
            .decrypt(&job_id, &out1.run.run_id, &run1_op_id, &run1_enc)
            .unwrap_err(),
        CryptoError::UnknownKeyId { key_id: 1 }
    );

    let protector_pruned: Arc<dyn UploadSessionProtector> = cipher_pruned.clone();
    let out3 = sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&left_ep),
        Arc::clone(&right_ep),
        SyncOptions {
            now_ms_override: Some(30_000),
            session_protector: Some(protector_pruned),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(out3.run.status, RunStatus::Completed);
    assert_eq!(right_resumable.resumed_call_count(), 2);
    assert_eq!(
        read_endpoint_bytes(right_mem.as_ref(), &rel("archive.bin")).await,
        payload
    );

    let guard = shared_store.lock().unwrap();
    let op2_after = guard.get_journal_entry(&run2_op_id).unwrap().unwrap();
    assert_eq!(op2_after.status, JournalStatus::Superseded);
    assert!(op2_after.upload_session_url_enc.is_none());

    let run3_ops = guard
        .list_journal_entries_for_run(&out3.run.run_id)
        .unwrap();
    assert_eq!(run3_ops.len(), 1);
    assert_eq!(
        run3_ops[0].resumed_from_op_id.as_deref(),
        Some(run2_op_id.as_str())
    );
    assert_eq!(run3_ops[0].status, JournalStatus::Done);
    assert!(run3_ops[0].upload_session_url_enc.is_none());
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn tampered_resumable_envelope_aborts_stale_row_and_falls_back_cleanly() {
    let cipher = Arc::new(UploadSessionCipher::generate().unwrap());
    let job_id = uuid_str();
    let mut store = StateStore::open_in_memory().unwrap();
    let cfg = JobConfig {
        mode: SyncMode::Mirror,
        versioning: VersioningPolicy::PermanentDelete,
        ..JobConfig::default()
    };
    let job = store
        .create_job(&NewJob {
            job_id: job_id.clone(),
            name: "step5c-tamper".to_owned(),
            left_endpoint_json: r#"{"kind":"local","path":"/tmp/l"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/tmp/r"}"#.to_owned(),
            config: cfg,
            now_ms: 1_000,
        })
        .unwrap();
    let shared_store = Arc::new(Mutex::new(store));

    let payload = b"clean-recovery-after-corrupt-aead-envelope".repeat(64);
    let left_mem = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    left_mem
        .seed_file(&rel("doc.bin"), payload.clone(), 1_700_000_000_000)
        .unwrap();
    let right_mem = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::linux_ext4(),
    ));
    let right_resumable = Arc::new(ResumableCipherEndpoint::new(
        Arc::clone(&right_mem),
        2_000_000_000_000,
    ));
    right_resumable.arm_fail_after_bytes(256);

    let left_ep: Arc<dyn StorageEndpoint> = left_mem;
    let right_ep: Arc<dyn StorageEndpoint> =
        Arc::clone(&right_resumable) as Arc<dyn StorageEndpoint>;
    let protector: Arc<dyn UploadSessionProtector> = cipher.clone();

    let out1 = sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&left_ep),
        Arc::clone(&right_ep),
        SyncOptions {
            now_ms_override: Some(10_000),
            session_protector: Some(Arc::clone(&protector)),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(out1.run.status, RunStatus::Failed);

    // Corrupt 1 bit of the persisted AEAD Poly1305 tag directly in SQLite.
    let old_op_id = {
        let mut guard = shared_store.lock().unwrap();
        let rows = guard
            .list_journal_entries_for_run(&out1.run.run_id)
            .unwrap();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        let mut corrupted = row.upload_session_url_enc.clone().unwrap();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0x80;
        let lease = guard
            .acquire_lease(&job_id, "tamper-test", 30_000, 15_000)
            .unwrap();
        guard
            .mark_journal_resumable(
                &lease,
                &row.op_id,
                Some(&corrupted),
                2_000_000_000_000,
                256,
                None,
                15_000,
            )
            .unwrap();
        guard.release_lease(&lease).unwrap();
        row.op_id.clone()
    };

    // Run 2 fails to unseal the tampered envelope, aborts old row (clearing blob), and uploads fresh!
    let out2 = sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&left_ep),
        Arc::clone(&right_ep),
        SyncOptions {
            now_ms_override: Some(20_000),
            session_protector: Some(protector),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(out2.run.status, RunStatus::Completed);
    assert_eq!(
        right_resumable.resumed_call_count(),
        0,
        "tampered envelope must never be adopted"
    );
    assert_eq!(
        read_endpoint_bytes(right_mem.as_ref(), &rel("doc.bin")).await,
        payload
    );

    let guard = shared_store.lock().unwrap();
    let old_after = guard.get_journal_entry(&old_op_id).unwrap().unwrap();
    assert_eq!(old_after.status, JournalStatus::Aborted);
    assert!(old_after.upload_session_url_enc.is_none());
}

// ============================================================================
// 4. Headless DaemonUnlockSource (`LoadCredential=`, `SUMSYNC_KEYFILE`, `Auto`)
// ============================================================================

#[test]
fn daemon_unlock_source_resolution_precedence_and_errors() {
    let dir = TestDir::new("unlock-resolve");
    let creds_dir = dir.path().join("creds");
    let default_cred = creds_dir.join(DEFAULT_SYSTEMD_CREDENTIAL_NAME);
    let custom_cred = creds_dir.join("custom-key");
    let keyfile_path = dir.path().join("daemon.key");

    write_file_with_mode(&default_cred, &[0x11; 32], 0o400);
    write_file_with_mode(&custom_cred, &[0x22; 48], 0o400);
    write_file_with_mode(&keyfile_path, &[0x33; 64], 0o600);

    // 1. Auto prefers LoadCredential= over SUMSYNC_KEYFILE when both are present.
    let both_env = vec![
        (
            SYSTEMD_CREDENTIALS_DIR_ENV,
            creds_dir.as_os_str().to_owned(),
        ),
        (KEYFILE_ENV, keyfile_path.as_os_str().to_owned()),
    ];
    let resolved = DaemonUnlockSource::auto()
        .resolve_path_with_env(make_env_lookup(&both_env))
        .unwrap();
    assert_eq!(resolved.kind, UnlockSourceKind::SystemdCredential);
    assert_eq!(resolved.path, default_cred);

    // 2. Auto with custom credential name picks custom credential.
    let resolved_custom = DaemonUnlockSource::auto_with_credential("custom-key")
        .resolve_path_with_env(make_env_lookup(&both_env))
        .unwrap();
    assert_eq!(resolved_custom.kind, UnlockSourceKind::SystemdCredential);
    assert_eq!(resolved_custom.path, custom_cred);

    // 3. Auto falls back to SUMSYNC_KEYFILE when $CREDENTIALS_DIRECTORY lacks the named file.
    let resolved_fallback = DaemonUnlockSource::auto_with_credential("absent-cred")
        .resolve_path_with_env(make_env_lookup(&both_env))
        .unwrap();
    assert_eq!(resolved_fallback.kind, UnlockSourceKind::Keyfile);
    assert_eq!(resolved_fallback.path, keyfile_path);

    // 4. Auto uses SUMSYNC_KEYFILE when $CREDENTIALS_DIRECTORY is unset or empty.
    let keyfile_only_env = vec![
        (SYSTEMD_CREDENTIALS_DIR_ENV, OsString::new()),
        (KEYFILE_ENV, keyfile_path.as_os_str().to_owned()),
    ];
    let resolved_kf = DaemonUnlockSource::auto()
        .resolve_path_with_env(make_env_lookup(&keyfile_only_env))
        .unwrap();
    assert_eq!(resolved_kf.kind, UnlockSourceKind::Keyfile);
    assert_eq!(resolved_kf.path, keyfile_path);

    // 5. Auto fails with NoUnlockSourceConfigured when neither is available.
    assert!(matches!(
        DaemonUnlockSource::auto().resolve_path_with_env(make_env_lookup(&[])),
        Err(VaultError::NoUnlockSourceConfigured)
    ));
    let empty_creds_dir = dir.path().join("empty-creds");
    fs::create_dir_all(&empty_creds_dir).unwrap();
    assert!(matches!(
        DaemonUnlockSource::auto().resolve_path_with_env(make_env_lookup(&[(
            SYSTEMD_CREDENTIALS_DIR_ENV,
            empty_creds_dir.as_os_str().to_owned()
        )])),
        Err(VaultError::NoUnlockSourceConfigured)
    ));

    // 6. Explicit SystemdCredential & EnvKeyfile require their respective env vars.
    assert!(matches!(
        DaemonUnlockSource::systemd_default().resolve_path_with_env(make_env_lookup(&[])),
        Err(VaultError::MissingEnvVar {
            var: SYSTEMD_CREDENTIALS_DIR_ENV
        })
    ));
    assert!(matches!(
        DaemonUnlockSource::env_keyfile().resolve_path_with_env(make_env_lookup(&[])),
        Err(VaultError::MissingEnvVar { var: KEYFILE_ENV })
    ));

    // 7. Explicit Keyfile ignores env vars and opens directly.
    let explicit = DaemonUnlockSource::keyfile(&keyfile_path);
    let resolved_explicit = explicit
        .resolve_path_with_env(make_env_lookup(&[]))
        .unwrap();
    assert_eq!(resolved_explicit.kind, UnlockSourceKind::Keyfile);
    assert_eq!(resolved_explicit.path, keyfile_path);
    assert!(
        explicit
            .load_master_key_with_env(make_env_lookup(&[]))
            .is_ok()
    );

    // 8. Raw 32-byte keyfile ending with newline/space is preserved verbatim (no trimming).
    let binary_with_ws = dir.path().join("binary_ws.key");
    let mut raw32 = [0xABu8; MIN_KEYFILE_BYTES];
    raw32[30] = b' ';
    raw32[31] = b'\n';
    write_file_with_mode(&binary_with_ws, &raw32, 0o600);
    assert!(
        DaemonUnlockSource::keyfile(&binary_with_ws)
            .load_master_key()
            .is_ok()
    );
}

// ============================================================================
// 5. Defensive Keyfile & Vault I/O (Symlinks, Permissions, Bounds, Tampering)
// ============================================================================

#[test]
fn keyfile_length_and_non_regular_file_guards() {
    let dir = TestDir::new("keyfile-bounds");

    // Undersized keyfiles (0, 1, 31 bytes) rejected.
    for size in [0usize, 1, MIN_KEYFILE_BYTES - 1] {
        let path = dir.path().join(format!("short_{size}.key"));
        write_file_with_mode(&path, &vec![0x5A; size], 0o600);
        let err = DaemonUnlockSource::keyfile(&path)
            .load_master_key()
            .unwrap_err();
        assert!(
            matches!(
                err,
                VaultError::KeyMaterialTooShort {
                    actual,
                    minimum: MIN_KEYFILE_BYTES,
                    ..
                } if actual == size
            ),
            "expected KeyMaterialTooShort for size {size}, got {err:?}"
        );
    }

    // Exact boundary sizes (32 bytes and 4096 bytes) accepted.
    for size in [
        MIN_KEYFILE_BYTES,
        usize::try_from(MAX_KEYFILE_BYTES).unwrap(),
    ] {
        let path = dir.path().join(format!("exact_{size}.key"));
        write_file_with_mode(&path, &vec![0x7E; size], 0o600);
        assert!(
            DaemonUnlockSource::keyfile(&path).load_master_key().is_ok(),
            "exact boundary keyfile of {size} bytes must succeed"
        );
    }

    // Oversized keyfile (4097 bytes) rejected.
    let big_path = dir.path().join("oversized.key");
    write_file_with_mode(
        &big_path,
        &vec![0x99; usize::try_from(MAX_KEYFILE_BYTES).unwrap() + 1],
        0o600,
    );
    assert!(matches!(
        DaemonUnlockSource::keyfile(&big_path).load_master_key(),
        Err(VaultError::FileTooLarge {
            maximum: MAX_KEYFILE_BYTES,
            ..
        })
    ));

    // Directory passed as keyfile or vault path rejected as NotRegularFile.
    let sub_dir = dir.path().join("a-directory");
    fs::create_dir_all(&sub_dir).unwrap();
    assert!(matches!(
        DaemonUnlockSource::keyfile(&sub_dir).load_master_key(),
        Err(VaultError::NotRegularFile { .. })
    ));
    let master_key = VaultMasterKey::derive_from_key_material(&[0x44; 32]).unwrap();
    assert!(matches!(
        EncryptedFileSecretStore::open_with_master_key(&sub_dir, master_key),
        Err(VaultError::NotRegularFile { .. })
    ));
}

#[cfg(unix)]
#[test]
fn unix_rejects_symlinks_fifos_and_insecure_permissions_for_keyfile_and_vault() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::process::Command;

    let dir = TestDir::new("unix-sec");
    let real_key = dir.path().join("real.key");
    write_file_with_mode(&real_key, &[0xCC; 40], 0o600);

    // 1. Valid symlink keyfile refused via O_NOFOLLOW.
    let sym_key = dir.path().join("link.key");
    symlink(&real_key, &sym_key).unwrap();
    assert!(matches!(
        DaemonUnlockSource::keyfile(&sym_key).load_master_key(),
        Err(VaultError::SymlinkRefused { .. })
    ));

    // 2. Dangling symlink keyfile refused (not misclassified as NotFound).
    let dangling_key = dir.path().join("dangling.key");
    symlink(dir.path().join("does-not-exist"), &dangling_key).unwrap();
    assert!(matches!(
        DaemonUnlockSource::keyfile(&dangling_key).load_master_key(),
        Err(VaultError::SymlinkRefused { .. })
    ));

    // 3. Auto mode fails closed on symlinked LoadCredential= (does NOT fall back to SUMSYNC_KEYFILE!).
    let creds_dir = dir.path().join("creds");
    fs::create_dir_all(&creds_dir).unwrap();
    symlink(&real_key, creds_dir.join(DEFAULT_SYSTEMD_CREDENTIAL_NAME)).unwrap();
    let env_vars = vec![
        (
            SYSTEMD_CREDENTIALS_DIR_ENV,
            creds_dir.as_os_str().to_owned(),
        ),
        (KEYFILE_ENV, real_key.as_os_str().to_owned()),
    ];
    assert!(matches!(
        DaemonUnlockSource::auto().load_master_key_with_env(make_env_lookup(&env_vars)),
        Err(VaultError::SymlinkRefused { .. })
    ));

    // 4. Overly permissive keyfile modes rejected (> 0600 or exec/special bits).
    for bad_mode in [0o644u32, 0o640, 0o604, 0o660, 0o700, 0o444] {
        let bad_key = dir.path().join(format!("bad_{bad_mode:o}.key"));
        write_file_with_mode(&bad_key, &[0xDD; 32], bad_mode);
        let err = DaemonUnlockSource::keyfile(&bad_key)
            .load_master_key()
            .unwrap_err();
        assert!(
            matches!(err, VaultError::InsecurePermissions { mode, .. } if mode == bad_mode),
            "mode 0{bad_mode:o} must be rejected, got {err:?}"
        );
    }

    // 5. FIFO (named pipe) keyfile rejected without blocking (O_NONBLOCK + fstat).
    let fifo_path = dir.path().join("pipe.key");
    if Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .is_ok_and(|s| s.success())
    {
        fs::set_permissions(&fifo_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            DaemonUnlockSource::keyfile(&fifo_path).load_master_key(),
            Err(VaultError::NotRegularFile { .. })
        ));
    }

    // 6. Newly created vault parent dir gets 0700 and vault file gets 0600.
    let nested_dir = dir.path().join("nested-vault-dir");
    let vault_path = nested_dir.join("secrets.vault");
    let unlock = DaemonUnlockSource::keyfile(&real_key);
    let store = EncryptedFileSecretStore::open(&vault_path, &unlock).unwrap();
    store
        .set_secret_sync("token", SecretString::from("my-oauth-refresh-token"))
        .unwrap();

    let dir_mode = fs::metadata(&nested_dir).unwrap().permissions().mode() & 0o777;
    let file_mode = fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    assert_eq!(file_mode, 0o600);

    // 7. Symlinked vault file refused on open AND on dangling open.
    let sym_vault = dir.path().join("sym.vault");
    symlink(&vault_path, &sym_vault).unwrap();
    assert!(matches!(
        EncryptedFileSecretStore::open(&sym_vault, &unlock),
        Err(VaultError::SymlinkRefused { .. })
    ));

    let dangling_vault = dir.path().join("dangling.vault");
    symlink(dir.path().join("missing-vault-target"), &dangling_vault).unwrap();
    assert!(matches!(
        EncryptedFileSecretStore::open(&dangling_vault, &unlock),
        Err(VaultError::SymlinkRefused { .. })
    ));

    // 8. Chmod'ing vault file to 0644 causes BOTH reopen AND in-place set_secret to fail closed
    //    with InsecurePermissions (and leaves in-memory state rolled back!).
    fs::set_permissions(&vault_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        EncryptedFileSecretStore::open(&vault_path, &unlock),
        Err(VaultError::InsecurePermissions { mode: 0o644, .. })
    ));
    assert!(matches!(
        store.set_secret_sync("blocked", SecretString::from("value")),
        Err(VaultError::InsecurePermissions { mode: 0o644, .. })
    ));
    assert!(
        store.get_secret_sync("blocked").unwrap().is_none(),
        "failed vault persist must roll back in-memory mutation"
    );

    // Restoring 0400 permits reopening read-only; restoring 0600 permits writing again.
    fs::set_permissions(&vault_path, fs::Permissions::from_mode(0o400)).unwrap();
    let ro_reopened = EncryptedFileSecretStore::open(&vault_path, &unlock).unwrap();
    assert_eq!(
        ro_reopened
            .get_secret_sync("token")
            .unwrap()
            .unwrap()
            .expose_secret(),
        "my-oauth-refresh-token"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn encrypted_vault_crud_tamper_rejection_size_limits_and_secret_store_trait() {
    let dir = TestDir::new("vault-crud");
    let key1_path = dir.path().join("k1.key");
    let key2_path = dir.path().join("k2.key");
    write_file_with_mode(&key1_path, &[0x12; 32], 0o600);
    write_file_with_mode(&key2_path, &[0x34; 32], 0o600);

    let vault_path = dir.path().join("store.vault");
    let unlock1 = DaemonUnlockSource::keyfile(&key1_path);
    let unlock2 = DaemonUnlockSource::keyfile(&key2_path);

    let store = EncryptedFileSecretStore::open(&vault_path, &unlock1).unwrap();
    let dyn_store: Arc<dyn SecretStore> = Arc::new(store);

    // Brand-new vault returns None and idempotent delete does not fail.
    assert!(
        dyn_store
            .get_secret("onedrive:acct")
            .await
            .unwrap()
            .is_none()
    );
    dyn_store.delete_secret("onedrive:acct").await.unwrap();

    // Set secrets via trait object.
    dyn_store
        .set_secret(
            "onedrive:acct",
            SecretString::from("SUPER_SECRET_REFRESH_TOKEN_XYZ"),
        )
        .await
        .unwrap();
    let bytes_write1 = fs::read(&vault_path).unwrap();
    assert_eq!(&bytes_write1[..8], &VAULT_MAGIC);
    assert_eq!(bytes_write1[8], VAULT_FORMAT_VERSION);
    assert!(!bytes_write1.windows(12).any(|w| w == b"SUPER_SECRET"));
    assert!(!bytes_write1.windows(8).any(|w| w == b"onedrive"));

    // Writing again uses a fresh random 12-byte nonce and produces distinct ciphertext.
    dyn_store
        .set_secret(
            "onedrive:acct",
            SecretString::from("SUPER_SECRET_REFRESH_TOKEN_XYZ"),
        )
        .await
        .unwrap();
    let bytes_write2 = fs::read(&vault_path).unwrap();
    assert_ne!(&bytes_write1[9..21], &bytes_write2[9..21]);
    assert_ne!(bytes_write1, bytes_write2);

    // No orphan `.sumsync-vault.*.tmp` files remain after atomic writes.
    let leftover_tmps: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".sumsync-vault."))
        .collect();
    assert!(leftover_tmps.is_empty());

    // Persist UploadSessionCipher through generic `dyn SecretStore` trait.
    let cipher = UploadSessionCipher::load_or_generate_in_store(dyn_store.as_ref())
        .await
        .unwrap();
    assert_eq!(cipher.active_key_id().unwrap(), 1);
    assert_eq!(cipher.rotate_key().unwrap(), 2);
    cipher.save_to_store(dyn_store.as_ref()).await.unwrap();

    // Reopen with same keyfile -> all secrets & rotated keyring preserved.
    let reopened = EncryptedFileSecretStore::open(&vault_path, &unlock1).unwrap();
    assert_eq!(
        reopened
            .get_secret("onedrive:acct")
            .await
            .unwrap()
            .unwrap()
            .expose_secret(),
        "SUPER_SECRET_REFRESH_TOKEN_XYZ"
    );
    let reloaded_cipher = UploadSessionCipher::load_from_store(&reopened)
        .await
        .unwrap()
        .expect("keyring present");
    assert_eq!(reloaded_cipher.active_key_id().unwrap(), 2);
    assert_eq!(reloaded_cipher.retained_key_ids().unwrap(), vec![1, 2]);

    // Reopen with wrong keyfile -> VaultCorrupted.
    assert!(matches!(
        EncryptedFileSecretStore::open(&vault_path, &unlock2),
        Err(VaultError::VaultCorrupted)
    ));

    // Delete secret and verify removal persists across reopen.
    reopened.delete_secret("onedrive:acct").await.unwrap();
    assert!(
        reopened
            .get_secret("onedrive:acct")
            .await
            .unwrap()
            .is_none()
    );
    let reopened_after_del = EncryptedFileSecretStore::open(&vault_path, &unlock1).unwrap();
    assert!(
        reopened_after_del
            .get_secret("onedrive:acct")
            .await
            .unwrap()
            .is_none()
    );

    // Oversized secret exceeding MAX_VAULT_FILE_BYTES rejected and rolled back cleanly.
    let huge = "X".repeat(usize::try_from(MAX_VAULT_FILE_BYTES).unwrap() + 16);
    assert!(matches!(
        reopened_after_del.set_secret_sync("huge", SecretString::from(huge)),
        Err(VaultError::FileTooLarge {
            maximum: MAX_VAULT_FILE_BYTES,
            ..
        })
    ));
    assert!(
        reopened_after_del
            .get_secret_sync("huge")
            .unwrap()
            .is_none()
    );

    // Tampering header magic, version, nonce, ciphertext, tag, truncation, or oversized file.
    let good_bytes = fs::read(&vault_path).unwrap();

    // Truncated -> InvalidVaultHeader.
    for len in [0usize, 4, 8, 9, 20, 36] {
        let p = dir.path().join(format!("trunc_{len}.vault"));
        write_file_with_mode(&p, &good_bytes[..len], 0o600);
        assert!(matches!(
            EncryptedFileSecretStore::open(&p, &unlock1),
            Err(VaultError::InvalidVaultHeader)
        ));
    }

    // Wrong magic -> InvalidVaultHeader.
    {
        let p = dir.path().join("bad_magic.vault");
        let mut b = good_bytes.clone();
        b[7] = b'2';
        write_file_with_mode(&p, &b, 0o600);
        assert!(matches!(
            EncryptedFileSecretStore::open(&p, &unlock1),
            Err(VaultError::InvalidVaultHeader)
        ));
    }

    // Wrong version -> UnsupportedVaultVersion.
    {
        let p = dir.path().join("bad_version.vault");
        let mut b = good_bytes.clone();
        b[8] = 0x02;
        write_file_with_mode(&p, &b, 0o600);
        assert!(matches!(
            EncryptedFileSecretStore::open(&p, &unlock1),
            Err(VaultError::UnsupportedVaultVersion {
                found: 0x02,
                expected: VAULT_FORMAT_VERSION
            })
        ));
    }

    // Tampered nonce, ciphertext, or tag -> VaultCorrupted.
    for offset in [9usize, 20, 21, good_bytes.len() / 2, good_bytes.len() - 1] {
        let p = dir.path().join(format!("tamper_{offset}.vault"));
        let mut b = good_bytes.clone();
        b[offset] ^= 0x01;
        write_file_with_mode(&p, &b, 0o600);
        assert!(
            matches!(
                EncryptedFileSecretStore::open(&p, &unlock1),
                Err(VaultError::VaultCorrupted)
            ),
            "flipping vault byte at offset {offset} must fail with VaultCorrupted"
        );
    }

    // Oversized vault file on disk -> FileTooLarge.
    {
        let p = dir.path().join("oversized.vault");
        write_file_with_mode(
            &p,
            &vec![0u8; usize::try_from(MAX_VAULT_FILE_BYTES).unwrap() + 1],
            0o600,
        );
        assert!(matches!(
            EncryptedFileSecretStore::open(&p, &unlock1),
            Err(VaultError::FileTooLarge {
                maximum: MAX_VAULT_FILE_BYTES,
                ..
            })
        ));
    }
}

// ============================================================================
// 6. Secret Redaction (`Debug` & Error Hygiene)
// ============================================================================

#[tokio::test]
async fn debug_and_error_formatting_never_leak_secret_material() {
    let raw_key = [0xDEu8; 32];
    let key_hex = "de".repeat(32);
    let cipher = UploadSessionCipher::from_key(1, Zeroizing::new(raw_key));
    let cipher_dbg = format!("{cipher:?}");
    assert!(cipher_dbg.contains("UploadSessionCipher"));
    assert!(cipher_dbg.contains("<redacted>"));
    assert!(!cipher_dbg.contains(&key_hex));
    assert!(!cipher_dbg.contains("222"));

    let job_id = uuid_str();
    let run1 = uuid_str();
    let op1 = uuid_str();
    let run2 = uuid_str();
    let op2 = uuid_str();
    let secret_url = "https://graph.microsoft.com/v1.0/upload?token=TOP_SECRET_URL_VALUE_9876";
    let env = cipher
        .encrypt(&job_id, &run1, &op1, &SecretString::from(secret_url))
        .unwrap();
    let adopted = cipher
        .reencrypt_for_adoption(&job_id, &run1, &op1, &env, &run2, &op2)
        .unwrap();
    let adopted_dbg = format!("{adopted:?}");
    assert!(adopted_dbg.contains("<redacted>"));
    assert!(!adopted_dbg.contains("TOP_SECRET_URL_VALUE_9876"));
    assert!(!adopted_dbg.contains("graph.microsoft.com"));

    // Malformed serialized keyring error must never echo secret substrings.
    let bad_keyring = SecretString::from("NOT_JSON_WITH_SECRET_HEX_AABBCCDD11223344");
    let err = UploadSessionCipher::from_secret_string(&bad_keyring).unwrap_err();
    let err_str = format!("{err} | {err:?}");
    assert!(!err_str.contains("AABBCCDD11223344"));

    // Vault and master key Debug never leak secrets or key material.
    let dir = TestDir::new("redact-vault");
    let vault_path = dir.path().join("v.vault");
    let master =
        VaultMasterKey::derive_from_key_material(b"MASTER_KEYFILE_SECRET_MATERIAL_123456").unwrap();
    let master_dbg = format!("{master:?}");
    assert!(master_dbg.contains("<redacted>"));
    assert!(!master_dbg.contains("MASTER_KEYFILE"));

    let store = EncryptedFileSecretStore::open_with_master_key(&vault_path, master).unwrap();
    store
        .set_secret(
            "secret_entry_name",
            SecretString::from("MY_ULTRA_SECRET_CREDENTIAL_777"),
        )
        .await
        .unwrap();
    let store_dbg = format!("{store:?}");
    assert!(store_dbg.contains("EncryptedFileSecretStore"));
    assert!(store_dbg.contains("entry_count: 1"));
    assert!(store_dbg.contains("<redacted>"));
    assert!(!store_dbg.contains("MY_ULTRA_SECRET_CREDENTIAL_777"));
    assert!(!store_dbg.contains("secret_entry_name"));
}

// ============================================================================
// 7. Property-Based Tests (`proptest`)
// ============================================================================

fn arb_uuid_string() -> impl Strategy<Value = String> {
    any::<[u8; 16]>().prop_map(|bytes| Uuid::from_bytes(bytes).to_string())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn proptest_upload_session_aead_roundtrip_wire_and_tamper_resistance(
        key_bytes in any::<[u8; 32]>(),
        key_id in any::<u32>(),
        job_id in arb_uuid_string(),
        run_id in arb_uuid_string(),
        op_id in arb_uuid_string(),
        alt_id in arb_uuid_string(),
        plaintext in ".*",
        tamper_idx_seed in any::<usize>(),
        tamper_bit in 0u8..8,
    ) {
        let cipher = UploadSessionCipher::from_key(key_id, Zeroizing::new(key_bytes));
        let secret = SecretString::from(plaintext.clone());

        let env1 = cipher.encrypt(&job_id, &run_id, &op_id, &secret).unwrap();
        let env2 = cipher.encrypt(&job_id, &run_id, &op_id, &secret).unwrap();

        // Exact §9.3 wire length & header.
        prop_assert_eq!(env1.len(), UPLOAD_SESSION_MIN_ENVELOPE_LEN + plaintext.len());
        prop_assert_eq!(env1[0], UPLOAD_SESSION_ENVELOPE_VERSION);
        prop_assert_eq!(&env1[1..5], &key_id.to_be_bytes());
        prop_assert_eq!(
            UploadSessionCipher::inspect_envelope_header(&env1).unwrap(),
            EnvelopeHeader {
                version: UPLOAD_SESSION_ENVELOPE_VERSION,
                key_id,
            }
        );

        // Fresh random nonce on every encryption.
        prop_assert_ne!(
            &env1[UPLOAD_SESSION_HEADER_LEN..UPLOAD_SESSION_HEADER_LEN + UPLOAD_SESSION_NONCE_LEN],
            &env2[UPLOAD_SESSION_HEADER_LEN..UPLOAD_SESSION_HEADER_LEN + UPLOAD_SESSION_NONCE_LEN]
        );
        prop_assert_ne!(&env1, &env2);

        // Exact plaintext round-trip.
        let dec1 = cipher.decrypt(&job_id, &run_id, &op_id, &env1).unwrap();
        prop_assert_eq!(dec1.expose_secret(), plaintext.as_str());

        // Single-bit flip at ANY offset in envelope (version, key_id, nonce, ciphertext, or tag) fails.
        let idx = tamper_idx_seed % env1.len();
        let mut tampered = env1.clone();
        tampered[idx] ^= 1u8 << tamper_bit;
        prop_assert!(cipher.decrypt(&job_id, &run_id, &op_id, &tampered).is_err());

        // Cross-job/run/op transplantation fails whenever identifier differs.
        if alt_id != job_id {
            prop_assert_eq!(
                cipher.decrypt(&alt_id, &run_id, &op_id, &env1).unwrap_err(),
                CryptoError::DecryptionFailed
            );
        }
        if alt_id != run_id {
            prop_assert_eq!(
                cipher.decrypt(&job_id, &alt_id, &op_id, &env1).unwrap_err(),
                CryptoError::DecryptionFailed
            );
        }
        if alt_id != op_id {
            prop_assert_eq!(
                cipher.decrypt(&job_id, &run_id, &alt_id, &env1).unwrap_err(),
                CryptoError::DecryptionFailed
            );
        }

        // Keyring serialization round-trip preserves exact decryption ability.
        let serialized = cipher.to_secret_string().unwrap();
        let restored = UploadSessionCipher::from_secret_string(&serialized).unwrap();
        let dec_restored = restored.decrypt(&job_id, &run_id, &op_id, &env1).unwrap();
        prop_assert_eq!(dec_restored.expose_secret(), plaintext.as_str());

        // Tag length constant sanity.
        prop_assert_eq!(
            UPLOAD_SESSION_HEADER_LEN + UPLOAD_SESSION_NONCE_LEN + UPLOAD_SESSION_TAG_LEN,
            UPLOAD_SESSION_MIN_ENVELOPE_LEN
        );
    }

    #[test]
    fn proptest_encrypted_vault_roundtrip_and_tamper_resistance(
        raw_key in proptest::collection::vec(any::<u8>(), MIN_KEYFILE_BYTES..=128),
        entries in proptest::collection::btree_map("[a-zA-Z0-9:_-]{1,24}", ".*", 1..=6),
        tamper_idx_seed in any::<usize>(),
        tamper_bit in 0u8..8,
    ) {
        let dir = TestDir::new("prop-vault");
        let key_path = dir.path().join("prop.key");
        let vault_path = dir.path().join("prop.vault");
        write_file_with_mode(&key_path, &raw_key, 0o600);
        let unlock = DaemonUnlockSource::keyfile(&key_path);

        let store = EncryptedFileSecretStore::open(&vault_path, &unlock).unwrap();
        for (k, v) in &entries {
            store.set_secret_sync(k, SecretString::from(v.clone())).unwrap();
        }
        drop(store);

        let reopened = EncryptedFileSecretStore::open(&vault_path, &unlock).unwrap();
        for (k, v) in &entries {
            let fetched = reopened.get_secret_sync(k).unwrap();
            prop_assert_eq!(
                fetched.as_ref().map(ExposeSecret::expose_secret),
                Some(v.as_str())
            );
        }

        // Flipping ANY single bit anywhere in the encrypted vault file must reject on open.
        let mut raw_vault = fs::read(&vault_path).unwrap();
        let idx = tamper_idx_seed % raw_vault.len();
        raw_vault[idx] ^= 1u8 << tamper_bit;
        write_file_with_mode(&vault_path, &raw_vault, 0o600);
        prop_assert!(EncryptedFileSecretStore::open(&vault_path, &unlock).is_err());
    }
}

#[test]
fn memory_secret_store_upload_session_cipher_persistence_roundtrip() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let store = MemorySecretStore::new();
        assert!(
            UploadSessionCipher::load_from_store(&store)
                .await
                .unwrap()
                .is_none()
        );
        let cipher = UploadSessionCipher::load_or_generate_in_store(&store)
            .await
            .unwrap();
        let job_id = uuid_str();
        let run_id = uuid_str();
        let op_id = uuid_str();
        let env = cipher
            .encrypt(
                &job_id,
                &run_id,
                &op_id,
                &SecretString::from("https://u.test/1"),
            )
            .unwrap();

        // Calling load_or_generate_in_store again loads the existing keyring (does NOT overwrite!).
        let loaded = UploadSessionCipher::load_or_generate_in_store(&store)
            .await
            .unwrap();
        assert_eq!(
            loaded
                .decrypt(&job_id, &run_id, &op_id, &env)
                .unwrap()
                .expose_secret(),
            "https://u.test/1"
        );
    });
}

#[cfg(windows)]
fn assert_windows_protected_owner_only_dacl(path: &Path, is_dir: bool) {
    use std::collections::BTreeSet;

    use sumsync_state::permissions::{
        WIN_ACE_FLAG_CONTAINER_INHERIT, WIN_ACE_FLAG_INHERITED, WIN_ACE_FLAG_OBJECT_INHERIT,
        WIN_ACE_TYPE_ACCESS_ALLOWED, inspect_windows_dacl,
    };

    let display = path.display();
    let snap = inspect_windows_dacl(path)
        .unwrap_or_else(|err| panic!("inspect_windows_dacl({display}) failed: {err}"));
    assert!(snap.dacl_present, "DACL must be present on {display}");
    assert!(
        snap.dacl_protected,
        "SE_DACL_PROTECTED must be set on {display}"
    );

    let mut expected_sids = BTreeSet::new();
    expected_sids.insert(snap.current_user_sid.clone());
    expected_sids.insert("S-1-5-18".to_owned());

    let expected_flags = if is_dir {
        WIN_ACE_FLAG_OBJECT_INHERIT | WIN_ACE_FLAG_CONTAINER_INHERIT
    } else {
        0
    };

    let mut observed_sids = BTreeSet::new();
    for ace in &snap.aces {
        assert_eq!(
            ace.ace_flags & WIN_ACE_FLAG_INHERITED,
            0,
            "unexpected inherited ACE on {display}: {ace:?}"
        );
        assert_eq!(
            ace.ace_type, WIN_ACE_TYPE_ACCESS_ALLOWED,
            "expected only ACCESS_ALLOWED ACEs on {display}: {ace:?}"
        );
        assert_eq!(
            ace.ace_flags, expected_flags,
            "unexpected ACE flags on {display}: {ace:?}"
        );
        assert_ne!(
            ace.sid, "S-1-1-0",
            "Everyone (S-1-1-0) must not appear on {display}"
        );
        assert_ne!(
            ace.sid, "S-1-5-32-545",
            "BUILTIN\\Users (S-1-5-32-545) must not appear on {display}"
        );
        assert_ne!(
            ace.sid, "S-1-5-32-544",
            "BUILTIN\\Administrators (S-1-5-32-544) must not appear on {display}"
        );
        observed_sids.insert(ace.sid.clone());
    }
    assert_eq!(
        observed_sids, expected_sids,
        "unexpected trustee SIDs on {display}: {snap:?}"
    );
}

#[cfg(windows)]
fn run_icacls(args: &[&str]) {
    let output = std::process::Command::new("icacls")
        .args(args)
        .output()
        .expect("spawn icacls");
    assert!(
        output.status.success(),
        "icacls {args:?} failed (status={}): stdout={}, stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(windows)]
#[test]
fn windows_lock_dir_and_lock_file_enforce_protected_owner_only_dacl() {
    use sumsync_runner::{OsJobLock, RunnerError};
    use sumsync_state::permissions::inspect_windows_dacl;

    let dir = TestDir::new("win-lock-dacl");
    let broad_parent = dir.path().join("broad");
    fs::create_dir_all(&broad_parent).unwrap();
    let broad_str = broad_parent.to_str().expect("UTF-8 temp path");
    run_icacls(&[broad_str, "/grant", "*S-1-1-0:(OI)(CI)(R)"]);
    run_icacls(&[broad_str, "/grant", "*S-1-5-32-545:(OI)(CI)(R)"]);

    let locks_dir = broad_parent.join("locks");
    let lock = OsJobLock::acquire(&locks_dir, "job-win-dacl").expect("acquire OS job lock");
    let lock_path = lock.path().to_path_buf();

    assert_windows_protected_owner_only_dacl(&locks_dir, true);
    assert_windows_protected_owner_only_dacl(&lock_path, false);

    // Concurrent acquisition while lock is held must still fail with JobAlreadyRunning.
    let contention = OsJobLock::acquire(&locks_dir, "job-win-dacl");
    assert!(
        matches!(contention, Err(RunnerError::JobAlreadyRunning { ref job_id }) if job_id == "job-win-dacl"),
        "expected JobAlreadyRunning contention error, got {contention:?}"
    );

    drop(lock);

    // Weakening an existing lock file's DACL must be re-hardened on the next acquire.
    let lock_str = lock_path.to_str().expect("UTF-8 lock path");
    run_icacls(&[lock_str, "/grant", "*S-1-1-0:(R)"]);
    run_icacls(&[lock_str, "/grant", "*S-1-5-32-545:(R)"]);
    let weakened = inspect_windows_dacl(&lock_path).unwrap();
    assert!(weakened.aces.iter().any(|a| a.sid == "S-1-1-0"));

    let reacquired = OsJobLock::acquire(&locks_dir, "job-win-dacl").expect("re-acquire OS lock");
    assert_windows_protected_owner_only_dacl(reacquired.path(), false);

    reacquired.unlock_and_remove().unwrap();
    assert!(!lock_path.exists());
}

#[cfg(windows)]
#[test]
#[allow(clippy::too_many_lines)]
fn windows_keyfile_and_vault_reject_broad_dacls_and_enforce_owner_only() {
    use sumsync_state::permissions::{inspect_windows_dacl, restrict_path_owner_only};

    let dir = TestDir::new("win-vault-dacl");
    let broad_parent = dir.path().join("broad");
    fs::create_dir_all(&broad_parent).unwrap();
    let broad_str = broad_parent.to_str().expect("UTF-8 temp path");
    run_icacls(&[broad_str, "/grant", "*S-1-1-0:(OI)(CI)(R)"]);
    run_icacls(&[broad_str, "/grant", "*S-1-5-32-545:(OI)(CI)(R)"]);

    // 1. Keyfile inheriting Everyone + BUILTIN\Users from broad_parent must be rejected.
    let inherited_key = broad_parent.join("inherited.key");
    fs::write(&inherited_key, [0xAA; 48]).unwrap();
    let err = DaemonUnlockSource::keyfile(&inherited_key)
        .load_master_key()
        .unwrap_err();
    assert!(
        matches!(err, VaultError::InsecureWindowsDacl { .. }),
        "expected InsecureWindowsDacl for inherited broad keyfile, got {err:?}"
    );
    assert!(matches!(
        StorageError::from(err),
        StorageError::PermissionDenied(_)
    ));

    // 2. Explicit non-owner read ACEs for Everyone, BUILTIN\Users, and Authenticated Users must
    //    each be rejected individually.
    for (label, sid) in [
        ("everyone", "S-1-1-0"),
        ("users", "S-1-5-32-545"),
        ("auth_users", "S-1-5-11"),
    ] {
        let bad_key = broad_parent.join(format!("bad_{label}.key"));
        fs::write(&bad_key, [0xBB; 40]).unwrap();
        restrict_path_owner_only(&bad_key).unwrap();
        let grant_arg = format!("*{sid}:(R)");
        run_icacls(&[bad_key.to_str().unwrap(), "/grant", &grant_arg]);

        let err = DaemonUnlockSource::keyfile(&bad_key)
            .load_master_key()
            .unwrap_err();
        assert!(
            matches!(err, VaultError::InsecureWindowsDacl { ref reason, .. } if reason.contains(sid)),
            "principal {label} ({sid}) must be rejected with SID in reason, got {err:?}"
        );
    }

    // 3. Valid hardened owner-only keyfile is accepted.
    let secure_key = broad_parent.join("secure.key");
    fs::write(&secure_key, [0xCC; 48]).unwrap();
    restrict_path_owner_only(&secure_key).unwrap();
    let user_sid = inspect_windows_dacl(&secure_key).unwrap().current_user_sid;
    let _master = DaemonUnlockSource::keyfile(&secure_key)
        .load_master_key()
        .expect("hardened owner-only keyfile must load");

    // 4. Auto mode fails closed on an insecure $CREDENTIALS_DIRECTORY/<name> (must NOT fall back
    //    to a secure $SUMSYNC_KEYFILE).
    let creds_dir = broad_parent.join("creds");
    fs::create_dir_all(&creds_dir).unwrap();
    let bad_cred = creds_dir.join(DEFAULT_SYSTEMD_CREDENTIAL_NAME);
    fs::write(&bad_cred, [0xDD; 48]).unwrap();
    let env_vars = vec![
        (
            SYSTEMD_CREDENTIALS_DIR_ENV,
            creds_dir.as_os_str().to_owned(),
        ),
        (KEYFILE_ENV, secure_key.as_os_str().to_owned()),
    ];
    let auto_err = DaemonUnlockSource::auto()
        .load_master_key_with_env(make_env_lookup(&env_vars))
        .unwrap_err();
    assert!(
        matches!(auto_err, VaultError::InsecureWindowsDacl { .. }),
        "Auto mode must fail closed on insecure credential DACL, got {auto_err:?}"
    );

    // 5. Read-only owner-only keyfile (analogous to Unix 0400) and standard private profile
    //    keyfile ({CurrentUser, SYSTEM, BUILTIN\Administrators}) are both accepted.
    let ro_key = broad_parent.join("readonly.key");
    fs::write(&ro_key, [0xEE; 32]).unwrap();
    let grant_ro = format!("*{user_sid}:(R)");
    run_icacls(&[
        ro_key.to_str().unwrap(),
        "/inheritance:r",
        "/grant:r",
        &grant_ro,
    ]);
    let ro_res = DaemonUnlockSource::keyfile(&ro_key).load_master_key();
    // Restore owner full control before assertions so TestDir Drop always cleans up cleanly.
    restrict_path_owner_only(&ro_key).unwrap();
    ro_res.expect("owner-only read-only keyfile must be accepted");

    let admin_private_key = broad_parent.join("admin_private.key");
    fs::write(&admin_private_key, [0xEF; 32]).unwrap();
    restrict_path_owner_only(&admin_private_key).unwrap();
    run_icacls(&[
        admin_private_key.to_str().unwrap(),
        "/grant",
        "*S-1-5-32-544:(F)",
    ]);
    DaemonUnlockSource::keyfile(&admin_private_key)
        .load_master_key()
        .expect("private file with CurrentUser + SYSTEM + Administrators must be accepted");

    // 6. Newly created vault parent dir and vault file carry protected owner-only DACLs, and
    //    remain hardened across atomic updates.
    let nested_vault_dir = broad_parent.join("nested-vault-dir");
    let vault_path = nested_vault_dir.join("secrets.vault");
    let unlock = DaemonUnlockSource::keyfile(&secure_key);
    let store = EncryptedFileSecretStore::open(&vault_path, &unlock).unwrap();
    store
        .set_secret_sync("token", SecretString::from("my-oauth-refresh-token"))
        .unwrap();

    assert_windows_protected_owner_only_dacl(&nested_vault_dir, true);
    assert_windows_protected_owner_only_dacl(&vault_path, false);

    store
        .set_secret_sync("token2", SecretString::from("second-secret"))
        .unwrap();
    assert_windows_protected_owner_only_dacl(&vault_path, false);

    // 7. Weakening vault DACL with BUILTIN\Users:(R) causes BOTH reopen AND in-place
    //    set_secret_sync to fail closed with InsecureWindowsDacl (rolling back in-memory state).
    run_icacls(&[vault_path.to_str().unwrap(), "/grant", "*S-1-5-32-545:(R)"]);
    assert!(matches!(
        EncryptedFileSecretStore::open(&vault_path, &unlock),
        Err(VaultError::InsecureWindowsDacl { .. })
    ));
    assert!(matches!(
        store.set_secret_sync("blocked", SecretString::from("value")),
        Err(VaultError::InsecureWindowsDacl { .. })
    ));
    assert!(
        store.get_secret_sync("blocked").unwrap().is_none(),
        "failed vault persist must roll back in-memory mutation"
    );

    // 8. Restoring owner-only read-only DACL on vault (removing the explicit BUILTIN\Users ACE
    //    added in step 7) permits reopening and reading secrets.
    restrict_path_owner_only(&vault_path).unwrap();
    if user_sid != "S-1-5-18" {
        run_icacls(&[vault_path.to_str().unwrap(), "/remove:g", "*S-1-5-18"]);
    }
    run_icacls(&[
        vault_path.to_str().unwrap(),
        "/inheritance:r",
        "/grant:r",
        &grant_ro,
    ]);
    let ro_snap = inspect_windows_dacl(&vault_path).unwrap();
    assert!(
        !ro_snap.aces.iter().any(|a| a.sid == "S-1-5-32-545"),
        "BUILTIN\\Users ACE must be removed before read-only reopen: {ro_snap:?}"
    );
    let ro_reopen = EncryptedFileSecretStore::open(&vault_path, &unlock);
    restrict_path_owner_only(&vault_path).unwrap();
    let ro_store = ro_reopen.expect("owner-only read-only vault must reopen cleanly");
    assert_eq!(
        ro_store
            .get_secret_sync("token")
            .unwrap()
            .unwrap()
            .expose_secret(),
        "my-oauth-refresh-token"
    );

    // 9. Directory junction (Windows reparse point, creatable without SeCreateSymbolicLinkPrivilege)
    //    is refused as SymlinkRefused on both keyfile and vault open.
    let target_dir = broad_parent.join("junction_target");
    fs::create_dir_all(&target_dir).unwrap();
    let junction = broad_parent.join("reparse_junction");
    let mklink = std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            junction.to_str().unwrap(),
            target_dir.to_str().unwrap(),
        ])
        .output()
        .expect("spawn cmd mklink /J");
    assert!(
        mklink.status.success(),
        "mklink /J failed: {}",
        String::from_utf8_lossy(&mklink.stderr)
    );
    let key_junc = DaemonUnlockSource::keyfile(&junction).load_master_key();
    let vault_junc = EncryptedFileSecretStore::open(&junction, &unlock);
    let _ = fs::remove_dir(&junction);
    assert!(
        matches!(key_junc, Err(VaultError::SymlinkRefused { .. })),
        "junction keyfile must return SymlinkRefused, got {key_junc:?}"
    );
    assert!(
        matches!(vault_junc, Err(VaultError::SymlinkRefused { .. })),
        "junction vault must return SymlinkRefused, got {vault_junc:?}"
    );
}
