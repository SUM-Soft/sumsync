#![deny(unsafe_code)]
//! Storage endpoint abstractions, shared credential store contract, deterministic
//! raw-name in-memory chaos harness (`MemoryEndpoint`), and local filesystem backend
//! (`LocalEndpoint`) for **SumSync**.
//!
//! # Strict Dependency DAG
//! `sumsync-storage` depends on `sumsync-model` and MUST NEVER depend on `sumsync-state`.

pub mod endpoint;
pub mod error;
pub mod hash;
pub mod local;
pub mod memory;
pub mod probe;
pub mod secret;
pub mod temp;
pub mod types;

pub use endpoint::StorageEndpoint;
pub use error::StorageError;
pub use hash::{ContentHasher, QuickXorHasher, Sha256Hasher, compute_bytes_hash};
pub use local::{LocalEndpoint, LockRetryConfig};
pub use memory::MemoryEndpoint;
pub use probe::{CASE_PROBE_MAX_BYTES, CaseProbeOps};
pub use secret::{DEFAULT_KEYRING_SERVICE, MemorySecretStore, OsKeyringSecretStore, SecretStore};
pub use temp::{
    CASE_PREFIX, SWAP_PREFIX, TMP_PREFIX, case_file_name, is_matching_temp_file, job_prefix,
    swap_file_name, temp_file_name,
};
pub use types::{
    BoxAsyncRead, BoxFuture, CheckpointCallback, PreCommitHook, ResumeContext, ScanOptions,
    ScanResult, WriteReceipt, is_in_cleanup_scope, with_uncancellable_cleanup,
};
