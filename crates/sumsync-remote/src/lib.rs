#![forbid(unsafe_code)]
//! Pure-Rust NAS & cloud backend foundation for **SumSync** (`docs/specs/remote.md` Step 8a).
//!
//! This crate hosts the shared remote safety helpers consumed by the `sumsync-remote`
//! protocol backends (`SftpEndpoint`, `WebDavEndpoint`, `S3Endpoint`, `SmbEndpoint` in
//! Steps 8b–8e) and by `sumsync-cli`'s `sumsync remote` profile commands:
//!
//! - Zero-credential endpoint URI grammar validation (`sftp|webdav|s3|smb://<profile>[/<root_path>]`).
//! - Remote profile name validation (`[A-Za-z0-9._-]{1,64}`).
//! - Sibling NFC normalization + [`sumsync_model::ScanIssue`] collision detection.
//! - System-folder / reserved temp-prefix scan skipping.
//! - The shared dynamic two-file [`crate::common::probe_case_sensitivity`] probe (Invariant
//!   **I6**), driven through the raw [`sumsync_storage::CaseProbeOps`] probe-operation trait
//!   (no `write_stream` staging, no `UnicodeFull` case-collision preconditions, O(1) cleanup);
//!   protocol backends implement `CaseProbeOps` alongside `StorageEndpoint`.
//! - Canonical remote failure classification and bounded retry/timeout defaults
//!   (`docs/specs/remote.md` §8.3.5).
//! - Versioned `SecretStore` key grammar for remote profile secrets
//!   (`sumsync:remote:<proto>:<field>:v1:<name>`, `docs/specs/remote.md` §8.2.2).
//!
//! # Strict Dependency DAG
//! `sumsync-remote` depends ONLY on `sumsync-model` and `sumsync-storage` within the
//! workspace — NEVER `sumsync-state`, `sumsync-engine`, `sumsync-runner`, or
//! `sumsync-onedrive` — and MUST stay free of OpenSSL / `native-tls` / `aws-lc-sys` /
//! `libssh2-sys` / `pavao` C dependencies (enforced by `.github/scripts/check-dag.sh`).

pub mod common;

pub use common::{
    RemoteConfigError, RemoteEndpointRef, RemoteFailureKind, RemoteProtocol, RemoteSecretField,
    RetryPolicy, SiblingNfcNormalization, classify_remote_failure, is_loopback_host,
    is_system_scan_entry, normalize_sibling_names, parse_remote_uri, probe_case_sensitivity,
    remote_secret_key, validate_profile_name, validate_remote_base_path,
    validate_remote_endpoint_url,
};
