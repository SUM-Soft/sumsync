#![forbid(unsafe_code)]
//! Pure-Rust NAS & cloud backends for **SumSync** (`docs/specs/remote.md`).
//!
//! This crate hosts the shared remote safety helpers (Step 8a) and the pure-Rust SFTP backend
//! (`SftpEndpoint`, Step 8b, `russh 0.66` + `russh-sftp 3.0`); the WebDAV / S3 / SMB backends
//! land in Steps 8c–8e. It also backs `sumsync-cli`'s `sumsync remote` profile commands and
//! exposes an in-process, filesystem-backed SFTP test server ([`crate::mock`]) for the
//! `sumsync-remote` and `sumsync-runner` integration suites.
//!
//! - Zero-credential endpoint URI grammar validation (`sftp|webdav|s3|smb://<profile>[/<root_path>]`).
//! - Remote profile name validation (`[A-Za-z0-9._-]{1,64}`).
//! - Sibling NFC normalization + [`sumsync_model::ScanIssue`] collision detection.
//! - System-folder / reserved temp-prefix scan skipping.
//! - The shared dynamic two-file [`crate::common::probe_case_sensitivity`] probe (Invariant
//!   **I6**), driven through the raw [`sumsync_storage::CaseProbeOps`] probe-operation trait
//!   (no `write_stream` staging, no `UnicodeFull` case-collision preconditions, O(1) cleanup);
//!   protocol backends implement `CaseProbeOps` alongside `StorageEndpoint`.
//! - Strict OpenSSH `known_hosts` host-key verification (`strict` / `accept_new` TOFU / MITM
//!   fail-closed) and `key_file` / `ssh_agent` / `password` authentication for SFTP.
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
pub mod mock;
pub mod sftp;
pub mod webdav;
pub mod webdav_mock;

pub use common::{
    RemoteConfigError, RemoteEndpointRef, RemoteFailureKind, RemoteProtocol, RemoteSecretField,
    RetryPolicy, SiblingNfcNormalization, classify_remote_failure, is_loopback_host,
    is_system_scan_entry, normalize_sibling_names, parse_remote_uri, probe_case_sensitivity,
    remote_secret_key, validate_profile_name, validate_remote_base_path,
    validate_remote_endpoint_url,
};
pub use sftp::{
    KnownHostsPolicy, SftpAuthMethod, SftpEndpoint, SftpEndpointConfig, private_key_is_encrypted,
};
pub use webdav::{
    WebDavEndpoint, WebDavEndpointConfig, is_strong_etag, parse_retry_after_secs,
    strong_if_match_value,
};
