#![forbid(unsafe_code)]
//! Pure-Rust NAS & cloud backends for **SumSync** (`docs/specs/remote.md`).
//!
//! This crate hosts the shared remote safety helpers and pure-Rust NAS/cloud backends:
//! SFTP (`SftpEndpoint`, `russh 0.67` + `russh-sftp 4.0`), WebDAV (`WebDavEndpoint`,
//! `opendal 0.57` + `rustls` `ring`), S3 (`S3Endpoint`, `opendal 0.57` + `rustls` `ring`),
//! and SMB2/3 (`SmbEndpoint`, `smb2 0.35`). It also backs `sumsync-cli`'s `sumsync remote`
//! profile commands and exposes in-process test servers ([`crate::mock`], [`crate::webdav_mock`],
//! [`crate::s3_mock`], and [`crate::smb_mock`]) for the `sumsync-remote`, `sumsync-runner`, and
//! `sumsync-cli` suites.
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

pub(crate) mod case_cache;
pub mod common;
pub mod mock;
pub mod s3;
pub mod s3_mock;
pub mod sftp;
pub mod smb;
pub mod smb_mock;
pub mod webdav;
pub mod webdav_mock;

pub use common::{
    CaseProbeOutcome, DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_CONNECT_TIMEOUT_SECS,
    DEFAULT_HTTP_READ_TIMEOUT_MS, DEFAULT_HTTP_READ_TIMEOUT_SECS, DEFAULT_MAX_RETRIES,
    DEFAULT_REQUEST_TIMEOUT_MS, DEFAULT_REQUEST_TIMEOUT_SECS, MAX_CONNECT_TIMEOUT_SECS,
    MAX_MAX_RETRIES, MAX_REQUEST_TIMEOUT_SECS, MIN_CONNECT_TIMEOUT_SECS, MIN_MAX_RETRIES,
    MIN_REQUEST_TIMEOUT_SECS, RemoteConfigError, RemoteEndpointRef, RemoteFailureKind,
    RemoteProtocol, RemoteSecretField, RetryPolicy, SiblingNfcNormalization,
    classify_remote_failure, is_loopback_host, is_system_scan_entry, normalize_sibling_names,
    parse_remote_uri, probe_case_sensitivity, probe_case_sensitivity_with_nonce,
    probe_case_sensitivity_with_report, remote_secret_key, set_warning_sink,
    validate_connect_timeout_secs, validate_max_retries, validate_profile_name,
    validate_remote_base_path, validate_remote_endpoint_url, validate_request_timeout_secs,
};
pub use s3::{
    DEFAULT_MAX_CONCURRENCY as S3_DEFAULT_MAX_CONCURRENCY, S3_MULTIPART_PART_SIZE, S3Endpoint,
    S3EndpointConfig,
};
pub use sftp::{
    KnownHostsPolicy, SftpAuthMethod, SftpEndpoint, SftpEndpointConfig, private_key_is_encrypted,
};
pub use smb::{
    DEFAULT_MAX_CONCURRENCY as SMB_DEFAULT_MAX_CONCURRENCY, DEFAULT_SMB_PORT, SmbEndpoint,
    SmbEndpointConfig,
};
pub use webdav::{
    WebDavEndpoint, WebDavEndpointConfig, is_strong_etag, parse_retry_after_secs,
    strong_if_match_value,
};
