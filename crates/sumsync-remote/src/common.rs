//! Shared remote safety helpers for **SumSync** NAS & cloud backends
//! (`docs/specs/remote.md` §8.1–§8.3).
//!
//! Covers:
//! - Profile name validation and the zero-credential endpoint URI grammar (§8.2.1).
//! - Versioned `SecretStore` key grammar for remote profile secrets (§8.2.2).
//! - Sibling NFC normalization + [`ScanIssue::NormalizationCollision`] detection (§8.3.3).
//! - System-folder / reserved temp-prefix scan skipping (§8.3.3).
//! - The shared dynamic two-file case-sensitivity probe with the [`CaseFoldingMode::UnicodeFull`]
//!   fail-safe fallback (Invariant **I6**, §8.3.1).
//! - Canonical remote failure classification and bounded retry/timeout defaults (§8.3.5).

use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_core::Stream;
use opendal::Buffer;
use opendal::raw::{HttpBody, HttpFetch};

use sumsync_model::policy::{DEFAULT_VERSIONS_FOLDER, SYSTEM_TEMP_PREFIXES};
use sumsync_model::{CaseFoldingMode, RelPath, ScanIssue};
use sumsync_storage::{CaseProbeOps, StorageError};

// ============================================================================
// Remote protocols & versioned secret key grammar (§8.2.2)
// ============================================================================

/// Supported pure-Rust remote storage protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RemoteProtocol {
    /// SFTP (`russh` + `russh-sftp`).
    Sftp,
    /// WebDAV (`opendal` `services-webdav`).
    WebDav,
    /// S3-compatible object storage (`opendal` `services-s3`).
    S3,
    /// SMB2/3 file shares (`smb2`).
    Smb,
}

impl RemoteProtocol {
    /// Returns the canonical lowercase protocol identifier (`sftp`, `webdav`, `s3`, `smb`).
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Sftp => "sftp",
            Self::WebDav => "webdav",
            Self::S3 => "s3",
            Self::Smb => "smb",
        }
    }

    /// Parses a canonical protocol identifier (exact lowercase match).
    #[must_use]
    pub fn from_protocol_str(value: &str) -> Option<Self> {
        match value {
            "sftp" => Some(Self::Sftp),
            "webdav" => Some(Self::WebDav),
            "s3" => Some(Self::S3),
            "smb" => Some(Self::Smb),
            _ => None,
        }
    }

    /// Parses a URI scheme (case-insensitive) into a [`RemoteProtocol`].
    #[must_use]
    pub fn from_uri_scheme(scheme: &str) -> Option<Self> {
        if scheme.eq_ignore_ascii_case("sftp") {
            Some(Self::Sftp)
        } else if scheme.eq_ignore_ascii_case("webdav") {
            Some(Self::WebDav)
        } else if scheme.eq_ignore_ascii_case("s3") {
            Some(Self::S3)
        } else if scheme.eq_ignore_ascii_case("smb") {
            Some(Self::Smb)
        } else {
            None
        }
    }

    /// Returns the secret fields this protocol may store in the active `SecretStore`
    /// (`docs/specs/remote.md` §8.2.2 — NEVER in `remotes.json`, SQLite, stdout, stderr,
    /// or logs).
    #[must_use]
    pub const fn secret_fields(&self) -> &'static [RemoteSecretField] {
        match self {
            Self::Sftp => &[
                RemoteSecretField::Password,
                RemoteSecretField::KeyPassphrase,
            ],
            Self::WebDav | Self::Smb => &[RemoteSecretField::Password],
            Self::S3 => &[RemoteSecretField::SecretAccessKey],
        }
    }
}

/// Secret field names for remote profiles stored exclusively in the active `SecretStore`
/// (`docs/specs/remote.md` §8.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RemoteSecretField {
    /// Password authentication secret (`sumsync:remote:<proto>:password:v1:<name>`).
    Password,
    /// Optional passphrase for an encrypted SFTP private key
    /// (`sumsync:remote:sftp:key_passphrase:v1:<name>`).
    KeyPassphrase,
    /// S3 secret access key (`sumsync:remote:s3:secret_access_key:v1:<name>`).
    SecretAccessKey,
}

impl RemoteSecretField {
    /// Returns the canonical lowercase field identifier.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::KeyPassphrase => "key_passphrase",
            Self::SecretAccessKey => "secret_access_key",
        }
    }
}

/// Versioned `SecretStore` key for a remote profile secret:
/// `sumsync:remote:<proto>:<field>:v1:<name>`.
///
/// Fails closed (without echoing the profile name into an error) when `profile_name` is not
/// a valid profile name.
///
/// # Errors
/// Returns [`RemoteConfigError::InvalidProfileName`] when `profile_name` fails
/// [`validate_profile_name`].
pub fn remote_secret_key(
    protocol: RemoteProtocol,
    field: RemoteSecretField,
    profile_name: &str,
) -> Result<String, RemoteConfigError> {
    validate_profile_name(profile_name)?;
    Ok(format!(
        "sumsync:remote:{proto}:{field}:v1:{profile_name}",
        proto = protocol.as_str(),
        field = field.as_str(),
    ))
}

// ============================================================================
// Profile name validation (§8.2.1)
// ============================================================================

/// Maximum length of a remote profile name (characters).
pub const PROFILE_NAME_MAX_LEN: usize = 64;

/// Validates a remote profile name against the strict grammar `[A-Za-z0-9._-]{1,64}`
/// (`docs/specs/remote.md` §8.2.1).
///
/// Rejects embedded credential separators (`@`, `:`), path separators (`/`, `\`), whitespace,
/// query/fragment markers (`?`, `#`), NUL bytes, non-ASCII characters, names longer than 64
/// characters, and the reserved names `.` and `..`.
///
/// # Errors
/// Returns [`RemoteConfigError::InvalidProfileName`] with an actionable reason pointing to
/// `sumsync remote add`.
pub fn validate_profile_name(name: &str) -> Result<(), RemoteConfigError> {
    let reject = |reason: String| RemoteConfigError::InvalidProfileName {
        name: name.to_owned(),
        reason,
    };

    if name.is_empty() {
        return Err(reject("must not be empty".to_owned()));
    }
    if name == "." || name == ".." {
        return Err(reject(format!(
            "'{name}' is reserved (must not be '.' or '..')"
        )));
    }
    if name.chars().count() > PROFILE_NAME_MAX_LEN {
        return Err(reject(format!(
            "must be at most {PROFILE_NAME_MAX_LEN} characters (got {})",
            name.chars().count()
        )));
    }
    if let Some((idx, ch)) = name
        .chars()
        .enumerate()
        .find(|(_, ch)| !matches!(ch, 'A'..='Z' | 'a'..='z' | '0'..='9' | '.' | '_' | '-'))
    {
        return Err(reject(format!(
            "may contain only ASCII letters, digits, '.', '-', and '_' (found invalid character {ch:?} at position {idx})"
        )));
    }
    Ok(())
}

// ============================================================================
// Zero-credential endpoint URI grammar (§8.2.1)
// ============================================================================

/// A parsed zero-credential remote endpoint reference:
/// `<protocol>://<profile>[/<root_path>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteEndpointRef {
    /// Endpoint protocol selected by the URI scheme.
    pub protocol: RemoteProtocol,
    /// Validated non-secret profile name (`[A-Za-z0-9._-]{1,64}`).
    pub profile: String,
    /// Optional NFC-normalized subfolder root inside the remote root.
    pub root_path: Option<RelPath>,
}

/// Returns `uri` verbatim when it carries no credential separators, or a redacted placeholder
/// otherwise. Error paths MUST NEVER echo plaintext credentials, so any URI containing `@`
/// (the userinfo separator) is redacted before being attached to an error.
fn redacted_uri(uri: &str) -> String {
    if uri.contains('@') {
        "<redacted: URI contains credential separators>".to_owned()
    } else {
        uri.to_owned()
    }
}

/// Parses a zero-credential remote endpoint URI (`docs/specs/remote.md` §8.2.1):
///
/// - `sftp://<profile>[/<root_path>]`
/// - `webdav://<profile>[/<root_path>]`
/// - `s3://<profile>[/<root_path>]`
/// - `smb://<profile>[/<root_path>]`
///
/// Fails closed on embedded credentials (`user:pass@host`), invalid profile names, traversal
/// segments (`.`/`..`), empty segments, query parameters (`?`), fragments (`#`), and `\`
/// separators. Credential-embedding errors NEVER echo the URI (which may contain secrets);
/// every error carries an actionable hint pointing to `sumsync remote add`.
///
/// # Errors
/// Returns [`RemoteConfigError`] with a fail-closed, secret-free diagnostic.
pub fn parse_remote_uri(uri: &str) -> Result<RemoteEndpointRef, RemoteConfigError> {
    let trimmed = uri.trim();
    if trimmed.is_empty() {
        return Err(RemoteConfigError::InvalidUri {
            uri: redacted_uri(uri),
            reason: "endpoint URI must not be empty".to_owned(),
        });
    }

    let (scheme, rest) = trimmed.split_once("://").ok_or_else(|| {
        RemoteConfigError::InvalidUri {
            uri: redacted_uri(uri),
            reason: "remote endpoint URI must use one of the sftp://, webdav://, s3://, or smb:// schemes".to_owned(),
        }
    })?;

    let protocol =
        RemoteProtocol::from_uri_scheme(scheme).ok_or_else(|| RemoteConfigError::InvalidUri {
            uri: redacted_uri(uri),
            reason: format!(
                "unsupported scheme '{scheme}://' (supported remote schemes: sftp, webdav, s3, smb)"
            ),
        })?;

    let (authority, raw_root) = match rest.split_once('/') {
        Some((authority, raw_root)) => (authority, raw_root),
        None => (rest, ""),
    };

    // Zero-secret grammar FIRST: embedded credentials (`user:pass@host`) are rejected WITHOUT
    // echoing the URI, which may contain plaintext secrets. This check MUST run before any
    // error variant that echoes the full URI.
    if authority.contains('@') {
        return Err(RemoteConfigError::EmbeddedCredentials);
    }

    if rest.contains('?') || rest.contains('#') {
        return Err(RemoteConfigError::InvalidUri {
            uri: redacted_uri(uri),
            reason: "remote endpoint URI must not contain query parameters or fragments".to_owned(),
        });
    }
    if rest.contains('\\') {
        return Err(RemoteConfigError::InvalidUri {
            uri: redacted_uri(uri),
            reason: "remote endpoint URI must use '/' path separators (not '\\')".to_owned(),
        });
    }

    validate_profile_name(authority)?;

    let root_path = if raw_root.is_empty() {
        None
    } else {
        let trimmed_root = raw_root.trim_end_matches('/');
        if trimmed_root.is_empty() {
            if raw_root.len() > 1 {
                return Err(RemoteConfigError::InvalidUri {
                    uri: redacted_uri(uri),
                    reason: "remote endpoint URI contains empty path segments".to_owned(),
                });
            }
            None
        } else {
            let rel = RelPath::new(trimmed_root).map_err(|err| RemoteConfigError::InvalidUri {
                uri: redacted_uri(uri),
                reason: format!("invalid remote root path '{trimmed_root}': {err}"),
            })?;
            // Reserved system paths (§8.2.1): the version folder and reserved temp prefixes
            // are SumSync's own artifacts and must never be a sync root.
            if let Some(reserved) = reserved_system_path_segment(&rel) {
                return Err(RemoteConfigError::InvalidUri {
                    uri: redacted_uri(uri),
                    reason: format!(
                        "remote root path must not contain reserved system path segment '{reserved}' (SumSync version/temp artifacts are never sync roots)"
                    ),
                });
            }
            Some(rel)
        }
    };

    Ok(RemoteEndpointRef {
        protocol,
        profile: authority.to_owned(),
        root_path,
    })
}

/// Returns the first segment of `root_path` that is a reserved SumSync system path (the
/// default version folder [`DEFAULT_VERSIONS_FOLDER`] or one of the reserved temp prefixes
/// [`SYSTEM_TEMP_PREFIXES`]), if any. Reserved system paths are SumSync's own artifacts and
/// must never be a sync root (`docs/specs/remote.md` §8.2.1).
fn reserved_system_path_segment(root_path: &RelPath) -> Option<String> {
    root_path
        .segments()
        .find(|segment| {
            *segment == DEFAULT_VERSIONS_FOLDER
                || SYSTEM_TEMP_PREFIXES
                    .iter()
                    .any(|prefix| segment.starts_with(*prefix))
        })
        .map(str::to_owned)
}

// ============================================================================
// Sibling NFC normalization & collision detection (§8.3.3, Invariant I6/I11)
// ============================================================================

/// Result of NFC-normalizing the raw sibling entry names of one scanned directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiblingNfcNormalization {
    /// Entries whose NFC-normalized [`RelPath`] is unique among siblings, mapped to their
    /// **raw** on-wire name (for raw-name exception tracking; `raw != NFC` only when the
    /// server emitted a non-NFC name).
    pub unique: BTreeMap<RelPath, String>,
    /// Deterministic, non-fatal scan observations: one
    /// [`ScanIssue::NormalizationCollision`] per colliding group (ALL members omitted from
    /// [`Self::unique`] — never guessing between colliding siblings) plus one
    /// [`ScanIssue::InvalidLocalPath`] per raw name that cannot form a valid `RelPath`.
    pub issues: Vec<ScanIssue>,
}

/// NFC-normalizes the raw sibling entry names of a single scanned directory and detects
/// [`ScanIssue::NormalizationCollision`] groups (`docs/specs/remote.md` §8.3.3).
///
/// Each raw name is validated as a SINGLE path segment via [`RelPath::from_segments`] (so a
/// malformed or malicious remote directory listing can never inject `/` path-separator
/// structure into the snapshot) and normalized through Unicode NFC. When two or more raw
/// siblings normalize to the same NFC `RelPath`, **every** member of that group is omitted
/// from [`SiblingNfcNormalization::unique`] and a single `ScanIssue::NormalizationCollision`
/// is emitted carrying all colliding raw names (sorted for determinism). Raw names that
/// cannot form a valid single-segment `RelPath` are reported via
/// [`ScanIssue::InvalidLocalPath`]. Output is fully order-invariant: permuting the input
/// never changes the result (collisions sort by normalized path, invalid names sort by raw
/// name).
#[must_use]
pub fn normalize_sibling_names<I>(raw_names: I) -> SiblingNfcNormalization
where
    I: IntoIterator,
    I::Item: AsRef<str>,
{
    // Group raw names by their NFC-normalized representation.
    let mut grouped: BTreeMap<RelPath, Vec<String>> = BTreeMap::new();
    let mut invalid: Vec<ScanIssue> = Vec::new();

    for raw in raw_names {
        let raw = raw.as_ref();
        // Single-segment validation: rejects `/` path-separator injection from malformed
        // remote listings (a sibling name is NEVER a nested path).
        match RelPath::from_segments([raw]) {
            Ok(normalized) => grouped.entry(normalized).or_default().push(raw.to_owned()),
            Err(err) => invalid.push(ScanIssue::InvalidLocalPath {
                raw_path: raw.to_owned(),
                reason: err.to_string(),
            }),
        }
    }

    let mut unique = BTreeMap::new();
    let mut collisions = Vec::new();

    for (normalized, mut raw_group) in grouped {
        if raw_group.len() == 1 {
            // `BTreeMap` insertion above guarantees exactly one raw name per unique key.
            let raw_name = raw_group
                .pop()
                .expect("unique group holds exactly one raw name");
            unique.insert(normalized, raw_name);
        } else {
            // NFC collision: omit ALL colliding siblings (never guessing between them).
            // Raw names are sorted for deterministic output (no dedup: two byte-identical
            // sibling names are impossible on real filesystems but fail closed here).
            raw_group.sort();
            collisions.push(ScanIssue::NormalizationCollision {
                normalized_path: normalized,
                raw_names: raw_group,
            });
        }
    }

    // Deterministic issue ordering: collisions sorted by normalized path first (BTreeMap
    // iteration order), then invalid raw names sorted by raw name (order-invariant).
    collisions.sort_by_key(issue_sort_key);
    invalid.sort_by_key(issue_sort_key);

    let mut issues = collisions;
    issues.extend(invalid);

    SiblingNfcNormalization { unique, issues }
}

fn issue_sort_key(issue: &ScanIssue) -> (u8, String) {
    match issue {
        ScanIssue::NormalizationCollision {
            normalized_path, ..
        } => (0, normalized_path.as_str().to_owned()),
        ScanIssue::PermissionDenied { path, .. } => (1, path.as_str().to_owned()),
        ScanIssue::InvalidLocalPath { raw_path, .. } => (2, raw_path.clone()),
    }
}

fn scan_issue_sort_key(issue: &ScanIssue) -> (u8, &str, String) {
    match issue {
        ScanIssue::NormalizationCollision {
            normalized_path,
            raw_names,
        } => (0u8, normalized_path.as_str(), raw_names.join("\0")),
        ScanIssue::PermissionDenied {
            path,
            is_directory,
            message,
        } => (1u8, path.as_str(), format!("{is_directory}:{message}")),
        ScanIssue::InvalidLocalPath { raw_path, reason } => {
            (2u8, raw_path.as_str(), reason.clone())
        }
    }
}

/// Deterministically sorts [`ScanIssue`]s so concurrent directory scans emit identical issue
/// ordering regardless of task completion order (`docs/specs/remote.md` §8.3.3).
pub(crate) fn sort_scan_issues(issues: &mut [ScanIssue]) {
    issues.sort_by(|a, b| scan_issue_sort_key(a).cmp(&scan_issue_sort_key(b)));
}

// ============================================================================
// System-folder & reserved temp-prefix scan skipping (§8.3.3)
// ============================================================================

/// Returns `true` when a scanned directory entry name is a SumSync system artifact that
/// remote scans must skip (`docs/specs/remote.md` §8.3.3, consistency with `LocalEndpoint`
/// and the canonical engine system rules in `sumsync_model::policy`):
///
/// - the configured `<version_folder>` (default `.sumsync-versions` when empty), and
/// - reserved temp prefixes `.sumsync.tmp.*`, `.sumsync.case.*`, `.sumsync.swap.*`
///   (canonical [`SYSTEM_TEMP_PREFIXES`], matched segment-wise exactly like
///   `CompiledFilterRules::is_system_excluded`).
#[must_use]
pub fn is_system_scan_entry(name: &str, version_folder: &str) -> bool {
    let folder = if version_folder.is_empty() {
        DEFAULT_VERSIONS_FOLDER
    } else {
        version_folder
    };
    if name == folder {
        return true;
    }
    SYSTEM_TEMP_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(*prefix))
}

// ============================================================================
// Dynamic two-file case-sensitivity probe (§8.3.1, Invariant I6)
// ============================================================================

/// Byte length of the per-invocation CSPRNG nonce embedded in case-probe filenames and payloads
/// (`16` bytes -> `32` lowercase hex characters).
const CASE_PROBE_NONCE_BYTES: usize = 16;

/// Outcome of [`probe_case_sensitivity_with_report`], surfacing cleanup failures so callers can
/// observe and report them while failing closed to [`CaseFoldingMode::UnicodeFull`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseProbeOutcome {
    /// Resulting conservative case-folding mode (always [`CaseFoldingMode::UnicodeFull`] on any
    /// probe or cleanup failure).
    pub mode: CaseFoldingMode,
    /// Human-readable descriptions of any `probe_remove` errors encountered during cleanup.
    pub cleanup_errors: Vec<String>,
}

/// Generates a fresh lowercase hex-encoded CSPRNG nonce for a single probe invocation.
/// Returns `None` if the OS RNG fails (callers fail closed to `CaseFoldingMode::UnicodeFull`).
pub(crate) fn generate_probe_nonce() -> Option<String> {
    let mut bytes = [0u8; CASE_PROBE_NONCE_BYTES];
    getrandom::fill(&mut bytes).ok()?;
    let mut out = String::with_capacity(CASE_PROBE_NONCE_BYTES * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    Some(out)
}

/// Dynamically probes whether `endpoint`'s root is case-sensitive using a nonce-scoped,
/// job-scoped two-file probe (`docs/specs/remote.md` §8.3.1, Invariant **I6**):
///
/// 1. Generates a unique per-invocation CSPRNG `<nonce>` so concurrent `sumsync plan` or
///    `sumsync remote test` runs on the same root never collide or spoof each other's probe reads.
/// 2. Exclusively creates `.sumsync.tmp.<job8>.caseprobe-<nonce>-a` (marker `"a:<nonce>"`) DIRECTLY
///    at the probe path via [`sumsync_storage::CaseProbeOps::probe_write`] — no `write_stream`
///    temp staging and no `UnicodeFull` case-collision preconditions.
/// 3. Exclusively creates `.sumsync.tmp.<job8>.caseprobe-<nonce>-A` (marker `"A:<nonce>"`). On a
///    case-insensitive root the second exclusive create collides or overwrites the first entry.
/// 4. Verifies both entries exist distinctly as regular files and re-reads the lowercase probe
///    file; its content MUST match `"a:<nonce>"` exactly to narrow to [`CaseFoldingMode::None`]
///    (`supports_case_only_rename = true`).
/// 5. **Guaranteed O(1) cleanup:** always attempts to remove both probe files via direct
///    [`sumsync_storage::CaseProbeOps::probe_remove`] calls before returning, even on error. If
///    either cleanup fails, logs the error and **fails closed** to [`CaseFoldingMode::UnicodeFull`].
///
/// **Fail-safe fallback (I6):** on RNG failure, read-only mounts, permission denials, aliasing
/// (case-insensitive roots), cleanup failure, or ANY probe I/O error, returns
/// [`CaseFoldingMode::UnicodeFull`] (`supports_case_only_rename = false`) so post-plan
/// `CaseCollision` checks remain strictly sound.
///
/// `job_id` MUST be the same job identifier used to construct `endpoint` so probe cleanup
/// targets the endpoint's own job-scoped `.sumsync.tmp.<job8>.*` temp prefix.
pub async fn probe_case_sensitivity<E>(endpoint: &E, job_id: &str) -> CaseFoldingMode
where
    E: CaseProbeOps + ?Sized,
{
    let outcome = probe_case_sensitivity_with_report(endpoint, job_id).await;
    for err in &outcome.cleanup_errors {
        warn(&format!(
            "warning: case-sensitivity probe cleanup failed: {err}"
        ));
    }
    outcome.mode
}

static WARNING_SINK: OnceLock<fn(&str)> = OnceLock::new();

/// Routes this crate's user-facing warnings to `sink` instead of `stderr`, so a front end can
/// clear transient terminal output first. Only the first call takes effect.
pub fn set_warning_sink(sink: fn(&str)) {
    let _ = WARNING_SINK.set(sink);
}

fn warn(message: &str) {
    match WARNING_SINK.get() {
        Some(sink) => sink(message),
        None => eprintln!("{message}"),
    }
}

/// Like [`probe_case_sensitivity`], returning both the resulting [`CaseFoldingMode`] and any
/// cleanup errors encountered (already forcing `mode = CaseFoldingMode::UnicodeFull` when
/// `cleanup_errors` is non-empty).
pub async fn probe_case_sensitivity_with_report<E>(endpoint: &E, job_id: &str) -> CaseProbeOutcome
where
    E: CaseProbeOps + ?Sized,
{
    let Some(nonce) = generate_probe_nonce() else {
        return CaseProbeOutcome {
            mode: CaseFoldingMode::UnicodeFull,
            cleanup_errors: Vec::new(),
        };
    };
    probe_case_sensitivity_with_nonce(endpoint, job_id, &nonce).await
}

/// Runs the two-file case-sensitivity probe using an explicit caller-supplied `nonce` (used by
/// [`probe_case_sensitivity_with_report`] and deterministic concurrency tests).
pub async fn probe_case_sensitivity_with_nonce<E>(
    endpoint: &E,
    job_id: &str,
    nonce: &str,
) -> CaseProbeOutcome
where
    E: CaseProbeOps + ?Sized,
{
    let job8 = sumsync_storage::job_prefix(job_id);
    let lower_suffix = format!("caseprobe-{nonce}-a");
    let upper_suffix = format!("caseprobe-{nonce}-A");
    let lower_marker = format!("a:{nonce}");
    let upper_marker = format!("A:{nonce}");

    // `job_prefix` always yields 8 lowercase-alphanumeric chars; defensive fallback keeps the
    // probe fail-safe even for malformed caller-supplied nonces.
    let (Ok(lower), Ok(upper)) = (
        RelPath::new(sumsync_storage::temp_file_name(&job8, &lower_suffix)),
        RelPath::new(sumsync_storage::temp_file_name(&job8, &upper_suffix)),
    ) else {
        return CaseProbeOutcome {
            mode: CaseFoldingMode::UnicodeFull,
            cleanup_errors: Vec::new(),
        };
    };

    let probe_mode = match run_case_probe(
        endpoint,
        &lower,
        &upper,
        lower_marker.as_bytes(),
        upper_marker.as_bytes(),
    )
    .await
    {
        Ok(true) => CaseFoldingMode::None,
        Ok(false) | Err(_) => CaseFoldingMode::UnicodeFull,
    };

    // Guaranteed cleanup even when the probe errored (finally-style).
    let cleanup_errors = cleanup_case_probe_files(endpoint, &lower, &upper).await;
    // Fail closed whenever cleanup failed (e.g. symlink trap / RemoveDenied / stale residue).
    let mode = if cleanup_errors.is_empty() {
        probe_mode
    } else {
        CaseFoldingMode::UnicodeFull
    };

    CaseProbeOutcome {
        mode,
        cleanup_errors,
    }
}

async fn run_case_probe<E>(
    endpoint: &E,
    lower: &RelPath,
    upper: &RelPath,
    lower_marker: &[u8],
    upper_marker: &[u8],
) -> Result<bool, StorageError>
where
    E: CaseProbeOps + ?Sized,
{
    // Step 1: exclusively create the lowercase probe file directly at the probe path.
    endpoint.probe_write(lower, lower_marker).await?;

    // Step 2: exclusively create the uppercase probe file. On a case-insensitive root this
    // collides with step 1 (rejected by exclusive create) or overwrites the same entry (caught
    // by the exact payload verification in step 4).
    endpoint.probe_write(upper, upper_marker).await?;

    // Step 3: verify both probe entries exist distinctly as regular files.
    if !endpoint.probe_exists(lower).await? || !endpoint.probe_exists(upper).await? {
        return Ok(false);
    }

    // Step 4: re-read the lowercase probe file; it MUST still match `lower_marker` verbatim.
    let content = endpoint.probe_read(lower).await?;
    Ok(content == lower_marker)
}

async fn cleanup_case_probe_files<E>(endpoint: &E, lower: &RelPath, upper: &RelPath) -> Vec<String>
where
    E: CaseProbeOps + ?Sized,
{
    // O(1): attempt BOTH direct, idempotent removes of the reserved probe files and collect any
    // failure (never short-circuiting and never running a recursive cleanup scan).
    let mut errors = Vec::new();
    if let Err(err) = endpoint.probe_remove(lower).await {
        errors.push(format!("failed to remove probe file '{lower}': {err}"));
    }
    if let Err(err) = endpoint.probe_remove(upper).await {
        errors.push(format!("failed to remove probe file '{upper}': {err}"));
    }
    errors
}

// ============================================================================
// Canonical failure classification & bounded retry defaults (§8.3.5)
// ============================================================================

/// Canonical remote failure kinds mapped to `StorageError` variants by
/// [`classify_remote_failure`] (`docs/specs/remote.md` §8.3.5).
///
/// `VerificationMismatch` and `Unsupported` failures are constructed directly by backends
/// with exact expected/actual hash or operation context (they are trivial to build and
/// backend-specific); every protocol-status classification flows through this enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RemoteFailureKind {
    /// Host unreachable, DNS failure, missing share/bucket/root dir -> `RootUnavailable`.
    RootUnavailable,
    /// Auth failure, invalid/mismatched SSH host key, HTTP `401`/`403`, SMB
    /// `STATUS_ACCESS_DENIED` / `STATUS_LOGON_FAILURE` -> `PermissionDenied`.
    AuthDenied,
    /// HTTP `412 Precondition Failed`, `expected_target`/`expected_source` mismatch,
    /// unexpected existing file on no-clobber -> `PreconditionFailed`.
    Precondition,
    /// HTTP `423 Locked` (WebDAV), SMB `STATUS_SHARING_VIOLATION` / `STATUS_LOCK_CONFLICT`
    /// -> `TargetLocked`.
    TargetLocked,
    /// HTTP `429 Too Many Requests` / `503 Service Unavailable` (honoring `Retry-After`)
    /// -> `Throttled`.
    Throttled,
    /// TCP reset, timeout, TLS/SSH disconnect, HTTP `500`/`502`/`504`, SFTP channel EOF
    /// -> `Transient`.
    Transient,
    /// Invalid path/config, HTTP `400`/`405`/`413` -> `Permanent`.
    InvalidConfig,
}

impl RemoteFailureKind {
    /// Returns a stable human-readable label for diagnostics (never containing secrets).
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::RootUnavailable => "root-unavailable",
            Self::AuthDenied => "auth-denied",
            Self::Precondition => "precondition-failed",
            Self::TargetLocked => "target-locked",
            Self::Throttled => "throttled",
            Self::Transient => "transient",
            Self::InvalidConfig => "invalid-config",
        }
    }

    /// Maps an HTTP-style status code to the canonical failure kind per the §8.3.5 matrix
    /// (401/403 -> `AuthDenied`, 408 -> `Transient`, 412 -> `Precondition`,
    /// 423 -> `TargetLocked`, 429/503 -> `Throttled`, 400/405/413 and all other 4xx ->
    /// `InvalidConfig` (`Permanent`); 500/502/504 and all other non-4xx -> `Transient`).
    #[must_use]
    pub const fn from_http_status(status: u16) -> Self {
        match status {
            401 | 403 => Self::AuthDenied,
            408 => Self::Transient,
            412 => Self::Precondition,
            423 => Self::TargetLocked,
            429 | 503 => Self::Throttled,
            400..=499 => Self::InvalidConfig,
            _ => Self::Transient,
        }
    }

    /// Returns `true` when the bounded retry loop may retry this kind
    /// (`Throttled`, `Transient`, and `TargetLocked` sharing-violation backoff are retryable;
    /// everything else fails closed immediately).
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::Throttled | Self::Transient | Self::TargetLocked)
    }
}

/// Default `Retry-After` (seconds) applied when a throttling response carries no
/// `Retry-After` header.
pub const DEFAULT_THROTTLE_RETRY_AFTER_SECS: u64 = 30;

/// Maps a [`RemoteFailureKind`] to the canonical [`StorageError`] variant (§8.3.5), attaching
/// `path` context for the path-scoped `Precondition` / `TargetLocked` kinds.
///
/// A path-scoped kind reaching this classifier WITHOUT a `path` is a caller bug and fails
/// closed as [`StorageError::Permanent`] with a diagnostic (never silently misclassified).
/// `Throttled` uses `retry_after_secs` when provided, otherwise
/// [`DEFAULT_THROTTLE_RETRY_AFTER_SECS`].
#[must_use]
pub fn classify_remote_failure(
    kind: RemoteFailureKind,
    detail: impl Into<String>,
    path: Option<RelPath>,
    retry_after_secs: Option<u64>,
) -> StorageError {
    let detail = detail.into();
    match kind {
        RemoteFailureKind::RootUnavailable => StorageError::RootUnavailable(detail),
        RemoteFailureKind::AuthDenied => StorageError::PermissionDenied(detail),
        RemoteFailureKind::Precondition => match path {
            Some(path) => StorageError::PreconditionFailed {
                path,
                reason: detail,
            },
            None => StorageError::Permanent(format!(
                "remote precondition failure requires path context: {detail}"
            )),
        },
        RemoteFailureKind::TargetLocked => match path {
            Some(path) => StorageError::TargetLocked(path),
            None => StorageError::Permanent(format!(
                "remote target-lock failure requires path context: {detail}"
            )),
        },
        RemoteFailureKind::Throttled => StorageError::Throttled {
            retry_after_secs: retry_after_secs
                .unwrap_or(DEFAULT_THROTTLE_RETRY_AFTER_SECS)
                .min(MAX_RETRY_AFTER_CAP.as_secs()),
        },
        RemoteFailureKind::Transient => StorageError::Transient(detail),
        RemoteFailureKind::InvalidConfig => StorageError::Permanent(detail),
    }
}

// ============================================================================
// Bounded retry / timeout defaults (§8.3.5)
// ============================================================================

/// Default bounded retry attempts per remote operation (§8.3.5).
pub const DEFAULT_MAX_RETRIES: u32 = 3;
/// Minimum allowed user-configured retry count (`0` executes a single attempt with zero retries).
pub const MIN_MAX_RETRIES: u32 = 0;
/// Maximum allowed user-configured retry count (`20` attempts; prevents runaway unattended hangs).
pub const MAX_MAX_RETRIES: u32 = 20;

/// Validates a user-supplied retry count within the fail-closed sane bound
/// `[MIN_MAX_RETRIES, MAX_MAX_RETRIES]` (`0..=20`, where `0` disables retries).
///
/// # Errors
/// Returns [`RemoteConfigError::InvalidMaxRetries`] when `count` exceeds [`MAX_MAX_RETRIES`].
pub const fn validate_max_retries(count: u32) -> Result<u32, RemoteConfigError> {
    if count > MAX_MAX_RETRIES {
        return Err(RemoteConfigError::InvalidMaxRetries {
            count,
            min: MIN_MAX_RETRIES,
            max: MAX_MAX_RETRIES,
        });
    }
    Ok(count)
}
/// Default exponential-backoff base delay in milliseconds.
pub const DEFAULT_RETRY_BASE_DELAY_MS: u64 = 250;
/// Default exponential-backoff ceiling in milliseconds.
pub const DEFAULT_RETRY_MAX_DELAY_MS: u64 = 8_000;
/// Default per-request timeout in milliseconds (`30s`; used for SFTP and SMB2/3 RPCs).
pub const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 30_000;
/// Default per-request timeout in seconds (`30s`; used for SFTP and SMB2/3 RPCs).
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = DEFAULT_REQUEST_TIMEOUT_MS / 1_000;
/// Minimum allowed user-configured per-request / idle-read timeout in seconds (`1s`).
pub const MIN_REQUEST_TIMEOUT_SECS: u64 = 1;
/// Maximum allowed user-configured per-request / idle-read timeout in seconds (`3600s` / 1 hour).
pub const MAX_REQUEST_TIMEOUT_SECS: u64 = 3_600;

/// Validates a user-supplied per-request / idle-read timeout (in seconds) within the fail-closed
/// sane bound `[MIN_REQUEST_TIMEOUT_SECS, MAX_REQUEST_TIMEOUT_SECS]` (`1..=3600` seconds).
///
/// # Errors
/// Returns [`RemoteConfigError::InvalidRequestTimeout`] when `secs` is `0` or exceeds
/// [`MAX_REQUEST_TIMEOUT_SECS`].
pub const fn validate_request_timeout_secs(secs: u64) -> Result<Duration, RemoteConfigError> {
    if secs < MIN_REQUEST_TIMEOUT_SECS || secs > MAX_REQUEST_TIMEOUT_SECS {
        return Err(RemoteConfigError::InvalidRequestTimeout {
            secs,
            min: MIN_REQUEST_TIMEOUT_SECS,
            max: MAX_REQUEST_TIMEOUT_SECS,
        });
    }
    Ok(Duration::from_secs(secs))
}

/// Default connect/session-establishment timeout in milliseconds (`30s`).
pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 30_000;
/// Default connect/session-establishment timeout in seconds (`30s`).
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = DEFAULT_CONNECT_TIMEOUT_MS / 1_000;
/// Minimum allowed user-configured connect timeout in seconds (`1s`).
pub const MIN_CONNECT_TIMEOUT_SECS: u64 = 1;
/// Maximum allowed user-configured connect timeout in seconds (`600s` / 10 minutes).
pub const MAX_CONNECT_TIMEOUT_SECS: u64 = 600;

/// Validates a user-supplied connect timeout (in seconds) within the fail-closed sane bound
/// `[MIN_CONNECT_TIMEOUT_SECS, MAX_CONNECT_TIMEOUT_SECS]` (`1..=600` seconds).
///
/// # Errors
/// Returns [`RemoteConfigError::InvalidConnectTimeout`] when `secs` is `0` or exceeds
/// [`MAX_CONNECT_TIMEOUT_SECS`].
pub const fn validate_connect_timeout_secs(secs: u64) -> Result<Duration, RemoteConfigError> {
    if secs < MIN_CONNECT_TIMEOUT_SECS || secs > MAX_CONNECT_TIMEOUT_SECS {
        return Err(RemoteConfigError::InvalidConnectTimeout {
            secs,
            min: MIN_CONNECT_TIMEOUT_SECS,
            max: MAX_CONNECT_TIMEOUT_SECS,
        });
    }
    Ok(Duration::from_secs(secs))
}
/// Default per-read idle socket timeout for WebDAV and S3 HTTP streaming clients (60 s).
///
/// Matches `sumsync-onedrive`'s streaming client and SFTP's inactivity timeout. Applied via
/// `reqwest::ClientBuilder::read_timeout` (NEVER whole-request `.timeout()`) so legitimate
/// multi-minute large-file transfers over slow links are never aborted while bytes actively flow
/// (`docs/specs/remote.md` §8.4.2, §8.4.3).
pub const DEFAULT_HTTP_READ_TIMEOUT_MS: u64 = 60_000;
/// Default per-read idle socket timeout for WebDAV and S3 HTTP streaming clients in seconds (`60s`).
pub const DEFAULT_HTTP_READ_TIMEOUT_SECS: u64 = DEFAULT_HTTP_READ_TIMEOUT_MS / 1_000;
/// Hard cap applied to server-supplied `Retry-After` hints (runaway protection).
pub const MAX_RETRY_AFTER_CAP: Duration = Duration::from_secs(3_600);

/// Returns `true` when an HTTP status code is transiently retryable per §8.3.5
/// (`408`, `429`, `500`, `502`, `503`, `504`).
///
/// Statuses such as `401`, `403`, `404`, `409`, `412`, `416`, `423`, and all other `4xx`
/// responses fail fast without retrying through this predicate.
#[must_use]
pub(crate) const fn is_retryable_http_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
}

/// Returns `true` when `err` is retryable under the shared [`RetryPolicy`] loop (§8.3.5).
///
/// Retries only [`StorageError::Throttled`] and [`StorageError::Transient`] (plus
/// [`StorageError::TargetLocked`] when `retry_target_locked` is explicitly enabled for SMB
/// sharing-violation backoff). Never retries `PermissionDenied`, `PreconditionFailed`,
/// `VerificationMismatch`, `Unsupported`, `Permanent`, `RootUnavailable`, or `CursorExpired`.
#[must_use]
pub const fn is_retryable_storage_error(err: &StorageError, retry_target_locked: bool) -> bool {
    match err {
        StorageError::Throttled { .. } | StorageError::Transient(_) => true,
        StorageError::TargetLocked(_) => retry_target_locked,
        StorageError::RootUnavailable(_)
        | StorageError::CursorExpired
        | StorageError::PreconditionFailed { .. }
        | StorageError::VerificationMismatch { .. }
        | StorageError::Unsupported { .. }
        | StorageError::PermissionDenied(_)
        | StorageError::Permanent(_) => false,
    }
}

/// Returns `true` when the cooperative cancel signal is active and the current task is NOT
/// inside [`sumsync_storage::with_uncancellable_cleanup`].
pub(crate) fn is_cancel_active(cancel: Option<&tokio::sync::watch::Receiver<bool>>) -> bool {
    !sumsync_storage::is_in_cleanup_scope() && cancel.is_some_and(|rx| *rx.borrow())
}

/// Computes a positive random jitter duration in `0..=max_jitter` using OS entropy (`getrandom`).
///
/// Adding positive jitter guarantees server-supplied `Retry-After` minimums are strictly honored
/// while desynchronizing concurrent workers (matching `sumsync-onedrive`'s retry helper).
fn compute_positive_jitter(max_jitter: Duration) -> Duration {
    if max_jitter.is_zero() {
        return Duration::ZERO;
    }

    let max_millis = u64::try_from(max_jitter.as_millis()).unwrap_or(u64::MAX);
    if max_millis == 0 {
        let max_micros = u64::try_from(max_jitter.as_micros()).unwrap_or(u64::MAX);
        if max_micros == 0 {
            return Duration::ZERO;
        }
        return Duration::from_micros(random_u64_inclusive(max_micros));
    }

    Duration::from_millis(random_u64_inclusive(max_millis))
}

fn random_u64_inclusive(max_inclusive: u64) -> u64 {
    let mut buf = [0u8; 8];
    if getrandom::fill(&mut buf).is_err() {
        return max_inclusive / 2;
    }
    let sample = u64::from_le_bytes(buf);
    match max_inclusive.checked_add(1) {
        Some(span) => sample % span,
        None => sample,
    }
}

/// Sleeps for `delay`, aborting promptly if `cancel` fires (unless running inside
/// [`sumsync_storage::with_uncancellable_cleanup`]).
///
/// Returns `true` when cancelled before `delay` elapsed, `false` otherwise.
pub(crate) async fn sleep_backoff_cancellable(
    delay: Duration,
    cancel: Option<&tokio::sync::watch::Receiver<bool>>,
) -> bool {
    if delay.is_zero() {
        return is_cancel_active(cancel);
    }
    if !sumsync_storage::is_in_cleanup_scope()
        && let Some(rx) = cancel
    {
        return tokio::select! {
            biased;
            () = wait_for_cancel_watch(Some(rx)) => true,
            () = tokio::time::sleep(delay) => false,
        };
    }
    tokio::time::sleep(delay).await;
    false
}

/// Bounded retry + timeout policy shared by all remote backends (§8.3.5).
///
/// Retries are strictly bounded by [`Self::max_retries`] and exponential backoff capped at
/// [`Self::max_delay`]; server `Retry-After` hints are honored (capped at
/// [`MAX_RETRY_AFTER_CAP`], never below the computed backoff so tiny hints cannot trigger
/// retry storms).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Maximum retry attempts after the first failure (default: 3).
    pub max_retries: u32,
    /// Exponential-backoff base delay (default: 250 ms).
    pub base_delay: Duration,
    /// Exponential-backoff ceiling (default: 8 s).
    pub max_delay: Duration,
    /// Per-request timeout (default: 30 s).
    pub request_timeout: Duration,
    /// Connect/session-establishment timeout (default: 30 s).
    pub connect_timeout: Duration,
}

impl RetryPolicy {
    /// Returns the bounded defaults documented in §8.3.5.
    #[must_use]
    pub const fn bounded_defaults() -> Self {
        Self {
            max_retries: DEFAULT_MAX_RETRIES,
            base_delay: Duration::from_millis(DEFAULT_RETRY_BASE_DELAY_MS),
            max_delay: Duration::from_millis(DEFAULT_RETRY_MAX_DELAY_MS),
            request_timeout: Duration::from_millis(DEFAULT_REQUEST_TIMEOUT_MS),
            connect_timeout: Duration::from_millis(DEFAULT_CONNECT_TIMEOUT_MS),
        }
    }

    /// Returns a copy of this policy with [`Self::max_retries`] updated while preserving
    /// `base_delay`, `max_delay`, `request_timeout`, and `connect_timeout`.
    #[must_use]
    pub const fn with_max_retries(mut self, max_retries: u32) -> Self {
        self.max_retries = max_retries;
        self
    }

    /// Returns `true` when another retry is allowed for a retryable failure after `attempt`
    /// prior attempts (0-based).
    #[must_use]
    pub fn should_retry(&self, attempt: u32, retryable: bool) -> bool {
        retryable && attempt < self.max_retries
    }

    /// Returns the exponential-backoff delay before retry `attempt + 1`
    /// (`base_delay * 2^attempt`, capped at [`Self::max_delay`], saturating safely).
    #[must_use]
    pub fn backoff_delay(&self, attempt: u32) -> Duration {
        let exponent = attempt.min(16);
        self.base_delay
            .saturating_mul(1_u32 << exponent)
            .min(self.max_delay)
    }

    /// Returns the effective delay before the next retry: the server `Retry-After` hint when
    /// provided (capped at [`MAX_RETRY_AFTER_CAP`], never below the computed backoff),
    /// otherwise the exponential [`Self::backoff_delay`].
    #[must_use]
    pub fn effective_delay(&self, attempt: u32, retry_after: Option<Duration>) -> Duration {
        let backoff = self.backoff_delay(attempt);
        match retry_after {
            Some(retry_after) => retry_after.min(MAX_RETRY_AFTER_CAP).max(backoff),
            None => backoff,
        }
    }

    /// Returns [`Self::effective_delay`] plus bounded positive CSPRNG jitter (desynchronizing
    /// concurrent workers while strictly honoring `Retry-After` minimums and
    /// [`MAX_RETRY_AFTER_CAP`]).
    ///
    /// When [`Self::base_delay`] is zero, returns the exact unjittered effective delay so
    /// deterministic zero-delay unit tests stay instant.
    #[must_use]
    pub fn jittered_delay(&self, attempt: u32, retry_after: Option<Duration>) -> Duration {
        let base = self.effective_delay(attempt, retry_after);
        if self.base_delay.is_zero() || base >= MAX_RETRY_AFTER_CAP {
            return base.min(MAX_RETRY_AFTER_CAP);
        }
        let jitter_cap = match retry_after {
            Some(_) => self.base_delay.min(Duration::from_secs(1)),
            None => (base / 4).min(Duration::from_secs(1)),
        };
        let combined = base.saturating_add(compute_positive_jitter(jitter_cap));
        match retry_after {
            Some(_) => combined.min(MAX_RETRY_AFTER_CAP),
            None => combined
                .min(self.max_delay.max(base))
                .min(MAX_RETRY_AFTER_CAP),
        }
    }

    /// Executes `op` with bounded exponential backoff, positive CSPRNG jitter, `Retry-After`
    /// honoring (capped at [`MAX_RETRY_AFTER_CAP`]), and cancellation-aware sleep respecting
    /// `cancel` and [`sumsync_storage::is_in_cleanup_scope`].
    ///
    /// Never skips attempt `0`. Retries only [`StorageError::Throttled`] and
    /// [`StorageError::Transient`] (plus [`StorageError::TargetLocked`] when
    /// `retry_target_locked` is `true`). Never retries `PermissionDenied`, `PreconditionFailed`,
    /// `VerificationMismatch`, `Unsupported`, `Permanent`, `RootUnavailable`, or `CursorExpired`.
    ///
    /// # Errors
    /// Returns the first non-retryable error, the final retryable error once
    /// [`Self::max_retries`] is exhausted, or [`StorageError::Transient`] if cancelled during
    /// retry backoff.
    pub async fn retry_with_cancel<T, F, Fut>(
        &self,
        op_label: &str,
        cancel: Option<&tokio::sync::watch::Receiver<bool>>,
        retry_target_locked: bool,
        op: F,
    ) -> Result<T, StorageError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T, StorageError>>,
    {
        self.retry_with_cancel_if(
            op_label,
            cancel,
            |err| is_retryable_storage_error(err, retry_target_locked),
            op,
        )
        .await
    }

    /// Like [`Self::retry_with_cancel`], using a caller-supplied predicate `should_retry_err`
    /// (for example to exclude HTTP `404` or gate reconnect retries on broken-session flags).
    ///
    /// # Errors
    /// Returns the first non-retryable error, the final retryable error once
    /// [`Self::max_retries`] is exhausted, or [`StorageError::Transient`] if cancelled during
    /// retry backoff.
    pub async fn retry_with_cancel_if<T, F, Fut, P>(
        &self,
        op_label: &str,
        cancel: Option<&tokio::sync::watch::Receiver<bool>>,
        mut should_retry_err: P,
        mut op: F,
    ) -> Result<T, StorageError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T, StorageError>>,
        P: FnMut(&StorageError) -> bool,
    {
        let mut attempt = 0_u32;
        loop {
            match op().await {
                Ok(value) => return Ok(value),
                Err(err) => {
                    if !should_retry_err(&err) || !self.should_retry(attempt, true) {
                        return Err(err);
                    }
                    if is_cancel_active(cancel) {
                        return Err(StorageError::Transient(format!(
                            "{op_label} cancelled during retry backoff"
                        )));
                    }
                    let retry_after = match &err {
                        StorageError::Throttled { retry_after_secs } => {
                            Some(Duration::from_secs(*retry_after_secs))
                        }
                        _ => None,
                    };
                    let delay = self.jittered_delay(attempt, retry_after);
                    attempt = attempt.saturating_add(1);
                    if sleep_backoff_cancellable(delay, cancel).await {
                        return Err(StorageError::Transient(format!(
                            "{op_label} cancelled during retry backoff"
                        )));
                    }
                }
            }
        }
    }
}

/// `opendal::raw::HttpFetch` implementation backed by the workspace's pure-Rust `reqwest 0.12`
/// (`rustls` `ring`) client with explicit `connect_timeout` and per-read idle `read_timeout`.
///
/// Using our own adapter (instead of `opendal::raw::HttpClient::new()`, which wraps `reqwest 0.13`
/// with no timeouts and leaks full URLs into `opendal::Error` context) guarantees:
/// 1. Bounded `connect_timeout` and idle `read_timeout` (NEVER whole-request `.timeout()`).
/// 2. `err.is_timeout()` errors are marked `.set_temporary()` for proper retry/error semantics.
/// 3. Zero URL, query-string, presigned-token, or credential leakage on send OR mid-body errors.
/// 4. Zero extra crate dependencies.
#[derive(Clone)]
pub(crate) struct TimeoutHttpFetch {
    client: reqwest::Client,
    connect_timeout: Duration,
    read_timeout: Duration,
    cancel: Option<tokio::sync::watch::Receiver<bool>>,
}

impl TimeoutHttpFetch {
    pub(crate) fn new(
        connect_timeout: Duration,
        read_timeout: Duration,
        follow_redirects: bool,
    ) -> opendal::Result<Self> {
        let client =
            build_http_client(connect_timeout, read_timeout, follow_redirects).map_err(|err| {
                opendal::Error::new(
                    opendal::ErrorKind::Unexpected,
                    format!("failed to build HTTP client: {}", err.without_url()),
                )
            })?;
        Ok(Self {
            client,
            connect_timeout,
            read_timeout,
            cancel: None,
        })
    }

    pub(crate) fn with_cancel_signal(
        mut self,
        cancel: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Self {
        self.cancel = cancel;
        self
    }
}

pub(crate) async fn wait_for_cancel_watch(cancel: Option<&tokio::sync::watch::Receiver<bool>>) {
    let Some(rx) = cancel else {
        std::future::pending::<()>().await;
        return;
    };
    let mut rx = rx.clone();
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
            return;
        }
    }
}

struct RespBytesStream<S> {
    inner: S,
    connect_timeout: Duration,
    read_timeout: Duration,
    cancel_fut: Option<std::sync::Mutex<Pin<Box<dyn std::future::Future<Output = ()> + Send>>>>,
    cancelled: bool,
}

impl<S> Stream for RespBytesStream<S>
where
    S: Stream<Item = Result<Bytes, reqwest::Error>> + Unpin,
{
    type Item = opendal::Result<Buffer>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.cancelled {
            return Poll::Ready(None);
        }
        if let Some(ref mut cancel_fut) = self.cancel_fut
            && cancel_fut
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_mut()
                .poll(cx)
                .is_ready()
        {
            self.cancel_fut = None;
            self.cancelled = true;
            return Poll::Ready(Some(Err(opendal::Error::new(
                opendal::ErrorKind::Unexpected,
                "HTTP response body cancelled",
            )
            .set_temporary())));
        }
        loop {
            match Pin::new(&mut self.inner).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Ok(bytes))) => {
                    if bytes.is_empty() {
                        continue;
                    }
                    return Poll::Ready(Some(Ok(Buffer::from(bytes))));
                }
                Poll::Ready(Some(Err(err))) => {
                    let msg = format_http_transport_error(
                        err,
                        "HTTP response body",
                        self.connect_timeout,
                        self.read_timeout,
                    );
                    return Poll::Ready(Some(Err(opendal::Error::new(
                        opendal::ErrorKind::Unexpected,
                        msg,
                    )
                    .set_temporary())));
                }
            }
        }
    }
}

impl HttpFetch for TimeoutHttpFetch {
    async fn fetch(&self, req: http::Request<Buffer>) -> opendal::Result<http::Response<HttpBody>> {
        let uri = req.uri().clone();
        let is_head = req.method() == http::Method::HEAD;
        let (parts, body) = req.into_parts();

        let url = reqwest::Url::parse(&uri.to_string()).map_err(|_| {
            opendal::Error::new(opendal::ErrorKind::Unexpected, "invalid HTTP request URL")
        })?;

        let mut req_builder = self
            .client
            .request(parts.method, url)
            .headers(parts.headers)
            .version(parts.version);

        if !body.is_empty() {
            req_builder = req_builder.body(reqwest::Body::from(body.to_bytes()));
        }

        let cancellable = !sumsync_storage::is_in_cleanup_scope();
        if cancellable && self.cancel.as_ref().is_some_and(|rx| *rx.borrow()) {
            return Err(opendal::Error::new(
                opendal::ErrorKind::Unexpected,
                "HTTP request cancelled",
            )
            .set_temporary());
        }

        let send_res = if cancellable {
            tokio::select! {
                biased;
                () = wait_for_cancel_watch(self.cancel.as_ref()) => {
                    return Err(opendal::Error::new(
                        opendal::ErrorKind::Unexpected,
                        "HTTP request cancelled in flight",
                    )
                    .set_temporary());
                }
                res = req_builder.send() => res,
            }
        } else {
            req_builder.send().await
        };
        let mut resp = send_res.map_err(|err| {
            let msg = format_http_transport_error(
                err,
                "HTTP request",
                self.connect_timeout,
                self.read_timeout,
            );
            opendal::Error::new(opendal::ErrorKind::Unexpected, msg).set_temporary()
        })?;

        let has_content_encoding = resp.headers().get(http::header::CONTENT_ENCODING).is_some();
        let content_length = if is_head || has_content_encoding {
            None
        } else {
            resp.headers()
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok())
        };

        let mut hr = http::Response::builder()
            .status(resp.status())
            .version(resp.version())
            .extension(uri);
        if let Some(headers) = hr.headers_mut() {
            std::mem::swap(headers, resp.headers_mut());
        }

        let cancel_fut = if cancellable {
            self.cancel.clone().map(|rx| {
                std::sync::Mutex::new(Box::pin(async move {
                    wait_for_cancel_watch(Some(&rx)).await;
                })
                    as Pin<Box<dyn std::future::Future<Output = ()> + Send>>)
            })
        } else {
            None
        };
        let body_stream = RespBytesStream {
            inner: resp.bytes_stream(),
            connect_timeout: self.connect_timeout,
            read_timeout: self.read_timeout,
            cancel_fut,
            cancelled: false,
        };
        let http_body = HttpBody::new(body_stream, content_length);
        hr.body(http_body).map_err(|_| {
            opendal::Error::new(
                opendal::ErrorKind::Unexpected,
                "failed to construct HTTP response",
            )
        })
    }
}

/// Builds a pure-Rust `reqwest::Client` (`rustls` `ring`) configured with explicit
/// `connect_timeout` and per-read idle `read_timeout` (NEVER whole-request `.timeout()`).
///
/// When `follow_redirects` is `false`, sets `redirect::Policy::none()` so credentials or
/// SigV4-signed requests are never forwarded across redirects.
pub(crate) fn build_http_client(
    connect_timeout: Duration,
    read_timeout: Duration,
    follow_redirects: bool,
) -> Result<reqwest::Client, reqwest::Error> {
    crate::webdav::ensure_rustls_ring_provider();
    let mut builder = reqwest::Client::builder()
        .use_rustls_tls()
        .connect_timeout(connect_timeout)
        .read_timeout(read_timeout);
    if !follow_redirects {
        builder = builder.redirect(reqwest::redirect::Policy::none());
    }
    builder.build()
}

/// Formats a `reqwest::Error` into an actionable, secret-free diagnostic message.
///
/// Strips URLs, query strings, and userinfo via `without_url()` so presigned URLs, tokens, or
/// credentials can never leak into logs or error strings (`docs/specs/remote.md` §8.3.5).
pub(crate) fn format_http_transport_error(
    err: reqwest::Error,
    op_label: &str,
    connect_timeout: Duration,
    read_timeout: Duration,
) -> String {
    if err.is_timeout() {
        if err.is_connect() {
            format!("{op_label} timed out while connecting after {connect_timeout:?}")
        } else {
            format!(
                "{op_label} timed out waiting for server data (idle read timeout {read_timeout:?})"
            )
        }
    } else if err.is_connect() {
        format!("{op_label} failed to connect: {}", err.without_url())
    } else {
        format!("{op_label} failed: {}", err.without_url())
    }
}

/// Walks an `opendal::Error` source chain looking for a wrapped `reqwest::Error`.
///
/// Returns a clean, secret-free diagnostic string (never echoing URLs, query strings, or
/// credentials) when found, distinguishing connect timeouts from idle read timeouts.
pub(crate) fn extract_opendal_transport_error(
    err: &opendal::Error,
    connect_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
) -> Option<String> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(err);
    for _ in 0..8 {
        let source = cur?;
        if let Some(req_err) = source.downcast_ref::<reqwest::Error>() {
            return Some(format_borrowed_reqwest_error(
                req_err,
                connect_timeout,
                read_timeout,
            ));
        }
        cur = source.source();
    }
    None
}

fn format_borrowed_reqwest_error(
    req_err: &reqwest::Error,
    connect_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
) -> String {
    if req_err.is_timeout() {
        if req_err.is_connect() {
            match connect_timeout {
                Some(d) => format!("HTTP connect timed out after {d:?}"),
                None => "HTTP connect timed out".to_owned(),
            }
        } else {
            match read_timeout {
                Some(d) => {
                    format!(
                        "HTTP request timed out waiting for server data (idle read timeout {d:?})"
                    )
                }
                None => {
                    "HTTP request timed out waiting for server data (idle read timeout)".to_owned()
                }
            }
        }
    } else if req_err.is_connect() {
        "HTTP connect failed".to_owned()
    } else if req_err.is_body() {
        "HTTP body transfer error".to_owned()
    } else if req_err.is_decode() {
        "HTTP response decode error".to_owned()
    } else if req_err.is_request() {
        "HTTP request error".to_owned()
    } else if let Some(status) = req_err.status() {
        format!("HTTP status {}", status.as_u16())
    } else {
        "HTTP transport error".to_owned()
    }
}

// ============================================================================
// Non-secret URL / base-path validation for `remotes.json` profiles
// ============================================================================

/// Returns `true` when `host` is a loopback address (`127.0.0.1`, `localhost`, `::1`).
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]")
}

/// Validates a WebDAV/S3 endpoint URL for `remotes.json` profiles (§8.4.2 / §8.4.3):
/// `https://` is always accepted; plain `http://` only for loopback hosts or when
/// `allow_insecure_http` was explicitly configured. Embedded credentials (`user:pass@`),
/// query parameters, fragments, and `\` separators are rejected.
///
/// # Errors
/// Returns [`RemoteConfigError::EmbeddedCredentials`] (never echoing the URL) for embedded
/// credentials — checked BEFORE any scheme validation that would echo the raw URL — or
/// [`RemoteConfigError::InvalidUrl`] with a fail-closed diagnostic. The URL is only echoed
/// when it contains no `@` credential separator (redacted otherwise).
pub fn validate_remote_endpoint_url(
    url: &str,
    allow_insecure_http: bool,
) -> Result<(), RemoteConfigError> {
    let reject = |reason: String| RemoteConfigError::InvalidUrl {
        url: redacted_uri(url),
        reason,
    };

    let Some((scheme, rest)) = url.split_once("://") else {
        // Schemeless URLs are never valid endpoints; credential forms fail closed
        // WITHOUT echoing the URL (it may contain plaintext secrets).
        if url.contains('@') {
            return Err(RemoteConfigError::EmbeddedCredentials);
        }
        return Err(reject(
            "must be an absolute http:// or https:// URL".to_owned(),
        ));
    };

    // Zero-secret check FIRST (before any scheme validation that echoes the URL): embedded
    // credentials (`user:pass@host`) are rejected WITHOUT echoing the URL.
    let authority = rest
        .split_once('/')
        .map_or(rest, |(authority, _)| authority);
    if authority.contains('@') {
        return Err(RemoteConfigError::EmbeddedCredentials);
    }

    let is_https = scheme.eq_ignore_ascii_case("https");
    let is_http = scheme.eq_ignore_ascii_case("http");
    if !is_https && !is_http {
        return Err(reject(format!(
            "unsupported scheme '{scheme}://' (WebDAV/S3 endpoints require https://, or loopback http:// for LAN/CI testing)"
        )));
    }

    if rest.contains('?') || rest.contains('#') {
        return Err(reject(
            "must not contain query parameters or fragments".to_owned(),
        ));
    }
    if rest.contains('\\') {
        return Err(reject("must use '/' path separators (not '\\')".to_owned()));
    }
    if let Some((_, raw_path)) = rest.split_once('/') {
        for segment in raw_path.split('/') {
            if segment == "." || segment == ".." {
                return Err(reject(format!(
                    "must not contain traversal segment '{segment}'"
                )));
            }
        }
    }

    // Strip an optional `:port` (only when it parses as a port), then IPv6 brackets, for the
    // loopback check. The authority is guaranteed credential-free at this point.
    let host = authority
        .rsplit_once(':')
        .map_or(authority, |(host_part, port)| {
            if port.parse::<u16>().is_ok() {
                host_part
            } else {
                authority
            }
        });
    let host_only = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);

    if host_only.is_empty() {
        return Err(reject("must specify a non-empty host".to_owned()));
    }
    if !is_https && !is_loopback_host(host_only) && !allow_insecure_http {
        return Err(reject(format!(
            "plain http:// requires a loopback host (127.0.0.1 / localhost / ::1) or explicit --allow-insecure-http (got host '{host_only}')"
        )));
    }

    Ok(())
}

/// Validates a non-secret `base_path` / `base_prefix` stored in `remotes.json`: rejects NUL
/// bytes, control characters, `..` traversal segments, and empty segments, keeping `/` as the
/// only path separator.
///
/// # Errors
/// Returns [`RemoteConfigError::InvalidBasePath`] with a fail-closed diagnostic.
pub fn validate_remote_base_path(path: &str) -> Result<(), RemoteConfigError> {
    let reject = |reason: String| RemoteConfigError::InvalidBasePath {
        path: path.to_owned(),
        reason,
    };

    if path.is_empty() {
        return Err(reject("must not be empty".to_owned()));
    }
    if path.contains('\\') {
        return Err(reject("must use '/' path separators (not '\\')".to_owned()));
    }
    if path.chars().any(char::is_control) {
        return Err(reject(
            "must not contain control characters or NUL bytes".to_owned(),
        ));
    }
    // Allow a single leading '/' (absolute POSIX base paths like `/volume1/sync`) plus the
    // bare root `/`; reject `..` traversal and empty interior segments.
    let body = path.strip_prefix('/').unwrap_or(path);
    if !body.is_empty() {
        for segment in body.split('/') {
            if segment.is_empty() {
                return Err(reject("must not contain empty path segments".to_owned()));
            }
            if segment == "." || segment == ".." {
                return Err(reject(format!(
                    "must not contain traversal segment '{segment}'"
                )));
            }
            if segment == DEFAULT_VERSIONS_FOLDER
                || SYSTEM_TEMP_PREFIXES
                    .iter()
                    .any(|prefix| segment.starts_with(*prefix))
            {
                return Err(reject(format!(
                    "must not target reserved SumSync system path segment '{segment}'"
                )));
            }
        }
    }
    Ok(())
}

// ============================================================================
// Error types
// ============================================================================

/// Fail-closed configuration/validation errors for remote profiles and URIs.
///
/// Error strings NEVER contain secret material: credential-embedding errors never echo the
/// offending URI, and all other messages carry actionable hints pointing to `sumsync remote add`.
#[derive(Debug, thiserror::Error)]
pub enum RemoteConfigError {
    /// A remote profile name failed [`validate_profile_name`].
    #[error(
        "invalid remote profile name '{name}': {reason}; configure profiles with `sumsync remote add <sftp|webdav|s3|smb> --name <name>`"
    )]
    InvalidProfileName { name: String, reason: String },

    /// An endpoint URI or URL embedded credentials (`user:pass@...`). The offending value is
    /// intentionally NEVER echoed (it may contain plaintext secrets).
    #[error(
        "endpoint embeds login credentials before '@'; credentials must NEVER appear in URIs — configure them with `sumsync remote add <sftp|webdav|s3|smb> --name <profile>` and reference the profile name only"
    )]
    EmbeddedCredentials,

    /// A remote endpoint URI failed parsing.
    #[error("invalid remote endpoint URI '{uri}': {reason}")]
    InvalidUri { uri: String, reason: String },

    /// A WebDAV/S3 endpoint URL failed validation.
    #[error("invalid remote URL '{url}': {reason}")]
    InvalidUrl { url: String, reason: String },

    /// A `remotes.json` base path failed validation.
    #[error("invalid remote base path '{path}': {reason}")]
    InvalidBasePath { path: String, reason: String },

    /// A connect timeout failed fail-closed range validation (`1..=600` seconds).
    #[error("invalid connect timeout {secs}s: must be between {min} and {max} seconds")]
    InvalidConnectTimeout { secs: u64, min: u64, max: u64 },

    /// A per-request / idle-read timeout failed fail-closed range validation (`1..=3600` seconds).
    #[error("invalid request timeout {secs}s: must be between {min} and {max} seconds")]
    InvalidRequestTimeout { secs: u64, min: u64, max: u64 },

    /// A retry count failed fail-closed range validation (`0..=20`).
    #[error("invalid max retries {count}: must be between {min} and {max}")]
    InvalidMaxRetries { count: u32, min: u32, max: u32 },
}

#[cfg(test)]
mod tests {
    use super::*;

    // ------------------------------------------------------------------------
    // Profile name validation
    // ------------------------------------------------------------------------

    #[test]
    fn accepts_valid_profile_names() {
        for name in [
            "home-nas",
            "Home_Nas",
            "home.nas",
            "NAS1",
            "a",
            "0",
            "-",
            "_",
            &"a".repeat(64),
            "A1.b2-C3_d4.e5",
        ] {
            assert!(
                validate_profile_name(name).is_ok(),
                "expected '{name}' to be valid"
            );
        }
    }

    #[test]
    fn rejects_invalid_profile_names() {
        for name in [
            "",
            ".",
            "..",
            "home nas",
            "home/nas",
            "home\\nas",
            "home@nas",
            "home:nas",
            "home?nas",
            "home#nas",
            "home\0nas",
            "héllo",
            "home\t",
            &"a".repeat(65),
            "emoji-🚀",
        ] {
            let err = validate_profile_name(name)
                .err()
                .unwrap_or_else(|| panic!("expected '{name}' to be rejected"));
            let msg = err.to_string();
            assert!(
                msg.contains("sumsync remote add"),
                "error must carry actionable hint: {msg}"
            );
        }
    }

    #[test]
    fn rejects_65_char_name_but_accepts_64() {
        assert!(validate_profile_name(&"a".repeat(64)).is_ok());
        assert!(validate_profile_name(&"a".repeat(65)).is_err());
    }

    // ------------------------------------------------------------------------
    // Zero-credential URI grammar
    // ------------------------------------------------------------------------

    #[test]
    fn parses_all_four_remote_schemes() {
        for (uri, protocol, profile) in [
            ("sftp://home-nas", RemoteProtocol::Sftp, "home-nas"),
            ("webdav://cloud", RemoteProtocol::WebDav, "cloud"),
            ("s3://minio-local", RemoteProtocol::S3, "minio-local"),
            ("smb://home-nas", RemoteProtocol::Smb, "home-nas"),
            ("SFTP://Home-NAS", RemoteProtocol::Sftp, "Home-NAS"),
            ("S3://bucket01", RemoteProtocol::S3, "bucket01"),
        ] {
            let parsed = parse_remote_uri(uri).unwrap();
            assert_eq!(parsed.protocol, protocol);
            assert_eq!(parsed.profile, profile);
            assert_eq!(parsed.root_path, None);
        }
    }

    #[test]
    fn parses_optional_nfc_root_path() {
        let parsed = parse_remote_uri("sftp://home-nas/volume1/sync").unwrap();
        assert_eq!(
            parsed.root_path,
            Some(RelPath::new("volume1/sync").unwrap())
        );

        // Trailing slash normalizes to no root (consistent with `onedrive://` handling).
        let trailing = parse_remote_uri("smb://nas/").unwrap();
        assert_eq!(trailing.root_path, None);

        // NFC normalization applies to the root path.
        let nfd = parse_remote_uri("webdav://cloud/Caf\u{e9}txt").unwrap();
        assert_eq!(nfd.root_path, Some(RelPath::new("Caf\u{e9}txt").unwrap()));
    }

    #[test]
    fn rejects_embedded_credentials_without_echoing_them() {
        for uri in [
            "sftp://alice:s3cr3t-pass@host/Docs",
            "sftp://mallory@host",
            "smb://bob:hunter2@nas/share",
            "webdav://carol:token99@cloud/",
            "s3://dave:AKIAKEY99@bucket",
        ] {
            let err = parse_remote_uri(uri).unwrap_err();
            assert!(
                matches!(err, RemoteConfigError::EmbeddedCredentials),
                "expected EmbeddedCredentials for {uri}, got {err:?}"
            );
            let msg = err.to_string();
            // The exact userinfo portion (user AND password) must NEVER appear in the error.
            let after_scheme = uri.split_once("://").map_or(uri, |(_, rest)| rest);
            let userinfo = after_scheme
                .split_once('@')
                .map_or(after_scheme, |(userinfo, _)| userinfo);
            assert!(!msg.contains(userinfo), "error leaked credential: {msg}");
            if let Some((user, password)) = userinfo.split_once(':') {
                assert!(!msg.contains(user), "error leaked username: {msg}");
                assert!(!msg.contains(password), "error leaked password: {msg}");
            }
            assert!(msg.contains("sumsync remote add"));
        }
    }

    #[test]
    fn rejects_traversal_and_malformed_uris() {
        for uri in [
            "sftp://home/../etc",
            "smb://nas/./share",
            "sftp://home//deep",
            "sftp://home?query=1",
            "sftp://home#frag",
            "sftp://home\\path",
            "ftp://home/file",
            "",
            "   ",
            "just-a-path",
            "sftp://bad name",
            "sftp://bad@name",
        ] {
            let err = parse_remote_uri(uri).unwrap_err();
            let msg = err.to_string();
            assert!(!msg.is_empty(), "expected rejection for '{uri}'");
            // Never echo credentials for the embedded-credential shape.
            if uri.contains('@') {
                assert!(matches!(err, RemoteConfigError::EmbeddedCredentials));
            }
        }
    }

    #[test]
    fn allows_at_sign_inside_root_path_filenames() {
        // `@` is a legal filename character on POSIX/SMB; only the authority may carry it.
        let parsed = parse_remote_uri("sftp://nas/docs@home/notes").unwrap();
        assert_eq!(parsed.profile, "nas");
        assert_eq!(
            parsed.root_path,
            Some(RelPath::new("docs@home/notes").unwrap())
        );
    }

    #[test]
    fn uri_echoing_errors_never_echo_credential_separated_uris() {
        // Syntax errors attach the URI to the message; any URI containing `@` (credential
        // separator) MUST be redacted instead.
        for uri in [
            "sftp://prof/a@b?query=1",
            "webdav://prof/a@b#frag",
            "ftp://dav.example.com/path@segment",
            // Unsupported scheme + embedded credentials: the scheme check fires first, but
            // the echoed URI is redacted because it contains '@'.
            "ftp://user:pass@host/file",
        ] {
            let err = parse_remote_uri(uri).unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains("redacted"),
                "expected redaction marker for {uri}: {msg}"
            );
            assert!(!msg.contains("pass"), "error leaked credential: {msg}");
        }

        // Authority-embedded credentials on SUPPORTED schemes fail closed WITHOUT echoing
        // the URI at all (not even a redacted form), regardless of trailing query/fragment.
        for uri in [
            "sftp://user:pass@host?query=1",
            "webdav://tok:en@cloud#frag",
            "s3://dave:hunter2@bucket/path",
        ] {
            let err = parse_remote_uri(uri).unwrap_err();
            assert!(
                matches!(err, RemoteConfigError::EmbeddedCredentials),
                "expected EmbeddedCredentials for {uri}, got {err:?}"
            );
            let msg = err.to_string();
            assert!(!msg.contains("pass"), "error leaked credential: {msg}");
            assert!(!msg.contains("hunter2"), "error leaked credential: {msg}");
        }
    }

    #[test]
    fn endpoint_url_errors_never_echo_credential_separated_urls() {
        // Regression: scheme validation MUST run after the embedded-credential check, and
        // every echoed URL containing '@' MUST be redacted (docs/specs/security.md §9.5).
        for url in [
            "ftp://user:secret@host",
            "user:secret@host",
            "https://user:secret@dav.example.com",
            "http://user:secret@127.0.0.1:8080",
            "ftp://dav.example.com/path@segment",
        ] {
            let err = validate_remote_endpoint_url(url, true).unwrap_err();
            let msg = err.to_string();
            assert!(!msg.contains("secret"), "error leaked password: {msg}");
            assert!(!msg.contains("user"), "error leaked username: {msg}");
            if let RemoteConfigError::InvalidUrl { .. } = err {
                assert!(
                    msg.contains("redacted"),
                    "expected redaction marker for {url}: {msg}"
                );
            }
        }
    }

    #[test]
    fn rejects_reserved_system_paths_in_root_path() {
        // §8.2.1: reserved system paths (version folder + temp prefixes) are never sync roots.
        for uri in [
            "sftp://nas/.sumsync-versions",
            "sftp://nas/docs/.sumsync-versions",
            "sftp://nas/.sumsync.tmp.abc123.op",
            "smb://nas/.sumsync.case.abc123.op",
            "webdav://cloud/.sumsync.swap.abc123.op",
            "s3://bucket/backups/.sumsync-versions/x",
        ] {
            let err = parse_remote_uri(uri).unwrap_err();
            assert!(
                matches!(err, RemoteConfigError::InvalidUri { .. }),
                "expected InvalidUri for {uri}, got {err:?}"
            );
            assert!(
                err.to_string().contains("reserved system path"),
                "expected reserved-path diagnostic for {uri}: {err}"
            );
        }

        // Ordinary roots remain valid.
        assert!(parse_remote_uri("sftp://nas/docs/backups").is_ok());
        assert!(parse_remote_uri("s3://bucket/.backup-2026").is_ok());
    }

    #[test]
    fn rejects_path_separator_injection_in_sibling_names() {
        // A sibling name is NEVER a nested path: '/' in a raw listing entry fails closed.
        let result = normalize_sibling_names(["a/b", "c.txt"]);
        assert_eq!(result.unique.len(), 1);
        assert!(result.unique.contains_key(&RelPath::new("c.txt").unwrap()));
        assert_eq!(result.issues.len(), 1);
        match &result.issues[0] {
            ScanIssue::InvalidLocalPath { raw_path, .. } => {
                assert_eq!(raw_path, "a/b");
            }
            other => panic!("expected InvalidLocalPath, got {other:?}"),
        }
    }

    #[test]
    fn invalid_sibling_issues_are_order_invariant() {
        let a = normalize_sibling_names(["z/y", "a/b"]);
        let b = normalize_sibling_names(["a/b", "z/y"]);
        assert_eq!(a, b);
    }

    // ------------------------------------------------------------------------
    // Versioned secret key grammar
    // ------------------------------------------------------------------------

    #[test]
    fn builds_versioned_secret_keys() {
        assert_eq!(
            remote_secret_key(
                RemoteProtocol::Sftp,
                RemoteSecretField::Password,
                "home-nas"
            )
            .unwrap(),
            "sumsync:remote:sftp:password:v1:home-nas"
        );
        assert_eq!(
            remote_secret_key(
                RemoteProtocol::Sftp,
                RemoteSecretField::KeyPassphrase,
                "home-nas"
            )
            .unwrap(),
            "sumsync:remote:sftp:key_passphrase:v1:home-nas"
        );
        assert_eq!(
            remote_secret_key(RemoteProtocol::WebDav, RemoteSecretField::Password, "cloud")
                .unwrap(),
            "sumsync:remote:webdav:password:v1:cloud"
        );
        assert_eq!(
            remote_secret_key(
                RemoteProtocol::S3,
                RemoteSecretField::SecretAccessKey,
                "minio"
            )
            .unwrap(),
            "sumsync:remote:s3:secret_access_key:v1:minio"
        );
        assert_eq!(
            remote_secret_key(RemoteProtocol::Smb, RemoteSecretField::Password, "nas").unwrap(),
            "sumsync:remote:smb:password:v1:nas"
        );
        assert!(
            remote_secret_key(RemoteProtocol::Smb, RemoteSecretField::Password, "bad@name")
                .is_err()
        );
    }

    #[test]
    fn protocol_secret_field_matrix() {
        assert_eq!(
            RemoteProtocol::Sftp.secret_fields(),
            &[
                RemoteSecretField::Password,
                RemoteSecretField::KeyPassphrase
            ]
        );
        assert_eq!(
            RemoteProtocol::WebDav.secret_fields(),
            &[RemoteSecretField::Password]
        );
        assert_eq!(
            RemoteProtocol::S3.secret_fields(),
            &[RemoteSecretField::SecretAccessKey]
        );
        assert_eq!(
            RemoteProtocol::Smb.secret_fields(),
            &[RemoteSecretField::Password]
        );
    }

    // ------------------------------------------------------------------------
    // NFC sibling normalization & collision detection
    // ------------------------------------------------------------------------

    #[test]
    fn keeps_unique_siblings_with_raw_names() {
        let result = normalize_sibling_names(["Readme.md", "readme.md", "Café.txt"]);
        assert_eq!(result.unique.len(), 3);
        assert!(
            result.issues.is_empty(),
            "expected no scan issues, got {:?}",
            result.issues
        );
        assert_eq!(
            result.unique.get(&RelPath::new("Readme.md").unwrap()),
            Some(&"Readme.md".to_owned())
        );
    }

    #[test]
    fn detects_nfc_collisions_and_omits_all_members() {
        // NFD "Café" (e + combining acute U+0301) vs NFC "Café" (precomposed U+00E9) ->
        // the same NFC RelPath.
        let nfd = "Cafe\u{301}txt";
        let nfc = "Caf\u{e9}txt";
        let result = normalize_sibling_names([nfd, nfc, "Other.txt"]);
        assert_eq!(result.unique.len(), 1);
        assert!(
            result
                .unique
                .contains_key(&RelPath::new("Other.txt").unwrap())
        );
        assert!(
            !result
                .unique
                .contains_key(&RelPath::new("Caf\u{e9}txt").unwrap())
        );
        assert_eq!(result.issues.len(), 1);
        match &result.issues[0] {
            ScanIssue::NormalizationCollision {
                normalized_path,
                raw_names,
            } => {
                assert_eq!(normalized_path, &RelPath::new("Caf\u{e9}txt").unwrap());
                assert_eq!(raw_names.len(), 2);
                // Deterministic: sorted raw names.
                let mut sorted = vec![nfd, nfc];
                sorted.sort_unstable();
                assert_eq!(raw_names, &sorted);
            }
            other => panic!("expected NormalizationCollision, got {other:?}"),
        }
    }

    #[test]
    fn collision_detection_is_order_invariant() {
        let nfd = "Cafe\u{301}txt";
        let nfc = "Caf\u{e9}txt";
        let a = normalize_sibling_names([nfd, nfc]);
        let b = normalize_sibling_names([nfc, nfd]);
        assert_eq!(a, b);

        // Byte-identical sibling names are impossible on real filesystems but fail closed
        // here: both members are reported and omitted.
        let dup = normalize_sibling_names([nfc, nfc]);
        assert_eq!(dup.unique.len(), 0);
        match &dup.issues[0] {
            ScanIssue::NormalizationCollision { raw_names, .. } => {
                assert_eq!(raw_names, &vec![nfc.to_owned(), nfc.to_owned()]);
            }
            other => panic!("expected collision, got {other:?}"),
        }
    }

    #[test]
    fn reports_invalid_raw_names_as_issues() {
        let result = normalize_sibling_names(["ok.txt", ".", ""]);
        assert_eq!(result.unique.len(), 1);
        assert_eq!(result.issues.len(), 2);
        assert!(matches!(
            result.issues[0],
            ScanIssue::InvalidLocalPath { .. }
        ));
    }

    // ------------------------------------------------------------------------
    // System-folder / temp-prefix skipping
    // ------------------------------------------------------------------------

    #[test]
    fn skips_system_folders_and_reserved_temp_prefixes() {
        assert!(is_system_scan_entry(
            ".sumsync-versions",
            ".sumsync-versions"
        ));
        // An empty configured folder falls back to the default `.sumsync-versions`.
        assert!(is_system_scan_entry(".sumsync-versions", ""));
        assert!(is_system_scan_entry(".archive", ".archive"));
        assert!(is_system_scan_entry(
            ".sumsync.tmp.abc12345.op-1",
            ".sumsync-versions"
        ));
        assert!(is_system_scan_entry(
            ".sumsync.case.abc12345.op-1",
            ".sumsync-versions"
        ));
        assert!(is_system_scan_entry(
            ".sumsync.swap.abc12345.op-1",
            ".sumsync-versions"
        ));

        // User files merely starting with the prefix stay scannable.
        assert!(!is_system_scan_entry("notes.txt", ".sumsync-versions"));
        assert!(!is_system_scan_entry(".sumsync.tmp", ".sumsync-versions"));
        assert!(!is_system_scan_entry(".sumsync.tmpx", ".sumsync-versions"));
        assert!(!is_system_scan_entry(
            "my.sumsync-versions",
            ".sumsync-versions"
        ));
        assert!(!is_system_scan_entry(
            ".SUMSYNC-VERSIONS",
            ".sumsync-versions"
        ));
    }

    // ------------------------------------------------------------------------
    // Failure classification (§8.3.5)
    // ------------------------------------------------------------------------

    #[test]
    fn maps_http_status_matrix() {
        assert_eq!(
            RemoteFailureKind::from_http_status(401),
            RemoteFailureKind::AuthDenied
        );
        assert_eq!(
            RemoteFailureKind::from_http_status(403),
            RemoteFailureKind::AuthDenied
        );
        assert_eq!(
            RemoteFailureKind::from_http_status(408),
            RemoteFailureKind::Transient
        );
        assert_eq!(
            RemoteFailureKind::from_http_status(412),
            RemoteFailureKind::Precondition
        );
        assert_eq!(
            RemoteFailureKind::from_http_status(423),
            RemoteFailureKind::TargetLocked
        );
        assert_eq!(
            RemoteFailureKind::from_http_status(429),
            RemoteFailureKind::Throttled
        );
        assert_eq!(
            RemoteFailureKind::from_http_status(503),
            RemoteFailureKind::Throttled
        );
        assert_eq!(
            RemoteFailureKind::from_http_status(500),
            RemoteFailureKind::Transient
        );
        assert_eq!(
            RemoteFailureKind::from_http_status(502),
            RemoteFailureKind::Transient
        );
        assert_eq!(
            RemoteFailureKind::from_http_status(504),
            RemoteFailureKind::Transient
        );
        assert_eq!(
            RemoteFailureKind::from_http_status(400),
            RemoteFailureKind::InvalidConfig
        );
        assert_eq!(
            RemoteFailureKind::from_http_status(405),
            RemoteFailureKind::InvalidConfig
        );
        assert_eq!(
            RemoteFailureKind::from_http_status(413),
            RemoteFailureKind::InvalidConfig
        );
        assert_eq!(
            RemoteFailureKind::from_http_status(418),
            RemoteFailureKind::InvalidConfig
        );
        assert_eq!(
            RemoteFailureKind::from_http_status(599),
            RemoteFailureKind::Transient
        );
    }

    #[test]
    fn retryable_kinds() {
        assert!(RemoteFailureKind::Throttled.is_retryable());
        assert!(RemoteFailureKind::Transient.is_retryable());
        assert!(RemoteFailureKind::TargetLocked.is_retryable());
        assert!(!RemoteFailureKind::RootUnavailable.is_retryable());
        assert!(!RemoteFailureKind::AuthDenied.is_retryable());
        assert!(!RemoteFailureKind::Precondition.is_retryable());
        assert!(!RemoteFailureKind::InvalidConfig.is_retryable());
    }

    #[test]
    fn classifies_to_canonical_storage_errors() {
        let path = RelPath::new("docs/report.txt").unwrap();

        assert!(matches!(
            classify_remote_failure(
                RemoteFailureKind::RootUnavailable,
                "dns failure",
                None,
                None
            ),
            StorageError::RootUnavailable(_)
        ));
        assert!(matches!(
            classify_remote_failure(RemoteFailureKind::AuthDenied, "401", None, None),
            StorageError::PermissionDenied(_)
        ));
        assert!(matches!(
            classify_remote_failure(
                RemoteFailureKind::Precondition,
                "412",
                Some(path.clone()),
                None
            ),
            StorageError::PreconditionFailed { .. }
        ));
        assert!(matches!(
            classify_remote_failure(
                RemoteFailureKind::TargetLocked,
                "sharing violation",
                Some(path.clone()),
                None
            ),
            StorageError::TargetLocked(_)
        ));
        assert!(matches!(
            classify_remote_failure(RemoteFailureKind::Throttled, "429", None, Some(7)),
            StorageError::Throttled {
                retry_after_secs: 7
            }
        ));
        assert!(matches!(
            classify_remote_failure(RemoteFailureKind::Throttled, "429", None, None),
            StorageError::Throttled {
                retry_after_secs: DEFAULT_THROTTLE_RETRY_AFTER_SECS
            }
        ));
        assert!(matches!(
            classify_remote_failure(RemoteFailureKind::Transient, "tcp reset", None, None),
            StorageError::Transient(_)
        ));
        assert!(matches!(
            classify_remote_failure(RemoteFailureKind::InvalidConfig, "400", None, None),
            StorageError::Permanent(_)
        ));

        // Path-scoped kinds without path context fail closed as Permanent.
        assert!(matches!(
            classify_remote_failure(RemoteFailureKind::Precondition, "412", None, None),
            StorageError::Permanent(_)
        ));
        assert!(matches!(
            classify_remote_failure(RemoteFailureKind::TargetLocked, "locked", None, None),
            StorageError::Permanent(_)
        ));
    }

    // ------------------------------------------------------------------------
    // Retry policy
    // ------------------------------------------------------------------------

    #[test]
    fn request_timeout_defaults_and_validation_bounds() {
        assert_eq!(DEFAULT_REQUEST_TIMEOUT_MS, 30_000);
        assert_eq!(DEFAULT_REQUEST_TIMEOUT_SECS, 30);
        assert_eq!(DEFAULT_HTTP_READ_TIMEOUT_MS, 60_000);
        assert_eq!(DEFAULT_HTTP_READ_TIMEOUT_SECS, 60);
        assert_eq!(
            validate_request_timeout_secs(MIN_REQUEST_TIMEOUT_SECS).unwrap(),
            Duration::from_secs(1)
        );
        assert_eq!(
            validate_request_timeout_secs(DEFAULT_REQUEST_TIMEOUT_SECS).unwrap(),
            Duration::from_secs(30)
        );
        assert_eq!(
            validate_request_timeout_secs(DEFAULT_HTTP_READ_TIMEOUT_SECS).unwrap(),
            Duration::from_secs(60)
        );
        assert_eq!(
            validate_request_timeout_secs(MAX_REQUEST_TIMEOUT_SECS).unwrap(),
            Duration::from_secs(3_600)
        );
        for invalid in [0, MAX_REQUEST_TIMEOUT_SECS + 1, u64::MAX] {
            assert!(
                matches!(
                    validate_request_timeout_secs(invalid),
                    Err(RemoteConfigError::InvalidRequestTimeout { secs, .. }) if secs == invalid
                ),
                "expected invalid request timeout {invalid} to be rejected"
            );
        }
    }

    #[test]
    fn retry_policy_defaults_and_bounds() {
        let policy = RetryPolicy::bounded_defaults();
        assert_eq!(policy.max_retries, 3);
        assert_eq!(policy.base_delay, Duration::from_millis(250));
        assert_eq!(policy.max_delay, Duration::from_millis(8_000));
        assert_eq!(policy.request_timeout, Duration::from_secs(30));
        assert_eq!(policy.connect_timeout, Duration::from_secs(30));
        assert_eq!(DEFAULT_CONNECT_TIMEOUT_MS, 30_000);
        assert_eq!(DEFAULT_CONNECT_TIMEOUT_SECS, 30);

        // Connect timeout validation boundaries (1..=600 seconds).
        assert_eq!(
            validate_connect_timeout_secs(MIN_CONNECT_TIMEOUT_SECS).unwrap(),
            Duration::from_secs(1)
        );
        assert_eq!(
            validate_connect_timeout_secs(DEFAULT_CONNECT_TIMEOUT_SECS).unwrap(),
            Duration::from_secs(30)
        );
        assert_eq!(
            validate_connect_timeout_secs(MAX_CONNECT_TIMEOUT_SECS).unwrap(),
            Duration::from_secs(600)
        );
        for invalid in [0, MAX_CONNECT_TIMEOUT_SECS + 1, u64::MAX] {
            assert!(
                matches!(
                    validate_connect_timeout_secs(invalid),
                    Err(RemoteConfigError::InvalidConnectTimeout { secs, .. }) if secs == invalid
                ),
                "expected invalid connect timeout {invalid} to be rejected"
            );
        }

        // Exponential backoff capped at max_delay, saturating for huge attempts.
        assert_eq!(policy.backoff_delay(0), Duration::from_millis(250));
        assert_eq!(policy.backoff_delay(1), Duration::from_millis(500));
        assert_eq!(policy.backoff_delay(2), Duration::from_millis(1_000));
        assert_eq!(policy.backoff_delay(3), Duration::from_millis(2_000));
        assert_eq!(policy.backoff_delay(10), policy.max_delay);
        assert_eq!(policy.backoff_delay(u32::MAX), policy.max_delay);

        // Bounded retry decisions.
        assert!(policy.should_retry(0, true));
        assert!(policy.should_retry(2, true));
        assert!(!policy.should_retry(3, true));
        assert!(!policy.should_retry(0, false));

        // Retry-After honored (capped), never below computed backoff.
        assert_eq!(
            policy.effective_delay(0, Some(Duration::from_secs(60))),
            Duration::from_secs(60)
        );
        assert_eq!(
            policy.effective_delay(0, Some(Duration::from_secs(0))),
            Duration::from_millis(250)
        );
        assert_eq!(
            policy.effective_delay(0, Some(Duration::from_secs(99_999))),
            MAX_RETRY_AFTER_CAP
        );
        assert_eq!(policy.effective_delay(0, None), Duration::from_millis(250));

        // Positive jitter bounds.
        for _ in 0..16 {
            let d = policy.jittered_delay(0, None);
            assert!(d >= Duration::from_millis(250));
            assert!(d <= Duration::from_millis(312));

            let capped = policy.jittered_delay(10, None);
            assert_eq!(capped, policy.max_delay);

            let ra = policy.jittered_delay(0, Some(Duration::from_secs(60)));
            assert!(ra >= Duration::from_secs(60));
            assert!(ra <= Duration::from_millis(60_250));

            assert_eq!(
                policy.jittered_delay(0, Some(Duration::from_secs(99_999))),
                MAX_RETRY_AFTER_CAP
            );
        }

        // Zero base delay stays unjittered for instant deterministic tests.
        let zero = RetryPolicy {
            base_delay: Duration::ZERO,
            max_delay: Duration::ZERO,
            ..policy
        };
        assert_eq!(zero.jittered_delay(0, None), Duration::ZERO);
        assert_eq!(
            zero.jittered_delay(0, Some(Duration::from_secs(5))),
            Duration::from_secs(5)
        );
    }

    #[test]
    fn retryable_http_status_matrix() {
        for s in [408, 429, 500, 502, 503, 504] {
            assert!(is_retryable_http_status(s), "expected {s} retryable");
        }
        for s in [
            200, 201, 204, 301, 400, 401, 403, 404, 405, 409, 412, 413, 416, 423,
        ] {
            assert!(!is_retryable_http_status(s), "expected {s} non-retryable");
        }
    }

    #[tokio::test]
    async fn retry_with_cancel_retries_throttled_and_transient_then_succeeds() {
        use std::sync::atomic::{AtomicU32, Ordering};

        let policy = RetryPolicy {
            max_retries: 3,
            base_delay: Duration::ZERO,
            max_delay: Duration::ZERO,
            ..RetryPolicy::bounded_defaults()
        };
        let calls = AtomicU32::new(0);
        let value = policy
            .retry_with_cancel("test-op", None, false, || {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    match n {
                        0 => Err(StorageError::Throttled {
                            retry_after_secs: 0,
                        }),
                        1 => Err(StorageError::Transient("502 bad gateway".to_owned())),
                        _ => Ok("ok"),
                    }
                }
            })
            .await
            .expect("should succeed on attempt 3");
        assert_eq!(value, "ok");
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn retry_with_cancel_honors_retry_after_and_max_cap() {
        use std::sync::atomic::{AtomicU32, Ordering};

        let policy = RetryPolicy {
            max_retries: 1,
            base_delay: Duration::ZERO,
            max_delay: Duration::ZERO,
            ..RetryPolicy::bounded_defaults()
        };

        // Honors Retry-After (1 s real wait, proving sleep honors the server hint).
        let started = std::time::Instant::now();
        let calls = AtomicU32::new(0);
        let res = policy
            .retry_with_cancel("test-ra", None, false, || {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n == 0 {
                        Err(StorageError::Throttled {
                            retry_after_secs: 1,
                        })
                    } else {
                        Ok(())
                    }
                }
            })
            .await;
        assert!(res.is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(
            started.elapsed() >= Duration::from_millis(900),
            "expected Retry-After >= 1s to wait, elapsed {:?}",
            started.elapsed()
        );

        // Caps runaway Retry-After at MAX_RETRY_AFTER_CAP without sleeping 1 hour.
        assert_eq!(
            policy.jittered_delay(0, Some(Duration::from_secs(99_999))),
            MAX_RETRY_AFTER_CAP
        );
        assert_eq!(
            policy.effective_delay(0, Some(Duration::from_secs(99_999))),
            MAX_RETRY_AFTER_CAP
        );
        let capped_err =
            classify_remote_failure(RemoteFailureKind::Throttled, "429", None, Some(99_999));
        assert!(matches!(
            capped_err,
            StorageError::Throttled {
                retry_after_secs
            } if retry_after_secs == MAX_RETRY_AFTER_CAP.as_secs()
        ));
    }

    #[tokio::test]
    async fn retry_with_cancel_fails_fast_on_non_retryable_errors() {
        use std::sync::atomic::{AtomicU32, Ordering};

        let policy = RetryPolicy {
            max_retries: 3,
            base_delay: Duration::ZERO,
            max_delay: Duration::ZERO,
            ..RetryPolicy::bounded_defaults()
        };
        let p = RelPath::new("a/b.txt").unwrap();

        let make_non_retryable = || -> Vec<StorageError> {
            vec![
                StorageError::PermissionDenied("401".to_owned()),
                StorageError::PreconditionFailed {
                    path: p.clone(),
                    reason: "412".to_owned(),
                },
                StorageError::VerificationMismatch {
                    path: p.clone(),
                    expected: "a".to_owned(),
                    actual: "b".to_owned(),
                },
                StorageError::Unsupported {
                    endpoint: "e".to_owned(),
                    op: "op".to_owned(),
                },
                StorageError::Permanent("400".to_owned()),
                StorageError::RootUnavailable("missing".to_owned()),
                StorageError::CursorExpired,
                StorageError::TargetLocked(p.clone()),
            ]
        };

        for err in make_non_retryable() {
            let calls = AtomicU32::new(0);
            let mut slot = Some(err);
            let out: Result<(), StorageError> = policy
                .retry_with_cancel("fail-fast", None, false, || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let e = slot.take().expect("called once");
                    async move { Err(e) }
                })
                .await;
            assert!(out.is_err());
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }

        // TargetLocked IS retried when explicitly opted in.
        let calls = AtomicU32::new(0);
        let ok = policy
            .retry_with_cancel("lock-opt-in", None, true, || {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                let p = p.clone();
                async move {
                    if n == 0 {
                        Err(StorageError::TargetLocked(p))
                    } else {
                        Ok("unlocked")
                    }
                }
            })
            .await
            .expect("lock retry opt-in succeeds");
        assert_eq!(ok, "unlocked");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn retry_with_cancel_aborts_promptly_on_cancel_during_backoff() {
        let policy = RetryPolicy {
            max_retries: 3,
            base_delay: Duration::from_secs(30),
            max_delay: Duration::from_secs(60),
            ..RetryPolicy::bounded_defaults()
        };
        let (tx, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = tx.send(true);
        });

        let started = std::time::Instant::now();
        let err = policy
            .retry_with_cancel("cancel-sleep", Some(&rx), false, || async {
                Err::<(), _>(StorageError::Throttled {
                    retry_after_secs: 300,
                })
            })
            .await
            .unwrap_err();
        let elapsed = started.elapsed();

        assert!(matches!(err, StorageError::Transient(_)));
        assert!(err.to_string().contains("cancelled"));
        assert!(
            elapsed < Duration::from_secs(2),
            "retry backoff sleep did not abort promptly on cancel: {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn retry_with_cancel_skips_cancel_inside_cleanup_scope() {
        use std::sync::atomic::{AtomicU32, Ordering};

        let policy = RetryPolicy {
            max_retries: 2,
            base_delay: Duration::ZERO,
            max_delay: Duration::ZERO,
            ..RetryPolicy::bounded_defaults()
        };
        let (_tx, rx) = tokio::sync::watch::channel(true);
        let calls = AtomicU32::new(0);
        let res = sumsync_storage::with_uncancellable_cleanup(policy.retry_with_cancel(
            "cleanup-op",
            Some(&rx),
            false,
            || {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n == 0 {
                        Err(StorageError::Transient("transient".to_owned()))
                    } else {
                        Ok("cleaned")
                    }
                }
            },
        ))
        .await;
        assert_eq!(res.unwrap(), "cleaned");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    // ------------------------------------------------------------------------
    // URL / base-path validation
    // ------------------------------------------------------------------------

    #[test]
    fn validates_endpoint_urls() {
        assert!(validate_remote_endpoint_url("https://dav.example.com", false).is_ok());
        assert!(validate_remote_endpoint_url("https://dav.example.com/dav/", false).is_ok());
        assert!(validate_remote_endpoint_url("http://127.0.0.1:8080", false).is_ok());
        assert!(validate_remote_endpoint_url("http://localhost:5000/dav", false).is_ok());
        assert!(validate_remote_endpoint_url("http://[::1]:8080", false).is_ok());
        assert!(validate_remote_endpoint_url("http://192.168.1.10:8080", true).is_ok());

        // Plain http:// to a non-loopback host requires explicit opt-in.
        let err = validate_remote_endpoint_url("http://192.168.1.10:8080", false).unwrap_err();
        assert!(matches!(err, RemoteConfigError::InvalidUrl { .. }));

        assert!(validate_remote_endpoint_url("ftp://dav.example.com", false).is_err());
        assert!(validate_remote_endpoint_url("dav.example.com", false).is_err());
        assert!(validate_remote_endpoint_url("https://user:pass@dav.example.com", false).is_err());
        assert!(validate_remote_endpoint_url("https://dav.example.com?q=1", false).is_err());
        assert!(validate_remote_endpoint_url("https://dav.example.com#f", false).is_err());
        assert!(validate_remote_endpoint_url("https://dav.example.com/./dav", false).is_err());
        assert!(
            validate_remote_endpoint_url("https://dav.example.com/dav/../admin", false).is_err()
        );
        assert!(validate_remote_endpoint_url("https://dav.example.com/..", false).is_err());
    }

    #[test]
    fn validates_base_paths() {
        assert!(validate_remote_base_path("/volume1/sync").is_ok());
        assert!(validate_remote_base_path("/").is_ok());
        assert!(validate_remote_base_path("volume1/sync").is_ok());
        assert!(validate_remote_base_path("backups/2026").is_ok());

        assert!(validate_remote_base_path("").is_err());
        assert!(validate_remote_base_path("//").is_err());
        assert!(validate_remote_base_path("..").is_err());
        assert!(validate_remote_base_path("/volume1/../etc").is_err());
        assert!(validate_remote_base_path("a//b").is_err());
        assert!(validate_remote_base_path("a\\b").is_err());
        assert!(validate_remote_base_path("a\0b").is_err());
        assert!(validate_remote_base_path("a\nb").is_err());
        assert!(validate_remote_base_path("/data/.sumsync-versions").is_err());
        assert!(validate_remote_base_path(".sumsync-versions").is_err());
        assert!(validate_remote_base_path("/data/.sumsync.tmp.12345678.op").is_err());
        assert!(validate_remote_base_path("/data/.sumsync.case.abc").is_err());
        assert!(validate_remote_base_path("/data/.sumsync.swap.abc").is_err());
    }

    #[test]
    fn classify_remote_failure_caps_retry_after_secs() {
        let err = classify_remote_failure(
            RemoteFailureKind::Throttled,
            "too many requests",
            None,
            Some(999_999),
        );
        assert!(matches!(
            err,
            StorageError::Throttled {
                retry_after_secs
            } if retry_after_secs == MAX_RETRY_AFTER_CAP.as_secs()
        ));

        let err_default = classify_remote_failure(RemoteFailureKind::Throttled, "429", None, None);
        assert!(matches!(
            err_default,
            StorageError::Throttled {
                retry_after_secs
            } if retry_after_secs == DEFAULT_THROTTLE_RETRY_AFTER_SECS
        ));
    }

    #[tokio::test]
    async fn resp_bytes_stream_fuses_after_cancel_without_panicking() {
        struct PendingStream;
        impl Stream for PendingStream {
            type Item = Result<Bytes, reqwest::Error>;
            fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
                Poll::Pending
            }
        }

        let (tx, rx) = tokio::sync::watch::channel(true);
        drop(tx);
        let mut stream = RespBytesStream {
            inner: PendingStream,
            connect_timeout: Duration::from_secs(1),
            read_timeout: Duration::from_secs(1),
            cancel_fut: Some(std::sync::Mutex::new(Box::pin(async move {
                wait_for_cancel_watch(Some(&rx)).await;
            }))),
            cancelled: false,
        };

        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);

        let first = Pin::new(&mut stream).poll_next(&mut cx);
        assert!(matches!(first, Poll::Ready(Some(Err(_)))));

        // Subsequent polls MUST return Poll::Ready(None) instead of re-polling the completed future.
        let second = Pin::new(&mut stream).poll_next(&mut cx);
        assert!(matches!(second, Poll::Ready(None)));
    }

    #[test]
    fn validate_max_retries_enforces_zero_to_20_range() {
        assert_eq!(DEFAULT_MAX_RETRIES, 3);
        assert_eq!(MIN_MAX_RETRIES, 0);
        assert_eq!(MAX_MAX_RETRIES, 20);

        for ok in [0_u32, 1, 3, 5, 10, 20] {
            assert_eq!(validate_max_retries(ok).unwrap(), ok);
        }
        for bad in [21_u32, 100, u32::MAX] {
            let err = validate_max_retries(bad).unwrap_err();
            assert!(
                matches!(
                    err,
                    RemoteConfigError::InvalidMaxRetries {
                        count,
                        min: 0,
                        max: 20,
                    } if count == bad
                ),
                "unexpected error for {bad}: {err}"
            );
        }
    }

    #[test]
    fn retry_policy_with_max_retries_preserves_other_fields() {
        let custom = RetryPolicy {
            max_retries: 3,
            base_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(12),
            request_timeout: Duration::from_secs(90),
            connect_timeout: Duration::from_secs(45),
        };
        let updated = custom.clone().with_max_retries(0);
        assert_eq!(updated.max_retries, 0);
        assert_eq!(updated.base_delay, custom.base_delay);
        assert_eq!(updated.max_delay, custom.max_delay);
        assert_eq!(updated.request_timeout, custom.request_timeout);
        assert_eq!(updated.connect_timeout, custom.connect_timeout);
        assert!(!updated.should_retry(0, true));
        assert!(!updated.should_retry(0, false));
    }

    #[tokio::test]
    async fn retry_with_cancel_zero_executes_single_attempt_and_high_budget_never_retries_non_retryable()
     {
        use std::sync::atomic::{AtomicU32, Ordering};

        // `max_retries = 0`: executes strictly 1 attempt with zero retries and zero backoff sleep.
        let fast_fail = RetryPolicy {
            max_retries: 0,
            base_delay: Duration::from_secs(30),
            max_delay: Duration::from_secs(60),
            ..RetryPolicy::bounded_defaults()
        };
        for make_err in [
            || StorageError::Transient("network drop".to_owned()),
            || StorageError::Throttled {
                retry_after_secs: 60,
            },
        ] {
            let calls = AtomicU32::new(0);
            let started = std::time::Instant::now();
            let err = fast_fail
                .retry_with_cancel("zero-retry", None, true, || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let e = make_err();
                    async move { Err::<(), _>(e) }
                })
                .await
                .unwrap_err();
            assert_eq!(
                calls.load(Ordering::SeqCst),
                1,
                "expected single attempt for {err}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "max_retries = 0 must not sleep"
            );
        }

        // High `max_retries = 20`: non-retryable classes MUST still execute strictly 1 attempt.
        let high_budget = RetryPolicy {
            max_retries: MAX_MAX_RETRIES,
            base_delay: Duration::ZERO,
            max_delay: Duration::ZERO,
            ..RetryPolicy::bounded_defaults()
        };
        let p = RelPath::new("doc.txt").unwrap();
        let non_retryable = vec![
            StorageError::PermissionDenied("403".to_owned()),
            StorageError::PreconditionFailed {
                path: p.clone(),
                reason: "412".to_owned(),
            },
            StorageError::VerificationMismatch {
                path: p.clone(),
                expected: "a".to_owned(),
                actual: "b".to_owned(),
            },
            StorageError::Unsupported {
                endpoint: "e".to_owned(),
                op: "op".to_owned(),
            },
            StorageError::Permanent("400".to_owned()),
            StorageError::RootUnavailable("down".to_owned()),
            StorageError::CursorExpired,
        ];
        for err in non_retryable {
            let calls = AtomicU32::new(0);
            let mut slot = Some(err);
            let res: Result<(), StorageError> = high_budget
                .retry_with_cancel("non-retryable-high", None, false, || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let e = slot.take().expect("called once");
                    async move { Err(e) }
                })
                .await;
            assert!(res.is_err());
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }
    }
}
