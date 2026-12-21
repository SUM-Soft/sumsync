//! Non-secret endpoint configuration persistence and URI parsing (`local://...`,
//! `onedrive://...`, `sftp://...`, `webdav://...`, `s3://...`, `smb://...`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sumsync_model::policy::{DEFAULT_VERSIONS_FOLDER, SYSTEM_TEMP_PREFIXES};
use sumsync_model::{RelPath, SymlinkPolicy};
use sumsync_storage::{LocalEndpoint, StorageEndpoint};

use crate::error::RunnerError;

/// Non-secret endpoint descriptor stored in `jobs.left_endpoint_json` / `jobs.right_endpoint_json`.
///
/// Contains **ZERO** secret material (no OAuth tokens, refresh tokens, passwords, or upload
/// session URLs). Remote variants (`Sftp`, `WebDav`, `S3`, `Smb`) reference non-secret profile
/// names configured via `sumsync remote add` (`docs/specs/remote.md` §8.2.1); their secrets
/// live exclusively in the active `SecretStore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EndpointConfig {
    /// Local filesystem directory endpoint.
    Local {
        /// Root directory path on the local host.
        path: PathBuf,
    },
    /// Microsoft OneDrive Graph API endpoint (`onedrive://<account>[/<root_path>]`).
    OneDrive {
        /// Logical SumSync account name configured via `sumsync auth login onedrive --name <account>`.
        account: String,
        /// Optional subfolder root inside the OneDrive drive (`None` syncs from drive root).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        root_path: Option<RelPath>,
        /// Optional explicit Graph `drive_id` (`None` targets `/me/drive` for Personal OneDrive).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        drive_id: Option<String>,
    },
    /// SFTP endpoint (`sftp://<profile>[/<root_path>]`, pure-Rust `russh-sftp` backend).
    Sftp {
        /// Non-secret remote profile name configured via `sumsync remote add sftp --name <profile>`.
        profile: String,
        /// Optional subfolder root inside the SFTP root (`None` syncs from the configured base path).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        root_path: Option<RelPath>,
    },
    /// WebDAV endpoint (`webdav://<profile>[/<root_path>]`, pure-Rust `opendal` WebDAV backend).
    WebDav {
        /// Non-secret remote profile name configured via `sumsync remote add webdav --name <profile>`.
        profile: String,
        /// Optional subfolder root inside the WebDAV base path.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        root_path: Option<RelPath>,
    },
    /// S3-compatible object-storage endpoint (`s3://<profile>[/<root_path>]`, pure-Rust `opendal` S3 backend).
    S3 {
        /// Non-secret remote profile name configured via `sumsync remote add s3 --name <profile>`.
        profile: String,
        /// Optional prefix inside the bucket (`None` syncs from the bucket/prefix root).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        root_path: Option<RelPath>,
    },
    /// SMB2/3 file-share endpoint (`smb://<profile>[/<root_path>]`, pure-Rust `smb2` backend).
    Smb {
        /// Non-secret remote profile name configured via `sumsync remote add smb --name <profile>`.
        profile: String,
        /// Optional subfolder root inside the share (`None` syncs from the share root).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        root_path: Option<RelPath>,
    },
}

impl EndpointConfig {
    /// Creates a local filesystem [`EndpointConfig`].
    pub fn local(path: impl Into<PathBuf>) -> Self {
        Self::Local { path: path.into() }
    }

    /// Creates a Personal OneDrive [`EndpointConfig`] for `account` and optional subfolder `root_path`.
    pub fn onedrive(account: impl Into<String>, root_path: Option<RelPath>) -> Self {
        Self::OneDrive {
            account: account.into(),
            root_path,
            drive_id: None,
        }
    }

    /// Creates an SFTP [`EndpointConfig`] for `profile` and optional subfolder `root_path`.
    pub fn sftp(profile: impl Into<String>, root_path: Option<RelPath>) -> Self {
        Self::Sftp {
            profile: profile.into(),
            root_path,
        }
    }

    /// Creates a WebDAV [`EndpointConfig`] for `profile` and optional subfolder `root_path`.
    pub fn webdav(profile: impl Into<String>, root_path: Option<RelPath>) -> Self {
        Self::WebDav {
            profile: profile.into(),
            root_path,
        }
    }

    /// Creates an S3 [`EndpointConfig`] for `profile` and optional subfolder `root_path`.
    pub fn s3(profile: impl Into<String>, root_path: Option<RelPath>) -> Self {
        Self::S3 {
            profile: profile.into(),
            root_path,
        }
    }

    /// Creates an SMB2/3 [`EndpointConfig`] for `profile` and optional subfolder `root_path`.
    pub fn smb(profile: impl Into<String>, root_path: Option<RelPath>) -> Self {
        Self::Smb {
            profile: profile.into(),
            root_path,
        }
    }

    /// Returns `true` if this configuration targets a Microsoft OneDrive endpoint.
    pub const fn is_onedrive(&self) -> bool {
        matches!(self, Self::OneDrive { .. })
    }

    /// Returns `true` if this configuration targets a `sumsync-remote` NAS/cloud endpoint
    /// (`sftp://`, `webdav://`, `s3://`, or `smb://`).
    pub const fn is_remote(&self) -> bool {
        matches!(
            self,
            Self::Sftp { .. } | Self::WebDav { .. } | Self::S3 { .. } | Self::Smb { .. }
        )
    }

    /// Returns the remote profile name if this is a [`Self::is_remote`] endpoint.
    pub fn remote_profile(&self) -> Option<&str> {
        match self {
            Self::Sftp { profile, .. }
            | Self::WebDav { profile, .. }
            | Self::S3 { profile, .. }
            | Self::Smb { profile, .. } => Some(profile.as_str()),
            Self::Local { .. } | Self::OneDrive { .. } => None,
        }
    }

    /// Parses an endpoint URI such as:
    /// - `local:///home/user/Docs`, `local:///C:/Data`, `local://C:\Data`, or a bare local path
    /// - `onedrive://<account>` or `onedrive://<account>/<subfolder/path>`
    /// - `sftp://<profile>`, `webdav://<profile>`, `s3://<profile>`, or `smb://<profile>`
    ///   (optionally with `/<root_path>`), referencing profiles configured via
    ///   `sumsync remote add` (`docs/specs/remote.md` §8.2.1).
    ///
    /// Remote URIs are validated syntactically here (profile grammar `[A-Za-z0-9._-]{1,64}`,
    /// NFC `RelPath` root, no embedded credentials); profile EXISTENCE and protocol matching
    /// are validated by `sumsync-cli` during `sumsync job create` before persisting the job row.
    ///
    /// Rejects unsupported remote URI schemes (e.g., `ftp://`) clearly.
    pub fn parse_uri(uri: &str) -> Result<Self, RunnerError> {
        let trimmed = uri.trim();
        if trimmed.is_empty() {
            return Err(RunnerError::InvalidEndpointUri {
                uri: uri.to_owned(),
                reason: "endpoint URI must not be empty".to_owned(),
            });
        }

        if let Some((scheme, rest)) = trimmed.split_once("://") {
            if scheme.eq_ignore_ascii_case("local") {
                let raw_path = normalize_local_uri_body(rest);
                if raw_path.is_empty() {
                    return Err(RunnerError::InvalidEndpointUri {
                        uri: uri.to_owned(),
                        reason: "local:// URI is missing a filesystem path".to_owned(),
                    });
                }
                return Ok(Self::Local {
                    path: PathBuf::from(raw_path),
                });
            }
            if scheme.eq_ignore_ascii_case("onedrive") {
                return parse_onedrive_uri(uri, rest);
            }
            if matches!(
                scheme.to_ascii_lowercase().as_str(),
                "sftp" | "webdav" | "s3" | "smb"
            ) {
                return parse_remote_profile_uri(uri, scheme, rest);
            }
            return Err(RunnerError::UnsupportedEndpoint(format!(
                "scheme '{scheme}://' (supported schemes: local, onedrive, sftp, webdav, s3, smb)"
            )));
        }

        Ok(Self::Local {
            path: PathBuf::from(trimmed),
        })
    }

    /// Serializes this non-secret endpoint configuration to JSON for `sumsync-state`.
    pub fn to_json(&self) -> Result<String, RunnerError> {
        Ok(serde_json::to_string(self)?)
    }

    /// Deserializes an [`EndpointConfig`] from `jobs.{left,right}_endpoint_json`.
    pub fn from_json(json: &str) -> Result<Self, RunnerError> {
        Ok(serde_json::from_str(json)?)
    }

    /// Returns a human-readable URI representation (e.g. `local:///path/to/dir`,
    /// `onedrive://home/Docs`, or `sftp://home-nas/volume1/sync`).
    pub fn display_uri(&self) -> String {
        match self {
            Self::Local { path } => {
                let text = path.to_string_lossy();
                let bytes = text.as_bytes();
                let is_win_drive =
                    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
                if text.starts_with('/') {
                    format!("local://{text}")
                } else if is_win_drive {
                    format!("local:///{text}")
                } else {
                    format!("local://{text}")
                }
            }
            Self::OneDrive {
                account,
                root_path: Some(root_path),
                ..
            } => format!("onedrive://{account}/{root_path}"),
            Self::OneDrive { account, .. } => format!("onedrive://{account}"),
            Self::Sftp {
                profile,
                root_path: Some(root_path),
            } => format!("sftp://{profile}/{root_path}"),
            Self::Sftp { profile, .. } => format!("sftp://{profile}"),
            Self::WebDav {
                profile,
                root_path: Some(root_path),
            } => format!("webdav://{profile}/{root_path}"),
            Self::WebDav { profile, .. } => format!("webdav://{profile}"),
            Self::S3 {
                profile,
                root_path: Some(root_path),
            } => format!("s3://{profile}/{root_path}"),
            Self::S3 { profile, .. } => format!("s3://{profile}"),
            Self::Smb {
                profile,
                root_path: Some(root_path),
            } => format!("smb://{profile}/{root_path}"),
            Self::Smb { profile, .. } => format!("smb://{profile}"),
        }
    }

    /// Returns the local root path if this is a [`Self::Local`] endpoint.
    pub fn local_path(&self) -> Option<&Path> {
        match self {
            Self::Local { path } => Some(path.as_path()),
            Self::OneDrive { .. }
            | Self::Sftp { .. }
            | Self::WebDav { .. }
            | Self::S3 { .. }
            | Self::Smb { .. } => None,
        }
    }

    /// Instantiates a live [`StorageEndpoint`] bound to `job_id` and `symlink_policy`.
    ///
    /// Note: per the strict dependency DAG (`docs/SPEC.md` §2.2), `sumsync-runner` does not
    /// depend on `sumsync-onedrive` or `sumsync-remote`; callers handling [`Self::OneDrive`] /
    /// [`Self::is_remote`] configurations construct the backend endpoint directly and invoke
    /// `plan_job_with_endpoints` / `sync_job_with_endpoints` /
    /// `resolve_job_conflicts_with_endpoints`.
    pub fn build_endpoint(
        &self,
        endpoint_id: &str,
        job_id: &str,
        symlink_policy: SymlinkPolicy,
    ) -> Result<Arc<dyn StorageEndpoint>, RunnerError> {
        match self {
            Self::Local { path } => {
                let ep = LocalEndpoint::new(endpoint_id, path)?
                    .with_job_id(job_id)
                    .with_symlink_policy(symlink_policy);
                Ok(Arc::new(ep))
            }
            Self::OneDrive { .. } => Err(RunnerError::UnsupportedEndpoint(
                "onedrive:// endpoints must be constructed via sumsync-onedrive's OneDriveEndpoint (the runner does not depend on sumsync-onedrive)"
                    .to_owned(),
            )),
            Self::Sftp { .. } | Self::WebDav { .. } | Self::S3 { .. } | Self::Smb { .. } => {
                Err(RunnerError::UnsupportedEndpoint(
                    "remote NAS/cloud endpoints (sftp://, webdav://, s3://, smb://) must be constructed via sumsync-remote's protocol endpoints (the runner does not depend on sumsync-remote)"
                        .to_owned(),
                ))
            }
        }
    }
}

fn parse_onedrive_uri(full_uri: &str, rest: &str) -> Result<EndpointConfig, RunnerError> {
    if rest.is_empty() {
        return Err(RunnerError::InvalidEndpointUri {
            uri: full_uri.to_owned(),
            reason: "onedrive:// URI must specify an account name (e.g. onedrive://home or onedrive://home/Docs)"
                .to_owned(),
        });
    }
    if rest.contains('?') || rest.contains('#') {
        return Err(RunnerError::InvalidEndpointUri {
            uri: full_uri.to_owned(),
            reason: "onedrive:// URI must not contain query parameters or fragments".to_owned(),
        });
    }
    if rest.contains('\\') {
        return Err(RunnerError::InvalidEndpointUri {
            uri: full_uri.to_owned(),
            reason: "onedrive:// URI must use '/' path separators (not '\\')".to_owned(),
        });
    }

    let (account, raw_sub) = match rest.split_once('/') {
        Some((acc, sub)) => (acc, sub),
        None => (rest, ""),
    };

    if account.is_empty() || account.len() > 64 {
        return Err(RunnerError::InvalidEndpointUri {
            uri: full_uri.to_owned(),
            reason: "OneDrive account name must be between 1 and 64 characters".to_owned(),
        });
    }
    if account == "." || account == ".." {
        return Err(RunnerError::InvalidEndpointUri {
            uri: full_uri.to_owned(),
            reason: format!("OneDrive account name '{account}' is reserved"),
        });
    }
    if !account
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(RunnerError::InvalidEndpointUri {
            uri: full_uri.to_owned(),
            reason: format!(
                "OneDrive account name '{account}' may contain only ASCII letters, digits, '.', '-', and '_'"
            ),
        });
    }

    let trimmed_sub = raw_sub.trim_end_matches('/');
    let root_path = if trimmed_sub.is_empty() {
        if raw_sub.len() > 1 {
            return Err(RunnerError::InvalidEndpointUri {
                uri: full_uri.to_owned(),
                reason: "onedrive:// URI contains empty path segments".to_owned(),
            });
        }
        None
    } else {
        let rel = RelPath::new(trimmed_sub).map_err(|err| RunnerError::InvalidEndpointUri {
            uri: full_uri.to_owned(),
            reason: format!("invalid OneDrive subfolder path '{trimmed_sub}': {err}"),
        })?;
        Some(rel)
    };

    Ok(EndpointConfig::OneDrive {
        account: account.to_owned(),
        root_path,
        drive_id: None,
    })
}

/// Parses a zero-credential remote profile URI (`sftp://`, `webdav://`, `s3://`, `smb://`)
/// per `docs/specs/remote.md` §8.2.1, mirroring the grammar enforced by
/// `sumsync-remote::common::parse_remote_uri`:
///
/// - profile names match `[A-Za-z0-9._-]{1,64}` (no `@`, `:`, `/`, `\`, whitespace, `?`, `#`),
/// - embedded credentials (`user:pass@host`) are rejected with an actionable hint pointing to
///   `sumsync remote add` (WITHOUT echoing the credentials),
/// - `<root_path>` is optional, `/`-separated, and NFC-normalized via [`RelPath::new`]
///   (rejecting `.`, `..`, NUL, empty segments, and traversal).
fn parse_remote_profile_uri(
    full_uri: &str,
    scheme: &str,
    rest: &str,
) -> Result<EndpointConfig, RunnerError> {
    // `RunnerError::InvalidEndpointUri` echoes its `uri` field, so any URI containing `@`
    // (the userinfo separator) is redacted: error paths MUST NEVER echo plaintext credentials.
    let redacted_uri = if full_uri.contains('@') {
        format!("{scheme}://[credentials-redacted]")
    } else {
        full_uri.to_owned()
    };
    let invalid = |reason: String| RunnerError::InvalidEndpointUri {
        uri: redacted_uri.clone(),
        reason,
    };

    if rest.is_empty() {
        return Err(invalid(format!(
            "{scheme}:// URI must reference a profile name configured via `sumsync remote add {scheme} --name <profile>`"
        )));
    }

    let (profile, raw_sub) = match rest.split_once('/') {
        Some((profile, sub)) => (profile, sub),
        None => (rest, ""),
    };

    // Zero-secret grammar FIRST: embedded credentials (`user:pass@profile`) are rejected
    // WITHOUT echoing the URI, which may contain plaintext secrets. This check MUST run
    // before any error variant that echoes the URI.
    if profile.contains('@') {
        return Err(invalid(
            "endpoint URI embeds login credentials before '@'; credentials must NEVER appear in endpoint URIs — configure them with `sumsync remote add <sftp|webdav|s3|smb> --name <profile>` and reference the profile name only"
                .to_owned(),
        ));
    }

    if rest.contains('?') || rest.contains('#') {
        return Err(invalid(
            "remote endpoint URI must not contain query parameters or fragments".to_owned(),
        ));
    }
    if rest.contains('\\') {
        return Err(invalid(
            "remote endpoint URI must use '/' path separators (not '\\')".to_owned(),
        ));
    }

    if profile.is_empty() || profile.chars().count() > 64 {
        return Err(invalid(format!(
            "remote profile name '{profile}' must be between 1 and 64 characters"
        )));
    }
    if profile == "." || profile == ".." {
        return Err(invalid(format!(
            "remote profile name '{profile}' is reserved (must not be '.' or '..')"
        )));
    }
    if !profile
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
    {
        return Err(invalid(format!(
            "remote profile name '{profile}' may contain only ASCII letters, digits, '.', '-', and '_'"
        )));
    }

    let trimmed_sub = raw_sub.trim_end_matches('/');
    let root_path = if trimmed_sub.is_empty() {
        if raw_sub.len() > 1 {
            return Err(invalid(
                "remote endpoint URI contains empty path segments".to_owned(),
            ));
        }
        None
    } else {
        let rel = RelPath::new(trimmed_sub)
            .map_err(|err| invalid(format!("invalid remote root path '{trimmed_sub}': {err}")))?;
        // Reserved system paths (§8.2.1): the version folder and reserved temp prefixes are
        // SumSync's own artifacts and must never be a sync root (mirrors
        // `sumsync_remote::common::parse_remote_uri`).
        if let Some(reserved) = rel.segments().find(|segment| {
            *segment == DEFAULT_VERSIONS_FOLDER
                || SYSTEM_TEMP_PREFIXES
                    .iter()
                    .any(|prefix| segment.starts_with(*prefix))
        }) {
            return Err(invalid(format!(
                "remote root path must not contain reserved system path segment '{reserved}' (SumSync version/temp artifacts are never sync roots)"
            )));
        }
        Some(rel)
    };

    let config = match scheme.to_ascii_lowercase().as_str() {
        "sftp" => EndpointConfig::Sftp {
            profile: profile.to_owned(),
            root_path,
        },
        "webdav" => EndpointConfig::WebDav {
            profile: profile.to_owned(),
            root_path,
        },
        "s3" => EndpointConfig::S3 {
            profile: profile.to_owned(),
            root_path,
        },
        "smb" => EndpointConfig::Smb {
            profile: profile.to_owned(),
            root_path,
        },
        _ => {
            unreachable!("parse_uri only routes sftp/webdav/s3/smb schemes here")
        }
    };
    Ok(config)
}

/// Normalizes the remainder after `local://`:
/// - `local:///home/user/Docs` -> `/home/user/Docs`
/// - `local:///C:/Users/Docs` -> `C:/Users/Docs`
/// - `local://C:\Users\Docs` -> `C:\Users\Docs`
fn normalize_local_uri_body(rest: &str) -> &str {
    let bytes = rest.as_bytes();
    if bytes.len() >= 3 && bytes[0] == b'/' && bytes[1].is_ascii_alphabetic() && bytes[2] == b':' {
        &rest[1..]
    } else {
        rest
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_posix_and_windows_local_uris() {
        let posix = EndpointConfig::parse_uri("local:///home/user/Docs").unwrap();
        assert_eq!(posix, EndpointConfig::local("/home/user/Docs"));

        let win_slash = EndpointConfig::parse_uri("local:///C:/Users/Docs").unwrap();
        assert_eq!(win_slash, EndpointConfig::local("C:/Users/Docs"));

        let win_bare = EndpointConfig::parse_uri("local://D:\\Backups\\Docs").unwrap();
        assert_eq!(win_bare, EndpointConfig::local("D:\\Backups\\Docs"));

        let raw = EndpointConfig::parse_uri("./relative/folder").unwrap();
        assert_eq!(raw, EndpointConfig::local("./relative/folder"));
    }

    #[test]
    fn parses_onedrive_uris_and_round_trips_json() {
        let root = EndpointConfig::parse_uri("onedrive://home").unwrap();
        assert_eq!(root, EndpointConfig::onedrive("home", None));
        assert_eq!(root.display_uri(), "onedrive://home");
        assert!(root.is_onedrive());
        assert!(root.local_path().is_none());

        let root_slash = EndpointConfig::parse_uri("onedrive://home/").unwrap();
        assert_eq!(root_slash, root);

        let sub = EndpointConfig::parse_uri("onedrive://home/Docs/Work").unwrap();
        assert_eq!(
            sub,
            EndpointConfig::onedrive("home", Some(RelPath::new("Docs/Work").unwrap()))
        );
        assert_eq!(sub.display_uri(), "onedrive://home/Docs/Work");

        let json = sub.to_json().unwrap();
        assert_eq!(EndpointConfig::from_json(&json).unwrap(), sub);
    }

    #[test]
    fn rejects_unsupported_remote_schemes_and_invalid_uris() {
        assert!(matches!(
            EndpointConfig::parse_uri("ftp://host/file"),
            Err(RunnerError::UnsupportedEndpoint(_))
        ));
        assert!(matches!(
            EndpointConfig::parse_uri("onedrive://"),
            Err(RunnerError::InvalidEndpointUri { .. })
        ));
        assert!(matches!(
            EndpointConfig::parse_uri("onedrive:///Docs"),
            Err(RunnerError::InvalidEndpointUri { .. })
        ));
        assert!(matches!(
            EndpointConfig::parse_uri("onedrive://home/../secret"),
            Err(RunnerError::InvalidEndpointUri { .. })
        ));
        assert!(matches!(
            EndpointConfig::parse_uri("onedrive://user@host/Docs"),
            Err(RunnerError::InvalidEndpointUri { .. })
        ));
        assert!(matches!(
            EndpointConfig::parse_uri("local://"),
            Err(RunnerError::InvalidEndpointUri { .. })
        ));
        assert!(matches!(
            EndpointConfig::parse_uri("   "),
            Err(RunnerError::InvalidEndpointUri { .. })
        ));
    }

    #[test]
    fn parses_remote_profile_uris_and_round_trips_json() {
        let cases: &[(&str, EndpointConfig, &str)] = &[
            (
                "sftp://home-nas",
                EndpointConfig::sftp("home-nas", None),
                "sftp://home-nas",
            ),
            (
                "sftp://home-nas/volume1/sync",
                EndpointConfig::sftp("home-nas", Some(RelPath::new("volume1/sync").unwrap())),
                "sftp://home-nas/volume1/sync",
            ),
            (
                "webdav://cloud",
                EndpointConfig::webdav("cloud", None),
                "webdav://cloud",
            ),
            (
                "S3://minio-local/backups",
                EndpointConfig::s3("minio-local", Some(RelPath::new("backups").unwrap())),
                "s3://minio-local/backups",
            ),
            (
                "smb://home-nas",
                EndpointConfig::smb("home-nas", None),
                "smb://home-nas",
            ),
            (
                "SMB://home-nas/Share/Docs",
                EndpointConfig::smb("home-nas", Some(RelPath::new("Share/Docs").unwrap())),
                "smb://home-nas/Share/Docs",
            ),
        ];
        for (uri, expected, display) in cases {
            let parsed = EndpointConfig::parse_uri(uri).unwrap();
            assert_eq!(&parsed, expected);
            assert!(parsed.is_remote());
            assert!(!parsed.is_onedrive());
            assert_eq!(parsed.display_uri(), *display);
            assert_eq!(parsed.remote_profile(), expected.remote_profile());
            assert!(parsed.local_path().is_none());

            let json = parsed.to_json().unwrap();
            assert_eq!(EndpointConfig::from_json(&json).unwrap(), parsed);
        }

        // Trailing slash normalizes to no root (consistent with `onedrive://` handling).
        let trailing = EndpointConfig::parse_uri("webdav://cloud/").unwrap();
        assert_eq!(trailing, EndpointConfig::webdav("cloud", None));
    }

    #[test]
    fn rejects_invalid_remote_profile_uris() {
        // Embedded credentials are rejected WITHOUT echoing them (neither the reason NOR the
        // echoed URI — which `RunnerError` normally includes — may contain the credentials).
        for uri in [
            "sftp://user:pass@host/Docs",
            "smb://admin:secret@nas/share",
            "webdav://tok:en@cloud/",
            "s3://AKIA:secret@bucket",
            // Query/fragment forms must also never echo credentials (credential check runs
            // before any URI-echoing variant).
            "sftp://user:pass@host?query=1",
        ] {
            let err = EndpointConfig::parse_uri(uri).unwrap_err();
            let full = err.to_string();
            assert!(!full.contains("pass"), "error leaked credential: {full}");
            assert!(!full.contains("secret"), "error leaked credential: {full}");
            assert!(!full.contains("AKIA"), "error leaked credential: {full}");
            let RunnerError::InvalidEndpointUri { reason, .. } = &err else {
                panic!("expected InvalidEndpointUri for {uri}, got {err:?}");
            };
            assert!(reason.contains("sumsync remote add"));
        }

        // Unsupported schemes never echo the offending URI's credentials either.
        let ftp_err = EndpointConfig::parse_uri("ftp://user:pass@host/file")
            .unwrap_err()
            .to_string();
        assert!(matches!(
            EndpointConfig::parse_uri("ftp://user:pass@host/file"),
            Err(RunnerError::UnsupportedEndpoint(_))
        ));
        assert!(
            !ftp_err.contains("pass"),
            "error leaked credential: {ftp_err}"
        );

        // Traversal, malformed profile names, queries/fragments, and backslashes fail closed.
        let too_long = format!("sftp://{}", "a".repeat(65));
        for uri in [
            "sftp://home/../etc",
            "smb://nas/./share",
            "sftp://home//deep",
            "sftp://home?query=1",
            "sftp://home#frag",
            "sftp://home\\path",
            "sftp://",
            "sftp://bad name",
            "sftp://bad@name",
            too_long.as_str(),
        ] {
            assert!(
                matches!(
                    EndpointConfig::parse_uri(uri),
                    Err(RunnerError::InvalidEndpointUri { .. })
                ),
                "expected rejection for {uri}"
            );
        }
    }

    #[test]
    fn rejects_reserved_system_paths_in_remote_root_path() {
        // §8.2.1: reserved system paths (version folder + temp prefixes) are never sync roots.
        for uri in [
            "sftp://nas/.sumsync-versions",
            "sftp://nas/docs/.sumsync-versions",
            "sftp://nas/.sumsync.tmp.abc123.op",
            "smb://nas/.sumsync.case.abc123.op",
            "webdav://cloud/.sumsync.swap.abc123.op",
            "s3://bucket/backups/.sumsync-versions/x",
        ] {
            assert!(
                matches!(
                    EndpointConfig::parse_uri(uri),
                    Err(RunnerError::InvalidEndpointUri { .. })
                ),
                "expected rejection for {uri}"
            );
        }

        // Ordinary roots remain valid.
        assert!(EndpointConfig::parse_uri("sftp://nas/docs/backups").is_ok());
        assert!(EndpointConfig::parse_uri("s3://bucket/.backup-2026").is_ok());
    }

    #[test]
    fn remote_variants_cannot_be_built_by_the_runner() {
        for cfg in [
            EndpointConfig::sftp("home-nas", None),
            EndpointConfig::webdav("cloud", None),
            EndpointConfig::s3("minio", None),
            EndpointConfig::smb("home-nas", None),
        ] {
            let result = cfg.build_endpoint("left", "job-1", SymlinkPolicy::Skip);
            assert!(
                matches!(result, Err(RunnerError::UnsupportedEndpoint(_))),
                "expected UnsupportedEndpoint for remote variants"
            );
        }
    }

    #[test]
    fn legacy_local_and_onedrive_json_still_deserialize() {
        // Backward compatibility: pre-Step-8a job rows keep their exact shape.
        let local = EndpointConfig::local("/home/user/Docs");
        let local_json = local.to_json().unwrap();
        assert_eq!(local_json, r#"{"kind":"local","path":"/home/user/Docs"}"#);

        let onedrive = EndpointConfig::onedrive("home", Some(RelPath::new("Docs").unwrap()));
        let onedrive_json = onedrive.to_json().unwrap();
        assert_eq!(EndpointConfig::from_json(&onedrive_json).unwrap(), onedrive);
        assert!(!onedrive.is_remote());
    }
}
