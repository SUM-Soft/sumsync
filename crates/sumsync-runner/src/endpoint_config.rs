//! Non-secret endpoint configuration persistence and URI parsing (`local://...`, `onedrive://...`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sumsync_model::{RelPath, SymlinkPolicy};
use sumsync_storage::{LocalEndpoint, StorageEndpoint};

use crate::error::RunnerError;

/// Non-secret endpoint descriptor stored in `jobs.left_endpoint_json` / `jobs.right_endpoint_json`.
///
/// Contains **ZERO** secret material (no OAuth tokens, refresh tokens, passwords, or upload
/// session URLs).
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

    /// Returns `true` if this configuration targets a Microsoft OneDrive endpoint.
    pub const fn is_onedrive(&self) -> bool {
        matches!(self, Self::OneDrive { .. })
    }

    /// Parses an endpoint URI such as:
    /// - `local:///home/user/Docs`, `local:///C:/Data`, `local://C:\Data`, or a bare local path
    /// - `onedrive://<account>` or `onedrive://<account>/<subfolder/path>`
    ///
    /// Rejects unsupported remote URI schemes (e.g., `sftp://`, `s3://`, `smb://`) clearly.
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
            return Err(RunnerError::UnsupportedEndpoint(format!(
                "scheme '{scheme}://' (supported schemes: local, onedrive)"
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

    /// Returns a human-readable URI representation (e.g. `local:///path/to/dir` or
    /// `onedrive://home/Docs`).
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
            Self::OneDrive {
                account,
                root_path: None,
                ..
            } => format!("onedrive://{account}"),
        }
    }

    /// Returns the local root path if this is a [`Self::Local`] endpoint.
    pub fn local_path(&self) -> Option<&Path> {
        match self {
            Self::Local { path } => Some(path.as_path()),
            Self::OneDrive { .. } => None,
        }
    }

    /// Instantiates a live [`StorageEndpoint`] bound to `job_id` and `symlink_policy`.
    ///
    /// Note: per the strict dependency DAG (`docs/SPEC.md` §2.2), `sumsync-runner` does not
    /// depend on `sumsync-onedrive`; callers handling [`Self::OneDrive`] construct a
    /// `OneDriveEndpoint` directly and invoke `plan_job_with_endpoints` /
    /// `sync_job_with_endpoints` / `resolve_job_conflicts_with_endpoints`.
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
            EndpointConfig::parse_uri("sftp://host/Docs"),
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
}
