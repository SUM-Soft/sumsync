//! Real external Samba SMB2/3 integration tests for the pure-Rust `SmbEndpoint` backend
//! (`docs/specs/remote.md` §8.4.4, §8.5; Issue #111). Marked `#[ignore]` and driven entirely by
//! environment variables (matching `tests/openssh_integration.rs`).
//!
//! ```text
//! cargo test -p sumsync-remote --test samba_integration -- --ignored
//! ```
//!
//! # Environment variables
//!
//! | Variable | Required | Meaning |
//! |---|---|---|
//! | `SUMSYNC_SAMBA_HOST` | yes | Samba host name or address |
//! | `SUMSYNC_SAMBA_PORT` | no | SMB TCP port (default `445`) |
//! | `SUMSYNC_SAMBA_SHARE` | yes | Case-sensitive or primary test share name |
//! | `SUMSYNC_SAMBA_CI_SHARE` | no | Optional case-insensitive Samba share name |
//! | `SUMSYNC_SAMBA_USER` | yes | SMB username |
//! | `SUMSYNC_SAMBA_PASSWORD` | yes | SMB password |
//! | `SUMSYNC_SAMBA_DOMAIN` | no | Optional NT domain / workgroup |
//! | `SUMSYNC_SAMBA_ROOT` | no | Optional base path inside the share |
//! | `SUMSYNC_SAMBA_EXPECT_CASE_SENSITIVE` | no | `true` / `false` assertion for primary share |
//! | `SUMSYNC_SAMBA_REQUIRE_ENCRYPTION` | no | `true` to enforce SMB3 transport encryption |

use std::io::Cursor;
use std::sync::Arc;

use secrecy::SecretString;
use sumsync_model::{CaseFoldingMode, ExpectedEntryState, HashAlgorithm, RelPath, VerifyPolicy};
use sumsync_remote::common::{RemoteProtocol, RemoteSecretField, remote_secret_key};
use sumsync_remote::smb::{DEFAULT_SMB_PORT, SmbEndpoint, SmbEndpointConfig};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, MemorySecretStore, PreCommitHook, ScanResult, SecretStore,
    StorageEndpoint, StorageError, compute_bytes_hash,
};
use tokio::io::AsyncReadExt;

const PROFILE: &str = "samba-live-it";

fn rel(s: &str) -> RelPath {
    RelPath::new(s).expect("valid RelPath")
}

fn reader_of(bytes: &[u8]) -> BoxAsyncRead {
    Box::pin(Cursor::new(bytes.to_vec()))
}

struct SambaSettings {
    host: String,
    port: u16,
    share: String,
    ci_share: Option<String>,
    user: String,
    password: String,
    domain: Option<String>,
    root: Option<String>,
    expect_case_sensitive: Option<bool>,
    require_encryption: bool,
}

impl SambaSettings {
    fn from_env() -> Option<Self> {
        let host = std::env::var("SUMSYNC_SAMBA_HOST")
            .ok()
            .filter(|s| !s.trim().is_empty())?;
        let share = std::env::var("SUMSYNC_SAMBA_SHARE")
            .ok()
            .filter(|s| !s.trim().is_empty())?;
        let user = std::env::var("SUMSYNC_SAMBA_USER")
            .ok()
            .filter(|s| !s.trim().is_empty())?;
        let password = std::env::var("SUMSYNC_SAMBA_PASSWORD")
            .ok()
            .filter(|s| !s.is_empty())?;
        let port = std::env::var("SUMSYNC_SAMBA_PORT")
            .ok()
            .and_then(|p| p.parse().ok())
            .unwrap_or(DEFAULT_SMB_PORT);
        let ci_share = std::env::var("SUMSYNC_SAMBA_CI_SHARE")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let domain = std::env::var("SUMSYNC_SAMBA_DOMAIN")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let root = std::env::var("SUMSYNC_SAMBA_ROOT")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let expect_case_sensitive = std::env::var("SUMSYNC_SAMBA_EXPECT_CASE_SENSITIVE")
            .ok()
            .and_then(|v| match v.trim().to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" => Some(true),
                "false" | "0" | "no" => Some(false),
                _ => None,
            });
        let require_encryption = matches!(
            std::env::var("SUMSYNC_SAMBA_REQUIRE_ENCRYPTION")
                .ok()
                .as_deref(),
            Some("true" | "1" | "yes")
        );
        Some(Self {
            host,
            port,
            share,
            ci_share,
            user,
            password,
            domain,
            root,
            expect_case_sensitive,
            require_encryption,
        })
    }
}

async fn build_live_endpoint(settings: &SambaSettings, share: &str, profile: &str) -> SmbEndpoint {
    let store = Arc::new(MemorySecretStore::new());
    let key = remote_secret_key(RemoteProtocol::Smb, RemoteSecretField::Password, profile)
        .expect("secret key");
    store
        .set_secret(&key, SecretString::from(settings.password.clone()))
        .await
        .expect("store password");

    SmbEndpoint::new(
        profile,
        SmbEndpointConfig {
            profile_name: profile.to_owned(),
            host: settings.host.clone(),
            port: settings.port,
            share: share.to_owned(),
            domain: settings.domain.clone(),
            username: settings.user.clone(),
            base_path: settings.root.clone(),
            root_path: None,
            require_encryption: settings.require_encryption,
            require_signing: true,
            secret_store: store,
        },
    )
    .expect("construct live SmbEndpoint")
    .with_job_id("samba-it-job")
}

#[tokio::test]
#[ignore = "requires live Samba SMB2/3 server via SUMSYNC_SAMBA_* env vars"]
#[allow(clippy::too_many_lines)]
async fn real_samba_probe_atomic_replace_and_crud() {
    let Some(settings) = SambaSettings::from_env() else {
        eprintln!(
            "skipping real_samba_probe_atomic_replace_and_crud: SUMSYNC_SAMBA_* env vars unset"
        );
        return;
    };

    let ep = build_live_endpoint(&settings, &settings.share, PROFILE).await;
    let info = ep.probe_root().await.expect("probe_root succeeds");
    assert!(info.fingerprint.contains(&settings.share));

    let caps = ep.capabilities();
    if let Some(expect_cs) = settings.expect_case_sensitive {
        if expect_cs {
            assert_eq!(caps.case_folding, CaseFoldingMode::None);
            assert!(caps.supports_case_only_rename);
        } else {
            assert_eq!(caps.case_folding, CaseFoldingMode::UnicodeFull);
            assert!(!caps.supports_case_only_rename);
        }
    }
    assert!(
        caps.supports_atomic_rename,
        "Samba must support FileRenameInformation(ReplaceIfExists)"
    );

    let dir = rel("sumsync-it-dir");
    let file = rel("sumsync-it-dir/sample.txt");
    let moved = rel("sumsync-it-dir/moved.txt");
    ep.create_dir_all(&dir).await.expect("create_dir_all");

    let v1 = b"samba v1 payload".to_vec();
    let h1 = compute_bytes_hash(&v1, HashAlgorithm::Blake3);
    let r1 = ep
        .write_stream(
            "it-op1",
            &file,
            v1.len() as u64,
            1_700_000_000,
            reader_of(&v1),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || {
                let h = h1.clone();
                async move { Ok(Some(h)) }
            }),
        )
        .await
        .expect("write v1");
    assert_eq!(r1.entry.mtime_ms, 1_700_000_000);

    let v2 = b"samba v2 replaced payload".to_vec();
    let h2 = compute_bytes_hash(&v2, HashAlgorithm::Blake3);
    let r2 = ep
        .write_stream(
            "it-op2",
            &file,
            v2.len() as u64,
            1_700_010_000,
            reader_of(&v2),
            Some(&ExpectedEntryState::from_entry(&r1.entry)),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || {
                let h = h2.clone();
                async move { Ok(Some(h)) }
            }),
        )
        .await
        .expect("atomic overwrite v2");

    let mut rd = ep.read_stream(&file, 0).await.expect("read_stream");
    let mut got = Vec::new();
    rd.read_to_end(&mut got).await.expect("read_to_end");
    assert_eq!(got, v2);

    let ScanResult::Full { snapshot, .. } = ep.scan(None).await.expect("scan") else {
        panic!("expected full scan");
    };
    assert!(snapshot.entries.contains_key(&file));

    let moved_entry = ep
        .move_entry_if_unchanged(
            &file,
            &moved,
            &ExpectedEntryState::from_entry(&r2.entry),
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("move no-clobber");
    ep.delete_entry_if_unchanged(&moved, &ExpectedEntryState::from_entry(&moved_entry))
        .await
        .expect("delete moved file");
    let dir_entry = ep.stat(&dir).await.expect("stat dir").expect("dir exists");
    ep.delete_entry_if_unchanged(&dir, &ExpectedEntryState::from_entry(&dir_entry))
        .await
        .expect("delete dir");
    assert_eq!(ep.cleanup_temp_files(None).await.expect("cleanup"), 0);

    // Optional second share: verify case-insensitive Samba share probing (I6).
    if let Some(ref ci_share) = settings.ci_share {
        let ci_ep = build_live_endpoint(&settings, ci_share, "samba-ci-it").await;
        ci_ep.probe_root().await.expect("ci probe_root succeeds");
        assert_eq!(
            ci_ep.capabilities().case_folding,
            CaseFoldingMode::UnicodeFull
        );
        assert!(!ci_ep.capabilities().supports_case_only_rename);
    }

    // Wrong password must fail closed with PermissionDenied.
    let bad_store = Arc::new(MemorySecretStore::new());
    let key = remote_secret_key(
        RemoteProtocol::Smb,
        RemoteSecretField::Password,
        "samba-bad",
    )
    .unwrap();
    bad_store
        .set_secret(&key, SecretString::from("definitely-wrong-pw"))
        .await
        .unwrap();
    let bad_ep = SmbEndpoint::new(
        "samba-bad",
        SmbEndpointConfig {
            profile_name: "samba-bad".to_owned(),
            host: settings.host.clone(),
            port: settings.port,
            share: settings.share.clone(),
            domain: settings.domain.clone(),
            username: settings.user.clone(),
            base_path: settings.root.clone(),
            root_path: None,
            require_encryption: settings.require_encryption,
            require_signing: true,
            secret_store: bad_store,
        },
    )
    .unwrap();
    assert!(matches!(
        bad_ep.probe_root().await,
        Err(StorageError::PermissionDenied(_))
    ));
}
