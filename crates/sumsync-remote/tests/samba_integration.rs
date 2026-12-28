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

    // Multi-chunk (> 2 MiB + odd tail) transfer exercising negotiated chunk sizing across
    // `write_temp_exclusive`, `compute_file_hash` (`VerifyReadBack`), and `read_stream`.
    let big_file = rel("sumsync-it-dir/multichunk.bin");
    let big_size: usize = 2 * 1024 * 1024 + 13_337;
    let big_payload: Vec<u8> = (0..big_size)
        .map(|i| u8::try_from((i * 31 + 11) & 0xff).expect("masked"))
        .collect();
    let big_hash = compute_bytes_hash(&big_payload, HashAlgorithm::Blake3);
    let big_expected = big_hash.clone();
    let big_receipt = ep
        .write_stream(
            "it-op-big",
            &big_file,
            big_payload.len() as u64,
            1_700_020_000,
            reader_of(&big_payload),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(big_expected),
        )
        .await
        .expect("multi-chunk write_stream with VerifyReadBack");
    assert_eq!(big_receipt.bytes_written, big_payload.len() as u64);
    assert_eq!(big_receipt.verified_hash, Some(big_hash.clone()));
    let mut big_rd = ep
        .read_stream(&big_file, 0)
        .await
        .expect("multi-chunk read_stream");
    let mut big_got = Vec::new();
    big_rd
        .read_to_end(&mut big_got)
        .await
        .expect("multi-chunk read_to_end");
    assert_eq!(big_got, big_payload);
    assert_eq!(
        ep.compute_hash(&big_file, HashAlgorithm::Blake3)
            .await
            .expect("multi-chunk compute_hash"),
        big_hash
    );
    ep.delete_entry_if_unchanged(
        &big_file,
        &ExpectedEntryState::from_entry(&big_receipt.entry),
    )
    .await
    .expect("delete multi-chunk file");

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

#[tokio::test]
#[ignore = "requires live Samba SMB3 encryption share via SUMSYNC_SAMBA_ENC_SHARE env var"]
async fn real_samba_smb3_encryption_required_share() {
    let Some(mut settings) = SambaSettings::from_env() else {
        eprintln!("skipping real_samba_smb3_encryption_required_share: SUMSYNC_SAMBA_* unset");
        return;
    };
    let Ok(enc_share) = std::env::var("SUMSYNC_SAMBA_ENC_SHARE") else {
        eprintln!(
            "skipping real_samba_smb3_encryption_required_share: SUMSYNC_SAMBA_ENC_SHARE unset"
        );
        return;
    };
    if enc_share.trim().is_empty() {
        return;
    }
    settings.require_encryption = true;
    settings.root = None;

    let ep = build_live_endpoint(&settings, &enc_share, "samba-enc-it").await;
    // `smb2 0.35.0` (last release supporting MSRV Rust 1.89; `0.36+` requires Rust >= 1.90) omits
    // `Capabilities::ENCRYPTION` (0x40) in `NegotiateRequest`, so Samba 4.20 never negotiates an
    // SMB3 encryption cipher. `require_encryption = true` MUST fail closed with `PermissionDenied`
    // rather than falling back to plaintext or sending an unnegotiated TRANSFORM_HEADER reset.
    match ep.probe_root().await {
        Err(StorageError::PermissionDenied(msg)) => {
            assert!(
                msg.contains("encryption") || msg.contains("STATUS_ACCESS_DENIED"),
                "unexpected PermissionDenied message: {msg}"
            );
        }
        Ok(info) => {
            // If a future `smb2` upgrade negotiates SMB3 encryption cleanly, exercise full CRUD.
            assert!(info.fingerprint.contains(&enc_share));
            let path = rel("smb3-enc-check.txt");
            let data = b"encrypted-over-smb3-wire".to_vec();
            let hash = compute_bytes_hash(&data, HashAlgorithm::Blake3);
            let receipt = ep
                .write_stream(
                    "enc-op1",
                    &path,
                    data.len() as u64,
                    1_700_000_000,
                    reader_of(&data),
                    Some(&ExpectedEntryState::absent()),
                    VerifyPolicy::StreamHash,
                    None,
                    CheckpointCallback::noop(),
                    PreCommitHook::with_hash(hash),
                )
                .await
                .expect("encrypted write_stream");

            let mut rd = ep.read_stream(&path, 0).await.expect("encrypted read");
            let mut got = Vec::new();
            rd.read_to_end(&mut got).await.expect("read_to_end");
            assert_eq!(got, data);

            ep.delete_entry_if_unchanged(&path, &ExpectedEntryState::from_entry(&receipt.entry))
                .await
                .expect("encrypted cleanup");
        }
        Err(other) => panic!(
            "expected PermissionDenied fail-closed (or Ok once smb2 negotiates encryption), got {other:?}"
        ),
    }
}

#[tokio::test]
#[ignore = "requires live Samba SMB2/3 server via SUMSYNC_SAMBA_* env vars"]
#[allow(clippy::too_many_lines)]
async fn real_samba_sharing_violation_returns_target_locked() {
    use smb2::msg::close::CloseRequest;
    use smb2::msg::create::{CreateDisposition, CreateRequest, ImpersonationLevel, ShareAccess};
    use smb2::pack::Unpack as _;
    use smb2::types::OplockLevel;
    use smb2::types::flags::FileAccessMask;
    use smb2::{ClientConfig, SmbClient};
    use sumsync_remote::common::RetryPolicy;
    use sumsync_remote::smb::format_host_port;

    let Some(settings) = SambaSettings::from_env() else {
        eprintln!("skipping real_samba_sharing_violation_returns_target_locked: env unset");
        return;
    };
    let path_str = format!("lock-test-{}.txt", std::process::id());
    let path = rel(&path_str);
    let ep = build_live_endpoint(&settings, &settings.share, "samba-lock-it")
        .await
        .with_retry_policy(RetryPolicy {
            max_retries: 0,
            ..RetryPolicy::bounded_defaults()
        });
    ep.probe_root().await.expect("probe_root");

    let v1 = b"held-open-exclusively".to_vec();
    let h1 = compute_bytes_hash(&v1, HashAlgorithm::Blake3);
    let r1 = ep
        .write_stream(
            "lock-seed",
            &path,
            v1.len() as u64,
            1_700_000_000,
            reader_of(&v1),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(h1),
        )
        .await
        .expect("seed file");

    // Open a second SMB2/3 connection holding an exclusive (ShareAccess::NONE) handle so Samba
    // returns STATUS_SHARING_VIOLATION when SumSync tries to open/delete the file.
    let mut holder = SmbClient::connect(ClientConfig {
        addr: format_host_port(&settings.host, settings.port),
        username: settings.user.clone(),
        password: settings.password.clone(),
        domain: settings.domain.clone().unwrap_or_default(),
        auto_reconnect: false,
        dfs_enabled: false,
        ..ClientConfig::default()
    })
    .await
    .expect("connect lock-holder SMB client");
    let tree = holder
        .connect_share(&settings.share)
        .await
        .expect("connect lock-holder share");
    let wire_name = match &settings.root {
        Some(r) if !r.trim_matches('/').is_empty() => {
            format!("{}\\{}", r.trim_matches('/').replace('/', "\\"), path_str)
        }
        _ => path_str.clone(),
    };
    let create_req = CreateRequest {
        requested_oplock_level: OplockLevel::None,
        impersonation_level: ImpersonationLevel::Impersonation,
        desired_access: FileAccessMask::new(
            FileAccessMask::FILE_READ_DATA
                | FileAccessMask::FILE_WRITE_DATA
                | FileAccessMask::SYNCHRONIZE,
        ),
        file_attributes: 0,
        share_access: ShareAccess(0), // Exclusive: block concurrent read/write/delete.
        create_disposition: CreateDisposition::FileOpen,
        create_options: 0x0000_0040, // FILE_NON_DIRECTORY_FILE
        name: wire_name,
        create_contexts: Vec::new(),
    };
    let conn = holder.connection().clone();
    let frame = conn
        .execute(
            smb2::types::Command::Create,
            &create_req,
            Some(tree.tree_id),
        )
        .await
        .expect("open exclusive handle");
    assert_eq!(frame.header.status, smb2::types::status::NtStatus::SUCCESS);
    let mut cursor = smb2::pack::ReadCursor::new(&frame.body);
    let opened = smb2::msg::create::CreateResponse::unpack(&mut cursor)
        .map_err(|e| format!("{e}"))
        .expect("decode CreateResponse");

    // Attempt to delete through `SmbEndpoint` while locked -> MUST surface TargetLocked!
    let lock_err = ep
        .delete_entry_if_unchanged(&path, &ExpectedEntryState::from_entry(&r1.entry))
        .await
        .unwrap_err();
    assert!(
        matches!(lock_err, StorageError::TargetLocked(ref lp) if lp == &path),
        "expected TargetLocked for STATUS_SHARING_VIOLATION on live Samba, got {lock_err:?}"
    );

    // Release exclusive handle and clean up.
    let close_req = CloseRequest {
        flags: 0,
        file_id: opened.file_id,
    };
    let _ = conn
        .execute(smb2::types::Command::Close, &close_req, Some(tree.tree_id))
        .await;
    drop(tree);
    drop(conn);
    drop(holder);

    ep.delete_entry_if_unchanged(&path, &ExpectedEntryState::from_entry(&r1.entry))
        .await
        .expect("cleanup after unlock");
}

#[tokio::test]
#[ignore = "requires live Samba SMB2/3 server via SUMSYNC_SAMBA_* env vars"]
async fn real_samba_list_dir_and_list_root_dir() {
    let Some(settings) = SambaSettings::from_env() else {
        eprintln!("skipping real_samba_list_dir_and_list_root_dir: SUMSYNC_SAMBA_* env vars unset");
        return;
    };

    let ep = build_live_endpoint(&settings, &settings.share, PROFILE).await;
    ep.probe_root().await.expect("probe_root succeeds");

    let prefix = format!("sumsync-smb-listdir-{}", std::process::id());
    let box_dir = rel(&prefix);
    let sub_dir = rel(&format!("{prefix}/sub"));
    let nested_dir = rel(&format!("{prefix}/sub/nested"));
    let sub_file = rel(&format!("{prefix}/sub/a.txt"));
    let deep_file = rel(&format!("{prefix}/sub/nested/deep.txt"));
    ep.create_dir_all(&nested_dir).await.unwrap();

    for (p, body) in [
        (&sub_file, b"alpha".as_slice()),
        (&deep_file, b"deep".as_slice()),
    ] {
        ep.write_stream(
            "smb-listdir",
            p,
            body.len() as u64,
            1_700_000_000_000,
            reader_of(body),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(compute_bytes_hash(body, HashAlgorithm::Blake3)),
        )
        .await
        .expect("seed SMB file");
    }

    assert!(
        ep.list_dir(&rel(&format!("{prefix}/missing")))
            .await
            .unwrap()
            .is_none()
    );
    assert!(ep.list_dir(&sub_file).await.unwrap().is_none());

    let sub_entries = ep.list_dir(&sub_dir).await.unwrap().expect("sub exists");
    let mut sub_summary: Vec<(String, sumsync_model::EntryKind)> = sub_entries
        .iter()
        .map(|e| (e.path.as_str().to_owned(), e.kind))
        .collect();
    sub_summary.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        sub_summary,
        vec![
            (
                format!("{prefix}/sub/a.txt"),
                sumsync_model::EntryKind::File
            ),
            (
                format!("{prefix}/sub/nested"),
                sumsync_model::EntryKind::Directory
            ),
        ]
    );

    let root_entries = ep.list_root_dir().await.unwrap();
    assert!(
        root_entries
            .iter()
            .any(|e| e.path == box_dir && e.kind == sumsync_model::EntryKind::Directory)
    );

    // Cleanup.
    for p in [&deep_file, &nested_dir, &sub_file, &sub_dir, &box_dir] {
        if let Some(entry) = ep.stat(p).await.unwrap() {
            let _ = ep
                .delete_entry_if_unchanged(p, &ExpectedEntryState::from_entry(&entry))
                .await;
        }
    }
}
