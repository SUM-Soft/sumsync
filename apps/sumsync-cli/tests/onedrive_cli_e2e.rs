//! End-to-end subprocess integration tests for OneDrive Personal CLI commands:
//! `sumsync job create`, `sumsync job show`, `sumsync plan`, `sumsync sync --dry-run`,
//! `sumsync sync`, and `sumsync conflicts list/resolve` against [`StatefulMockGraphServer`]
//! (`docs/specs/cli.md`, Issue #66).

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;

use secrecy::SecretString;
use serde_json::{Value, json};
use sumsync_model::RelPath;
use sumsync_onedrive::mock::{MockGraphServer, MockResponse, StatefulMockGraphServer};
use sumsync_onedrive::refresh_token_secret_key;
use sumsync_runner::{DaemonUnlockSource, EncryptedFileSecretStore};
use sumsync_state::permissions::{create_new_owner_only_file_handle, ensure_owner_only_dir};
use sumsync_storage::SecretStore;
use uuid::Uuid;

struct OneDriveCliTestEnv {
    root: PathBuf,
    state_dir: PathBuf,
    state_db: PathBuf,
    local_dir: PathBuf,
    keyfile: PathBuf,
    vault: PathBuf,
}

impl OneDriveCliTestEnv {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "sumsync-od-cli-{name}-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        let state_dir = root.join("state");
        let local_dir = root.join("local");
        ensure_owner_only_dir(&state_dir).expect("create owner-only state dir");
        fs::create_dir_all(&local_dir).expect("create local dir");
        let state_db = state_dir.join("state.db");
        let vault = state_dir.join("vault.ssv");
        let keyfile = state_dir.join("vault.key");

        let mut f = create_new_owner_only_file_handle(&keyfile).expect("create owner-only keyfile");
        f.write_all(b"fedcba9876543210fedcba9876543210fedcba9876543210")
            .expect("write keyfile");
        f.flush().expect("flush keyfile");

        Self {
            root,
            state_dir,
            state_db,
            local_dir,
            keyfile,
            vault,
        }
    }

    async fn seed_authenticated_account(
        &self,
        account_name: &str,
        authority_origin: &str,
        refresh_token: &str,
    ) {
        let store = EncryptedFileSecretStore::open(
            &self.vault,
            &DaemonUnlockSource::keyfile(&self.keyfile),
        )
        .expect("open encrypted vault");
        let secret_key = refresh_token_secret_key(account_name).expect("secret key");
        store
            .set_secret(&secret_key, SecretString::from(refresh_token.to_owned()))
            .await
            .expect("store refresh token");

        let accounts_json = json!({
            "version": 1,
            "accounts": [{
                "name": account_name,
                "provider": "onedrive",
                "tenant": "consumers",
                "client_id": "72e8a092-6b02-481d-a718-93d832dfde33",
                "authority_url": authority_origin,
                // Simulate real Microsoft Entra ID v2.0 token response `scope` claim, which omits `offline_access`.
                "scopes": ["Files.ReadWrite"],
                "secret_backend": "encrypted-vault",
                "last_authenticated_at_ms": 1_700_000_000_000i64,
                "access_token_expires_at_ms": 1_700_000_000_000i64
            }]
        });
        fs::write(
            self.state_dir.join("accounts.json"),
            serde_json::to_vec_pretty(&accounts_json).unwrap(),
        )
        .expect("write accounts.json");
    }

    fn base_cmd(&self, graph_base_url: Option<&str>) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sumsync"));
        cmd.arg("--state-db")
            .arg(&self.state_db)
            .env_remove("CREDENTIALS_DIRECTORY")
            .env_remove("SUMSYNC_KEYFILE")
            .env_remove("SUMSYNC_VAULT_PATH")
            .env_remove("SUMSYNC_ONEDRIVE_CLIENT_ID")
            .env_remove("SUMSYNC_ONEDRIVE_TENANT")
            .env_remove("SUMSYNC_ONEDRIVE_AUTHORITY_URL")
            .env_remove("SUMSYNC_ONEDRIVE_GRAPH_URL")
            .env_remove("SUMSYNC_AUTH_NO_BROWSER");
        if let Some(url) = graph_base_url {
            cmd.env("SUMSYNC_ONEDRIVE_GRAPH_URL", url);
        }
        cmd
    }
}

impl Drop for OneDriveCliTestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn rel(p: &str) -> RelPath {
    RelPath::new(p).expect("valid RelPath")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn cli_onedrive_job_create_plan_dry_run_sync_and_conflict_resolve_e2e() {
    let env = OneDriveCliTestEnv::new("full_e2e");

    // 1. Start mock OAuth token endpoint (mints fresh access tokens from stored refresh token).
    let access_secret = "CLI_OD_E2E_ACCESS_TOKEN_SECRET_AAA";
    let refresh_secret = "CLI_OD_E2E_REFRESH_TOKEN_SECRET_BBB";
    let identity = MockGraphServer::start_with_handler(move |_req| {
        MockResponse::ok_json(&json!({
            "token_type": "Bearer",
            "scope": "offline_access Files.ReadWrite",
            "expires_in": 3600,
            "access_token": access_secret,
            "refresh_token": refresh_secret
        }))
    })
    .await;
    let authority_origin = identity
        .base_url()
        .strip_suffix("/v1.0")
        .expect("identity base_url ends with /v1.0")
        .to_owned();

    env.seed_authenticated_account("home", &authority_origin, refresh_secret)
        .await;

    // 2. Start stateful mocked Graph server with a subfolder sync root `SyncFolder`.
    let graph = StatefulMockGraphServer::start().await;
    graph.seed_dir(&rel("SyncFolder"), 1_700_000_000_000);
    graph.seed_file(
        &rel("SyncFolder/from_cloud.txt"),
        b"cloud hello".to_vec(),
        1_700_000_100_000,
    );
    fs::write(env.local_dir.join("from_local.txt"), b"local hello").unwrap();
    fs::write(env.local_dir.join("empty.txt"), b"").unwrap();

    // 3. `sumsync job create` with `--right onedrive://home/SyncFolder`
    let left_uri = format!(
        "local:///{}",
        env.local_dir.to_string_lossy().replace('\\', "/")
    );
    let create_out = env
        .base_cmd(Some(graph.base_url()))
        .args([
            "job",
            "create",
            "Cloud-Docs",
            "--mode",
            "two-way",
            "--left",
            &left_uri,
            "--right",
            "onedrive://home/SyncFolder",
            "--versioning",
            "trash:30d",
            "--json",
        ])
        .output()
        .expect("run job create");
    assert!(
        create_out.status.success(),
        "job create failed: stderr={}",
        String::from_utf8_lossy(&create_out.stderr)
    );
    let create_stdout = String::from_utf8_lossy(&create_out.stdout);
    let create_json: Value = serde_json::from_str(&create_stdout).expect("job create json");
    assert_eq!(create_json["right_uri"], "onedrive://home/SyncFolder");
    assert!(!create_stdout.contains(refresh_secret));
    assert!(!create_stdout.contains(access_secret));

    // 4. `sumsync plan` (dry-run preview with `--keyfile`)
    let plan_out = env
        .base_cmd(Some(graph.base_url()))
        .args([
            "plan",
            "Cloud-Docs",
            "--keyfile",
            env.keyfile.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run plan");
    assert!(
        plan_out.status.success(),
        "plan failed: stderr={}",
        String::from_utf8_lossy(&plan_out.stderr)
    );
    let plan_stdout = String::from_utf8_lossy(&plan_out.stdout);
    let plan_json: Value = serde_json::from_str(&plan_stdout).expect("plan json");
    assert_eq!(plan_json["dry_run"], true);
    assert_eq!(plan_json["summary"]["copies"], 3);
    assert!(!plan_stdout.contains(access_secret));
    assert!(!plan_stdout.contains(refresh_secret));

    // Verify refresh-token exchange sent `offline_access` even though `accounts.json` only
    // persisted Microsoft Entra ID's echoed `["Files.ReadWrite"]` scope claim.
    let token_reqs = identity.recorded_requests();
    assert!(
        token_reqs.iter().any(|r| {
            let body = r.body_text();
            body.contains("grant_type=refresh_token")
                && body.contains("offline_access")
                && body.contains("Files.ReadWrite")
        }),
        "expected refresh_token request to include offline_access + Files.ReadWrite; got: {token_reqs:?}"
    );

    // 5. `sumsync sync --dry-run` (human-readable preview, mutates nothing!)
    let dry_out = env
        .base_cmd(Some(graph.base_url()))
        .args([
            "sync",
            "Cloud-Docs",
            "--dry-run",
            "--keyfile",
            env.keyfile.to_str().unwrap(),
        ])
        .output()
        .expect("run sync --dry-run");
    assert!(
        dry_out.status.success(),
        "sync --dry-run failed: stderr={}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let dry_stdout = String::from_utf8_lossy(&dry_out.stdout);
    assert!(dry_stdout.contains("Cloud-Docs"));
    assert!(graph.read_file(&rel("SyncFolder/from_local.txt")).is_none());
    assert!(!env.local_dir.join("from_cloud.txt").exists());

    // 6. `sumsync sync` (live sync!)
    let sync_out = env
        .base_cmd(Some(graph.base_url()))
        .args([
            "sync",
            "Cloud-Docs",
            "--keyfile",
            env.keyfile.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run sync");
    assert!(
        sync_out.status.success(),
        "sync failed: stderr={}",
        String::from_utf8_lossy(&sync_out.stderr)
    );
    let sync_stdout = String::from_utf8_lossy(&sync_out.stdout);
    let sync_json: Value = serde_json::from_str(&sync_stdout).expect("sync json");
    assert_eq!(sync_json["run"]["status"], "completed");
    assert_eq!(sync_json["actions_failed"], 0);
    assert!(!sync_stdout.contains(access_secret));
    assert!(!sync_stdout.contains(refresh_secret));

    // Verify both sides converged byte-for-byte.
    assert_eq!(
        graph
            .read_file(&rel("SyncFolder/from_local.txt"))
            .as_deref(),
        Some(&b"local hello"[..])
    );
    assert_eq!(
        graph.read_file(&rel("SyncFolder/empty.txt")).as_deref(),
        Some(&b""[..])
    );
    assert_eq!(
        fs::read(env.local_dir.join("from_cloud.txt")).unwrap(),
        b"cloud hello"
    );

    // 7. Immediate re-plan produces 0 actions (I1 via incremental `/delta`)!
    let replan_out = env
        .base_cmd(Some(graph.base_url()))
        .args([
            "plan",
            "Cloud-Docs",
            "--keyfile",
            env.keyfile.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run second plan");
    assert!(replan_out.status.success());
    let replan_json: Value = serde_json::from_slice(&replan_out.stdout).expect("second plan json");
    assert_eq!(replan_json["summary"]["actions"], 0);

    // 8. Create a conflict and resolve it via `sumsync conflicts resolve --choose right`!
    fs::write(
        env.local_dir.join("from_local.txt"),
        b"local divergent edit",
    )
    .unwrap();
    graph.seed_file(
        &rel("SyncFolder/from_local.txt"),
        b"cloud winner edit".to_vec(),
        1_700_000_900_000,
    );

    let sync_conflict = env
        .base_cmd(Some(graph.base_url()))
        .args([
            "sync",
            "Cloud-Docs",
            "--keyfile",
            env.keyfile.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run conflict sync");
    assert!(sync_conflict.status.success());
    let sync_conflict_json: Value =
        serde_json::from_slice(&sync_conflict.stdout).expect("conflict sync json");
    assert_eq!(
        sync_conflict_json["plan"]["conflicts"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let resolve_out = env
        .base_cmd(Some(graph.base_url()))
        .args([
            "conflicts",
            "resolve",
            "Cloud-Docs",
            "from_local.txt",
            "--choose",
            "right",
            "--keyfile",
            env.keyfile.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run conflicts resolve");
    assert!(
        resolve_out.status.success(),
        "conflicts resolve failed: stderr={}",
        String::from_utf8_lossy(&resolve_out.stderr)
    );
    assert_eq!(
        fs::read(env.local_dir.join("from_local.txt")).unwrap(),
        b"cloud winner edit"
    );
}

#[test]
fn cli_onedrive_rejects_invalid_uris_and_unauthenticated_accounts_cleanly() {
    let env = OneDriveCliTestEnv::new("errors");
    let left_uri = format!(
        "local:///{}",
        env.local_dir.to_string_lossy().replace('\\', "/")
    );

    // Invalid OneDrive folder root (`_vti_` forbidden) rejected at `job create`!
    let bad_root = env
        .base_cmd(None)
        .args([
            "job",
            "create",
            "Bad-Root",
            "--left",
            &left_uri,
            "--right",
            "onedrive://home/_vti_forbidden",
        ])
        .output()
        .expect("run bad root job create");
    assert!(!bad_root.status.success());

    // Valid URI for unauthenticated account creates job, then `plan` directs user to `sumsync auth login`.
    let ok_create = env
        .base_cmd(None)
        .args([
            "job",
            "create",
            "Unauth-Job",
            "--left",
            &left_uri,
            "--right",
            "onedrive://missing-acct/Docs",
        ])
        .output()
        .expect("run unauth job create");
    assert!(
        ok_create.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&ok_create.stderr)
    );

    let unauth_plan = env
        .base_cmd(None)
        .args([
            "plan",
            "Unauth-Job",
            "--keyfile",
            env.keyfile.to_str().unwrap(),
        ])
        .output()
        .expect("run unauth plan");
    assert!(!unauth_plan.status.success());
    let stderr = String::from_utf8_lossy(&unauth_plan.stderr);
    assert!(
        stderr.contains("sumsync auth login onedrive --name missing-acct"),
        "expected actionable auth login hint, got: {stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_onedrive_rejects_unsafe_non_loopback_http_graph_url_override() {
    let env = OneDriveCliTestEnv::new("unsafe_graph_url");
    env.seed_authenticated_account(
        "home",
        "http://127.0.0.1:19999",
        "REFRESH_SECRET_MUST_NOT_LEAK",
    )
    .await;

    let left_uri = format!(
        "local:///{}",
        env.local_dir.to_string_lossy().replace('\\', "/")
    );
    let created = env
        .base_cmd(None)
        .args([
            "job",
            "create",
            "Unsafe-Graph",
            "--left",
            &left_uri,
            "--right",
            "onedrive://home",
        ])
        .output()
        .expect("create job");
    assert!(created.status.success());

    for bad_url in [
        "http://evil.example.com/v1.0",
        "https://graph.microsoft.com/v1.0?leak=1",
        "https://user:pass@graph.microsoft.com/v1.0",
    ] {
        let out = env
            .base_cmd(Some(bad_url))
            .args([
                "plan",
                "Unsafe-Graph",
                "--keyfile",
                env.keyfile.to_str().unwrap(),
            ])
            .output()
            .expect("run plan with unsafe graph url");
        assert!(
            !out.status.success(),
            "expected plan to reject unsafe SUMSYNC_ONEDRIVE_GRAPH_URL='{bad_url}'"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("REFRESH_SECRET_MUST_NOT_LEAK"),
            "refresh token leaked in stderr"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn cli_onedrive_plan_and_sync_honor_request_timeout_override() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let env = OneDriveCliTestEnv::new("request_timeout_override");

    // Local OAuth token authority that responds immediately with a valid bearer token.
    let auth_server = MockGraphServer::start_with_handler(|_req| {
        MockResponse::json(
            reqwest::StatusCode::OK,
            &json!({
                "access_token": "TEST_ACCESS_TOKEN_REQ_TIMEOUT",
                "refresh_token": "TEST_REFRESH_TOKEN_REQ_TIMEOUT",
                "expires_in": 3600,
                "token_type": "Bearer"
            }),
        )
    })
    .await;
    let authority_origin = auth_server.base_url().trim_end_matches("/v1.0").to_owned();
    env.seed_authenticated_account("home", &authority_origin, "TEST_REFRESH_TOKEN_REQ_TIMEOUT")
        .await;

    // Local Graph server: on the first request per CLI run it stalls 4s (well over `--request-timeout 1`,
    // well below the 60s default) so attempt 0 times out and retries; on the second request it
    // responds immediately with non-retryable HTTP 403 so the CLI exits promptly while proving
    // attempt 0 timed out under `--request-timeout 1`.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stalling Graph listener");
    let graph_addr = listener.local_addr().expect("graph local_addr");
    let graph_url = format!("http://{graph_addr}/v1.0");
    let req_counter = Arc::new(AtomicUsize::new(0));
    let counter_bg = Arc::clone(&req_counter);
    let server_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let n = counter_bg.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                if n % 2 == 0 {
                    // Stall longer than 1s `--request-timeout` so attempt 0 MUST time out.
                    tokio::time::sleep(Duration::from_secs(4)).await;
                }
                let body = r#"{"error":{"code":"accessDenied","message":"stop after retry"}}"#;
                let resp = format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let left_uri = format!(
        "local:///{}",
        env.local_dir.to_string_lossy().replace('\\', "/")
    );
    let created = env
        .base_cmd(None)
        .args([
            "job",
            "create",
            "Slow-OneDrive",
            "--left",
            &left_uri,
            "--right",
            "onedrive://home",
        ])
        .output()
        .expect("create job");
    assert!(created.status.success());

    // 1. `plan --request-timeout 1` wires into OneDrive `GraphClientConfig.request_timeout`.
    let started = Instant::now();
    let plan_out = env
        .base_cmd(Some(&graph_url))
        .args([
            "plan",
            "Slow-OneDrive",
            "--request-timeout",
            "1",
            "--keyfile",
            env.keyfile.to_str().unwrap(),
        ])
        .output()
        .expect("run plan --request-timeout 1");
    let plan_elapsed = started.elapsed();
    assert!(!plan_out.status.success());
    assert_eq!(
        req_counter.load(Ordering::SeqCst),
        2,
        "plan --request-timeout 1 must time out attempt 0 and retry once before 403 (took {plan_elapsed:?})"
    );
    assert!(
        plan_elapsed < Duration::from_secs(10),
        "plan --request-timeout 1 took too long: {plan_elapsed:?}"
    );

    // 2. `sync --non-interactive --request-timeout 1` wires into OneDrive `GraphClientConfig.request_timeout`.
    let started = Instant::now();
    let sync_out = env
        .base_cmd(Some(&graph_url))
        .args([
            "sync",
            "Slow-OneDrive",
            "--non-interactive",
            "--request-timeout",
            "1",
            "--keyfile",
            env.keyfile.to_str().unwrap(),
        ])
        .output()
        .expect("run sync --request-timeout 1");
    let sync_elapsed = started.elapsed();
    assert!(!sync_out.status.success());
    assert_eq!(
        req_counter.load(Ordering::SeqCst),
        4,
        "sync --request-timeout 1 must time out attempt 0 and retry once before 403 (took {sync_elapsed:?})"
    );
    assert!(
        sync_elapsed < Duration::from_secs(10),
        "sync --request-timeout 1 took too long: {sync_elapsed:?}"
    );

    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn cli_onedrive_plan_and_sync_honor_max_retries_override() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let env = OneDriveCliTestEnv::new("max_retries_override");

    // Local OAuth token authority responding immediately with a valid bearer token.
    let auth_server = MockGraphServer::start_with_handler(|_req| {
        MockResponse::json(
            reqwest::StatusCode::OK,
            &json!({
                "access_token": "TEST_ACCESS_TOKEN_MAX_RETRIES",
                "refresh_token": "TEST_REFRESH_TOKEN_MAX_RETRIES",
                "expires_in": 3600,
                "token_type": "Bearer"
            }),
        )
    })
    .await;
    let authority_origin = auth_server.base_url().trim_end_matches("/v1.0").to_owned();
    env.seed_authenticated_account("home", &authority_origin, "TEST_REFRESH_TOKEN_MAX_RETRIES")
        .await;

    // Local Graph server returning configurable status (`503` with `Retry-After: 0` or `403`)
    // while counting every incoming request.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind Graph status listener");
    let graph_addr = listener.local_addr().expect("graph local_addr");
    let graph_url = format!("http://{graph_addr}/v1.0");
    let req_counter = Arc::new(AtomicUsize::new(0));
    let status_code = Arc::new(AtomicU16::new(503));
    let counter_bg = Arc::clone(&req_counter);
    let status_bg = Arc::clone(&status_code);
    let server_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let counter_conn = Arc::clone(&counter_bg);
            let status_conn = Arc::clone(&status_bg);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                if let Ok(n) = stream.read(&mut buf).await
                    && n > 0
                {
                    counter_conn.fetch_add(1, Ordering::SeqCst);
                    let code = status_conn.load(Ordering::SeqCst);
                    let (reason, body) = if code == 403 {
                        (
                            "Forbidden",
                            r#"{"error":{"code":"accessDenied","message":"forbidden"}}"#,
                        )
                    } else {
                        (
                            "Service Unavailable",
                            r#"{"error":{"code":"serviceNotAvailable","message":"transient"}}"#,
                        )
                    };
                    let resp = format!(
                        "HTTP/1.1 {code} {reason}\r\nRetry-After: 0\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    });

    let left_uri = format!(
        "local:///{}",
        env.local_dir.to_string_lossy().replace('\\', "/")
    );
    let created = env
        .base_cmd(None)
        .args([
            "job",
            "create",
            "Retry-OneDrive",
            "--left",
            &left_uri,
            "--right",
            "onedrive://home",
        ])
        .output()
        .expect("create job");
    assert!(created.status.success());

    // 1. `plan --max-retries 0` executes strictly 1 Graph attempt on HTTP 503.
    req_counter.store(0, Ordering::SeqCst);
    let plan_zero = env
        .base_cmd(Some(&graph_url))
        .args([
            "plan",
            "Retry-OneDrive",
            "--max-retries",
            "0",
            "--keyfile",
            env.keyfile.to_str().unwrap(),
        ])
        .output()
        .expect("run plan --max-retries 0");
    assert!(!plan_zero.status.success());
    assert_eq!(
        req_counter.load(Ordering::SeqCst),
        1,
        "OneDrive plan --max-retries 0 must execute strictly 1 attempt on 503"
    );

    // 2. `plan --max-retries 2` executes strictly 3 Graph attempts (1 initial + 2 retries).
    req_counter.store(0, Ordering::SeqCst);
    let plan_two = env
        .base_cmd(Some(&graph_url))
        .args([
            "plan",
            "Retry-OneDrive",
            "--max-retries",
            "2",
            "--keyfile",
            env.keyfile.to_str().unwrap(),
        ])
        .output()
        .expect("run plan --max-retries 2");
    assert!(!plan_two.status.success());
    assert_eq!(
        req_counter.load(Ordering::SeqCst),
        3,
        "OneDrive plan --max-retries 2 must execute 3 attempts on 503"
    );

    // 3. `sync --non-interactive --max-retries 0` executes strictly 1 Graph attempt on HTTP 503.
    req_counter.store(0, Ordering::SeqCst);
    let sync_zero = env
        .base_cmd(Some(&graph_url))
        .args([
            "sync",
            "Retry-OneDrive",
            "--non-interactive",
            "--max-retries",
            "0",
            "--keyfile",
            env.keyfile.to_str().unwrap(),
        ])
        .output()
        .expect("run sync --max-retries 0");
    assert!(!sync_zero.status.success());
    assert_eq!(
        req_counter.load(Ordering::SeqCst),
        1,
        "OneDrive sync --max-retries 0 must execute strictly 1 attempt on 503"
    );

    // 4. `sync --non-interactive --max-retries 2` executes strictly 3 Graph attempts on HTTP 503.
    req_counter.store(0, Ordering::SeqCst);
    let sync_two = env
        .base_cmd(Some(&graph_url))
        .args([
            "sync",
            "Retry-OneDrive",
            "--non-interactive",
            "--max-retries",
            "2",
            "--keyfile",
            env.keyfile.to_str().unwrap(),
        ])
        .output()
        .expect("run sync --max-retries 2");
    assert!(!sync_two.status.success());
    assert_eq!(
        req_counter.load(Ordering::SeqCst),
        3,
        "OneDrive sync --max-retries 2 must execute 3 attempts on 503"
    );

    // 5. Non-retryable HTTP 403 executes strictly 1 attempt even with `--max-retries 5`.
    status_code.store(403, Ordering::SeqCst);
    req_counter.store(0, Ordering::SeqCst);
    let plan_403 = env
        .base_cmd(Some(&graph_url))
        .args([
            "plan",
            "Retry-OneDrive",
            "--max-retries",
            "5",
            "--keyfile",
            env.keyfile.to_str().unwrap(),
        ])
        .output()
        .expect("run plan --max-retries 5 on 403");
    assert!(!plan_403.status.success());
    assert_eq!(
        req_counter.load(Ordering::SeqCst),
        1,
        "OneDrive HTTP 403 must NEVER be retried regardless of --max-retries"
    );

    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn cli_onedrive_versions_list_and_restore_e2e() {
    let env = OneDriveCliTestEnv::new("versions_e2e");

    let identity = MockGraphServer::start_with_handler(move |_req| {
        MockResponse::ok_json(&json!({
            "token_type": "Bearer",
            "scope": "offline_access Files.ReadWrite",
            "expires_in": 3600,
            "access_token": "CLI_OD_VERSIONS_ACCESS_TOKEN",
            "refresh_token": "CLI_OD_VERSIONS_REFRESH_TOKEN"
        }))
    })
    .await;
    let authority_origin = identity
        .base_url()
        .strip_suffix("/v1.0")
        .expect("identity base_url ends with /v1.0")
        .to_owned();
    let graph = StatefulMockGraphServer::start().await;
    graph.seed_dir(&rel("SyncRoot"), 1_765_000_000_000);

    env.seed_authenticated_account("home", &authority_origin, "CLI_OD_VERSIONS_REFRESH_TOKEN")
        .await;

    let left_uri = format!(
        "local:///{}",
        env.local_dir.to_string_lossy().replace('\\', "/")
    );
    let create = env
        .base_cmd(Some(graph.base_url()))
        .args([
            "job",
            "create",
            "Cloud-Versions",
            "--mode",
            "two-way",
            "--left",
            &left_uri,
            "--right",
            "onedrive://home/SyncRoot",
            "--versioning",
            "trash:30d",
            "--json",
        ])
        .output()
        .expect("job create");
    assert!(
        create.status.success(),
        "job create failed: {}",
        String::from_utf8_lossy(&create.stderr)
    );

    // Run 1: sync initial file `docs/note.txt` (v1) to OneDrive.
    fs::create_dir_all(env.local_dir.join("docs")).unwrap();
    fs::write(env.local_dir.join("docs/note.txt"), b"v1-initial-body").unwrap();
    let sync1 = env
        .base_cmd(Some(graph.base_url()))
        .args([
            "sync",
            "Cloud-Versions",
            "--non-interactive",
            "--vault",
            env.vault.to_str().unwrap(),
            "--keyfile",
            env.keyfile.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("sync 1");
    assert!(
        sync1.status.success(),
        "sync 1 failed: {}",
        String::from_utf8_lossy(&sync1.stderr)
    );

    // Run 2: overwrite locally (v2) and sync -> OneDrive preserves v1 in `.sumsync-versions`.
    fs::write(env.local_dir.join("docs/note.txt"), b"v2-newer-body").unwrap();
    let sync2 = env
        .base_cmd(Some(graph.base_url()))
        .args([
            "sync",
            "Cloud-Versions",
            "--non-interactive",
            "--vault",
            env.vault.to_str().unwrap(),
            "--keyfile",
            env.keyfile.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("sync 2");
    assert!(
        sync2.status.success(),
        "sync 2 failed: {}",
        String::from_utf8_lossy(&sync2.stderr)
    );

    // 1. `sumsync versions list` across both sides (and `--side right`) lists the OneDrive snapshot.
    let list_both = env
        .base_cmd(Some(graph.base_url()))
        .args([
            "versions",
            "list",
            "Cloud-Versions",
            "--vault",
            env.vault.to_str().unwrap(),
            "--keyfile",
            env.keyfile.to_str().unwrap(),
            "--request-timeout",
            "30",
            "--max-retries",
            "2",
            "--json",
        ])
        .output()
        .expect("versions list both");
    assert!(
        list_both.status.success(),
        "versions list both failed: {}",
        String::from_utf8_lossy(&list_both.stderr)
    );
    let list_json: Value = serde_json::from_slice(&list_both.stdout).expect("list json");
    let snaps = list_json["snapshots"].as_array().expect("snapshots array");
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0]["side"], "right");
    assert_eq!(snaps[0]["rel_path"], "docs/note.txt");
    assert_eq!(snaps[0]["size"], b"v1-initial-body".len() as u64);

    // 2. Pure local `--side left` succeeds cleanly without `--vault`/`--keyfile` (keyring-free!).
    let list_left = env
        .base_cmd(None)
        .args([
            "versions",
            "list",
            "Cloud-Versions",
            "--side",
            "left",
            "--json",
        ])
        .output()
        .expect("versions list left");
    assert!(
        list_left.status.success(),
        "versions list --side left failed: {}",
        String::from_utf8_lossy(&list_left.stderr)
    );
    let left_json: Value = serde_json::from_slice(&list_left.stdout).expect("left json");
    assert_eq!(left_json["snapshots"].as_array().unwrap().len(), 0);

    // 3. `versions restore` without `--overwrite` fails closed (DestinationExists).
    let restore_no_ow = env
        .base_cmd(Some(graph.base_url()))
        .args([
            "versions",
            "restore",
            "Cloud-Versions",
            "docs/note.txt",
            "--side",
            "right",
            "--vault",
            env.vault.to_str().unwrap(),
            "--keyfile",
            env.keyfile.to_str().unwrap(),
        ])
        .output()
        .expect("restore without overwrite");
    assert!(!restore_no_ow.status.success());

    // 4. `versions restore --to` restores onto OneDrive at alternate path.
    let restore_to = env
        .base_cmd(Some(graph.base_url()))
        .args([
            "versions",
            "restore",
            "Cloud-Versions",
            "docs/note.txt",
            "--side",
            "right",
            "--to",
            "recovered/note-v1.txt",
            "--vault",
            env.vault.to_str().unwrap(),
            "--keyfile",
            env.keyfile.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("restore --to");
    assert!(
        restore_to.status.success(),
        "restore --to failed: {}",
        String::from_utf8_lossy(&restore_to.stderr)
    );
    let to_json: Value = serde_json::from_slice(&restore_to.stdout).expect("to json");
    assert_eq!(to_json["side"], "right");
    assert_eq!(to_json["restored_to"], "recovered/note-v1.txt");
    assert_eq!(to_json["original_snapshot_intact"], true);
    assert_eq!(
        graph
            .read_file(&rel("SyncRoot/recovered/note-v1.txt"))
            .as_deref(),
        Some(b"v1-initial-body".as_slice())
    );

    // 5. `versions restore --overwrite` atomically restores v1 over v2 on OneDrive while preserving v2.
    let restore_ow = env
        .base_cmd(Some(graph.base_url()))
        .args([
            "versions",
            "restore",
            "Cloud-Versions",
            "docs/note.txt",
            "--side",
            "right",
            "--overwrite",
            "--vault",
            env.vault.to_str().unwrap(),
            "--keyfile",
            env.keyfile.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("restore --overwrite");
    assert!(
        restore_ow.status.success(),
        "restore --overwrite failed: {}",
        String::from_utf8_lossy(&restore_ow.stderr)
    );
    let ow_json: Value = serde_json::from_slice(&restore_ow.stdout).expect("ow json");
    assert_eq!(ow_json["overwritten"], true);
    assert_eq!(ow_json["original_snapshot_intact"], true);
    let preserved = ow_json["preserved_existing_path"]
        .as_str()
        .expect("preserved path");
    assert!(preserved.starts_with(".sumsync-versions/"));
    assert_eq!(
        graph.read_file(&rel("SyncRoot/docs/note.txt")).as_deref(),
        Some(b"v1-initial-body".as_slice())
    );
    assert_eq!(
        graph
            .read_file(&rel(&format!("SyncRoot/{preserved}")))
            .as_deref(),
        Some(b"v2-newer-body".as_slice())
    );
}
