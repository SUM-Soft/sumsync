//! End-to-end subprocess integration tests for `sumsync auth login onedrive`,
//! `sumsync auth logout onedrive`, and `sumsync auth status` (`apps/sumsync-cli`).

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use reqwest::StatusCode;
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use sumsync_onedrive::mock::{MockGraphServer, MockResponse};
use sumsync_onedrive::refresh_token_secret_key;
use sumsync_runner::{DaemonUnlockSource, EncryptedFileSecretStore};
use sumsync_state::permissions::{create_new_owner_only_file_handle, ensure_owner_only_dir};
use uuid::Uuid;

struct AuthCliTestEnv {
    root: PathBuf,
    state_dir: PathBuf,
    state_db: PathBuf,
    keyfile: PathBuf,
    vault: PathBuf,
}

impl AuthCliTestEnv {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("sumsync-auth-cli-{name}-{}", Uuid::new_v4()));
        let state_dir = root.join("state");
        ensure_owner_only_dir(&state_dir).expect("create owner-only state dir");
        let state_db = state_dir.join("state.db");
        let vault = state_dir.join("vault.ssv");
        let keyfile = state_dir.join("vault.key");

        let mut f = create_new_owner_only_file_handle(&keyfile).expect("create owner-only keyfile");
        f.write_all(b"0123456789abcdef0123456789abcdef0123456789abcdef")
            .expect("write keyfile");
        f.flush().expect("flush keyfile");

        Self {
            root,
            state_dir,
            state_db,
            keyfile,
            vault,
        }
    }

    fn base_cmd(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sumsync"));
        cmd.arg("--state-db")
            .arg(&self.state_db)
            .env_remove("CREDENTIALS_DIRECTORY")
            .env_remove("SUMSYNC_KEYFILE")
            .env_remove("SUMSYNC_VAULT_PATH")
            .env_remove("SUMSYNC_ONEDRIVE_CLIENT_ID")
            .env_remove("SUMSYNC_ONEDRIVE_TENANT")
            .env_remove("SUMSYNC_ONEDRIVE_AUTHORITY_URL")
            .env_remove("SUMSYNC_AUTH_NO_BROWSER");
        cmd
    }
}

impl Drop for AuthCliTestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn mock_origin(server: &MockGraphServer) -> String {
    server
        .base_url()
        .strip_suffix("/v1.0")
        .expect("base_url ends with /v1.0")
        .to_owned()
}

fn parse_query_map(url: &str) -> BTreeMap<String, String> {
    let query = url.split_once('?').map_or("", |(_, q)| q);
    let mut map = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                if let Ok(b) = u8::from_str_radix(hex, 16) {
                    out.push(b);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cli_auth_login_onedrive_pkce_status_and_logout_end_to_end() {
    let env = AuthCliTestEnv::new("pkce");
    let identity = MockGraphServer::start().await;
    let origin = mock_origin(&identity);

    let access_secret = "CLI_PKCE_ACCESS_TOKEN_SECRET_12345";
    let refresh_secret = "CLI_PKCE_REFRESH_TOKEN_SECRET_67890";
    let auth_code = "CLI_PKCE_AUTH_CODE_SECRET_99999";

    identity.enqueue(MockResponse::ok_json(&json!({
        "token_type": "Bearer",
        "scope": "offline_access Files.ReadWrite",
        "expires_in": 3600,
        "access_token": access_secret,
        "refresh_token": refresh_secret
    })));

    let mut child = env
        .base_cmd()
        .args([
            "auth",
            "login",
            "onedrive",
            "--name",
            "home",
            "--no-browser",
            "--timeout-secs",
            "15",
            "--authority-url",
            &origin,
            "--keyfile",
            env.keyfile.to_str().unwrap(),
            "--json",
        ])
        // Simulate desktop session deterministically across Linux/macOS/Windows CI.
        .env("DISPLAY", ":0")
        .env_remove("SSH_CONNECTION")
        .env_remove("SSH_CLIENT")
        .env_remove("SSH_TTY")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sumsync auth login");

    let stderr_pipe = child.stderr.take().expect("stderr pipe");
    let (auth_url_tx, auth_url_rx) = tokio::sync::oneshot::channel::<String>();

    let stderr_reader = tokio::task::spawn_blocking(move || {
        let mut reader = BufReader::new(stderr_pipe);
        let mut captured = String::new();
        let mut line = String::new();
        let mut tx = Some(auth_url_tx);
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            let trimmed = line.trim();
            if trimmed.starts_with("http://127.0.0.1:")
                && trimmed.contains("/oauth2/v2.0/authorize?")
            {
                if let Some(sender) = tx.take() {
                    let _ = sender.send(trimmed.to_owned());
                }
            }
            captured.push_str(&line);
            line.clear();
        }
        captured
    });

    let auth_url = tokio::time::timeout(std::time::Duration::from_secs(10), auth_url_rx)
        .await
        .expect("timed out waiting for printed PKCE authorize URL")
        .expect("authorize URL channel closed");
    let params = parse_query_map(&auth_url);
    let redirect_uri = params.get("redirect_uri").expect("redirect_uri param");
    let state = params.get("state").expect("state param");

    // Complete browser redirect callback to the CLI's ephemeral loopback listener.
    let cb_url = format!("{redirect_uri}?code={auth_code}&state={state}");
    let cb_resp = reqwest::get(&cb_url)
        .await
        .expect("send loopback PKCE callback");
    assert_eq!(cb_resp.status(), StatusCode::OK);

    let output = tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .expect("join wait_with_output")
        .expect("wait_with_output");
    let stderr_text = stderr_reader.await.expect("join stderr reader");
    let stdout_text = String::from_utf8_lossy(&output.stdout).into_owned();

    assert!(
        output.status.success(),
        "PKCE login failed:\nstdout:\n{stdout_text}\nstderr:\n{stderr_text}"
    );

    let login_json: Value = serde_json::from_str(&stdout_text).expect("valid login JSON");
    assert_eq!(login_json["provider"], "onedrive");
    assert_eq!(login_json["account_name"], "home");
    assert_eq!(login_json["flow"], "pkce");
    assert_eq!(login_json["tenant"], "consumers");
    assert_eq!(login_json["secret_backend"], "encrypted-vault");
    assert_eq!(login_json["authenticated"], true);
    assert_eq!(
        login_json["scopes"],
        json!(["offline_access", "Files.ReadWrite"])
    );

    // Zero secret leakage in stdout, stderr, or plaintext accounts.json!
    let accounts_raw =
        fs::read_to_string(env.state_dir.join("accounts.json")).expect("read accounts.json");
    for secret in [access_secret, refresh_secret, auth_code] {
        assert!(!stdout_text.contains(secret), "stdout leaked {secret}");
        assert!(!stderr_text.contains(secret), "stderr leaked {secret}");
        assert!(
            !accounts_raw.contains(secret),
            "accounts.json leaked {secret}"
        );
    }

    // Refresh token MUST be stored inside the encrypted vault under the namespaced key.
    let vault =
        EncryptedFileSecretStore::open(&env.vault, &DaemonUnlockSource::keyfile(&env.keyfile))
            .expect("open encrypted vault");
    let key = refresh_token_secret_key("home").unwrap();
    let stored = vault
        .get_secret_sync(&key)
        .expect("read secret")
        .expect("refresh token must exist in vault");
    assert_eq!(stored.expose_secret(), refresh_secret);

    // `sumsync auth status --json` reports the account as authenticated without leaking secrets.
    let status_out = env
        .base_cmd()
        .args([
            "auth",
            "status",
            "--keyfile",
            env.keyfile.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run auth status");
    assert!(status_out.status.success());
    let status_stdout = String::from_utf8_lossy(&status_out.stdout);
    assert!(!status_stdout.contains(refresh_secret));
    assert!(!status_stdout.contains(access_secret));
    let status_json: Value = serde_json::from_str(&status_stdout).expect("status JSON");
    assert_eq!(status_json["secret_backend"], "encrypted-vault");
    assert_eq!(status_json["accounts"].as_array().unwrap().len(), 1);
    assert_eq!(status_json["accounts"][0]["name"], "home");
    assert_eq!(status_json["accounts"][0]["authenticated"], true);
    assert_eq!(status_json["accounts"][0]["token_status"], "authenticated");

    // `sumsync auth logout onedrive --name home --json` removes both vault token and metadata.
    let logout_out = env
        .base_cmd()
        .args([
            "auth",
            "logout",
            "onedrive",
            "--name",
            "home",
            "--keyfile",
            env.keyfile.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run auth logout");
    assert!(logout_out.status.success());
    let logout_json: Value = serde_json::from_slice(&logout_out.stdout).expect("logout JSON");
    assert_eq!(logout_json["token_removed"], true);
    assert_eq!(logout_json["metadata_removed"], true);

    // Vault token is gone and `auth status` now reports 0 accounts.
    let vault_after =
        EncryptedFileSecretStore::open(&env.vault, &DaemonUnlockSource::keyfile(&env.keyfile))
            .expect("reopen vault");
    assert!(vault_after.get_secret_sync(&key).unwrap().is_none());

    let status_after = env
        .base_cmd()
        .args([
            "auth",
            "status",
            "--keyfile",
            env.keyfile.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run auth status after logout");
    assert!(status_after.status.success());
    let status_after_json: Value = serde_json::from_slice(&status_after.stdout).unwrap();
    assert_eq!(status_after_json["accounts"].as_array().unwrap().len(), 0);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cli_auth_login_onedrive_device_code_explicit_and_headless_auto_select() {
    let env = AuthCliTestEnv::new("device-code");
    let identity = MockGraphServer::start().await;
    let origin = mock_origin(&identity);

    let dc_secret = "CLI_DEVICE_CODE_SECRET_55555";
    let access_secret = "CLI_DC_ACCESS_SECRET_11111";
    let refresh_secret = "CLI_DC_REFRESH_SECRET_22222";

    // 1. Explicit `--device-code` with custom `--tenant` and `--client-id`.
    identity.enqueue(MockResponse::ok_json(&json!({
        "device_code": dc_secret,
        "user_code": "HEAD-9876",
        "verification_uri": "https://microsoft.com/devicelogin",
        "expires_in": 300,
        "interval": 1,
        "message": "Open https://microsoft.com/devicelogin and enter HEAD-9876"
    })));
    identity.enqueue(MockResponse::json(
        StatusCode::BAD_REQUEST,
        &json!({ "error": "authorization_pending" }),
    ));
    identity.enqueue(MockResponse::ok_json(&json!({
        "token_type": "Bearer",
        "scope": "offline_access Files.ReadWrite",
        "expires_in": 3600,
        "access_token": access_secret,
        "refresh_token": refresh_secret
    })));

    let keyfile_arg = env.keyfile.to_str().unwrap().to_owned();
    let mut cmd = env.base_cmd();
    cmd.args([
        "auth",
        "login",
        "onedrive",
        "--name",
        "work",
        "--tenant",
        "contoso.onmicrosoft.com",
        "--client-id",
        "byo-entra-client-id",
        "--device-code",
        "--authority-url",
        &origin,
        "--keyfile",
        &keyfile_arg,
        "--json",
    ]);

    let out = tokio::task::spawn_blocking(move || cmd.output())
        .await
        .unwrap()
        .expect("run device-code login");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "device-code login failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stderr.contains("HEAD-9876"));
    assert!(stderr.contains("https://microsoft.com/devicelogin"));
    for secret in [dc_secret, access_secret, refresh_secret] {
        assert!(!stdout.contains(secret));
        assert!(!stderr.contains(secret));
    }

    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["flow"], "device_code");
    assert_eq!(report["account_name"], "work");
    assert_eq!(report["tenant"], "contoso.onmicrosoft.com");
    assert_eq!(report["client_id"], "byo-entra-client-id");
    assert_eq!(report["authenticated"], true);

    // 2. Headless auto-selection via SSH_CONNECTION (without `--device-code`).
    identity.enqueue(MockResponse::ok_json(&json!({
        "device_code": "AUTO_HEADLESS_DC_SECRET",
        "user_code": "AUTO-4321",
        "verification_uri": "https://microsoft.com/devicelogin",
        "expires_in": 300,
        "interval": 1
    })));
    identity.enqueue(MockResponse::ok_json(&json!({
        "token_type": "Bearer",
        "scope": "offline_access Files.ReadWrite",
        "expires_in": 3600,
        "access_token": "AUTO_HEADLESS_ACCESS",
        "refresh_token": "AUTO_HEADLESS_REFRESH"
    })));

    let mut ssh_cmd = env.base_cmd();
    ssh_cmd
        .args([
            "auth",
            "login",
            "onedrive",
            "--name",
            "server",
            "--authority-url",
            &origin,
            "--keyfile",
            &keyfile_arg,
            "--json",
        ])
        .env("SSH_CONNECTION", "10.0.0.1 51234 10.0.0.2 22")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY");

    let ssh_out = tokio::task::spawn_blocking(move || ssh_cmd.output())
        .await
        .unwrap()
        .expect("run headless auto-select login");
    let ssh_stdout = String::from_utf8_lossy(&ssh_out.stdout);
    let ssh_stderr = String::from_utf8_lossy(&ssh_out.stderr);
    assert!(
        ssh_out.status.success(),
        "headless auto-select login failed:\nstdout:\n{ssh_stdout}\nstderr:\n{ssh_stderr}"
    );
    assert!(ssh_stderr.contains("Headless environment detected"));
    assert!(ssh_stderr.contains("AUTO-4321"));
    let ssh_report: Value = serde_json::from_str(&ssh_stdout).unwrap();
    assert_eq!(ssh_report["flow"], "device_code");
    assert_eq!(ssh_report["account_name"], "server");
}

#[tokio::test]
async fn cli_auth_login_surfaces_actionable_aadsts65001_and_aadsts50105_diagnostics() {
    let env = AuthCliTestEnv::new("diag");
    let identity = MockGraphServer::start().await;
    let origin = mock_origin(&identity);
    let keyfile_arg = env.keyfile.to_str().unwrap().to_owned();

    // 1. AADSTS65001 / consent_required
    identity.enqueue(MockResponse::ok_json(&json!({
        "device_code": "DC_CONSENT",
        "user_code": "CONS-6500",
        "verification_uri": "https://microsoft.com/devicelogin",
        "expires_in": 300,
        "interval": 1
    })));
    identity.enqueue(MockResponse::json(
        StatusCode::BAD_REQUEST,
        &json!({
            "error": "invalid_grant",
            "error_description": "AADSTS65001: Admin consent required.",
            "error_codes": [65001],
            "suberror": "consent_required"
        }),
    ));

    let mut cmd1 = env.base_cmd();
    cmd1.args([
        "auth",
        "login",
        "onedrive",
        "--name",
        "corp",
        "--tenant",
        "common",
        "--device-code",
        "--authority-url",
        &origin,
        "--keyfile",
        &keyfile_arg,
    ]);
    let out1 = tokio::task::spawn_blocking(move || cmd1.output())
        .await
        .unwrap()
        .unwrap();
    assert!(!out1.status.success());
    let err1 = String::from_utf8_lossy(&out1.stderr);
    assert!(err1.contains("AADSTS65001"), "stderr: {err1}");
    assert!(err1.contains("--client-id"), "stderr: {err1}");
    assert!(err1.contains("--tenant"), "stderr: {err1}");

    // 2. AADSTS50105 (user not assigned)
    identity.enqueue(MockResponse::ok_json(&json!({
        "device_code": "DC_ASSIGN",
        "user_code": "ASGN-5010",
        "verification_uri": "https://microsoft.com/devicelogin",
        "expires_in": 300,
        "interval": 1
    })));
    identity.enqueue(MockResponse::json(
        StatusCode::BAD_REQUEST,
        &json!({
            "error": "invalid_grant",
            "error_description": "AADSTS50105: User not assigned to enterprise application.",
            "error_codes": [50105]
        }),
    ));

    let mut cmd2 = env.base_cmd();
    cmd2.args([
        "auth",
        "login",
        "onedrive",
        "--name",
        "corp",
        "--tenant",
        "common",
        "--device-code",
        "--authority-url",
        &origin,
        "--keyfile",
        &keyfile_arg,
    ]);
    let out2 = tokio::task::spawn_blocking(move || cmd2.output())
        .await
        .unwrap()
        .unwrap();
    assert!(!out2.status.success());
    let err2 = String::from_utf8_lossy(&out2.stderr);
    assert!(err2.contains("AADSTS50105"), "stderr: {err2}");
    assert!(err2.contains("assign"), "stderr: {err2}");
}
