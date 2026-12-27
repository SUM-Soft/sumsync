//! End-to-end subprocess integration tests for `sumsync remote add/list/show/test/remove`
//! and `sumsync job create` remote-profile validation (`apps/sumsync-cli`, v0.4 Step 8a).
//!
//! Verifies the full profile lifecycle with ZERO secrets in `remotes.json`, SQLite job rows,
//! stdout, stderr, or logs, owner-only `remotes.json` persistence, `SecretStore` roundtrips,
//! the `--force` job-reference guard, and `accounts.json` backward compatibility.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use secrecy::ExposeSecret;
use serde_json::Value;
use sumsync_remote::mock::TestSftpServer;
use sumsync_runner::{DaemonUnlockSource, EncryptedFileSecretStore};
use sumsync_state::permissions::{create_new_owner_only_file_handle, ensure_owner_only_dir};
use sumsync_storage::SecretStore;
use uuid::Uuid;

const SMB_PASSWORD: &str = "S3cr3t-NAS-Passw0rd!";
const S3_SECRET: &str = "wJalrXUtnFEMI-K7MDENG-bPxRfiCY";

struct RemoteCliTestEnv {
    root: PathBuf,
    state_dir: PathBuf,
    state_db: PathBuf,
    keyfile: PathBuf,
    vault: PathBuf,
    right: PathBuf,
}

impl RemoteCliTestEnv {
    fn new(name: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("sumsync-remote-cli-{name}-{}", Uuid::new_v4()));
        let state_dir = root.join("state");
        ensure_owner_only_dir(&state_dir).expect("create owner-only state dir");
        let state_db = state_dir.join("state.db");
        let vault = state_dir.join("vault.ssv");
        let keyfile = state_dir.join("vault.key");

        let mut f = create_new_owner_only_file_handle(&keyfile).expect("create owner-only keyfile");
        f.write_all(b"0123456789abcdef0123456789abcdef0123456789abcdef")
            .expect("write keyfile");
        f.flush().expect("flush keyfile");
        drop(f);

        let right = root.join("right");
        fs::create_dir_all(&right).expect("create right dir");

        Self {
            root,
            state_dir,
            state_db,
            keyfile,
            vault,
            right,
        }
    }

    fn base_cmd(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sumsync"));
        cmd.arg("--state-db")
            .arg(&self.state_db)
            .env_remove("CREDENTIALS_DIRECTORY")
            .env_remove("SUMSYNC_KEYFILE")
            .env_remove("SUMSYNC_VAULT_PATH");
        cmd
    }

    /// Runs a command that does not accept vault flags (`job`, `remote list`, `remote show`).
    fn run(&self, args: &[&str]) -> Output {
        self.base_cmd()
            .args(args)
            .stdin(Stdio::null())
            .output()
            .expect("failed to spawn sumsync binary")
    }

    /// Runs a `remote add/test/remove` invocation with the owner-only vault `--keyfile`.
    fn run_secret(&self, args: &[&str]) -> Output {
        self.base_cmd()
            .args(args)
            .arg("--keyfile")
            .arg(&self.keyfile)
            .stdin(Stdio::null())
            .output()
            .expect("failed to spawn sumsync binary")
    }

    fn run_with_stdin(&self, args: &[&str], stdin_data: &str) -> Output {
        let mut child = self
            .base_cmd()
            .args(args)
            .arg("--keyfile")
            .arg(&self.keyfile)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to spawn sumsync binary");
        {
            let mut stdin = child.stdin.take().expect("piped stdin");
            stdin
                .write_all(stdin_data.as_bytes())
                .expect("write piped stdin");
        }
        child.wait_with_output().expect("wait for sumsync binary")
    }

    fn right_uri(&self) -> String {
        let p = self.right.to_string_lossy().replace('\\', "/");
        if p.starts_with('/') {
            format!("local://{p}")
        } else {
            format!("local:///{p}")
        }
    }

    fn remotes_json_path(&self) -> PathBuf {
        self.state_dir.join("remotes.json")
    }

    fn remotes_json(&self) -> Value {
        let raw = fs::read_to_string(self.remotes_json_path())
            .expect("remotes.json must exist after profile creation");
        serde_json::from_str(&raw).expect("remotes.json must be valid JSON")
    }

    fn open_vault(&self) -> EncryptedFileSecretStore {
        EncryptedFileSecretStore::open(&self.vault, &DaemonUnlockSource::keyfile(&self.keyfile))
            .expect("open encrypted vault")
    }
}

impl Drop for RemoteCliTestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn stdout_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn assert_no_secret_leak(out: &Output, secret: &str) {
    let stdout = stdout_of(out);
    let stderr = stderr_of(out);
    assert!(
        !stdout.contains(secret) && !stderr.contains(secret),
        "secret leaked into stdout/stderr: {secret}"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn remote_profile_lifecycle_end_to_end_with_zero_secret_leakage() {
    let env = RemoteCliTestEnv::new("lifecycle");

    // --- remote add smb (secret via --password-stdin) -------------------------
    let add = env.run_with_stdin(
        &[
            "remote",
            "add",
            "smb",
            "--name",
            "home-nas",
            "--host",
            "nas.local",
            "--share",
            "data",
            "--user",
            "backup",
            "--base-path",
            "backups/2026",
            "--require-encryption",
            "--password-stdin",
            "--json",
        ],
        &format!("{SMB_PASSWORD}\n"),
    );
    assert!(
        add.status.success(),
        "remote add failed: {}",
        stderr_of(&add)
    );
    assert_no_secret_leak(&add, SMB_PASSWORD);

    let report: Value = serde_json::from_str(stdout_of(&add).trim()).expect("add --json report");
    assert_eq!(report["name"], "home-nas");
    assert_eq!(report["protocol"], "smb");
    assert_eq!(report["secret_backend"], "encrypted-vault");
    assert_eq!(report["secret_stored"], true);

    // --- remotes.json: owner-only, exact spec shape, ZERO secrets -------------
    assert!(env.remotes_json_path().exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(env.remotes_json_path())
            .expect("stat remotes.json")
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "remotes.json must be owner-only (0600), got {mode:o}"
        );
    }

    let registry = env.remotes_json();
    assert_eq!(registry["version"], 1);
    let records = registry["remotes"].as_array().expect("remotes array");
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert_eq!(record["name"], "home-nas");
    assert_eq!(record["protocol"], "smb");
    assert_eq!(record["secret_backend"], "encrypted-vault");
    assert_eq!(record["config"]["host"], "nas.local");
    assert_eq!(record["config"]["port"], 445);
    assert_eq!(record["config"]["share"], "data");
    assert_eq!(record["config"]["username"], "backup");
    assert_eq!(record["config"]["base_path"], "backups/2026");
    assert_eq!(record["config"]["require_encryption"], true);
    assert_eq!(record["config"]["require_signing"], true);

    let registry_raw = fs::read_to_string(env.remotes_json_path()).unwrap();
    assert!(
        !registry_raw.contains(SMB_PASSWORD),
        "remotes.json leaked the password"
    );

    // --- SecretStore roundtrip: the secret lives ONLY in the vault ------------
    let vault = env.open_vault();
    let stored = vault
        .get_secret("sumsync:remote:smb:password:v1:home-nas")
        .await
        .expect("get_secret")
        .expect("password secret must be stored");
    assert_eq!(stored.expose_secret(), SMB_PASSWORD);

    // --- remote list / show (JSON + human-readable, never secrets) ------------
    let list = env.run(&["remote", "list", "--json"]);
    assert!(list.status.success());
    assert_no_secret_leak(&list, SMB_PASSWORD);
    let listed: Value = serde_json::from_str(stdout_of(&list).trim()).unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 1);

    let list_text = env.run(&["remote", "list"]);
    assert!(list_text.status.success());
    assert!(stdout_of(&list_text).contains("home-nas"));
    assert_no_secret_leak(&list_text, SMB_PASSWORD);

    let show = env.run(&["remote", "show", "home-nas", "--json"]);
    assert!(show.status.success());
    assert_no_secret_leak(&show, SMB_PASSWORD);
    let shown: Value = serde_json::from_str(stdout_of(&show).trim()).unwrap();
    assert_eq!(shown["name"], "home-nas");
    assert_eq!(shown["config"]["host"], "nas.local");

    // --- remote test: SMB backend is implemented and probes live reachability -
    // Against the unresolvable placeholder host `nas.local` it fails closed with
    // a connectivity error (never a fake success or secret leak).
    let test = env.run_secret(&["remote", "test", "home-nas", "--json"]);
    assert!(
        !test.status.success(),
        "remote test against unreachable SMB host must fail closed"
    );
    assert_no_secret_leak(&test, SMB_PASSWORD);
    let test_err = stderr_of(&test);
    assert!(
        !test_err.contains("not yet available")
            && !test_err.contains("not yet executable")
            && !test_err.contains("Step ")
            && !test_err.contains("v0."),
        "unexpected error message: {test_err}"
    );
    assert!(
        test_err.contains("unreachable") || test_err.contains("root not found"),
        "expected connectivity error, got: {test_err}"
    );

    // --- remote remove: secrets deleted first, then metadata ------------------
    let remove = env.run_secret(&["remote", "remove", "home-nas", "--json"]);
    assert!(
        remove.status.success(),
        "remote remove failed: {}",
        stderr_of(&remove)
    );
    let remove_report: Value = serde_json::from_str(stdout_of(&remove).trim()).unwrap();
    assert_eq!(remove_report["secrets_removed"], 1);
    assert_eq!(remove_report["metadata_removed"], true);
    assert_eq!(remove_report["forced"], false);

    let vault_after = env.open_vault();
    assert!(
        vault_after
            .get_secret("sumsync:remote:smb:password:v1:home-nas")
            .await
            .unwrap()
            .is_none(),
        "password secret must be deleted from the vault on remove"
    );
    let registry_after = env.remotes_json();
    assert_eq!(registry_after["remotes"].as_array().unwrap().len(), 0);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn remote_add_validates_urls_names_and_duplicates() {
    let env = RemoteCliTestEnv::new("validation");

    // Plain http:// to a non-loopback host fails closed without --allow-insecure-http.
    // (`--password-stdin` requires `--user`, so include it to reach URL validation.)
    let insecure = env.run_with_stdin(
        &[
            "remote",
            "add",
            "webdav",
            "--name",
            "lan-dav",
            "--url",
            "http://192.168.1.50:8080/dav",
            "--user",
            "alice",
            "--password-stdin",
        ],
        "pw\n",
    );
    assert!(!insecure.status.success());
    assert!(stderr_of(&insecure).contains("allow-insecure-http"));

    // Regression: `--password-stdin` WITHOUT `--user` is rejected at parse time — a stored
    // WebDAV password without a username would be orphaned, because `profile_stores_secrets`
    // (and therefore `remote test` / `remote remove` secret handling) keys off `--user`.
    let orphan = env.run_with_stdin(
        &[
            "remote",
            "add",
            "webdav",
            "--name",
            "orphan-dav",
            "--url",
            "http://127.0.0.1:8080/dav",
            "--password-stdin",
        ],
        "pw\n",
    );
    assert!(!orphan.status.success());
    let orphan_err = stderr_of(&orphan);
    assert!(
        orphan_err.contains("--user"),
        "expected --user requirement hint: {orphan_err}"
    );
    // No profile and no secret were persisted for the rejected invocation.
    assert!(
        !env.run(&["remote", "show", "orphan-dav", "--json"])
            .status
            .success()
    );
    let vault = env.open_vault();
    assert!(
        vault
            .get_secret("sumsync:remote:webdav:password:v1:orphan-dav")
            .await
            .unwrap()
            .is_none(),
        "rejected --password-stdin without --user must not store a secret"
    );

    // Loopback http:// is accepted without the opt-in flag (anonymous, no password).
    let loopback = env.run_secret(&[
        "remote",
        "add",
        "webdav",
        "--name",
        "local-dav",
        "--url",
        "http://127.0.0.1:8080/dav",
    ]);
    assert!(
        loopback.status.success(),
        "loopback webdav add failed: {}",
        stderr_of(&loopback)
    );

    // Non-loopback http:// succeeds WITH the explicit opt-in.
    let opted_in = env.run_secret(&[
        "remote",
        "add",
        "webdav",
        "--name",
        "lan-dav",
        "--url",
        "http://192.168.1.50:8080/dav",
        "--allow-insecure-http",
    ]);
    assert!(
        opted_in.status.success(),
        "opt-in webdav add failed: {}",
        stderr_of(&opted_in)
    );

    // Embedded credentials in the URL are rejected without echoing them.
    let embedded = env.run_secret(&[
        "remote",
        "add",
        "webdav",
        "--name",
        "bad-dav",
        "--url",
        "https://user:hunter2@dav.example.com",
    ]);
    assert!(!embedded.status.success());
    assert!(!stderr_of(&embedded).contains("hunter2"));

    // Invalid profile names fail closed with an actionable hint.
    let bad_name = env.run_secret(&[
        "remote", "add", "smb", "--name", "bad name", "--host", "h", "--share", "s", "--user", "u",
    ]);
    assert!(!bad_name.status.success());
    assert!(stderr_of(&bad_name).contains("sumsync remote add"));

    // Duplicate profile names (same protocol AND cross-protocol) fail closed.
    let dup_same = env.run_secret(&[
        "remote",
        "add",
        "webdav",
        "--name",
        "local-dav",
        "--url",
        "http://127.0.0.1:9090/dav",
    ]);
    assert!(!dup_same.status.success());
    assert!(stderr_of(&dup_same).contains("already exists"));

    let dup_cross = env.run_secret(&[
        "remote",
        "add",
        "smb",
        "--name",
        "local-dav",
        "--host",
        "h",
        "--share",
        "s",
        "--user",
        "u",
    ]);
    assert!(!dup_cross.status.success());
    assert!(stderr_of(&dup_cross).contains("already exists"));

    // base_path traversal fails closed.
    let traversal = env.run_secret(&[
        "remote",
        "add",
        "smb",
        "--name",
        "trav",
        "--host",
        "h",
        "--share",
        "s",
        "--user",
        "u",
        "--base-path",
        "../etc",
    ]);
    assert!(!traversal.status.success());

    // accounts.json stays 100% untouched by remote commands (backward compat).
    assert!(!env.state_dir.join("accounts.json").exists());
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn remote_test_reports_missing_required_secrets() {
    let env = RemoteCliTestEnv::new("missing-secrets");

    // S3: add WITH the secret via --secret-stdin, then delete it from the vault to
    // simulate a missing secret -> `remote test` fails closed.
    let s3 = env.run_with_stdin(
        &[
            "remote",
            "add",
            "s3",
            "--name",
            "minio",
            "--bucket",
            "backups",
            "--region",
            "us-east-1",
            "--endpoint",
            "http://127.0.0.1:9000",
            "--access-key-id",
            "minioadmin",
            "--path-style",
            "--allow-insecure-http",
            "--secret-stdin",
        ],
        "MinIO-Secret-Value\n",
    );
    assert!(s3.status.success(), "s3 add failed: {}", stderr_of(&s3));
    {
        // Re-open the vault (the CLI process rewrote it in a separate process).
        let vault = env.open_vault();
        vault
            .delete_secret("sumsync:remote:s3:secret_access_key:v1:minio")
            .await
            .expect("delete s3 secret");
    }
    let s3_test = env.run_secret(&["remote", "test", "minio"]);
    assert!(!s3_test.status.success());
    assert!(stderr_of(&s3_test).contains("secret_access_key"));
    assert!(stderr_of(&s3_test).contains("--secret-stdin"));

    // SMB: add WITH the password via --password-stdin, then delete it from the vault.
    let smb = env.run_with_stdin(
        &[
            "remote",
            "add",
            "smb",
            "--name",
            "nas-nopw",
            "--host",
            "nas.local",
            "--share",
            "data",
            "--user",
            "backup",
            "--password-stdin",
        ],
        "nas-pw\n",
    );
    assert!(smb.status.success(), "smb add failed: {}", stderr_of(&smb));
    {
        let vault = env.open_vault();
        vault
            .delete_secret("sumsync:remote:smb:password:v1:nas-nopw")
            .await
            .expect("delete smb secret");
    }
    let smb_test = env.run_secret(&["remote", "test", "nas-nopw"]);
    assert!(!smb_test.status.success());
    assert!(stderr_of(&smb_test).contains("password"));

    // SFTP via --agent needs no secret (secret check passes), but Step 8b now probes the live
    // server: against a closed local port the probe fails closed with an actionable error.
    let sftp = env.run_secret(&[
        "remote",
        "add",
        "sftp",
        "--name",
        "nas-agent",
        "--host",
        "127.0.0.1",
        "--port",
        "22222",
        "--user",
        "backup",
        "--agent",
    ]);
    assert!(
        sftp.status.success(),
        "sftp add failed: {}",
        stderr_of(&sftp)
    );
    let sftp_test = env.run_secret(&["remote", "test", "nas-agent", "--json"]);
    assert!(
        !sftp_test.status.success(),
        "sftp probe against a closed port should fail closed"
    );
    // Fail-closed probe surfaces a connectivity error (host unreachable) rather than a
    // "backend pending" stub; the agent auth mode still required no stored secret.
    assert!(stderr_of(&sftp_test).contains("unreachable"));

    // Non-interactive `remote add` WITHOUT the required-secret flags fails closed with an
    // actionable usage hint (never silently creating a secretless profile).
    let s3_noflag = env.run_secret(&[
        "remote",
        "add",
        "s3",
        "--name",
        "minio-noflag",
        "--bucket",
        "b",
        "--region",
        "r",
        "--access-key-id",
        "id",
    ]);
    assert!(!s3_noflag.status.success());
    assert!(stderr_of(&s3_noflag).contains("--secret-stdin"));

    let smb_noflag = env.run_secret(&[
        "remote",
        "add",
        "smb",
        "--name",
        "smb-noflag",
        "--host",
        "h",
        "--share",
        "s",
        "--user",
        "u",
    ]);
    assert!(!smb_noflag.status.success());
    assert!(stderr_of(&smb_noflag).contains("--password-stdin"));

    let dav_noflag = env.run_secret(&[
        "remote",
        "add",
        "webdav",
        "--name",
        "dav-noflag",
        "--url",
        "https://dav.example.com",
        "--user",
        "alice",
    ]);
    assert!(!dav_noflag.status.success());
    assert!(stderr_of(&dav_noflag).contains("--password-stdin"));

    // Empty piped secrets fail closed.
    let empty = env.run_with_stdin(
        &[
            "remote",
            "add",
            "smb",
            "--name",
            "empty-pw",
            "--host",
            "h",
            "--share",
            "s",
            "--user",
            "u",
            "--password-stdin",
        ],
        "\n",
    );
    assert!(!empty.status.success());
    assert!(stderr_of(&empty).contains("must not be empty"));

    // Missing profiles fail closed with an actionable hint.
    let missing = env.run_secret(&["remote", "test", "nope"]);
    assert!(!missing.status.success());
    assert!(stderr_of(&missing).contains("sumsync remote add"));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn remote_test_and_remove_fail_closed_on_secret_backend_mismatch() {
    let env = RemoteCliTestEnv::new("backend-mismatch");

    // Create an encrypted-vault profile via --keyfile.
    let add = env.run_with_stdin(
        &[
            "remote",
            "add",
            "smb",
            "--name",
            "nas-mm",
            "--host",
            "nas.local",
            "--share",
            "data",
            "--user",
            "backup",
            "--password-stdin",
        ],
        "mm-pw\n",
    );
    assert!(add.status.success(), "smb add failed: {}", stderr_of(&add));
    let show_out = env.run(&["remote", "show", "nas-mm", "--json"]);
    let report: Value =
        serde_json::from_str(stdout_of(&show_out).trim()).expect("show --json report");
    assert_eq!(report["secret_backend"], "encrypted-vault");

    // `remote test` WITHOUT --keyfile resolves os-keyring -> backend mismatch -> fail
    // closed with an unlock hint (never silently querying the wrong backend).
    let test = env.run(&["remote", "test", "nas-mm", "--json"]);
    assert!(!test.status.success());
    let err = stderr_of(&test);
    assert!(
        err.contains("encrypted-vault"),
        "missing recorded backend: {err}"
    );
    assert!(
        err.contains("os-keyring"),
        "missing resolved backend: {err}"
    );
    assert!(err.contains("--keyfile"), "missing unlock hint: {err}");

    // `remote remove` WITHOUT --keyfile -> same mismatch -> fail closed; the profile
    // record AND the vault secret must remain untouched (no orphaned secret).
    let remove = env.run(&["remote", "remove", "nas-mm"]);
    assert!(!remove.status.success());
    let err = stderr_of(&remove);
    assert!(
        err.contains("encrypted-vault"),
        "missing recorded backend: {err}"
    );
    assert!(err.contains("--keyfile"), "missing unlock hint: {err}");

    let shown = env.run(&["remote", "show", "nas-mm", "--json"]);
    assert!(
        shown.status.success(),
        "profile must survive: {}",
        stderr_of(&shown)
    );
    let vault = env.open_vault();
    assert!(
        vault
            .get_secret("sumsync:remote:smb:password:v1:nas-mm")
            .await
            .unwrap()
            .is_some(),
        "secret must survive a mismatched remove"
    );

    // WITH --keyfile the remove succeeds (backend matches).
    let remove_ok = env.run_secret(&["remote", "remove", "nas-mm", "--json"]);
    assert!(
        remove_ok.status.success(),
        "matched remove failed: {}",
        stderr_of(&remove_ok)
    );
    let remove_report: Value = serde_json::from_str(stdout_of(&remove_ok).trim()).unwrap();
    assert_eq!(remove_report["secrets_removed"], 1);
    assert_eq!(remove_report["metadata_removed"], true);

    // Secretless profiles (sftp --agent) never touch the SecretStore: removal works
    // WITHOUT any --keyfile (headless-safe, no NoStorageAccess failure).
    let agent_add = env.run(&[
        "remote",
        "add",
        "sftp",
        "--name",
        "nas-agent-mm",
        "--host",
        "nas.local",
        "--user",
        "backup",
        "--agent",
    ]);
    assert!(
        agent_add.status.success(),
        "agent add failed: {}",
        stderr_of(&agent_add)
    );
    let agent_remove = env.run(&["remote", "remove", "nas-agent-mm", "--json"]);
    assert!(
        agent_remove.status.success(),
        "secretless remove failed: {}",
        stderr_of(&agent_remove)
    );
    let agent_report: Value = serde_json::from_str(stdout_of(&agent_remove).trim()).unwrap();
    assert_eq!(agent_report["secrets_removed"], 0);
    assert_eq!(agent_report["metadata_removed"], true);
}

#[tokio::test]
async fn job_create_validates_remote_profiles_and_reference_guard() {
    let env = RemoteCliTestEnv::new("job-wiring");
    let right = env.right_uri();

    // Unknown profile fails closed BEFORE the job row is persisted.
    let unknown = env.run(&[
        "job",
        "create",
        "Remote-Job",
        "--left",
        "sftp://missing-nas",
        "--right",
        &right,
    ]);
    assert!(!unknown.status.success());
    assert!(stderr_of(&unknown).contains("sumsync remote add sftp --name missing-nas"));

    // Embedded credentials are rejected by the URI grammar.
    let embedded = env.run_secret(&[
        "job",
        "create",
        "Remote-Job",
        "--left",
        "sftp://user:pass@host/Docs",
        "--right",
        &right,
    ]);
    assert!(!embedded.status.success());
    assert!(!stderr_of(&embedded).contains("pass@host"));

    // Configure an SFTP profile (agent auth; no secret needed). Point it at a closed local
    // port so the Step-8b connectivity probe fails fast and deterministically.
    let add = env.run_secret(&[
        "remote",
        "add",
        "sftp",
        "--name",
        "nas-1",
        "--host",
        "127.0.0.1",
        "--port",
        "22222",
        "--user",
        "backup",
        "--agent",
    ]);
    assert!(add.status.success(), "sftp add failed: {}", stderr_of(&add));

    // Protocol mismatch fails closed.
    let mismatch = env.run(&[
        "job",
        "create",
        "Remote-Job",
        "--left",
        "smb://nas-1",
        "--right",
        &right,
    ]);
    assert!(!mismatch.status.success());
    assert!(stderr_of(&mismatch).contains("uses protocol 'sftp'"));

    // Matching profile + protocol persists the job row (zero secrets in SQLite).
    let created = env.run(&[
        "job",
        "create",
        "Remote-Job",
        "--left",
        "sftp://nas-1/Docs",
        "--right",
        &right,
        "--json",
    ]);
    assert!(
        created.status.success(),
        "job create failed: {}",
        stderr_of(&created)
    );
    let report: Value = serde_json::from_str(stdout_of(&created).trim()).unwrap();
    assert_eq!(report["left_uri"], "sftp://nas-1/Docs");
    let left_json = report["job"]["left_endpoint_json"].as_str().unwrap();
    assert!(left_json.contains("nas-1"));
    assert!(!left_json.contains("backup"));

    // `plan` is executable for all remote schemes — it builds the endpoint and attempts a real
    // connection. Against the closed local port it fails closed with a connectivity error (never
    // a partial plan).
    let plan = env.run(&["plan", "Remote-Job"]);
    assert!(
        !plan.status.success(),
        "plan against an unreachable SFTP root must fail closed"
    );
    assert!(stderr_of(&plan).contains("unreachable"));

    // remove fails closed while the job references the profile...
    let blocked = env.run_secret(&["remote", "remove", "nas-1"]);
    assert!(!blocked.status.success());
    assert!(stderr_of(&blocked).contains("Remote-Job"));

    // ...unless --force is passed (job row survives; profile is deleted).
    let forced = env.run_secret(&["remote", "remove", "nas-1", "--force", "--json"]);
    assert!(
        forced.status.success(),
        "forced remove failed: {}",
        stderr_of(&forced)
    );
    let report: Value = serde_json::from_str(stdout_of(&forced).trim()).unwrap();
    assert_eq!(report["forced"], true);
    assert_eq!(report["referencing_jobs"].as_array().unwrap().len(), 1);

    let jobs = env.run(&["job", "list", "--json"]);
    assert!(jobs.status.success());
    let listed: Value = serde_json::from_str(stdout_of(&jobs).trim()).unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn s3_and_sftp_secret_roundtrips_use_versioned_keys() {
    let env = RemoteCliTestEnv::new("secret-roundtrip");

    // S3 secret via --secret-stdin.
    let s3 = env.run_with_stdin(
        &[
            "remote",
            "add",
            "s3",
            "--name",
            "minio",
            "--bucket",
            "backups",
            "--region",
            "us-east-1",
            "--endpoint",
            "http://127.0.0.1:9000",
            "--access-key-id",
            "minioadmin",
            "--path-style",
            "--allow-insecure-http",
            "--secret-stdin",
        ],
        &format!("{S3_SECRET}\n"),
    );
    assert!(s3.status.success(), "s3 add failed: {}", stderr_of(&s3));
    assert_no_secret_leak(&s3, S3_SECRET);

    // SFTP password via --password-stdin.
    let sftp = env.run_with_stdin(
        &[
            "remote",
            "add",
            "sftp",
            "--name",
            "nas-pw",
            "--host",
            "nas.local",
            "--user",
            "backup",
            "--password-stdin",
        ],
        "nAs-P4ss!\n",
    );
    assert!(
        sftp.status.success(),
        "sftp add failed: {}",
        stderr_of(&sftp)
    );

    let vault = env.open_vault();
    assert_eq!(
        vault
            .get_secret("sumsync:remote:s3:secret_access_key:v1:minio")
            .await
            .unwrap()
            .unwrap()
            .expose_secret(),
        S3_SECRET
    );
    assert_eq!(
        vault
            .get_secret("sumsync:remote:sftp:password:v1:nas-pw")
            .await
            .unwrap()
            .unwrap()
            .expose_secret(),
        "nAs-P4ss!"
    );

    // Zero secrets in remotes.json and in `remote show` output.
    let registry_raw = fs::read_to_string(env.remotes_json_path()).unwrap();
    assert!(!registry_raw.contains(S3_SECRET));
    assert!(!registry_raw.contains("nAs-P4ss!"));
    let show = env.run(&["remote", "show", "minio"]);
    assert!(show.status.success());
    assert_no_secret_leak(&show, S3_SECRET);

    // Removing the S3 profile deletes its secret; the SFTP profile keeps its own.
    let remove = env.run_secret(&["remote", "remove", "minio"]);
    assert!(
        remove.status.success(),
        "remove failed: {}",
        stderr_of(&remove)
    );
    // Re-open the vault: the CLI process rewrote it in a separate process, so the
    // previously opened handle may hold a stale snapshot.
    let vault_after = env.open_vault();
    assert!(
        vault_after
            .get_secret("sumsync:remote:s3:secret_access_key:v1:minio")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        vault_after
            .get_secret("sumsync:remote:sftp:password:v1:nas-pw")
            .await
            .unwrap()
            .unwrap()
            .expose_secret(),
        "nAs-P4ss!"
    );
}

// ============================================================================
// Live-server CLI E2E: a real in-process SFTP server driven through the actual
// `sumsync` binary — `remote add` (password vault AND headless secretless --key),
// `remote test --json`, `job create`, `plan`, `sync`, and `conflicts resolve`.
// ============================================================================

/// Throwaway UNENCRYPTED ed25519 client private key (OpenSSH PEM, cipher `none`) generated ONLY
/// for this test — not a real credential. Used with `remote add sftp --key` so the CLI exercises
/// the headless secretless `key_file` path end-to-end (no OS keyring / vault access at all).
const PLAIN_CLIENT_KEY_OPENSSH_PEM: &str = r"-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACBPursygVFeGP2fmeZ9iwRKuq87tQPeidGRNtSI8TGkcAAAAKAOJ1NmDidT
ZgAAAAtzc2gtZWQyNTUxOQAAACBPursygVFeGP2fmeZ9iwRKuq87tQPeidGRNtSI8TGkcA
AAAEBMLm+aDMxRk1fTfDqAGR3S+eRKmEmNeisYKV3zxnR1ik+6uzKBUV4Y/Z+Z5n2LBEq6
rzu1A96J0ZE21IjxMaRwAAAAGnN1bXN5bmMtdGVzdC1wbGFpbkBleGFtcGxlAQID
-----END OPENSSH PRIVATE KEY-----
";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn live_sftp_cli_add_test_plan_sync_and_conflict_resolve() {
    const SFTP_PASSWORD: &str = "Live-Sftp-P4ss!";
    let env = RemoteCliTestEnv::new("live-sftp");

    // Start the live in-process SFTP server + pre-pin its host key for strict verification.
    let server_root = env.root.join("served");
    fs::create_dir_all(&server_root).expect("create served root");
    let server = TestSftpServer::start(server_root.clone(), true)
        .await
        .expect("start live SFTP server");
    // The sftp profile defaults `known_hosts_path` to `<state_dir>/known_hosts`; pin the server
    // host key there so strict verification passes for every CLI invocation.
    fs::write(
        env.state_dir.join("known_hosts"),
        format!(
            "[127.0.0.1]:{} {}\n",
            server.port(),
            server.host_key_public_openssh().trim()
        ),
    )
    .expect("pin server host key");

    // Local (left) directory + its `local://` URI.
    let local_dir = env.root.join("local");
    fs::create_dir_all(&local_dir).expect("create local dir");
    let local_uri = {
        let p = local_dir.to_string_lossy().replace('\\', "/");
        if p.starts_with('/') {
            format!("local://{p}")
        } else {
            format!("local:///{p}")
        }
    };

    let port_arg = server.port().to_string();

    // --- remote add sftp (password via the encrypted vault). ---
    let add_pw = env.run_with_stdin(
        &[
            "remote",
            "add",
            "sftp",
            "--name",
            "sftp-pw",
            "--host",
            "127.0.0.1",
            "--port",
            &port_arg,
            "--user",
            "testuser",
            "--password-stdin",
            "--json",
        ],
        &format!("{SFTP_PASSWORD}\n"),
    );
    assert!(
        add_pw.status.success(),
        "remote add sftp (pw) failed: {}",
        stderr_of(&add_pw)
    );
    assert_no_secret_leak(&add_pw, SFTP_PASSWORD);

    // --- remote add sftp (--key unencrypted, headless secretless; NO keyfile/vault). ---
    let key_path = env.state_dir.join("client_key");
    fs::write(&key_path, PLAIN_CLIENT_KEY_OPENSSH_PEM).expect("write client key");
    let add_key = env.run(&[
        "remote",
        "add",
        "sftp",
        "--name",
        "sftp-key",
        "--host",
        "127.0.0.1",
        "--port",
        &port_arg,
        "--user",
        "testuser",
        "--key",
        key_path.to_str().expect("utf8 key path"),
    ]);
    assert!(
        add_key.status.success(),
        "remote add sftp (--key) failed: {}",
        stderr_of(&add_key)
    );

    // --- remote test (password profile, via the vault): live probe populated. ---
    let test_pw = env.run_secret(&["remote", "test", "sftp-pw", "--json"]);
    assert!(
        test_pw.status.success(),
        "remote test sftp-pw failed: {}",
        stderr_of(&test_pw)
    );
    assert_no_secret_leak(&test_pw, SFTP_PASSWORD);
    let test_report: Value = serde_json::from_str(stdout_of(&test_pw).trim()).unwrap();
    assert_eq!(
        test_report["backend_implemented"], true,
        "Step 8b: the SFTP backend is implemented"
    );
    let probe = &test_report["probe"];
    assert!(!probe.is_null(), "the live probe payload must be populated");
    assert!(
        probe["reachable"].as_bool().unwrap_or(false),
        "the live root must be reachable: {probe}"
    );
    assert!(
        probe.get("case_folding").is_some(),
        "probe must report case_folding"
    );
    assert!(
        probe.get("supports_atomic_rename").is_some(),
        "probe must report supports_atomic_rename"
    );

    // --- remote test (--key secretless profile, NO keyfile — headless-safe). ---
    let test_key = env.run(&["remote", "test", "sftp-key", "--json"]);
    assert!(
        test_key.status.success(),
        "remote test sftp-key (--key secretless) failed: {}",
        stderr_of(&test_key)
    );
    let key_report: Value = serde_json::from_str(stdout_of(&test_key).trim()).unwrap();
    assert_eq!(key_report["backend_implemented"], true);
    assert!(
        !key_report["probe"].is_null(),
        "the secretless --key probe must populate"
    );

    // --- job create (Local <-> sftp://sftp-key, headless secretless). ---
    let create = env.run(&[
        "job",
        "create",
        "Live-Sftp",
        "--mode",
        "two-way",
        "--left",
        &local_uri,
        "--right",
        "sftp://sftp-key",
    ]);
    assert!(
        create.status.success(),
        "job create failed: {}",
        stderr_of(&create)
    );

    // --- plan + sync (NO --keyfile: the headless secretless --key path). ---
    fs::write(local_dir.join("hello.txt"), b"hello from cli").expect("write local file");
    let plan = env.run(&["plan", "Live-Sftp", "--json"]);
    assert!(plan.status.success(), "plan failed: {}", stderr_of(&plan));

    let sync = env.run(&["sync", "Live-Sftp", "--json"]);
    assert!(sync.status.success(), "sync failed: {}", stderr_of(&sync));
    assert_no_secret_leak(&sync, SFTP_PASSWORD);
    // The file actually synced Local -> SFTP (the server root is a local FS dir).
    assert_eq!(
        fs::read(server_root.join("hello.txt")).ok().as_deref(),
        Some(&b"hello from cli"[..]),
        "sync must propagate Local -> SFTP end-to-end"
    );

    // --- I1 idempotency: a second plan yields 0 actions. ---
    let plan2 = env.run(&["plan", "Live-Sftp", "--json"]);
    assert!(plan2.status.success());
    let plan2_json: Value = serde_json::from_str(stdout_of(&plan2).trim()).unwrap();
    assert_eq!(
        plan2_json["summary"]["actions"].as_u64().unwrap_or(1),
        0,
        "the second plan must be idempotent (I1)"
    );

    // --- Conflict: edit `hello.txt` on BOTH sides, sync (held), resolve --choose left. ---
    fs::write(local_dir.join("hello.txt"), b"local-wins").expect("edit local");
    fs::write(server_root.join("hello.txt"), b"remote-loses").expect("edit served");
    let sync_conflict = env.run(&["sync", "Live-Sftp", "--json"]);
    assert!(
        sync_conflict.status.success(),
        "conflict sync failed: {}",
        stderr_of(&sync_conflict)
    );
    let conflict_json: Value = serde_json::from_str(stdout_of(&sync_conflict).trim()).unwrap();
    assert!(
        conflict_json["plan"]["conflicts"]
            .as_array()
            .is_some_and(|c| !c.is_empty()),
        "the both-edited file must surface a conflict: {conflict_json}"
    );

    let resolve = env.run(&[
        "conflicts",
        "resolve",
        "Live-Sftp",
        "hello.txt",
        "--choose",
        "left",
        "--json",
    ]);
    assert!(
        resolve.status.success(),
        "conflicts resolve failed: {}",
        stderr_of(&resolve)
    );
    // The chosen (left) bytes won on the SFTP side.
    assert_eq!(
        fs::read(server_root.join("hello.txt")).ok().as_deref(),
        Some(&b"local-wins"[..]),
        "conflicts resolve --choose left must propagate the left bytes to SFTP"
    );

    server.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webdav_cli_remote_test_sync_and_replan_idempotent() {
    use sumsync_remote::webdav_mock::{MockWebDavConfig, TestWebDavServer};

    let server = TestWebDavServer::start(MockWebDavConfig {
        atomic_move_overwrite: true,
        case_sensitive: true,
        ..Default::default()
    })
    .await;
    server.seed_file("from-server.txt", b"hello from dav").await;

    let env = RemoteCliTestEnv::new("live-webdav");
    let local_dir = env.root.join("local");
    fs::create_dir_all(&local_dir).unwrap();
    fs::write(local_dir.join("from-local.txt"), b"hello from local").unwrap();

    // 1. Add anonymous loopback WebDAV profile (zero SecretStore access required).
    let add = env.run(&[
        "remote",
        "add",
        "webdav",
        "--name",
        "dav-live",
        "--url",
        &server.endpoint_url(),
        "--json",
    ]);
    assert!(
        add.status.success(),
        "remote add webdav failed: {}",
        stderr_of(&add)
    );

    // 2. `remote test` returns backend_implemented: true and live probe payload.
    let test_out = env.run(&["remote", "test", "dav-live", "--json"]);
    assert!(
        test_out.status.success(),
        "remote test webdav failed: {}",
        stderr_of(&test_out)
    );
    let report: Value = serde_json::from_str(stdout_of(&test_out).trim()).unwrap();
    assert_eq!(report["backend_implemented"], true);
    assert_eq!(report["probe"]["reachable"], true);
    assert_eq!(report["probe"]["case_folding"], "none");
    assert_eq!(report["probe"]["supports_atomic_rename"], true);
    assert_eq!(report["probe"]["preserves_mtime"], false);

    // 3. Create Local <-> WebDAV job, sync, and verify immediate re-plan produces 0 actions (I1).
    let create = env.run(&[
        "job",
        "create",
        "Live-WebDav",
        "--left",
        local_dir.to_str().unwrap(),
        "--right",
        "webdav://dav-live",
        "--mode",
        "two-way",
    ]);
    assert!(
        create.status.success(),
        "job create failed: {}",
        stderr_of(&create)
    );

    let sync = env.run(&["sync", "Live-WebDav", "--non-interactive", "--json"]);
    assert!(sync.status.success(), "sync failed: {}", stderr_of(&sync));
    assert_eq!(
        fs::read(local_dir.join("from-server.txt")).unwrap(),
        b"hello from dav"
    );
    assert_eq!(
        server.read_file("from-local.txt").await.as_deref(),
        Some(&b"hello from local"[..])
    );

    let replan = env.run(&["plan", "Live-WebDav", "--json"]);
    assert!(
        replan.status.success(),
        "replan failed: {}",
        stderr_of(&replan)
    );
    let replan_json: Value = serde_json::from_str(stdout_of(&replan).trim()).unwrap();
    assert_eq!(
        replan_json["plan"]["actions"].as_array().unwrap().len(),
        0,
        "expected 0 actions on immediate re-plan (I1): {replan_json}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s3_cli_remote_test_sync_and_replan_idempotent() {
    use sumsync_remote::s3_mock::{MockS3Config, TestS3Server};

    let server = TestS3Server::start(MockS3Config {
        bucket: "cli-bucket".to_owned(),
        expected_access_key_id: Some("AKIACLI".to_owned()),
        ..Default::default()
    })
    .await;
    server.seed_object("from-s3.txt", b"hello from s3").await;

    let env = RemoteCliTestEnv::new("live-s3");
    let local_dir = env.root.join("local");
    fs::create_dir_all(&local_dir).unwrap();
    fs::write(local_dir.join("from-local.txt"), b"hello from local").unwrap();

    // 1. Add S3 profile with secret access key via --secret-stdin.
    let add = env.run_with_stdin(
        &[
            "remote",
            "add",
            "s3",
            "--name",
            "s3-live",
            "--bucket",
            "cli-bucket",
            "--region",
            "us-east-1",
            "--endpoint",
            &server.endpoint_url(),
            "--access-key-id",
            "AKIACLI",
            "--path-style",
            "--secret-stdin",
            "--json",
        ],
        &format!("{S3_SECRET}\n"),
    );
    assert!(
        add.status.success(),
        "remote add s3 failed: {}",
        stderr_of(&add)
    );
    assert_no_secret_leak(&add, S3_SECRET);

    // 2. `remote test` returns backend_implemented: true and live object-store probe payload.
    let test_out = env.run_secret(&["remote", "test", "s3-live", "--json"]);
    assert!(
        test_out.status.success(),
        "remote test s3 failed: {}",
        stderr_of(&test_out)
    );
    assert_no_secret_leak(&test_out, S3_SECRET);
    let report: Value = serde_json::from_str(stdout_of(&test_out).trim()).unwrap();
    assert_eq!(report["backend_implemented"], true);
    assert_eq!(report["probe"]["reachable"], true);
    assert_eq!(report["probe"]["case_folding"], "none");
    assert_eq!(report["probe"]["supports_atomic_rename"], true);
    assert_eq!(report["probe"]["supports_server_side_move"], true);
    assert_eq!(report["probe"]["supports_dir_move"], false);
    assert_eq!(report["probe"]["preserves_mtime"], false);
    assert_eq!(report["probe"]["supports_symlinks"], false);

    // 3. Create Local <-> S3 job, sync, and verify immediate re-plan produces 0 actions (I1).
    let create = env.run(&[
        "job",
        "create",
        "Live-S3",
        "--left",
        local_dir.to_str().unwrap(),
        "--right",
        "s3://s3-live",
        "--mode",
        "two-way",
    ]);
    assert!(
        create.status.success(),
        "job create failed: {}",
        stderr_of(&create)
    );

    let sync = env.run_secret(&["sync", "Live-S3", "--non-interactive", "--json"]);
    assert!(sync.status.success(), "sync failed: {}", stderr_of(&sync));
    assert_eq!(
        fs::read(local_dir.join("from-s3.txt")).unwrap(),
        b"hello from s3"
    );
    assert_eq!(
        server.read_object("from-local.txt").await.as_deref(),
        Some(&b"hello from local"[..])
    );

    let replan = env.run_secret(&["plan", "Live-S3", "--json"]);
    assert!(
        replan.status.success(),
        "replan failed: {}",
        stderr_of(&replan)
    );
    let replan_json: Value = serde_json::from_str(stdout_of(&replan).trim()).unwrap();
    assert_eq!(
        replan_json["plan"]["actions"].as_array().unwrap().len(),
        0,
        "expected 0 actions on immediate re-plan (I1): {replan_json}"
    );
}

#[tokio::test]
async fn smb_job_create_plan_and_sync_wire_backend_and_fail_closed_when_unreachable() {
    let env = RemoteCliTestEnv::new("smb-job-wire");
    let local_dir = env.root.join("local-smb");
    fs::create_dir_all(&local_dir).unwrap();
    fs::write(local_dir.join("hello.txt"), b"hello smb").unwrap();

    // Reserve a closed ephemeral port on loopback.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_port = listener.local_addr().unwrap().port();
    drop(listener);

    let add = env.run_with_stdin(
        &[
            "remote",
            "add",
            "smb",
            "--name",
            "smb-closed",
            "--host",
            "127.0.0.1",
            "--port",
            &closed_port.to_string(),
            "--share",
            "sync",
            "--user",
            "backup",
            "--password-stdin",
            "--json",
        ],
        &format!("{SMB_PASSWORD}\n"),
    );
    assert!(add.status.success(), "smb add failed: {}", stderr_of(&add));
    assert_no_secret_leak(&add, SMB_PASSWORD);

    let create = env.run(&[
        "job",
        "create",
        "Smb-Job",
        "--left",
        local_dir.to_str().unwrap(),
        "--right",
        "smb://smb-closed/Docs",
        "--mode",
        "two-way",
        "--json",
    ]);
    assert!(
        create.status.success(),
        "job create failed: {}",
        stderr_of(&create)
    );
    assert_no_secret_leak(&create, SMB_PASSWORD);
    let created: Value = serde_json::from_str(stdout_of(&create).trim()).unwrap();
    assert_eq!(created["right_uri"], "smb://smb-closed/Docs");

    for cmd in [
        vec!["remote", "test", "smb-closed", "--json"],
        vec!["plan", "Smb-Job"],
        vec!["sync", "Smb-Job", "--non-interactive"],
    ] {
        let out = env.run_secret(&cmd);
        assert!(
            !out.status.success(),
            "{cmd:?} against closed SMB port must fail closed"
        );
        assert_no_secret_leak(&out, SMB_PASSWORD);
        let err = stderr_of(&out);
        assert!(
            !err.contains("not yet available")
                && !err.contains("not yet executable")
                && !err.contains("Step ")
                && !err.contains("v0."),
            "stale wording in {cmd:?} error: {err}"
        );
        assert!(
            err.contains("unreachable") || err.contains("root not found"),
            "expected connectivity error for {cmd:?}, got: {err}"
        );
    }
}

#[test]
fn cli_rejects_reserved_base_path_and_dotdot_endpoint_url() {
    let env = RemoteCliTestEnv::new("reject-reserved-dotdot");

    let bad_sftp = env.run(&[
        "remote",
        "add",
        "sftp",
        "--name",
        "bad-sftp",
        "--host",
        "nas.local",
        "--user",
        "backup",
        "--agent",
        "--base-path",
        "/data/.sumsync-versions",
    ]);
    assert!(
        !bad_sftp.status.success(),
        "--base-path /data/.sumsync-versions must be rejected"
    );
    assert!(
        stderr_of(&bad_sftp).contains(".sumsync-versions"),
        "unexpected stderr: {}",
        stderr_of(&bad_sftp)
    );

    let bad_dav = env.run(&[
        "remote",
        "add",
        "webdav",
        "--name",
        "bad-dav",
        "--url",
        "https://dav.example.com/dav/../admin",
    ]);
    assert!(
        !bad_dav.status.success(),
        "endpoint URL containing '..' traversal segment must be rejected"
    );
    assert!(
        stderr_of(&bad_dav).contains(".."),
        "unexpected stderr: {}",
        stderr_of(&bad_dav)
    );
}

#[test]
fn concurrent_cli_remote_add_preserves_distinct_and_rejects_duplicate_names() {
    let env = RemoteCliTestEnv::new("concurrent-add");
    let state_db = env.state_db.clone();
    let vault = env.vault.clone();
    let keyfile = env.keyfile.clone();

    // Distinct anonymous WebDAV profiles added concurrently via real CLI processes must all survive.
    let bin = env!("CARGO_BIN_EXE_sumsync");
    let distinct_count = 6usize;
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..distinct_count)
            .map(|i| {
                let db = state_db.clone();
                let v = vault.clone();
                let k = keyfile.clone();
                s.spawn(move || {
                    let out = Command::new(bin)
                        .env("SUMSYNC_STATE_DB", &db)
                        .args([
                            "remote",
                            "add",
                            "webdav",
                            "--name",
                            &format!("dav-{i}"),
                            "--url",
                            "https://dav.example.com/root",
                            "--vault",
                            v.to_str().unwrap(),
                            "--keyfile",
                            k.to_str().unwrap(),
                        ])
                        .output()
                        .expect("spawn sumsync remote add");
                    assert!(
                        out.status.success(),
                        "distinct remote add dav-{i} failed: {}",
                        stderr_of(&out)
                    );
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
    });

    let listed = env.run(&["remote", "list", "--json"]);
    assert!(listed.status.success(), "{}", stderr_of(&listed));
    let remotes: Vec<Value> = serde_json::from_str(stdout_of(&listed).trim()).unwrap();
    assert_eq!(remotes.len(), distinct_count);

    // Duplicate remote add across concurrent CLI processes: EXACTLY ONE succeeds.
    let dup_ok: usize = std::thread::scope(|s| {
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let db = state_db.clone();
                let v = vault.clone();
                let k = keyfile.clone();
                s.spawn(move || {
                    let out = Command::new(bin)
                        .env("SUMSYNC_STATE_DB", &db)
                        .args([
                            "remote",
                            "add",
                            "webdav",
                            "--name",
                            "dup-cli-dav",
                            "--url",
                            "https://dav.example.com/root",
                            "--vault",
                            v.to_str().unwrap(),
                            "--keyfile",
                            k.to_str().unwrap(),
                        ])
                        .output()
                        .expect("spawn duplicate sumsync remote add");
                    out.status.success()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| usize::from(h.join().unwrap()))
            .sum()
    });
    assert_eq!(dup_ok, 1, "exactly one duplicate remote add may succeed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn encrypted_sftp_key_add_test_remove_stores_and_cleans_passphrase_without_leakage() {
    // Throwaway encrypted OpenSSH Ed25519 fixture (NOT a real credential).
    const ENCRYPTED_KEY_PEM: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABAgAzaC6i
tUYYRweE0UtAPZAAAAGAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIPXbo5fso1JTRsQa
Xt8HCeUI39z9YK5EYSbrU5q+orR+AAAAoJiuwB/dCs0bsKm7G3VSsDX6jlfy6x5QpzWVIo
AM38+AYB7GDc6sUzDZ21YWG1XsvNsD6iC4npeEkRPrbPO+tzeX3c8m1Y3/XK6RbP9sToTW
5kc/IAMuRbg6HWDe/0dHthdWGar2o9wxCU3fKo3oUxtxYMTmyPgSqKVtRVZuEIfBanL/3y
n6txLDpIUhzQfkR9OKLuL2ZDeE4VmilXFOzl8=
-----END OPENSSH PRIVATE KEY-----
";
    const KEY_PASSPHRASE: &str = "test-key-passphrase!";
    const SECRET_KEY: &str = "sumsync:remote:sftp:key_passphrase:v1:enc-sftp";

    let env = RemoteCliTestEnv::new("enc-sftp-key");
    let key_path = env.root.join("id_ed25519_enc");
    fs::write(&key_path, ENCRYPTED_KEY_PEM).expect("write encrypted key fixture");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
    }

    let server_root = env.root.join("sftp-root");
    fs::create_dir_all(&server_root).expect("create sftp root");
    let server = TestSftpServer::start(server_root, true)
        .await
        .expect("start TestSftpServer");
    let known_hosts = env.state_dir.join("known_hosts");
    fs::write(
        &known_hosts,
        format!(
            "[127.0.0.1]:{} {}\n",
            server.port(),
            server.host_key_public_openssh().trim()
        ),
    )
    .expect("pin host key");

    let key_str = key_path.to_string_lossy().into_owned();
    let port_str = server.port().to_string();

    // 1. Add with wrong passphrase must fail closed without leaking it.
    let bad_add = env.run_with_stdin(
        &[
            "remote",
            "add",
            "sftp",
            "--name",
            "enc-sftp",
            "--host",
            "127.0.0.1",
            "--port",
            &port_str,
            "--user",
            "backup",
            "--key",
            &key_str,
            "--passphrase-stdin",
            "--json",
        ],
        "wrong-passphrase-xyz\n",
    );
    assert!(
        !bad_add.status.success(),
        "wrong passphrase must be rejected at remote add time"
    );
    assert_no_secret_leak(&bad_add, "wrong-passphrase-xyz");
    assert_no_secret_leak(&bad_add, KEY_PASSPHRASE);

    // 2. Add with correct passphrase succeeds, persists secret in vault, ZERO leakage.
    let add = env.run_with_stdin(
        &[
            "remote",
            "add",
            "sftp",
            "--name",
            "enc-sftp",
            "--host",
            "127.0.0.1",
            "--port",
            &port_str,
            "--user",
            "backup",
            "--key",
            &key_str,
            "--passphrase-stdin",
            "--json",
        ],
        &format!("{KEY_PASSPHRASE}\n"),
    );
    assert!(
        add.status.success(),
        "remote add encrypted sftp key failed: {}",
        stderr_of(&add)
    );
    assert_no_secret_leak(&add, KEY_PASSPHRASE);
    let add_json: Value = serde_json::from_str(stdout_of(&add).trim()).expect("add json");
    assert_eq!(add_json["secret_stored"], true);
    assert_eq!(add_json["secret_backend"], "encrypted-vault");

    let remotes_raw = fs::read_to_string(env.remotes_json_path()).expect("read remotes.json");
    assert!(
        !remotes_raw.contains(KEY_PASSPHRASE),
        "passphrase leaked into remotes.json"
    );

    let stored = env
        .open_vault()
        .get_secret(SECRET_KEY)
        .await
        .expect("read vault")
        .expect("key passphrase must be stored in vault");
    assert_eq!(stored.expose_secret(), KEY_PASSPHRASE);

    // 3. `remote test` decrypts the key from the vault, authenticates, probes, ZERO leakage.
    let test = env.run_secret(&["remote", "test", "enc-sftp", "--json"]);
    assert!(
        test.status.success(),
        "remote test encrypted sftp key failed: {}",
        stderr_of(&test)
    );
    assert_no_secret_leak(&test, KEY_PASSPHRASE);
    let test_json: Value = serde_json::from_str(stdout_of(&test).trim()).expect("test json");
    assert_eq!(test_json["probe"]["reachable"], true);

    // 4. `remote remove` removes the stored passphrase cleanly from the vault.
    let remove = env.run_secret(&["remote", "remove", "enc-sftp", "--json"]);
    assert!(
        remove.status.success(),
        "remote remove encrypted sftp key failed: {}",
        stderr_of(&remove)
    );
    assert_no_secret_leak(&remove, KEY_PASSPHRASE);
    let remove_json: Value = serde_json::from_str(stdout_of(&remove).trim()).expect("remove json");
    assert_eq!(remove_json["secrets_removed"], 1);
    assert!(
        env.open_vault()
            .get_secret(SECRET_KEY)
            .await
            .expect("read vault after remove")
            .is_none(),
        "key passphrase must be deleted from vault on remote remove"
    );

    server.shutdown();
}

#[test]
fn remotes_json_enforces_owner_only_permissions_after_create_and_update() {
    let env = RemoteCliTestEnv::new("remotes-perms");
    let add1 = env.run_with_stdin(
        &[
            "remote",
            "add",
            "webdav",
            "--name",
            "dav1",
            "--url",
            "https://dav.example.com/root",
            "--user",
            "alice",
            "--password-stdin",
        ],
        "pw1\n",
    );
    assert!(add1.status.success(), "{}", stderr_of(&add1));
    assert_owner_only_file(&env.remotes_json_path());

    // Update remotes.json via adding a second profile (exercises atomic replace path).
    let add2 = env.run_with_stdin(
        &[
            "remote",
            "add",
            "webdav",
            "--name",
            "dav2",
            "--url",
            "https://dav2.example.com/root",
            "--user",
            "bob",
            "--password-stdin",
        ],
        "pw2\n",
    );
    assert!(add2.status.success(), "{}", stderr_of(&add2));
    assert_owner_only_file(&env.remotes_json_path());

    // Remove a profile (another atomic replace of remotes.json) and verify permissions remain tight.
    let rm = env.run_secret(&["remote", "remove", "dav1"]);
    assert!(rm.status.success(), "{}", stderr_of(&rm));
    assert_owner_only_file(&env.remotes_json_path());
}

#[cfg(unix)]
fn assert_owner_only_file(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode,
        0o600,
        "expected owner-only 0600 on {}, got {mode:o}",
        path.display()
    );
}

#[cfg(windows)]
fn assert_owner_only_file(path: &std::path::Path) {
    let out = Command::new("icacls")
        .arg(path)
        .output()
        .expect("invoke icacls");
    assert!(
        out.status.success(),
        "icacls failed for {}: {}",
        path.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lower = stdout.to_ascii_lowercase();
    assert!(
        !lower.contains("everyone:")
            && !lower.contains("builtin\\users:")
            && !lower.contains("authenticated users:"),
        "expected owner-only protected DACL on {}, got:\n{stdout}",
        path.display()
    );
}

#[cfg(not(any(unix, windows)))]
fn assert_owner_only_file(_path: &std::path::Path) {}

#[test]
#[allow(clippy::too_many_lines)]
fn remote_connect_timeout_persistence_show_validation_and_backward_compat() {
    let env = RemoteCliTestEnv::new("connect-timeout-show");

    // 1. Add profile WITH explicit `--connect-timeout 45`.
    let add_custom = env.run_with_stdin(
        &[
            "remote",
            "add",
            "smb",
            "--name",
            "slow-nas",
            "--host",
            "nas.local",
            "--share",
            "data",
            "--user",
            "backup",
            "--connect-timeout",
            "45",
            "--password-stdin",
            "--json",
        ],
        &format!("{SMB_PASSWORD}\n"),
    );
    assert!(
        add_custom.status.success(),
        "remote add --connect-timeout 45 failed: {}",
        stderr_of(&add_custom)
    );
    assert_no_secret_leak(&add_custom, SMB_PASSWORD);
    let add_report: Value = serde_json::from_str(stdout_of(&add_custom).trim()).unwrap();
    assert_eq!(add_report["connect_timeout_secs"], 45);

    // 2. Add profile WITHOUT `--connect-timeout` (omitted in remotes.json; effective default 30s).
    let add_default = env.run_with_stdin(
        &[
            "remote",
            "add",
            "s3",
            "--name",
            "default-s3",
            "--bucket",
            "b",
            "--region",
            "us-east-1",
            "--access-key-id",
            "AKIA",
            "--secret-stdin",
            "--json",
        ],
        &format!("{S3_SECRET}\n"),
    );
    assert!(
        add_default.status.success(),
        "remote add default failed: {}",
        stderr_of(&add_default)
    );
    assert_no_secret_leak(&add_default, S3_SECRET);
    let default_report: Value = serde_json::from_str(stdout_of(&add_default).trim()).unwrap();
    assert!(default_report.get("connect_timeout_secs").is_none());

    // Verify remotes.json persistence & omission.
    let registry = env.remotes_json();
    let remotes = registry["remotes"].as_array().unwrap();
    let slow_rec = remotes.iter().find(|r| r["name"] == "slow-nas").unwrap();
    assert_eq!(slow_rec["connect_timeout_secs"], 45);
    let default_rec = remotes.iter().find(|r| r["name"] == "default-s3").unwrap();
    assert!(default_rec.get("connect_timeout_secs").is_none());

    // 3. `remote show` (human and JSON) for configured and default profiles, zero secret leakage.
    let show_custom_json = env.run(&["remote", "show", "slow-nas", "--json"]);
    assert!(show_custom_json.status.success());
    assert_no_secret_leak(&show_custom_json, SMB_PASSWORD);
    let shown_custom: Value = serde_json::from_str(stdout_of(&show_custom_json).trim()).unwrap();
    assert_eq!(shown_custom["connect_timeout_secs"], 45);
    assert_eq!(shown_custom["effective_connect_timeout_secs"], 45);

    let show_custom_text = env.run(&["remote", "show", "slow-nas"]);
    assert!(show_custom_text.status.success());
    assert_no_secret_leak(&show_custom_text, SMB_PASSWORD);
    assert!(
        stdout_of(&show_custom_text).contains("Connect timeout: 45s"),
        "unexpected show output:\n{}",
        stdout_of(&show_custom_text)
    );

    let show_default_json = env.run(&["remote", "show", "default-s3", "--json"]);
    assert!(show_default_json.status.success());
    assert_no_secret_leak(&show_default_json, S3_SECRET);
    let shown_default: Value = serde_json::from_str(stdout_of(&show_default_json).trim()).unwrap();
    assert!(shown_default.get("connect_timeout_secs").is_none());
    assert_eq!(shown_default["effective_connect_timeout_secs"], 30);

    let show_default_text = env.run(&["remote", "show", "default-s3"]);
    assert!(show_default_text.status.success());
    assert_no_secret_leak(&show_default_text, S3_SECRET);
    assert!(
        stdout_of(&show_default_text).contains("Connect timeout: 30s (default)"),
        "unexpected show output:\n{}",
        stdout_of(&show_default_text)
    );

    // 4. Fail-closed CLI validation for 0 and >600 on add/test/plan/sync.
    for bad in ["0", "601"] {
        let bad_add = env.run_with_stdin(
            &[
                "remote",
                "add",
                "webdav",
                "--name",
                "bad-dav",
                "--url",
                "https://dav.example.com",
                "--connect-timeout",
                bad,
            ],
            "",
        );
        assert!(
            !bad_add.status.success(),
            "remote add must reject --connect-timeout {bad}"
        );

        let bad_test = env.run_secret(&["remote", "test", "slow-nas", "--connect-timeout", bad]);
        assert!(
            !bad_test.status.success(),
            "remote test must reject --connect-timeout {bad}"
        );

        let bad_plan = env.run(&["plan", "nonexistent", "--connect-timeout", bad]);
        assert!(
            !bad_plan.status.success(),
            "plan must reject --connect-timeout {bad}"
        );

        let bad_sync = env.run(&["sync", "nonexistent", "--connect-timeout", bad]);
        assert!(
            !bad_sync.status.success(),
            "sync must reject --connect-timeout {bad}"
        );
    }

    // 5. Fail-closed validation when loading tampered remotes.json (0 and 601).
    for bad in [0_u64, 601_u64] {
        let tampered = format!(
            r#"{{"version":1,"remotes":[{{"name":"tampered","protocol":"webdav","secret_backend":"os-keyring","created_at_ms":1,"connect_timeout_secs":{bad},"config":{{"endpoint_url":"https://dav.example.com","allow_insecure_http":false}}}}]}}"#
        );
        fs::write(env.remotes_json_path(), tampered).unwrap();
        let show_bad = env.run(&["remote", "show", "tampered"]);
        assert!(
            !show_bad.status.success(),
            "tampered remotes.json with connect_timeout_secs={bad} must fail closed"
        );
        assert!(
            stderr_of(&show_bad).contains("connect_timeout_secs"),
            "expected diagnostic mentioning connect_timeout_secs, got: {}",
            stderr_of(&show_bad)
        );
    }

    // 6. Legacy remotes.json without `connect_timeout_secs` loads cleanly.
    let legacy = r#"{"version":1,"remotes":[{"name":"legacy-dav","protocol":"webdav","secret_backend":"os-keyring","created_at_ms":1,"config":{"endpoint_url":"https://dav.example.com","allow_insecure_http":false}}]}"#;
    fs::write(env.remotes_json_path(), legacy).unwrap();
    let show_legacy = env.run(&["remote", "show", "legacy-dav", "--json"]);
    assert!(
        show_legacy.status.success(),
        "legacy remotes.json failed: {}",
        stderr_of(&show_legacy)
    );
    let legacy_show_json: Value = serde_json::from_str(stdout_of(&show_legacy).trim()).unwrap();
    assert!(legacy_show_json.get("connect_timeout_secs").is_none());
    assert_eq!(legacy_show_json["effective_connect_timeout_secs"], 30);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn remote_connect_timeout_override_precedence_enforced_in_test_plan_and_sync() {
    use std::time::{Duration, Instant};

    let env = RemoteCliTestEnv::new("connect-timeout-e2e");

    // Local TCP listener that accepts connections and stalls without sending an SSH banner.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stalling TCP listener");
    let port = listener.local_addr().expect("local_addr").port();
    let stall_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });

    // Profile 1: configured with `--connect-timeout 1` (1s).
    let port_str = port.to_string();
    let add_fast = env.run_with_stdin(
        &[
            "remote",
            "add",
            "sftp",
            "--name",
            "stall-1s",
            "--host",
            "127.0.0.1",
            "--port",
            &port_str,
            "--user",
            "backup",
            "--password-stdin",
            "--accept-new-host-key",
            "--connect-timeout",
            "1",
        ],
        "pw-fast\n",
    );
    assert!(add_fast.status.success(), "{}", stderr_of(&add_fast));

    // Profile 2: configured with `--connect-timeout 60` (60s).
    let add_slow = env.run_with_stdin(
        &[
            "remote",
            "add",
            "sftp",
            "--name",
            "stall-60s",
            "--host",
            "127.0.0.1",
            "--port",
            &port_str,
            "--user",
            "backup",
            "--password-stdin",
            "--accept-new-host-key",
            "--connect-timeout",
            "60",
        ],
        "pw-slow\n",
    );
    assert!(add_slow.status.success(), "{}", stderr_of(&add_slow));

    // (a) `remote test stall-1s` uses the profile's 1s connect timeout (not the 30s default).
    let started = Instant::now();
    let test_profile = env.run_secret(&["remote", "test", "stall-1s"]);
    let elapsed = started.elapsed();
    assert!(!test_profile.status.success());
    assert!(
        stderr_of(&test_profile).contains("timed out after 1s"),
        "expected profile 1s timeout, got: {}",
        stderr_of(&test_profile)
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "profile connect_timeout_secs=1 took too long: {elapsed:?}"
    );

    // (b) `remote test stall-60s --connect-timeout 1` overrides the profile's 60s timeout.
    let started = Instant::now();
    let test_override = env.run_secret(&["remote", "test", "stall-60s", "--connect-timeout", "1"]);
    let elapsed = started.elapsed();
    assert!(!test_override.status.success());
    assert!(
        stderr_of(&test_override).contains("timed out after 1s"),
        "expected CLI 1s override timeout in remote test, got: {}",
        stderr_of(&test_override)
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "remote test --connect-timeout 1 took too long: {elapsed:?}"
    );

    // Create a job pointing to the 60s profile.
    let job_create = env.run(&[
        "job",
        "create",
        "Stall-Job",
        "--mode",
        "two-way",
        "--left",
        &env.right_uri(),
        "--right",
        "sftp://stall-60s",
    ]);
    assert!(job_create.status.success(), "{}", stderr_of(&job_create));

    // (c) `plan Stall-Job --connect-timeout 1` overrides the 60s profile timeout.
    let started = Instant::now();
    let plan_override = env.run_secret(&["plan", "Stall-Job", "--connect-timeout", "1"]);
    let elapsed = started.elapsed();
    assert!(!plan_override.status.success());
    assert!(
        stderr_of(&plan_override).contains("timed out after 1s"),
        "expected CLI 1s override timeout in plan, got: {}",
        stderr_of(&plan_override)
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "plan --connect-timeout 1 took too long: {elapsed:?}"
    );

    // (d) `sync Stall-Job --connect-timeout 1` overrides the 60s profile timeout.
    let started = Instant::now();
    let sync_override = env.run_secret(&[
        "sync",
        "Stall-Job",
        "--non-interactive",
        "--connect-timeout",
        "1",
    ]);
    let elapsed = started.elapsed();
    assert!(!sync_override.status.success());
    assert!(
        stderr_of(&sync_override).contains("timed out after 1s"),
        "expected CLI 1s override timeout in sync, got: {}",
        stderr_of(&sync_override)
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "sync --connect-timeout 1 took too long: {elapsed:?}"
    );

    // (e) `sync Stall-Job --dry-run --connect-timeout 1` forwards the override to `cmd_plan`.
    let started = Instant::now();
    let dry_run_override =
        env.run_secret(&["sync", "Stall-Job", "--dry-run", "--connect-timeout", "1"]);
    let elapsed = started.elapsed();
    assert!(!dry_run_override.status.success());
    assert!(
        stderr_of(&dry_run_override).contains("timed out after 1s"),
        "expected CLI 1s override timeout in sync --dry-run, got: {}",
        stderr_of(&dry_run_override)
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "sync --dry-run --connect-timeout 1 took too long: {elapsed:?}"
    );

    stall_task.abort();
}

#[test]
#[allow(clippy::too_many_lines)]
fn remote_request_timeout_persistence_show_validation_and_backward_compat() {
    let env = RemoteCliTestEnv::new("request-timeout-show");

    // 1. Add SMB profile WITH explicit `--request-timeout 180`.
    let add_custom = env.run_with_stdin(
        &[
            "remote",
            "add",
            "smb",
            "--name",
            "slow-smb",
            "--host",
            "nas.local",
            "--share",
            "data",
            "--user",
            "backup",
            "--request-timeout",
            "180",
            "--password-stdin",
            "--json",
        ],
        &format!("{SMB_PASSWORD}\n"),
    );
    assert!(
        add_custom.status.success(),
        "remote add --request-timeout 180 failed: {}",
        stderr_of(&add_custom)
    );
    assert_no_secret_leak(&add_custom, SMB_PASSWORD);
    let add_report: Value = serde_json::from_str(stdout_of(&add_custom).trim()).unwrap();
    assert_eq!(add_report["request_timeout_secs"], 180);

    // 2. Add S3 profile WITHOUT `--request-timeout` (omitted in remotes.json; effective default 60s).
    let add_default_s3 = env.run_with_stdin(
        &[
            "remote",
            "add",
            "s3",
            "--name",
            "default-s3",
            "--bucket",
            "b",
            "--region",
            "us-east-1",
            "--access-key-id",
            "AKIA",
            "--secret-stdin",
            "--json",
        ],
        &format!("{S3_SECRET}\n"),
    );
    assert!(
        add_default_s3.status.success(),
        "remote add s3 default failed: {}",
        stderr_of(&add_default_s3)
    );
    assert_no_secret_leak(&add_default_s3, S3_SECRET);
    let default_s3_report: Value = serde_json::from_str(stdout_of(&add_default_s3).trim()).unwrap();
    assert!(default_s3_report.get("request_timeout_secs").is_none());

    // 3. Add SFTP profile WITHOUT `--request-timeout` (effective default 30s).
    let add_default_sftp = env.run(&[
        "remote",
        "add",
        "sftp",
        "--name",
        "default-sftp",
        "--host",
        "nas.local",
        "--user",
        "backup",
        "--agent",
        "--json",
    ]);
    assert!(
        add_default_sftp.status.success(),
        "remote add sftp default failed: {}",
        stderr_of(&add_default_sftp)
    );

    // Verify remotes.json persistence & omission.
    let registry = env.remotes_json();
    let remotes = registry["remotes"].as_array().unwrap();
    let slow_rec = remotes.iter().find(|r| r["name"] == "slow-smb").unwrap();
    assert_eq!(slow_rec["request_timeout_secs"], 180);
    let default_s3_rec = remotes.iter().find(|r| r["name"] == "default-s3").unwrap();
    assert!(default_s3_rec.get("request_timeout_secs").is_none());

    // 4. `remote show` (human and JSON) for configured and default profiles, zero secret leakage.
    let show_custom_json = env.run(&["remote", "show", "slow-smb", "--json"]);
    assert!(show_custom_json.status.success());
    assert_no_secret_leak(&show_custom_json, SMB_PASSWORD);
    let shown_custom: Value = serde_json::from_str(stdout_of(&show_custom_json).trim()).unwrap();
    assert_eq!(shown_custom["request_timeout_secs"], 180);
    assert_eq!(shown_custom["effective_request_timeout_secs"], 180);

    let show_custom_text = env.run(&["remote", "show", "slow-smb"]);
    assert!(show_custom_text.status.success());
    assert_no_secret_leak(&show_custom_text, SMB_PASSWORD);
    assert!(
        stdout_of(&show_custom_text).contains("Request timeout: 180s"),
        "unexpected show output:\n{}",
        stdout_of(&show_custom_text)
    );

    let show_s3_json = env.run(&["remote", "show", "default-s3", "--json"]);
    assert!(show_s3_json.status.success());
    assert_no_secret_leak(&show_s3_json, S3_SECRET);
    let shown_s3: Value = serde_json::from_str(stdout_of(&show_s3_json).trim()).unwrap();
    assert!(shown_s3.get("request_timeout_secs").is_none());
    assert_eq!(shown_s3["effective_request_timeout_secs"], 60);

    let show_s3_text = env.run(&["remote", "show", "default-s3"]);
    assert!(show_s3_text.status.success());
    assert!(
        stdout_of(&show_s3_text).contains("Request timeout: 60s (default)"),
        "unexpected S3 show output:\n{}",
        stdout_of(&show_s3_text)
    );

    let show_sftp_json = env.run(&["remote", "show", "default-sftp", "--json"]);
    assert!(show_sftp_json.status.success());
    let shown_sftp: Value = serde_json::from_str(stdout_of(&show_sftp_json).trim()).unwrap();
    assert!(shown_sftp.get("request_timeout_secs").is_none());
    assert_eq!(shown_sftp["effective_request_timeout_secs"], 30);

    let show_sftp_text = env.run(&["remote", "show", "default-sftp"]);
    assert!(show_sftp_text.status.success());
    assert!(
        stdout_of(&show_sftp_text).contains("Request timeout: 30s (default)"),
        "unexpected SFTP show output:\n{}",
        stdout_of(&show_sftp_text)
    );

    // 5. Fail-closed CLI validation for 0 and >3600 on add/test/plan/sync.
    for bad in ["0", "3601"] {
        let bad_add = env.run_with_stdin(
            &[
                "remote",
                "add",
                "webdav",
                "--name",
                "bad-dav",
                "--url",
                "https://dav.example.com",
                "--request-timeout",
                bad,
            ],
            "",
        );
        assert!(
            !bad_add.status.success(),
            "remote add must reject --request-timeout {bad}"
        );

        let bad_test = env.run_secret(&["remote", "test", "slow-smb", "--request-timeout", bad]);
        assert!(
            !bad_test.status.success(),
            "remote test must reject --request-timeout {bad}"
        );

        let bad_plan = env.run(&["plan", "nonexistent", "--request-timeout", bad]);
        assert!(
            !bad_plan.status.success(),
            "plan must reject --request-timeout {bad}"
        );

        let bad_sync = env.run(&["sync", "nonexistent", "--request-timeout", bad]);
        assert!(
            !bad_sync.status.success(),
            "sync must reject --request-timeout {bad}"
        );
    }

    // 6. Fail-closed validation when loading tampered remotes.json (0 and 3601).
    for bad in [0_u64, 3_601_u64] {
        let tampered = format!(
            r#"{{"version":1,"remotes":[{{"name":"tampered","protocol":"webdav","secret_backend":"os-keyring","created_at_ms":1,"request_timeout_secs":{bad},"config":{{"endpoint_url":"https://dav.example.com","allow_insecure_http":false}}}}]}}"#
        );
        fs::write(env.remotes_json_path(), tampered).unwrap();
        let show_bad = env.run(&["remote", "show", "tampered"]);
        assert!(
            !show_bad.status.success(),
            "tampered remotes.json with request_timeout_secs={bad} must fail closed"
        );
        assert!(
            stderr_of(&show_bad).contains("request_timeout_secs"),
            "expected diagnostic mentioning request_timeout_secs, got: {}",
            stderr_of(&show_bad)
        );
    }

    // 7. Legacy remotes.json without `request_timeout_secs` loads cleanly.
    let legacy = r#"{"version":1,"remotes":[{"name":"legacy-dav","protocol":"webdav","secret_backend":"os-keyring","created_at_ms":1,"config":{"endpoint_url":"https://dav.example.com","allow_insecure_http":false}}]}"#;
    fs::write(env.remotes_json_path(), legacy).unwrap();
    let show_legacy = env.run(&["remote", "show", "legacy-dav", "--json"]);
    assert!(
        show_legacy.status.success(),
        "legacy remotes.json failed: {}",
        stderr_of(&show_legacy)
    );
    let legacy_show_json: Value = serde_json::from_str(stdout_of(&show_legacy).trim()).unwrap();
    assert!(legacy_show_json.get("request_timeout_secs").is_none());
    assert_eq!(legacy_show_json["effective_request_timeout_secs"], 60);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn remote_request_timeout_override_precedence_enforced_in_test_plan_and_sync() {
    use std::time::{Duration, Instant};
    use tokio::io::AsyncReadExt;

    let env = RemoteCliTestEnv::new("request-timeout-e2e");

    // Local HTTP/WebDAV listener that accepts connections immediately, reads the HTTP request
    // head, and stalls without sending any response bytes (so `connect_timeout` succeeds
    // instantaneously and `read_timeout` is what fires).
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stalling HTTP listener");
    let port = listener.local_addr().expect("local_addr").port();
    let stall_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = tokio::time::timeout(Duration::from_millis(50), stream.read(&mut buf)).await;
            held.push(stream);
        }
    });
    let endpoint_url = format!("http://127.0.0.1:{port}");

    // Profile 1: configured with `--request-timeout 1` (1s).
    let add_fast = env.run(&[
        "remote",
        "add",
        "webdav",
        "--name",
        "dav-stall-1s",
        "--url",
        &endpoint_url,
        "--request-timeout",
        "1",
    ]);
    assert!(add_fast.status.success(), "{}", stderr_of(&add_fast));

    // Profile 2: configured with `--request-timeout 120` (120s).
    let add_slow = env.run(&[
        "remote",
        "add",
        "webdav",
        "--name",
        "dav-stall-120s",
        "--url",
        &endpoint_url,
        "--request-timeout",
        "120",
    ]);
    assert!(add_slow.status.success(), "{}", stderr_of(&add_slow));

    // (a) `remote test dav-stall-1s` uses the profile's 1s request timeout (not the 60s default).
    let started = Instant::now();
    let test_profile = env.run(&["remote", "test", "dav-stall-1s"]);
    let elapsed = started.elapsed();
    assert!(!test_profile.status.success());
    let err_lower = stderr_of(&test_profile).to_ascii_lowercase();
    assert!(
        err_lower.contains("timed out") || err_lower.contains("timeout"),
        "expected profile 1s timeout in remote test, got: {}",
        stderr_of(&test_profile)
    );
    assert!(
        elapsed < Duration::from_secs(20),
        "profile request_timeout_secs=1 took too long: {elapsed:?}"
    );

    // (b) `remote test dav-stall-120s --request-timeout 1` overrides the profile's 120s timeout.
    let started = Instant::now();
    let test_override = env.run(&["remote", "test", "dav-stall-120s", "--request-timeout", "1"]);
    let elapsed = started.elapsed();
    assert!(!test_override.status.success());
    let err_lower = stderr_of(&test_override).to_ascii_lowercase();
    assert!(
        err_lower.contains("timed out") || err_lower.contains("timeout"),
        "expected CLI 1s override timeout in remote test, got: {}",
        stderr_of(&test_override)
    );
    assert!(
        elapsed < Duration::from_secs(20),
        "remote test --request-timeout 1 took too long: {elapsed:?}"
    );

    // Create a job pointing to the 120s profile.
    let job_create = env.run(&[
        "job",
        "create",
        "Dav-Stall-Job",
        "--mode",
        "two-way",
        "--left",
        &env.right_uri(),
        "--right",
        "webdav://dav-stall-120s",
    ]);
    assert!(job_create.status.success(), "{}", stderr_of(&job_create));

    // (c) `plan Dav-Stall-Job --request-timeout 1` overrides the 120s profile timeout.
    let started = Instant::now();
    let plan_override = env.run(&["plan", "Dav-Stall-Job", "--request-timeout", "1"]);
    let elapsed = started.elapsed();
    assert!(!plan_override.status.success());
    assert!(
        elapsed < Duration::from_secs(20),
        "plan --request-timeout 1 took too long: {elapsed:?}"
    );

    // (d) `sync Dav-Stall-Job --non-interactive --request-timeout 1` overrides the 120s timeout.
    let started = Instant::now();
    let sync_override = env.run(&[
        "sync",
        "Dav-Stall-Job",
        "--non-interactive",
        "--request-timeout",
        "1",
    ]);
    let elapsed = started.elapsed();
    assert!(!sync_override.status.success());
    assert!(
        elapsed < Duration::from_secs(20),
        "sync --request-timeout 1 took too long: {elapsed:?}"
    );

    // (e) `sync Dav-Stall-Job --dry-run --request-timeout 1` forwards the override to `cmd_plan`.
    let started = Instant::now();
    let dry_run_override = env.run(&[
        "sync",
        "Dav-Stall-Job",
        "--dry-run",
        "--request-timeout",
        "1",
    ]);
    let elapsed = started.elapsed();
    assert!(!dry_run_override.status.success());
    assert!(
        elapsed < Duration::from_secs(20),
        "sync --dry-run --request-timeout 1 took too long: {elapsed:?}"
    );

    stall_task.abort();
}

#[test]
#[allow(clippy::too_many_lines)]
fn remote_max_retries_persists_validates_shows_and_backward_compat() {
    let env = RemoteCliTestEnv::new("max-retries-cli");

    // 1. Add a profile with explicit `--max-retries 8` (and verify JSON + remotes.json).
    let add_custom = env.run(&[
        "remote",
        "add",
        "sftp",
        "--name",
        "flaky-nas",
        "--host",
        "nas.local",
        "--user",
        "backup",
        "--agent",
        "--max-retries",
        "8",
        "--json",
    ]);
    assert!(add_custom.status.success(), "{}", stderr_of(&add_custom));
    let add_json: Value = serde_json::from_str(stdout_of(&add_custom).trim()).unwrap();
    assert_eq!(add_json["max_retries"], 8);

    // 2. Add a profile with explicit `--max-retries 0` (fast-fail).
    let add_zero = env.run(&[
        "remote",
        "add",
        "webdav",
        "--name",
        "fast-dav",
        "--url",
        "https://dav.example.com",
        "--max-retries",
        "0",
        "--json",
    ]);
    assert!(add_zero.status.success(), "{}", stderr_of(&add_zero));
    let zero_json: Value = serde_json::from_str(stdout_of(&add_zero).trim()).unwrap();
    assert_eq!(zero_json["max_retries"], 0);

    // 3. Add a profile without `--max-retries` (omitted in remotes.json; defaults to 3).
    let add_default = env.run(&[
        "remote",
        "add",
        "webdav",
        "--name",
        "default-dav",
        "--url",
        "https://dav.example.com",
        "--json",
    ]);
    assert!(add_default.status.success(), "{}", stderr_of(&add_default));
    let def_json: Value = serde_json::from_str(stdout_of(&add_default).trim()).unwrap();
    assert!(def_json.get("max_retries").is_none());

    // 4. `remote show` human and `--json` surface both configured and effective values.
    let show_custom_human = env.run(&["remote", "show", "flaky-nas"]);
    assert!(show_custom_human.status.success());
    assert!(stdout_of(&show_custom_human).contains("Max retries:     8"));

    let show_zero_human = env.run(&["remote", "show", "fast-dav"]);
    assert!(show_zero_human.status.success());
    assert!(stdout_of(&show_zero_human).contains("Max retries:     0"));

    let show_default_human = env.run(&["remote", "show", "default-dav"]);
    assert!(show_default_human.status.success());
    assert!(stdout_of(&show_default_human).contains("Max retries:     3 (default)"));

    let show_custom_json: Value = serde_json::from_str(
        stdout_of(&env.run(&["remote", "show", "flaky-nas", "--json"])).trim(),
    )
    .unwrap();
    assert_eq!(show_custom_json["max_retries"], 8);
    assert_eq!(show_custom_json["effective_max_retries"], 8);

    let show_default_json: Value = serde_json::from_str(
        stdout_of(&env.run(&["remote", "show", "default-dav", "--json"])).trim(),
    )
    .unwrap();
    assert!(show_default_json.get("max_retries").is_none());
    assert_eq!(show_default_json["effective_max_retries"], 3);

    // 5. Out-of-range values fail closed at CLI parse time.
    for bad in ["21", "100", "-1", "abc"] {
        let out = env.run(&[
            "remote",
            "add",
            "webdav",
            "--name",
            "bad-retries",
            "--url",
            "https://dav.example.com",
            "--max-retries",
            bad,
        ]);
        assert!(
            !out.status.success(),
            "remote add must reject --max-retries {bad}"
        );
    }

    // 6. Tampered remotes.json with `max_retries > 20` fails closed on load.
    let tampered = r#"{"version":1,"remotes":[{"name":"tampered","protocol":"webdav","secret_backend":"os-keyring","created_at_ms":1,"max_retries":21,"config":{"endpoint_url":"https://dav.example.com","allow_insecure_http":false}}]}"#;
    fs::write(env.remotes_json_path(), tampered).unwrap();
    let show_bad = env.run(&["remote", "show", "tampered"]);
    assert!(!show_bad.status.success());
    assert!(
        stderr_of(&show_bad).contains("max_retries"),
        "expected diagnostic mentioning max_retries, got: {}",
        stderr_of(&show_bad)
    );

    // 7. Legacy remotes.json without `max_retries` loads cleanly with default = 3.
    let legacy = r#"{"version":1,"remotes":[{"name":"legacy-dav","protocol":"webdav","secret_backend":"os-keyring","created_at_ms":1,"config":{"endpoint_url":"https://dav.example.com","allow_insecure_http":false}}]}"#;
    fs::write(env.remotes_json_path(), legacy).unwrap();
    let show_legacy = env.run(&["remote", "show", "legacy-dav", "--json"]);
    assert!(show_legacy.status.success(), "{}", stderr_of(&show_legacy));
    let legacy_json: Value = serde_json::from_str(stdout_of(&show_legacy).trim()).unwrap();
    assert!(legacy_json.get("max_retries").is_none());
    assert_eq!(legacy_json["effective_max_retries"], 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn remote_max_retries_override_precedence_enforced_in_test_plan_and_sync() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let env = RemoteCliTestEnv::new("max-retries-e2e");

    // Local HTTP/WebDAV server returning a controllable HTTP status (`503` or `403`) with
    // `Retry-After: 0` while counting every incoming request.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind status HTTP listener");
    let port = listener.local_addr().expect("local_addr").port();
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
                    let reason = if code == 403 {
                        "Forbidden"
                    } else {
                        "Service Unavailable"
                    };
                    let resp = format!(
                        "HTTP/1.1 {code} {reason}\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    });
    let endpoint_url = format!("http://127.0.0.1:{port}");

    // Profile 1: configured with `--max-retries 0` (single attempt, zero retries).
    let add_zero = env.run(&[
        "remote",
        "add",
        "webdav",
        "--name",
        "dav-retry-0",
        "--url",
        &endpoint_url,
        "--max-retries",
        "0",
    ]);
    assert!(add_zero.status.success(), "{}", stderr_of(&add_zero));

    // Profile 2: configured with `--max-retries 2` (1 initial + 2 retries = 3 attempts).
    let add_two = env.run(&[
        "remote",
        "add",
        "webdav",
        "--name",
        "dav-retry-2",
        "--url",
        &endpoint_url,
        "--max-retries",
        "2",
    ]);
    assert!(add_two.status.success(), "{}", stderr_of(&add_two));

    // (a) `remote test dav-retry-0` honors profile `max_retries = 0` -> strictly 1 attempt.
    req_counter.store(0, Ordering::SeqCst);
    let out = env.run(&["remote", "test", "dav-retry-0"]);
    assert!(!out.status.success());
    assert_eq!(
        req_counter.load(Ordering::SeqCst),
        1,
        "profile max_retries=0 must issue strictly 1 HTTP attempt"
    );

    // (b) `remote test dav-retry-0 --max-retries 2` CLI override beats profile `0` -> 3 attempts.
    req_counter.store(0, Ordering::SeqCst);
    let out = env.run(&["remote", "test", "dav-retry-0", "--max-retries", "2"]);
    assert!(!out.status.success());
    assert_eq!(
        req_counter.load(Ordering::SeqCst),
        3,
        "CLI --max-retries 2 must override profile max_retries=0 (1 initial + 2 retries)"
    );

    // (c) `remote test dav-retry-2 --max-retries 0` CLI override beats profile `2` -> 1 attempt.
    req_counter.store(0, Ordering::SeqCst);
    let out = env.run(&["remote", "test", "dav-retry-2", "--max-retries", "0"]);
    assert!(!out.status.success());
    assert_eq!(
        req_counter.load(Ordering::SeqCst),
        1,
        "CLI --max-retries 0 must override profile max_retries=2"
    );

    // (d) Create a job referencing `dav-retry-2` and verify `plan`, `sync`, and `sync --dry-run`
    //     all honor `--max-retries 0` override (1 attempt) vs profile `2` (3 attempts).
    let job_create = env.run(&[
        "job",
        "create",
        "Dav-Retry-Job",
        "--mode",
        "two-way",
        "--left",
        &env.right_uri(),
        "--right",
        "webdav://dav-retry-2",
    ]);
    assert!(job_create.status.success(), "{}", stderr_of(&job_create));

    req_counter.store(0, Ordering::SeqCst);
    let plan_zero = env.run(&["plan", "Dav-Retry-Job", "--max-retries", "0"]);
    assert!(!plan_zero.status.success());
    assert_eq!(
        req_counter.load(Ordering::SeqCst),
        1,
        "plan --max-retries 0 must override profile max_retries=2"
    );

    req_counter.store(0, Ordering::SeqCst);
    let sync_zero = env.run(&[
        "sync",
        "Dav-Retry-Job",
        "--non-interactive",
        "--max-retries",
        "0",
    ]);
    assert!(!sync_zero.status.success());
    assert_eq!(
        req_counter.load(Ordering::SeqCst),
        1,
        "sync --max-retries 0 must override profile max_retries=2"
    );

    req_counter.store(0, Ordering::SeqCst);
    let dry_run_zero = env.run(&["sync", "Dav-Retry-Job", "--dry-run", "--max-retries", "0"]);
    assert!(!dry_run_zero.status.success());
    assert_eq!(
        req_counter.load(Ordering::SeqCst),
        1,
        "sync --dry-run --max-retries 0 must forward override to cmd_plan"
    );

    req_counter.store(0, Ordering::SeqCst);
    let plan_profile = env.run(&["plan", "Dav-Retry-Job"]);
    assert!(!plan_profile.status.success());
    assert_eq!(
        req_counter.load(Ordering::SeqCst),
        3,
        "plan without CLI override must apply profile max_retries=2 (3 attempts)"
    );

    // (e) Non-retryable HTTP 403 MUST execute strictly 1 attempt even with `--max-retries 5`.
    status_code.store(403, Ordering::SeqCst);
    req_counter.store(0, Ordering::SeqCst);
    let test_403 = env.run(&["remote", "test", "dav-retry-2", "--max-retries", "5"]);
    assert!(!test_403.status.success());
    assert_eq!(
        req_counter.load(Ordering::SeqCst),
        1,
        "HTTP 403 must NEVER be retried regardless of --max-retries"
    );

    server_task.abort();
}
