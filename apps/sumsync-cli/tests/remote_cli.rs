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

    // --- remote test: Step 8a verifies metadata + secrets, backend pending ----
    let test = env.run_secret(&["remote", "test", "home-nas", "--json"]);
    assert!(
        test.status.success(),
        "remote test failed: {}",
        stderr_of(&test)
    );
    assert_no_secret_leak(&test, SMB_PASSWORD);
    let test_report: Value = serde_json::from_str(stdout_of(&test).trim()).unwrap();
    assert_eq!(test_report["secret_status"], "present");
    assert_eq!(test_report["backend_implemented"], false);
    // `probe` MUST be emitted as an explicit JSON null in Step 8a (stable schema;
    // `docs/specs/remote.md` §8.2.3) — NOT omitted.
    assert_eq!(test_report.get("probe"), Some(&Value::Null));
    assert!(test_report["message"].as_str().unwrap().contains("Step 8e"));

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

    // SFTP via --agent needs no secret -> test succeeds (backend pending).
    let sftp = env.run_secret(&[
        "remote",
        "add",
        "sftp",
        "--name",
        "nas-agent",
        "--host",
        "nas.local",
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
        sftp_test.status.success(),
        "sftp agent test failed: {}",
        stderr_of(&sftp_test)
    );
    let report: Value = serde_json::from_str(stdout_of(&sftp_test).trim()).unwrap();
    assert_eq!(report["secret_status"], "present");
    assert_eq!(report["backend_implemented"], false);
    assert!(report["message"].as_str().unwrap().contains("Step 8b"));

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

    // Configure an SFTP profile (agent auth; no secret needed).
    let add = env.run_secret(&[
        "remote",
        "add",
        "sftp",
        "--name",
        "nas-1",
        "--host",
        "nas.local",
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

    // plan/sync fail closed for remote endpoints until Steps 8b-8e land.
    let plan = env.run(&["plan", "Remote-Job"]);
    assert!(!plan.status.success());
    assert!(stderr_of(&plan).contains("Steps 8b"));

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
