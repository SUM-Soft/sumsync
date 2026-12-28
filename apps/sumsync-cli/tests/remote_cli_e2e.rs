//! Opt-in end-to-end CLI tests (`sumsync` binary) exercising `remote add`, `remote test --json`,
//! `job create`, `plan --json`, `sync --non-interactive --json`, and `remote remove` with an
//! encrypted headless vault (`--vault` / `--keyfile`) against live containerized servers.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "sumsync_remote_cli_e2e_{tag}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sumsync_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sumsync"))
}

fn run_cli(state_db: &Path, args: &[&str], stdin_data: Option<&str>) -> Output {
    let mut cmd = Command::new(sumsync_bin());
    cmd.arg("--state-db").arg(state_db).args(args);
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn sumsync");
    if let Some(data) = stdin_data {
        let mut stdin = child.stdin.take().expect("stdin pipe");
        stdin.write_all(data.as_bytes()).expect("write stdin");
    }
    child.wait_with_output().expect("wait sumsync")
}

fn assert_ok_json(output: &Output, ctx: &str) -> Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "{ctx} failed ({:?}):\nstdout={stdout}\nstderr={stderr}",
        output.status
    );
    let val: Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("{ctx} invalid JSON ({e}):\nstdout={stdout}\nstderr={stderr}"));
    // Guard against internal roadmap leaks in CLI JSON messages.
    if let Some(msg) = val.get("message").and_then(Value::as_str) {
        assert!(
            !msg.contains("Step ") && !msg.contains("v0."),
            "{ctx} leaked roadmap reference in JSON message: {msg}"
        );
    }
    val
}

fn write_keyfile(path: &Path) {
    fs::write(path, "0123456789abcdef0123456789abcdef0123456789abcdef").expect("write keyfile");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600 keyfile");
    }
}

#[test]
#[ignore = "requires live Docker remote containers via scripts/run-remote-docker-e2e.sh"]
#[allow(clippy::too_many_lines)]
fn cli_headless_vault_remote_add_test_plan_sync_remove() {
    let (Ok(s3_ep), Ok(bucket), Ok(ak), Ok(sk)) = (
        std::env::var("SUMSYNC_TEST_S3_ENDPOINT"),
        std::env::var("SUMSYNC_TEST_S3_BUCKET"),
        std::env::var("SUMSYNC_TEST_S3_ACCESS_KEY_ID"),
        std::env::var("SUMSYNC_TEST_S3_SECRET_ACCESS_KEY"),
    ) else {
        eprintln!("skipping cli_headless_vault_remote_add_test_plan_sync_remove: S3 env unset");
        return;
    };
    let region = std::env::var("SUMSYNC_TEST_S3_REGION").unwrap_or_else(|_| "us-east-1".to_owned());

    let state = TempDir::new("state");
    let local = TempDir::new("local");
    let state_db = state.join("state.db");
    let vault = state.join("vault.ssv");
    let keyfile = state.join("vault.key");
    write_keyfile(&keyfile);
    fs::write(local.join("cli-e2e.txt"), b"hello via cli").unwrap();

    let s3_prefix = format!("cli-e2e-{}", std::process::id());
    let add_out = run_cli(
        &state_db,
        &[
            "remote",
            "add",
            "s3",
            "--name",
            "ci-s3",
            "--bucket",
            &bucket,
            "--region",
            &region,
            "--endpoint",
            &s3_ep,
            "--base-prefix",
            &s3_prefix,
            "--access-key-id",
            &ak,
            "--path-style",
            "--allow-insecure-http",
            "--secret-stdin",
            "--vault",
            vault.to_str().unwrap(),
            "--keyfile",
            keyfile.to_str().unwrap(),
            "--json",
        ],
        Some(&format!("{sk}\n")),
    );
    assert_ok_json(&add_out, "remote add s3");

    let test_out = run_cli(
        &state_db,
        &[
            "remote",
            "test",
            "ci-s3",
            "--vault",
            vault.to_str().unwrap(),
            "--keyfile",
            keyfile.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    let test_json = assert_ok_json(&test_out, "remote test ci-s3");
    assert_eq!(test_json["backend_implemented"], true);
    assert_eq!(test_json["probe"]["reachable"], true);
    assert_eq!(test_json["probe"]["preserves_mtime"], false);
    assert_eq!(test_json["probe"]["supports_dir_move"], false);

    let left_uri = format!(
        "local://{}",
        local.path().to_string_lossy().replace('\\', "/")
    );
    let create_out = run_cli(
        &state_db,
        &[
            "job",
            "create",
            "CLI-S3",
            "--mode",
            "two-way",
            "--left",
            &left_uri,
            "--right",
            "s3://ci-s3",
            "--allow-unattended-deletes",
            "--json",
        ],
        None,
    );
    assert_ok_json(&create_out, "job create CLI-S3");

    let sync_out = run_cli(
        &state_db,
        &[
            "sync",
            "CLI-S3",
            "--non-interactive",
            "--vault",
            vault.to_str().unwrap(),
            "--keyfile",
            keyfile.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    let sync_json = assert_ok_json(&sync_out, "sync CLI-S3");
    assert_eq!(sync_json["run"]["status"], "completed");

    // I1 via CLI: immediate re-plan produces 0 actions.
    let plan_out = run_cli(
        &state_db,
        &[
            "plan",
            "CLI-S3",
            "--vault",
            vault.to_str().unwrap(),
            "--keyfile",
            keyfile.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    let plan_json = assert_ok_json(&plan_out, "re-plan CLI-S3");
    assert_eq!(
        plan_json["plan"]["actions"].as_array().map(Vec::len),
        Some(0),
        "I1 violation on CLI re-plan: {plan_json}"
    );

    // Cleanup job + remote profile.
    let del_out = run_cli(
        &state_db,
        &["job", "delete", "CLI-S3", "--yes", "--json"],
        None,
    );
    assert_ok_json(&del_out, "job delete CLI-S3");
    let rm_out = run_cli(
        &state_db,
        &[
            "remote",
            "remove",
            "ci-s3",
            "--vault",
            vault.to_str().unwrap(),
            "--keyfile",
            keyfile.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_ok_json(&rm_out, "remote remove ci-s3");
}

#[test]
#[ignore = "requires live Docker remote containers via scripts/run-remote-docker-e2e.sh"]
#[allow(clippy::too_many_lines)]
fn cli_headless_vault_remote_versions_list_and_restore_e2e() {
    let (Ok(s3_ep), Ok(bucket), Ok(ak), Ok(sk)) = (
        std::env::var("SUMSYNC_TEST_S3_ENDPOINT"),
        std::env::var("SUMSYNC_TEST_S3_BUCKET"),
        std::env::var("SUMSYNC_TEST_S3_ACCESS_KEY_ID"),
        std::env::var("SUMSYNC_TEST_S3_SECRET_ACCESS_KEY"),
    ) else {
        eprintln!("skipping cli_headless_vault_remote_versions_list_and_restore_e2e: S3 env unset");
        return;
    };
    let region = std::env::var("SUMSYNC_TEST_S3_REGION").unwrap_or_else(|_| "us-east-1".to_owned());

    let state = TempDir::new("versions-state");
    let local = TempDir::new("versions-local");
    let state_db = state.join("state.db");
    let vault = state.join("vault.ssv");
    let keyfile = state.join("vault.key");
    write_keyfile(&keyfile);

    let s3_prefix = format!("cli-versions-e2e-{}", std::process::id());
    let add_out = run_cli(
        &state_db,
        &[
            "remote",
            "add",
            "s3",
            "--name",
            "ci-s3-ver",
            "--bucket",
            &bucket,
            "--region",
            &region,
            "--endpoint",
            &s3_ep,
            "--base-prefix",
            &s3_prefix,
            "--access-key-id",
            &ak,
            "--path-style",
            "--allow-insecure-http",
            "--secret-stdin",
            "--vault",
            vault.to_str().unwrap(),
            "--keyfile",
            keyfile.to_str().unwrap(),
            "--json",
        ],
        Some(&format!("{sk}\n")),
    );
    assert_ok_json(&add_out, "remote add ci-s3-ver");

    let left_uri = format!(
        "local://{}",
        local.path().to_string_lossy().replace('\\', "/")
    );
    let create_out = run_cli(
        &state_db,
        &[
            "job",
            "create",
            "CLI-S3-Versions",
            "--mode",
            "two-way",
            "--left",
            &left_uri,
            "--right",
            "s3://ci-s3-ver",
            "--versioning",
            "trash:30d",
            "--json",
        ],
        None,
    );
    assert_ok_json(&create_out, "job create CLI-S3-Versions");

    // Run 1: seed v1 locally and sync to S3.
    fs::write(local.join("doc.txt"), b"s3-version-v1").unwrap();
    let sync1 = run_cli(
        &state_db,
        &[
            "sync",
            "CLI-S3-Versions",
            "--non-interactive",
            "--vault",
            vault.to_str().unwrap(),
            "--keyfile",
            keyfile.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(
        assert_ok_json(&sync1, "sync 1")["run"]["status"],
        "completed"
    );

    // Run 2: overwrite locally with v2 and sync -> S3 preserves v1 in `.sumsync-versions`.
    fs::write(local.join("doc.txt"), b"s3-version-v2-updated").unwrap();
    let sync2 = run_cli(
        &state_db,
        &[
            "sync",
            "CLI-S3-Versions",
            "--non-interactive",
            "--vault",
            vault.to_str().unwrap(),
            "--keyfile",
            keyfile.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(
        assert_ok_json(&sync2, "sync 2")["run"]["status"],
        "completed"
    );

    // 1. `versions list` across both sides surfaces the S3 snapshot.
    let list_both = run_cli(
        &state_db,
        &[
            "versions",
            "list",
            "CLI-S3-Versions",
            "--vault",
            vault.to_str().unwrap(),
            "--keyfile",
            keyfile.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    let list_both_json = assert_ok_json(&list_both, "versions list both");
    let snaps = list_both_json["snapshots"].as_array().expect("snapshots");
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0]["side"], "right");
    assert_eq!(snaps[0]["rel_path"], "doc.txt");

    // 2. `versions list --side right` surfaces the S3 snapshot.
    let list_right = run_cli(
        &state_db,
        &[
            "versions",
            "list",
            "CLI-S3-Versions",
            "--side",
            "right",
            "--vault",
            vault.to_str().unwrap(),
            "--keyfile",
            keyfile.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    let list_right_json = assert_ok_json(&list_right, "versions list right");
    assert_eq!(list_right_json["snapshots"].as_array().unwrap().len(), 1);

    // 3. `versions restore --side right --overwrite` atomically restores v1 onto S3 and preserves v2.
    let restore_ow = run_cli(
        &state_db,
        &[
            "versions",
            "restore",
            "CLI-S3-Versions",
            "doc.txt",
            "--side",
            "right",
            "--overwrite",
            "--vault",
            vault.to_str().unwrap(),
            "--keyfile",
            keyfile.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    let restore_json = assert_ok_json(&restore_ow, "versions restore --side right --overwrite");
    assert_eq!(restore_json["side"], "right");
    assert_eq!(restore_json["overwritten"], true);
    assert_eq!(restore_json["original_snapshot_intact"], true);
    assert!(
        restore_json["preserved_existing_path"]
            .as_str()
            .is_some_and(|p| p.starts_with(".sumsync-versions/"))
    );

    // Cleanup job + profile.
    let del_out = run_cli(
        &state_db,
        &["job", "delete", "CLI-S3-Versions", "--yes", "--json"],
        None,
    );
    assert_ok_json(&del_out, "job delete CLI-S3-Versions");
    let rm_out = run_cli(
        &state_db,
        &[
            "remote",
            "remove",
            "ci-s3-ver",
            "--vault",
            vault.to_str().unwrap(),
            "--keyfile",
            keyfile.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_ok_json(&rm_out, "remote remove ci-s3-ver");
}
