//! End-to-end subprocess integration tests for the `sumsync` CLI binary (`apps/sumsync-cli`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use sumsync_model::{
    Action, EntryKind, ExpectedEntryState, JournalStatus, RelPath, RemoteItemMetadata, Side,
};
use sumsync_runner::OsJobLock;
use sumsync_state::{EndpointCursor, NewJournalEntry, RunStatus, StateStore, UpsertRemoteItem};
use uuid::Uuid;

struct CliTestEnv {
    root: PathBuf,
    left: PathBuf,
    right: PathBuf,
    state_db: PathBuf,
}

impl CliTestEnv {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("sumsync-cli-{name}-{}", Uuid::new_v4()));
        let left = root.join("left");
        let right = root.join("right");
        let state_db = root.join("state").join("state.db");
        fs::create_dir_all(&left).unwrap();
        fs::create_dir_all(&right).unwrap();
        Self {
            root,
            left,
            right,
            state_db,
        }
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_sumsync"))
            .arg("--state-db")
            .arg(&self.state_db)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .expect("failed to spawn sumsync binary")
    }

    fn left_uri(&self) -> String {
        let p = self.left.to_string_lossy().replace('\\', "/");
        if p.starts_with('/') {
            format!("local://{p}")
        } else {
            format!("local:///{p}")
        }
    }

    fn right_uri(&self) -> String {
        let p = self.right.to_string_lossy().replace('\\', "/");
        if p.starts_with('/') {
            format!("local://{p}")
        } else {
            format!("local:///{p}")
        }
    }
}

impl Drop for CliTestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn write_file(base: &Path, rel: &str, bytes: &[u8]) {
    let full = base.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(full, bytes).unwrap();
}

#[test]
fn cli_job_crud_plan_sync_and_audit_end_to_end() {
    let env = CliTestEnv::new("e2e");
    write_file(&env.left, "notes.txt", b"hello cli");
    write_file(&env.left, "node_modules/ignored.js", b"ignored");

    let left_uri = env.left_uri();
    let right_uri = env.right_uri();

    // 1. Create a two-way job with exclude glob and trash versioning.
    let create_out = env.run(&[
        "job",
        "create",
        "Home-Backup",
        "--mode",
        "two-way",
        "--left",
        &left_uri,
        "--right",
        &right_uri,
        "--exclude",
        "**/node_modules/**",
        "--versioning",
        "trash:30d",
        "--json",
    ]);
    assert!(
        create_out.status.success(),
        "job create failed: {}",
        String::from_utf8_lossy(&create_out.stderr)
    );
    let created: Value = serde_json::from_slice(&create_out.stdout).unwrap();
    assert_eq!(created["job"]["name"], "Home-Backup");

    // 2. `job list --json` and `job show --json`.
    let list_out = env.run(&["job", "list", "--json"]);
    assert!(list_out.status.success());
    let jobs: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(jobs.as_array().unwrap().len(), 1);

    let show_out = env.run(&["job", "show", "Home-Backup", "--json"]);
    assert!(show_out.status.success());
    let shown: Value = serde_json::from_slice(&show_out.stdout).unwrap();
    assert_eq!(shown["job"]["name"], "Home-Backup");
    assert_eq!(shown["baseline_entries"], 0);

    // 3. `plan --json` previews copy of `notes.txt` (excluding `node_modules`) without modifying Right.
    let plan_out = env.run(&["plan", "Home-Backup", "--json"]);
    assert!(
        plan_out.status.success(),
        "plan failed: {}",
        String::from_utf8_lossy(&plan_out.stderr)
    );
    let plan_json: Value = serde_json::from_slice(&plan_out.stdout).unwrap();
    assert_eq!(plan_json["dry_run"], true);
    assert_eq!(plan_json["summary"]["copies"], 1);
    assert!(!env.right.join("notes.txt").exists());

    // 4. `sync --dry-run --json` also leaves Right untouched.
    let dry_out = env.run(&["sync", "Home-Backup", "--dry-run", "--json"]);
    assert!(dry_out.status.success());
    assert!(!env.right.join("notes.txt").exists());

    // 5. Real `sync --json` copies `notes.txt`, skips `node_modules`, and returns `run_id`.
    let sync_out = env.run(&["sync", "Home-Backup", "--json"]);
    assert!(
        sync_out.status.success(),
        "sync failed: {}",
        String::from_utf8_lossy(&sync_out.stderr)
    );
    let sync_json: Value = serde_json::from_slice(&sync_out.stdout).unwrap();
    let run_id = sync_json["run"]["run_id"].as_str().unwrap().to_owned();
    assert_eq!(sync_json["run"]["status"], "completed");
    assert_eq!(sync_json["run"]["counters"]["files_copied"], 1);
    assert_eq!(fs::read(env.right.join("notes.txt")).unwrap(), b"hello cli");
    assert!(!env.right.join("node_modules/ignored.js").exists());
    // Issue #88: the excluded directory itself must never be created on the target.
    assert!(!env.right.join("node_modules").exists());

    // 6. `audit <run-id> --json` and human-readable `audit <run-id>`.
    let audit_json_out = env.run(&["audit", &run_id, "--json"]);
    assert!(
        audit_json_out.status.success(),
        "audit --json failed: {}",
        String::from_utf8_lossy(&audit_json_out.stderr)
    );
    let audit_json: Value = serde_json::from_slice(&audit_json_out.stdout).unwrap();
    assert_eq!(audit_json["run"]["run_id"], run_id);
    assert!(
        audit_json["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["rel_path"] == "notes.txt" && e["outcome"] == "executed")
    );

    let audit_text_out = env.run(&["audit", &run_id]);
    assert!(audit_text_out.status.success());
    let audit_text = String::from_utf8_lossy(&audit_text_out.stdout);
    assert!(audit_text.contains(&run_id));
    assert!(audit_text.contains("notes.txt"));

    // 7. Re-planning immediately reports 0 actions (idempotency).
    let second_plan_out = env.run(&["plan", "Home-Backup", "--json"]);
    assert!(second_plan_out.status.success());
    let second_plan_json: Value = serde_json::from_slice(&second_plan_out.stdout).unwrap();
    assert_eq!(second_plan_json["summary"]["actions"], 0);
}

#[test]
fn cli_sync_progress_on_piped_stderr_is_plain_and_never_pollutes_json() {
    let env = CliTestEnv::new("progress");
    let left_uri = env.left_uri();
    let right_uri = env.right_uri();
    let create = env.run(&[
        "job",
        "create",
        "Progress-Job",
        "--mode",
        "two-way",
        "--left",
        &left_uri,
        "--right",
        &right_uri,
    ]);
    assert!(create.status.success());

    let sync = |file: &str, args: &[&str]| {
        write_file(&env.left, file, &vec![7_u8; 600 * 1024]);
        let mut full = vec!["sync", "Progress-Job"];
        full.extend_from_slice(args);
        let out = env.run(&full);
        assert!(
            out.status.success(),
            "sync failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        (
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        )
    };

    // Even an explicit `bar` request degrades to lines when stderr is a pipe.
    let (_, stderr) = sync("a.bin", &["--progress", "bar"]);
    assert!(!stderr.contains(['\r', '\u{1b}']), "{stderr:?}");
    assert!(
        stderr.contains("[progress] sync 1/1 (100.0%) | 600.0 KiB/600.0 KiB"),
        "{stderr:?}"
    );
    assert!(!stderr.contains("[op #"), "{stderr:?}");

    let (_, stderr) = sync("b.bin", &["--progress", "never"]);
    assert!(stderr.is_empty(), "{stderr:?}");

    let (stdout, stderr) = sync("c.bin", &["--progress", "plain", "--json"]);
    serde_json::from_str::<Value>(&stdout).unwrap();
    assert!(stderr.is_empty(), "{stderr:?}");
}

#[test]
fn cli_exclude_slash_suffix_patterns_never_create_empty_excluded_dirs() {
    // Issue #88: `**/dir/**` excludes must suppress the directory itself on the target,
    // not just its descendants. Covers both the canonical `**/dir/**` form and the
    // bare-directory `**/dir` form documented in `docs/specs/cli.md` §11.
    let env = CliTestEnv::new("exclude-dir-subtree");
    write_file(&env.left, "keep.txt", b"keep");
    write_file(&env.left, "node_modules/pkg/index.js", b"dep");
    write_file(&env.left, ".git/HEAD", b"ref: refs/heads/main");
    write_file(&env.left, "vendor/lib.rb", b"lib");

    let left_uri = env.left_uri();
    let right_uri = env.right_uri();
    let create = env.run(&[
        "job",
        "create",
        "Exclude-Dir-Job",
        "--mode",
        "two-way",
        "--left",
        &left_uri,
        "--right",
        &right_uri,
        "--exclude",
        "**/node_modules/**",
        "--exclude",
        "**/.git/**",
        "--exclude",
        "**/vendor",
        "--versioning",
        "trash:30d",
        "--json",
    ]);
    assert!(
        create.status.success(),
        "job create failed: {}",
        String::from_utf8_lossy(&create.stderr)
    );

    let sync = env.run(&["sync", "Exclude-Dir-Job", "--json"]);
    assert!(
        sync.status.success(),
        "sync failed: {}",
        String::from_utf8_lossy(&sync.stderr)
    );

    // Only `keep.txt` reaches the target.
    assert_eq!(fs::read(env.right.join("keep.txt")).unwrap(), b"keep");
    // No excluded directory (empty or otherwise) is created on the target.
    assert!(!env.right.join("node_modules").exists());
    assert!(!env.right.join(".git").exists());
    assert!(!env.right.join("vendor").exists());
}

#[test]
fn cli_plan_and_sync_report_user_excluded_scan_counts() {
    // Issue #103: `[scan]` progress lines and the `PlanReport` scan summary must surface
    // the user-`FilterRules`-excluded subset of planner-visible entries per side, while
    // zero-exclusion sides keep the clean existing format.
    let env = CliTestEnv::new("scan-excluded-counts");
    write_file(&env.left, "keep.txt", b"keep");
    write_file(&env.left, "tool.exe", b"binary");
    write_file(&env.left, "node_modules/pkg/index.js", b"dep");

    let create = env.run(&[
        "job",
        "create",
        "Scan-Count-Job",
        "--mode",
        "two-way",
        "--left",
        &env.left_uri(),
        "--right",
        &env.right_uri(),
        "--exclude",
        "**/*.exe",
        "--exclude",
        "**/node_modules/**",
        "--json",
    ]);
    assert!(
        create.status.success(),
        "job create failed: {}",
        String::from_utf8_lossy(&create.stderr)
    );

    // The scan prunes the excluded `node_modules` subtree (issue #104): it reports the
    // bare directory entry and never descends. Left planner-visible: keep.txt, tool.exe,
    // node_modules = 3 scanned; excluded: tool.exe (*.exe glob) and node_modules
    // (/**-derived directory exclude) = 2. Right is empty.

    // 1. Human-readable `plan`: stderr progress lines carry the parenthetical only on
    //    the side with exclusions; stdout carries the concise `Scanned:` summary line.
    let plan = env.run(&["plan", "Scan-Count-Job"]);
    assert!(
        plan.status.success(),
        "plan failed: {}",
        String::from_utf8_lossy(&plan.stderr)
    );
    let plan_stderr = String::from_utf8_lossy(&plan.stderr);
    assert!(
        plan_stderr.contains("[scan] Left: 3 entries (2 excluded by filters)"),
        "missing excluded-count scan line: {plan_stderr}"
    );
    assert!(
        plan_stderr.contains("[scan] Right: 0 entries"),
        "zero-exclusion side must keep the clean format: {plan_stderr}"
    );
    let plan_stdout = String::from_utf8_lossy(&plan.stdout);
    assert!(
        plan_stdout.contains("  Scanned: Left 3 (2 excluded by filters), Right 0"),
        "missing Scanned summary line: {plan_stdout}"
    );
    // The existing `Summary: ...` line stays intact.
    assert!(
        plan_stdout.contains("  Summary: "),
        "missing summary line: {plan_stdout}"
    );

    // 2. `plan --json`: additive `scan.left` / `scan.right` counts, stderr stays quiet.
    let plan_json_out = env.run(&["plan", "Scan-Count-Job", "--json"]);
    assert!(plan_json_out.status.success());
    assert!(
        plan_json_out.stderr.is_empty(),
        "--json stderr must stay quiet: {}",
        String::from_utf8_lossy(&plan_json_out.stderr)
    );
    let plan_json: Value = serde_json::from_slice(&plan_json_out.stdout).unwrap();
    assert_eq!(plan_json["scan"]["left"]["entries_scanned"], 3);
    assert_eq!(plan_json["scan"]["left"]["entries_excluded"], 2);
    assert_eq!(plan_json["scan"]["right"]["entries_scanned"], 0);
    assert_eq!(plan_json["scan"]["right"]["entries_excluded"], 0);

    // 3. `sync --dry-run --json` reports the same scan counts with clean stderr.
    let dry = env.run(&["sync", "Scan-Count-Job", "--dry-run", "--json"]);
    assert!(dry.status.success());
    assert!(
        dry.stderr.is_empty(),
        "--dry-run --json stderr must stay quiet: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_json: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_json["scan"]["left"]["entries_scanned"], 3);
    assert_eq!(dry_json["scan"]["left"]["entries_excluded"], 2);
    assert_eq!(dry_json["scan"]["right"]["entries_scanned"], 0);
    assert_eq!(dry_json["scan"]["right"]["entries_excluded"], 0);

    // 4. Human-readable `sync` shows the same parenthetical on stderr, and only the
    //    in-scope file reaches the target (the bare excluded directory entry stays in the
    //    snapshot for I2/I10 ancestor protection but never synchronizes).
    let sync = env.run(&["sync", "Scan-Count-Job"]);
    assert!(
        sync.status.success(),
        "sync failed: {}",
        String::from_utf8_lossy(&sync.stderr)
    );
    let sync_stderr = String::from_utf8_lossy(&sync.stderr);
    assert!(
        sync_stderr.contains("[scan] Left: 3 entries (2 excluded by filters)"),
        "missing excluded-count scan line: {sync_stderr}"
    );
    assert!(env.right.join("keep.txt").exists());
    assert!(!env.right.join("tool.exe").exists());
    assert!(!env.right.join("node_modules").exists());
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_enforces_mirror_confirmation_and_rejects_forbidden_override_combo() {
    let env = CliTestEnv::new("guards");
    let left_uri = env.left_uri();
    let right_uri = env.right_uri();

    // 1. Mirror creation WITHOUT `--confirm-mirror-destructive` (non-TTY stdin) MUST fail.
    let denied = env.run(&[
        "job",
        "create",
        "Mirror-Job",
        "--mode",
        "mirror",
        "--left",
        &left_uri,
        "--right",
        &right_uri,
    ]);
    assert!(
        !denied.status.success(),
        "mirror creation without confirmation should have failed"
    );
    let denied_err = String::from_utf8_lossy(&denied.stderr);
    assert!(denied_err.contains("--confirm-mirror-destructive"));

    // Confirm no job was persisted.
    let list_empty = env.run(&["job", "list", "--json"]);
    assert_eq!(
        serde_json::from_slice::<Value>(&list_empty.stdout)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // 2. Mirror creation WITH `--confirm-mirror-destructive` succeeds.
    let created = env.run(&[
        "job",
        "create",
        "Mirror-Job",
        "--mode",
        "mirror",
        "--left",
        &left_uri,
        "--right",
        &right_uri,
        "--max-delete-count",
        "1",
        "--max-delete-percent",
        "100",
        "--confirm-mirror-destructive",
    ]);
    assert!(
        created.status.success(),
        "mirror creation with confirmation failed: {}",
        String::from_utf8_lossy(&created.stderr)
    );

    // 3. Combining `--force-delete-override` with `--non-interactive` MUST be rejected!
    let forbidden = env.run(&[
        "sync",
        "Mirror-Job",
        "--non-interactive",
        "--force-delete-override",
    ]);
    assert!(
        !forbidden.status.success(),
        "combining --non-interactive and --force-delete-override must fail"
    );
    let forbidden_err = String::from_utf8_lossy(&forbidden.stderr);
    assert!(forbidden_err.contains("--force-delete-override"));
    assert!(forbidden_err.contains("--non-interactive"));

    // 4. Non-TTY stdin MUST reject interactive-only overrides even without `--non-interactive`.
    let non_tty_force = env.run(&["sync", "Mirror-Job", "--force-delete-override"]);
    assert!(
        !non_tty_force.status.success(),
        "non-TTY stdin must reject --force-delete-override"
    );
    let non_tty_force_err = String::from_utf8_lossy(&non_tty_force.stderr);
    assert!(non_tty_force_err.contains("--force-delete-override"));
    assert!(non_tty_force_err.contains("non-TTY"));

    let non_tty_empty = env.run(&["sync", "Mirror-Job", "--confirm-empty-root"]);
    assert!(
        !non_tty_empty.status.success(),
        "non-TTY stdin must reject --confirm-empty-root"
    );
    assert!(String::from_utf8_lossy(&non_tty_empty.stderr).contains("--confirm-empty-root"));

    // 5. Verify deletes are blocked under both DeleteThresholdExceeded and default
    //    `allow_unattended_deletes = false` on non-TTY stdin, and succeed once explicitly allowed.
    write_file(&env.left, "keep.txt", b"keep");
    write_file(&env.right, "keep.txt", b"keep");
    write_file(&env.right, "del1.txt", b"d1");
    write_file(&env.right, "del2.txt", b"d2");

    let blocked = env.run(&["sync", "Mirror-Job"]);
    assert!(!blocked.status.success());
    let blocked_err = String::from_utf8_lossy(&blocked.stderr);
    assert!(
        blocked_err.contains("delete threshold exceeded")
            && blocked_err.contains("unattended deletes"),
        "expected both DeleteThresholdExceeded and UnattendedDeletesDisabled: {blocked_err}"
    );
    assert!(env.right.join("del1.txt").exists());
    assert!(env.right.join("del2.txt").exists());

    // Raise delete threshold & explicitly enable unattended deletes -> succeeds (versioned in trash).
    assert!(
        env.run(&[
            "job",
            "update",
            "Mirror-Job",
            "--max-delete-count",
            "10",
            "--allow-unattended-deletes",
        ])
        .status
        .success()
    );
    let allowed = env.run(&["sync", "Mirror-Job"]);
    assert!(
        allowed.status.success(),
        "sync with explicit unattended delete policy failed: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    assert!(!env.right.join("del1.txt").exists());
    assert!(!env.right.join("del2.txt").exists());
    assert!(env.right.join("keep.txt").exists());
    assert!(env.right.join(".sumsync-versions").exists());
}

fn collect_files_recursive(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if !dir.exists() {
        return files;
    }
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(collect_files_recursive(&path));
        } else {
            files.push(path);
        }
    }
    files.sort();
    files
}

fn create_local_two_way_job(env: &CliTestEnv, name: &str) -> String {
    let left_uri = env.left_uri();
    let right_uri = env.right_uri();
    let out = env.run(&[
        "job",
        "create",
        name,
        "--mode",
        "two-way",
        "--left",
        &left_uri,
        "--right",
        &right_uri,
        "--versioning",
        "trash:30d",
        "--json",
    ]);
    assert!(
        out.status.success(),
        "job create '{name}' failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    json["job"]["job_id"].as_str().unwrap().to_owned()
}

fn seed_remote_cursor_and_index(state_db: &Path, job_id: &str) {
    let mut store = StateStore::open(state_db).unwrap();
    let lease = store
        .acquire_lease(job_id, "test-seed:1:uuid", 30_000, 1_000)
        .unwrap();
    let cursor = EndpointCursor {
        job_id: job_id.to_owned(),
        side: Side::Right,
        delta_cursor: Some("delta-token-1".to_owned()),
        root_item_id: Some("root-1".to_owned()),
        root_fingerprint: Some("fp-1".to_owned()),
        last_full_scan_ms: Some(1_000),
    };
    let remote_item = UpsertRemoteItem {
        item_id: "item-1".to_owned(),
        parent_id: Some("root-1".to_owned()),
        name: "doc.txt".to_owned(),
        rel_path: Some(RelPath::new("doc.txt").unwrap()),
        metadata: RemoteItemMetadata {
            kind: EntryKind::File,
            size: 10,
            mtime_ms: 1_000,
            file_id: Some("item-1".to_owned()),
            etag: Some("etag-1".to_owned()),
            ctag: None,
            hash: None,
            symlink_target: None,
            unix_mode: None,
        },
    };
    store
        .commit_remote_index_delta(
            &lease,
            Side::Right,
            true,
            &[remote_item],
            &[],
            Some(&cursor),
        )
        .unwrap();
    store.release_lease(&lease).unwrap();
}

fn assert_job_state_cascaded(state_db: &Path, deleted_id: &str, run_id: &str, sibling_id: &str) {
    let store = StateStore::open(state_db).unwrap();
    assert!(store.get_job(deleted_id).unwrap().is_none());
    assert!(store.get_job_lock(deleted_id).unwrap().is_none());
    assert!(
        store
            .get_endpoint_cursor(deleted_id, Side::Right)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .load_remote_item_index(deleted_id, Side::Right)
            .unwrap()
            .len(),
        0
    );
    assert_eq!(store.count_baseline_entries(deleted_id).unwrap(), 0);
    assert_eq!(store.list_sync_runs(deleted_id, None).unwrap().len(), 0);
    assert!(store.get_sync_run(run_id).unwrap().is_none());
    assert_eq!(store.list_audit_events(run_id, None).unwrap().len(), 0);
    assert_eq!(store.list_journal_entries_for_run(run_id).unwrap().len(), 0);
    assert!(store.get_job(sibling_id).unwrap().is_some());
}

fn seed_journal_entry(state_db: &Path, job_id: &str, status: JournalStatus, now_ms: i64) {
    let mut store = StateStore::open(state_db).unwrap();
    let lease = store
        .acquire_lease(job_id, "crashed-host:1:uuid", 30_000, now_ms)
        .unwrap();
    let run_id = Uuid::new_v4().to_string();
    store
        .start_sync_run(&lease, &run_id, RunStatus::Running, now_ms)
        .unwrap();
    let entry = NewJournalEntry {
        run_id,
        op_index: 0,
        op_id: Uuid::new_v4().to_string(),
        action_group_id: None,
        resumed_from_op_id: None,
        rel_path: RelPath::new("important.txt").unwrap(),
        action: Action::Copy {
            from: Side::Left,
            to: Side::Right,
            path: RelPath::new("important.txt").unwrap(),
            expected_target: ExpectedEntryState::absent(),
            action_group_id: None,
        },
        status,
        source_pre_state: None,
        target_pre_state: None,
        expected_size: Some(11),
        expected_hash: None,
        upload_session_url_enc: (status == JournalStatus::Resumable).then(|| vec![1, 2, 3, 4]),
        session_expires_ms: (status == JournalStatus::Resumable).then_some(999_999_999),
        bytes_transferred: 4,
        total_bytes: 11,
        last_error: (status == JournalStatus::Aborted).then(|| "cancelled".to_owned()),
        updated_at_ms: now_ms + 1,
    };
    store.insert_journal_entries(&lease, &[entry]).unwrap();
    store.release_lease(&lease).unwrap();
}

#[test]
fn cli_job_delete_cascades_sqlite_state_cleans_lock_and_preserves_endpoints() {
    let env = CliTestEnv::new("delete-cascade");
    write_file(&env.left, "doc.txt", b"v1 content");

    let target_id = create_local_two_way_job(&env, "Target-Job");
    let sibling_id = create_local_two_way_job(&env, "Sibling-Job");

    // Run initial sync, then overwrite on Left and sync again to produce `.sumsync-versions` snapshot.
    let sync1 = env.run(&["sync", "Target-Job", "--json"]);
    assert!(
        sync1.status.success(),
        "sync1 failed: {}",
        String::from_utf8_lossy(&sync1.stderr)
    );
    let sync1_json: Value = serde_json::from_slice(&sync1.stdout).unwrap();
    let run1_id = sync1_json["run"]["run_id"].as_str().unwrap().to_owned();

    write_file(&env.left, "doc.txt", b"v2 updated content with more bytes");
    let sync2 = env.run(&["sync", "Target-Job", "--json"]);
    assert!(
        sync2.status.success(),
        "sync2 failed: {}",
        String::from_utf8_lossy(&sync2.stderr)
    );

    let version_files_before = collect_files_recursive(&env.right.join(".sumsync-versions"));
    assert!(
        !version_files_before.is_empty(),
        "expected .sumsync-versions snapshot to exist before job delete"
    );
    let version_snapshot_contents: Vec<(PathBuf, Vec<u8>)> = version_files_before
        .iter()
        .map(|p| (p.clone(), fs::read(p).unwrap()))
        .collect();

    // Populate `endpoint_cursors` and `remote_item_index` so every cascaded child table has data.
    seed_remote_cursor_and_index(&env.state_db, &target_id);

    let locks_dir = OsJobLock::locks_dir_for_db(&env.state_db).unwrap();
    let target_lock_path = locks_dir.join(format!("{target_id}.lock"));
    assert!(
        target_lock_path.exists(),
        "expected lock file {} to exist after sync",
        target_lock_path.display()
    );

    // Delete Target-Job by name with `--yes --json`.
    let del_out = env.run(&["job", "delete", "Target-Job", "--yes", "--json"]);
    assert!(
        del_out.status.success(),
        "job delete failed: {}",
        String::from_utf8_lossy(&del_out.stderr)
    );
    let report: Value = serde_json::from_slice(&del_out.stdout).unwrap();
    assert_eq!(report["job_id"], target_id);
    assert_eq!(report["job_name"], "Target-Job");
    assert_eq!(report["deleted"], true);
    assert_eq!(report["endpoint_files_touched"], false);
    assert!(report["baseline_entries_removed"].as_u64().unwrap() >= 1);
    assert!(report["sync_runs_removed"].as_u64().unwrap() >= 2);
    assert_eq!(report["discarded_recovery_entries"], 0);
    assert_eq!(report["forced"], false);
    assert_eq!(report["lock_file_removed"], true);
    assert!(!target_lock_path.exists());

    assert_job_state_cascaded(&env.state_db, &target_id, &run1_id, &sibling_id);

    // Verify Left, Right, and `.sumsync-versions` files are completely untouched.
    assert_eq!(
        fs::read(env.left.join("doc.txt")).unwrap(),
        b"v2 updated content with more bytes"
    );
    assert_eq!(
        fs::read(env.right.join("doc.txt")).unwrap(),
        b"v2 updated content with more bytes"
    );
    for (path, expected_bytes) in &version_snapshot_contents {
        assert!(
            path.exists(),
            "version snapshot {} disappeared",
            path.display()
        );
        assert_eq!(&fs::read(path).unwrap(), expected_bytes);
    }

    // Delete Sibling-Job by `job_id` in human-readable mode (no `--json`).
    let del_sibling = env.run(&["job", "delete", &sibling_id, "--yes"]);
    assert!(
        del_sibling.status.success(),
        "job delete by job_id failed: {}",
        String::from_utf8_lossy(&del_sibling.stderr)
    );
    let del_sibling_stdout = String::from_utf8_lossy(&del_sibling.stdout);
    assert!(del_sibling_stdout.contains("Sibling-Job"));
    assert!(del_sibling_stdout.contains("untouched"));
    assert!(!locks_dir.join(format!("{sibling_id}.lock")).exists());

    // Deleting a nonexistent job fails cleanly without creating a lock file.
    let missing_out = env.run(&["job", "delete", "does-not-exist", "--yes"]);
    assert!(!missing_out.status.success());
    assert!(String::from_utf8_lossy(&missing_out.stderr).contains("job not found"));
    assert!(!locks_dir.join("does-not-exist.lock").exists());
}

#[test]
fn cli_job_delete_refuses_non_interactive_without_yes() {
    let env = CliTestEnv::new("delete-no-yes");
    write_file(&env.left, "alpha.txt", b"alpha");
    let job_id = create_local_two_way_job(&env, "Protected-Job");
    assert!(env.run(&["sync", "Protected-Job"]).status.success());

    // Without `--yes` on non-TTY stdin (`Stdio::null()`), deletion MUST fail closed.
    let denied = env.run(&["job", "delete", "Protected-Job"]);
    assert!(
        !denied.status.success(),
        "job delete without --yes should fail in non-interactive mode"
    );
    let stderr = String::from_utf8_lossy(&denied.stderr);
    assert!(stderr.contains("--yes"), "stderr missing --yes: {stderr}");
    assert!(
        stderr.contains("3-way baseline"),
        "stderr missing baseline warning: {stderr}"
    );
    assert!(
        stderr.contains("audit history"),
        "stderr missing audit history warning: {stderr}"
    );
    assert!(
        stderr.contains("untouched"),
        "stderr missing untouched files reassurance: {stderr}"
    );

    // Passing `--force` without `--yes` in non-interactive mode MUST still fail closed.
    let denied_force = env.run(&["job", "delete", "Protected-Job", "--force"]);
    assert!(
        !denied_force.status.success(),
        "--force must not bypass non-interactive confirmation without --yes"
    );
    assert!(String::from_utf8_lossy(&denied_force.stderr).contains("--yes"));

    // Job and baseline must remain untouched.
    let store = StateStore::open(&env.state_db).unwrap();
    assert!(store.get_job(&job_id).unwrap().is_some());
    assert_eq!(store.count_baseline_entries(&job_id).unwrap(), 1);
}

#[test]
fn cli_job_delete_refuses_while_os_lock_or_sqlite_lease_is_held() {
    let env = CliTestEnv::new("delete-locks");
    write_file(&env.left, "locked.txt", b"data");
    let job_id = create_local_two_way_job(&env, "Locked-Job");
    assert!(env.run(&["sync", "Locked-Job"]).status.success());

    let locks_dir = OsJobLock::locks_dir_for_db(&env.state_db).unwrap();
    let lock_path = locks_dir.join(format!("{job_id}.lock"));

    // 1. Active Layer-1 OS exclusive lock held -> MUST fail even with `--yes --force`.
    {
        let _held_os_lock = OsJobLock::acquire(&locks_dir, &job_id).unwrap();
        let blocked = env.run(&["job", "delete", "Locked-Job", "--yes", "--force"]);
        assert!(
            !blocked.status.success(),
            "job delete must fail while OS exclusive lock is held"
        );
        let stderr = String::from_utf8_lossy(&blocked.stderr);
        assert!(
            stderr.contains("already running"),
            "unexpected stderr for OS lock contention: {stderr}"
        );
        assert!(lock_path.exists());
    }

    // 2. Active, unexpired Layer-2 SQLite lease held (without OS lock) -> MUST fail without `--force`.
    let now_ms = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let lease = {
        let mut store = StateStore::open(&env.state_db).unwrap();
        store
            .acquire_lease(&job_id, "active-host:4242:lease-uuid", 60_000, now_ms)
            .unwrap()
    };
    {
        let blocked = env.run(&["job", "delete", "Locked-Job", "--yes"]);
        assert!(
            !blocked.status.success(),
            "job delete without --force must fail while unexpired SQLite lease is held"
        );
        let stderr = String::from_utf8_lossy(&blocked.stderr);
        assert!(
            stderr.contains("locked by owner"),
            "unexpected stderr for active SQLite lease: {stderr}"
        );
        let store = StateStore::open(&env.state_db).unwrap();
        assert!(store.get_job(&job_id).unwrap().is_some());
    }

    // Release SQLite lease -> deletion now succeeds cleanly and removes lock file.
    {
        let mut store = StateStore::open(&env.state_db).unwrap();
        store.release_lease(&lease).unwrap();
    }
    let deleted = env.run(&["job", "delete", "Locked-Job", "--yes"]);
    assert!(
        deleted.status.success(),
        "job delete after releasing locks failed: {}",
        String::from_utf8_lossy(&deleted.stderr)
    );
    assert!(!lock_path.exists());
}

#[test]
fn cli_job_delete_recovery_guard_blocks_unfinished_journal_rows_until_forced() {
    let env = CliTestEnv::new("delete-recovery");
    write_file(&env.left, "important.txt", b"preserve me");
    write_file(&env.right, "important.txt", b"preserve me");

    let cases = [
        (
            "Recovery-InProgress",
            JournalStatus::InProgress,
            "in_progress=1",
        ),
        (
            "Recovery-Reconcile",
            JournalStatus::ReconcileRequired,
            "reconcile_required=1",
        ),
        (
            "Recovery-Resumable",
            JournalStatus::Resumable,
            "resumable=1",
        ),
    ];

    for (job_name, status, expected_counter) in cases {
        let job_id = create_local_two_way_job(&env, job_name);
        seed_journal_entry(&env.state_db, &job_id, status, 10_000);

        // Without `--force`, deletion MUST be refused with actionable recovery diagnostics.
        let blocked = env.run(&["job", "delete", job_name, "--yes"]);
        assert!(
            !blocked.status.success(),
            "job delete must refuse when {status:?} journal row exists without --force"
        );
        let stderr = String::from_utf8_lossy(&blocked.stderr);
        assert!(stderr.contains(expected_counter), "stderr: {stderr}");
        assert!(stderr.contains(".sumsync.swap.*"), "stderr: {stderr}");
        assert!(stderr.contains(".sumsync.case.*"), "stderr: {stderr}");
        assert!(
            stderr.contains("resumable upload sessions"),
            "stderr: {stderr}"
        );
        assert!(stderr.contains("--force"), "stderr: {stderr}");

        let store = StateStore::open(&env.state_db).unwrap();
        assert!(store.get_job(&job_id).unwrap().is_some());
        drop(store);

        // With `--force --yes --json`, deletion succeeds and cleans up SQLite + lock file.
        let forced = env.run(&["job", "delete", job_name, "--yes", "--force", "--json"]);
        assert!(
            forced.status.success(),
            "job delete with --force failed for {status:?}: {}",
            String::from_utf8_lossy(&forced.stderr)
        );
        let report: Value = serde_json::from_slice(&forced.stdout).unwrap();
        assert_eq!(report["deleted"], true);
        assert_eq!(report["forced"], true);
        assert_eq!(report["discarded_recovery_entries"], 1);
        assert_eq!(report["endpoint_files_touched"], false);
        assert_eq!(report["lock_file_removed"], true);

        let locks_dir = OsJobLock::locks_dir_for_db(&env.state_db).unwrap();
        assert!(!locks_dir.join(format!("{job_id}.lock")).exists());
        let store = StateStore::open(&env.state_db).unwrap();
        assert!(store.get_job(&job_id).unwrap().is_none());
    }

    // Terminal journal entries (e.g., `aborted`) MUST NOT require `--force`.
    let terminal_job_id = create_local_two_way_job(&env, "Terminal-Only-Job");
    seed_journal_entry(
        &env.state_db,
        &terminal_job_id,
        JournalStatus::Aborted,
        20_000,
    );
    let del_terminal = env.run(&["job", "delete", "Terminal-Only-Job", "--yes"]);
    assert!(
        del_terminal.status.success(),
        "terminal-only journal rows should not require --force: {}",
        String::from_utf8_lossy(&del_terminal.stderr)
    );

    // Endpoint files MUST still be intact across all deletions.
    assert_eq!(
        fs::read(env.left.join("important.txt")).unwrap(),
        b"preserve me"
    );
    assert_eq!(
        fs::read(env.right.join("important.txt")).unwrap(),
        b"preserve me"
    );
}

fn create_rich_two_way_job(env: &CliTestEnv, name: &str) -> Value {
    let left_uri = env.left_uri();
    let right_uri = env.right_uri();
    let create_out = env.run(&[
        "job",
        "create",
        name,
        "--mode",
        "two-way",
        "--left",
        &left_uri,
        "--right",
        &right_uri,
        "--compare",
        "content-hash-always",
        "--conflict",
        "keep-both-rename",
        "--symlink",
        "follow",
        "--verify",
        "verify-read-back",
        "--include",
        "*.txt",
        "--exclude",
        "*.bak",
        "--min-size",
        "10",
        "--max-size",
        "1000",
        "--versioning",
        "trash:.custom-trash:14d",
        "--max-delete-count",
        "42",
        "--max-delete-percent",
        "12.5",
        "--allow-unattended-deletes",
        "--allow-non-atomic-overwrite",
        "--json",
    ]);
    assert!(
        create_out.status.success(),
        "job create '{name}' failed: {}",
        String::from_utf8_lossy(&create_out.stderr)
    );
    serde_json::from_slice(&create_out.stdout).unwrap()
}

#[test]
fn cli_job_update_partial_patch_semantics_and_json_output() {
    let env = CliTestEnv::new("update-patch");
    let created = create_rich_two_way_job(&env, "Patch-Job");
    let job_id = created["job"]["job_id"].as_str().unwrap().to_owned();
    let created_at_ms = created["job"]["created_at_ms"].as_i64().unwrap();

    // Partial update by name (`--json`): change only conflict policy & max_delete_count.
    let update1 = env.run(&[
        "job",
        "update",
        "Patch-Job",
        "--conflict",
        "prefer-left",
        "--max-delete-count",
        "99",
        "--json",
    ]);
    assert!(
        update1.status.success(),
        "update1 failed: {}",
        String::from_utf8_lossy(&update1.stderr)
    );
    let u1: Value = serde_json::from_slice(&update1.stdout).unwrap();
    assert_eq!(u1["job"]["job_id"], job_id);
    assert_eq!(u1["job"]["name"], "Patch-Job");
    assert_eq!(u1["job"]["created_at_ms"], created_at_ms);
    assert!(u1["job"]["updated_at_ms"].as_i64().unwrap() >= created_at_ms);
    assert_eq!(
        u1["job"]["left_endpoint_json"],
        created["job"]["left_endpoint_json"]
    );
    assert_eq!(
        u1["job"]["right_endpoint_json"],
        created["job"]["right_endpoint_json"]
    );
    assert_eq!(u1["left_uri"], created["left_uri"]);
    assert_eq!(u1["right_uri"], created["right_uri"]);
    assert_eq!(u1["baseline_entries"], 0);
    // Updated fields:
    assert_eq!(u1["job"]["config"]["conflict_policy"], "prefer_left");
    assert_eq!(u1["job"]["config"]["safety"]["max_delete_count"], 99);
    // Untouched fields MUST be preserved:
    assert_eq!(u1["job"]["config"]["mode"], "two_way");
    assert_eq!(u1["job"]["config"]["compare_method"], "content_hash_always");
    assert_eq!(u1["job"]["config"]["symlink_policy"], "follow");
    assert_eq!(u1["job"]["config"]["verify_policy"], "verify_read_back");
    assert_eq!(
        u1["job"]["config"]["versioning"],
        serde_json::json!({
            "move_to_trash_folder": {
                "folder_name": ".custom-trash",
                "retention_days": 14
            }
        })
    );
    assert_eq!(u1["job"]["config"]["safety"]["max_delete_percent"], 12.5);
    assert_eq!(u1["job"]["config"]["safety"]["block_if_root_empty"], true);
    assert_eq!(
        u1["job"]["config"]["safety"]["allow_unattended_deletes"],
        true
    );
    assert_eq!(
        u1["job"]["config"]["safety"]["allow_non_atomic_overwrite"],
        true
    );
    assert_eq!(
        u1["job"]["config"]["filters"]["include_globs"],
        serde_json::json!(["*.txt"])
    );
    assert_eq!(
        u1["job"]["config"]["filters"]["exclude_globs"],
        serde_json::json!(["*.bak"])
    );
    assert_eq!(u1["job"]["config"]["filters"]["min_size"], 10);
    assert_eq!(u1["job"]["config"]["filters"]["max_size"], 1000);
}

#[test]
fn cli_job_update_filter_clear_policies_and_safety_toggle_roundtrip() {
    let env = CliTestEnv::new("update-toggles");
    let created = create_rich_two_way_job(&env, "Toggle-Job");
    let job_id = created["job"]["job_id"].as_str().unwrap().to_owned();

    // 1. Update by `job_id` (human-readable): disable safety toggles, clear limits/includes/min-size, update policies.
    let update1 = env.run(&[
        "job",
        "update",
        &job_id,
        "--compare",
        "time-and-size",
        "--symlink",
        "preserve-if-supported",
        "--verify",
        "size-only",
        "--versioning",
        "permanent",
        "--no-delete-limits",
        "--no-allow-unattended-deletes",
        "--no-allow-non-atomic-overwrite",
        "--clear-includes",
        "--clear-min-size",
    ]);
    assert!(
        update1.status.success(),
        "update1 failed: {}",
        String::from_utf8_lossy(&update1.stderr)
    );
    let u1_text = String::from_utf8_lossy(&update1.stdout);
    assert!(u1_text.contains("Updated sync job 'Toggle-Job'"));
    assert!(u1_text.contains(&job_id));

    let s1: Value =
        serde_json::from_slice(&env.run(&["job", "show", &job_id, "--json"]).stdout).unwrap();
    let cfg1 = &s1["job"]["config"];
    assert_eq!(cfg1["compare_method"], "time_and_size");
    assert_eq!(cfg1["symlink_policy"], "preserve_if_supported");
    assert_eq!(cfg1["verify_policy"], "size_only");
    assert_eq!(cfg1["versioning"], "permanent_delete");
    assert_eq!(cfg1["safety"]["max_delete_count"], Value::Null);
    assert_eq!(cfg1["safety"]["max_delete_percent"], Value::Null);
    assert_eq!(cfg1["safety"]["block_if_root_empty"], true);
    assert_eq!(cfg1["safety"]["allow_unattended_deletes"], false);
    assert_eq!(cfg1["safety"]["allow_non_atomic_overwrite"], false);
    assert_eq!(cfg1["filters"]["include_globs"], serde_json::json!([]));
    assert_eq!(
        cfg1["filters"]["exclude_globs"],
        serde_json::json!(["*.bak"])
    );
    assert_eq!(cfg1["filters"]["min_size"], Value::Null);
    assert_eq!(cfg1["filters"]["max_size"], 1000);

    // 2. Re-enable safety flags, replace excludes with multiple patterns, clear max-size.
    let update2 = env.run(&[
        "job",
        "update",
        "Toggle-Job",
        "--exclude",
        "*.tmp",
        "--exclude",
        "*.log",
        "--clear-max-size",
        "--max-delete-percent",
        "33.5",
        "--allow-unattended-deletes",
        "--allow-non-atomic-overwrite",
        "--json",
    ]);
    assert!(
        update2.status.success(),
        "update2 failed: {}",
        String::from_utf8_lossy(&update2.stderr)
    );
    let u2: Value = serde_json::from_slice(&update2.stdout).unwrap();
    let cfg2 = &u2["job"]["config"];
    assert_eq!(
        cfg2["filters"]["exclude_globs"],
        serde_json::json!(["*.tmp", "*.log"])
    );
    assert_eq!(cfg2["filters"]["max_size"], Value::Null);
    assert_eq!(cfg2["safety"]["max_delete_count"], Value::Null);
    assert_eq!(cfg2["safety"]["max_delete_percent"], 33.5);
    assert_eq!(cfg2["safety"]["allow_unattended_deletes"], true);
    assert_eq!(cfg2["safety"]["allow_non_atomic_overwrite"], true);

    // 3. Clear excludes explicitly.
    let update3 = env.run(&["job", "update", "Toggle-Job", "--clear-excludes", "--json"]);
    assert!(update3.status.success());
    let u3: Value = serde_json::from_slice(&update3.stdout).unwrap();
    assert_eq!(
        u3["job"]["config"]["filters"]["exclude_globs"],
        serde_json::json!([])
    );
}

#[test]
fn cli_job_update_rejects_immutable_endpoints_noop_and_invalid_configs() {
    let env = CliTestEnv::new("update-invalid");
    let left_uri = env.left_uri();
    let right_uri = env.right_uri();
    let created = create_rich_two_way_job(&env, "Guard-Job");
    let job_id = created["job"]["job_id"].as_str().unwrap().to_owned();

    // 1. Immutable endpoint flags (`--left` / `--right`) MUST be rejected.
    assert!(
        !env.run(&["job", "update", "Guard-Job", "--left", &right_uri])
            .status
            .success()
    );
    assert!(
        !env.run(&["job", "update", "Guard-Job", "--right", &left_uri])
            .status
            .success()
    );

    // 2. No-op calls without any mutable update flag MUST be rejected.
    let noop1 = env.run(&["job", "update", "Guard-Job"]);
    assert!(!noop1.status.success());
    assert!(String::from_utf8_lossy(&noop1.stderr).contains("no update flags provided"));
    let noop2 = env.run(&["job", "update", "Guard-Job", "--json"]);
    assert!(!noop2.status.success());
    assert!(String::from_utf8_lossy(&noop2.stderr).contains("no update flags provided"));

    // 3. Invalid config updates MUST fail without mutating persisted state.
    assert!(
        !env.run(&[
            "job",
            "update",
            "Guard-Job",
            "--min-size",
            "500",
            "--max-size",
            "100",
        ])
        .status
        .success()
    );
    assert!(
        !env.run(&["job", "update", "Guard-Job", "--exclude", "[unclosed"])
            .status
            .success()
    );
    assert!(
        !env.run(&["job", "update", "Guard-Job", "--max-delete-percent", "150"])
            .status
            .success()
    );
    assert!(
        !env.run(&["job", "update", "Guard-Job", "--versioning", "trash:0d"])
            .status
            .success()
    );

    // 4. Nonexistent job fails cleanly without creating a lock file.
    let missing = env.run(&["job", "update", "No-Such-Job", "--compare", "time-and-size"]);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("job not found"));
    let locks_dir = OsJobLock::locks_dir_for_db(&env.state_db).unwrap();
    assert!(!locks_dir.join("No-Such-Job.lock").exists());

    // Endpoints and config remain strictly unchanged after all rejected calls.
    let final_show: Value =
        serde_json::from_slice(&env.run(&["job", "show", &job_id, "--json"]).stdout).unwrap();
    assert_eq!(
        final_show["job"]["left_endpoint_json"],
        created["job"]["left_endpoint_json"]
    );
    assert_eq!(
        final_show["job"]["right_endpoint_json"],
        created["job"]["right_endpoint_json"]
    );
    assert_eq!(final_show["job"]["config"], created["job"]["config"]);
}

#[test]
fn cli_job_update_rename_and_reject_duplicate_or_empty_names() {
    let env = CliTestEnv::new("update-rename");
    let alpha_id = create_local_two_way_job(&env, "Job-Alpha");
    let beta_id = create_local_two_way_job(&env, "Job-Beta");

    // Duplicate name MUST be rejected and leave both jobs intact.
    let dup = env.run(&["job", "update", "Job-Alpha", "--name", "Job-Beta"]);
    assert!(
        !dup.status.success(),
        "renaming to an existing job name should fail"
    );
    let dup_err = String::from_utf8_lossy(&dup.stderr);
    assert!(
        dup_err.contains("already exists"),
        "unexpected duplicate-name stderr: {dup_err}"
    );

    // Empty / whitespace-only name MUST be rejected.
    let empty = env.run(&["job", "update", "Job-Alpha", "--name", "   "]);
    assert!(!empty.status.success());

    // Valid rename succeeds and preserves job_id.
    let renamed = env.run(&[
        "job",
        "update",
        "Job-Alpha",
        "--name",
        "Job-Gamma",
        "--json",
    ]);
    assert!(
        renamed.status.success(),
        "rename failed: {}",
        String::from_utf8_lossy(&renamed.stderr)
    );
    let renamed_json: Value = serde_json::from_slice(&renamed.stdout).unwrap();
    assert_eq!(renamed_json["job"]["job_id"], alpha_id);
    assert_eq!(renamed_json["job"]["name"], "Job-Gamma");

    // Old name is no longer resolvable; new name and job_id both resolve to the renamed job.
    let old_lookup = env.run(&["job", "show", "Job-Alpha"]);
    assert!(!old_lookup.status.success());
    let new_lookup: Value =
        serde_json::from_slice(&env.run(&["job", "show", "Job-Gamma", "--json"]).stdout).unwrap();
    assert_eq!(new_lookup["job"]["job_id"], alpha_id);

    // Idempotent rename to its own current name succeeds cleanly.
    let same_name = env.run(&["job", "update", &alpha_id, "--name", "Job-Gamma", "--json"]);
    assert!(
        same_name.status.success(),
        "idempotent rename to own name failed: {}",
        String::from_utf8_lossy(&same_name.stderr)
    );

    // Sibling job remains untouched.
    let beta_show: Value =
        serde_json::from_slice(&env.run(&["job", "show", &beta_id, "--json"]).stdout).unwrap();
    assert_eq!(beta_show["job"]["name"], "Job-Beta");
}

#[test]
fn cli_job_update_post_baseline_filter_protects_baseline_under_excluded_by_user_filter() {
    let env = CliTestEnv::new("update-post-baseline-filter");
    write_file(&env.left, "keep.txt", b"keep v1");
    write_file(&env.left, "debug.log", b"important baseline log");

    let job_id = create_local_two_way_job(&env, "Filter-Safety-Job");

    // Initial sync establishes baseline for both `keep.txt` and `debug.log`.
    let sync1 = env.run(&["sync", "Filter-Safety-Job", "--json"]);
    assert!(
        sync1.status.success(),
        "initial sync failed: {}",
        String::from_utf8_lossy(&sync1.stderr)
    );
    assert_eq!(fs::read(env.right.join("keep.txt")).unwrap(), b"keep v1");
    assert_eq!(
        fs::read(env.right.join("debug.log")).unwrap(),
        b"important baseline log"
    );

    // Add `--exclude "*.log"` post-baseline.
    let upd = env.run(&[
        "job",
        "update",
        "Filter-Safety-Job",
        "--exclude",
        "*.log",
        "--json",
    ]);
    assert!(
        upd.status.success(),
        "filter update failed: {}",
        String::from_utf8_lossy(&upd.stderr)
    );
    let upd_json: Value = serde_json::from_slice(&upd.stdout).unwrap();
    assert_eq!(upd_json["baseline_entries"], 2);
    assert_eq!(
        upd_json["job"]["config"]["filters"]["exclude_globs"],
        serde_json::json!(["*.log"])
    );

    // Delete `debug.log` on Left, add a new excluded `new.log` on Left, and edit `keep.txt` on Left.
    fs::remove_file(env.left.join("debug.log")).unwrap();
    write_file(&env.left, "new.log", b"never sync me");
    write_file(&env.left, "keep.txt", b"keep v2 updated");

    // Plan with `--verbose --json` MUST classify `debug.log` and `new.log` as
    // `excluded_by_user_filter` and plan ZERO deletes (only copying `keep.txt`).
    let plan_out = env.run(&["plan", "Filter-Safety-Job", "--verbose", "--json"]);
    assert!(
        plan_out.status.success(),
        "plan after filter update failed: {}",
        String::from_utf8_lossy(&plan_out.stderr)
    );
    let plan_json: Value = serde_json::from_slice(&plan_out.stdout).unwrap();
    assert_eq!(plan_json["summary"]["deletes"], 0);
    assert_eq!(plan_json["summary"]["copies"], 1);
    let decisions = plan_json["plan"]["decisions"].as_array().unwrap();
    assert!(
        decisions
            .iter()
            .any(|d| d["path"] == "debug.log" && d["reason"] == "excluded_by_user_filter"),
        "expected debug.log decision to be excluded_by_user_filter, got: {decisions:?}"
    );
    assert!(
        decisions
            .iter()
            .any(|d| d["path"] == "new.log" && d["reason"] == "excluded_by_user_filter"),
        "expected new.log decision to be excluded_by_user_filter, got: {decisions:?}"
    );

    // Execute sync: `keep.txt` updates on Right, `debug.log` on Right stays intact, `new.log` is skipped,
    // and baseline row for `debug.log` remains preserved.
    let sync2 = env.run(&["sync", "Filter-Safety-Job", "--json"]);
    assert!(
        sync2.status.success(),
        "second sync failed: {}",
        String::from_utf8_lossy(&sync2.stderr)
    );
    assert_eq!(
        fs::read(env.right.join("keep.txt")).unwrap(),
        b"keep v2 updated"
    );
    assert_eq!(
        fs::read(env.right.join("debug.log")).unwrap(),
        b"important baseline log"
    );
    assert!(!env.right.join("new.log").exists());

    let store = StateStore::open(&env.state_db).unwrap();
    assert_eq!(store.count_baseline_entries(&job_id).unwrap(), 2);
}

#[test]
fn cli_job_update_mirror_mode_requires_confirmation_when_switching_into_mirror() {
    let env = CliTestEnv::new("update-mirror-guard");
    let job_id = create_local_two_way_job(&env, "Mode-Guard-Job");

    // 1. Switching from `two-way` -> `mirror` without `--confirm-mirror-destructive` (non-TTY) MUST fail.
    let denied_tw = env.run(&["job", "update", "Mode-Guard-Job", "--mode", "mirror"]);
    assert!(
        !denied_tw.status.success(),
        "switching two-way -> mirror without confirmation must fail"
    );
    assert!(String::from_utf8_lossy(&denied_tw.stderr).contains("--confirm-mirror-destructive"));

    let show_still_tw: Value =
        serde_json::from_slice(&env.run(&["job", "show", &job_id, "--json"]).stdout).unwrap();
    assert_eq!(show_still_tw["job"]["config"]["mode"], "two_way");

    // 2. Switching `two-way` -> `update` requires no destructive confirmation.
    let to_update = env.run(&["job", "update", "Mode-Guard-Job", "--mode", "update"]);
    assert!(to_update.status.success());

    // 3. Switching from `update` -> `mirror` without `--confirm-mirror-destructive` MUST also fail.
    let denied_upd = env.run(&["job", "update", "Mode-Guard-Job", "--mode", "mirror"]);
    assert!(
        !denied_upd.status.success(),
        "switching update -> mirror without confirmation must fail"
    );
    assert!(String::from_utf8_lossy(&denied_upd.stderr).contains("--confirm-mirror-destructive"));

    // 4. Switching `update` -> `mirror` WITH `--confirm-mirror-destructive` succeeds.
    let confirmed = env.run(&[
        "job",
        "update",
        "Mode-Guard-Job",
        "--mode",
        "mirror",
        "--confirm-mirror-destructive",
        "--json",
    ]);
    assert!(
        confirmed.status.success(),
        "confirmed switch to mirror failed: {}",
        String::from_utf8_lossy(&confirmed.stderr)
    );
    let confirmed_json: Value = serde_json::from_slice(&confirmed.stdout).unwrap();
    assert_eq!(confirmed_json["job"]["config"]["mode"], "mirror");

    // 5. Updating another field (or re-specifying `--mode mirror`) on an already-Mirror job
    // does NOT require `--confirm-mirror-destructive`.
    let already_mirror = env.run(&[
        "job",
        "update",
        "Mode-Guard-Job",
        "--mode",
        "mirror",
        "--exclude",
        "*.tmp",
        "--json",
    ]);
    assert!(
        already_mirror.status.success(),
        "updating already-mirror job should not re-require confirmation: {}",
        String::from_utf8_lossy(&already_mirror.stderr)
    );
}

#[test]
fn cli_job_update_refuses_while_os_lock_or_sqlite_lease_is_held() {
    let env = CliTestEnv::new("update-locks");
    write_file(&env.left, "locked.txt", b"data");
    let job_id = create_local_two_way_job(&env, "Update-Locked-Job");
    assert!(env.run(&["sync", "Update-Locked-Job"]).status.success());

    let locks_dir = OsJobLock::locks_dir_for_db(&env.state_db).unwrap();
    let lock_path = locks_dir.join(format!("{job_id}.lock"));

    // 1. Active Layer-1 OS exclusive lock held -> MUST fail with `already running`.
    {
        let _held_os_lock = OsJobLock::acquire(&locks_dir, &job_id).unwrap();
        let blocked = env.run(&[
            "job",
            "update",
            "Update-Locked-Job",
            "--conflict",
            "prefer-left",
        ]);
        assert!(
            !blocked.status.success(),
            "job update must fail while OS exclusive lock is held"
        );
        let stderr = String::from_utf8_lossy(&blocked.stderr);
        assert!(
            stderr.contains("already running"),
            "unexpected stderr for OS lock contention: {stderr}"
        );
        assert!(lock_path.exists());
    }

    // 2. Active, unexpired Layer-2 SQLite lease held (without OS lock) -> MUST fail with `locked by owner`.
    let now_ms = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let lease = {
        let mut store = StateStore::open(&env.state_db).unwrap();
        store
            .acquire_lease(&job_id, "active-host:9999:lease-uuid", 60_000, now_ms)
            .unwrap()
    };
    {
        let blocked = env.run(&[
            "job",
            "update",
            "Update-Locked-Job",
            "--conflict",
            "prefer-left",
        ]);
        assert!(
            !blocked.status.success(),
            "job update must fail while active SQLite lease is held"
        );
        let stderr = String::from_utf8_lossy(&blocked.stderr);
        assert!(
            stderr.contains("locked by owner"),
            "unexpected stderr for active SQLite lease: {stderr}"
        );
        let store = StateStore::open(&env.state_db).unwrap();
        assert_eq!(
            store
                .get_job(&job_id)
                .unwrap()
                .unwrap()
                .config
                .conflict_policy,
            sumsync_model::ConflictPolicy::MarkForReview
        );
    }

    // 3. Release SQLite lease -> update now succeeds cleanly and keeps lock file intact.
    {
        let mut store = StateStore::open(&env.state_db).unwrap();
        store.release_lease(&lease).unwrap();
    }
    let updated = env.run(&[
        "job",
        "update",
        "Update-Locked-Job",
        "--conflict",
        "prefer-left",
        "--json",
    ]);
    assert!(
        updated.status.success(),
        "job update after releasing locks failed: {}",
        String::from_utf8_lossy(&updated.stderr)
    );
    let updated_json: Value = serde_json::from_slice(&updated.stdout).unwrap();
    assert_eq!(
        updated_json["job"]["config"]["conflict_policy"],
        "prefer_left"
    );
    assert!(lock_path.exists());
}

fn set_mtime_secs(path: &Path, secs: u64) {
    let ts = std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs);
    let f = fs::OpenOptions::new().write(true).open(path).unwrap();
    f.set_modified(ts).unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_conflicts_list_latest_explicit_run_id_wrong_job_refusal_and_formats() {
    let env = CliTestEnv::new("conflicts-list");
    let left_uri = env.left_uri();
    let right_uri = env.right_uri();

    assert!(
        env.run(&[
            "job", "create", "Job-One", "--mode", "two-way", "--left", &left_uri, "--right",
            &right_uri,
        ])
        .status
        .success()
    );
    let create_two = env.run(&[
        "job", "create", "Job-Two", "--mode", "two-way", "--left", &left_uri, "--right",
        &right_uri, "--json",
    ]);
    assert!(create_two.status.success());

    // 1. Before any sync run, `conflicts list` succeeds cleanly with 0 conflicts (text + JSON).
    let empty_text = env.run(&["conflicts", "list", "Job-One"]);
    assert!(empty_text.status.success());
    assert!(String::from_utf8_lossy(&empty_text.stdout).contains("0 conflicts"));

    let empty_json_out = env.run(&["conflicts", "list", "Job-One", "--json"]);
    assert!(empty_json_out.status.success());
    let empty_json: Value = serde_json::from_slice(&empty_json_out.stdout).unwrap();
    let job_one_id = empty_json["job_id"].as_str().unwrap().to_owned();
    assert_eq!(empty_json["job_name"], "Job-One");
    assert!(empty_json["run_id"].is_null());
    assert!(empty_json["run"].is_null());
    assert_eq!(empty_json["conflicts"].as_array().unwrap().len(), 0);

    // 2. Seed two conflicts and run sync.
    write_file(&env.left, "alpha.txt", b"left-alpha");
    write_file(&env.right, "alpha.txt", b"right-alpha-different");
    write_file(&env.left, "beta.txt", b"left-beta");
    write_file(&env.right, "beta.txt", b"right-beta-different");

    let sync1 = env.run(&["sync", "Job-One", "--json"]);
    assert!(sync1.status.success());
    let sync1_json: Value = serde_json::from_slice(&sync1.stdout).unwrap();
    let run1_id = sync1_json["run"]["run_id"].as_str().unwrap().to_owned();
    assert_eq!(sync1_json["run"]["counters"]["conflicts_count"], 2);

    // 3. `conflicts list` text & JSON show both conflicts with both sides' metadata.
    let list_text = env.run(&["conflicts", "list", "Job-One"]);
    assert!(list_text.status.success());
    let text_stdout = String::from_utf8_lossy(&list_text.stdout);
    assert!(text_stdout.contains("alpha.txt"));
    assert!(text_stdout.contains("beta.txt"));
    assert!(text_stdout.contains("both_created_different"));
    assert!(text_stdout.contains("left:"));
    assert!(text_stdout.contains("right:"));

    let list_json_out = env.run(&["conflicts", "list", &job_one_id, "--json"]);
    assert!(list_json_out.status.success());
    let list_json: Value = serde_json::from_slice(&list_json_out.stdout).unwrap();
    assert_eq!(list_json["run_id"], run1_id);
    assert_eq!(list_json["conflicts"].as_array().unwrap().len(), 2);
    assert_eq!(list_json["conflicts"][0]["path"], "alpha.txt");
    assert_eq!(list_json["conflicts"][0]["kind"], "both_created_different");
    assert_eq!(list_json["conflicts"][0]["left"]["size"], 10);
    assert_eq!(list_json["conflicts"][0]["right"]["size"], 21);

    // 4. Resolve `alpha.txt` -> latest run now lists only `beta.txt`, while `--run-id <run1>` still lists both.
    let resolve_alpha = env.run(&[
        "conflicts",
        "resolve",
        "Job-One",
        "alpha.txt",
        "--choose",
        "left",
        "--json",
    ]);
    assert!(
        resolve_alpha.status.success(),
        "resolve failed: {}",
        String::from_utf8_lossy(&resolve_alpha.stderr)
    );

    let latest_out = env.run(&["conflicts", "list", "Job-One", "--json"]);
    assert!(latest_out.status.success());
    let latest_json: Value = serde_json::from_slice(&latest_out.stdout).unwrap();
    assert_eq!(latest_json["conflicts"].as_array().unwrap().len(), 1);
    assert_eq!(latest_json["conflicts"][0]["path"], "beta.txt");

    let hist_out = env.run(&[
        "conflicts",
        "list",
        "Job-One",
        "--run-id",
        &run1_id,
        "--json",
    ]);
    assert!(hist_out.status.success());
    let hist_json: Value = serde_json::from_slice(&hist_out.stdout).unwrap();
    assert_eq!(hist_json["run_id"], run1_id);
    assert_eq!(hist_json["conflicts"].as_array().unwrap().len(), 2);

    // 5. Wrong-job `--run-id` MUST be refused.
    let wrong_job = env.run(&["conflicts", "list", "Job-Two", "--run-id", &run1_id]);
    assert!(!wrong_job.status.success());
    let wrong_stderr = String::from_utf8_lossy(&wrong_job.stderr);
    assert!(
        wrong_stderr.contains("does not belong to job"),
        "unexpected stderr for wrong-job run_id: {wrong_stderr}"
    );

    // 6. Missing `--run-id` MUST be refused.
    let missing_run = env.run(&["conflicts", "list", "Job-One", "--run-id", "no-such-run"]);
    assert!(!missing_run.status.success());
    assert!(String::from_utf8_lossy(&missing_run.stderr).contains("run not found"));
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_conflicts_resolve_single_path_strategies_and_sibling_preservation() {
    let env = CliTestEnv::new("conflicts-single");
    let left_uri = env.left_uri();
    let right_uri = env.right_uri();

    assert!(
        env.run(&[
            "job",
            "create",
            "Single-Job",
            "--mode",
            "two-way",
            "--left",
            &left_uri,
            "--right",
            &right_uri,
        ])
        .status
        .success()
    );

    // Create 5 conflicting files + 1 unrelated non-conflict file.
    write_file(&env.left, "f_left.txt", b"left-wins");
    write_file(&env.right, "f_left.txt", b"right-loses");

    write_file(&env.left, "f_right.txt", b"left-loses");
    write_file(&env.right, "f_right.txt", b"right-wins");

    write_file(&env.left, "f_both.txt", b"both-left-newer");
    write_file(&env.right, "f_both.txt", b"both-right-older");
    set_mtime_secs(&env.left.join("f_both.txt"), 1_700_005_000);
    set_mtime_secs(&env.right.join("f_both.txt"), 1_700_001_000);

    write_file(&env.left, "f_newer.txt", b"older-left");
    write_file(&env.right, "f_newer.txt", b"newer-right");
    set_mtime_secs(&env.left.join("f_newer.txt"), 1_700_001_000);
    set_mtime_secs(&env.right.join("f_newer.txt"), 1_700_009_000);

    write_file(&env.left, "sibling.txt", b"sib-left");
    write_file(&env.right, "sibling.txt", b"sib-right");

    write_file(&env.left, "unrelated.txt", b"stay-only-on-left");

    // 1. `--choose left` (human text output)
    let r_left = env.run(&[
        "conflicts",
        "resolve",
        "Single-Job",
        "f_left.txt",
        "--choose",
        "left",
    ]);
    assert!(
        r_left.status.success(),
        "left resolve failed: {}",
        String::from_utf8_lossy(&r_left.stderr)
    );
    let r_left_stdout = String::from_utf8_lossy(&r_left.stdout);
    assert!(r_left_stdout.contains("f_left.txt"));
    assert!(r_left_stdout.contains("remaining_conflicts=4"));
    assert_eq!(
        fs::read(env.right.join("f_left.txt")).unwrap(),
        b"left-wins"
    );
    assert!(!env.right.join("unrelated.txt").exists());

    // 2. `--choose right --json`
    let r_right = env.run(&[
        "conflicts",
        "resolve",
        "Single-Job",
        "f_right.txt",
        "--choose",
        "right",
        "--json",
    ]);
    assert!(r_right.status.success());
    let r_right_json: Value = serde_json::from_slice(&r_right.stdout).unwrap();
    assert_eq!(r_right_json["job_name"], "Single-Job");
    assert_eq!(r_right_json["choice"], "right");
    assert_eq!(r_right_json["selection"]["path"], "f_right.txt");
    assert_eq!(
        r_right_json["resolved_paths"],
        serde_json::json!(["f_right.txt"])
    );
    assert_eq!(
        r_right_json["unresolved_selected_paths"],
        serde_json::json!([])
    );
    assert_eq!(
        r_right_json["remaining_conflicts"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        fs::read(env.left.join("f_right.txt")).unwrap(),
        b"right-wins"
    );

    // 3. `--choose keep-both --json`
    let r_both = env.run(&[
        "conflicts",
        "resolve",
        "Single-Job",
        "f_both.txt",
        "--choose",
        "keep-both",
        "--json",
    ]);
    assert!(r_both.status.success());
    let r_both_json: Value = serde_json::from_slice(&r_both.stdout).unwrap();
    assert_eq!(
        r_both_json["resolved_paths"],
        serde_json::json!(["f_both.txt"])
    );
    assert_eq!(
        fs::read(env.left.join("f_both.txt")).unwrap(),
        b"both-left-newer"
    );
    assert_eq!(
        fs::read(env.right.join("f_both.txt")).unwrap(),
        b"both-left-newer"
    );
    let conflict_renamed = fs::read_dir(&env.left)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .find(|n| n.starts_with("f_both (conflict ") && n.ends_with(" right).txt"))
        .expect("expected conflict-renamed copy on Left");
    assert_eq!(
        fs::read(env.left.join(&conflict_renamed)).unwrap(),
        b"both-right-older"
    );
    assert_eq!(
        fs::read(env.right.join(&conflict_renamed)).unwrap(),
        b"both-right-older"
    );

    // 4. `--choose newer --json`
    let r_newer = env.run(&[
        "conflicts",
        "resolve",
        "Single-Job",
        "f_newer.txt",
        "--choose",
        "newer",
        "--json",
    ]);
    assert!(r_newer.status.success());
    let r_newer_json: Value = serde_json::from_slice(&r_newer.stdout).unwrap();
    assert_eq!(
        r_newer_json["resolved_paths"],
        serde_json::json!(["f_newer.txt"])
    );
    assert_eq!(
        r_newer_json["remaining_conflicts"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        r_newer_json["remaining_conflicts"][0]["path"],
        "sibling.txt"
    );
    assert_eq!(
        fs::read(env.left.join("f_newer.txt")).unwrap(),
        b"newer-right"
    );

    // Sibling conflict & unrelated file MUST remain completely untouched!
    assert_eq!(fs::read(env.left.join("sibling.txt")).unwrap(), b"sib-left");
    assert_eq!(
        fs::read(env.right.join("sibling.txt")).unwrap(),
        b"sib-right"
    );
    assert!(!env.right.join("unrelated.txt").exists());
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_conflicts_resolve_all_zero_conflicts_not_found_and_invalid_flags() {
    let env = CliTestEnv::new("conflicts-all");
    let left_uri = env.left_uri();
    let right_uri = env.right_uri();

    assert!(
        env.run(&[
            "job", "create", "Bulk-Job", "--mode", "two-way", "--left", &left_uri, "--right",
            &right_uri,
        ])
        .status
        .success()
    );

    write_file(&env.left, "one.txt", b"left-1");
    write_file(&env.right, "one.txt", b"right-1");
    write_file(&env.left, "two.txt", b"left-2");
    write_file(&env.right, "two.txt", b"right-2");

    assert!(env.run(&["sync", "Bulk-Job"]).status.success());

    // Invalid flag combinations rejected upfront.
    assert!(
        !env.run(&[
            "conflicts",
            "resolve",
            "Bulk-Job",
            "one.txt",
            "--all",
            "--choose",
            "left"
        ])
        .status
        .success()
    );
    assert!(
        !env.run(&["conflicts", "resolve", "Bulk-Job", "--choose", "left"])
            .status
            .success()
    );
    let forbidden = env.run(&[
        "conflicts",
        "resolve",
        "Bulk-Job",
        "--all",
        "--choose",
        "left",
        "--non-interactive",
        "--force-delete-override",
    ]);
    assert!(!forbidden.status.success());
    assert!(String::from_utf8_lossy(&forbidden.stderr).contains("interactive-only"));

    // Non-conflicting path -> `ConflictNotFound`, leaving both real conflicts visible in `conflicts list`.
    let missing = env.run(&[
        "conflicts",
        "resolve",
        "Bulk-Job",
        "nope.txt",
        "--choose",
        "left",
    ]);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("conflict not found"));

    let list_after_err = env.run(&["conflicts", "list", "Bulk-Job", "--json"]);
    assert!(list_after_err.status.success());
    let list_json: Value = serde_json::from_slice(&list_after_err.stdout).unwrap();
    assert_eq!(list_json["conflicts"].as_array().unwrap().len(), 2);

    // `--all --choose left --json` resolves both conflicts.
    let all_out = env.run(&[
        "conflicts",
        "resolve",
        "Bulk-Job",
        "--all",
        "--choose",
        "left",
        "--json",
    ]);
    assert!(all_out.status.success());
    let all_json: Value = serde_json::from_slice(&all_out.stdout).unwrap();
    assert_eq!(all_json["selection"], "all");
    assert_eq!(
        all_json["resolved_paths"],
        serde_json::json!(["one.txt", "two.txt"])
    );
    assert_eq!(all_json["remaining_conflicts"].as_array().unwrap().len(), 0);
    assert_eq!(fs::read(env.right.join("one.txt")).unwrap(), b"left-1");
    assert_eq!(fs::read(env.right.join("two.txt")).unwrap(), b"left-2");

    // Already-resolved path -> `ConflictNotFound`.
    let again = env.run(&[
        "conflicts",
        "resolve",
        "Bulk-Job",
        "one.txt",
        "--choose",
        "left",
    ]);
    assert!(!again.status.success());
    assert!(String::from_utf8_lossy(&again.stderr).contains("conflict not found"));

    // `--all` when 0 conflicts remain succeeds cleanly.
    let zero_out = env.run(&[
        "conflicts",
        "resolve",
        "Bulk-Job",
        "--all",
        "--choose",
        "left",
        "--json",
    ]);
    assert!(zero_out.status.success());
    let zero_json: Value = serde_json::from_slice(&zero_out.stdout).unwrap();
    assert_eq!(zero_json["selected_conflicts"].as_array().unwrap().len(), 0);
    assert_eq!(zero_json["resolved_paths"].as_array().unwrap().len(), 0);
    assert_eq!(zero_json["actions_executed"], 0);
}

#[test]
fn cli_conflicts_resolve_equal_mtime_tie_preserved_under_newer() {
    let env = CliTestEnv::new("conflicts-tie");
    let left_uri = env.left_uri();
    let right_uri = env.right_uri();

    assert!(
        env.run(&[
            "job", "create", "Tie-Job", "--mode", "two-way", "--left", &left_uri, "--right",
            &right_uri,
        ])
        .status
        .success()
    );

    write_file(&env.left, "tie.txt", b"left-equal-mtime");
    write_file(&env.right, "tie.txt", b"right-equal-mtime");
    set_mtime_secs(&env.left.join("tie.txt"), 1_700_005_000);
    set_mtime_secs(&env.right.join("tie.txt"), 1_700_005_000);

    write_file(&env.left, "clear.txt", b"left-newer-mtime");
    write_file(&env.right, "clear.txt", b"right-older-mtime");
    set_mtime_secs(&env.left.join("clear.txt"), 1_700_010_000);
    set_mtime_secs(&env.right.join("clear.txt"), 1_700_001_000);

    // Single-path `--choose newer` on equal-mtime tie preserves both sides cleanly.
    let single = env.run(&[
        "conflicts",
        "resolve",
        "Tie-Job",
        "tie.txt",
        "--choose",
        "newer",
        "--json",
    ]);
    assert!(single.status.success());
    let single_json: Value = serde_json::from_slice(&single.stdout).unwrap();
    assert_eq!(single_json["resolved_paths"], serde_json::json!([]));
    assert_eq!(
        single_json["unresolved_selected_paths"],
        serde_json::json!(["tie.txt"])
    );
    assert_eq!(
        fs::read(env.left.join("tie.txt")).unwrap(),
        b"left-equal-mtime"
    );
    assert_eq!(
        fs::read(env.right.join("tie.txt")).unwrap(),
        b"right-equal-mtime"
    );

    // `--all --choose newer` resolves `clear.txt` while keeping `tie.txt` untouched and visible.
    let all = env.run(&[
        "conflicts",
        "resolve",
        "Tie-Job",
        "--all",
        "--choose",
        "newer",
    ]);
    assert!(all.status.success());
    let stdout = String::from_utf8_lossy(&all.stdout);
    assert!(stdout.contains("clear.txt"));
    assert!(stdout.contains("tie.txt"));
    assert!(stdout.contains("equal-mtime tie"));
    assert_eq!(
        fs::read(env.right.join("clear.txt")).unwrap(),
        b"left-newer-mtime"
    );
    assert_eq!(
        fs::read(env.left.join("tie.txt")).unwrap(),
        b"left-equal-mtime"
    );
    assert_eq!(
        fs::read(env.right.join("tie.txt")).unwrap(),
        b"right-equal-mtime"
    );

    let list_out = env.run(&["conflicts", "list", "Tie-Job", "--json"]);
    assert!(list_out.status.success());
    let list_json: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_json["conflicts"].as_array().unwrap().len(), 1);
    assert_eq!(list_json["conflicts"][0]["path"], "tie.txt");
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_conflicts_resolve_ancestor_createdir_compound_group_and_safety_guards() {
    let env = CliTestEnv::new("conflicts-safety");
    let left_uri = env.left_uri();
    let right_uri = env.right_uri();

    assert!(
        env.run(&[
            "job",
            "create",
            "Guard-Job",
            "--mode",
            "two-way",
            "--left",
            &left_uri,
            "--right",
            &right_uri,
            "--max-delete-count",
            "1",
        ])
        .status
        .success()
    );

    // Establish baseline with nested file + two files we will ModifyDelete.
    write_file(&env.left, "nested/sub/doc.txt", b"v1");
    write_file(&env.left, "del1.txt", b"d1-v1");
    write_file(&env.left, "del2.txt", b"d2-v1");
    assert!(env.run(&["sync", "Guard-Job"]).status.success());

    // Delete `nested/` on Left while modifying `nested/sub/doc.txt` on Right.
    fs::remove_dir_all(env.left.join("nested")).unwrap();
    write_file(&env.right, "nested/sub/doc.txt", b"v2-from-right");

    // Delete `del1.txt` and `del2.txt` on Left while modifying both on Right (`ModifyDelete`).
    fs::remove_file(env.left.join("del1.txt")).unwrap();
    fs::remove_file(env.left.join("del2.txt")).unwrap();
    write_file(&env.right, "del1.txt", b"d1-right-mod");
    write_file(&env.right, "del2.txt", b"d2-right-mod");

    // Add compound TypeMismatch `pkg` (Left File vs Right Dir with `pkg/a.txt`).
    write_file(&env.left, "pkg", b"pkg-is-now-file");
    write_file(&env.right, "pkg/a.txt", b"pkg-dir-child");

    // 1. Ancestor CreateDir: resolving `nested/sub/doc.txt --choose right` succeeds even with `--non-interactive`
    //    because 0 deletes are planned for `nested/sub/doc.txt`!
    let res_nested = env.run(&[
        "conflicts",
        "resolve",
        "Guard-Job",
        "nested/sub/doc.txt",
        "--choose",
        "right",
        "--non-interactive",
        "--json",
    ]);
    assert!(
        res_nested.status.success(),
        "nested resolve failed: {}",
        String::from_utf8_lossy(&res_nested.stderr)
    );
    assert_eq!(
        fs::read(env.left.join("nested/sub/doc.txt")).unwrap(),
        b"v2-from-right"
    );

    // 2. Compound `action_group_id` (`ReplaceSubtree + Copy`) on `pkg`:
    //    `pkg` has 1 dir + 1 child = 2 planned deletes > `max_delete_count = 1` AND non-TTY stdin
    //    enforces `allow_unattended_deletes = false`.
    let blocked_pkg = env.run(&[
        "conflicts",
        "resolve",
        "Guard-Job",
        "pkg",
        "--choose",
        "left",
    ]);
    assert!(!blocked_pkg.status.success());
    let blocked_pkg_err = String::from_utf8_lossy(&blocked_pkg.stderr);
    assert!(blocked_pkg_err.contains("delete threshold exceeded"));
    assert!(blocked_pkg_err.contains("unattended deletes"));
    assert!(env.right.join("pkg").is_dir());

    // Non-TTY stdin MUST reject interactive-only `--force-delete-override` even without `--non-interactive`.
    let rejected_override = env.run(&[
        "conflicts",
        "resolve",
        "Guard-Job",
        "pkg",
        "--choose",
        "left",
        "--force-delete-override",
    ]);
    assert!(!rejected_override.status.success());
    assert!(String::from_utf8_lossy(&rejected_override.stderr).contains("non-TTY"));

    // Raise delete threshold & allow unattended deletes, then verify `pkg` resolves via ReplaceSubtree + Copy.
    assert!(
        env.run(&[
            "job",
            "update",
            "Guard-Job",
            "--max-delete-count",
            "10",
            "--allow-unattended-deletes",
        ])
        .status
        .success()
    );
    let ok_pkg = env.run(&[
        "conflicts",
        "resolve",
        "Guard-Job",
        "pkg",
        "--choose",
        "left",
        "--json",
    ]);
    assert!(
        ok_pkg.status.success(),
        "pkg resolve failed: {}",
        String::from_utf8_lossy(&ok_pkg.stderr)
    );
    assert_eq!(fs::read(env.right.join("pkg")).unwrap(), b"pkg-is-now-file");

    // 3. Disabling `allow_unattended_deletes` blocks delete on `del1.txt --choose left`
    //    even without explicit `--non-interactive` (piped/non-TTY stdin).
    assert!(
        env.run(&[
            "job",
            "update",
            "Guard-Job",
            "--no-allow-unattended-deletes",
        ])
        .status
        .success()
    );
    let blocked_unatt = env.run(&[
        "conflicts",
        "resolve",
        "Guard-Job",
        "del1.txt",
        "--choose",
        "left",
    ]);
    assert!(!blocked_unatt.status.success());
    assert!(String::from_utf8_lossy(&blocked_unatt.stderr).contains("unattended deletes"));
    assert!(env.right.join("del1.txt").exists());

    // 4. Lower delete threshold back to 1 and verify `--all --choose left` is blocked until raised.
    assert!(
        env.run(&[
            "job",
            "update",
            "Guard-Job",
            "--max-delete-count",
            "1",
            "--allow-unattended-deletes",
        ])
        .status
        .success()
    );
    let blocked_all = env.run(&[
        "conflicts",
        "resolve",
        "Guard-Job",
        "--all",
        "--choose",
        "left",
    ]);
    assert!(!blocked_all.status.success());
    assert!(String::from_utf8_lossy(&blocked_all.stderr).contains("delete threshold exceeded"));

    assert!(
        env.run(&["job", "update", "Guard-Job", "--max-delete-count", "10"])
            .status
            .success()
    );
    let ok_all = env.run(&[
        "conflicts",
        "resolve",
        "Guard-Job",
        "--all",
        "--choose",
        "left",
        "--json",
    ]);
    assert!(
        ok_all.status.success(),
        "bulk resolve failed: {}",
        String::from_utf8_lossy(&ok_all.stderr)
    );
    assert!(!env.right.join("del1.txt").exists());
    assert!(!env.right.join("del2.txt").exists());

    // Final `sumsync plan` is completely clean (0 actions, 0 conflicts).
    let plan_out = env.run(&["plan", "Guard-Job", "--json"]);
    assert!(plan_out.status.success());
    let plan_json: Value = serde_json::from_slice(&plan_out.stdout).unwrap();
    assert_eq!(plan_json["summary"]["actions"], 0);
    assert_eq!(plan_json["summary"]["conflicts"], 0);
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_versions_list_and_restore_end_to_end() {
    let env = CliTestEnv::new("versions-e2e");
    let job_id = create_local_two_way_job(&env, "Versions-CLI");

    // 1. Empty job with no versions yet lists cleanly without creating any lock file.
    let empty_list = env.run(&["versions", "list", "Versions-CLI", "--json"]);
    assert!(
        empty_list.status.success(),
        "empty versions list failed: {}",
        String::from_utf8_lossy(&empty_list.stderr)
    );
    let empty_json: Value = serde_json::from_slice(&empty_list.stdout).unwrap();
    assert_eq!(empty_json["job_id"], job_id);
    assert_eq!(empty_json["job_name"], "Versions-CLI");
    assert_eq!(empty_json["version_folder"], ".sumsync-versions");
    assert_eq!(empty_json["snapshots"].as_array().unwrap().len(), 0);
    assert!(
        !env.state_db
            .parent()
            .unwrap()
            .join("locks")
            .join(format!("{job_id}.lock"))
            .exists(),
        "read-only versions list must not create OS lock files"
    );

    // 2. Seed initial synced files, then overwrite & delete to produce real `.sumsync-versions`
    //    snapshots on BOTH sides, plus deterministic same-second multi-op buckets.
    assert!(
        env.run(&[
            "job",
            "update",
            "Versions-CLI",
            "--allow-unattended-deletes"
        ])
        .status
        .success()
    );
    write_file(&env.left, "doc.txt", b"doc-v1");
    write_file(&env.left, "docs/guide.txt", b"guide-v1");
    let s1 = env.run(&["sync", "Versions-CLI", "--json"]);
    assert!(
        s1.status.success(),
        "{}",
        String::from_utf8_lossy(&s1.stderr)
    );

    // Overwrite `doc.txt` on Left -> Right gets a snapshot of `doc-v1`; delete `docs/guide.txt`
    // on Left -> Right gets a snapshot of `guide-v1`.
    write_file(&env.left, "doc.txt", b"doc-v2-longer");
    fs::remove_file(env.left.join("docs/guide.txt")).unwrap();
    let s2 = env.run(&["sync", "Versions-CLI", "--json"]);
    assert!(
        s2.status.success(),
        "{}",
        String::from_utf8_lossy(&s2.stderr)
    );
    let s2_json: Value = serde_json::from_slice(&s2.stdout).unwrap();
    let run2_id = s2_json["run"]["run_id"].as_str().unwrap().to_owned();

    // Now overwrite `doc.txt` on Right -> Left gets a snapshot of `doc-v2-longer`!
    write_file(&env.right, "doc.txt", b"doc-v3-from-right");
    let s3 = env.run(&["sync", "Versions-CLI", "--json"]);
    assert!(
        s3.status.success(),
        "{}",
        String::from_utf8_lossy(&s3.stderr)
    );
    let s3_json: Value = serde_json::from_slice(&s3.stdout).unwrap();
    let run3_id = s3_json["run"]["run_id"].as_str().unwrap().to_owned();

    // 3. `versions list` (human-readable + `--json`, resolved by job_id, plus `--side` / `--path`).
    let list_text = env.run(&["versions", "list", "Versions-CLI"]);
    assert!(list_text.status.success());
    let text_out = String::from_utf8_lossy(&list_text.stdout);
    assert!(text_out.contains("doc.txt"));
    assert!(text_out.contains("docs/guide.txt"));

    let list_json_out = env.run(&["versions", "list", &job_id, "--json"]);
    assert!(list_json_out.status.success());
    let list_json: Value = serde_json::from_slice(&list_json_out.stdout).unwrap();
    let snaps = list_json["snapshots"].as_array().unwrap();
    assert_eq!(snaps.len(), 3, "expected 3 snapshots, got {snaps:?}");
    // Newest-first: Run 3 (`doc.txt` on Left) MUST come before Run 2 snapshots on Right!
    assert_eq!(snaps[0]["run_id"], run3_id);
    assert_eq!(snaps[0]["side"], "left");
    assert_eq!(snaps[0]["rel_path"], "doc.txt");
    assert_eq!(snaps[0]["kind"], "file");
    assert_eq!(snaps[0]["size"], b"doc-v2-longer".len());

    // `--side right` and `--path docs` filtering.
    let filtered = env.run(&[
        "versions",
        "list",
        "Versions-CLI",
        "--side",
        "right",
        "--path",
        "docs",
        "--json",
    ]);
    assert!(filtered.status.success());
    let filtered_json: Value = serde_json::from_slice(&filtered.stdout).unwrap();
    assert_eq!(filtered_json["side_filter"], "right");
    assert_eq!(filtered_json["path_filter"], "docs");
    let fsnaps = filtered_json["snapshots"].as_array().unwrap();
    assert_eq!(fsnaps.len(), 1);
    assert_eq!(fsnaps[0]["rel_path"], "docs/guide.txt");

    // 4. Fail-closed when `--side` is omitted and `doc.txt` exists on BOTH Left and Right.
    let ambig = env.run(&["versions", "restore", "Versions-CLI", "doc.txt"]);
    assert!(!ambig.status.success());
    let ambig_err = String::from_utf8_lossy(&ambig.stderr);
    assert!(
        ambig_err.contains("--side"),
        "expected --side guidance, got: {ambig_err}"
    );

    // 5. Atomic restore of deleted `docs/guide.txt` (only on Right -> unambiguous without `--side`).
    let restore_del = env.run(&[
        "versions",
        "restore",
        "Versions-CLI",
        "docs/guide.txt",
        "--json",
    ]);
    assert!(
        restore_del.status.success(),
        "restore deleted failed: {}",
        String::from_utf8_lossy(&restore_del.stderr)
    );
    let del_json: Value = serde_json::from_slice(&restore_del.stdout).unwrap();
    assert_eq!(del_json["side"], "right");
    assert_eq!(del_json["restored_to"], "docs/guide.txt");
    assert_eq!(del_json["overwritten"], false);
    assert_eq!(del_json["original_snapshot_intact"], true);
    assert!(del_json["verified_hash"]["value"].is_string());
    assert_eq!(
        fs::read(env.right.join("docs/guide.txt")).unwrap(),
        b"guide-v1"
    );
    // Verify original snapshot still present in `versions list`.
    let after_del_list = env.run(&[
        "versions",
        "list",
        "Versions-CLI",
        "--side",
        "right",
        "--path",
        "docs/guide.txt",
        "--json",
    ]);
    let after_del_json: Value = serde_json::from_slice(&after_del_list.stdout).unwrap();
    assert_eq!(after_del_json["snapshots"].as_array().unwrap().len(), 1);

    // 6. Fail-closed on existing destination `doc.txt` without `--overwrite`.
    let no_ow = env.run(&[
        "versions",
        "restore",
        "Versions-CLI",
        "doc.txt",
        "--side",
        "right",
        "--run-id",
        &run2_id,
    ]);
    assert!(!no_ow.status.success());
    assert!(String::from_utf8_lossy(&no_ow.stderr).contains("--overwrite"));
    assert_eq!(
        fs::read(env.right.join("doc.txt")).unwrap(),
        b"doc-v3-from-right"
    );

    // 7. With `--overwrite`: preserves `"doc-v3-from-right"` into a fresh version slot and
    //    restores `"doc-v1"` atomically!
    let with_ow = env.run(&[
        "versions",
        "restore",
        "Versions-CLI",
        "doc.txt",
        "--side",
        "right",
        "--run-id",
        &run2_id,
        "--overwrite",
        "--json",
    ]);
    assert!(
        with_ow.status.success(),
        "restore --overwrite failed: {}",
        String::from_utf8_lossy(&with_ow.stderr)
    );
    let ow_json: Value = serde_json::from_slice(&with_ow.stdout).unwrap();
    assert_eq!(ow_json["overwritten"], true);
    assert_eq!(ow_json["original_snapshot_intact"], true);
    let preserved = ow_json["preserved_existing_path"].as_str().unwrap();
    assert!(preserved.starts_with(".sumsync-versions/"));
    assert_eq!(fs::read(env.right.join("doc.txt")).unwrap(), b"doc-v1");
    assert_eq!(
        fs::read(env.right.join(preserved)).unwrap(),
        b"doc-v3-from-right"
    );

    // 8. Alternate destination `--to`: restores Left's `doc.txt` (`doc-v2-longer`) to `restored/doc_copy.txt`.
    let with_to = env.run(&[
        "versions",
        "restore",
        "Versions-CLI",
        "doc.txt",
        "--side",
        "left",
        "--to",
        "restored/doc_copy.txt",
    ]);
    assert!(
        with_to.status.success(),
        "restore --to failed: {}",
        String::from_utf8_lossy(&with_to.stderr)
    );
    let to_stdout = String::from_utf8_lossy(&with_to.stdout);
    assert!(to_stdout.contains("restored/doc_copy.txt"));
    assert!(to_stdout.contains("VerifyReadBack"));
    assert_eq!(
        fs::read(env.left.join("restored/doc_copy.txt")).unwrap(),
        b"doc-v2-longer"
    );
    // Existing `left/doc.txt` untouched!
    assert_eq!(
        fs::read(env.left.join("doc.txt")).unwrap(),
        b"doc-v3-from-right"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_versions_rejects_traversal_symlinks_and_active_locks_or_leases() {
    let env = CliTestEnv::new("versions-guards");
    let job_id = create_local_two_way_job(&env, "Guards-Job");

    // Seed a snapshot on Right directly.
    let snap_dir = env
        .right
        .join(".sumsync-versions/2025-12-06_13-00-00_run-1/op-1");
    fs::create_dir_all(&snap_dir).unwrap();
    fs::write(snap_dir.join("file.txt"), b"snap-bytes").unwrap();

    // 1. Path traversal in `--path`, `<rel-path>`, `--to`, `--run-id`, and reserved destination.
    for bad_args in [
        vec!["versions", "list", "Guards-Job", "--path", "../outside"],
        vec!["versions", "restore", "Guards-Job", "../outside.txt"],
        vec![
            "versions",
            "restore",
            "Guards-Job",
            "file.txt",
            "--side",
            "right",
            "--to",
            "../escaped.txt",
        ],
        vec![
            "versions",
            "restore",
            "Guards-Job",
            "file.txt",
            "--side",
            "right",
            "--to",
            "/etc/passwd",
        ],
        vec![
            "versions",
            "restore",
            "Guards-Job",
            "file.txt",
            "--side",
            "right",
            "--run-id",
            "../run-1",
        ],
        vec![
            "versions",
            "restore",
            "Guards-Job",
            "file.txt",
            "--side",
            "right",
            "--to",
            ".sumsync-versions/evil.txt",
        ],
    ] {
        let out = env.run(&bad_args);
        assert!(
            !out.status.success(),
            "expected failure for {bad_args:?}, got stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    // 2. Unix symlink escape rejection on destination ancestor and leaf.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let external = env.root.join("outside");
        fs::create_dir_all(&external).unwrap();
        let ext_victim = external.join("victim.txt");
        fs::write(&ext_victim, b"untouched").unwrap();

        symlink(&external, env.right.join("escape_dir")).unwrap();
        let anc_out = env.run(&[
            "versions",
            "restore",
            "Guards-Job",
            "file.txt",
            "--side",
            "right",
            "--to",
            "escape_dir/pwn.txt",
        ]);
        assert!(!anc_out.status.success());
        assert!(!external.join("pwn.txt").exists());

        symlink(&ext_victim, env.right.join("escape_leaf")).unwrap();
        let leaf_out = env.run(&[
            "versions",
            "restore",
            "Guards-Job",
            "file.txt",
            "--side",
            "right",
            "--to",
            "escape_leaf",
            "--overwrite",
        ]);
        assert!(!leaf_out.status.success());
        assert_eq!(fs::read(&ext_victim).unwrap(), b"untouched");
    }

    // 3. Refusal while Layer-1 OS lock is held.
    {
        let store = StateStore::open(&env.state_db).unwrap();
        let _os_lock = OsJobLock::acquire_for_store(&store, &job_id)
            .unwrap()
            .unwrap();
        let blocked_os = env.run(&[
            "versions",
            "restore",
            "Guards-Job",
            "file.txt",
            "--side",
            "right",
        ]);
        assert!(!blocked_os.status.success());
        assert!(
            String::from_utf8_lossy(&blocked_os.stderr).contains("already running"),
            "unexpected stderr: {}",
            String::from_utf8_lossy(&blocked_os.stderr)
        );
        assert!(!env.right.join("file.txt").exists());
    }

    // 4. Refusal while an active SQLite `job_locks` lease is held.
    {
        let mut store = StateStore::open(&env.state_db).unwrap();
        let lease = store
            .acquire_lease(&job_id, "cli-test-owner:1", 30_000, 1_765_026_123_000)
            .unwrap();
        let blocked_lease = env.run(&[
            "versions",
            "restore",
            "Guards-Job",
            "file.txt",
            "--side",
            "right",
        ]);
        assert!(!blocked_lease.status.success());
        assert!(
            String::from_utf8_lossy(&blocked_lease.stderr).contains("locked"),
            "unexpected stderr: {}",
            String::from_utf8_lossy(&blocked_lease.stderr)
        );
        assert!(!env.right.join("file.txt").exists());
        store.release_lease(&lease).unwrap();
    }

    // 5. Once both OS lock and SQLite lease are released, restore succeeds cleanly!
    let ok = env.run(&[
        "versions",
        "restore",
        "Guards-Job",
        "file.txt",
        "--side",
        "right",
        "--json",
    ]);
    assert!(
        ok.status.success(),
        "restore after lock release failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert_eq!(fs::read(env.right.join("file.txt")).unwrap(), b"snap-bytes");
}

#[test]
fn cli_sync_concurrency_flag_executes_and_rejects_zero() {
    let env = CliTestEnv::new("sync-concurrency");
    for i in 0..8 {
        let path = env.left.join(format!("dir_{i}/file_{i}.txt"));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, format!("payload-{i}").as_bytes()).unwrap();
    }

    let create = env.run(&[
        "job",
        "create",
        "Concurrent-Job",
        "--mode",
        "two-way",
        "--left",
        &env.left_uri(),
        "--right",
        &env.right_uri(),
    ]);
    assert!(
        create.status.success(),
        "job create failed: {}",
        String::from_utf8_lossy(&create.stderr)
    );

    // Reject `--concurrency 0` upfront.
    let bad = env.run(&["sync", "Concurrent-Job", "--concurrency", "0"]);
    assert!(!bad.status.success());
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("--concurrency must be >= 1"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&bad.stderr)
    );

    // Sync with explicit `--concurrency 4 --json` succeeds cleanly.
    let ok = env.run(&["sync", "Concurrent-Job", "--concurrency", "4", "--json"]);
    assert!(
        ok.status.success(),
        "sync with --concurrency 4 failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let parsed: Value = serde_json::from_slice(&ok.stdout).expect("valid json");
    assert_eq!(parsed["run"]["status"], "completed");
    assert_eq!(parsed["run"]["counters"]["files_copied"], 8);
    for i in 0..8 {
        assert_eq!(
            fs::read(env.right.join(format!("dir_{i}/file_{i}.txt"))).unwrap(),
            format!("payload-{i}").as_bytes()
        );
    }
}

#[test]
fn cli_plan_and_dry_run_report_durations_and_phase_timings() {
    let env = CliTestEnv::new("run-timings-plan");
    write_file(&env.left, "notes.txt", b"hello cli");
    create_local_two_way_job(&env, "Timed-Job");

    // 1. Human-readable `plan`: stdout summary carries duration + timings; stderr carries
    //    the `[scan] complete` / `[plan] actions` progress lines with durations.
    let plan = env.run(&["plan", "Timed-Job"]);
    assert!(
        plan.status.success(),
        "plan failed: {}",
        String::from_utf8_lossy(&plan.stderr)
    );
    let plan_stdout = String::from_utf8_lossy(&plan.stdout);
    assert!(
        plan_stdout.contains("[duration="),
        "missing duration header: {plan_stdout}"
    );
    assert!(
        plan_stdout.contains("  Timings: scan="),
        "missing timings summary: {plan_stdout}"
    );
    let plan_stderr = String::from_utf8_lossy(&plan.stderr);
    assert!(
        plan_stderr.contains("[scan] complete ("),
        "missing scan-complete progress line: {plan_stderr}"
    );
    assert!(
        plan_stderr.contains("[plan] actions="),
        "missing plan progress line: {plan_stderr}"
    );

    // 2. `plan --json`: additive `duration_ms` / `timings` keys, existing keys preserved,
    //    and stderr stays completely quiet.
    let plan_json_out = env.run(&["plan", "Timed-Job", "--json"]);
    assert!(plan_json_out.status.success());
    assert!(
        plan_json_out.stderr.is_empty(),
        "--json stderr must stay quiet: {}",
        String::from_utf8_lossy(&plan_json_out.stderr)
    );
    let plan_json: Value = serde_json::from_slice(&plan_json_out.stdout).unwrap();
    assert!(plan_json["duration_ms"].is_number(), "missing duration_ms");
    assert!(plan_json["timings"]["scan_ms"].is_number());
    assert!(plan_json["timings"]["plan_ms"].is_number());
    assert!(plan_json["timings"]["reconcile_ms"].is_null());
    assert!(plan_json["timings"]["execute_ms"].is_null());
    // Existing top-level keys remain intact.
    assert_eq!(plan_json["dry_run"], true);
    assert_eq!(plan_json["job_name"], "Timed-Job");
    assert!(plan_json["summary"].is_object());
    assert!(plan_json["plan"].is_object());

    // 3. `sync --dry-run --json` delegates to the plan path with the same additive fields.
    let dry_json_out = env.run(&["sync", "Timed-Job", "--dry-run", "--json"]);
    assert!(dry_json_out.status.success());
    assert!(
        dry_json_out.stderr.is_empty(),
        "--dry-run --json stderr must stay quiet: {}",
        String::from_utf8_lossy(&dry_json_out.stderr)
    );
    let dry_json: Value = serde_json::from_slice(&dry_json_out.stdout).unwrap();
    assert_eq!(dry_json["dry_run"], true);
    assert!(dry_json["duration_ms"].is_number());
    assert!(dry_json["timings"]["scan_ms"].is_number());
    assert!(dry_json["timings"]["plan_ms"].is_number());
    assert!(dry_json["timings"]["execute_ms"].is_null());
    // The dry run must not copy anything to the Right endpoint.
    assert!(!env.right.join("notes.txt").exists());
}

#[test]
fn cli_sync_reports_durations_and_phase_timings() {
    let env = CliTestEnv::new("run-timings-sync");
    write_file(&env.left, "notes.txt", b"hello cli");
    create_local_two_way_job(&env, "Timed-Job");

    // 1. Human-readable `sync`: stdout summary carries duration + timings; stderr carries
    //    lock/scan/plan/done progress lines including the total duration.
    let sync = env.run(&["sync", "Timed-Job"]);
    assert!(
        sync.status.success(),
        "sync failed: {}",
        String::from_utf8_lossy(&sync.stderr)
    );
    let sync_stdout = String::from_utf8_lossy(&sync.stdout);
    assert!(
        sync_stdout.contains("duration="),
        "missing duration in sync summary: {sync_stdout}"
    );
    assert!(
        sync_stdout.contains("  timings: scan="),
        "missing timings breakdown: {sync_stdout}"
    );
    let sync_stderr = String::from_utf8_lossy(&sync.stderr);
    assert!(
        sync_stderr.contains("[lock] acquired job="),
        "missing lock progress line: {sync_stderr}"
    );
    assert!(
        sync_stderr.contains("[scan] complete ("),
        "missing scan-complete progress line: {sync_stderr}"
    );
    assert!(
        sync_stderr.contains("duration=") && sync_stderr.contains("[done] run="),
        "missing done progress line with duration: {sync_stderr}"
    );

    // 2. `sync --json`: additive fields, all pre-existing top-level keys preserved, quiet
    //    stderr.
    let sync_json_out = env.run(&["sync", "Timed-Job", "--json"]);
    assert!(
        sync_json_out.status.success(),
        "sync --json failed: {}",
        String::from_utf8_lossy(&sync_json_out.stderr)
    );
    assert!(
        sync_json_out.stderr.is_empty(),
        "--json stderr must stay quiet: {}",
        String::from_utf8_lossy(&sync_json_out.stderr)
    );
    let sync_json: Value = serde_json::from_slice(&sync_json_out.stdout).unwrap();
    assert!(sync_json["duration_ms"].is_number());
    assert!(sync_json["timings"]["scan_ms"].is_number());
    assert!(sync_json["timings"]["plan_ms"].is_number());
    assert!(sync_json["timings"]["execute_ms"].is_number());
    assert!(sync_json["timings"]["reconcile_ms"].is_null());
    // Existing `SyncOutcome` top-level keys are preserved by the flattening `SyncReport` DTO.
    for key in [
        "run",
        "plan",
        "actions_executed",
        "actions_skipped_concurrent",
        "actions_failed",
        "versions_pruned",
        "history_runs_pruned",
    ] {
        assert!(
            sync_json[key].is_object() || sync_json[key].is_number(),
            "missing key {key}"
        );
    }
    assert_eq!(sync_json["run"]["status"], "completed");
}

#[test]
fn cli_safety_blocked_sync_reports_elapsed_footer_and_stays_json_clean() {
    let env = CliTestEnv::new("run-timings-blocked");

    let created = env.run(&[
        "job",
        "create",
        "Blocked-Job",
        "--mode",
        "mirror",
        "--left",
        &env.left_uri(),
        "--right",
        &env.right_uri(),
        "--max-delete-count",
        "1",
        "--max-delete-percent",
        "100",
        "--confirm-mirror-destructive",
    ]);
    assert!(
        created.status.success(),
        "job create failed: {}",
        String::from_utf8_lossy(&created.stderr)
    );
    write_file(&env.left, "keep.txt", b"keep");
    write_file(&env.right, "del1.txt", b"d1");
    write_file(&env.right, "del2.txt", b"d2");

    // 1. Human-readable safety-blocked sync: stderr carries the `[aborted] elapsed=` footer
    //    with the phases that completed, but never an execute phase in either breakdown
    //    format (`execute <dur>` spaced or `execute=<dur>` assigned; blocked at the gate).
    let blocked = env.run(&["sync", "Blocked-Job"]);
    assert!(!blocked.status.success());
    let stderr = String::from_utf8_lossy(&blocked.stderr);
    assert!(
        stderr.contains("[blocked]"),
        "missing safety-block progress line: {stderr}"
    );
    assert!(
        stderr.contains("[aborted] elapsed="),
        "missing elapsed-time footer: {stderr}"
    );
    assert!(
        stderr.contains("(scan "),
        "missing completed scan phase in footer: {stderr}"
    );
    assert!(
        !stderr.contains("execute ") && !stderr.contains("execute="),
        "execute phase must be omitted when safety-blocked: {stderr}"
    );
    // The blocked run must not touch endpoints.
    assert!(env.right.join("del1.txt").exists());
    assert!(env.right.join("del2.txt").exists());

    // 2. `--json` safety-blocked sync: stdout stays empty (never mixed text) and stderr
    //    carries only the generic `error:` line — no progress lines or timing footers leak.
    let blocked_json = env.run(&["sync", "Blocked-Job", "--json"]);
    assert!(!blocked_json.status.success());
    assert!(
        blocked_json.stdout.is_empty(),
        "--json stdout must stay empty on blocked runs: {}",
        String::from_utf8_lossy(&blocked_json.stdout)
    );
    let stderr = String::from_utf8_lossy(&blocked_json.stderr);
    assert!(
        !stderr.contains("[aborted]") && !stderr.contains("elapsed="),
        "timing footer must not leak into --json stderr: {stderr}"
    );
    assert!(
        !stderr.contains("[scan]") && !stderr.contains("[done]") && !stderr.contains("[blocked]"),
        "progress lines must not leak into --json stderr: {stderr}"
    );
}

#[test]
fn cli_early_usage_errors_emit_no_timing_noise() {
    let env = CliTestEnv::new("run-timings-usage");
    write_file(&env.left, "notes.txt", b"hello cli");
    create_local_two_way_job(&env, "Timed-Job");

    // Usage error (forbidden flag combination) must not print any timing/aborted noise.
    let forbidden = env.run(&[
        "sync",
        "Timed-Job",
        "--non-interactive",
        "--force-delete-override",
    ]);
    assert!(!forbidden.status.success());
    let stderr = String::from_utf8_lossy(&forbidden.stderr);
    assert!(!stderr.contains("[aborted]"), "spurious footer: {stderr}");
    assert!(!stderr.contains("elapsed="), "spurious footer: {stderr}");
    assert!(
        !stderr.contains("[scan]"),
        "spurious progress line: {stderr}"
    );

    // `JobNotFound` must not print any timing/aborted noise either.
    let missing = env.run(&["plan", "Does-Not-Exist"]);
    assert!(!missing.status.success());
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(!stderr.contains("[aborted]"), "spurious footer: {stderr}");
    assert!(!stderr.contains("elapsed="), "spurious footer: {stderr}");
    assert!(
        !stderr.contains("[scan]"),
        "spurious progress line: {stderr}"
    );

    let missing_sync = env.run(&["sync", "Does-Not-Exist"]);
    assert!(!missing_sync.status.success());
    let stderr = String::from_utf8_lossy(&missing_sync.stderr);
    assert!(!stderr.contains("[aborted]"), "spurious footer: {stderr}");
    assert!(!stderr.contains("elapsed="), "spurious footer: {stderr}");
}

#[test]
fn cli_non_tty_sync_enforces_unattended_delete_gates_without_flag() {
    let env = CliTestEnv::new("non-tty-gates");
    write_file(&env.left, "keep.txt", b"anchor");
    write_file(&env.left, "gone.txt", b"to-delete");

    let _job_id = create_local_two_way_job(&env, "NonTty-Job");
    assert!(env.run(&["sync", "NonTty-Job"]).status.success());

    // Delete `gone.txt` on Left so the next sync plans 1 delete on Right.
    fs::remove_file(env.left.join("gone.txt")).unwrap();

    // 1. Piped/non-TTY `sumsync sync` (OMITTING `--non-interactive`) MUST block deletes when
    //    `allow_unattended_deletes` is false (default).
    let blocked = env.run(&["sync", "NonTty-Job"]);
    assert!(
        !blocked.status.success(),
        "non-TTY sync must block deletes under allow_unattended_deletes: false"
    );
    assert!(
        String::from_utf8_lossy(&blocked.stderr).contains("unattended deletes"),
        "expected unattended-deletes error, got: {}",
        String::from_utf8_lossy(&blocked.stderr)
    );
    assert!(env.right.join("gone.txt").exists());

    // 2. Rejects `--force-delete-override` and `--confirm-empty-root` on non-TTY stdin.
    let bad_force = env.run(&["sync", "NonTty-Job", "--force-delete-override"]);
    assert!(!bad_force.status.success());
    assert!(String::from_utf8_lossy(&bad_force.stderr).contains("--force-delete-override"));

    let bad_empty = env.run(&["sync", "NonTty-Job", "--confirm-empty-root"]);
    assert!(!bad_empty.status.success());
    assert!(String::from_utf8_lossy(&bad_empty.stderr).contains("--confirm-empty-root"));

    // 3. `sumsync plan` without `--non-interactive` also flags `unattended_deletes_disabled`.
    let plan = env.run(&["plan", "NonTty-Job", "--json"]);
    assert!(plan.status.success());
    let plan_json: Value = serde_json::from_slice(&plan.stdout).unwrap();
    let violations = plan_json["plan"]["safety_violations"].as_array().unwrap();
    assert!(
        violations
            .iter()
            .any(|v| v.get("unattended_deletes_disabled").is_some()),
        "non-TTY plan must emit unattended_deletes_disabled: {plan_json}"
    );

    // 4. Enabling `allow_unattended_deletes = true` allows the piped/non-TTY sync to delete cleanly.
    assert!(
        env.run(&["job", "update", "NonTty-Job", "--allow-unattended-deletes"])
            .status
            .success()
    );
    let ok = env.run(&["sync", "NonTty-Job"]);
    assert!(
        ok.status.success(),
        "non-TTY sync with allow_unattended_deletes: true failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(!env.right.join("gone.txt").exists());
}

#[test]
fn cli_stale_sqlite_lease_with_missing_root_unwedged_by_update_and_delete_force() {
    let env = CliTestEnv::new("stale-lease-missing-root");
    write_file(&env.left, "doc.txt", b"hello");
    let job_id = create_local_two_way_job(&env, "Stale-Job");
    assert!(env.run(&["sync", "Stale-Job"]).status.success());

    // Simulate a crash leaving an expired SQLite lease (`now_ms = 5_000`, ttl = 30s) while the
    // OS lock is released, AND remove the local root directory (e.g., unplugged USB drive).
    {
        let mut store = StateStore::open(&env.state_db).unwrap();
        let _ = store
            .acquire_lease(&job_id, "crashed-host:999:uuid", 30_000, 5_000)
            .unwrap();
    }
    fs::remove_dir_all(&env.left).unwrap();

    // `sumsync sync` fails on the missing root before reaching `FencedJobLock::acquire`.
    let sync_fail = env.run(&["sync", "Stale-Job"]);
    assert!(!sync_fail.status.success());

    // `job update` MUST unwedge the expired stale lease while preserving `fencing_token`.
    let before_token = StateStore::open(&env.state_db)
        .unwrap()
        .get_job_lock(&job_id)
        .unwrap()
        .unwrap()
        .fencing_token;
    let updated = env.run(&[
        "job",
        "update",
        "Stale-Job",
        "--conflict",
        "prefer-left",
        "--json",
    ]);
    assert!(
        updated.status.success(),
        "job update must clear expired stale lease under OsJobLock: {}",
        String::from_utf8_lossy(&updated.stderr)
    );
    {
        let store = StateStore::open(&env.state_db).unwrap();
        let lock_row = store.get_job_lock(&job_id).unwrap().unwrap();
        assert!(lock_row.owner_id.is_none());
        assert_eq!(lock_row.fencing_token, before_token);
    }

    // Re-seed an active (even unexpired!) orphaned SQLite lease with no OS lock held ->
    // `job delete --yes --force` MUST unwedge and delete the job cleanly.
    let now_ms = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    {
        let mut store = StateStore::open(&env.state_db).unwrap();
        let _ = store
            .acquire_lease(&job_id, "crashed-host:1000:uuid", 60_000, now_ms)
            .unwrap();
    }
    let deleted = env.run(&["job", "delete", "Stale-Job", "--yes", "--force"]);
    assert!(
        deleted.status.success(),
        "job delete --yes --force must unwedge orphaned lease when OS lock is free: {}",
        String::from_utf8_lossy(&deleted.stderr)
    );
    assert!(
        StateStore::open(&env.state_db)
            .unwrap()
            .get_job(&job_id)
            .unwrap()
            .is_none()
    );
}

#[test]
fn cli_max_delete_percent_and_empty_root_safety_gates() {
    let env = CliTestEnv::new("max-del-empty-root");
    // Spec: `max_delete_percent` activates once `baseline_count >= 20`.
    for i in 0..20 {
        write_file(&env.left, &format!("f{i}.txt"), b"data");
    }

    let create = env.run(&[
        "job",
        "create",
        "SafetyGate-Job",
        "--left",
        &env.left.to_string_lossy(),
        "--right",
        &env.right.to_string_lossy(),
        "--mode",
        "two-way",
        "--allow-unattended-deletes",
        "--max-delete-percent",
        "25",
    ]);
    assert!(
        create.status.success(),
        "job create failed: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    assert!(
        env.run(&["sync", "SafetyGate-Job"]).status.success(),
        "initial sync failed"
    );

    // 1. Delete 6 of 20 files (30% > 25% limit) -> sync MUST block with delete_threshold_exceeded!
    for i in 0..6 {
        fs::remove_file(env.left.join(format!("f{i}.txt"))).unwrap();
    }
    let plan_pct = env.run(&["plan", "SafetyGate-Job", "--json"]);
    assert!(plan_pct.status.success());
    let plan_pct_json: Value = serde_json::from_slice(&plan_pct.stdout).unwrap();
    let violations = plan_pct_json["plan"]["safety_violations"]
        .as_array()
        .unwrap();
    assert!(
        violations
            .iter()
            .any(|v| v.get("delete_threshold_exceeded").is_some()),
        "expected delete_threshold_exceeded violation: {plan_pct_json}"
    );
    let blocked_pct = env.run(&["sync", "SafetyGate-Job"]);
    assert!(!blocked_pct.status.success());
    assert!(env.right.join("f0.txt").exists());
    assert!(env.right.join("f5.txt").exists());

    // 2. Delete ALL remaining files on Left -> reachable-but-empty root triggers
    //    possible_unmounted_root and rejects --confirm-empty-root on non-TTY stdin.
    for i in 6..20 {
        fs::remove_file(env.left.join(format!("f{i}.txt"))).unwrap();
    }
    let plan_empty = env.run(&["plan", "SafetyGate-Job", "--json"]);
    assert!(plan_empty.status.success());
    let plan_empty_json: Value = serde_json::from_slice(&plan_empty.stdout).unwrap();
    let empty_violations = plan_empty_json["plan"]["safety_violations"]
        .as_array()
        .unwrap();
    assert!(
        empty_violations
            .iter()
            .any(|v| v.get("possible_unmounted_root").is_some()),
        "expected possible_unmounted_root violation: {plan_empty_json}"
    );
    let blocked_empty = env.run(&["sync", "SafetyGate-Job", "--confirm-empty-root"]);
    assert!(!blocked_empty.status.success());
    assert!(
        String::from_utf8_lossy(&blocked_empty.stderr).contains("--confirm-empty-root"),
        "expected non-TTY rejection of --confirm-empty-root"
    );
    assert!(env.right.join("f6.txt").exists());
    assert!(env.right.join("f19.txt").exists());
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_versions_history_restore_id_detail_filters_offline_and_job_delete_e2e() {
    let env = CliTestEnv::new("versions-history");
    let left_uri = env.left_uri();
    let right_uri = env.right_uri();

    // Create two jobs (main + sibling for RestoreJobMismatch verification).
    let create_main = env.run(&[
        "job",
        "create",
        "Hist-Job",
        "--mode",
        "two-way",
        "--left",
        &left_uri,
        "--right",
        &right_uri,
        "--versioning",
        "trash:30d",
    ]);
    assert!(
        create_main.status.success(),
        "job create Hist-Job failed: {}",
        String::from_utf8_lossy(&create_main.stderr)
    );
    let create_other = env.run(&[
        "job",
        "create",
        "Other-Job",
        "--mode",
        "two-way",
        "--left",
        &left_uri,
        "--right",
        &right_uri,
    ]);
    assert!(create_other.status.success());

    // 1. Empty state: both human-readable and `--json` work cleanly and create zero lock files.
    let empty_human = env.run(&["versions", "history", "Hist-Job"]);
    assert!(empty_human.status.success());
    let empty_stdout = String::from_utf8_lossy(&empty_human.stdout);
    assert!(empty_stdout.contains("No version restore history found"));
    assert!(!env.root.join("state").join("locks").exists());

    let empty_json_out = env.run(&["versions", "history", "Hist-Job", "--json"]);
    assert!(empty_json_out.status.success());
    let empty_json: Value = serde_json::from_slice(&empty_json_out.stdout).unwrap();
    assert_eq!(empty_json["job_name"], "Hist-Job");
    assert_eq!(empty_json["restores"].as_array().unwrap().len(), 0);
    assert!(empty_json["side_filter"].is_null());
    assert!(empty_json["path_filter"].is_null());
    assert!(empty_json["status_filter"].is_null());
    assert!(empty_json["limit"].is_null());
    assert!(empty_json["restore_id_filter"].is_null());

    // 2. Sync v1 -> overwrite v2 -> sync so snapshots exist under `.sumsync-versions`.
    write_file(&env.left, "docs/report.txt", b"report-v1");
    write_file(&env.left, "notes/memo.txt", b"memo-v1");
    assert!(env.run(&["sync", "Hist-Job"]).status.success());

    std::thread::sleep(std::time::Duration::from_millis(50));
    write_file(&env.left, "docs/report.txt", b"report-v2-longer");
    write_file(&env.right, "notes/memo.txt", b"memo-v2-from-right");
    assert!(env.run(&["sync", "Hist-Job"]).status.success());

    // 3. `versions restore --json` returns `restore_id`, and human-readable prints `restore_id:`.
    let r1_out = env.run(&[
        "versions",
        "restore",
        "Hist-Job",
        "docs/report.txt",
        "--side",
        "right",
        "--to",
        "restored/report-copy.txt",
        "--json",
    ]);
    assert!(
        r1_out.status.success(),
        "versions restore --to failed: {}",
        String::from_utf8_lossy(&r1_out.stderr)
    );
    let r1_json: Value = serde_json::from_slice(&r1_out.stdout).unwrap();
    let r1_id = r1_json["restore_id"].as_str().unwrap().to_owned();
    assert_ne!(r1_id, "");

    let r2_human = env.run(&[
        "versions",
        "restore",
        "Hist-Job",
        "docs/report.txt",
        "--side",
        "right",
        "--overwrite",
    ]);
    assert!(
        r2_human.status.success(),
        "versions restore --overwrite failed: {}",
        String::from_utf8_lossy(&r2_human.stderr)
    );
    let r2_human_str = String::from_utf8_lossy(&r2_human.stdout);
    assert!(
        r2_human_str.contains("restore_id:"),
        "expected restore_id in human output:\n{r2_human_str}"
    );

    let r3_out = env.run(&[
        "versions",
        "restore",
        "Hist-Job",
        "notes/memo.txt",
        "--side",
        "left",
        "--overwrite",
        "--json",
    ]);
    assert!(
        r3_out.status.success(),
        "versions restore left failed: {}",
        String::from_utf8_lossy(&r3_out.stderr)
    );
    let r3_json: Value = serde_json::from_slice(&r3_out.stdout).unwrap();
    let r3_id = r3_json["restore_id"].as_str().unwrap().to_owned();

    // 4. Pre-execution refusal (DestinationExists without --overwrite) adds ZERO history rows.
    let refused = env.run(&[
        "versions",
        "restore",
        "Hist-Job",
        "docs/report.txt",
        "--side",
        "right",
    ]);
    assert!(!refused.status.success());

    // 5. Offline guarantee: delete BOTH local endpoint roots completely — `versions history`
    //    MUST still succeed strictly read-only from SQLite!
    fs::remove_dir_all(&env.left).unwrap();
    fs::remove_dir_all(&env.right).unwrap();

    let hist_table = env.run(&["versions", "history", "Hist-Job"]);
    assert!(
        hist_table.status.success(),
        "offline versions history failed: {}",
        String::from_utf8_lossy(&hist_table.stderr)
    );
    let table_str = String::from_utf8_lossy(&hist_table.stdout);
    assert!(table_str.contains("3 restore(s)"));
    assert!(table_str.contains(&r1_id));
    assert!(table_str.contains(&r3_id));
    assert!(table_str.contains("docs/report.txt -> restored/report-copy.txt"));

    // 6. Filters: `--side`, `--path` (source or dest), `--status`, `--limit`.
    let filt_side = env.run(&[
        "versions", "history", "Hist-Job", "--side", "left", "--json",
    ]);
    assert!(filt_side.status.success());
    let filt_side_json: Value = serde_json::from_slice(&filt_side.stdout).unwrap();
    assert_eq!(filt_side_json["side_filter"], "left");
    assert_eq!(filt_side_json["restores"].as_array().unwrap().len(), 1);
    assert_eq!(filt_side_json["restores"][0]["restore_id"], r3_id);

    // Filter by `--path restored` matches `dest_rel_path = restored/report-copy.txt`!
    let filt_path = env.run(&[
        "versions", "history", "Hist-Job", "--path", "restored", "--json",
    ]);
    assert!(filt_path.status.success());
    let filt_path_json: Value = serde_json::from_slice(&filt_path.stdout).unwrap();
    assert_eq!(filt_path_json["path_filter"], "restored");
    assert_eq!(filt_path_json["restores"].as_array().unwrap().len(), 1);
    assert_eq!(filt_path_json["restores"][0]["restore_id"], r1_id);

    let filt_status_limit = env.run(&[
        "versions",
        "history",
        "Hist-Job",
        "--status",
        "completed",
        "--limit",
        "2",
        "--json",
    ]);
    assert!(filt_status_limit.status.success());
    let fsl_json: Value = serde_json::from_slice(&filt_status_limit.stdout).unwrap();
    assert_eq!(fsl_json["status_filter"], "completed");
    assert_eq!(fsl_json["limit"], 2);
    assert_eq!(fsl_json["restores"].as_array().unwrap().len(), 2);

    // 7. Single-record `--restore-id` full vertical key-value detail view + `--json`.
    let detail_human = env.run(&["versions", "history", "Hist-Job", "--restore-id", &r3_id]);
    assert!(
        detail_human.status.success(),
        "versions history --restore-id failed: {}",
        String::from_utf8_lossy(&detail_human.stderr)
    );
    let detail_str = String::from_utf8_lossy(&detail_human.stdout);
    for expected_label in [
        "Restore ID:",
        "Job:",
        "Status:",
        "Side:",
        "Version folder:",
        "Source path:",
        "Source run ID:",
        "Source op ID:",
        "Source timestamp (ms):",
        "Destination path:",
        "Overwritten:",
        "Preserved existing path:",
        "Bytes written:",
        "Verified hash:",
        "Journal run ID:",
        "Started (ms):",
        "Finished (ms):",
        "Error summary:",
    ] {
        assert!(
            detail_str.contains(expected_label),
            "missing '{expected_label}' in detail view:\n{detail_str}"
        );
    }
    assert!(detail_str.contains(&r3_id));
    assert!(detail_str.contains("blake3:"));

    let detail_json_out = env.run(&[
        "versions",
        "history",
        "Hist-Job",
        "--restore-id",
        &r3_id,
        "--json",
    ]);
    assert!(detail_json_out.status.success());
    let detail_json: Value = serde_json::from_slice(&detail_json_out.stdout).unwrap();
    assert_eq!(detail_json["restore_id_filter"], r3_id);
    assert_eq!(detail_json["restores"].as_array().unwrap().len(), 1);
    assert_eq!(detail_json["restores"][0]["restore_id"], r3_id);

    // 8. Conflicting flags, `--limit 0`, `RestoreNotFound`, and `RestoreJobMismatch` fail closed.
    for bad_args in [
        vec![
            "versions",
            "history",
            "Hist-Job",
            "--restore-id",
            &r3_id,
            "--side",
            "left",
        ],
        vec![
            "versions",
            "history",
            "Hist-Job",
            "--restore-id",
            &r3_id,
            "--path",
            "docs",
        ],
        vec![
            "versions",
            "history",
            "Hist-Job",
            "--restore-id",
            &r3_id,
            "--status",
            "completed",
        ],
        vec![
            "versions",
            "history",
            "Hist-Job",
            "--restore-id",
            &r3_id,
            "--limit",
            "1",
        ],
        vec!["versions", "history", "Hist-Job", "--limit", "0"],
    ] {
        let out = env.run(&bad_args);
        assert!(
            !out.status.success(),
            "expected failure for args {bad_args:?}"
        );
    }

    let not_found = env.run(&[
        "versions",
        "history",
        "Hist-Job",
        "--restore-id",
        "00000000-0000-0000-0000-000000000000",
    ]);
    assert!(!not_found.status.success());
    assert!(
        String::from_utf8_lossy(&not_found.stderr).contains("version restore record not found")
    );

    let mismatch = env.run(&["versions", "history", "Other-Job", "--restore-id", &r3_id]);
    assert!(!mismatch.status.success());
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains("does not belong to job"));

    // 9. `sumsync job delete --yes --json` reports `version_restores_removed == 3`.
    let del_out = env.run(&["job", "delete", "Hist-Job", "--yes", "--json"]);
    assert!(
        del_out.status.success(),
        "job delete failed: {}",
        String::from_utf8_lossy(&del_out.stderr)
    );
    let del_json: Value = serde_json::from_slice(&del_out.stdout).unwrap();
    assert_eq!(del_json["deleted"], true);
    assert_eq!(del_json["version_restores_removed"], 3);
}
