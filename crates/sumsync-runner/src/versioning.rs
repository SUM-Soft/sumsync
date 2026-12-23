//! Collision-free versioning before destructive operations and post-run retention pruning
//! (`docs/specs/runner.md` §8.4).
//!
//! Preserved entries are stored at:
//! `<version_root>/<YYYY-MM-DD_HH-MM-SS>_<run_id>/<op_id>/<rel_path>`

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use sumsync_model::policy::DEFAULT_VERSIONS_FOLDER;
use sumsync_model::{ExpectedEntryState, RelPath, VersioningPolicy};
use sumsync_storage::{LocalEndpoint, StorageEndpoint};

use crate::error::RunnerError;

const MS_PER_DAY: i64 = 86_400_000;

/// Resolves the version snapshot root directory name for a [`VersioningPolicy`].
///
/// Uses `folder_name` for [`VersioningPolicy::MoveToTrashFolder`] and falls back to
/// [`DEFAULT_VERSIONS_FOLDER`] (`.sumsync-versions`) for [`VersioningPolicy::OsRecycleBin`]
/// and [`VersioningPolicy::PermanentDelete`] so historical snapshots remain inspectable and
/// `--overwrite` restore backups always land in a collision-free version slot.
pub(crate) fn resolve_version_folder_name(policy: &VersioningPolicy) -> &str {
    match policy {
        VersioningPolicy::MoveToTrashFolder { folder_name, .. } => folder_name.as_str(),
        VersioningPolicy::OsRecycleBin | VersioningPolicy::PermanentDelete => {
            DEFAULT_VERSIONS_FOLDER
        }
    }
}

/// Returns `true` if `meta` represents a symbolic link or (on Windows) any reparse point
/// (such as an NTFS junction or directory symlink).
pub(crate) fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Active versioning configuration resolved for a sync run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ActiveVersioning {
    pub folder_name: String,
    pub retention_days: u32,
    pub run_bucket: String,
}

impl ActiveVersioning {
    /// Resolves [`VersioningPolicy`] for a sync run, returning `None` for [`VersioningPolicy::PermanentDelete`].
    ///
    /// Note: in `v0.1`, [`VersioningPolicy::OsRecycleBin`] safely falls back to the collision-free
    /// `.sumsync-versions` folder (30-day retention) so destructive operations never lose data.
    pub(crate) fn from_policy(
        policy: &VersioningPolicy,
        run_started_at_ms: i64,
        run_id: &str,
    ) -> Option<Self> {
        match policy {
            VersioningPolicy::PermanentDelete => None,
            VersioningPolicy::MoveToTrashFolder {
                folder_name,
                retention_days,
            } => Some(Self {
                folder_name: folder_name.clone(),
                retention_days: *retention_days,
                run_bucket: format!("{}_{}", format_utc_timestamp(run_started_at_ms), run_id),
            }),
            VersioningPolicy::OsRecycleBin => Some(Self {
                folder_name: DEFAULT_VERSIONS_FOLDER.to_owned(),
                retention_days: 30,
                run_bucket: format!("{}_{}", format_utc_timestamp(run_started_at_ms), run_id),
            }),
        }
    }

    /// Creates a collision-free version slot configuration for preserving an overwritten
    /// destination during `sumsync versions restore --overwrite`.
    pub(crate) fn for_restore_backup(folder_name: &str, now_ms: i64, restore_run_id: &str) -> Self {
        Self {
            folder_name: folder_name.to_owned(),
            retention_days: 30,
            run_bucket: format!("{}_{}", format_utc_timestamp(now_ms), restore_run_id),
        }
    }

    /// Computes `<version_root>/<YYYY-MM-DD_HH-MM-SS>_<run_id>/<op_id>/<rel_path>`.
    pub(crate) fn version_path_for(
        &self,
        op_id: &str,
        rel_path: &RelPath,
    ) -> Result<RelPath, RunnerError> {
        let prefix =
            RelPath::from_segments([self.folder_name.as_str(), self.run_bucket.as_str(), op_id])?;
        Ok(prefix.join_path(rel_path))
    }
}

/// Moves an existing victim at `rel_path` on `endpoint` into its collision-free version slot:
/// `<version_root>/<YYYY-MM-DD_HH-MM-SS>_<run_id>/<op_id>/<rel_path>`.
///
/// Calls `verify_lease` immediately before each endpoint mutation (`create_dir_all` and
/// `move_entry_if_unchanged`) so a stale task aborts with [`RunnerError::LeaseLost`] before
/// mutating endpoints (Invariant I12).
///
/// Returns the versioned [`RelPath`] on success.
pub(crate) async fn move_to_version_folder<F>(
    endpoint: &dyn StorageEndpoint,
    versioning: &ActiveVersioning,
    op_id: &str,
    rel_path: &RelPath,
    expected_victim: &ExpectedEntryState,
    mut verify_lease: F,
) -> Result<RelPath, RunnerError>
where
    F: FnMut() -> Result<(), RunnerError>,
{
    let dest = versioning.version_path_for(op_id, rel_path)?;
    if let Some(parent) = dest.parent() {
        verify_lease()?;
        endpoint.create_dir_all(&parent).await?;
    }
    verify_lease()?;
    endpoint
        .move_entry_if_unchanged(
            rel_path,
            &dest,
            expected_victim,
            &ExpectedEntryState::absent(),
        )
        .await?;
    Ok(dest)
}

/// Prunes expired run-snapshot directories inside `<local_root>/<folder_name>` whose
/// `YYYY-MM-DD_HH-MM-SS_` timestamp is strictly older than `now_ms - retention_days`.
///
/// Safety guarantees (issue #131, issue #143, Invariants I2/I3/I12):
/// - NFC-normalizes `folder_name` (and rejects non-single-segment / invalid names).
/// - Wraps `local_root` (and derived version paths) with [`LocalEndpoint::to_extended_path`]
///   so Windows roots exceeding 260 characters canonicalize and prune cleanly.
/// - Checks `fs::symlink_metadata(&extended_root)` and rejects symlink/reparse/non-directory
///   `local_root` strictly BEFORE calling `fs::canonicalize`, and verifies the physical root
///   identity matches `expected_root_identity` when supplied (never following a swapped root
///   symlink/junction outside the anchored `LocalEndpoint`).
/// - Skips any bucket whose `run_id` is in `protected_run_ids` (non-terminal journal runs:
///   `pending`, `in_progress`, `reconcile_required`, `resumable`, plus the current run).
/// - Invokes `check_active` (lease + cancellation verification) before each bucket removal.
/// - Enforces strict symlink/reparse-point containment (refusing to traverse or delete if
///   `<folder_name>` itself or any bucket entry is a symlink or NTFS junction).
///
/// Per `docs/specs/runner.md` §8.4, this MUST be invoked ONLY after a sync finishes with
/// `RunStatus::Completed` and zero errors.
pub(crate) fn prune_local_version_root<F>(
    local_root: &Path,
    expected_root_identity: Option<&str>,
    folder_name: &str,
    retention_days: u32,
    now_ms: i64,
    protected_run_ids: &HashSet<String>,
    check_active: F,
) -> Result<usize, RunnerError>
where
    F: Fn() -> Result<(), RunnerError>,
{
    if folder_name.is_empty()
        || folder_name == "."
        || folder_name == ".."
        || folder_name.contains(['/', '\\', '\0'])
    {
        return Err(RunnerError::InvalidFlags(format!(
            "invalid version folder name '{folder_name}'"
        )));
    }
    let nfc_folder = RelPath::from_segments([folder_name])?.as_str().to_owned();

    // Wrap `local_root` with `\\?\` on Windows and check symlink/reparse status strictly BEFORE
    // canonicalizing so a swapped symlink/junction `local_root` can never redirect pruning to an
    // outside directory (issue #143, Invariant I12).
    let extended_root = LocalEndpoint::to_extended_path(local_root);
    let local_root_meta = match fs::symlink_metadata(&extended_root) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(source) => {
            return Err(RunnerError::Io {
                path: local_root.to_path_buf(),
                source,
            });
        }
    };
    if is_symlink_or_reparse(&local_root_meta) || !local_root_meta.is_dir() {
        return Ok(0);
    }

    let canonical_root = match fs::canonicalize(&extended_root) {
        Ok(p) => LocalEndpoint::to_extended_path(&p),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(source) => {
            return Err(RunnerError::Io {
                path: local_root.to_path_buf(),
                source,
            });
        }
    };
    if let Some(expected_id) = expected_root_identity {
        match LocalEndpoint::dir_identity_if_real(&canonical_root) {
            Ok(Some(actual_id)) if actual_id == expected_id => {}
            Ok(_) => return Ok(0),
            Err(source) => return Err(RunnerError::Storage(source)),
        }
    }

    let version_root = LocalEndpoint::to_extended_path(&canonical_root.join(&nfc_folder));
    let root_meta = match fs::symlink_metadata(&version_root) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(source) => {
            return Err(RunnerError::Io {
                path: version_root,
                source,
            });
        }
    };
    // Symlink & reparse-point containment guard: NEVER follow a symlinked or NTFS-junction
    // `.sumsync-versions` folder (even if it points to another directory inside `canonical_root`).
    if is_symlink_or_reparse(&root_meta) || !root_meta.is_dir() {
        return Ok(0);
    }
    let canonical_version_root = fs::canonicalize(&version_root)
        .map(|p| LocalEndpoint::to_extended_path(&p))
        .map_err(|source| RunnerError::Io {
            path: version_root.clone(),
            source,
        })?;
    if canonical_version_root.parent() != Some(canonical_root.as_path()) {
        return Ok(0);
    }

    let retention_ms = i64::from(retention_days).saturating_mul(MS_PER_DAY);
    let cutoff_ms = now_ms.saturating_sub(retention_ms);

    let entries = fs::read_dir(&version_root).map_err(|source| RunnerError::Io {
        path: version_root.clone(),
        source,
    })?;

    let mut pruned = 0usize;
    for item in entries {
        let entry = item.map_err(|source| RunnerError::Io {
            path: version_root.clone(),
            source,
        })?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some((_ts_str, bucket_ts_ms, bucket_run_id)) = parse_run_bucket(name_str) else {
            continue;
        };
        if protected_run_ids.contains(bucket_run_id) {
            continue;
        }
        if bucket_ts_ms < cutoff_ms {
            check_active()?;
            match LocalEndpoint::remove_dir_tree_nofollow(&canonical_root, &nfc_folder, name_str) {
                Ok(true) => pruned += 1,
                Ok(false) => {}
                Err(source) => {
                    return Err(RunnerError::Storage(source));
                }
            }
        }
    }

    Ok(pruned)
}

/// Formats a UTC Unix epoch millisecond timestamp as `YYYY-MM-DD_HH-MM-SS`.
pub(crate) fn format_utc_timestamp(unix_ms: i64) -> String {
    let secs = unix_ms.div_euclid(1_000);
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);

    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}_{hour:02}-{minute:02}-{second:02}")
}

/// Parses a version run bucket directory name `<YYYY-MM-DD_HH-MM-SS>_<run_id>` into
/// `(timestamp_str, timestamp_ms, run_id)`, enforcing strict UTC calendar validity and a
/// non-empty, path-safe `run_id`.
pub(crate) fn parse_run_bucket(bucket_name: &str) -> Option<(&str, i64, &str)> {
    let timestamp_ms = parse_run_bucket_timestamp_ms(bucket_name)?;
    let run_id = &bucket_name[20..];
    if run_id.is_empty() || run_id == "." || run_id == ".." || run_id.contains(['/', '\\', '\0']) {
        return None;
    }
    Some((&bucket_name[..19], timestamp_ms, run_id))
}

/// Parses the leading `YYYY-MM-DD_HH-MM-SS_` timestamp from a version run bucket directory name.
pub(crate) fn parse_run_bucket_timestamp_ms(bucket_name: &str) -> Option<i64> {
    if bucket_name.len() < 20 {
        return None;
    }
    let bytes = bucket_name.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'_'
        || bytes[13] != b'-'
        || bytes[16] != b'-'
        || bytes[19] != b'_'
    {
        return None;
    }
    for &idx in &[0usize, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18] {
        if !bytes[idx].is_ascii_digit() {
            return None;
        }
    }

    let year: i64 = bucket_name[0..4].parse().ok()?;
    let month: u32 = bucket_name[5..7].parse().ok()?;
    let day: u32 = bucket_name[8..10].parse().ok()?;
    let hour: i64 = bucket_name[11..13].parse().ok()?;
    let minute: i64 = bucket_name[14..16].parse().ok()?;
    let second: i64 = bucket_name[17..19].parse().ok()?;

    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
    {
        return None;
    }

    let days = days_from_civil(year, month, day);
    if civil_from_days(days) != (year, month, day) {
        return None;
    }
    let total_secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + minute * 60 + second)?;
    total_secs.checked_mul(1_000)
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01 UTC -> `(year, month, day)`).
#[allow(
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::cast_possible_truncation
)]
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

/// Inverse of [`civil_from_days`]: `(year, month, day)` -> days since 1970-01-01 UTC.
#[allow(clippy::cast_sign_loss, clippy::cast_possible_wrap)]
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m_adj = if m > 2 {
        u64::from(m - 3)
    } else {
        u64::from(m + 9)
    };
    let doy = (153 * m_adj + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_timestamp_round_trips_deterministically() {
        let ts_ms = 1_765_026_123_000_i64; // 2025-12-06 13:02:03 UTC
        let formatted = format_utc_timestamp(ts_ms);
        assert_eq!(formatted, "2025-12-06_13-02-03");
        let parsed = parse_run_bucket_timestamp_ms(&format!("{formatted}_run-123"));
        assert_eq!(parsed, Some(ts_ms));

        let epoch = format_utc_timestamp(0);
        assert_eq!(epoch, "1970-01-01_00-00-00");
        assert_eq!(
            parse_run_bucket_timestamp_ms("1970-01-01_00-00-00_abc"),
            Some(0)
        );
    }

    #[test]
    fn builds_collision_free_version_paths() {
        let policy = VersioningPolicy::default();
        let active = ActiveVersioning::from_policy(&policy, 0, "run-1").unwrap();
        let rel = RelPath::new("docs/report.txt").unwrap();
        let vpath = active.version_path_for("op-42", &rel).unwrap();
        assert_eq!(
            vpath.as_str(),
            ".sumsync-versions/1970-01-01_00-00-00_run-1/op-42/docs/report.txt"
        );
    }

    #[test]
    fn parse_run_bucket_validates_calendar_dates_and_run_id() {
        assert_eq!(
            parse_run_bucket("2024-02-29_12-34-56_run-leap"),
            Some(("2024-02-29_12-34-56", 1_709_210_096_000, "run-leap"))
        );
        // Non-leap Feb 29 and April 31 MUST be rejected.
        assert_eq!(parse_run_bucket("2025-02-29_00-00-00_bad"), None);
        assert_eq!(parse_run_bucket("2025-04-31_00-00-00_bad"), None);
        // Empty or traversal run_id MUST be rejected.
        assert_eq!(parse_run_bucket("2025-12-06_13-02-03_"), None);
        assert_eq!(parse_run_bucket("2025-12-06_13-02-03_.."), None);
        assert_eq!(parse_run_bucket("2025-12-06_13-02-03_a/b"), None);
    }

    #[test]
    fn prune_preserves_protected_runs_respects_cancel_and_nfc_folder_name() {
        let base = std::env::temp_dir().join(format!("sumsync-prune-131-{}", uuid::Uuid::new_v4()));
        let nfc_folder = "caf\u{00e9}-versions";
        let decomposed_folder = "cafe\u{0301}-versions";
        let vroot = base.join(nfc_folder);
        fs::create_dir_all(&vroot).unwrap();

        let expired_prefix = "2020-01-01_00-00-00";
        let old_unprotected = vroot.join(format!("{expired_prefix}_old-done"));
        let old_resumable = vroot.join(format!("{expired_prefix}_old-resumable"));
        let old_reconcile = vroot.join(format!("{expired_prefix}_old-reconcile"));
        let old_current = vroot.join(format!("{expired_prefix}_current-run"));
        for dir in [
            &old_unprotected,
            &old_resumable,
            &old_reconcile,
            &old_current,
        ] {
            fs::create_dir_all(dir).unwrap();
            fs::write(dir.join("file.txt"), b"keep").unwrap();
        }

        let protected: HashSet<String> = ["old-resumable", "old-reconcile", "current-run"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let now_ms = 1_765_000_000_000_i64; // 2025-12-06
        let pruned = prune_local_version_root(
            &base,
            None,
            decomposed_folder,
            30,
            now_ms,
            &protected,
            || Ok(()),
        )
        .unwrap();
        assert_eq!(pruned, 1);
        assert!(!old_unprotected.exists());
        assert!(old_resumable.exists());
        assert!(old_reconcile.exists());
        assert!(old_current.exists());

        // Verify cancellation callback aborts before deleting additional expired buckets.
        let cancel_target = vroot.join(format!("{expired_prefix}_cancel-me"));
        fs::create_dir_all(&cancel_target).unwrap();
        let res = prune_local_version_root(&base, None, nfc_folder, 30, now_ms, &protected, || {
            Err(RunnerError::Cancelled)
        });
        assert!(matches!(res, Err(RunnerError::Cancelled)));
        assert!(cancel_target.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(windows)]
    #[test]
    fn prune_handles_windows_long_root_over_260_chars() {
        let base = std::env::temp_dir().join(format!("sumsync-lp-{}", uuid::Uuid::new_v4()));
        let seg = "long_segment_name_0123456789_0123456789";
        let mut deep_root = base.clone();
        while deep_root.as_os_str().len() < 280 {
            deep_root = deep_root.join(seg);
        }
        let ext_deep = LocalEndpoint::to_extended_path(&deep_root);
        let expired_bucket = ext_deep
            .join(DEFAULT_VERSIONS_FOLDER)
            .join("2020-01-01_00-00-00_expired-run");
        fs::create_dir_all(&expired_bucket).unwrap();
        fs::write(expired_bucket.join("old.txt"), b"expired").unwrap();

        let protected = HashSet::new();
        let now_ms = 1_765_000_000_000_i64;
        // Pass the raw (non-extended) >260-char path to verify `to_extended_path` wrapping.
        let pruned = prune_local_version_root(
            &deep_root,
            None,
            DEFAULT_VERSIONS_FOLDER,
            30,
            now_ms,
            &protected,
            || Ok(()),
        )
        .unwrap();
        assert_eq!(pruned, 1);
        assert!(!expired_bucket.exists());

        let _ = fs::remove_dir_all(LocalEndpoint::to_extended_path(&base));
    }

    #[test]
    fn prune_rejects_symlink_or_junction_local_root_before_canonicalize() {
        let base =
            std::env::temp_dir().join(format!("sumsync-prune-root-link-{}", uuid::Uuid::new_v4()));
        let outside = base.join("outside");
        let expired_bucket = outside
            .join(DEFAULT_VERSIONS_FOLDER)
            .join("2020-01-01_00-00-00_outside-expired");
        fs::create_dir_all(&expired_bucket).unwrap();
        fs::write(expired_bucket.join("keep.txt"), b"outside-must-survive").unwrap();

        let link_root = base.join("local_root_link");
        let created = {
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&outside, &link_root).is_ok()
            }
            #[cfg(windows)]
            {
                if std::os::windows::fs::symlink_dir(&outside, &link_root).is_ok() {
                    true
                } else {
                    std::process::Command::new("cmd")
                        .args(["/C", "mklink", "/J"])
                        .arg(&link_root)
                        .arg(&outside)
                        .status()
                        .is_ok_and(|s| s.success())
                }
            }
            #[cfg(not(any(unix, windows)))]
            {
                false
            }
        };
        if !created {
            eprintln!("skipping symlinked local_root prune test: OS refuses dir link creation");
            let _ = fs::remove_dir_all(&base);
            return;
        }

        let protected = HashSet::new();
        let now_ms = 1_765_000_000_000_i64;
        let pruned = prune_local_version_root(
            &link_root,
            None,
            DEFAULT_VERSIONS_FOLDER,
            30,
            now_ms,
            &protected,
            || Ok(()),
        )
        .unwrap();
        assert_eq!(
            pruned, 0,
            "prune_local_version_root must refuse symlink/junction local_root"
        );
        assert!(
            expired_bucket.join("keep.txt").exists(),
            "outside directory bucket must remain untouched"
        );

        let _ = fs::remove_dir(&link_root);
        let _ = fs::remove_dir_all(&base);
    }
}
