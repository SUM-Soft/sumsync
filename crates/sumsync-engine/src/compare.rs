//! Strict entry comparison semantics (`CompareOutcome`) covering `HashIfAvailable`,
//! `ContentHashAlways`, and `TimeAndSize` (`docs/SPEC.md` §6.2).

use sumsync_model::{
    BaselineEntry, CompareMethod, CompareOutcome, ContentHash, EndpointCapabilities, EntryKind,
    FileEntry, HashAlgorithm, Side,
};

/// Shared comparison parameters derived from both endpoints and the configured [`CompareMethod`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompareContext {
    pub compare_method: CompareMethod,
    pub mtime_tolerance_ms: u64,
    pub common_hash_alg: Option<HashAlgorithm>,
    pub left_supported_hashes: Vec<HashAlgorithm>,
    pub right_supported_hashes: Vec<HashAlgorithm>,
}

impl CompareContext {
    /// Builds a [`CompareContext`] from endpoint capabilities and the configured [`CompareMethod`].
    pub fn new(
        left_caps: &EndpointCapabilities,
        right_caps: &EndpointCapabilities,
        compare_method: CompareMethod,
    ) -> Self {
        Self {
            compare_method,
            mtime_tolerance_ms: left_caps
                .mtime_granularity_ms
                .max(right_caps.mtime_granularity_ms),
            common_hash_alg: left_caps.common_hash_algorithm(right_caps),
            left_supported_hashes: left_caps.supported_hashes.clone(),
            right_supported_hashes: right_caps.supported_hashes.clone(),
        }
    }

    /// Returns `true` if `side` can compute `alg` via `compute_hash`.
    pub fn side_supports_hash(&self, side: Side, alg: HashAlgorithm) -> bool {
        let supported = match side {
            Side::Left => &self.left_supported_hashes,
            Side::Right => &self.right_supported_hashes,
        };
        supported.contains(&alg)
    }

    /// Returns `true` if `mtime_a` and `mtime_b` are within `self.mtime_tolerance_ms`.
    pub const fn mtimes_within_tolerance(&self, mtime_a: i64, mtime_b: i64) -> bool {
        mtime_a.abs_diff(mtime_b) <= self.mtime_tolerance_ms
    }

    /// Returns `true` if `a` is strictly newer than `b` beyond `self.mtime_tolerance_ms`.
    pub const fn is_strictly_newer(&self, a: i64, b: i64) -> bool {
        a > b && a.abs_diff(b) > self.mtime_tolerance_ms
    }

    /// Returns `true` if `a` is strictly older than `b` beyond `self.mtime_tolerance_ms`.
    pub const fn is_strictly_older(&self, a: i64, b: i64) -> bool {
        a < b && b.abs_diff(a) > self.mtime_tolerance_ms
    }
}

/// Checks whether a live [`FileEntry`] on `side` satisfies the `HashIfAvailable` baseline
/// metadata fast-path without re-hashing unchanged local disks (`docs/SPEC.md` §6.2.1).
///
/// Fast-paths ONLY when:
/// - `kind`, `size`, `file_id`, `etag`, `ctag` match `baseline` for `side`
/// - `|entry.mtime_ms - baseline_side.mtime_ms| <= tol`
/// - No pre-fetched hash contradicts `baseline.hash` (and no mismatched hash algorithm is present)
pub fn matches_baseline_fast_path(
    side: Side,
    entry: &FileEntry,
    baseline: &BaselineEntry,
    ctx: &CompareContext,
) -> bool {
    if entry.kind != baseline.kind {
        return false;
    }

    match entry.kind {
        EntryKind::Directory => entry.file_id.as_deref() == baseline.file_id_on(side),
        EntryKind::Symlink => {
            entry.symlink_target == baseline.symlink_target
                && entry.file_id.as_deref() == baseline.file_id_on(side)
                && entry.etag.as_deref() == baseline.etag_on(side)
        }
        EntryKind::File => {
            if entry.size != baseline.size
                || !ctx.mtimes_within_tolerance(entry.mtime_ms, baseline.mtime_ms_on(side))
                || entry.file_id.as_deref() != baseline.file_id_on(side)
                || entry.etag.as_deref() != baseline.etag_on(side)
                || entry.ctag.as_deref() != baseline.ctag_on(side)
            {
                return false;
            }

            // Never fast-path if a pre-fetched hash contradicts or has a mismatched algorithm
            // relative to `baseline.hash`.
            if let (Some(eh), Some(bh)) = (&entry.hash, &baseline.hash)
                && (eh.alg != bh.alg || eh.value != bh.value)
            {
                return false;
            }

            true
        }
    }
}

/// Compares a live [`FileEntry`] on `side` against a [`BaselineEntry`] (`docs/SPEC.md` §6.2).
///
/// Same-side `cTag` matching is enabled (`same_side_ctag_allowed == true`); a missing `cTag`
/// (`None`) never implies `Equal`.
pub fn compare_with_baseline(
    side: Side,
    entry: &FileEntry,
    baseline: &BaselineEntry,
    ctx: &CompareContext,
) -> CompareOutcome {
    if entry.kind != baseline.kind {
        return CompareOutcome::Different;
    }

    match entry.kind {
        EntryKind::Directory => CompareOutcome::Equal,
        EntryKind::Symlink => {
            if entry.symlink_target == baseline.symlink_target {
                CompareOutcome::Equal
            } else {
                CompareOutcome::Different
            }
        }
        EntryKind::File => {
            if entry.size != baseline.size {
                return CompareOutcome::Different;
            }

            let base_mtime = baseline.mtime_ms_on(side);
            let base_ctag = baseline.ctag_on(side);

            match ctx.compare_method {
                CompareMethod::TimeAndSize => compare_metadata_fallback(
                    entry.mtime_ms,
                    base_mtime,
                    entry.ctag.as_deref(),
                    base_ctag,
                    true,
                    ctx.mtime_tolerance_ms,
                ),
                CompareMethod::HashIfAvailable => {
                    // Metadata fast-path avoids re-hashing unchanged files on local disks.
                    if matches_baseline_fast_path(side, entry, baseline, ctx) {
                        return CompareOutcome::Equal;
                    }

                    // Fall through to strict content comparison against `baseline.hash`.
                    if let (Some(eh), Some(bh)) = (&entry.hash, &baseline.hash) {
                        if eh.alg == bh.alg {
                            return if eh.value == bh.value {
                                CompareOutcome::Equal
                            } else {
                                CompareOutcome::Different
                            };
                        }
                        // Mismatched hash algorithms: NEVER silently fall back to mtime (Invariant I7).
                        if ctx.side_supports_hash(side, bh.alg) {
                            return CompareOutcome::NeedsCommonHash { target_alg: bh.alg };
                        }
                        return CompareOutcome::UnknownHashUnavailable;
                    }

                    if let Some(bh) = &baseline.hash {
                        // `entry.hash` is `None`: request `bh.alg` if `side` can compute it.
                        if ctx.side_supports_hash(side, bh.alg) {
                            return CompareOutcome::NeedsCommonHash { target_alg: bh.alg };
                        }
                        // `side` cannot compute `bh.alg` (e.g., SMB/WebDAV without hash support):
                        // fall back to same-side cTag / mtime only when no common hash exists.
                        return compare_metadata_fallback(
                            entry.mtime_ms,
                            base_mtime,
                            entry.ctag.as_deref(),
                            base_ctag,
                            true,
                            ctx.mtime_tolerance_ms,
                        );
                    }

                    // `baseline.hash` is `None` (cannot hash historical baseline): use same-side
                    // cTag / mtime so Pass 1 does not loop forever requesting unmatchable hashes.
                    compare_metadata_fallback(
                        entry.mtime_ms,
                        base_mtime,
                        entry.ctag.as_deref(),
                        base_ctag,
                        true,
                        ctx.mtime_tolerance_ms,
                    )
                }
                CompareMethod::ContentHashAlways => {
                    // Strict mode: ALWAYS require matching-algorithm content hash against baseline.
                    let Some(bh) = &baseline.hash else {
                        return CompareOutcome::UnknownHashUnavailable;
                    };
                    if let Some(eh) = &entry.hash
                        && eh.alg == bh.alg
                    {
                        return if eh.value == bh.value {
                            CompareOutcome::Equal
                        } else {
                            CompareOutcome::Different
                        };
                    }
                    if ctx.side_supports_hash(side, bh.alg) {
                        CompareOutcome::NeedsCommonHash { target_alg: bh.alg }
                    } else {
                        CompareOutcome::UnknownHashUnavailable
                    }
                }
            }
        }
    }
}

/// Compares two live entries (`a` and `b`) directly (`docs/SPEC.md` §6.2.2).
///
/// Set `same_side_ctag_allowed` to `false` when comparing `Left` vs `Right` (unrelated `cTag`
/// namespaces), or `true` when comparing two snapshots from the same endpoint.
pub fn compare_entries(
    a: &FileEntry,
    b: &FileEntry,
    ctx: &CompareContext,
    same_side_ctag_allowed: bool,
) -> CompareOutcome {
    if a.kind != b.kind {
        return CompareOutcome::Different;
    }

    match a.kind {
        EntryKind::Directory => CompareOutcome::Equal,
        EntryKind::Symlink => {
            if a.symlink_target == b.symlink_target {
                CompareOutcome::Equal
            } else {
                CompareOutcome::Different
            }
        }
        EntryKind::File => {
            if a.size != b.size {
                return CompareOutcome::Different;
            }

            compare_file_hashes_or_metadata(
                a.hash.as_ref(),
                b.hash.as_ref(),
                a.mtime_ms,
                b.mtime_ms,
                a.ctag.as_deref(),
                b.ctag.as_deref(),
                same_side_ctag_allowed,
                ctx,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn compare_file_hashes_or_metadata(
    hash_a: Option<&ContentHash>,
    hash_b: Option<&ContentHash>,
    mtime_a: i64,
    mtime_b: i64,
    ctag_a: Option<&str>,
    ctag_b: Option<&str>,
    same_side_ctag_allowed: bool,
    ctx: &CompareContext,
) -> CompareOutcome {
    match ctx.compare_method {
        CompareMethod::TimeAndSize => compare_metadata_fallback(
            mtime_a,
            mtime_b,
            ctag_a,
            ctag_b,
            same_side_ctag_allowed,
            ctx.mtime_tolerance_ms,
        ),
        CompareMethod::ContentHashAlways => {
            if let (Some(ha), Some(hb)) = (hash_a, hash_b)
                && ha.alg == hb.alg
            {
                return if ha.value == hb.value {
                    CompareOutcome::Equal
                } else {
                    CompareOutcome::Different
                };
            }
            if let Some(target_alg) = ctx.common_hash_alg {
                CompareOutcome::NeedsCommonHash { target_alg }
            } else {
                CompareOutcome::UnknownHashUnavailable
            }
        }
        CompareMethod::HashIfAvailable => {
            // 1. Both have hashes with the same algorithm -> authoritative comparison.
            if let (Some(ha), Some(hb)) = (hash_a, hash_b)
                && ha.alg == hb.alg
            {
                return if ha.value == hb.value {
                    CompareOutcome::Equal
                } else {
                    CompareOutcome::Different
                };
            }

            // 2. A common hash algorithm exists -> request it rather than falling back to mtime.
            if let Some(target_alg) = ctx.common_hash_alg {
                return CompareOutcome::NeedsCommonHash { target_alg };
            }

            // 3. Mismatched hash algorithms with no common hash MUST NEVER silently report Equal (I7).
            if hash_a.is_some() && hash_b.is_some() {
                return CompareOutcome::UnknownHashUnavailable;
            }

            // 4. Genuine no-common-hash pair (e.g., SFTP/SMB <-> OneDrive): fall back to cTag / mtime.
            compare_metadata_fallback(
                mtime_a,
                mtime_b,
                ctag_a,
                ctag_b,
                same_side_ctag_allowed,
                ctx.mtime_tolerance_ms,
            )
        }
    }
}

fn compare_metadata_fallback(
    mtime_a: i64,
    mtime_b: i64,
    ctag_a: Option<&str>,
    ctag_b: Option<&str>,
    same_side_ctag_allowed: bool,
    tol_ms: u64,
) -> CompareOutcome {
    // Missing `cTag` (`None`) NEVER implies `Equal`.
    if same_side_ctag_allowed && let (Some(ca), Some(cb)) = (ctag_a, ctag_b) {
        return if ca == cb {
            CompareOutcome::Equal
        } else {
            CompareOutcome::Different
        };
    }

    if mtime_a.abs_diff(mtime_b) <= tol_ms {
        CompareOutcome::Equal
    } else {
        CompareOutcome::Different
    }
}

/// Checks whether an existing `baseline` already faithfully reflects both `left` and `right`
/// (used in `Mirror`/`Update` modes to decide between `NoOp` / `RefreshFileIdOnly` / `RecordBaselineOnly`).
pub(crate) fn baseline_matches_converged_pair(
    left: &FileEntry,
    right: &FileEntry,
    baseline: &BaselineEntry,
    ctx: &CompareContext,
) -> BaselineConvergeState {
    if baseline.kind != left.kind || baseline.kind != right.kind {
        return BaselineConvergeState::NeedsRecord;
    }

    let metadata_matches = match left.kind {
        EntryKind::Directory => true,
        EntryKind::Symlink => {
            baseline.symlink_target == left.symlink_target
                && baseline.symlink_target == right.symlink_target
                && left.etag.as_deref() == baseline.left_etag.as_deref()
                && right.etag.as_deref() == baseline.right_etag.as_deref()
        }
        EntryKind::File => {
            let hash_ok = match (&baseline.hash, &left.hash, &right.hash) {
                (Some(bh), Some(lh), _) if bh.alg != lh.alg || bh.value != lh.value => false,
                (Some(bh), _, Some(rh)) if bh.alg != rh.alg || bh.value != rh.value => false,
                (None, Some(_), _) | (None, _, Some(_)) => false,
                _ => true,
            };
            baseline.size == left.size
                && baseline.size == right.size
                && ctx.mtimes_within_tolerance(left.mtime_ms, baseline.left_mtime_ms)
                && ctx.mtimes_within_tolerance(right.mtime_ms, baseline.right_mtime_ms)
                && left.etag.as_deref() == baseline.left_etag.as_deref()
                && right.etag.as_deref() == baseline.right_etag.as_deref()
                && left.ctag.as_deref() == baseline.left_ctag.as_deref()
                && right.ctag.as_deref() == baseline.right_ctag.as_deref()
                && hash_ok
        }
    };

    if !metadata_matches {
        return BaselineConvergeState::NeedsRecord;
    }

    let file_id_churned = left.file_id.as_deref() != baseline.left_file_id.as_deref()
        || right.file_id.as_deref() != baseline.right_file_id.as_deref();
    if file_id_churned {
        BaselineConvergeState::RefreshFileId
    } else {
        BaselineConvergeState::UpToDate
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BaselineConvergeState {
    UpToDate,
    RefreshFileId,
    NeedsRecord,
}
