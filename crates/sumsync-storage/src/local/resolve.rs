//! Sparse `RelPath (NFC) -> raw on-disk PathBuf` resolution, NFC normalization-collision
//! detection, and case-insensitive FS anti-aliasing guards (`docs/specs/storage.md` §4.1(2)).

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, Metadata};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};

use sumsync_model::{CaseFoldingMode, EndpointCapabilities, RelPath};
use unicode_normalization::UnicodeNormalization;

use super::os;
use crate::error::StorageError;

#[derive(Debug, Clone)]
pub(crate) struct DirCaseSummary {
    pub(crate) has_non_ascii: bool,
    pub(crate) stamp: Option<os::DirStamp>,
    /// Counts of folded basenames (under `capabilities.case_folding`). Populated only when
    /// `!capabilities.is_case_sensitive()` and `has_non_ascii || !cfg!(windows)`.
    pub(crate) folded_counts: Option<HashMap<String, usize>>,
    #[cfg(not(any(windows, target_os = "macos")))]
    pub(crate) raw_names: Option<HashSet<OsString>>,
}

impl DirCaseSummary {
    pub(crate) fn from_raw_names<'a>(
        raw_names: impl IntoIterator<Item = &'a OsStr>,
        capabilities: &EndpointCapabilities,
        stamp: Option<os::DirStamp>,
    ) -> Self {
        let is_ci = !capabilities.is_case_sensitive();
        let mut has_non_ascii = false;
        let mut collected: Vec<(OsString, String)> = Vec::new();
        for os_name in raw_names {
            if let Some(s) = os_name.to_str() {
                if !s.is_ascii() {
                    has_non_ascii = true;
                }
                if is_ci {
                    let nfc: String = s.nfc().collect();
                    collected.push((os_name.to_os_string(), nfc));
                }
            } else {
                has_non_ascii = true;
            }
        }
        let need_folded = is_ci && (has_non_ascii || !cfg!(windows));
        let folded_counts = if need_folded {
            let mut map = HashMap::with_capacity(collected.len());
            for (_, nfc) in &collected {
                if let Ok(rel) = RelPath::from_segments([nfc.as_str()]) {
                    *map.entry(capabilities.case_fold(&rel)).or_insert(0) += 1;
                }
            }
            Some(map)
        } else {
            None
        };
        #[cfg(not(any(windows, target_os = "macos")))]
        let raw_set = if is_ci {
            Some(collected.into_iter().map(|(raw, _)| raw).collect())
        } else {
            None
        };
        Self {
            has_non_ascii,
            stamp,
            folded_counts,
            #[cfg(not(any(windows, target_os = "macos")))]
            raw_names: raw_set,
        }
    }

    fn has_colliding_sibling(
        &self,
        nfc_seg: &str,
        matched_nfc_exists: bool,
        exclude_raw_name_nfc_fold: Option<&str>,
        capabilities: &EndpointCapabilities,
    ) -> Option<bool> {
        let folded_counts = self.folded_counts.as_ref()?;
        let target_rel = RelPath::from_segments([nfc_seg]).ok()?;
        let target_fold = capabilities.case_fold(&target_rel);
        let total = folded_counts.get(&target_fold).copied().unwrap_or(0);
        let mut adjusted = total;
        if matched_nfc_exists && adjusted > 0 {
            adjusted -= 1;
        }
        if let Some(excl_fold) = exclude_raw_name_nfc_fold
            && excl_fold == target_fold
            && adjusted > 0
        {
            adjusted -= 1;
        }
        Some(adjusted > 0)
    }
}

#[derive(Debug, Default)]
struct CacheState {
    /// Sparse map storing ONLY nodes whose raw on-disk basename differs from NFC (`raw != NFC`).
    exceptions: HashMap<RelPath, OsString>,
    /// Normalized paths known to have `> 1` NFC-equivalent siblings from the last `scan()` or probe.
    known_collisions: HashSet<RelPath>,
    /// Per-directory summary populated by `scan()` and refreshed lazily by `read_dir` probes so
    /// flat case-insensitive directories stay `O(1)` per operation without weakening I6 soundness.
    dir_case: HashMap<Option<RelPath>, DirCaseSummary>,
    /// `true` once a full `scan()` has populated `exceptions` and `known_collisions`.
    scanned: bool,
}

/// Sparse `RelPath (NFC) -> raw OS basename` cache storing ONLY nodes whose raw on-disk
/// basename differs from Unicode NFC (`raw != NFC`), plus known normalization collisions.
///
/// Absent entries resolve verbatim as NFC, keeping memory overhead and mutation invalidation
/// near zero on 500k-entry trees while allowing warm `O(1)` lookups with automatic parent
/// `read_dir()` fallback on cold/pre-scan endpoints, stale entries, and known collisions.
#[derive(Debug, Clone, Default)]
pub(crate) struct RawNameExceptions {
    inner: Arc<RwLock<CacheState>>,
    #[cfg(test)]
    read_dir_probe_count: Arc<std::sync::atomic::AtomicUsize>,
}

impl RawNameExceptions {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub(crate) fn record_read_dir_probe(&self) {
        self.read_dir_probe_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn reset_read_dir_probe_count(&self) {
        self.read_dir_probe_count
            .store(0, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn read_dir_probe_count(&self) -> usize {
        self.read_dir_probe_count
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Returns `true` once a full `scan()` has seeded this endpoint's sparse cache.
    pub(crate) fn is_scanned(&self) -> bool {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .scanned
    }

    /// Looks up a cached non-NFC raw on-disk basename for `path`, if any.
    pub(crate) fn get(&self, path: &RelPath) -> Option<OsString> {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .exceptions
            .get(path)
            .cloned()
    }

    /// Returns `true` if `path` is currently known to have `> 1` NFC-equivalent siblings.
    pub(crate) fn is_known_collision(&self, path: &RelPath) -> bool {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .known_collisions
            .contains(path)
    }

    /// Updates the sparse cache for `path`: inserts ONLY when `raw_name != nfc_seg`, removes any
    /// stale entry when `raw_name == nfc_seg`, and clears any prior collision marker for `path`.
    ///
    /// Uses a read-lock fast check to avoid exclusive write-lock contention on normal NFC entries.
    pub(crate) fn record(&self, path: &RelPath, nfc_seg: &str, raw_name: &OsStr) {
        if raw_name == OsStr::new(nfc_seg) {
            let needs_write = {
                let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
                guard.exceptions.contains_key(path) || guard.known_collisions.contains(path)
            };
            if needs_write {
                let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
                guard.exceptions.remove(path);
                guard.known_collisions.remove(path);
            }
        } else {
            let already_matches = {
                let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
                guard.exceptions.get(path).map(OsString::as_os_str) == Some(raw_name)
                    && !guard.known_collisions.contains(path)
            };
            if !already_matches {
                let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
                guard
                    .exceptions
                    .insert(path.clone(), raw_name.to_os_string());
                guard.known_collisions.remove(path);
            }
        }
    }

    /// Marks `path` as having `> 1` NFC-equivalent siblings and evicts stale exceptions under it.
    pub(crate) fn record_collision(&self, path: &RelPath) {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        guard
            .exceptions
            .retain(|k, _| k != path && !k.is_descendant_of(path));
        guard.known_collisions.insert(path.clone());
    }

    /// Evicts `path` and all of its descendants from the sparse cache, collision set, and dir summaries.
    pub(crate) fn evict_subtree(&self, path: &RelPath) {
        let needs_evict = {
            let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
            guard
                .exceptions
                .keys()
                .any(|k| k == path || k.is_descendant_of(path))
                || guard
                    .known_collisions
                    .iter()
                    .any(|k| k == path || k.is_descendant_of(path))
                || guard.dir_case.keys().any(|k| {
                    k.as_ref()
                        .is_some_and(|p| p == path || p.is_descendant_of(path))
                })
        };
        if needs_evict {
            let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
            guard
                .exceptions
                .retain(|k, _| k != path && !k.is_descendant_of(path));
            guard
                .known_collisions
                .retain(|k| k != path && !k.is_descendant_of(path));
            guard.dir_case.retain(|k, _| {
                k.as_ref()
                    .is_none_or(|p| p != path && !p.is_descendant_of(path))
            });
        }
    }

    /// Evicts strictly descendant entries beneath `path` from the sparse cache, collision set, and dir summaries.
    pub(crate) fn evict_descendants(&self, path: &RelPath) {
        let needs_evict = {
            let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
            guard.exceptions.keys().any(|k| k.is_descendant_of(path))
                || guard
                    .known_collisions
                    .iter()
                    .any(|k| k.is_descendant_of(path))
                || guard
                    .dir_case
                    .keys()
                    .any(|k| k.as_ref().is_some_and(|p| p.is_descendant_of(path)))
        };
        if needs_evict {
            let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
            guard.exceptions.retain(|k, _| !k.is_descendant_of(path));
            guard.known_collisions.retain(|k| !k.is_descendant_of(path));
            guard
                .dir_case
                .retain(|k, _| k.as_ref().is_none_or(|p| !p.is_descendant_of(path)));
        }
    }

    /// Re-prefixes cached descendant exceptions and known collisions from `from` to `to` after a
    /// directory move, evicting stale entries and dir summaries at `from`, `to`, and descendants.
    pub(crate) fn remap_moved_subtree(&self, from: &RelPath, to: &RelPath, to_raw_name: &OsStr) {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let from_prefix = format!("{}/", from.as_str());

        let mut moved_exceptions: Vec<(RelPath, OsString)> = Vec::new();
        guard.exceptions.retain(|k, v| {
            if let Some(suffix) = k.as_str().strip_prefix(&from_prefix) {
                if let Ok(suffix_rel) = RelPath::new(suffix) {
                    moved_exceptions.push((to.join_path(&suffix_rel), v.clone()));
                }
                false
            } else {
                k != from && k != to && !k.is_descendant_of(to)
            }
        });
        for (new_key, raw) in moved_exceptions {
            guard.exceptions.insert(new_key, raw);
        }

        let mut moved_collisions: Vec<RelPath> = Vec::new();
        guard.known_collisions.retain(|k| {
            if let Some(suffix) = k.as_str().strip_prefix(&from_prefix) {
                if let Ok(suffix_rel) = RelPath::new(suffix) {
                    moved_collisions.push(to.join_path(&suffix_rel));
                }
                false
            } else {
                k != from && k != to && !k.is_descendant_of(to)
            }
        });
        for new_key in moved_collisions {
            guard.known_collisions.insert(new_key);
        }

        guard.dir_case.retain(|k, _| {
            k.as_ref().is_none_or(|p| {
                p != from && !p.is_descendant_of(from) && p != to && !p.is_descendant_of(to)
            })
        });

        if to_raw_name != OsStr::new(to.file_name()) {
            guard
                .exceptions
                .insert(to.clone(), to_raw_name.to_os_string());
        }
    }

    /// Atomically replaces the sparse exception map and collision set after a full `scan()`.
    pub(crate) fn replace_scan_state(
        &self,
        new_exceptions: HashMap<RelPath, OsString>,
        new_collisions: HashSet<RelPath>,
        new_dir_case: HashMap<Option<RelPath>, DirCaseSummary>,
    ) {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        guard.exceptions = new_exceptions;
        guard.known_collisions = new_collisions;
        guard.dir_case = new_dir_case;
        guard.scanned = true;
    }

    /// Stores a freshly scanned [`DirCaseSummary`] for `parent_rel`.
    pub(crate) fn set_dir_case(&self, parent_rel: Option<RelPath>, summary: DirCaseSummary) {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        guard.dir_case.insert(parent_rel, summary);
    }

    /// Updates a warm [`DirCaseSummary`] after `LocalEndpoint` adds or replaces an entry in
    /// `parent_rel`, ONLY if `pre_stamp` still matches the cached stamp (so external concurrent
    /// edits are never masked).
    pub(crate) fn note_dir_mutation(
        &self,
        parent_rel: Option<&RelPath>,
        pre_stamp: Option<&os::DirStamp>,
        post_stamp: Option<os::DirStamp>,
        added_raw: Option<&OsStr>,
        removed_raw: Option<&OsStr>,
        capabilities: &EndpointCapabilities,
    ) {
        let key = parent_rel.cloned();
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let Some(summary) = guard.dir_case.get_mut(&key) else {
            return;
        };
        if pre_stamp.is_none() || summary.stamp.as_ref() != pre_stamp {
            // An external mutation occurred concurrently; drop stale summary so next probe rescans.
            guard.dir_case.remove(&key);
            return;
        }
        if let Some(raw) = removed_raw
            && let Some(s) = raw.to_str()
        {
            if let Some(ref mut counts) = summary.folded_counts {
                let nfc: String = s.nfc().collect();
                if let Ok(rel) = RelPath::from_segments([nfc.as_str()]) {
                    let fold = capabilities.case_fold(&rel);
                    if let Some(cnt) = counts.get_mut(&fold) {
                        if *cnt <= 1 {
                            counts.remove(&fold);
                        } else {
                            *cnt -= 1;
                        }
                    }
                }
            }
            #[cfg(not(any(windows, target_os = "macos")))]
            if let Some(ref mut raws) = summary.raw_names {
                raws.remove(raw);
            }
        }
        if let Some(raw) = added_raw {
            if let Some(s) = raw.to_str() {
                if !s.is_ascii() {
                    summary.has_non_ascii = true;
                }
                if let Some(ref mut counts) = summary.folded_counts {
                    let nfc: String = s.nfc().collect();
                    if let Ok(rel) = RelPath::from_segments([nfc.as_str()]) {
                        *counts.entry(capabilities.case_fold(&rel)).or_insert(0) += 1;
                    }
                } else if summary.has_non_ascii && !capabilities.is_case_sensitive() {
                    // Transitioned from pure-ASCII to non-ASCII: drop summary so next probe rebuilds.
                    guard.dir_case.remove(&key);
                    return;
                }
            } else {
                summary.has_non_ascii = true;
                guard.dir_case.remove(&key);
                return;
            }
            #[cfg(not(any(windows, target_os = "macos")))]
            if let Some(ref mut raws) = summary.raw_names {
                raws.insert(raw.to_os_string());
            }
        }
        summary.stamp = post_stamp;
    }

    /// Queries the cached [`DirCaseSummary`] for `parent_rel` if its stamp matches `live_stamp`.
    fn fresh_dir_case(
        &self,
        parent_rel: Option<&RelPath>,
        live_stamp: Option<&os::DirStamp>,
    ) -> Option<DirCaseSummary> {
        let live = live_stamp?;
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        let summary = guard.dir_case.get(&parent_rel.cloned())?;
        if summary.stamp.as_ref() == Some(live) {
            Some(summary.clone())
        } else {
            None
        }
    }

    /// Clears all cached exceptions and collision markers (e.g., if `probe_root` observes a
    /// swapped volume or remounted root fingerprint).
    pub(crate) fn clear(&self) {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        guard.exceptions.clear();
        guard.known_collisions.clear();
        guard.dir_case.clear();
        guard.scanned = false;
    }

    /// Returns a cloned snapshot of the current sparse exception map (`raw != NFC` only).
    pub(crate) fn snapshot(&self) -> HashMap<RelPath, OsString> {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .exceptions
            .clone()
    }
}

/// Returns `true` if there exists ANY distinct Unicode string `raw != nfc_seg` whose NFC
/// normalization equals `nfc_seg`.
///
/// In Unicode, `'K'` (`U+004B` <- `U+212A` KELVIN SIGN `K`), `';'` (`U+003B` <- `U+037E`
/// GREEK QUESTION MARK `;`), and ``'`'`` (`U+0060` <- `U+1FEF` GREEK VARIA) are the ONLY ASCII
/// characters produced by NFC normalization of a distinct code point; all other NFC-equivalent
/// pairs involve non-ASCII scalars.
/// Therefore any pure-ASCII segment without `'K'`, `';'`, or ``'`'`` is mathematically guaranteed
/// to have zero distinct NFC-equivalent siblings (exhaustively verified across all Unicode scalars
/// in unit tests).
pub(crate) fn segment_may_have_nfc_equivalents(nfc_seg: &str) -> bool {
    !nfc_seg.is_ascii() || nfc_seg.contains(['K', ';', '`'])
}

/// Returns `true` if `nfc_seg` could collide under [`CaseFoldingMode::UnicodeSimple`] with a
/// sibling that Windows NTFS `$UpCase` does NOT natively fold together.
///
/// For pure-ASCII segments, Windows NTFS `$UpCase` natively folds all ASCII `A-Z`/`a-z` pairs
/// (so `FindFirstFileW` detects ASCII case collisions in `O(1)`), while the ONLY non-ASCII
/// Unicode scalars whose `UnicodeSimple` fold is ASCII are `U+017F` (`ſ` -> `'s'`) and `U+212A`
/// (`K` -> `'k'`), plus the NFC-to-ASCII scalars `U+037E -> ';'` and ``U+1FEF -> '`'``.
/// Exhaustively verified across all 1,112,064 Unicode scalars in unit tests.
pub(crate) fn segment_may_have_non_native_ntfs_case_collision(nfc_seg: &str) -> bool {
    !nfc_seg.is_ascii() || nfc_seg.contains(['K', 'k', 'S', 's', ';', '`'])
}

/// Resolved raw on-disk filesystem entry for a single NFC path segment.
#[derive(Debug)]
pub(crate) struct ResolvedSegment {
    /// Exact extended-length on-disk path (`parent_dir.join(raw_name)`).
    pub(crate) path: PathBuf,
    /// Exact raw on-disk basename as stored by the host filesystem.
    #[cfg(windows)]
    pub(crate) raw_name: OsString,
    /// `symlink_metadata` captured for `path`.
    pub(crate) meta: Metadata,
}

/// Result of probing a single NFC segment inside a verified parent directory.
#[derive(Debug)]
pub(crate) struct SegmentProbe {
    /// The unique exact NFC-equivalent entry on disk, if present.
    pub(crate) matched: Option<ResolvedSegment>,
    /// `true` iff `!capabilities.is_case_sensitive()` and a DIFFERENT sibling in `parent_dir`
    /// collides with `nfc_seg` under `capabilities.case_folding` (excluding `exclude_raw_for_case`).
    pub(crate) case_collision: bool,
}

/// Probes `parent_dir` for the single NFC segment `nfc_seg` (at logical path `step_rel`).
///
/// Hybrid resolution strategy (`docs/specs/storage.md` §4.1(2)):
/// 1. **Known collision / cold NFC-ambiguous / non-Windows case-insensitive / Unicode-case write:**
///    scans `parent_dir` via `read_dir()` to guarantee fail-closed `> 1` NFC-sibling detection,
///    exact case-sensitive NFC matching, and endpoint-accurate case-collision checks.
/// 2. **Warm sparse-cache fast path (`O(1)`):** consults `cache.get(step_rel)` (falling back to
///    verbatim `nfc_seg` when absent) and probes via `symlink_metadata`, verifying exact on-disk
///    basename on Windows via `FindFirstFileW` (`os::exact_on_disk_basename`) so `CAFÉ.txt` /
///    `README.txt` never silently alias `Café.txt` / `readme.txt` — and also catching ASCII
///    case-colliding siblings in `O(1)` on Windows NTFS writes.
/// 3. **Automatic stale-cache & external-NFD fallback:** if the fast path misses (or hits a
///    case alias) on a cached exception or NFC-ambiguous segment, automatically falls back to
///    `probe_segment_read_dir` to recover from external renames (`Cafe\u{0301}.txt` -> `Café.txt`),
///    discover newly-created NFD siblings, or evict stale cache entries.
#[allow(clippy::too_many_arguments)]
pub(crate) fn probe_segment(
    parent_dir: &Path,
    step_rel: &RelPath,
    nfc_seg: &str,
    capabilities: &EndpointCapabilities,
    cache: &RawNameExceptions,
    check_case_collisions: bool,
    exclude_raw_for_case: Option<&OsStr>,
) -> Result<SegmentProbe, StorageError> {
    probe_segment_with_trust(
        parent_dir,
        step_rel,
        nfc_seg,
        capabilities,
        cache,
        check_case_collisions,
        exclude_raw_for_case,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn probe_segment_with_trust(
    parent_dir: &Path,
    step_rel: &RelPath,
    nfc_seg: &str,
    capabilities: &EndpointCapabilities,
    cache: &RawNameExceptions,
    check_case_collisions: bool,
    exclude_raw_for_case: Option<&OsStr>,
    trust_dir_stamp: bool,
) -> Result<SegmentProbe, StorageError> {
    os::validate_host_segment(nfc_seg)?;

    let parent_rel = step_rel.parent();
    let needs_case_scan = check_case_collisions
        && !capabilities.is_case_sensitive()
        && (capabilities.case_folding != CaseFoldingMode::UnicodeSimple
            || segment_may_have_non_native_ntfs_case_collision(nfc_seg));
    let needs_exact_scan = !cfg!(windows) && !capabilities.is_case_sensitive();

    // Consult the warm per-directory summary (gated by high-precision `DirStamp` match and
    // `trust_dir_stamp`) so flat directories stay O(1) without weakening I6 soundness.
    let fresh_summary = if trust_dir_stamp && (needs_case_scan || needs_exact_scan) {
        #[cfg(windows)]
        let live_stamp = os::dir_stamp(parent_dir);
        #[cfg(unix)]
        let live_stamp = None;
        cache.fresh_dir_case(parent_rel.as_ref(), live_stamp.as_ref())
    } else {
        None
    };

    let can_skip_case_read_dir = if let Some(ref summary) = fresh_summary {
        if capabilities.case_folding == CaseFoldingMode::UnicodeSimple && cfg!(windows) {
            // On Windows NTFS, pure-ASCII dirs have zero `ſ`/`K`/non-ASCII siblings so
            // `FindFirstFileW` checks all ASCII collisions in O(1); dirs with non-ASCII entries
            // use `folded_counts` in O(1).
            (!summary.has_non_ascii && nfc_seg.is_ascii()) || summary.folded_counts.is_some()
        } else {
            summary.folded_counts.is_some()
        }
    } else {
        false
    };

    let needs_read_dir_for_case_check = needs_case_scan && !can_skip_case_read_dir;

    #[cfg(windows)]
    let can_skip_exact_read_dir = true;
    #[cfg(not(windows))]
    let can_skip_exact_read_dir = !needs_exact_scan || fresh_summary.is_some();

    let must_scan_dir = cache.is_known_collision(step_rel)
        || (!cache.is_scanned() && segment_may_have_nfc_equivalents(nfc_seg))
        || !can_skip_exact_read_dir
        || needs_read_dir_for_case_check;

    if must_scan_dir {
        return probe_segment_read_dir(
            parent_dir,
            step_rel,
            nfc_seg,
            capabilities,
            cache,
            check_case_collisions,
            exclude_raw_for_case,
            trust_dir_stamp,
        );
    }

    let mut probe = probe_segment_fast_path(
        parent_dir,
        step_rel,
        nfc_seg,
        capabilities,
        cache,
        check_case_collisions,
        exclude_raw_for_case,
    )?;

    // When `check_case_collisions` was satisfied via `fresh_summary.folded_counts`, merge the
    // warm O(1) folded collision result into `probe.case_collision`.
    if check_case_collisions
        && !capabilities.is_case_sensitive()
        && let Some(ref summary) = fresh_summary
        && summary.folded_counts.is_some()
    {
        let excl_fold = exclude_raw_for_case
            .and_then(OsStr::to_str)
            .map(|s| s.nfc().collect::<String>())
            .and_then(|nfc| RelPath::from_segments([nfc.as_str()]).ok())
            .map(|r| capabilities.case_fold(&r));
        if let Some(collides) = summary.has_colliding_sibling(
            nfc_seg,
            probe.matched.is_some(),
            excl_fold.as_deref(),
            capabilities,
        ) {
            probe.case_collision = probe.case_collision || collides;
        }
    }

    Ok(probe)
}

#[allow(clippy::too_many_arguments)]
fn probe_segment_fast_path(
    parent_dir: &Path,
    step_rel: &RelPath,
    nfc_seg: &str,
    capabilities: &EndpointCapabilities,
    cache: &RawNameExceptions,
    check_case_collisions: bool,
    exclude_raw_for_case: Option<&OsStr>,
) -> Result<SegmentProbe, StorageError> {
    let cached_raw = cache.get(step_rel);
    let candidate_name: &OsStr = cached_raw.as_deref().unwrap_or_else(|| OsStr::new(nfc_seg));
    let candidate = os::to_extended_path(&parent_dir.join(candidate_name));
    let can_have_other_raw = cached_raw.is_some() || segment_may_have_nfc_equivalents(nfc_seg);

    let meta = match fs::symlink_metadata(&candidate) {
        Ok(m) => m,
        Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            if can_have_other_raw {
                // Stale exception-map entry (e.g., external NFD -> NFC rename) or newly created
                // NFD sibling after `scan()`: fall back to parent `read_dir()`.
                return probe_segment_read_dir(
                    parent_dir,
                    step_rel,
                    nfc_seg,
                    capabilities,
                    cache,
                    check_case_collisions,
                    exclude_raw_for_case,
                    true,
                );
            }
            cache.evict_subtree(step_rel);
            return Ok(SegmentProbe {
                matched: None,
                case_collision: false,
            });
        }
        Err(err) => return Err(os::map_io_error(&err, step_rel)),
    };

    if capabilities.is_case_sensitive() {
        #[cfg(windows)]
        let raw_name = candidate_name.to_os_string();
        return Ok(SegmentProbe {
            matched: Some(ResolvedSegment {
                path: candidate,
                #[cfg(windows)]
                raw_name,
                meta,
            }),
            case_collision: false,
        });
    }

    #[cfg(windows)]
    {
        let Some(actual_name) = os::exact_on_disk_basename(&candidate)
            .map_err(|err| os::map_io_error(&err, step_rel))?
        else {
            if can_have_other_raw {
                return probe_segment_read_dir(
                    parent_dir,
                    step_rel,
                    nfc_seg,
                    capabilities,
                    cache,
                    check_case_collisions,
                    exclude_raw_for_case,
                    true,
                );
            }
            cache.evict_subtree(step_rel);
            return Ok(SegmentProbe {
                matched: None,
                case_collision: false,
            });
        };

        if actual_name == candidate_name {
            Ok(SegmentProbe {
                matched: Some(ResolvedSegment {
                    path: candidate,
                    raw_name: actual_name,
                    meta,
                }),
                case_collision: false,
            })
        } else if can_have_other_raw {
            // Case-only alias hit (e.g., `CAFÉ.txt` when looking for `Café.txt`) on an
            // NFC-ambiguous or cached segment: fall back to `read_dir()` so any distinct raw NFD
            // sibling (`Cafe\u{0301}.txt`) is still found or colliding siblings fail closed.
            probe_segment_read_dir(
                parent_dir,
                step_rel,
                nfc_seg,
                capabilities,
                cache,
                check_case_collisions,
                exclude_raw_for_case,
                true,
            )
        } else {
            // Pure-ASCII case-only alias (or 8.3 short name) on case-insensitive NTFS is NOT a
            // match for `nfc_seg`, and directly proves a colliding sibling exists when creating.
            cache.evict_subtree(step_rel);
            let case_collision =
                check_case_collisions && exclude_raw_for_case != Some(actual_name.as_os_str());
            Ok(SegmentProbe {
                matched: None,
                case_collision,
            })
        }
    }

    #[cfg(not(windows))]
    {
        let _ = (check_case_collisions, exclude_raw_for_case);
        unreachable!("non-Windows case-insensitive endpoints always take probe_segment_read_dir")
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn probe_segment_read_dir(
    parent_dir: &Path,
    step_rel: &RelPath,
    nfc_seg: &str,
    capabilities: &EndpointCapabilities,
    cache: &RawNameExceptions,
    check_case_collisions: bool,
    exclude_raw_for_case: Option<&OsStr>,
    trust_dir_stamp: bool,
) -> Result<SegmentProbe, StorageError> {
    #[cfg(test)]
    cache.record_read_dir_probe();

    #[cfg(windows)]
    let pre_stamp = if trust_dir_stamp {
        os::dir_stamp(parent_dir)
    } else {
        None
    };
    #[cfg(not(windows))]
    let _ = trust_dir_stamp;

    let entries = match fs::read_dir(parent_dir) {
        Ok(rd) => rd,
        Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            cache.evict_subtree(step_rel);
            return Ok(SegmentProbe {
                matched: None,
                case_collision: false,
            });
        }
        Err(err) => return Err(os::map_io_error(&err, step_rel)),
    };

    let check_case = check_case_collisions && !capabilities.is_case_sensitive();
    let target_seg_rel = if check_case {
        RelPath::from_segments([nfc_seg]).ok()
    } else {
        None
    };
    let target_folded = target_seg_rel
        .as_ref()
        .map(|rel| capabilities.case_fold(rel));

    let mut nfc_matches: Vec<(OsString, String)> = Vec::new();
    let mut case_collision = false;
    let mut all_raw_names: Vec<OsString> = Vec::new();

    for item in entries {
        let entry = item.map_err(|err| os::map_io_error(&err, step_rel))?;
        let os_name = entry.file_name();
        all_raw_names.push(os_name.clone());
        let Some(raw_str) = os_name.to_str() else {
            continue;
        };
        let entry_nfc: String = raw_str.nfc().collect();
        if entry_nfc == nfc_seg {
            let raw_owned = raw_str.to_owned();
            nfc_matches.push((os_name, raw_owned));
        } else if check_case
            && exclude_raw_for_case != Some(os_name.as_os_str())
            && let (Some(target_rel), Some(t_fold)) = (&target_seg_rel, &target_folded)
            && let Ok(existing_rel) = RelPath::from_segments([entry_nfc.as_str()])
            && existing_rel != *target_rel
            && capabilities.case_fold(&existing_rel) == *t_fold
        {
            case_collision = true;
        }
    }

    #[cfg(windows)]
    if trust_dir_stamp && pre_stamp.is_some() {
        let summary = DirCaseSummary::from_raw_names(
            all_raw_names.iter().map(OsString::as_os_str),
            capabilities,
            pre_stamp,
        );
        cache.set_dir_case(step_rel.parent(), summary);
    }
    #[cfg(not(windows))]
    let _ = all_raw_names;

    if nfc_matches.len() > 1 {
        cache.record_collision(step_rel);
        let mut raw_names: Vec<String> = nfc_matches.into_iter().map(|(_, s)| s).collect();
        raw_names.sort();
        return Err(StorageError::Permanent(format!(
            "NFC normalization collision at '{step_rel}': multiple siblings {raw_names:?}"
        )));
    }

    let Some((matched_os, _)) = nfc_matches.into_iter().next() else {
        cache.evict_subtree(step_rel);
        return Ok(SegmentProbe {
            matched: None,
            case_collision,
        });
    };

    let full_path = os::to_extended_path(&parent_dir.join(&matched_os));
    match fs::symlink_metadata(&full_path) {
        Ok(meta) => {
            cache.record(step_rel, nfc_seg, &matched_os);
            Ok(SegmentProbe {
                matched: Some(ResolvedSegment {
                    path: full_path,
                    #[cfg(windows)]
                    raw_name: matched_os,
                    meta,
                }),
                case_collision,
            })
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            // Entry vanished concurrently between `read_dir` and `symlink_metadata`.
            cache.evict_subtree(step_rel);
            Ok(SegmentProbe {
                matched: None,
                case_collision,
            })
        }
        Err(err) => Err(os::map_io_error(&err, step_rel)),
    }
}

/// Resolves the parent directory of `path` to its real on-disk `PathBuf` without following
/// any symlink or junction ancestors (failing closed on collisions, symlink escapes, or
/// missing/non-directory ancestors).
#[cfg(windows)]
pub(crate) fn resolve_parent_dir_no_follow(
    canonical_root: &Path,
    path: &RelPath,
    capabilities: &EndpointCapabilities,
    cache: &RawNameExceptions,
) -> Result<PathBuf, StorageError> {
    let mut cur = canonical_root.to_path_buf();

    for anc in path.ancestors() {
        let seg = anc.file_name();
        let probe = probe_segment(&cur, &anc, seg, capabilities, cache, false, None)?;
        let Some(resolved) = probe.matched else {
            return Err(StorageError::Permanent(format!(
                "parent directory does not exist for '{path}'"
            )));
        };
        if os::is_symlink_or_junction(&resolved.path, &resolved.meta) {
            return Err(StorageError::PermissionDenied(format!(
                "refusing to traverse symlink/junction ancestor '{anc}' for '{path}'"
            )));
        }
        if !resolved.meta.is_dir() {
            cache.evict_descendants(&anc);
            return Err(StorageError::Permanent(format!(
                "parent path for '{path}' is not a directory"
            )));
        }
        cur = resolved.path;
    }

    Ok(cur)
}

/// Resolves an existing entry at `path` to its real on-disk `PathBuf` + `Metadata` without
/// following symlinks or junctions at any ancestor or leaf.
///
/// Returns `Ok(None)` when `path` (or any ancestor) does not exist, an ancestor is a regular
/// file, or only a case-only alias exists on a case-insensitive filesystem.
/// Fails closed with [`StorageError::Permanent`] on `> 1` NFC-equivalent siblings at any
/// segment, and with [`StorageError::PermissionDenied`] on symlink/junction ancestors.
#[cfg(windows)]
pub(crate) fn resolve_existing_no_follow(
    canonical_root: &Path,
    path: &RelPath,
    capabilities: &EndpointCapabilities,
    cache: &RawNameExceptions,
) -> Result<Option<ResolvedSegment>, StorageError> {
    let mut cur = canonical_root.to_path_buf();

    for anc in path.ancestors() {
        let seg = anc.file_name();
        let probe = probe_segment(&cur, &anc, seg, capabilities, cache, false, None)?;
        let Some(resolved) = probe.matched else {
            return Ok(None);
        };
        if os::is_symlink_or_junction(&resolved.path, &resolved.meta) {
            return Err(StorageError::PermissionDenied(format!(
                "refusing to traverse symlink/junction ancestor '{anc}' for '{path}'"
            )));
        }
        if !resolved.meta.is_dir() {
            cache.evict_descendants(&anc);
            return Ok(None);
        }
        cur = resolved.path;
    }

    let leaf_probe = probe_segment(
        &cur,
        path,
        path.file_name(),
        capabilities,
        cache,
        false,
        None,
    )?;
    Ok(leaf_probe.matched)
}

/// Resolves `path` under `SymlinkPolicy::Follow`, enforcing strict root containment on any
/// symlink/junction ancestor BEFORE accessing deeper components, while applying full NFC
/// raw-name resolution, fail-closed collision detection, and case-alias guards at every segment.
///
/// Returns `Ok(None)` when an ancestor or leaf is absent or an ancestor is a regular file,
/// or `Ok(Some((resolved_leaf, any_ancestor_symlink)))`.
pub(crate) fn resolve_follow_leaf(
    canonical_root: &Path,
    path: &RelPath,
    capabilities: &EndpointCapabilities,
    cache: &RawNameExceptions,
) -> Result<Option<(ResolvedSegment, bool)>, StorageError> {
    let mut cur = canonical_root.to_path_buf();
    let mut any_ancestor_symlink = false;

    for anc in path.ancestors() {
        let seg = anc.file_name();
        let probe = probe_segment(&cur, &anc, seg, capabilities, cache, false, None)?;
        let Some(resolved) = probe.matched else {
            return Ok(None);
        };
        if os::is_symlink_or_junction(&resolved.path, &resolved.meta) {
            any_ancestor_symlink = true;
            match fs::canonicalize(&resolved.path) {
                Ok(canonical_anc) => {
                    let canonical_anc = os::to_extended_path(&canonical_anc);
                    if !canonical_anc.starts_with(canonical_root) {
                        return Err(StorageError::PermissionDenied(format!(
                            "symlink ancestor '{anc}' for '{path}' escapes canonical sync root"
                        )));
                    }
                    cur = canonical_anc;
                }
                Err(err)
                    if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) =>
                {
                    return Ok(None);
                }
                Err(err) => return Err(os::map_io_error(&err, path)),
            }
        } else if !resolved.meta.is_dir() {
            cache.evict_descendants(&anc);
            return Ok(None);
        } else {
            cur = resolved.path;
        }
    }

    let leaf_probe = probe_segment(
        &cur,
        path,
        path.file_name(),
        capabilities,
        cache,
        false,
        None,
    )?;
    Ok(leaf_probe.matched.map(|leaf| (leaf, any_ancestor_symlink)))
}

#[cfg(unix)]
pub(crate) struct ResolvedSegmentAt {
    pub(crate) path: PathBuf,
    pub(crate) raw_name: OsString,
    pub(crate) meta: os::UnixEntryMeta,
}

#[cfg(unix)]
pub(crate) struct SegmentProbeAt {
    pub(crate) matched: Option<ResolvedSegmentAt>,
    pub(crate) case_collision: bool,
}

#[cfg(unix)]
pub(crate) struct ResolvedDirAt {
    pub(crate) fd: std::os::fd::OwnedFd,
    pub(crate) path: PathBuf,
}

#[cfg(unix)]
pub(crate) struct ResolvedExistingAt {
    pub(crate) parent_fd: std::os::fd::OwnedFd,
    pub(crate) parent_path: PathBuf,
    pub(crate) leaf: ResolvedSegmentAt,
}

#[cfg(target_os = "macos")]
fn names_case_fold_equal(a: &OsStr, b: &OsStr, capabilities: &EndpointCapabilities) -> bool {
    let (Some(a_str), Some(b_str)) = (a.to_str(), b.to_str()) else {
        return false;
    };
    let a_nfc: String = a_str.nfc().collect();
    let b_nfc: String = b_str.nfc().collect();
    let (Ok(a_rel), Ok(b_rel)) = (
        RelPath::from_segments([a_nfc.as_str()]),
        RelPath::from_segments([b_nfc.as_str()]),
    ) else {
        return false;
    };
    capabilities.case_fold(&a_rel) == capabilities.case_fold(&b_rel)
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn probe_segment_at(
    parent_fd: std::os::fd::RawFd,
    parent_path: &Path,
    step_rel: &RelPath,
    nfc_seg: &str,
    capabilities: &EndpointCapabilities,
    cache: &RawNameExceptions,
    check_case_collisions: bool,
    exclude_raw_for_case: Option<&OsStr>,
    trust_dir_stamp: bool,
) -> Result<SegmentProbeAt, StorageError> {
    os::validate_host_segment(nfc_seg)?;

    let parent_rel = step_rel.parent();
    let needs_case_scan = check_case_collisions && !capabilities.is_case_sensitive();
    let needs_exact_scan = !capabilities.is_case_sensitive();

    let live_stamp = if trust_dir_stamp && (needs_case_scan || needs_exact_scan) {
        os::fstat_fd(parent_fd).ok().map(|m| m.dir_stamp())
    } else {
        None
    };
    let fresh_summary = if trust_dir_stamp && (needs_case_scan || needs_exact_scan) {
        cache.fresh_dir_case(parent_rel.as_ref(), live_stamp.as_ref())
    } else {
        None
    };

    let can_skip_case_scan = fresh_summary
        .as_ref()
        .is_some_and(|s| s.folded_counts.is_some());
    #[cfg(target_os = "macos")]
    let can_skip_exact_scan = true;
    #[cfg(not(target_os = "macos"))]
    let can_skip_exact_scan = fresh_summary
        .as_ref()
        .is_some_and(|s| s.raw_names.is_some());

    let must_scan_dir = cache.is_known_collision(step_rel)
        || (!cache.is_scanned() && segment_may_have_nfc_equivalents(nfc_seg))
        || (needs_exact_scan && !can_skip_exact_scan)
        || (needs_case_scan && !can_skip_case_scan);

    if must_scan_dir {
        return probe_segment_read_dir_at(
            parent_fd,
            parent_path,
            step_rel,
            nfc_seg,
            capabilities,
            cache,
            check_case_collisions,
            exclude_raw_for_case,
            trust_dir_stamp,
        );
    }

    let cached_raw = cache.get(step_rel);
    let candidate_name: &OsStr = cached_raw.as_deref().unwrap_or_else(|| OsStr::new(nfc_seg));
    let can_have_other_raw = cached_raw.is_some() || segment_may_have_nfc_equivalents(nfc_seg);

    let excl_fold = exclude_raw_for_case
        .and_then(OsStr::to_str)
        .map(|s| s.nfc().collect::<String>())
        .and_then(|nfc| RelPath::from_segments([nfc.as_str()]).ok())
        .map(|r| capabilities.case_fold(&r));
    let warm_collides = |matched_exists: bool| -> bool {
        check_case_collisions
            && !capabilities.is_case_sensitive()
            && fresh_summary
                .as_ref()
                .and_then(|s| {
                    s.has_colliding_sibling(
                        nfc_seg,
                        matched_exists,
                        excl_fold.as_deref(),
                        capabilities,
                    )
                })
                .unwrap_or(false)
    };

    let meta = match os::fstatat_nofollow(parent_fd, candidate_name) {
        Ok(m) => m,
        Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            if can_have_other_raw {
                return probe_segment_read_dir_at(
                    parent_fd,
                    parent_path,
                    step_rel,
                    nfc_seg,
                    capabilities,
                    cache,
                    check_case_collisions,
                    exclude_raw_for_case,
                    trust_dir_stamp,
                );
            }
            cache.evict_subtree(step_rel);
            return Ok(SegmentProbeAt {
                matched: None,
                case_collision: warm_collides(false),
            });
        }
        Err(err) => return Err(os::map_io_error(&err, step_rel)),
    };

    #[cfg(target_os = "macos")]
    let raw_name: OsString = if needs_exact_scan {
        // Hardlinked non-directory files (`st_nlink > 1`) cannot rely on `fcntl(F_GETPATH)`,
        // because the kernel may return a different hardlink's basename (causing either a false
        // alias mismatch or a false exact match). Directories always have `st_nlink >= 2` on
        // POSIX/APFS and are validated via `F_GETPATH` plus case-fold verification below.
        if !meta.is_dir() && meta.nlink() > 1 {
            return probe_segment_read_dir_at(
                parent_fd,
                parent_path,
                step_rel,
                nfc_seg,
                capabilities,
                cache,
                check_case_collisions,
                exclude_raw_for_case,
                trust_dir_stamp,
            );
        }
        match os::exact_on_disk_basename_at(parent_fd, candidate_name) {
            Ok(Some(actual_name)) if actual_name == candidate_name => actual_name,
            Ok(Some(actual_name)) => {
                if !names_case_fold_equal(&actual_name, candidate_name, capabilities)
                    || can_have_other_raw
                {
                    return probe_segment_read_dir_at(
                        parent_fd,
                        parent_path,
                        step_rel,
                        nfc_seg,
                        capabilities,
                        cache,
                        check_case_collisions,
                        exclude_raw_for_case,
                        trust_dir_stamp,
                    );
                }
                cache.evict_subtree(step_rel);
                let alias_collides =
                    check_case_collisions && exclude_raw_for_case != Some(actual_name.as_os_str());
                let case_collision = alias_collides || warm_collides(false);
                return Ok(SegmentProbeAt {
                    matched: None,
                    case_collision,
                });
            }
            Ok(None) => {
                if can_have_other_raw {
                    return probe_segment_read_dir_at(
                        parent_fd,
                        parent_path,
                        step_rel,
                        nfc_seg,
                        capabilities,
                        cache,
                        check_case_collisions,
                        exclude_raw_for_case,
                        trust_dir_stamp,
                    );
                }
                cache.evict_subtree(step_rel);
                return Ok(SegmentProbeAt {
                    matched: None,
                    case_collision: warm_collides(false),
                });
            }
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(
                        libc::EACCES
                            | libc::EPERM
                            | libc::ELOOP
                            | libc::ENOENT
                            | libc::ENOTSUP
                            | libc::EOPNOTSUPP
                            | libc::ENOSPC
                            | libc::ENAMETOOLONG
                    )
                ) =>
            {
                return probe_segment_read_dir_at(
                    parent_fd,
                    parent_path,
                    step_rel,
                    nfc_seg,
                    capabilities,
                    cache,
                    check_case_collisions,
                    exclude_raw_for_case,
                    trust_dir_stamp,
                );
            }
            Err(err) => return Err(os::map_io_error(&err, step_rel)),
        }
    } else {
        candidate_name.to_os_string()
    };

    #[cfg(not(target_os = "macos"))]
    let raw_name: OsString = {
        if needs_exact_scan {
            let exact_in_summary = fresh_summary
                .as_ref()
                .and_then(|s| s.raw_names.as_ref())
                .is_some_and(|raw_names| raw_names.contains(candidate_name));
            if !exact_in_summary {
                // `fstatat` succeeded on a name absent from cached `raw_names`: either a
                // case-only alias matched on a case-insensitive Linux mount, or an external entry
                // was created within the same coarse directory jiffy (`DirStamp` unchanged). Fall
                // back to `read_dir` to determine the exact on-disk basename and refresh the summary.
                return probe_segment_read_dir_at(
                    parent_fd,
                    parent_path,
                    step_rel,
                    nfc_seg,
                    capabilities,
                    cache,
                    check_case_collisions,
                    exclude_raw_for_case,
                    trust_dir_stamp,
                );
            }
        }
        candidate_name.to_os_string()
    };

    let case_collision = warm_collides(true);

    Ok(SegmentProbeAt {
        matched: Some(ResolvedSegmentAt {
            path: parent_path.join(&raw_name),
            raw_name,
            meta,
        }),
        case_collision,
    })
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn probe_segment_read_dir_at(
    parent_fd: std::os::fd::RawFd,
    parent_path: &Path,
    step_rel: &RelPath,
    nfc_seg: &str,
    capabilities: &EndpointCapabilities,
    cache: &RawNameExceptions,
    check_case_collisions: bool,
    exclude_raw_for_case: Option<&OsStr>,
    trust_dir_stamp: bool,
) -> Result<SegmentProbeAt, StorageError> {
    #[cfg(test)]
    cache.record_read_dir_probe();

    let pre_stamp = if trust_dir_stamp {
        os::fstat_fd(parent_fd).ok().map(|m| m.dir_stamp())
    } else {
        None
    };

    let entries = match os::read_dir_fd(parent_fd) {
        Ok(list) => list,
        Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            cache.evict_subtree(step_rel);
            return Ok(SegmentProbeAt {
                matched: None,
                case_collision: false,
            });
        }
        Err(err) => return Err(os::map_io_error(&err, step_rel)),
    };

    let check_case = check_case_collisions && !capabilities.is_case_sensitive();
    let target_seg_rel = if check_case {
        RelPath::from_segments([nfc_seg]).ok()
    } else {
        None
    };
    let target_folded = target_seg_rel
        .as_ref()
        .map(|rel| capabilities.case_fold(rel));

    let mut nfc_matches: Vec<(OsString, String)> = Vec::new();
    let mut case_collision = false;
    let all_raw_names: Vec<OsString> = entries.iter().map(|(n, _)| n.clone()).collect();

    for (os_name, _) in entries {
        let Some(raw_str) = os_name.to_str() else {
            continue;
        };
        let entry_nfc: String = raw_str.nfc().collect();
        if entry_nfc == nfc_seg {
            let raw_owned = raw_str.to_owned();
            nfc_matches.push((os_name, raw_owned));
        } else if check_case
            && exclude_raw_for_case != Some(os_name.as_os_str())
            && let (Some(target_rel), Some(t_fold)) = (&target_seg_rel, &target_folded)
            && let Ok(existing_rel) = RelPath::from_segments([entry_nfc.as_str()])
            && existing_rel != *target_rel
            && capabilities.case_fold(&existing_rel) == *t_fold
        {
            case_collision = true;
        }
    }

    if trust_dir_stamp && pre_stamp.is_some() {
        let summary = DirCaseSummary::from_raw_names(
            all_raw_names.iter().map(OsString::as_os_str),
            capabilities,
            pre_stamp,
        );
        cache.set_dir_case(step_rel.parent(), summary);
    }

    if nfc_matches.len() > 1 {
        cache.record_collision(step_rel);
        let mut raw_names: Vec<String> = nfc_matches.into_iter().map(|(_, s)| s).collect();
        raw_names.sort();
        return Err(StorageError::Permanent(format!(
            "NFC normalization collision at '{step_rel}': multiple siblings {raw_names:?}"
        )));
    }

    let Some((matched_os, _)) = nfc_matches.into_iter().next() else {
        cache.evict_subtree(step_rel);
        return Ok(SegmentProbeAt {
            matched: None,
            case_collision,
        });
    };

    match os::fstatat_nofollow(parent_fd, &matched_os) {
        Ok(meta) => {
            cache.record(step_rel, nfc_seg, &matched_os);
            Ok(SegmentProbeAt {
                matched: Some(ResolvedSegmentAt {
                    path: parent_path.join(&matched_os),
                    raw_name: matched_os,
                    meta,
                }),
                case_collision,
            })
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            cache.evict_subtree(step_rel);
            Ok(SegmentProbeAt {
                matched: None,
                case_collision,
            })
        }
        Err(err) => Err(os::map_io_error(&err, step_rel)),
    }
}

#[cfg(unix)]
pub(crate) fn resolve_parent_dir_no_follow_at(
    root_fd: std::os::fd::RawFd,
    canonical_root: &Path,
    path: &RelPath,
    capabilities: &EndpointCapabilities,
    cache: &RawNameExceptions,
    trust_dir_stamp: bool,
) -> Result<ResolvedDirAt, StorageError> {
    use std::os::fd::AsRawFd;

    let mut cur_fd = os::open_dir_nofollow_segments(root_fd, &[])
        .map_err(|err| os::map_io_error(&err, canonical_root.display()))?;
    let mut cur_path = canonical_root.to_path_buf();

    for anc in path.ancestors() {
        let seg = anc.file_name();
        let probe = probe_segment_at(
            cur_fd.as_raw_fd(),
            &cur_path,
            &anc,
            seg,
            capabilities,
            cache,
            false,
            None,
            trust_dir_stamp,
        )?;
        let Some(resolved) = probe.matched else {
            return Err(StorageError::Permanent(format!(
                "parent directory does not exist for '{path}'"
            )));
        };
        if resolved.meta.is_symlink() {
            return Err(StorageError::PermissionDenied(format!(
                "refusing to traverse symlink/junction ancestor '{anc}' for '{path}'"
            )));
        }
        if !resolved.meta.is_dir() {
            cache.evict_descendants(&anc);
            return Err(StorageError::Permanent(format!(
                "parent path for '{path}' is not a directory"
            )));
        }
        let next_fd = match os::open_dir_nofollow_at(cur_fd.as_raw_fd(), &resolved.raw_name) {
            Ok(fd) => fd,
            Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
                return Err(StorageError::PermissionDenied(format!(
                    "refusing to traverse symlink ancestor '{anc}' for '{path}'"
                )));
            }
            Err(err) if err.kind() == ErrorKind::NotADirectory => {
                cache.evict_descendants(&anc);
                return Err(StorageError::Permanent(format!(
                    "parent path for '{path}' is not a directory"
                )));
            }
            Err(err) => return Err(os::map_io_error(&err, &anc)),
        };
        cur_fd = next_fd;
        cur_path = resolved.path;
    }

    Ok(ResolvedDirAt {
        fd: cur_fd,
        path: cur_path,
    })
}

#[cfg(unix)]
pub(crate) fn resolve_existing_no_follow_at(
    root_fd: std::os::fd::RawFd,
    canonical_root: &Path,
    path: &RelPath,
    capabilities: &EndpointCapabilities,
    cache: &RawNameExceptions,
    trust_dir_stamp: bool,
) -> Result<Option<ResolvedExistingAt>, StorageError> {
    use std::os::fd::AsRawFd;

    let mut cur_fd = os::open_dir_nofollow_segments(root_fd, &[])
        .map_err(|err| os::map_io_error(&err, canonical_root.display()))?;
    let mut cur_path = canonical_root.to_path_buf();

    for anc in path.ancestors() {
        let seg = anc.file_name();
        let probe = probe_segment_at(
            cur_fd.as_raw_fd(),
            &cur_path,
            &anc,
            seg,
            capabilities,
            cache,
            false,
            None,
            trust_dir_stamp,
        )?;
        let Some(resolved) = probe.matched else {
            return Ok(None);
        };
        if resolved.meta.is_symlink() {
            return Err(StorageError::PermissionDenied(format!(
                "refusing to traverse symlink/junction ancestor '{anc}' for '{path}'"
            )));
        }
        if !resolved.meta.is_dir() {
            cache.evict_descendants(&anc);
            return Ok(None);
        }
        let next_fd = match os::open_dir_nofollow_at(cur_fd.as_raw_fd(), &resolved.raw_name) {
            Ok(fd) => fd,
            Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
                return Err(StorageError::PermissionDenied(format!(
                    "refusing to traverse symlink ancestor '{anc}' for '{path}'"
                )));
            }
            Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                cache.evict_descendants(&anc);
                return Ok(None);
            }
            Err(err) => return Err(os::map_io_error(&err, &anc)),
        };
        cur_fd = next_fd;
        cur_path = resolved.path;
    }

    let leaf_probe = probe_segment_at(
        cur_fd.as_raw_fd(),
        &cur_path,
        path,
        path.file_name(),
        capabilities,
        cache,
        false,
        None,
        trust_dir_stamp,
    )?;
    Ok(leaf_probe.matched.map(|leaf| ResolvedExistingAt {
        parent_fd: cur_fd,
        parent_path: cur_path,
        leaf,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exhaustively proves across all 1,112,064 Unicode scalar values that every non-ASCII scalar
    /// whose NFC normalization is pure ASCII (specifically `U+037E -> ';'`, ``U+1FEF -> '`'``, and
    /// `U+212A -> 'K'`) is covered by `segment_may_have_nfc_equivalents`.
    #[test]
    fn segment_may_have_nfc_equivalents_is_sound_across_all_unicode_scalars() {
        let mut found_ascii_targets = Vec::new();
        for ch in '\0'..=char::MAX {
            let s = ch.to_string();
            let nfc: String = s.nfc().collect();
            if nfc.is_ascii() && nfc != s {
                assert!(
                    segment_may_have_nfc_equivalents(&nfc),
                    "scalar U+{:04X} normalizes to ASCII '{nfc}', which MUST trigger segment_may_have_nfc_equivalents!",
                    u32::from(ch)
                );
                found_ascii_targets.push((ch, nfc));
            }
        }
        assert_eq!(
            found_ascii_targets,
            vec![
                ('\u{037E}', ";".to_owned()),
                ('\u{1FEF}', "`".to_owned()),
                ('\u{212A}', "K".to_owned()),
            ]
        );

        // Pure ASCII without 'K', ';', or '`' takes the fast path.
        assert!(!segment_may_have_nfc_equivalents("readme.txt"));
        assert!(!segment_may_have_nfc_equivalents("docs_2026"));
        // ASCII containing 'K', ';', or '`' and any non-ASCII take the NFC-collision-safe path.
        assert!(segment_may_have_nfc_equivalents("K.txt"));
        assert!(segment_may_have_nfc_equivalents("a;b.txt"));
        assert!(segment_may_have_nfc_equivalents("a`b.txt"));
        assert!(segment_may_have_nfc_equivalents("Café.txt"));
        assert!(segment_may_have_nfc_equivalents("Ångström.txt"));
    }

    /// Exhaustively proves across all 1,112,064 Unicode scalar values that every non-ASCII scalar
    /// whose `CaseFoldingMode::UnicodeSimple` fold is pure ASCII is covered (both lower & upper
    /// ASCII variants) by `segment_may_have_non_native_ntfs_case_collision`.
    #[test]
    fn segment_may_have_non_native_ntfs_case_collision_is_sound_across_all_unicode_scalars() {
        let ntfs = EndpointCapabilities::windows_ntfs();
        let mut found = Vec::new();
        for ch in '\0'..=char::MAX {
            if ch.is_ascii() {
                continue;
            }
            let wrapped = format!("_{ch}_");
            let Ok(rel) = RelPath::from_segments([wrapped.as_str()]) else {
                continue;
            };
            let folded = ntfs.case_fold(&rel);
            let Some(inner) = folded.strip_prefix('_').and_then(|s| s.strip_suffix('_')) else {
                continue;
            };
            if inner.is_ascii() {
                assert!(
                    segment_may_have_non_native_ntfs_case_collision(inner),
                    "non-ASCII scalar U+{:04X} folds under UnicodeSimple to ASCII '{inner}', which MUST be covered",
                    u32::from(ch)
                );
                let upper = inner.to_ascii_uppercase();
                assert!(
                    segment_may_have_non_native_ntfs_case_collision(&upper),
                    "uppercase ASCII '{upper}' for scalar U+{:04X} MUST be covered",
                    u32::from(ch)
                );
                found.push((ch, inner.to_owned()));
            }
        }
        assert_eq!(
            found,
            vec![
                ('\u{017F}', "s".to_owned()),
                ('\u{037E}', ";".to_owned()),
                ('\u{1FEF}', "`".to_owned()),
                ('\u{212A}', "k".to_owned()),
            ]
        );

        // Common ASCII filenames without k/K/s/S/;/'`' take the O(1) FindFirstFileW write fast path.
        assert!(!segment_may_have_non_native_ntfs_case_collision(
            "file_00001.txt"
        ));
        assert!(!segment_may_have_non_native_ntfs_case_collision(
            "readme.md"
        ));
        assert!(segment_may_have_non_native_ntfs_case_collision("notes.txt"));
        assert!(segment_may_have_non_native_ntfs_case_collision("key.bin"));
        assert!(segment_may_have_non_native_ntfs_case_collision("Café.txt"));
    }

    #[test]
    fn evict_and_remap_clear_matching_dir_case_summaries() {
        let caps = EndpointCapabilities::macos_apfs();
        let make_summary = || DirCaseSummary::from_raw_names([], &caps, None);
        let src = RelPath::new("a").unwrap();
        let src_child = RelPath::new("a/sub").unwrap();
        let dst = RelPath::new("b").unwrap();
        let dst_child = RelPath::new("b/sub").unwrap();
        let other = RelPath::new("other").unwrap();

        let has_key = |cache: &RawNameExceptions, key: Option<&RelPath>| -> bool {
            let guard = cache.inner.read().unwrap_or_else(PoisonError::into_inner);
            guard.dir_case.contains_key(&key.cloned())
        };

        // evict_descendants drops `a/sub` but preserves root, `a`, and `other`.
        let cache = RawNameExceptions::new();
        cache.set_dir_case(None, make_summary());
        cache.set_dir_case(Some(src.clone()), make_summary());
        cache.set_dir_case(Some(src_child.clone()), make_summary());
        cache.set_dir_case(Some(other.clone()), make_summary());
        cache.evict_descendants(&src);
        assert!(has_key(&cache, None));
        assert!(has_key(&cache, Some(&src)));
        assert!(!has_key(&cache, Some(&src_child)));
        assert!(has_key(&cache, Some(&other)));

        // evict_subtree drops both `a` and `a/sub` while preserving root and `other`.
        cache.set_dir_case(Some(src_child.clone()), make_summary());
        cache.evict_subtree(&src);
        assert!(has_key(&cache, None));
        assert!(!has_key(&cache, Some(&src)));
        assert!(!has_key(&cache, Some(&src_child)));
        assert!(has_key(&cache, Some(&other)));

        // remap_moved_subtree drops `from`, `to`, and descendants of both, preserving root and `other`.
        cache.set_dir_case(Some(src.clone()), make_summary());
        cache.set_dir_case(Some(src_child.clone()), make_summary());
        cache.set_dir_case(Some(dst.clone()), make_summary());
        cache.set_dir_case(Some(dst_child.clone()), make_summary());
        cache.remap_moved_subtree(&src, &dst, OsStr::new("b"));
        assert!(has_key(&cache, None));
        assert!(!has_key(&cache, Some(&src)));
        assert!(!has_key(&cache, Some(&src_child)));
        assert!(!has_key(&cache, Some(&dst)));
        assert!(!has_key(&cache, Some(&dst_child)));
        assert!(has_key(&cache, Some(&other)));
    }
}
