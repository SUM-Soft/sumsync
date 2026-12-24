//! Bounded per-endpoint parent-directory case-folding cache for case-insensitive remote
//! backends (`SMB2/3`, `SFTP`) (`docs/specs/remote.md` §8.3.1, §8.4.1, §8.4.4).
//!
//! Eliminates `O(N²)` full `list_dir`/`readdir` scans when uploading `N` new files into the same
//! directory on a case-insensitive endpoint (`!capabilities.is_case_sensitive()`), while strictly
//! preserving Invariant **I6** (Cross-OS Case Safety):
//!
//! - Keyed by **mode-folded** parent paths (`Option<String>` where `None` is the sync root and
//!   `Some(p.case_folded_with(mode))` folds `"Dir"` and `"dir"` into a single cache and
//!   in-flight bucket). Every cache lookup/mutation also verifies exact `raw_parent` equality so
//!   distinct non-native colliding parent directories (e.g. `Straße/` vs `STRASSE/` on NTFS/SMB)
//!   never answer from or corrupt one another's buckets — mismatches fall back to live
//!   `list_dir`/`readdir` and mark the folded key ambiguous.
//! - Populated once per directory during `scan_with_options` (from complete, unfiltered raw
//!   sibling names including NFC-colliding entries, symlinks, and system artifacts) or on the
//!   first cache-missing `case_collision_exists` check via [`DirCaseCache::populate_dir_if_fresh`],
//!   which checks a per-parent mutation/invalidation [`CacheEpoch`] (plus a global `reset_epoch`)
//!   so mutations in unrelated `dir_A` never discard in-flight listings or `mkdir` populations for
//!   `dir_B`.
//! - Maintained incrementally on mutations (`write_stream`, `create_symlink`, `create_dir_all`,
//!   `move_entry_if_unchanged`, `delete_entry_if_unchanged`) and invalidated unconditionally on
//!   commit failures (`rename`/`symlink`), overwrites / same-parent case-only renames, or casing
//!   drift so stale entries cannot linger after lost-ACK disconnects.
//! - Strictly memory-bounded via LRU directory eviction (`DEFAULT_MAX_CACHE_ENTRIES`, keeping
//!   `>= 500,000`-entry sync jobs within `docs/SPEC.md` §13 budgets) and bounded epoch/ambiguity
//!   maps.
//! - Coordinates concurrent in-process writers/symlinks/moves targeting the same
//!   `(folded_parent, case_folded_name)` via synchronous RAII [`InFlightCaseGuard`] reservations
//!   so two workers cannot race past each other on non-native Unicode full-folding pairs (e.g.
//!   `Straße.txt` vs `STRASSE.txt`, including across case-differing parent spellings).
//! - Completely inert (zero allocation) when `mode == CaseFoldingMode::None`.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use sumsync_model::{CaseFoldingMode, RelPath};

/// Default hard cap on total cached raw sibling entries across all directories in one
/// [`DirCaseCache`]. Handles large `node_modules`-style flat directories (`5,000+` files) while
/// bounding worst-case memory to a few MiB on `500,000+`-entry jobs (`docs/SPEC.md` §13).
pub(crate) const DEFAULT_MAX_CACHE_ENTRIES: usize = 65_536;

/// Hard cap on tracked ambiguous folded parent keys so pathological servers cannot grow the set
/// without bound. When full, the cache still evicts colliding parents safely.
const MAX_AMBIGUOUS_PARENTS: usize = 4_096;

/// Hard cap on tracked per-parent mutation/invalidation epochs. When full, the map clears and
/// folds into `reset_epoch` (preserving strict soundness with bounded memory).
const MAX_PARENT_EPOCHS: usize = 16_384;

/// Mode-folded parent-directory key (`None` = sync root; `Some(folded)` = case-folded relative
/// parent path).
type ParentKey = Option<String>;
type InFlightKey = (ParentKey, String);
type InFlightEntry = (u64, String);

/// Snapshot of the global reset epoch and a single folded parent's mutation/invalidation epoch,
/// captured before issuing a remote `list_dir`/`readdir` or `mkdir`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CacheEpoch {
    reset: u64,
    parent: u64,
}

fn parent_key(parent: Option<&RelPath>, mode: CaseFoldingMode) -> ParentKey {
    parent.map(|p| p.case_folded_with(mode))
}

fn raw_parent_string(parent: Option<&RelPath>) -> Option<String> {
    parent.map(|p| p.as_str().to_owned())
}

/// Compact bucket of distinct raw wire sibling names sharing one `case_folded_with(mode)` key.
/// Keeps the 99.99% non-colliding case inline (zero extra `Vec` allocation).
#[derive(Debug)]
enum FoldedBucket {
    One(String),
    Many(Vec<String>),
}

impl FoldedBucket {
    /// Inserts `raw_name` if not already present. Returns `true` iff a new name was added.
    fn insert(&mut self, raw_name: &str) -> bool {
        match self {
            Self::One(existing) => {
                if existing == raw_name {
                    return false;
                }
                let prev = std::mem::take(existing);
                *self = Self::Many(vec![prev, raw_name.to_owned()]);
                true
            }
            Self::Many(names) => {
                if names.iter().any(|n| n == raw_name) {
                    return false;
                }
                names.push(raw_name.to_owned());
                true
            }
        }
    }

    /// Removes exact `raw_name`. Returns `(removed, is_now_empty)`.
    fn remove(&mut self, raw_name: &str) -> (bool, bool) {
        match self {
            Self::One(existing) => {
                if existing == raw_name {
                    (true, true)
                } else {
                    (false, false)
                }
            }
            Self::Many(names) => {
                let Some(pos) = names.iter().position(|n| n == raw_name) else {
                    return (false, false);
                };
                names.swap_remove(pos);
                if names.len() == 1 {
                    let last = names.pop().expect("len == 1");
                    *self = Self::One(last);
                }
                (true, false)
            }
        }
    }

    /// Returns `true` iff this bucket contains any raw name distinct from `target_name` (and
    /// distinct from `exclude_file_name`, used for same-parent case-only renames).
    fn has_collision(&self, target_name: &str, exclude_file_name: Option<&str>) -> bool {
        match self {
            Self::One(name) => name != target_name && Some(name.as_str()) != exclude_file_name,
            Self::Many(names) => names
                .iter()
                .any(|name| name != target_name && Some(name.as_str()) != exclude_file_name),
        }
    }
}

/// Cached folded-name index for one remote parent directory.
#[derive(Debug)]
struct CachedDirCase {
    /// Raw (unfolded) parent path that populated this bucket, verified on every read/mutation so
    /// distinct non-native colliding parent directories (e.g. `Straße/` vs `STRASSE/`) never
    /// share or corrupt each other's cached sibling lists (**I6**).
    raw_parent: Option<String>,
    by_folded: HashMap<String, FoldedBucket>,
    entry_count: usize,
    /// Monotonic LRU recency stamp updated atomically on cache hits (no write-lock needed).
    last_used: AtomicU64,
}

#[derive(Debug)]
struct Inner {
    mode: CaseFoldingMode,
    max_entries: usize,
    total_entries: usize,
    /// Global epoch bumped on `reset_for_mode`, `invalidate_subtree`, and `parent_epochs`
    /// overflow.
    reset_epoch: u64,
    /// Per-parent monotonic epoch bumped on `record_entry`, `remove_entry`, `invalidate_dir`,
    /// LRU eviction, and ambiguity eviction for that folded `ParentKey` only.
    parent_epochs: HashMap<ParentKey, u64>,
    dirs: HashMap<ParentKey, CachedDirCase>,
    /// Folded parent keys observed with two distinct raw parent directories (always fall back to
    /// live `list_dir`/`readdir`).
    ambiguous_parents: HashSet<ParentKey>,
    /// Active in-process reservations keyed by `(folded_parent, folded_name)`.
    /// Each entry is `(reservation_id, raw_file_name)`.
    in_flight: HashMap<InFlightKey, Vec<InFlightEntry>>,
}

impl Inner {
    fn epoch_for(&self, p_key: &ParentKey) -> CacheEpoch {
        CacheEpoch {
            reset: self.reset_epoch,
            parent: self.parent_epochs.get(p_key).copied().unwrap_or(0),
        }
    }

    fn bump_reset_epoch(&mut self) {
        self.reset_epoch = self.reset_epoch.wrapping_add(1);
    }

    fn bump_parent_epoch(&mut self, p_key: &ParentKey) {
        if let Some(slot) = self.parent_epochs.get_mut(p_key) {
            *slot = slot.wrapping_add(1);
        } else if self.parent_epochs.len() < MAX_PARENT_EPOCHS {
            self.parent_epochs.insert(p_key.clone(), 1);
        } else {
            // Bounded-memory fallback: collapse all per-parent epochs into `reset_epoch`.
            self.parent_epochs.clear();
            self.bump_reset_epoch();
        }
    }

    fn remove_dir_by_key(&mut self, key: &ParentKey) {
        if let Some(old) = self.dirs.remove(key) {
            self.total_entries = self.total_entries.saturating_sub(old.entry_count);
        }
    }

    fn mark_ambiguous(&mut self, p_key: ParentKey) {
        self.remove_dir_by_key(&p_key);
        self.bump_parent_epoch(&p_key);
        if self.ambiguous_parents.len() < MAX_AMBIGUOUS_PARENTS {
            self.ambiguous_parents.insert(p_key);
        }
    }
}

/// Thread-safe, bounded per-endpoint parent-directory case-folding cache.
#[derive(Debug)]
pub(crate) struct DirCaseCache {
    inner: RwLock<Inner>,
    tick: AtomicU64,
    next_reservation_id: AtomicU64,
}

/// RAII reservation held by an in-flight no-clobber mutation (`write_stream`, `create_symlink`,
/// `move_entry_if_unchanged`) so concurrent in-process operations targeting distinct raw names
/// that collide under `CaseFoldingMode` fail closed immediately.
pub(crate) struct InFlightCaseGuard<'a> {
    cache: &'a DirCaseCache,
    key: Option<InFlightKey>,
    id: u64,
}

impl Drop for InFlightCaseGuard<'_> {
    fn drop(&mut self) {
        let Some(key) = self.key.take() else {
            return;
        };
        let mut inner = self.cache.write();
        if let Some(entries) = inner.in_flight.get_mut(&key) {
            entries.retain(|(id, _)| *id != self.id);
            if entries.is_empty() {
                inner.in_flight.remove(&key);
            }
        }
    }
}

impl Default for DirCaseCache {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_CACHE_ENTRIES)
    }
}

impl DirCaseCache {
    /// Creates an empty cache bounded to `max_entries` total cached sibling names.
    pub(crate) fn new(max_entries: usize) -> Self {
        Self {
            inner: RwLock::new(Inner {
                mode: CaseFoldingMode::UnicodeFull,
                max_entries,
                total_entries: 0,
                reset_epoch: 0,
                parent_epochs: HashMap::new(),
                dirs: HashMap::new(),
                ambiguous_parents: HashSet::new(),
                in_flight: HashMap::new(),
            }),
            tick: AtomicU64::new(1),
            next_reservation_id: AtomicU64::new(1),
        }
    }

    fn next_tick(&self) -> u64 {
        self.tick.fetch_add(1, Ordering::Relaxed)
    }

    fn read(&self) -> RwLockReadGuard<'_, Inner> {
        self.inner.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Inner> {
        self.inner.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Captures the current [`CacheEpoch`] for `parent` (under `mode`) before issuing a remote
    /// `list_dir`/`readdir` or `mkdir`, to pass to [`Self::populate_dir_if_fresh`].
    pub(crate) fn current_epoch_for(
        &self,
        parent: Option<&RelPath>,
        mode: CaseFoldingMode,
    ) -> CacheEpoch {
        if mode == CaseFoldingMode::None {
            return CacheEpoch {
                reset: 0,
                parent: 0,
            };
        }
        let p_key = parent_key(parent, mode);
        let inner = self.read();
        inner.epoch_for(&p_key)
    }

    /// Resets all cached directories, ambiguous markers, and per-parent epochs, and switches
    /// the active [`CaseFoldingMode`]. Active [`InFlightCaseGuard`] reservations are left intact.
    pub(crate) fn reset_for_mode(&self, mode: CaseFoldingMode) {
        let mut inner = self.write();
        inner.dirs.clear();
        inner.ambiguous_parents.clear();
        inner.parent_epochs.clear();
        inner.total_entries = 0;
        inner.mode = mode;
        inner.bump_reset_epoch();
    }

    /// Checks whether `target` collides with any cached sibling in `target.parent()`.
    ///
    /// - Returns `Some(false)` immediately when `mode == CaseFoldingMode::None`.
    /// - Returns `None` on a cache miss, ambiguous folded parent, or exact `raw_parent` mismatch
    ///   (so distinct non-native colliding parent dirs like `Straße/` and `STRASSE/` never
    ///   answer from each other's cached listings — caller falls back to live `list_dir`/`readdir`
    ///   and triggers [`Self::populate_dir_if_fresh`]'s ambiguity eviction).
    /// - Returns `Some(true|false)` on an exact-parent cache hit (takes only a shared read lock).
    pub(crate) fn check_collision(
        &self,
        target: &RelPath,
        mode: CaseFoldingMode,
        exclude_file_name: Option<&str>,
    ) -> Option<bool> {
        if mode == CaseFoldingMode::None {
            return Some(false);
        }
        let target_name = target.file_name();
        let Ok(seg) = RelPath::from_segments([target_name]) else {
            return Some(false);
        };
        let target_key = seg.case_folded_with(mode);
        let parent = target.parent();
        let p_key = parent_key(parent.as_ref(), mode);

        let inner = self.read();
        if inner.mode != mode || inner.ambiguous_parents.contains(&p_key) {
            return None;
        }
        let dir = inner.dirs.get(&p_key)?;
        if dir.raw_parent.as_deref() != parent.as_ref().map(RelPath::as_str) {
            return None;
        }
        dir.last_used.store(self.next_tick(), Ordering::Relaxed);
        let collides = dir
            .by_folded
            .get(&target_key)
            .is_some_and(|bucket| bucket.has_collision(target_name, exclude_file_name));
        Some(collides)
    }

    /// Populates `parent`'s folded index ONLY if:
    /// 1. `inner.mode == mode`,
    /// 2. `inner.epoch_for(&p_key) == captured_epoch` (no global reset/subtree invalidation and
    ///    no mutation/invalidation/eviction on `p_key` occurred while the listing or `mkdir` was
    ///    in flight — unrelated directories do NOT block each other),
    /// 3. `p_key` is not already marked ambiguous, and
    /// 4. `p_key` is not already populated (if populated with a DIFFERENT `raw_parent`, the
    ///    folded parent is evicted and marked ambiguous so callers fall back to live listings).
    ///
    /// Invalid raw names that cannot form a single-segment [`RelPath`] are skipped (matching
    /// `case_collision_exists`). If `parent` alone exceeds `max_entries`, the directory is left
    /// uncached so memory stays strictly bounded.
    pub(crate) fn populate_dir_if_fresh<'a>(
        &self,
        parent: Option<&RelPath>,
        raw_names: impl IntoIterator<Item = &'a str>,
        captured_epoch: CacheEpoch,
        mode: CaseFoldingMode,
    ) {
        if mode == CaseFoldingMode::None {
            return;
        }
        let mut by_folded: HashMap<String, FoldedBucket> = HashMap::new();
        let mut entry_count = 0usize;
        for name in raw_names {
            let Ok(seg) = RelPath::from_segments([name]) else {
                continue;
            };
            let key = seg.case_folded_with(mode);
            if let Some(bucket) = by_folded.get_mut(&key) {
                if bucket.insert(name) {
                    entry_count += 1;
                }
            } else {
                by_folded.insert(key, FoldedBucket::One(name.to_owned()));
                entry_count += 1;
            }
        }

        let p_key = parent_key(parent, mode);
        let raw_parent = raw_parent_string(parent);
        let mut inner = self.write();
        if inner.mode != mode || inner.ambiguous_parents.contains(&p_key) {
            return;
        }
        if let Some(existing) = inner.dirs.get(&p_key) {
            if existing.raw_parent != raw_parent {
                // Two distinct raw parent directories collapse to the same folded key: evict and
                // fail closed to live `list_dir`/`readdir` (**I6**).
                inner.mark_ambiguous(p_key);
            }
            return;
        }
        if inner.epoch_for(&p_key) != captured_epoch || entry_count > inner.max_entries {
            return;
        }

        evict_until_fits(&mut inner, entry_count, None);

        let stamp = self.next_tick();
        inner.total_entries = inner.total_entries.saturating_add(entry_count);
        inner.dirs.insert(
            p_key,
            CachedDirCase {
                raw_parent,
                by_folded,
                entry_count,
                last_used: AtomicU64::new(stamp),
            },
        );
    }

    /// Incrementally records a newly created entry `raw_name` in `parent` (ONLY if `parent` is
    /// already cached for `mode` with an exact `raw_parent` match). Always bumps `p_key`'s epoch
    /// so in-flight stale listings for `parent` cannot overwrite this commit. If `p_key` is
    /// cached under a different `raw_parent`, evicts and marks `p_key` ambiguous instead of
    /// mutating the wrong bucket (**I6**).
    pub(crate) fn record_entry(
        &self,
        parent: Option<&RelPath>,
        raw_name: &str,
        mode: CaseFoldingMode,
    ) {
        if mode == CaseFoldingMode::None {
            return;
        }
        let Ok(seg) = RelPath::from_segments([raw_name]) else {
            return;
        };
        let folded_key = seg.case_folded_with(mode);
        let p_key = parent_key(parent, mode);
        let raw_parent = parent.map(RelPath::as_str);

        let mut inner = self.write();
        if inner.mode != mode {
            return;
        }
        inner.bump_parent_epoch(&p_key);
        let Some(existing) = inner.dirs.get(&p_key) else {
            return;
        };
        if existing.raw_parent.as_deref() != raw_parent {
            inner.mark_ambiguous(p_key);
            return;
        }

        let already_present =
            existing
                .by_folded
                .get(&folded_key)
                .is_some_and(|bucket| match bucket {
                    FoldedBucket::One(n) => n == raw_name,
                    FoldedBucket::Many(ns) => ns.iter().any(|n| n == raw_name),
                });
        let stamp = self.next_tick();
        if already_present {
            if let Some(dir) = inner.dirs.get(&p_key) {
                dir.last_used.store(stamp, Ordering::Relaxed);
            }
            return;
        }

        let current_dir_count = existing.entry_count;
        if current_dir_count.saturating_add(1) > inner.max_entries {
            inner.remove_dir_by_key(&p_key);
            return;
        }

        evict_until_fits(&mut inner, 1, Some(&p_key));

        if inner.total_entries.saturating_add(1) > inner.max_entries {
            inner.remove_dir_by_key(&p_key);
            return;
        }

        if let Some(dir) = inner.dirs.get_mut(&p_key) {
            if let Some(bucket) = dir.by_folded.get_mut(&folded_key) {
                bucket.insert(raw_name);
            } else {
                dir.by_folded
                    .insert(folded_key, FoldedBucket::One(raw_name.to_owned()));
            }
            dir.entry_count += 1;
            dir.last_used.store(stamp, Ordering::Relaxed);
            inner.total_entries += 1;
        }
    }

    /// Incrementally removes exact `raw_name` from `parent` (if cached for `mode`).
    ///
    /// - If `p_key` is cached under a different `raw_parent`, evicts and marks `p_key` ambiguous
    ///   instead of mutating the wrong bucket (**I6**).
    /// - If `parent` is cached but does not contain exact `raw_name` (e.g. unexpected casing
    ///   drift on a case-insensitive server), invalidates `parent` so the next lookup re-lists.
    pub(crate) fn remove_entry(
        &self,
        parent: Option<&RelPath>,
        raw_name: &str,
        mode: CaseFoldingMode,
    ) {
        if mode == CaseFoldingMode::None {
            return;
        }
        let Ok(seg) = RelPath::from_segments([raw_name]) else {
            self.invalidate_dir(parent);
            return;
        };
        let folded_key = seg.case_folded_with(mode);
        let p_key = parent_key(parent, mode);
        let raw_parent = parent.map(RelPath::as_str);

        let mut inner = self.write();
        if inner.mode != mode {
            return;
        }
        inner.bump_parent_epoch(&p_key);
        let Some(dir) = inner.dirs.get_mut(&p_key) else {
            return;
        };
        if dir.raw_parent.as_deref() != raw_parent {
            inner.mark_ambiguous(p_key);
            return;
        }
        let removed = if let Some(bucket) = dir.by_folded.get_mut(&folded_key) {
            let (did_remove, empty) = bucket.remove(raw_name);
            if empty {
                dir.by_folded.remove(&folded_key);
            }
            did_remove
        } else {
            false
        };

        if removed {
            dir.entry_count = dir.entry_count.saturating_sub(1);
            dir.last_used.store(self.next_tick(), Ordering::Relaxed);
            inner.total_entries = inner.total_entries.saturating_sub(1);
        } else {
            inner.remove_dir_by_key(&p_key);
        }
    }

    /// Updates cached parent directories after a move from `(from_parent, from_raw_name)` to
    /// `(to_parent, to_raw_name)`.
    ///
    /// When `target_existed == true` (including same-parent case-only renames where `stat(to)`
    /// matched `from` on a case-insensitive server, and overwrites whose resulting on-disk casing
    /// is server-dependent), invalidates `to_parent` instead of leaving a stale or empty cache
    /// entry (**I6**).
    pub(crate) fn rename_entry(
        &self,
        from_parent: Option<&RelPath>,
        from_raw_name: &str,
        to_parent: Option<&RelPath>,
        to_raw_name: &str,
        target_existed: bool,
        mode: CaseFoldingMode,
    ) {
        if mode == CaseFoldingMode::None {
            return;
        }
        if target_existed {
            let same_parent = parent_key(from_parent, mode) == parent_key(to_parent, mode);
            if !same_parent {
                self.remove_entry(from_parent, from_raw_name, mode);
            }
            self.invalidate_dir(to_parent);
        } else {
            self.remove_entry(from_parent, from_raw_name, mode);
            self.record_entry(to_parent, to_raw_name, mode);
        }
    }

    /// Evicts the cached listing for `parent` (folded under the active mode) and bumps only
    /// `parent`'s epoch so concurrent cold-directory listings for `parent` cannot repopulate
    /// stale state while unrelated directories remain unaffected.
    pub(crate) fn invalidate_dir(&self, parent: Option<&RelPath>) {
        let mut inner = self.write();
        let p_key = parent_key(parent, inner.mode);
        inner.remove_dir_by_key(&p_key);
        inner.bump_parent_epoch(&p_key);
    }

    /// Evicts cached listings (and ambiguous markers / per-parent epochs) for `dir` and all of
    /// its descendants (matched under the active mode's folded prefix) and bumps `reset_epoch`.
    pub(crate) fn invalidate_subtree(&self, dir: &RelPath) {
        let mut inner = self.write();
        if inner.mode == CaseFoldingMode::None {
            return;
        }
        let folded_dir = dir.case_folded_with(inner.mode);
        let folded_prefix = format!("{folded_dir}/");
        let mut removed = 0usize;
        inner.dirs.retain(|key, entry| {
            let matches = key
                .as_ref()
                .is_some_and(|p| p == &folded_dir || p.starts_with(&folded_prefix));
            if matches {
                removed = removed.saturating_add(entry.entry_count);
                false
            } else {
                true
            }
        });
        inner.ambiguous_parents.retain(|key| {
            !key.as_ref()
                .is_some_and(|p| p == &folded_dir || p.starts_with(&folded_prefix))
        });
        inner.parent_epochs.retain(|key, _| {
            !key.as_ref()
                .is_some_and(|p| p == &folded_dir || p.starts_with(&folded_prefix))
        });
        inner.total_entries = inner.total_entries.saturating_sub(removed);
        inner.bump_reset_epoch();
    }

    /// Attempts to reserve `(folded_parent, case_folded(target.file_name()))` for an in-flight
    /// no-clobber mutation. Fails with the conflicting raw sibling name if another in-process
    /// operation is concurrently mutating a different raw name with the same case-folded key
    /// (including through case-differing parent path spellings such as `"Dir"` vs `"dir"`).
    ///
    /// Same-name concurrent writers are allowed through (the server's exclusive create /
    /// `replace_if_exists = false` arbitrates them identically to before).
    pub(crate) fn try_reserve_in_flight(
        &self,
        target: &RelPath,
        mode: CaseFoldingMode,
    ) -> Result<InFlightCaseGuard<'_>, String> {
        if mode == CaseFoldingMode::None {
            return Ok(InFlightCaseGuard {
                cache: self,
                key: None,
                id: 0,
            });
        }
        let target_name = target.file_name();
        let Ok(seg) = RelPath::from_segments([target_name]) else {
            return Ok(InFlightCaseGuard {
                cache: self,
                key: None,
                id: 0,
            });
        };
        let key = (
            parent_key(target.parent().as_ref(), mode),
            seg.case_folded_with(mode),
        );
        let id = self.next_reservation_id.fetch_add(1, Ordering::Relaxed);

        let mut inner = self.write();
        if let Some(active) = inner.in_flight.get(&key)
            && let Some((_, other_raw)) = active.iter().find(|(_, raw)| raw != target_name)
        {
            return Err(other_raw.clone());
        }
        inner
            .in_flight
            .entry(key.clone())
            .or_default()
            .push((id, target_name.to_owned()));

        Ok(InFlightCaseGuard {
            cache: self,
            key: Some(key),
            id,
        })
    }

    #[cfg(test)]
    pub(crate) fn total_entries(&self) -> usize {
        self.read().total_entries
    }
}

/// Evicts the least-recently-used cached directories until `total_entries + needed <= max_entries`,
/// skipping `protect` (when provided). Bumps only the evicted victim's per-parent epoch.
fn evict_until_fits(inner: &mut Inner, needed: usize, protect: Option<&ParentKey>) {
    while inner.total_entries.saturating_add(needed) > inner.max_entries {
        let victim = inner
            .dirs
            .iter()
            .filter(|(k, _)| protect != Some(*k))
            .min_by_key(|(_, v)| v.last_used.load(Ordering::Relaxed))
            .map(|(k, _)| k.clone());
        let Some(victim_key) = victim else {
            break;
        };
        inner.remove_dir_by_key(&victim_key);
        inner.bump_parent_epoch(&victim_key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::collections::BTreeSet;

    fn rel(s: &str) -> RelPath {
        RelPath::new(s).expect("valid RelPath")
    }

    #[test]
    fn none_mode_is_completely_inert() {
        let cache = DirCaseCache::default();
        cache.reset_for_mode(CaseFoldingMode::None);
        let epoch = cache.current_epoch_for(None, CaseFoldingMode::None);
        cache.populate_dir_if_fresh(
            None,
            ["Readme.md", "readme.md"],
            epoch,
            CaseFoldingMode::None,
        );
        assert_eq!(cache.total_entries(), 0);
        assert_eq!(
            cache.check_collision(&rel("README.MD"), CaseFoldingMode::None, None),
            Some(false)
        );
        let _g1 = cache
            .try_reserve_in_flight(&rel("Readme.md"), CaseFoldingMode::None)
            .expect("none mode allows all");
        let _g2 = cache
            .try_reserve_in_flight(&rel("readme.md"), CaseFoldingMode::None)
            .expect("none mode allows all");
    }

    #[test]
    fn unicode_full_folding_edge_cases_and_exclude_semantics() {
        let cache = DirCaseCache::default();
        let mode = CaseFoldingMode::UnicodeFull;
        let epoch = cache.current_epoch_for(Some(&rel("dir")), mode);
        cache.populate_dir_if_fresh(
            Some(&rel("dir")),
            [
                "Readme.md",
                "Caf\u{00E9}.txt",
                "Stra\u{00DF}e.txt",
                "\u{017F}treet.txt",
                "fi\u{FB01}.txt",
                "\u{0130}.txt",
            ],
            epoch,
            mode,
        );

        assert_eq!(
            cache.check_collision(&rel("dir/readme.md"), mode, None),
            Some(true)
        );
        assert_eq!(
            cache.check_collision(&rel("dir/Readme.md"), mode, None),
            Some(false)
        );
        assert_eq!(
            cache.check_collision(&rel("dir/readme.md"), mode, Some("Readme.md")),
            Some(false)
        );
        assert_eq!(
            cache.check_collision(&rel("dir/CAF\u{00C9}.txt"), mode, None),
            Some(true)
        );
        assert_eq!(
            cache.check_collision(&rel("dir/STRASSE.txt"), mode, None),
            Some(true)
        );
        assert_eq!(
            cache.check_collision(&rel("dir/street.txt"), mode, None),
            Some(true)
        );
        assert_eq!(
            cache.check_collision(&rel("dir/fifi.txt"), mode, None),
            Some(true)
        );
        assert_eq!(
            cache.check_collision(&rel("dir/i\u{0307}.txt"), mode, None),
            Some(true)
        );
        assert_eq!(
            cache.check_collision(&rel("dir/se-FI.d.ts"), mode, None),
            Some(false)
        );
        assert_eq!(
            cache.check_collision(&rel("other/readme.md"), mode, None),
            None
        );
    }

    #[test]
    fn incremental_mutations_and_casing_drift_invalidation() {
        let cache = DirCaseCache::default();
        let mode = CaseFoldingMode::UnicodeFull;
        let epoch = cache.current_epoch_for(None, mode);
        cache.populate_dir_if_fresh(None, ["Alpha.txt"], epoch, mode);

        cache.record_entry(None, "Stra\u{00DF}e.txt", mode);
        assert_eq!(
            cache.check_collision(&rel("STRASSE.txt"), mode, None),
            Some(true)
        );

        cache.rename_entry(None, "Alpha.txt", None, "Beta.txt", false, mode);
        assert_eq!(
            cache.check_collision(&rel("alpha.txt"), mode, None),
            Some(false)
        );
        assert_eq!(
            cache.check_collision(&rel("beta.txt"), mode, None),
            Some(true)
        );

        cache.remove_entry(None, "BETA.txt", mode);
        assert_eq!(cache.check_collision(&rel("beta.txt"), mode, None), None);
    }

    #[test]
    fn rename_entry_with_existing_target_invalidates_destination_parent() {
        let cache = DirCaseCache::default();
        let mode = CaseFoldingMode::UnicodeFull;
        let epoch = cache.current_epoch_for(Some(&rel("docs")), mode);
        cache.populate_dir_if_fresh(Some(&rel("docs")), ["Stra\u{00DF}e.txt"], epoch, mode);

        cache.rename_entry(
            Some(&rel("docs")),
            "Stra\u{00DF}e.txt",
            Some(&rel("docs")),
            "stra\u{00DF}e.txt",
            true,
            mode,
        );
        assert_eq!(
            cache.check_collision(&rel("docs/STRASSE.txt"), mode, None),
            None,
            "destination parent must be invalidated (not cached as empty) after case-only rename"
        );

        let src_e = cache.current_epoch_for(Some(&rel("src")), mode);
        let dst_e = cache.current_epoch_for(Some(&rel("dst")), mode);
        cache.populate_dir_if_fresh(Some(&rel("src")), ["a.txt"], src_e, mode);
        cache.populate_dir_if_fresh(Some(&rel("dst")), ["B.txt"], dst_e, mode);
        cache.rename_entry(
            Some(&rel("src")),
            "a.txt",
            Some(&rel("dst")),
            "b.txt",
            true,
            mode,
        );
        assert_eq!(
            cache.check_collision(&rel("src/a.txt"), mode, None),
            Some(false)
        );
        assert_eq!(cache.check_collision(&rel("dst/b.txt"), mode, None), None);
    }

    #[test]
    fn populate_dir_if_fresh_uses_per_parent_epochs_without_cross_dir_interference() {
        let cache = DirCaseCache::default();
        let mode = CaseFoldingMode::UnicodeFull;

        // Capture cold epochs for two unrelated directories `dir_a` and `dir_b`.
        let epoch_a = cache.current_epoch_for(Some(&rel("dir_a")), mode);
        let epoch_b = cache.current_epoch_for(Some(&rel("dir_b")), mode);

        // Worker A populates `dir_a` and commits `Straße.txt`.
        cache.populate_dir_if_fresh(Some(&rel("dir_a")), ["a.txt"], epoch_a, mode);
        cache.record_entry(Some(&rel("dir_a")), "Stra\u{00DF}e.txt", mode);

        // Stale listing for `dir_a` must NOT overwrite `dir_a`.
        cache.populate_dir_if_fresh(Some(&rel("dir_a")), ["a.txt"], epoch_a, mode);
        assert_eq!(
            cache.check_collision(&rel("dir_a/STRASSE.txt"), mode, None),
            Some(true),
            "stale listing must never clobber newly recorded Straße.txt in dir_a"
        );

        // Unrelated `dir_b` MUST still accept its listing captured before `dir_a` mutated!
        cache.populate_dir_if_fresh(Some(&rel("dir_b")), ["b.txt"], epoch_b, mode);
        assert_eq!(
            cache.check_collision(&rel("dir_b/b.txt"), mode, None),
            Some(false),
            "mutations in dir_a must not block populating unrelated dir_b"
        );

        // Even after invalidating `dir_a/`, a pre-invalidation listing for `dir_a` must NOT
        // repopulate stale state.
        cache.invalidate_dir(Some(&rel("dir_a")));
        cache.populate_dir_if_fresh(Some(&rel("dir_a")), ["a.txt"], epoch_a, mode);
        assert_eq!(
            cache.check_collision(&rel("dir_a/STRASSE.txt"), mode, None),
            None,
            "pre-invalidation listing must not repopulate evicted dir_a"
        );

        // Fresh epoch for `dir_a` populates cleanly.
        let fresh_a = cache.current_epoch_for(Some(&rel("dir_a")), mode);
        cache.populate_dir_if_fresh(Some(&rel("dir_a")), ["Stra\u{00DF}e.txt"], fresh_a, mode);
        assert_eq!(
            cache.check_collision(&rel("dir_a/STRASSE.txt"), mode, None),
            Some(true)
        );
    }

    #[test]
    fn raw_parent_mismatch_falls_back_to_live_list_and_marks_ambiguous() {
        let cache = DirCaseCache::default();
        let mode = CaseFoldingMode::UnicodeFull;

        // Distinct non-native colliding parent directories: `STRASSE/` (contains `other.txt`)
        // vs `Straße/` (contains `Maße.txt`).
        let e_upper = cache.current_epoch_for(Some(&rel("STRASSE")), mode);
        cache.populate_dir_if_fresh(Some(&rel("STRASSE")), ["other.txt"], e_upper, mode);

        // Querying `Straße/MASSE.txt` MUST return `None` (live fallback), NEVER `Some(false)`
        // from `STRASSE/`'s listing!
        assert_eq!(
            cache.check_collision(&rel("Stra\u{00DF}e/MASSE.txt"), mode, None),
            None
        );

        // `record_entry` / `remove_entry` on a mismatched `raw_parent` evicts and marks
        // ambiguous rather than corrupting `STRASSE/`'s bucket.
        cache.record_entry(Some(&rel("Stra\u{00DF}e")), "Ma\u{00DF}e.txt", mode);
        assert_eq!(
            cache.check_collision(&rel("STRASSE/other.txt"), mode, None),
            None
        );
        assert_eq!(
            cache.check_collision(&rel("Stra\u{00DF}e/Ma\u{00DF}e.txt"), mode, None),
            None
        );

        // Reset and test `in_flight` + `invalidate_subtree` across case-differing parents.
        cache.reset_for_mode(mode);
        let g = cache
            .try_reserve_in_flight(&rel("Dir/Stra\u{00DF}e.txt"), mode)
            .expect("first reservation succeeds");
        assert!(
            cache
                .try_reserve_in_flight(&rel("dir/STRASSE.txt"), mode)
                .is_err()
        );
        drop(g);

        let sub_e = cache.current_epoch_for(Some(&rel("Dir/Sub")), mode);
        cache.populate_dir_if_fresh(Some(&rel("Dir/Sub")), ["x.txt"], sub_e, mode);
        cache.invalidate_subtree(&rel("dir"));
        assert_eq!(
            cache.check_collision(&rel("Dir/Sub/x.txt"), mode, None),
            None
        );

        // Two distinct raw parent directories colliding during `populate_dir_if_fresh` mark
        // the folded key ambiguous and fail closed.
        let amb_e1 = cache.current_epoch_for(Some(&rel("Docs")), mode);
        let amb_e2 = cache.current_epoch_for(Some(&rel("docs")), mode);
        cache.populate_dir_if_fresh(Some(&rel("Docs")), ["a.txt"], amb_e1, mode);
        cache.populate_dir_if_fresh(Some(&rel("docs")), ["Stra\u{00DF}e.txt"], amb_e2, mode);
        assert_eq!(
            cache.check_collision(&rel("docs/STRASSE.txt"), mode, None),
            None
        );
        assert_eq!(cache.check_collision(&rel("Docs/a.txt"), mode, None), None);
    }

    #[test]
    fn lru_eviction_enforces_hard_max_entries_bound() {
        let cache = DirCaseCache::new(4);
        let mode = CaseFoldingMode::UnicodeFull;

        let e1 = cache.current_epoch_for(Some(&rel("d1")), mode);
        cache.populate_dir_if_fresh(Some(&rel("d1")), ["a.txt", "b.txt"], e1, mode);
        let e2 = cache.current_epoch_for(Some(&rel("d2")), mode);
        cache.populate_dir_if_fresh(Some(&rel("d2")), ["c.txt", "d.txt"], e2, mode);
        assert_eq!(cache.total_entries(), 4);

        // Touch d1 so d2 becomes the LRU victim.
        assert_eq!(
            cache.check_collision(&rel("d1/a.txt"), mode, None),
            Some(false)
        );

        let e3 = cache.current_epoch_for(Some(&rel("d3")), mode);
        cache.populate_dir_if_fresh(Some(&rel("d3")), ["e.txt", "f.txt"], e3, mode);
        assert!(cache.total_entries() <= 4);
        assert_eq!(cache.check_collision(&rel("d2/c.txt"), mode, None), None);
        assert_eq!(
            cache.check_collision(&rel("d1/a.txt"), mode, None),
            Some(false)
        );
        assert_eq!(
            cache.check_collision(&rel("d3/e.txt"), mode, None),
            Some(false)
        );

        // A single directory exceeding max_entries is never stored.
        let eh = cache.current_epoch_for(Some(&rel("huge")), mode);
        cache.populate_dir_if_fresh(Some(&rel("huge")), ["1", "2", "3", "4", "5"], eh, mode);
        assert!(cache.total_entries() <= 4);
        assert_eq!(cache.check_collision(&rel("huge/1"), mode, None), None);
    }

    #[test]
    fn in_flight_guard_blocks_concurrent_case_collision_and_releases_on_drop() {
        let cache = DirCaseCache::default();
        let mode = CaseFoldingMode::UnicodeFull;

        let guard = cache
            .try_reserve_in_flight(&rel("dir/Stra\u{00DF}e.txt"), mode)
            .expect("first reservation succeeds");

        let conflict = cache
            .try_reserve_in_flight(&rel("dir/STRASSE.txt"), mode)
            .err()
            .expect("colliding in-flight name must fail");
        assert_eq!(conflict, "Stra\u{00DF}e.txt");

        let same = cache
            .try_reserve_in_flight(&rel("dir/Stra\u{00DF}e.txt"), mode)
            .expect("same raw name allowed");
        drop(same);

        drop(guard);
        assert!(
            cache
                .try_reserve_in_flight(&rel("dir/STRASSE.txt"), mode)
                .is_ok()
        );
    }

    #[derive(Debug, Clone)]
    enum CacheOp {
        Insert(String),
        Remove(String),
        Query(String),
    }

    fn name_strategy() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("a.txt".to_owned()),
            Just("A.txt".to_owned()),
            Just("s.txt".to_owned()),
            Just("S.txt".to_owned()),
            Just("\u{017F}.txt".to_owned()),
            Just("ss.txt".to_owned()),
            Just("SS.txt".to_owned()),
            Just("\u{00DF}.txt".to_owned()),
            Just("\u{1E9E}.txt".to_owned()),
            Just("fi.txt".to_owned()),
            Just("\u{FB01}.txt".to_owned()),
            Just("Caf\u{00E9}.txt".to_owned()),
            Just("CAF\u{00C9}.txt".to_owned()),
            Just("Cafe\u{0301}.txt".to_owned()),
            Just("\u{0130}.txt".to_owned()),
            Just("i\u{0307}.txt".to_owned()),
        ]
    }

    proptest! {
        #[test]
        fn cache_matches_ground_truth_folded_collision_model(
            ops in prop::collection::vec(
                prop_oneof![
                    name_strategy().prop_map(CacheOp::Insert),
                    name_strategy().prop_map(CacheOp::Remove),
                    name_strategy().prop_map(CacheOp::Query),
                ],
                1..80
            )
        ) {
            let mode = CaseFoldingMode::UnicodeFull;
            let cache = DirCaseCache::new(1_024);
            let mut truth: BTreeSet<String> = BTreeSet::new();
            let epoch = cache.current_epoch_for(None, mode);
            cache.populate_dir_if_fresh(None, std::iter::empty::<&str>(), epoch, mode);

            for op in ops {
                match op {
                    CacheOp::Insert(name) => {
                        truth.insert(name.clone());
                        cache.record_entry(None, &name, mode);
                    }
                    CacheOp::Remove(name) => {
                        truth.remove(&name);
                        cache.remove_entry(None, &name, mode);
                    }
                    CacheOp::Query(target) => {
                        let rel_target = rel(&target);
                        let target_key = RelPath::from_segments([rel_target.file_name()])
                            .expect("single segment")
                            .case_folded_with(mode);
                        let expected = truth.iter().any(|existing| {
                            existing != rel_target.file_name()
                                && RelPath::from_segments([existing.as_str()])
                                    .is_ok_and(|s| s.case_folded_with(mode) == target_key)
                        });
                        if let Some(actual) = cache.check_collision(&rel_target, mode, None) {
                            prop_assert_eq!(actual, expected, "target={:?} truth={:?}", target, truth);
                        }
                    }
                }
            }
        }
    }
}
