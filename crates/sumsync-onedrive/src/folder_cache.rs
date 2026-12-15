//! Thread-safe in-endpoint folder-ID cache for [`crate::OneDriveEndpoint`].
//!
//! Caches exact NFC `(parent_key, segment) -> item_id` directory mappings learned from
//! `probe_root()`, `/delta` scans, `create_dir_all()`, and cross-directory moves so nested
//! directory creation skips redundant ancestor `POST`/`GET` roundtrips while preserving strict
//! case-sensitivity checks (exact NFC keys only — never case-folded) and invalidating cleanly
//! on deletes, moves, full-reset scans, and stale `404` responses.

use std::collections::{HashMap, VecDeque};
use std::sync::{PoisonError, RwLock};

use sumsync_model::{DeltaBatch, EntryKind, RelPath};

/// Parent folder key used inside [`FolderIdCache`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum ParentKey {
    /// Sync root before `probe_root()` has resolved a concrete Graph `item_id`.
    SyncRoot,
    /// Concrete Microsoft Graph `DriveItem.id` of the parent folder.
    ItemId(String),
}

#[derive(Debug, Default)]
struct CacheInner {
    root_item_id: Option<String>,
    /// Exact `(parent_key, nfc_segment) -> child_item_id` mappings for directories only.
    children: HashMap<(ParentKey, String), String>,
    /// Reverse index `item_id -> (parent_key, nfc_segment)` for O(1) invalidation on move/delete.
    by_item_id: HashMap<String, (ParentKey, String)>,
}

impl CacheInner {
    fn remove_item_and_descendants(&mut self, item_id: &str) {
        let mut queue: VecDeque<String> = VecDeque::new();
        queue.push_back(item_id.to_owned());

        while let Some(id) = queue.pop_front() {
            if let Some(key) = self.by_item_id.remove(&id) {
                if self.children.get(&key).map(String::as_str) == Some(id.as_str()) {
                    self.children.remove(&key);
                }
            }
            let parent_key = ParentKey::ItemId(id);
            let child_keys: Vec<(ParentKey, String)> = self
                .children
                .keys()
                .filter(|(p, _)| *p == parent_key)
                .cloned()
                .collect();
            for child_key in child_keys {
                if let Some(child_id) = self.children.remove(&child_key) {
                    self.by_item_id.remove(&child_id);
                    queue.push_back(child_id);
                }
            }
        }
    }

    fn insert_child_inner(&mut self, parent: ParentKey, segment: &str, item_id: String) {
        if item_id.trim().is_empty() {
            return;
        }
        // If this `item_id` was previously recorded under a different parent or name (e.g.
        // moved or renamed), remove its stale mapping while keeping its children intact.
        if let Some(old_key) = self.by_item_id.remove(&item_id) {
            if self.children.get(&old_key).map(String::as_str) == Some(item_id.as_str()) {
                self.children.remove(&old_key);
            }
        }
        let key = (parent, segment.to_owned());
        if let Some(prev_id) = self.children.insert(key.clone(), item_id.clone()) {
            if prev_id != item_id {
                self.by_item_id.remove(&prev_id);
            }
        }
        self.by_item_id.insert(item_id, key);
    }

    fn root_parent_key(&self) -> ParentKey {
        match &self.root_item_id {
            Some(id) => ParentKey::ItemId(id.clone()),
            None => ParentKey::SyncRoot,
        }
    }
}

/// Concurrent in-endpoint cache of OneDrive folder item IDs.
#[derive(Debug, Default)]
pub(crate) struct FolderIdCache {
    inner: RwLock<CacheInner>,
}

impl FolderIdCache {
    /// Creates an empty [`FolderIdCache`].
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Records the sync root's concrete Graph `item_id` (learned from `probe_root()` or root
    /// resolution), migrating any pre-probe `SyncRoot` entries under the concrete `ItemId`.
    pub(crate) fn set_root_item_id(&self, root_id: String) {
        if root_id.trim().is_empty() {
            return;
        }
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        if guard.root_item_id.as_deref() == Some(root_id.as_str()) {
            return;
        }
        let migrated: Vec<(String, String)> = guard
            .children
            .keys()
            .filter(|(p, _)| *p == ParentKey::SyncRoot)
            .filter_map(|k| guard.children.get(k).map(|id| (k.1.clone(), id.clone())))
            .collect();
        for (seg, id) in migrated {
            guard.children.remove(&(ParentKey::SyncRoot, seg.clone()));
            guard.insert_child_inner(ParentKey::ItemId(root_id.clone()), &seg, id);
        }
        guard.root_item_id = Some(root_id);
    }

    /// Returns the cached sync root `item_id`, if known.
    pub(crate) fn root_item_id(&self) -> Option<String> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        guard.root_item_id.clone()
    }

    /// Returns the [`ParentKey`] corresponding to the sync root.
    pub(crate) fn root_parent_key(&self) -> ParentKey {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        guard.root_parent_key()
    }

    /// Looks up a cached child directory `item_id` under `parent` by exact NFC segment name.
    pub(crate) fn get_child(&self, parent: &ParentKey, segment: &str) -> Option<String> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .children
            .get(&(parent.clone(), segment.to_owned()))
            .cloned()
    }

    /// Resolves a full [`RelPath`] to a cached directory `item_id` if every segment is cached.
    pub(crate) fn resolve_path(&self, path: &RelPath) -> Option<String> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        let mut parent = guard.root_parent_key();
        let mut last_id = None;
        for seg in path.segments() {
            let child_id = guard.children.get(&(parent, seg.to_owned()))?.clone();
            parent = ParentKey::ItemId(child_id.clone());
            last_id = Some(child_id);
        }
        last_id
    }

    /// Inserts or updates a cached directory `(parent, exact_nfc_segment) -> item_id` mapping.
    pub(crate) fn insert_child(&self, parent: ParentKey, segment: &str, item_id: String) {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        guard.insert_child_inner(parent, segment, item_id);
    }

    /// Seeds/updates cached directory mappings from a deduplicated `/delta` [`DeltaBatch`].
    ///
    /// On `batch.is_full_reset`, clears previous folder entries before populating from the batch.
    pub(crate) fn apply_delta_batch(&self, batch: &DeltaBatch) {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        if batch.is_full_reset {
            guard.children.clear();
            guard.by_item_id.clear();
        }
        for item in &batch.items {
            if item.deleted {
                guard.remove_item_and_descendants(&item.item_id);
                continue;
            }
            let is_dir = item
                .metadata
                .as_ref()
                .is_some_and(|meta| meta.kind == EntryKind::Directory);
            if !is_dir {
                // If an item_id previously belonged to a folder (defensive), evict it.
                if guard.by_item_id.contains_key(&item.item_id) {
                    guard.remove_item_and_descendants(&item.item_id);
                }
                continue;
            }
            let Some(ref parent_id) = item.parent_id else {
                continue;
            };
            if parent_id.trim().is_empty() || item.name.is_empty() {
                continue;
            }
            if let Ok(norm_seg) = RelPath::from_segments([item.name.as_str()]) {
                guard.insert_child_inner(
                    ParentKey::ItemId(parent_id.clone()),
                    norm_seg.as_str(),
                    item.item_id.clone(),
                );
            }
        }
    }

    /// Invalidates the cached directory at `path` (if present) and all of its cached descendants.
    pub(crate) fn invalidate_path(&self, path: &RelPath) {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let mut parent = guard.root_parent_key();
        let mut target_id = None;
        for seg in path.segments() {
            let Some(child_id) = guard.children.get(&(parent, seg.to_owned())).cloned() else {
                return;
            };
            parent = ParentKey::ItemId(child_id.clone());
            target_id = Some(child_id);
        }
        if let Some(id) = target_id {
            guard.remove_item_and_descendants(&id);
        }
    }

    /// Invalidates every cached ancestor and leaf entry along `path` (plus their cached subtrees),
    /// forcing a clean uncached resolution from root on retry after a stale `404`/precondition error.
    pub(crate) fn invalidate_chain(&self, path: &RelPath) {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let mut parent = guard.root_parent_key();
        let mut ids = Vec::new();
        for seg in path.segments() {
            let Some(child_id) = guard.children.get(&(parent, seg.to_owned())).cloned() else {
                break;
            };
            ids.push(child_id.clone());
            parent = ParentKey::ItemId(child_id);
        }
        if let Some(top_id) = ids.first() {
            guard.remove_item_and_descendants(top_id);
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .children
            .len()
    }
}

#[cfg(test)]
mod tests {
    use sumsync_model::{DeltaItem, RemoteItemMetadata};

    use super::*;

    fn rel(s: &str) -> RelPath {
        RelPath::new(s).expect("valid relpath")
    }

    #[test]
    fn caches_exact_nfc_segments_and_never_case_aliases() {
        let cache = FolderIdCache::new();
        cache.set_root_item_id("root-1".to_owned());
        cache.insert_child(
            ParentKey::ItemId("root-1".to_owned()),
            "Docs",
            "id-docs".to_owned(),
        );
        cache.insert_child(
            ParentKey::ItemId("id-docs".to_owned()),
            "Sub",
            "id-sub".to_owned(),
        );

        assert_eq!(cache.resolve_path(&rel("Docs")), Some("id-docs".to_owned()));
        assert_eq!(
            cache.resolve_path(&rel("Docs/Sub")),
            Some("id-sub".to_owned())
        );
        // Case-differing paths MUST miss cache to preserve case-collision detection (I6).
        assert_eq!(cache.resolve_path(&rel("docs")), None);
        assert_eq!(cache.resolve_path(&rel("DOCS/Sub")), None);
        assert_eq!(cache.resolve_path(&rel("Docs/sub")), None);
    }

    #[test]
    fn migrates_pre_probe_sync_root_entries_and_invalidates_subtrees() {
        let cache = FolderIdCache::new();
        cache.insert_child(ParentKey::SyncRoot, "a", "id-a".to_owned());
        cache.insert_child(ParentKey::ItemId("id-a".to_owned()), "b", "id-b".to_owned());
        assert_eq!(cache.resolve_path(&rel("a/b")), Some("id-b".to_owned()));

        cache.set_root_item_id("root-99".to_owned());
        assert_eq!(cache.resolve_path(&rel("a/b")), Some("id-b".to_owned()));
        assert_eq!(
            cache.get_child(&ParentKey::ItemId("root-99".to_owned()), "a"),
            Some("id-a".to_owned())
        );

        cache.invalidate_path(&rel("a"));
        assert_eq!(cache.resolve_path(&rel("a")), None);
        assert_eq!(cache.resolve_path(&rel("a/b")), None);
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn apply_delta_batch_populates_renames_and_deletes_folders() {
        let cache = FolderIdCache::new();
        cache.set_root_item_id("root-1".to_owned());

        let dir_meta = |id: &str| RemoteItemMetadata {
            kind: EntryKind::Directory,
            size: 0,
            mtime_ms: 1_700_000_000_000,
            file_id: Some(id.to_owned()),
            etag: Some("e1".to_owned()),
            ctag: None,
            hash: None,
            symlink_target: None,
            unix_mode: None,
        };

        let batch1 = DeltaBatch {
            items: vec![
                DeltaItem {
                    item_id: "d1".to_owned(),
                    parent_id: Some("root-1".to_owned()),
                    name: "Alpha".to_owned(),
                    deleted: false,
                    metadata: Some(dir_meta("d1")),
                },
                DeltaItem {
                    item_id: "d2".to_owned(),
                    parent_id: Some("d1".to_owned()),
                    name: "Beta".to_owned(),
                    deleted: false,
                    metadata: Some(dir_meta("d2")),
                },
            ],
            issues: Vec::new(),
            new_cursor: "c1".to_owned(),
            is_full_reset: true,
        };
        cache.apply_delta_batch(&batch1);
        assert_eq!(
            cache.resolve_path(&rel("Alpha/Beta")),
            Some("d2".to_owned())
        );

        // Incremental delta renames Alpha -> Gamma and deletes Beta.
        let batch2 = DeltaBatch {
            items: vec![
                DeltaItem {
                    item_id: "d1".to_owned(),
                    parent_id: Some("root-1".to_owned()),
                    name: "Gamma".to_owned(),
                    deleted: false,
                    metadata: Some(dir_meta("d1")),
                },
                DeltaItem {
                    item_id: "d2".to_owned(),
                    parent_id: Some("d1".to_owned()),
                    name: "Beta".to_owned(),
                    deleted: true,
                    metadata: None,
                },
            ],
            issues: Vec::new(),
            new_cursor: "c2".to_owned(),
            is_full_reset: false,
        };
        cache.apply_delta_batch(&batch2);
        assert_eq!(cache.resolve_path(&rel("Alpha")), None);
        assert_eq!(cache.resolve_path(&rel("Gamma")), Some("d1".to_owned()));
        assert_eq!(cache.resolve_path(&rel("Gamma/Beta")), None);
    }
}
