//! [`StorageEndpoint`] implementation for [`SmbEndpoint`] (`docs/specs/remote.md` §8.3–§8.4.4).
//!
//! Covers dynamic case-sensitivity probing (**I6**), dynamic `FileRenameInformation`
//! (`ReplaceIfExists`) atomicity probing (§8.3.2), full recursive scanning (§8.3.3: NFC
//! collisions, **I10** permission barriers, system-folder / reserved-temp skipping), streaming
//! reads, atomic/non-atomic writes (**I4**, **I12**), conditional moves/deletes, temp hygiene,
//! and bounded retry backoff on `TargetLocked` sharing violations.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use sumsync_model::{
    CaseFoldingMode, ContentHash, DirectoryPruneDecision, EndpointCapabilities, EndpointSnapshot,
    EntryKind, ExpectedEntryState, FileEntry, HashAlgorithm, RelPath, RootInfo, ScanIssue,
    VerifyPolicy,
};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, PreCommitHook, ResumeContext, ScanOptions, ScanResult,
    StorageEndpoint, StorageError, WriteReceipt, is_matching_temp_file,
};

use super::client::{SmbMeta, SmbSessionOps};
use super::{
    SmbEndpoint, is_atomic_replace_rejected, join_share_paths, validate_smb_segment,
    verify_expected_state, write_state,
};
use crate::common::{is_system_scan_entry, normalize_sibling_names, probe_case_sensitivity};

const ATOMIC_PROBE_SRC_SUFFIX: &str = "atomprobe-src";
const ATOMIC_PROBE_DST_SUFFIX: &str = "atomprobe-dst";
const ATOMIC_PROBE_OLD_MARKER: &[u8] = b"old";
const ATOMIC_PROBE_NEW_MARKER: &[u8] = b"new";
const ATOMIC_PROBE_MAX_BYTES: u64 = 16;

fn entry_from_meta(path: RelPath, meta: &SmbMeta) -> FileEntry {
    let kind = if meta.is_link {
        EntryKind::Symlink
    } else if meta.is_directory {
        EntryKind::Directory
    } else {
        EntryKind::File
    };
    FileEntry {
        path,
        kind,
        size: if kind == EntryKind::Directory {
            0
        } else {
            meta.size
        },
        mtime_ms: meta.mtime_ms,
        file_id: None,
        etag: None,
        ctag: None,
        hash: None,
        symlink_target: None,
        unix_mode: None,
    }
}

async fn verify_root_reachable(
    session: &Arc<dyn SmbSessionOps>,
    share: &str,
    root: &str,
) -> Result<(), StorageError> {
    if root.is_empty() {
        // Share root itself: confirm listing or stat works (**I8**).
        match session.stat("", None).await {
            Ok(Some(meta)) if meta.is_directory => return Ok(()),
            Ok(Some(_)) => {
                return Err(StorageError::RootUnavailable(format!(
                    "SMB share '{share}' root is not a directory"
                )));
            }
            Ok(None) => {
                return Err(StorageError::RootUnavailable(format!(
                    "SMB share '{share}' is unavailable"
                )));
            }
            Err(StorageError::PermissionDenied(msg)) => {
                return Err(StorageError::PermissionDenied(msg));
            }
            Err(err) => {
                // Some Samba versions reject `stat("")` on share root; fall back to `list_dir("")`.
                match session.list_dir("").await {
                    Ok(Some(_)) => return Ok(()),
                    Ok(None) => {
                        return Err(StorageError::RootUnavailable(format!(
                            "SMB share '{share}' is unavailable"
                        )));
                    }
                    Err(StorageError::PermissionDenied(msg)) => {
                        return Err(StorageError::PermissionDenied(msg));
                    }
                    Err(StorageError::RootUnavailable(msg)) => {
                        return Err(StorageError::RootUnavailable(msg));
                    }
                    Err(_) => return Err(err),
                }
            }
        }
    }

    match session.stat(root, None).await? {
        Some(meta) if meta.is_directory => Ok(()),
        Some(_) => Err(StorageError::RootUnavailable(format!(
            "SMB root '//{share}/{root}' is not a directory"
        ))),
        None => Err(StorageError::RootUnavailable(format!(
            "SMB root '//{share}/{root}' does not exist"
        ))),
    }
}

/// Probes whether the server supports atomic `FileRenameInformation(ReplaceIfExists = true)`
/// (§8.3.2). Uses a per-invocation nonce so concurrent probes never collide, and always removes
/// both temporary probe files before returning.
async fn probe_atomic_replace(endpoint: &SmbEndpoint, session: &Arc<dyn SmbSessionOps>) -> bool {
    let Some(nonce) = crate::common::generate_probe_nonce() else {
        return false;
    };
    let src_suffix = format!("{ATOMIC_PROBE_SRC_SUFFIX}-{nonce}");
    let dst_suffix = format!("{ATOMIC_PROBE_DST_SUFFIX}-{nonce}");
    let (Ok(src), Ok(dst)) = (
        endpoint.probe_file_path(&src_suffix),
        endpoint.probe_file_path(&dst_suffix),
    ) else {
        return false;
    };

    let result = async {
        session.write_direct(&src, ATOMIC_PROBE_NEW_MARKER).await?;
        session.write_direct(&dst, ATOMIC_PROBE_OLD_MARKER).await?;
        session.rename(&src, &dst, true, None).await?;
        let data = session.read_bounded(&dst, ATOMIC_PROBE_MAX_BYTES).await?;
        let src_still_exists = session.stat(&src, None).await?.is_some();
        Ok::<bool, StorageError>(data == ATOMIC_PROBE_NEW_MARKER && !src_still_exists)
    }
    .await;

    // Mandatory cleanup even on error.
    let _ = session.delete_file(&src, None).await;
    let _ = session.delete_file(&dst, None).await;

    match result {
        Ok(supported) => supported,
        Err(err) if is_atomic_replace_rejected(&err) => false,
        Err(_) => false,
    }
}

async fn case_collision_exists(
    session: &Arc<dyn SmbSessionOps>,
    endpoint: &SmbEndpoint,
    target: &RelPath,
    capabilities: &EndpointCapabilities,
    exclude_file_name: Option<&str>,
) -> Result<bool, StorageError> {
    if capabilities.is_case_sensitive() {
        return Ok(false);
    }
    let parent_remote = match target.parent() {
        Some(parent) => endpoint.remote_path(&parent)?,
        None => endpoint.remote_root(),
    };
    let Ok(seg) = RelPath::from_segments([target.file_name()]) else {
        return Ok(false);
    };
    let target_key = seg.case_folded_with(capabilities.case_folding);
    let entries = match session.list_dir(&parent_remote).await {
        Ok(Some(entries)) => entries,
        Ok(None) | Err(StorageError::PermissionDenied(_)) => return Ok(false),
        Err(err) => return Err(err),
    };
    Ok(entries.iter().any(|entry| {
        if entry.name == target.file_name() || Some(entry.name.as_str()) == exclude_file_name {
            return false;
        }
        RelPath::from_segments([entry.name.as_str()])
            .is_ok_and(|s| s.case_folded_with(capabilities.case_folding) == target_key)
    }))
}

async fn precondition_check(
    path: &RelPath,
    expected_target: Option<&ExpectedEntryState>,
    existing: Option<&FileEntry>,
    session: &Arc<dyn SmbSessionOps>,
    endpoint: &SmbEndpoint,
    capabilities: &EndpointCapabilities,
) -> Result<(), StorageError> {
    if let Some(entry) = existing
        && entry.kind == EntryKind::Directory
    {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: "cannot overwrite a directory with a file".to_owned(),
        });
    }
    let case_collision = match expected_target {
        Some(exp) if !exp.exists => {
            case_collision_exists(session, endpoint, path, capabilities, None).await?
        }
        None if existing.is_none() => {
            case_collision_exists(session, endpoint, path, capabilities, None).await?
        }
        _ => false,
    };
    if let Some(exp) = expected_target {
        verify_expected_state(path, exp, existing, case_collision, capabilities)?;
    } else if existing.is_none() && case_collision {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: "case-colliding sibling exists at target".to_owned(),
        });
    }
    Ok(())
}

#[async_trait]
impl StorageEndpoint for SmbEndpoint {
    fn id(&self) -> &str {
        &self.id
    }

    fn capabilities(&self) -> EndpointCapabilities {
        self.capabilities_snapshot()
    }

    async fn probe_root(&self) -> Result<RootInfo, StorageError> {
        let root = self.remote_root();
        let session = self
            .with_session_retry(|session| {
                let root = root.clone();
                async move {
                    verify_root_reachable(&session, &self.config.share, &root).await?;
                    Ok(session)
                }
            })
            .await?;

        let fingerprint = format!(
            "smb://{}:{}/{}{}",
            self.config.host,
            self.config.port,
            self.config.share,
            if root.is_empty() {
                String::new()
            } else {
                format!("/{root}")
            }
        );

        // Dynamic case-sensitivity probe (§8.3.1, Invariant I6).
        let mode = probe_case_sensitivity(self, &self.job8).await;

        // Dynamic FileRenameInformation(ReplaceIfExists) probe (§8.3.2).
        let atomic = if self.force_non_atomic {
            false
        } else {
            probe_atomic_replace(self, &session).await
        };

        {
            let mut state = write_state(&self.state);
            state.capabilities.case_folding = mode;
            state.capabilities.supports_case_only_rename = matches!(mode, CaseFoldingMode::None);
            state.capabilities.supports_atomic_rename = atomic;
            state.root_fingerprint = Some(fingerprint.clone());
        }

        Ok(RootInfo {
            fingerprint,
            root_id: None,
        })
    }

    async fn scan(&self, cursor: Option<&str>) -> Result<ScanResult, StorageError> {
        self.scan_with_options(cursor, &ScanOptions::default())
            .await
    }

    #[allow(clippy::too_many_lines)]
    async fn scan_with_options(
        &self,
        _cursor: Option<&str>,
        options: &ScanOptions,
    ) -> Result<ScanResult, StorageError> {
        self.with_session_retry(|session| async move {
            let root = self.remote_root();
            verify_root_reachable(&session, &self.config.share, &root).await?;

            let prune_rules = options.prune_rules.clone();
            self.clear_raw_rel();

            let mut snapshot = EndpointSnapshot::default();
            let mut stack: Vec<(Option<RelPath>, String)> = vec![(None, root)];

            while let Some((rel_dir, remote_dir)) = stack.pop() {
                let dir_entries = match session.list_dir_counted(&remote_dir, options).await {
                    Ok(Some(entries)) => entries,
                    Ok(None) => {
                        // Fail closed if a previously-observed subdirectory vanished mid-scan
                        // (**I10**); missing root fails closed (**I8**).
                        if let Some(rel) = rel_dir {
                            return Err(StorageError::Transient(format!(
                                "subdirectory '{rel}' vanished during scan; aborting to prevent false deletions (I10)"
                            )));
                        }
                        return Err(StorageError::RootUnavailable(format!(
                            "SMB root '//{}/{}' does not exist",
                            self.config.share, remote_dir
                        )));
                    }
                    Err(StorageError::PermissionDenied(msg)) => {
                        // **I10** unreadable subdirectory barrier; unreadable root fails closed (**I8**).
                        if let Some(rel) = rel_dir {
                            snapshot.issues.push(ScanIssue::PermissionDenied {
                                path: rel,
                                is_directory: true,
                                message: msg,
                            });
                            continue;
                        }
                        return Err(StorageError::PermissionDenied(msg));
                    }
                    // Always propagate `RootUnavailable` (mid-scan share disconnect) and all other
                    // errors — NEVER swallow them into a truncated snapshot (**I2**/**I8**).
                    Err(err) => return Err(err),
                };

                let mut by_raw: BTreeMap<String, SmbMeta> = BTreeMap::new();
                let mut raw_names: Vec<String> = Vec::with_capacity(dir_entries.len());
                for entry in dir_entries {
                    // Reject malicious/invalid SMB entry names (`\`, `/`, `\0`, `.`, `..`) BEFORE
                    // NFC normalization (`RelPath` allows `\` on POSIX, so `..\escape` would slip
                    // through `normalize_sibling_names` alone).
                    if let Err(err) = validate_smb_segment(&entry.name) {
                        let raw_path = match &rel_dir {
                            Some(parent) => format!("{}/{}", parent.as_str(), entry.name),
                            None => entry.name,
                        };
                        snapshot.issues.push(ScanIssue::InvalidLocalPath {
                            raw_path,
                            reason: err.to_string(),
                        });
                        continue;
                    }
                    raw_names.push(entry.name.clone());
                    by_raw.insert(
                        entry.name,
                        SmbMeta {
                            is_directory: entry.is_directory,
                            is_link: entry.is_link,
                            size: entry.size,
                            mtime_ms: entry.mtime_ms,
                        },
                    );
                }

                let normalization = normalize_sibling_names(raw_names.iter().map(String::as_str));
                for mut issue in normalization.issues {
                    if let Some(parent) = &rel_dir {
                        match &mut issue {
                            ScanIssue::NormalizationCollision {
                                normalized_path, ..
                            } => {
                                *normalized_path = parent.join_path(normalized_path);
                            }
                            ScanIssue::InvalidLocalPath { raw_path, .. } => {
                                *raw_path = format!("{}/{}", parent.as_str(), raw_path);
                            }
                            ScanIssue::PermissionDenied { .. } => {}
                        }
                    }
                    snapshot.issues.push(issue);
                }

                let parent_raw_rel = match &rel_dir {
                    Some(rd) => self
                        .raw_rel_override(rd)
                        .unwrap_or_else(|| rd.as_str().to_owned()),
                    None => String::new(),
                };

                let mut children_to_recurse: Vec<(RelPath, String)> = Vec::new();
                for (seg_rel, raw_name) in &normalization.unique {
                    let child_rel = match &rel_dir {
                        Some(parent) => parent.join_path(seg_rel),
                        None => seg_rel.clone(),
                    };

                    let system_excluded = prune_rules
                        .as_ref()
                        .is_some_and(|rules| rules.is_system_excluded(&child_rel))
                        || is_system_scan_entry(child_rel.file_name(), &self.version_folder);
                    if system_excluded {
                        continue;
                    }

                    let Some(meta) = by_raw.get(raw_name) else {
                        continue;
                    };

                    // SMB2/3 does not support symlinks (`supports_symlinks = false`): never follow links.
                    if meta.is_link {
                        continue;
                    }

                    let child_raw_rel = if parent_raw_rel.is_empty() {
                        raw_name.clone()
                    } else {
                        format!("{parent_raw_rel}/{raw_name}")
                    };
                    self.record_raw_rel(&child_rel, &child_raw_rel);

                    let entry = entry_from_meta(child_rel.clone(), meta);
                    snapshot.entries.insert(child_rel.clone(), entry);

                    if meta.is_directory {
                        if let Some(rules) = prune_rules.as_ref() {
                            match rules.classify_directory_prune(&child_rel) {
                                DirectoryPruneDecision::Traverse => {}
                                DirectoryPruneDecision::PruneSystemExcluded => continue,
                                DirectoryPruneDecision::PruneUserExcluded => {
                                    snapshot.pruned_excluded_dirs.insert(child_rel);
                                    continue;
                                }
                            }
                        }
                        let child_remote =
                            join_share_paths(&[remote_dir.as_str(), raw_name.as_str()]);
                        children_to_recurse.push((child_rel, child_remote));
                    }
                }

                for child in children_to_recurse.into_iter().rev() {
                    stack.push((Some(child.0), child.1));
                }
            }

            Ok(ScanResult::Full {
                snapshot,
                new_cursor: None,
            })
        })
        .await
    }

    async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
        let remote = self.remote_path(path)?;
        self.with_session_retry(|session| {
            let remote = remote.clone();
            async move {
                let Some(meta) = session.stat(&remote, Some(path)).await? else {
                    return Ok(None);
                };
                Ok(Some(entry_from_meta(path.clone(), &meta)))
            }
        })
        .await
    }

    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError> {
        let remote = self.remote_path(path)?;
        self.with_session_retry(|session| {
            let remote = remote.clone();
            async move {
                let Some(meta) = session.stat(&remote, Some(path)).await? else {
                    return Err(StorageError::Permanent(format!("file not found: '{path}'")));
                };
                if meta.is_directory || meta.is_link {
                    return Err(StorageError::Permanent(format!(
                        "read_stream target '{path}' is not a regular file"
                    )));
                }
                self.with_lock_retry(|| session.read_stream(&remote, offset, path))
                    .await
            }
        })
        .await
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn write_stream(
        &self,
        op_id: &str,
        path: &RelPath,
        total_size: u64,
        mtime_ms: i64,
        stream: BoxAsyncRead,
        expected_target: Option<&ExpectedEntryState>,
        verify: VerifyPolicy,
        _resume_ctx: Option<ResumeContext>,
        _on_checkpoint: CheckpointCallback,
        before_commit: PreCommitHook,
    ) -> Result<WriteReceipt, StorageError> {
        validate_smb_segment(op_id)?;
        let capabilities = self.capabilities_snapshot();
        let atomic = capabilities.supports_atomic_rename;

        let temp_remote = self.temp_remote_path(path, op_id)?;
        let target_remote = self.remote_path(path)?;
        let session = self.get_session().await?;

        // Phase 1: target precondition checks (kind, ExpectedEntryState, case collision).
        let phase1: Result<(), StorageError> = async {
            let existing = session
                .stat(&target_remote, Some(path))
                .await?
                .map(|m| entry_from_meta(path.clone(), &m));
            precondition_check(
                path,
                expected_target,
                existing.as_ref(),
                &session,
                self,
                &capabilities,
            )
            .await
        }
        .await;
        if let Err(err) = phase1 {
            self.evict_session_if_disconnected(&session, &err).await;
            return Err(err);
        }

        // Phase 2: stream upload to `.sumsync.tmp.<job8>.<op_id>`, flush, set LastWriteTime.
        let streaming_alg = match verify {
            VerifyPolicy::SizeOnly => None,
            VerifyPolicy::StreamHash | VerifyPolicy::VerifyReadBack => Some(HashAlgorithm::Blake3),
        };
        let write_res = session
            .write_temp_exclusive(
                &temp_remote,
                total_size,
                mtime_ms,
                stream,
                streaming_alg,
                path,
            )
            .await;
        // `write_temp_exclusive` cleans up its own partial temp ONLY after exclusive creation
        // succeeds, so we must NOT delete `temp_remote` here (a failed exclusive open such as
        // `STATUS_OBJECT_NAME_COLLISION` indicates a pre-existing temp owned by another writer
        // or pending crash recovery).
        let (bytes_written, streamed_hash) = match write_res {
            Ok(res) => res,
            Err(err) => {
                self.evict_session_if_disconnected(&session, &err).await;
                return Err(err);
            }
        };

        // From here until rename commits, EVERY error path removes the staged temp file (**I12**).
        let outcome: Result<WriteReceipt, StorageError> = async {
            // Phase 3: `before_commit` strictly AFTER source EOF + flush, BEFORE final rename.
            let source_hash = before_commit.run().await?;

            // Phase 4: verification per `VerifyPolicy`.
            let verified_hash: Option<ContentHash> = match verify {
                VerifyPolicy::SizeOnly => None,
                VerifyPolicy::StreamHash => {
                    let computed = streamed_hash.ok_or_else(|| {
                        StorageError::Transient(
                            "StreamHash verify policy requires a streaming hasher".to_owned(),
                        )
                    })?;
                    if let Some(expected) = source_hash
                        .as_ref()
                        .filter(|h| h.alg == HashAlgorithm::Blake3)
                        && computed != *expected
                    {
                        return Err(StorageError::VerificationMismatch {
                            path: path.clone(),
                            expected: expected.value.clone(),
                            actual: computed.value.clone(),
                        });
                    }
                    Some(computed)
                }
                VerifyPolicy::VerifyReadBack => {
                    let alg = source_hash
                        .as_ref()
                        .map_or(HashAlgorithm::Blake3, |h| h.alg);
                    let computed = session.compute_file_hash(&temp_remote, alg, path).await?;
                    if let Some(expected) = source_hash
                        && computed != expected
                    {
                        return Err(StorageError::VerificationMismatch {
                            path: path.clone(),
                            expected: expected.value,
                            actual: computed.value,
                        });
                    }
                    Some(computed)
                }
            };

            // Phase 5: final precondition re-check (TOCTOU) + commit.
            let existing_final = session
                .stat(&target_remote, Some(path))
                .await?
                .map(|m| entry_from_meta(path.clone(), &m));
            precondition_check(
                path,
                expected_target,
                existing_final.as_ref(),
                &session,
                self,
                &capabilities,
            )
            .await?;

            let overwrite = existing_final.is_some();
            if atomic {
                self.with_lock_retry(|| {
                    session.rename(&temp_remote, &target_remote, overwrite, Some(path))
                })
                .await?;
            } else if overwrite {
                // Non-atomic authorized overwrite (**I4**): delete old target then rename.
                self.with_lock_retry(|| session.delete_file(&target_remote, Some(path)))
                    .await?;
                self.with_lock_retry(|| {
                    session.rename(&temp_remote, &target_remote, false, Some(path))
                })
                .await?;
            } else {
                // No-clobber create.
                self.with_lock_retry(|| {
                    session.rename(&temp_remote, &target_remote, false, Some(path))
                })
                .await?;
            }

            // Phase 6: post-commit stat => accurate `WriteReceipt`.
            let mut committed = session
                .stat(&target_remote, Some(path))
                .await?
                .map(|m| entry_from_meta(path.clone(), &m))
                .ok_or_else(|| {
                    StorageError::Transient(format!(
                        "committed file '{path}' vanished immediately after rename"
                    ))
                })?;
            committed.hash.clone_from(&verified_hash);

            Ok(WriteReceipt {
                entry: committed,
                bytes_written,
                verified_hash,
            })
        }
        .await;

        match outcome {
            Ok(receipt) => Ok(receipt),
            Err(err) => {
                let _ = session.delete_file(&temp_remote, Some(path)).await;
                self.evict_session_if_disconnected(&session, &err).await;
                Err(err)
            }
        }
    }

    async fn create_dir_all(&self, path: &RelPath) -> Result<(), StorageError> {
        self.with_session_retry(|session| async move {
            let mut rel_prefix: Option<RelPath> = None;

            for segment in path.segments() {
                validate_smb_segment(segment)?;
                let seg_rel = RelPath::from_segments([segment]).map_err(|err| {
                    StorageError::Permanent(format!("invalid path segment '{segment}': {err}"))
                })?;
                let step_rel = match rel_prefix {
                    Some(ref prev) => prev.join_path(&seg_rel),
                    None => seg_rel,
                };
                let step_remote = self.remote_path(&step_rel)?;

                match session.stat(&step_remote, Some(&step_rel)).await? {
                    Some(meta) if meta.is_link => {
                        return Err(StorageError::PermissionDenied(format!(
                            "refusing to traverse symlink/junction at segment '{segment}' of '{path}'"
                        )));
                    }
                    Some(meta) if meta.is_directory => {}
                    Some(_) => {
                        return Err(StorageError::PreconditionFailed {
                            path: step_rel,
                            reason: format!(
                                "non-directory entry exists at segment '{segment}' of '{path}'"
                            ),
                        });
                    }
                    None => match session.create_dir(&step_remote).await {
                        Ok(()) => {}
                        Err(err) => {
                            // Concurrent creator race: confirm it is now a real directory (not a link).
                            match session.stat(&step_remote, Some(&step_rel)).await? {
                                Some(meta) if meta.is_link => {
                                    return Err(StorageError::PermissionDenied(format!(
                                        "refusing to traverse symlink/junction at segment '{segment}' of '{path}'"
                                    )));
                                }
                                Some(meta) if meta.is_directory => {
                                    rel_prefix = Some(step_rel);
                                    continue;
                                }
                                _ => return Err(err),
                            }
                        }
                    },
                }
                rel_prefix = Some(step_rel);
            }
            Ok(())
        })
        .await
    }

    async fn create_symlink(
        &self,
        _path: &RelPath,
        _target: &str,
        _expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        Err(StorageError::Unsupported {
            endpoint: self.id.clone(),
            op: "create_symlink".to_owned(),
        })
    }

    #[allow(clippy::too_many_lines)]
    async fn move_entry_if_unchanged(
        &self,
        from: &RelPath,
        to: &RelPath,
        expected_source: &ExpectedEntryState,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        let capabilities = self.capabilities_snapshot();
        if !capabilities.supports_server_side_move {
            return Err(StorageError::Unsupported {
                endpoint: self.id.clone(),
                op: "move_entry_if_unchanged".to_owned(),
            });
        }
        let from_remote = self.remote_path(from)?;
        let to_remote = self.remote_path(to)?;

        self.with_session(|session| async move {
            let source = session
                .stat(&from_remote, Some(from))
                .await?
                .map(|m| entry_from_meta(from.clone(), &m));
            verify_expected_state(from, expected_source, source.as_ref(), false, &capabilities)?;
            let Some(source_entry) = source else {
                return Err(StorageError::PreconditionFailed {
                    path: from.clone(),
                    reason: "move source does not exist".to_owned(),
                });
            };

            if source_entry.kind == EntryKind::Directory {
                if !capabilities.supports_dir_move {
                    return Err(StorageError::Unsupported {
                        endpoint: self.id.clone(),
                        op: "move_directory".to_owned(),
                    });
                }
                if to.is_descendant_of(from) {
                    return Err(StorageError::Permanent(format!(
                        "cannot move directory '{from}' into its own descendant '{to}'"
                    )));
                }
            }

            let target = session
                .stat(&to_remote, Some(to))
                .await?
                .map(|m| entry_from_meta(to.clone(), &m));
            let case_collision =
                if !expected_target.exists && capabilities.case_folding != CaseFoldingMode::None {
                    let exclude = if from.parent() == to.parent() {
                        Some(from.file_name())
                    } else {
                        None
                    };
                    case_collision_exists(&session, self, to, &capabilities, exclude).await?
                } else {
                    false
                };
            verify_expected_state(
                to,
                expected_target,
                target.as_ref(),
                case_collision,
                &capabilities,
            )?;

            if from == to {
                return Ok(source_entry);
            }

            if let Some(ref existing_target) = target {
                if existing_target.kind == EntryKind::Directory {
                    return Err(StorageError::PreconditionFailed {
                        path: to.clone(),
                        reason: "cannot overwrite an existing directory via move".to_owned(),
                    });
                }
                if source_entry.kind == EntryKind::Directory {
                    return Err(StorageError::PreconditionFailed {
                        path: to.clone(),
                        reason: "cannot replace a non-directory entry with a directory via move"
                            .to_owned(),
                    });
                }
            }

            if !expected_target.exists {
                // No-clobber rename: ReplaceIfExists = false (§8.4.4).
                self.with_lock_retry(|| session.rename(&from_remote, &to_remote, false, Some(to)))
                    .await?;
            } else if capabilities.supports_atomic_rename {
                self.with_lock_retry(|| session.rename(&from_remote, &to_remote, true, Some(to)))
                    .await?;
            } else if target.is_some() {
                self.with_lock_retry(|| session.delete_file(&to_remote, Some(to)))
                    .await?;
                self.with_lock_retry(|| session.rename(&from_remote, &to_remote, false, Some(to)))
                    .await?;
            } else {
                self.with_lock_retry(|| session.rename(&from_remote, &to_remote, false, Some(to)))
                    .await?;
            }

            self.move_raw_rel(from, to);

            session
                .stat(&to_remote, Some(to))
                .await?
                .map(|m| entry_from_meta(to.clone(), &m))
                .ok_or_else(|| {
                    StorageError::Transient(format!(
                        "moved entry '{to}' vanished immediately after rename"
                    ))
                })
        })
        .await
    }

    async fn delete_entry_if_unchanged(
        &self,
        path: &RelPath,
        expected: &ExpectedEntryState,
    ) -> Result<(), StorageError> {
        let remote = self.remote_path(path)?;
        self.with_session(|session| async move {
            let actual = session
                .stat(&remote, Some(path))
                .await?
                .map(|m| entry_from_meta(path.clone(), &m));
            verify_expected_state(
                path,
                expected,
                actual.as_ref(),
                false,
                &self.capabilities_snapshot(),
            )?;

            let Some(entry) = actual else {
                self.forget_raw_rel(path);
                return Ok(());
            };

            if entry.kind == EntryKind::Directory {
                self.with_lock_retry(|| session.delete_dir(&remote, Some(path)))
                    .await?;
            } else {
                self.with_lock_retry(|| session.delete_file(&remote, Some(path)))
                    .await?;
            }
            self.forget_raw_rel(path);
            Ok(())
        })
        .await
    }

    async fn cleanup_temp_files(&self, op_id_filter: Option<&str>) -> Result<usize, StorageError> {
        let root = self.remote_root();
        self.with_session(|session| async move {
            let mut removed = 0usize;
            let mut stack = vec![root.clone()];

            while let Some(dir) = stack.pop() {
                let entries = match session.list_dir(&dir).await {
                    Ok(Some(entries)) => entries,
                    Ok(None) => {
                        if dir == root {
                            return Err(StorageError::RootUnavailable(format!(
                                "SMB root '//{}/{}' does not exist",
                                self.config.share, root
                            )));
                        }
                        continue;
                    }
                    Err(StorageError::PermissionDenied(msg)) => {
                        if dir == root {
                            return Err(StorageError::PermissionDenied(msg));
                        }
                        continue;
                    }
                    // Fail closed on `RootUnavailable`, `Transient`, and all other errors;
                    // `with_session` evicts the dead session automatically.
                    Err(err) => return Err(err),
                };
                for entry in entries {
                    // Skip invalid/traversal entry names returned by a misbehaving server.
                    if validate_smb_segment(&entry.name).is_err() {
                        continue;
                    }
                    let child = join_share_paths(&[dir.as_str(), entry.name.as_str()]);
                    // Check `is_link` BEFORE `is_directory` so SMB directory symlinks/junctions
                    // (`is_directory && is_link`) are never descended into or deleted.
                    if entry.is_link {
                        continue;
                    }
                    if entry.is_directory {
                        if is_system_scan_entry(&entry.name, &self.version_folder) {
                            continue;
                        }
                        stack.push(child);
                        continue;
                    }
                    // Removes ONLY `.sumsync.tmp.<job8>.*` (never `.sumsync.swap.*` / `.sumsync.case.*`).
                    if is_matching_temp_file(&entry.name, &self.job8, op_id_filter) {
                        match session.delete_file(&child, None).await {
                            Ok(()) => removed += 1,
                            Err(
                                err @ (StorageError::RootUnavailable(_)
                                | StorageError::Transient(_)),
                            ) => return Err(err),
                            Err(err) => {
                                if !matches!(session.stat(&child, None).await, Ok(None)) {
                                    return Err(err);
                                }
                            }
                        }
                    }
                }
            }
            Ok(removed)
        })
        .await
    }

    async fn compute_hash(
        &self,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        let remote = self.remote_path(path)?;
        self.with_session_retry(|session| {
            let remote = remote.clone();
            async move {
                if session.stat(&remote, Some(path)).await?.is_none() {
                    return Err(StorageError::Permanent(format!("file not found: '{path}'")));
                }
                self.with_lock_retry(|| session.compute_file_hash(&remote, alg, path))
                    .await
            }
        })
        .await
    }

    async fn compute_temp_hash(
        &self,
        op_id: &str,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        let temp_remote = self.temp_remote_path(path, op_id)?;
        self.with_session_retry(|session| {
            let temp_remote = temp_remote.clone();
            async move {
                if session.stat(&temp_remote, Some(path)).await?.is_none() {
                    return Err(StorageError::Permanent(format!(
                        "temp file '{temp_remote}' (op '{op_id}' for '{path}') does not exist"
                    )));
                }
                self.with_lock_retry(|| session.compute_file_hash(&temp_remote, alg, path))
                    .await
            }
        })
        .await
    }
}
