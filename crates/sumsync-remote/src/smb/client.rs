//! Pure-Rust SMB2/3 session abstraction and live `smb2 0.35` implementation
//! (`docs/specs/remote.md` §8.3.5, §8.4.4).

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use async_trait::async_trait;
use secrecy::ExposeSecret;
use smb2::client::Connection;
use smb2::client::stream::{open_file_reader, open_file_writer_exclusive};
use smb2::msg::close::CloseRequest;
use smb2::msg::create::{
    CreateDisposition, CreateRequest, CreateResponse, ImpersonationLevel, ShareAccess,
};
use smb2::msg::read::{ReadRequest, ReadResponse};
use smb2::msg::write::WriteRequest;
use smb2::pack::{ReadCursor, Unpack};
use smb2::types::flags::{FileAccessMask, FileAttributes};
use smb2::types::status::NtStatus;
use smb2::types::{Command, Dialect, FileId, OplockLevel};
use smb2::{ClientConfig, Error as SmbError, FileTimes, RenameOptions, SmbClient, Tree};
use sumsync_model::{ContentHash, HashAlgorithm, RelPath};
use sumsync_storage::{BoxAsyncRead, ContentHasher, ScanOptions, StorageError};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};
use tokio::sync::{Mutex, mpsc};

use crate::common::{RemoteFailureKind, RetryPolicy, classify_remote_failure};
use crate::smb::{SmbEndpointConfig, filetime_to_mtime_ms, format_host_port, mtime_ms_to_filetime};

/// Minimum / fallback SMB2/3 streaming chunk size (`64 KiB`, MS-SMB2 minimum negotiated
/// `MaxReadSize`/`MaxWriteSize`).
pub const SMB_MIN_STREAM_CHUNK_SIZE: usize = 64 * 1024;
/// Upper cap for negotiated SMB2/3 streaming chunk sizes (`1 MiB`), keeping per-worker in-flight
/// memory well under `docs/SPEC.md` §13's `<= 10 MiB` budget.
pub const SMB_MAX_STREAM_CHUNK_SIZE: usize = 1024 * 1024;
/// Bounded read-ahead channel capacity for streaming SMB2/3 reads (`4` chunks).
///
/// Worst-case buffered bytes across `SmbStreamReader.buf`, the bounded channel, and the producer
/// task's in-progress `read_at` buffer: `(SMB_READER_CAPACITY + 2) * SMB_MAX_STREAM_CHUNK_SIZE` =
/// `6 MiB` (strictly `<= 8 MiB` and `<= 10 MiB` per `docs/SPEC.md` §13).
pub const SMB_READER_CAPACITY: usize = 4;
/// Baseline `64 KiB` chunk size retained for internal/mock callers and probe reads.
pub(crate) const STREAM_CHUNK_SIZE: usize = SMB_MIN_STREAM_CHUNK_SIZE;

const _: () = assert!(SMB_MIN_STREAM_CHUNK_SIZE <= SMB_MAX_STREAM_CHUNK_SIZE);
const _: () = assert!((SMB_READER_CAPACITY + 2) * SMB_MAX_STREAM_CHUNK_SIZE <= 8 * 1024 * 1024);

/// Computes a bounded SMB2/3 streaming chunk size from negotiated `MaxReadSize` / `MaxWriteSize`,
/// clamped to `[SMB_MIN_STREAM_CHUNK_SIZE, SMB_MAX_STREAM_CHUNK_SIZE]` (`[64 KiB, 1 MiB]`) with a
/// safe `64 KiB` fallback when negotiate parameters are missing or smaller than `64 KiB`.
pub(crate) fn negotiated_chunk_size(negotiated_bytes: Option<u32>) -> usize {
    negotiated_bytes
        .and_then(|bytes| usize::try_from(bytes).ok())
        .map_or(SMB_MIN_STREAM_CHUNK_SIZE, |bytes| {
            bytes.clamp(SMB_MIN_STREAM_CHUNK_SIZE, SMB_MAX_STREAM_CHUNK_SIZE)
        })
}

/// Sink abstraction backing [`write_stream_chunked`] so short-read accumulation, overshoot checks,
/// exact EOF handling, and streaming hashing can be unit-tested without a live SMB connection.
trait ChunkSink {
    async fn write_chunk(&mut self, data: &[u8]) -> Result<(), StorageError>;
}

struct FileWriterSink<'a> {
    writer: &'a mut smb2::client::stream::FileWriter,
    logical_path: &'a RelPath,
}

impl ChunkSink for FileWriterSink<'_> {
    async fn write_chunk(&mut self, data: &[u8]) -> Result<(), StorageError> {
        self.writer
            .write_chunk(data)
            .await
            .map_err(|err| map_smb_error(&err, Some(self.logical_path)))
    }
}

/// Streams `stream` into `sink`, accumulating short `AsyncRead::read` returns up to `chunk_size`
/// (capped to `total_size + 1` for tiny files to avoid wasted `1 MiB` allocations while catching
/// overshoots before writing), checking `bytes_read > total_size` on every read return, and
/// asserting `bytes_written == total_size` at EOF (**I4**).
async fn write_stream_chunked<S: ChunkSink>(
    stream: &mut BoxAsyncRead,
    total_size: u64,
    chunk_size: usize,
    mut hasher: Option<&mut ContentHasher>,
    logical_path: &RelPath,
    sink: &mut S,
) -> Result<u64, StorageError> {
    let max_chunk = chunk_size.max(1);
    let buf_cap = usize::try_from(total_size.saturating_add(1))
        .map_or(max_chunk, |limit| limit.min(max_chunk))
        .max(1);
    let mut chunk = vec![0u8; buf_cap];
    let mut filled = 0usize;
    let mut bytes_read = 0u64;
    let mut bytes_written = 0u64;

    loop {
        let n = stream.read(&mut chunk[filled..]).await.map_err(|err| {
            StorageError::Transient(format!(
                "failed reading source stream for '{logical_path}': {err}"
            ))
        })?;
        if n == 0 {
            if filled > 0 {
                sink.write_chunk(&chunk[..filled]).await?;
                if let Some(h) = hasher.as_deref_mut() {
                    h.update(&chunk[..filled]);
                }
                bytes_written = bytes_written.saturating_add(filled as u64);
            }
            break;
        }

        let next_read = bytes_read.saturating_add(n as u64);
        if next_read > total_size {
            return Err(StorageError::VerificationMismatch {
                path: logical_path.clone(),
                expected: format!("{total_size} bytes"),
                actual: format!("at least {next_read} bytes"),
            });
        }
        bytes_read = next_read;
        filled += n;

        if filled == buf_cap {
            sink.write_chunk(&chunk[..filled]).await?;
            if let Some(h) = hasher.as_deref_mut() {
                h.update(&chunk[..filled]);
            }
            bytes_written = bytes_written.saturating_add(filled as u64);
            filled = 0;
        }
    }

    if bytes_written != total_size {
        return Err(StorageError::VerificationMismatch {
            path: logical_path.clone(),
            expected: format!("{total_size} bytes"),
            actual: format!("{bytes_written} bytes"),
        });
    }

    Ok(bytes_written)
}
/// MS-SMB2 §2.2.13: open a non-directory file only.
const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
/// MS-SMB2 §2.2.13: open a reparse point itself instead of following it.
const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
/// MS-SMB2 §2.2.21: fixed header (64) + WRITE request body (48).
const SMB2_WRITE_DATA_OFFSET: u16 = 0x70;
/// MS-SMB2 §2.2.19: recommended READ response padding.
const SMB2_READ_PADDING: u8 = 0x50;

/// Normalized metadata returned by `stat` on an SMB2/3 share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmbMeta {
    pub is_directory: bool,
    pub is_link: bool,
    pub size: u64,
    pub mtime_ms: i64,
}

/// Normalized directory entry returned by `list_dir` on an SMB2/3 share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmbDirEntry {
    pub name: String,
    pub is_directory: bool,
    pub is_link: bool,
    pub size: u64,
    pub mtime_ms: i64,
}

/// Factory creating authenticated SMB2/3 sessions (live TCP `smb2` client or in-process mock).
#[async_trait]
pub trait SmbSessionFactory: Send + Sync {
    async fn connect(&self) -> Result<Arc<dyn SmbSessionOps>, StorageError>;
}

/// Operations on a connected SMB2/3 share tree.
#[async_trait]
pub trait SmbSessionOps: Send + Sync {
    /// Returns metadata for `path` (share-relative, `/`-separated), or `Ok(None)` when absent.
    async fn stat(
        &self,
        path: &str,
        logical_path: Option<&RelPath>,
    ) -> Result<Option<SmbMeta>, StorageError>;

    /// Lists non-`.`/`..` entries in `dir_path` (share-relative, `""` for share root).
    /// Returns `Ok(None)` when the directory itself is missing (`OBJECT_NAME_NOT_FOUND` /
    /// `OBJECT_PATH_NOT_FOUND` / `NO_SUCH_FILE` / `NOT_FOUND`). Genuine share/network disconnects
    /// return `Err(StorageError::RootUnavailable)`.
    async fn list_dir(&self, dir_path: &str) -> Result<Option<Vec<SmbDirEntry>>, StorageError>;

    /// [`Self::list_dir`] that also adds to `options.discovered`, per server batch when the
    /// implementation receives the listing incrementally.
    async fn list_dir_counted(
        &self,
        dir_path: &str,
        options: &ScanOptions,
    ) -> Result<Option<Vec<SmbDirEntry>>, StorageError> {
        let entries = self.list_dir(dir_path).await?;
        options.record_discovered(entries.as_ref().map_or(0, Vec::len));
        Ok(entries)
    }

    /// Opens a bounded streaming reader starting at `offset`.
    async fn read_stream(
        &self,
        path: &str,
        offset: u64,
        logical_path: &RelPath,
    ) -> Result<BoxAsyncRead, StorageError>;

    /// Reads the entire contents of a regular non-reparse-point file at `path` up to `max_bytes`
    /// (used for probe marker reads).
    async fn read_bounded(&self, path: &str, max_bytes: u64) -> Result<Vec<u8>, StorageError>;

    /// Exclusively creates a regular non-reparse-point file at `path` with `data`
    /// (`FILE_CREATE` + `FILE_OPEN_REPARSE_POINT`; used for probe files only).
    async fn write_direct(&self, path: &str, data: &[u8]) -> Result<(), StorageError>;

    /// Exclusively creates `temp_path`, streams `stream` in bounded chunks while computing
    /// `streaming_alg` (if requested), flushes, sets sticky `LastWriteTime` (`mtime_ms`), and
    /// closes the handle. Returns `(bytes_written, computed_hash)`.
    ///
    /// If exclusive creation itself fails (e.g. `STATUS_OBJECT_NAME_COLLISION`), MUST NOT delete
    /// the pre-existing `temp_path`. If an error occurs **after** creation succeeds, deletes the
    /// partial `temp_path` best-effort before returning `Err`.
    async fn write_temp_exclusive(
        &self,
        temp_path: &str,
        total_size: u64,
        mtime_ms: i64,
        stream: BoxAsyncRead,
        streaming_alg: Option<HashAlgorithm>,
        logical_path: &RelPath,
    ) -> Result<(u64, Option<ContentHash>), StorageError>;

    /// Creates a single directory (fails closed on collision/parent missing).
    async fn create_dir(&self, path: &str) -> Result<(), StorageError>;

    /// Renames `from` to `to` via `FileRenameInformation(ReplaceIfExists = replace_if_exists)`.
    async fn rename(
        &self,
        from: &str,
        to: &str,
        replace_if_exists: bool,
        logical_path: Option<&RelPath>,
    ) -> Result<(), StorageError>;

    /// Deletes a regular file.
    async fn delete_file(
        &self,
        path: &str,
        logical_path: Option<&RelPath>,
    ) -> Result<(), StorageError>;

    /// Deletes an empty directory.
    async fn delete_dir(
        &self,
        path: &str,
        logical_path: Option<&RelPath>,
    ) -> Result<(), StorageError>;

    /// Streams `path` through [`ContentHasher`] for `alg`.
    async fn compute_file_hash(
        &self,
        path: &str,
        alg: HashAlgorithm,
        logical_path: &RelPath,
    ) -> Result<ContentHash, StorageError>;
}

/// Live `smb2 0.35` session factory.
pub(crate) struct LiveSmbSessionFactory {
    pub config: SmbEndpointConfig,
    pub password_secret_key: String,
    pub retry_policy: RetryPolicy,
}

#[async_trait]
impl SmbSessionFactory for LiveSmbSessionFactory {
    async fn connect(&self) -> Result<Arc<dyn SmbSessionOps>, StorageError> {
        let password = self
            .config
            .secret_store
            .get_secret(&self.password_secret_key)
            .await?
            .ok_or_else(|| {
                StorageError::PermissionDenied(format!(
                    "SMB password not found in secret store for profile '{}' — configure it with `sumsync remote add smb`",
                    self.config.profile_name
                ))
            })?;

        let addr = format_host_port(&self.config.host, self.config.port);
        let connect_timeout = self.retry_policy.connect_timeout;
        let client_cfg = ClientConfig {
            addr: addr.clone(),
            timeout: connect_timeout,
            username: self.config.username.clone(),
            password: password.expose_secret().to_owned(),
            domain: self.config.domain.clone().unwrap_or_default(),
            // Disable silent in-place reconnect and DFS redirects so every fresh connection
            // flows through `factory.connect()`, enforcing `require_signing`/`require_encryption`
            // strictly before `connect_share` (never silently downgrading crypto state).
            auto_reconnect: false,
            dfs_enabled: false,
            // Ensure `NEGOTIATE`/`SESSION_SETUP`/`TREE_CONNECT` are not cut short by a smaller
            // `request_timeout` when a longer `connect_timeout` is configured (e.g. sleeping NAS).
            response_timeout: Some(self.retry_policy.request_timeout.max(connect_timeout)),
            ..ClientConfig::default()
        };

        let establish = async {
            let mut client = SmbClient::connect(client_cfg)
                .await
                .map_err(|err| map_smb_connect_error(&err, &addr))?;

            // Enforce signing / encryption BEFORE `connect_share` so even `TREE_CONNECT` is protected.
            enforce_security_policy(
                &mut client,
                self.config.require_signing,
                self.config.require_encryption,
            )?;

            let tree = client
                .connect_share(&self.config.share)
                .await
                .map_err(|err| map_smb_error(&err, None))?;

            let conn = client.connection().clone();
            // Restore the exact configured per-RPC `request_timeout` immediately after session
            // establishment so post-connect RPCs honor `--request-timeout` even when smaller than
            // `connect_timeout` (matching SFTP's post-init timeout restoration).
            conn.set_response_timeout(Some(self.retry_policy.request_timeout));
            Ok(Arc::new(LiveSmbSession {
                _client: Mutex::new(client),
                conn,
                tree: Arc::new(tree),
            }) as Arc<dyn SmbSessionOps>)
        };

        tokio::time::timeout(connect_timeout, establish)
            .await
            .map_err(|_| {
                StorageError::RootUnavailable(format!(
                    "SMB session establishment to '{addr}' timed out after {connect_timeout:?}"
                ))
            })?
    }
}

/// Outcome of evaluating SMB2/3 signing and encryption requirements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecurityPolicyAction {
    /// Current session state satisfies the policy as-is.
    Ok,
    /// Negotiated SMB3 session supports encryption and keys were derived; activate it now.
    ActivateEncryption(smb2::client::Cipher),
}

/// Pure policy check backing [`enforce_security_policy`], kept standalone so every branch
/// (SMB2 downgrade, missing session keys, unsigned/guest session) is unit-testable without a
/// live TCP connection (`docs/specs/remote.md` §8.4.4).
#[allow(clippy::fn_params_excessive_bools)]
fn evaluate_security_policy(
    dialect: Dialect,
    should_encrypt: bool,
    has_enc_keys: bool,
    cipher: Option<smb2::client::Cipher>,
    should_sign: bool,
    require_signing: bool,
    require_encryption: bool,
) -> Result<SecurityPolicyAction, StorageError> {
    let is_smb3 = matches!(
        dialect,
        Dialect::Smb3_0 | Dialect::Smb3_0_2 | Dialect::Smb3_1_1
    );

    if require_encryption {
        if !should_encrypt {
            if !is_smb3 {
                return Err(StorageError::PermissionDenied(format!(
                    "SMB3 transport encryption is required, but server negotiated {dialect} (SMB 3.x is required)"
                )));
            }
            if !has_enc_keys {
                return Err(StorageError::PermissionDenied(
                    "SMB3 transport encryption is required, but session encryption keys were not derived"
                        .to_owned(),
                ));
            }
            let Some(selected_cipher) = cipher else {
                return Err(StorageError::PermissionDenied(
                    "SMB3 transport encryption is required, but no encryption cipher was negotiated \
                     (note: smb2 0.35 omits SMB2_GLOBAL_CAP_ENCRYPTION; upgrading smb2 requires Rust >= 1.90)"
                        .to_owned(),
                ));
            };
            return Ok(SecurityPolicyAction::ActivateEncryption(selected_cipher));
        }
        return Ok(SecurityPolicyAction::Ok);
    }

    if require_signing && !should_sign && !should_encrypt {
        return Err(StorageError::PermissionDenied(
            "SMB message signing is required, but the server negotiated an unsigned session"
                .to_owned(),
        ));
    }

    Ok(SecurityPolicyAction::Ok)
}

/// Enforces `require_signing` / `require_encryption` on a freshly connected `smb2` session
/// (`docs/specs/remote.md` §8.4.4). Fails closed if the negotiated dialect or session cannot
/// satisfy the configured security requirement.
fn enforce_security_policy(
    client: &mut SmbClient,
    require_signing: bool,
    require_encryption: bool,
) -> Result<(), StorageError> {
    let params = client.params().ok_or_else(|| {
        StorageError::PermissionDenied(
            "SMB negotiate parameters unavailable after session setup".to_owned(),
        )
    })?;
    let dialect = params.dialect;
    let cipher = params.cipher;
    let should_encrypt = client.connection().should_encrypt();
    let should_sign = client.session().should_sign;
    let has_enc_keys =
        client.session().encryption_key.is_some() && client.session().decryption_key.is_some();

    if let SecurityPolicyAction::ActivateEncryption(selected_cipher) = evaluate_security_policy(
        dialect,
        should_encrypt,
        has_enc_keys,
        cipher,
        should_sign,
        require_signing,
        require_encryption,
    )? {
        let (enc_key, dec_key) = client
            .session()
            .encryption_key
            .clone()
            .zip(client.session().decryption_key.clone())
            .ok_or_else(|| {
                StorageError::PermissionDenied(
                    "SMB3 transport encryption is required, but session encryption keys were not derived"
                        .to_owned(),
                )
            })?;
        client
            .connection_mut()
            .activate_encryption(enc_key, dec_key, selected_cipher);
    }

    Ok(())
}

/// Connected live `smb2 0.35` share session.
///
/// `auto_reconnect` and `dfs_enabled` are disabled in [`LiveSmbSessionFactory::connect`], so
/// cloned `Connection` handles (`Arc<Inner>`) multiplex concurrently over the same SMB2/3
/// session without serializing metadata RPCs behind a `Mutex<SmbClient>`.
struct LiveSmbSession {
    /// Kept alive solely to own the underlying session/connection lifetime; never locked on I/O.
    _client: Mutex<SmbClient>,
    conn: Connection,
    tree: Arc<Tree>,
}

impl LiveSmbSession {
    fn clone_connection(&self) -> Connection {
        self.conn.clone()
    }
}

#[async_trait]
impl SmbSessionOps for LiveSmbSession {
    async fn stat(
        &self,
        path: &str,
        logical_path: Option<&RelPath>,
    ) -> Result<Option<SmbMeta>, StorageError> {
        let mut conn = self.clone_connection();
        match self.tree.stat(&mut conn, path).await {
            Ok(info) => Ok(Some(SmbMeta {
                is_directory: info.is_directory,
                is_link: info.is_link(),
                size: if info.is_directory { 0 } else { info.size },
                mtime_ms: filetime_to_mtime_ms(info.modified),
            })),
            Err(err) if is_not_found_error(&err) => Ok(None),
            Err(err) => Err(map_smb_error(&err, logical_path)),
        }
    }

    async fn list_dir(&self, dir_path: &str) -> Result<Option<Vec<SmbDirEntry>>, StorageError> {
        self.list_dir_counted(dir_path, &ScanOptions::default())
            .await
    }

    async fn list_dir_counted(
        &self,
        dir_path: &str,
        options: &ScanOptions,
    ) -> Result<Option<Vec<SmbDirEntry>>, StorageError> {
        let conn = self.clone_connection();
        let mut reader = match self.tree.open_directory_reader(conn, dir_path).await {
            Ok(reader) => reader,
            Err(err) if is_not_found_error(&err) => return Ok(None),
            Err(err) => return Err(map_smb_error(&err, None)),
        };
        let mut entries = Vec::new();
        loop {
            let batch = match reader.next_batch().await {
                Ok(Some(batch)) => batch,
                Ok(None) => return Ok(Some(entries)),
                Err(err) if is_not_found_error(&err) => return Ok(None),
                Err(err) => return Err(map_smb_error(&err, None)),
            };
            let listed_before = entries.len();
            entries.extend(
                batch
                    .into_iter()
                    .filter(|entry| entry.name != "." && entry.name != "..")
                    .map(|entry| SmbDirEntry {
                        is_link: entry.is_link(),
                        name: entry.name,
                        is_directory: entry.is_directory,
                        size: if entry.is_directory { 0 } else { entry.size },
                        mtime_ms: filetime_to_mtime_ms(entry.modified),
                    }),
            );
            options.record_discovered(entries.len() - listed_before);
        }
    }

    async fn read_stream(
        &self,
        path: &str,
        offset: u64,
        logical_path: &RelPath,
    ) -> Result<BoxAsyncRead, StorageError> {
        let conn = self.clone_connection();
        let read_chunk_size = negotiated_chunk_size(conn.params().map(|p| p.max_read_size));
        let reader = open_file_reader(Arc::clone(&self.tree), conn, path)
            .await
            .map_err(|err| map_smb_error(&err, Some(logical_path)))?;
        let size = reader.size();
        if offset > size {
            let _ = reader.close().await;
            return Err(StorageError::Permanent(format!(
                "read offset {offset} exceeds file length {size} for '{logical_path}'"
            )));
        }

        let (tx, rx) = mpsc::channel(SMB_READER_CAPACITY);
        let err_path = logical_path.clone();
        tokio::spawn(async move {
            let mut pos = offset;
            let mut failure = None;
            while pos < size {
                let to_read = (size - pos).min(read_chunk_size as u64);
                match reader.read_at(pos, to_read).await {
                    Ok(chunk) => {
                        if chunk.is_empty() {
                            break;
                        }
                        pos = pos.saturating_add(chunk.len() as u64);
                        if tx.send(Ok(chunk)).await.is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        failure = Some(map_smb_error(&err, Some(&err_path)));
                        break;
                    }
                }
            }
            let _ = reader.close().await;
            if let Some(err) = failure {
                let _ = tx.send(Err(err)).await;
            }
        });

        Ok(Box::pin(SmbStreamReader {
            rx,
            buf: Vec::new(),
            pos: 0,
            done: false,
        }) as BoxAsyncRead)
    }

    #[allow(clippy::too_many_lines)]
    async fn read_bounded(&self, path: &str, max_bytes: u64) -> Result<Vec<u8>, StorageError> {
        let conn = self.clone_connection();
        let wire_name = path.trim_matches('/').replace('/', "\\");
        let create_req = CreateRequest {
            requested_oplock_level: OplockLevel::None,
            impersonation_level: ImpersonationLevel::Impersonation,
            desired_access: FileAccessMask::new(
                FileAccessMask::FILE_READ_DATA
                    | FileAccessMask::FILE_READ_ATTRIBUTES
                    | FileAccessMask::SYNCHRONIZE,
            ),
            file_attributes: 0,
            share_access: ShareAccess(
                ShareAccess::FILE_SHARE_READ
                    | ShareAccess::FILE_SHARE_WRITE
                    | ShareAccess::FILE_SHARE_DELETE,
            ),
            create_disposition: CreateDisposition::FileOpen,
            create_options: FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
            name: wire_name,
            create_contexts: vec![],
        };
        let frame = conn
            .execute(Command::Create, &create_req, Some(self.tree.tree_id))
            .await
            .map_err(|err| map_smb_error(&err, None))?;
        if frame.header.status != NtStatus::SUCCESS {
            return Err(map_nt_status(
                frame.header.status,
                format!("{} during Create", frame.header.status),
                None,
            ));
        }
        let created = CreateResponse::unpack(&mut ReadCursor::new(&frame.body)).map_err(|err| {
            StorageError::Transient(format!("invalid SMB2 CREATE response: {err}"))
        })?;
        let file_id = created.file_id;
        let attrs = FileAttributes(created.file_attributes);
        if attrs.is_reparse_point() || attrs.is_directory() {
            close_smb_handle(&conn, self.tree.tree_id, file_id).await;
            return Err(StorageError::PermissionDenied(format!(
                "refusing to read non-regular or reparse-point probe path '{path}'"
            )));
        }

        let size = created.end_of_file;
        if size > max_bytes {
            close_smb_handle(&conn, self.tree.tree_id, file_id).await;
            return Err(StorageError::Permanent(format!(
                "probe file '{path}' exceeds the {max_bytes}-byte budget (size {size})"
            )));
        }

        let mut out = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
        let mut pos = 0u64;
        let mut read_err = None;
        let read_limit = max_bytes.saturating_add(1);
        while pos < read_limit {
            let remaining = read_limit.saturating_sub(pos);
            let chunk_len =
                u32::try_from(remaining.min(STREAM_CHUNK_SIZE as u64)).unwrap_or(u32::MAX);
            if chunk_len == 0 {
                break;
            }
            let read_req = ReadRequest {
                padding: SMB2_READ_PADDING,
                flags: 0,
                length: chunk_len,
                offset: pos,
                file_id,
                minimum_count: 0,
                channel: 0,
                remaining_bytes: 0,
                read_channel_info: vec![],
            };
            let resp_frame = match conn
                .execute(Command::Read, &read_req, Some(self.tree.tree_id))
                .await
            {
                Ok(frame) => frame,
                Err(err) => {
                    read_err = Some(map_smb_error(&err, None));
                    break;
                }
            };
            if resp_frame.header.status == NtStatus::END_OF_FILE {
                break;
            }
            if resp_frame.header.status != NtStatus::SUCCESS {
                read_err = Some(map_nt_status(
                    resp_frame.header.status,
                    format!("{} during Read", resp_frame.header.status),
                    None,
                ));
                break;
            }
            let resp = match ReadResponse::unpack(&mut ReadCursor::new(&resp_frame.body)) {
                Ok(resp) => resp,
                Err(err) => {
                    read_err = Some(StorageError::Transient(format!(
                        "invalid SMB2 READ response: {err}"
                    )));
                    break;
                }
            };
            if resp.data.is_empty() {
                break;
            }
            pos = pos.saturating_add(resp.data.len() as u64);
            if pos > max_bytes {
                read_err = Some(StorageError::Permanent(format!(
                    "probe file '{path}' exceeds the {max_bytes}-byte budget"
                )));
                break;
            }
            out.extend_from_slice(&resp.data);
        }
        close_smb_handle(&conn, self.tree.tree_id, file_id).await;
        if let Some(err) = read_err {
            return Err(err);
        }
        Ok(out)
    }

    async fn write_direct(&self, path: &str, data: &[u8]) -> Result<(), StorageError> {
        let conn = self.clone_connection();
        let wire_name = path.trim_matches('/').replace('/', "\\");
        let create_req = CreateRequest {
            requested_oplock_level: OplockLevel::None,
            impersonation_level: ImpersonationLevel::Impersonation,
            desired_access: FileAccessMask::new(
                FileAccessMask::FILE_WRITE_DATA
                    | FileAccessMask::FILE_WRITE_ATTRIBUTES
                    | FileAccessMask::SYNCHRONIZE,
            ),
            file_attributes: FileAttributes::NORMAL,
            share_access: ShareAccess(0),
            // Exclusive creation without following reparse points (`FILE_CREATE` +
            // `FILE_OPEN_REPARSE_POINT`, MS-SMB2 §2.2.13).
            create_disposition: CreateDisposition::FileCreate,
            create_options: FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
            name: wire_name,
            create_contexts: vec![],
        };
        let frame = conn
            .execute(Command::Create, &create_req, Some(self.tree.tree_id))
            .await
            .map_err(|err| map_smb_error(&err, None))?;
        if frame.header.status == NtStatus::OBJECT_NAME_COLLISION {
            return Err(StorageError::PreconditionFailed {
                path: RelPath::new(path.rsplit('/').next().unwrap_or(path))
                    .unwrap_or_else(|_| RelPath::new("probe").expect("static RelPath")),
                reason: format!("probe file '{path}' already exists (exclusive create)"),
            });
        }
        if frame.header.status != NtStatus::SUCCESS {
            return Err(map_nt_status(
                frame.header.status,
                format!("{} during Create", frame.header.status),
                None,
            ));
        }
        let created = CreateResponse::unpack(&mut ReadCursor::new(&frame.body)).map_err(|err| {
            StorageError::Transient(format!("invalid SMB2 CREATE response: {err}"))
        })?;
        let file_id = created.file_id;
        let attrs = FileAttributes(created.file_attributes);
        if attrs.is_reparse_point() || attrs.is_directory() {
            close_smb_handle(&conn, self.tree.tree_id, file_id).await;
            return Err(StorageError::PermissionDenied(format!(
                "refusing to write through reparse-point or directory probe path '{path}'"
            )));
        }

        let max_write = conn
            .params()
            .map_or(STREAM_CHUNK_SIZE, |p| p.max_write_size as usize)
            .max(1);
        let mut offset = 0u64;
        let mut write_err = None;
        for chunk in data.chunks(max_write) {
            let req = WriteRequest {
                data_offset: SMB2_WRITE_DATA_OFFSET,
                offset,
                file_id,
                channel: 0,
                remaining_bytes: 0,
                write_channel_info_offset: 0,
                write_channel_info_length: 0,
                flags: 0,
                data: chunk.to_vec(),
            };
            match conn
                .execute(Command::Write, &req, Some(self.tree.tree_id))
                .await
            {
                Ok(resp) if resp.header.status == NtStatus::SUCCESS => {
                    offset = offset.saturating_add(chunk.len() as u64);
                }
                Ok(resp) => {
                    write_err = Some(map_nt_status(
                        resp.header.status,
                        format!("{} during Write", resp.header.status),
                        None,
                    ));
                    break;
                }
                Err(err) => {
                    write_err = Some(map_smb_error(&err, None));
                    break;
                }
            }
        }
        close_smb_handle(&conn, self.tree.tree_id, file_id).await;
        if let Some(err) = write_err {
            // Best-effort cleanup of the partial probe file we exclusively created.
            let mut cleanup_conn = self.clone_connection();
            let _ = self.tree.delete_file(&mut cleanup_conn, path).await;
            return Err(err);
        }
        Ok(())
    }

    async fn write_temp_exclusive(
        &self,
        temp_path: &str,
        total_size: u64,
        mtime_ms: i64,
        mut stream: BoxAsyncRead,
        streaming_alg: Option<HashAlgorithm>,
        logical_path: &RelPath,
    ) -> Result<(u64, Option<ContentHash>), StorageError> {
        let conn = self.clone_connection();
        let write_chunk_size = negotiated_chunk_size(conn.params().map(|p| p.max_write_size));
        let write_chunk_size_u32 = u32::try_from(write_chunk_size).unwrap_or(u32::MAX);
        // `smb2::FileWriter` defaults to `UPLOAD_CHUNK_SIZE` (`512 KiB`); raise it explicitly to
        // our negotiated bounded chunk size (clamped internally by `smb2` to `max_write_size`).
        let mut writer = open_file_writer_exclusive(Arc::clone(&self.tree), conn, temp_path)
            .await
            // Creation failed (e.g. `OBJECT_NAME_COLLISION`): NEVER delete the pre-existing file.
            .map_err(|err| map_open_temp_error(&err, logical_path, temp_path))?
            .with_chunk_size(write_chunk_size_u32);

        let mut hasher = streaming_alg.map(ContentHasher::new);

        // From here on, WE own `temp_path` and MUST remove it best-effort on any failure.
        let result: Result<(u64, Option<ContentHash>), StorageError> = async {
            let mut sink = FileWriterSink {
                writer: &mut writer,
                logical_path,
            };
            let bytes_written = match write_stream_chunked(
                &mut stream,
                total_size,
                write_chunk_size,
                hasher.as_mut(),
                logical_path,
                &mut sink,
            )
            .await
            {
                Ok(n) => n,
                Err(err) => {
                    let _ = writer.abort().await;
                    return Err(err);
                }
            };

            // Set sticky LastWriteTime on the writer handle before finish() so close does not restamp.
            let ft = mtime_ms_to_filetime(mtime_ms);
            if ft.0 != 0 {
                let times = FileTimes::new().set_modified(ft);
                if let Err(err) = writer.set_times(times).await {
                    let _ = writer.abort().await;
                    return Err(map_smb_error(&err, Some(logical_path)));
                }
            }

            writer
                .finish()
                .await
                .map_err(|err| map_smb_error(&err, Some(logical_path)))?;

            Ok((bytes_written, hasher.map(ContentHasher::finalize)))
        }
        .await;

        if result.is_err() {
            let mut cleanup_conn = self.clone_connection();
            let _ = self.tree.delete_file(&mut cleanup_conn, temp_path).await;
        }
        result
    }

    async fn create_dir(&self, path: &str) -> Result<(), StorageError> {
        let mut conn = self.clone_connection();
        self.tree
            .create_directory(&mut conn, path)
            .await
            .map_err(|err| map_smb_error(&err, None))
    }

    async fn rename(
        &self,
        from: &str,
        to: &str,
        replace_if_exists: bool,
        logical_path: Option<&RelPath>,
    ) -> Result<(), StorageError> {
        let mut conn = self.clone_connection();
        let opts = RenameOptions::new().replace_if_exists(replace_if_exists);
        self.tree
            .rename_with(&mut conn, from, to, opts)
            .await
            .map_err(|err| map_smb_error(&err, logical_path))
    }

    async fn delete_file(
        &self,
        path: &str,
        logical_path: Option<&RelPath>,
    ) -> Result<(), StorageError> {
        let mut conn = self.clone_connection();
        self.tree
            .delete_file(&mut conn, path)
            .await
            .map_err(|err| map_smb_error(&err, logical_path))
    }

    async fn delete_dir(
        &self,
        path: &str,
        logical_path: Option<&RelPath>,
    ) -> Result<(), StorageError> {
        let mut conn = self.clone_connection();
        self.tree
            .delete_directory(&mut conn, path)
            .await
            .map_err(|err| map_smb_error(&err, logical_path))
    }

    async fn compute_file_hash(
        &self,
        path: &str,
        alg: HashAlgorithm,
        logical_path: &RelPath,
    ) -> Result<ContentHash, StorageError> {
        let conn = self.clone_connection();
        let read_chunk_size = negotiated_chunk_size(conn.params().map(|p| p.max_read_size));
        let reader = open_file_reader(Arc::clone(&self.tree), conn, path)
            .await
            .map_err(|err| map_smb_error(&err, Some(logical_path)))?;
        let size = reader.size();
        let mut hasher = ContentHasher::new(alg);
        let mut pos = 0u64;
        let mut hash_err = None;
        while pos < size {
            let to_read = (size - pos).min(read_chunk_size as u64);
            match reader.read_at(pos, to_read).await {
                Ok(chunk) if chunk.is_empty() => break,
                Ok(chunk) => {
                    hasher.update(&chunk);
                    pos = pos.saturating_add(chunk.len() as u64);
                }
                Err(err) => {
                    hash_err = Some(map_smb_error(&err, Some(logical_path)));
                    break;
                }
            }
        }
        let _ = reader.close().await;
        if let Some(err) = hash_err {
            return Err(err);
        }
        Ok(hasher.finalize())
    }
}

/// Best-effort close of a raw SMB2 file handle.
async fn close_smb_handle(conn: &Connection, tree_id: smb2::types::TreeId, file_id: FileId) {
    let req = CloseRequest { flags: 0, file_id };
    let _ = conn.execute(Command::Close, &req, Some(tree_id)).await;
}

/// [`AsyncRead`] adapter backed by a bounded channel pumped from an `smb2::FileReader`.
struct SmbStreamReader {
    rx: mpsc::Receiver<Result<Vec<u8>, StorageError>>,
    buf: Vec<u8>,
    pos: usize,
    done: bool,
}

impl AsyncRead for SmbStreamReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.pos < this.buf.len() {
                let available = this.buf.len() - this.pos;
                let n = available.min(buf.remaining());
                buf.put_slice(&this.buf[this.pos..this.pos + n]);
                this.pos += n;
                return Poll::Ready(Ok(()));
            }
            if this.done {
                return Poll::Ready(Ok(()));
            }
            match this.rx.poll_recv(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    this.buf = chunk;
                    this.pos = 0;
                }
                Poll::Ready(Some(Err(err))) => {
                    this.done = true;
                    this.buf.clear();
                    this.pos = 0;
                    return Poll::Ready(Err(io::Error::other(err.to_string())));
                }
                Poll::Ready(None) => {
                    this.done = true;
                    this.buf.clear();
                    this.pos = 0;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// Returns `true` when `err` represents a missing file/path/object on the share.
pub(crate) fn is_not_found_error(err: &SmbError) -> bool {
    matches!(
        err,
        SmbError::Protocol { status, .. }
            if *status == NtStatus::OBJECT_NAME_NOT_FOUND
                || *status == NtStatus::OBJECT_PATH_NOT_FOUND
                || *status == NtStatus::NO_SUCH_FILE
                || *status == NtStatus::NOT_FOUND
    )
}

fn map_open_temp_error(err: &SmbError, path: &RelPath, temp_path: &str) -> StorageError {
    if matches!(
        err,
        SmbError::Protocol { status, .. } if *status == NtStatus::OBJECT_NAME_COLLISION
    ) {
        StorageError::PreconditionFailed {
            path: path.clone(),
            reason: format!("temp file '{temp_path}' already exists (exclusive create)"),
        }
    } else {
        map_smb_error(err, Some(path))
    }
}

/// Maps an `smb2` connection failure to a canonical [`StorageError`] (§8.3.5).
pub(crate) fn map_smb_connect_error(err: &SmbError, addr: &str) -> StorageError {
    match err {
        SmbError::Auth { message } => StorageError::PermissionDenied(format!(
            "SMB authentication failed for '{addr}': {message}"
        )),
        SmbError::GuestSessionRefused { .. } => StorageError::PermissionDenied(format!(
            "SMB server '{addr}' offered a guest/anonymous session instead of authenticating (check credentials)"
        )),
        SmbError::SignatureInvalid { .. } => StorageError::PermissionDenied(format!(
            "SMB server '{addr}' returned an invalid or missing message signature"
        )),
        SmbError::Protocol { status, .. } => map_nt_status(*status, err.to_string(), None),
        SmbError::ConnectFailed { .. }
        | SmbError::Io(_)
        | SmbError::Timeout
        | SmbError::Disconnected
        | SmbError::SendFailed { .. }
        | SmbError::SendTimeout { .. }
        | SmbError::ServerUnresponsive { .. } => {
            StorageError::RootUnavailable(format!("SMB server '{addr}' is unreachable: {err}"))
        }
        _ => map_smb_error(err, None),
    }
}

/// Maps an `smb2::Error` to the canonical [`StorageError`] matrix (§8.3.5).
pub(crate) fn map_smb_error(err: &SmbError, path: Option<&RelPath>) -> StorageError {
    match err {
        SmbError::Protocol { status, command } => {
            map_nt_status(*status, format!("{status} during {command:?}"), path)
        }
        SmbError::Auth { message } => {
            StorageError::PermissionDenied(format!("SMB authentication failed: {message}"))
        }
        SmbError::GuestSessionRefused { .. } => StorageError::PermissionDenied(
            "SMB server offered a guest/anonymous session instead of authenticating".to_owned(),
        ),
        SmbError::SignatureInvalid {
            command, reason, ..
        } => StorageError::PermissionDenied(format!(
            "SMB {command} response failed signature verification ({reason})"
        )),
        SmbError::ConnectFailed { host, .. } => {
            StorageError::RootUnavailable(format!("SMB host '{host}' is unreachable"))
        }
        SmbError::Timeout
        | SmbError::Disconnected
        | SmbError::ReconnectFailed { .. }
        | SmbError::HandleInvalidated { .. }
        | SmbError::DurableHandleLost { .. }
        | SmbError::SessionExpired
        | SmbError::SendFailed { .. }
        | SmbError::SendTimeout { .. }
        | SmbError::ServerUnresponsive { .. }
        | SmbError::CreditStarvation { .. }
        | SmbError::Cancelled
        | SmbError::Io(_) => StorageError::Transient(err.to_string()),
        _ => StorageError::Permanent(err.to_string()),
    }
}

/// Maps an SMB2/3 `NTSTATUS` code to [`StorageError`] per `docs/specs/remote.md` §8.3.5.
pub(crate) fn map_nt_status(
    status: NtStatus,
    detail: String,
    path: Option<&RelPath>,
) -> StorageError {
    match status {
        // Access / Auth failures -> PermissionDenied
        NtStatus::ACCESS_DENIED
        | NtStatus::LOGON_FAILURE
        | NtStatus::ACCOUNT_RESTRICTION
        | NtStatus::INVALID_LOGON_HOURS
        | NtStatus::INVALID_WORKSTATION
        | NtStatus::PASSWORD_EXPIRED
        | NtStatus::ACCOUNT_DISABLED
        | NtStatus::ACCOUNT_EXPIRED
        | NtStatus::PASSWORD_MUST_CHANGE
        | NtStatus::ACCOUNT_LOCKED_OUT => {
            classify_remote_failure(RemoteFailureKind::AuthDenied, detail, path.cloned(), None)
        }
        // Sharing violation / lock conflict -> TargetLocked
        NtStatus::SHARING_VIOLATION | NtStatus::FILE_LOCK_CONFLICT | NtStatus::DELETE_PENDING => {
            match path.cloned() {
                Some(p) => {
                    classify_remote_failure(RemoteFailureKind::TargetLocked, detail, Some(p), None)
                }
                None => StorageError::Transient(format!("SMB target locked: {detail}")),
            }
        }
        // Missing share / unreachable network path -> RootUnavailable
        NtStatus::BAD_NETWORK_NAME
        | NtStatus::BAD_NETWORK_PATH
        | NtStatus::NETWORK_NAME_DELETED
        | NtStatus::NO_SUCH_DEVICE => {
            classify_remote_failure(RemoteFailureKind::RootUnavailable, detail, None, None)
        }
        // Precondition / collision / non-empty dir -> PreconditionFailed
        NtStatus::OBJECT_NAME_COLLISION | NtStatus::DIRECTORY_NOT_EMPTY => match path.cloned() {
            Some(p) => {
                classify_remote_failure(RemoteFailureKind::Precondition, detail, Some(p), None)
            }
            None => StorageError::Permanent(detail),
        },
        // Server resource exhaustion -> Throttled
        NtStatus::INSUFFICIENT_RESOURCES
        | NtStatus::INSUFF_SERVER_RESOURCES
        | NtStatus::REQUEST_NOT_ACCEPTED => {
            classify_remote_failure(RemoteFailureKind::Throttled, detail, None, Some(5))
        }
        // Session/connection drop -> Transient
        NtStatus::NETWORK_SESSION_EXPIRED
        | NtStatus::USER_SESSION_DELETED
        | NtStatus::CANCELLED => {
            classify_remote_failure(RemoteFailureKind::Transient, detail, None, None)
        }
        // Unsupported operations -> Unsupported
        NtStatus::NOT_SUPPORTED | NtStatus::NOT_IMPLEMENTED | NtStatus::INVALID_DEVICE_REQUEST => {
            StorageError::Unsupported {
                endpoint: "smb".to_owned(),
                op: detail,
            }
        }
        // Everything else (invalid names, disk full, etc.) -> Permanent
        _ => classify_remote_failure(RemoteFailureKind::InvalidConfig, detail, None, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rel(s: &str) -> RelPath {
        RelPath::new(s).expect("valid RelPath")
    }

    #[test]
    fn nt_status_mapping_matches_spec_matrix() {
        let p = rel("docs/file.txt");

        assert!(matches!(
            map_nt_status(NtStatus::ACCESS_DENIED, "denied".into(), Some(&p)),
            StorageError::PermissionDenied(_)
        ));
        assert!(matches!(
            map_nt_status(NtStatus::LOGON_FAILURE, "bad logon".into(), None),
            StorageError::PermissionDenied(_)
        ));
        assert!(matches!(
            map_nt_status(NtStatus::SHARING_VIOLATION, "sharing".into(), Some(&p)),
            StorageError::TargetLocked(ref lp) if lp == &p
        ));
        assert!(matches!(
            map_nt_status(NtStatus::FILE_LOCK_CONFLICT, "locked".into(), Some(&p)),
            StorageError::TargetLocked(ref lp) if lp == &p
        ));
        assert!(matches!(
            map_nt_status(NtStatus::BAD_NETWORK_NAME, "no share".into(), None),
            StorageError::RootUnavailable(_)
        ));
        assert!(matches!(
            map_nt_status(NtStatus::BAD_NETWORK_PATH, "no path".into(), None),
            StorageError::RootUnavailable(_)
        ));
        assert!(matches!(
            map_nt_status(NtStatus::OBJECT_NAME_COLLISION, "exists".into(), Some(&p)),
            StorageError::PreconditionFailed { ref path, .. } if path == &p
        ));
        assert!(matches!(
            map_nt_status(NtStatus::DIRECTORY_NOT_EMPTY, "not empty".into(), Some(&p)),
            StorageError::PreconditionFailed { ref path, .. } if path == &p
        ));
        assert!(matches!(
            map_nt_status(NtStatus::INSUFF_SERVER_RESOURCES, "busy".into(), None),
            StorageError::Throttled { .. }
        ));
        assert!(matches!(
            map_nt_status(NtStatus::NOT_SUPPORTED, "nope".into(), None),
            StorageError::Unsupported { .. }
        ));
        assert!(matches!(
            map_nt_status(NtStatus::NETWORK_SESSION_EXPIRED, "expired".into(), None),
            StorageError::Transient(_)
        ));
        assert!(matches!(
            map_nt_status(NtStatus::OBJECT_NAME_INVALID, "bad name".into(), None),
            StorageError::Permanent(_)
        ));
    }

    #[test]
    fn transport_and_session_smb_errors_map_to_transient_and_root_unavailable() {
        use smb2::types::Command;
        use std::time::Duration;

        let transient_cases = [
            SmbError::SessionExpired,
            SmbError::SendFailed {
                command: Command::Write,
                source: io::Error::new(io::ErrorKind::ConnectionReset, "reset"),
            },
            SmbError::SendTimeout {
                command: Command::Read,
                bytes: 64,
                waited: Duration::from_secs(5),
            },
            SmbError::ServerUnresponsive {
                silent_for: Duration::from_secs(30),
            },
            SmbError::CreditStarvation {
                needed: 1,
                available: 0,
                waited: Duration::from_secs(5),
            },
            SmbError::Disconnected,
            SmbError::Cancelled,
        ];
        for err in &transient_cases {
            assert!(
                matches!(map_smb_error(err, None), StorageError::Transient(_)),
                "expected Transient for {err:?}"
            );
        }

        let connect_unreachable_cases = [
            SmbError::SendFailed {
                command: Command::Negotiate,
                source: io::Error::new(io::ErrorKind::BrokenPipe, "pipe"),
            },
            SmbError::SendTimeout {
                command: Command::Negotiate,
                bytes: 128,
                waited: Duration::from_secs(5),
            },
            SmbError::ServerUnresponsive {
                silent_for: Duration::from_secs(15),
            },
            SmbError::Disconnected,
        ];
        for err in &connect_unreachable_cases {
            assert!(
                matches!(
                    map_smb_connect_error(err, "nas.test:445"),
                    StorageError::RootUnavailable(_)
                ),
                "expected RootUnavailable for connect error {err:?}"
            );
        }
    }

    #[test]
    fn enforce_security_policy_rejects_smb2_unsigned_and_missing_keys() {
        use smb2::client::Cipher;

        // SMB2 / SMB2.1 rejected when require_encryption = true.
        for dialect in [Dialect::Smb2_0_2, Dialect::Smb2_1] {
            let err =
                evaluate_security_policy(dialect, false, true, None, true, true, true).unwrap_err();
            assert!(
                matches!(err, StorageError::PermissionDenied(ref msg) if msg.contains("SMB 3.x")),
                "expected SMB 3.x rejection for {dialect}, got {err:?}"
            );
        }

        // SMB3 without derived session keys rejected when require_encryption = true.
        let err = evaluate_security_policy(
            Dialect::Smb3_1_1,
            false,
            false,
            Some(Cipher::Aes128Gcm),
            true,
            true,
            true,
        )
        .unwrap_err();
        assert!(
            matches!(err, StorageError::PermissionDenied(ref msg) if msg.contains("encryption keys")),
            "expected missing encryption keys error, got {err:?}"
        );

        // SMB3 with keys and negotiated cipher activates encryption; missing cipher fails closed
        // instead of guessing AES-128-CCM and triggering an unnegotiated TRANSFORM_HEADER reset.
        assert_eq!(
            evaluate_security_policy(
                Dialect::Smb3_1_1,
                false,
                true,
                Some(Cipher::Aes128Gcm),
                true,
                true,
                true,
            )
            .unwrap(),
            SecurityPolicyAction::ActivateEncryption(Cipher::Aes128Gcm)
        );
        let no_cipher_err =
            evaluate_security_policy(Dialect::Smb3_0, false, true, None, true, true, true)
                .unwrap_err();
        assert!(
            matches!(no_cipher_err, StorageError::PermissionDenied(ref msg) if msg.contains("no encryption cipher")),
            "expected fail-closed PermissionDenied when no cipher negotiated, got {no_cipher_err:?}"
        );

        // Already-encrypted session passes regardless of dialect flag/signing flag.
        assert_eq!(
            evaluate_security_policy(Dialect::Smb3_1_1, true, false, None, false, true, true)
                .unwrap(),
            SecurityPolicyAction::Ok
        );
        assert_eq!(
            evaluate_security_policy(Dialect::Smb3_1_1, true, false, None, false, true, false)
                .unwrap(),
            SecurityPolicyAction::Ok
        );

        // Unsigned / guest session rejected when require_signing = true.
        let unsigned_err =
            evaluate_security_policy(Dialect::Smb3_1_1, false, false, None, false, true, false)
                .unwrap_err();
        assert!(
            matches!(unsigned_err, StorageError::PermissionDenied(ref msg) if msg.contains("unsigned")),
            "expected unsigned rejection, got {unsigned_err:?}"
        );

        // Signed session passes require_signing = true; unsigned passes require_signing = false.
        assert_eq!(
            evaluate_security_policy(Dialect::Smb2_1, false, false, None, true, true, false)
                .unwrap(),
            SecurityPolicyAction::Ok
        );
        assert_eq!(
            evaluate_security_policy(Dialect::Smb2_1, false, false, None, false, false, false)
                .unwrap(),
            SecurityPolicyAction::Ok
        );
    }

    struct RecordingSink {
        chunks: Vec<Vec<u8>>,
        fail_on_call: Option<usize>,
    }

    impl RecordingSink {
        fn new() -> Self {
            Self {
                chunks: Vec::new(),
                fail_on_call: None,
            }
        }

        fn flattened(&self) -> Vec<u8> {
            self.chunks.iter().flat_map(|c| c.iter().copied()).collect()
        }
    }

    impl ChunkSink for RecordingSink {
        fn write_chunk(
            &mut self,
            data: &[u8],
        ) -> impl std::future::Future<Output = Result<(), StorageError>> {
            let call_idx = self.chunks.len();
            if self.fail_on_call == Some(call_idx) {
                return std::future::ready(Err(StorageError::Transient(
                    "injected write failure".to_owned(),
                )));
            }
            self.chunks.push(data.to_vec());
            std::future::ready(Ok(()))
        }
    }

    struct FragmentedReader {
        data: Vec<u8>,
        pos: usize,
        pattern: Vec<usize>,
        step: usize,
        fail_after: Option<usize>,
    }

    impl FragmentedReader {
        fn new(data: Vec<u8>, pattern: Vec<usize>) -> Self {
            Self {
                data,
                pos: 0,
                pattern,
                step: 0,
                fail_after: None,
            }
        }
    }

    impl AsyncRead for FragmentedReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = &mut *self;
            if let Some(limit) = this.fail_after
                && this.pos >= limit
            {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "injected read failure",
                )));
            }
            if this.pos >= this.data.len() {
                return Poll::Ready(Ok(()));
            }
            let want = this.pattern[this.step % this.pattern.len()].max(1);
            this.step += 1;
            let take = want.min(buf.remaining()).min(this.data.len() - this.pos);
            buf.put_slice(&this.data[this.pos..this.pos + take]);
            this.pos += take;
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn negotiated_chunk_size_clamps_missing_tiny_mid_and_large_values() {
        // Missing negotiate params -> 64 KiB fallback.
        assert_eq!(negotiated_chunk_size(None), SMB_MIN_STREAM_CHUNK_SIZE);
        // Zero / tiny / below-minimum values -> clamped up to 64 KiB.
        assert_eq!(negotiated_chunk_size(Some(0)), SMB_MIN_STREAM_CHUNK_SIZE);
        assert_eq!(negotiated_chunk_size(Some(1)), SMB_MIN_STREAM_CHUNK_SIZE);
        assert_eq!(
            negotiated_chunk_size(Some(4 * 1024)),
            SMB_MIN_STREAM_CHUNK_SIZE
        );
        assert_eq!(
            negotiated_chunk_size(Some(32 * 1024)),
            SMB_MIN_STREAM_CHUNK_SIZE
        );
        // Exact minimum -> 64 KiB.
        assert_eq!(
            negotiated_chunk_size(Some(64 * 1024)),
            SMB_MIN_STREAM_CHUNK_SIZE
        );
        // Mid-range negotiated sizes pass through unchanged.
        assert_eq!(negotiated_chunk_size(Some(128 * 1024)), 128 * 1024);
        assert_eq!(negotiated_chunk_size(Some(256 * 1024)), 256 * 1024);
        assert_eq!(negotiated_chunk_size(Some(512 * 1024)), 512 * 1024);
        // Exact cap -> 1 MiB.
        assert_eq!(
            negotiated_chunk_size(Some(1024 * 1024)),
            SMB_MAX_STREAM_CHUNK_SIZE
        );
        // Larger than 1 MiB -> clamped down to 1 MiB.
        assert_eq!(
            negotiated_chunk_size(Some(4 * 1024 * 1024)),
            SMB_MAX_STREAM_CHUNK_SIZE
        );
        assert_eq!(
            negotiated_chunk_size(Some(8 * 1024 * 1024)),
            SMB_MAX_STREAM_CHUNK_SIZE
        );
        assert_eq!(
            negotiated_chunk_size(Some(u32::MAX)),
            SMB_MAX_STREAM_CHUNK_SIZE
        );
    }

    #[tokio::test]
    async fn write_stream_chunked_accumulates_short_reads_and_flushes_tail() {
        let payload: Vec<u8> = (0..1000)
            .map(|i| u8::try_from((i * 17 + 3) & 0xff).expect("masked"))
            .collect();
        let expected_hash = sumsync_storage::compute_bytes_hash(&payload, HashAlgorithm::Blake3);
        let mut stream: BoxAsyncRead = Box::pin(FragmentedReader::new(
            payload.clone(),
            vec![7, 13, 1, 59, 101],
        ));
        let mut hasher = ContentHasher::new(HashAlgorithm::Blake3);
        let mut sink = RecordingSink::new();

        let written = write_stream_chunked(
            &mut stream,
            payload.len() as u64,
            256,
            Some(&mut hasher),
            &rel("accum.bin"),
            &mut sink,
        )
        .await
        .expect("accumulated upload succeeds");

        assert_eq!(written, payload.len() as u64);
        assert_eq!(
            sink.chunks.iter().map(Vec::len).collect::<Vec<_>>(),
            vec![256, 256, 256, 232]
        );
        assert_eq!(sink.flattened(), payload);
        assert_eq!(hasher.finalize(), expected_hash);
    }

    #[tokio::test]
    async fn write_stream_chunked_handles_exact_multiple_and_empty_eof() {
        // Exact multiple of chunk_size (no trailing empty or tiny write).
        let exact = vec![0xABu8; 512];
        let mut stream: BoxAsyncRead =
            Box::pin(FragmentedReader::new(exact.clone(), vec![100, 33]));
        let mut sink = RecordingSink::new();
        let written = write_stream_chunked(
            &mut stream,
            exact.len() as u64,
            256,
            None,
            &rel("exact.bin"),
            &mut sink,
        )
        .await
        .expect("exact multiple upload succeeds");
        assert_eq!(written, 512);
        assert_eq!(
            sink.chunks.iter().map(Vec::len).collect::<Vec<_>>(),
            vec![256, 256]
        );

        // Empty file (0 bytes) produces zero write_chunk calls.
        let mut empty_stream: BoxAsyncRead = Box::pin(FragmentedReader::new(Vec::new(), vec![1]));
        let mut empty_sink = RecordingSink::new();
        let empty_written = write_stream_chunked(
            &mut empty_stream,
            0,
            SMB_MAX_STREAM_CHUNK_SIZE,
            None,
            &rel("empty.bin"),
            &mut empty_sink,
        )
        .await
        .expect("empty upload succeeds");
        assert_eq!(empty_written, 0);
        assert_eq!(empty_sink.chunks, Vec::<Vec<u8>>::new());
    }

    #[tokio::test]
    async fn write_stream_chunked_rejects_overshoot_and_short_eof_and_read_write_errors() {
        // 1. Tiny file overshoot is caught before issuing ANY write_chunk call.
        let mut over_small: BoxAsyncRead =
            Box::pin(FragmentedReader::new(vec![1u8; 15], vec![10, 5]));
        let mut sink_small = RecordingSink::new();
        let err = write_stream_chunked(
            &mut over_small,
            10,
            SMB_MAX_STREAM_CHUNK_SIZE,
            None,
            &rel("over-small.bin"),
            &mut sink_small,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, StorageError::VerificationMismatch { .. }));
        assert!(
            sink_small.chunks.is_empty(),
            "tiny overshoot must be rejected before issuing write_chunk"
        );

        // 2. Multi-chunk overshoot is caught immediately on the offending read.
        let mut over_multi: BoxAsyncRead =
            Box::pin(FragmentedReader::new(vec![2u8; 300], vec![128, 128, 44]));
        let mut sink_multi = RecordingSink::new();
        let err = write_stream_chunked(
            &mut over_multi,
            256,
            128,
            None,
            &rel("over-multi.bin"),
            &mut sink_multi,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, StorageError::VerificationMismatch { .. }));
        assert_eq!(
            sink_multi.chunks.iter().map(Vec::len).collect::<Vec<_>>(),
            vec![128, 128]
        );

        // 3. Premature EOF (bytes_written < total_size) fails closed with VerificationMismatch.
        let mut short_eof: BoxAsyncRead = Box::pin(FragmentedReader::new(vec![3u8; 100], vec![40]));
        let mut sink_short = RecordingSink::new();
        let err = write_stream_chunked(
            &mut short_eof,
            256,
            128,
            None,
            &rel("short.bin"),
            &mut sink_short,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, StorageError::VerificationMismatch { .. }));

        // 4. Mid-stream source read error propagates as Transient.
        let mut failing_reader = FragmentedReader::new(vec![4u8; 512], vec![64]);
        failing_reader.fail_after = Some(128);
        let mut failing_stream: BoxAsyncRead = Box::pin(failing_reader);
        let mut sink_read_err = RecordingSink::new();
        let err = write_stream_chunked(
            &mut failing_stream,
            512,
            256,
            None,
            &rel("read-err.bin"),
            &mut sink_read_err,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, StorageError::Transient(_)));

        // 5. Sink write error propagates directly.
        let mut ok_stream: BoxAsyncRead =
            Box::pin(FragmentedReader::new(vec![5u8; 512], vec![128]));
        let mut sink_write_err = RecordingSink::new();
        sink_write_err.fail_on_call = Some(1);
        let err = write_stream_chunked(
            &mut ok_stream,
            512,
            256,
            None,
            &rel("write-err.bin"),
            &mut sink_write_err,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, StorageError::Transient(_)));
        assert_eq!(sink_write_err.chunks.len(), 1);
    }

    #[test]
    fn smb_reader_memory_budget_stays_strictly_within_spec_limit() {
        const SPEC_WORKER_BUDGET_BYTES: usize = 10 * 1024 * 1024;
        // Channel + active consumer buffer + in-progress producer read_at buffer.
        const WORST_CASE_READ_BYTES: usize = (SMB_READER_CAPACITY + 2) * SMB_MAX_STREAM_CHUNK_SIZE;
        const {
            assert!(WORST_CASE_READ_BYTES <= 8 * 1024 * 1024);
            assert!(WORST_CASE_READ_BYTES <= SPEC_WORKER_BUDGET_BYTES);
        }
        assert_eq!(WORST_CASE_READ_BYTES, 6 * 1024 * 1024);
    }
}
