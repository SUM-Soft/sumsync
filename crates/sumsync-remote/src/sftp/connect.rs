//! Pure-Rust SSH/SFTP connection establishment, authentication, and the bounded, reconnecting
//! session pool for [`crate::sftp::SftpEndpoint`] (`docs/specs/remote.md` §8.4.1).
//!
//! Builds on `russh 0.67` (pure-Rust SSH transport with the `ring` backend — zero
//! `aws-lc-sys`/`libssh2-sys`/OpenSSL) and `russh-sftp 4.0` (`RawSftpSession` over the SFTP
//! subsystem channel). Each pooled session owns one authenticated `russh` `Handle` plus one
//! `RawSftpSession`; the pool is bounded by `max_concurrency` and transparently reconnects when
//! an idle session has dropped or a request fails at the transport level.

use std::collections::HashMap;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::AgentClient;
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate, load_secret_key};
use russh_sftp::client::RawSftpSession;
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::{Packet, StatusCode};
use secrecy::ExposeSecret;
use sumsync_storage::{SecretStore, StorageError};
use tokio::sync::Semaphore;

use super::known_hosts::KnownHostsVerifier;

/// `posix-rename@openssh.com` SFTP v3 extension name (§8.4.1 atomicity probe).
pub(crate) const POSIX_RENAME_EXTENSION: &str = "posix-rename@openssh.com";

/// SSH/SFTP authentication method selected by a remote profile (§8.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SftpAuthMethod {
    /// OpenSSH/PEM private key file (Ed25519 / ECDSA / RSA); an encrypted key's optional
    /// passphrase is fetched from the `SecretStore`.
    #[default]
    KeyFile,
    /// Local SSH agent (`SSH_AUTH_SOCK` on Unix; OpenSSH named pipe / Pageant on Windows).
    SshAgent,
    /// Password fetched from the `SecretStore`.
    Password,
}

/// Non-secret + secret-resolving connection spec shared by every pooled session.
#[derive(Clone)]
pub(crate) struct SessionSpec {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth_method: SftpAuthMethod,
    pub private_key_path: Option<PathBuf>,
    pub known_hosts: KnownHostsVerifier,
    pub secret_store: Arc<dyn SecretStore>,
    pub password_secret_key: String,
    pub passphrase_secret_key: String,
    pub connect_timeout: Duration,
    pub sftp_config: russh_sftp::client::Config,
}

/// Error type for the `russh` client handler. Carries the [`StorageError`] produced by strict
/// `known_hosts` verification so `client::connect` surfaces it verbatim.
#[derive(Debug)]
pub(crate) enum HandlerError {
    /// A `known_hosts` verification failure (unknown host, MITM mismatch, unreadable file).
    Storage(StorageError),
    /// A lower-level `russh` protocol/transport error.
    Russh(russh::Error),
}

impl From<russh::Error> for HandlerError {
    fn from(err: russh::Error) -> Self {
        Self::Russh(err)
    }
}

/// Client handler performing strict `known_hosts` host-key verification during the SSH handshake.
#[derive(Debug, Clone)]
pub(crate) struct SftpClientHandler {
    verifier: KnownHostsVerifier,
    host: String,
    port: u16,
}

impl russh::client::Handler for SftpClientHandler {
    type Error = HandlerError;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // Run the (small but blocking) `known_hosts` file I/O on the blocking pool so the SSH
        // session event loop is never stalled by host-key verification.
        let verifier = self.verifier.clone();
        let host = self.host.clone();
        let port = self.port;
        let key = server_public_key.public_key();
        tokio::task::spawn_blocking(move || {
            verifier
                .verify(&host, port, &key)
                .map_err(HandlerError::Storage)?;
            Ok(true)
        })
        .await
        .map_err(|join_err| {
            HandlerError::Russh(russh::Error::IO(io::Error::other(format!(
                "host key verification task failed: {join_err}"
            ))))
        })?
    }
}

// ============================================================================
// Connection establishment & authentication
// ============================================================================

/// Default SSH keepalive probe interval for detecting dead peers promptly.
const SSH_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
/// Maximum missed SSH keepalive replies before dropping the session.
const SSH_KEEPALIVE_MAX: usize = 3;
/// Default SSH session inactivity timeout (closes wedged half-open sessions).
const SSH_INACTIVITY_TIMEOUT: Duration = Duration::from_secs(60);

/// Computes the `russh` client configuration scaled so `inactivity_timeout` and `keepalive_max`
/// never abort session establishment or slow SFTP RPCs prematurely when `connect_timeout` or
/// `request_timeout_secs` exceeds the 60 s defaults (e.g. `--connect-timeout 61..=600` for
/// sleeping NAS devices or `--request-timeout 61..=3600` for huge `readdir` listings).
pub(crate) fn build_ssh_client_config(
    connect_timeout: Duration,
    request_timeout_secs: u64,
) -> russh::client::Config {
    let mut config = russh::client::Config::default();
    config.keepalive_interval = Some(SSH_KEEPALIVE_INTERVAL);
    let effective_timeout = connect_timeout.max(Duration::from_secs(request_timeout_secs));
    let needed_keepalives = usize::try_from(
        effective_timeout
            .as_secs()
            .div_ceil(SSH_KEEPALIVE_INTERVAL.as_secs()),
    )
    .unwrap_or(usize::MAX);
    config.keepalive_max = SSH_KEEPALIVE_MAX.max(needed_keepalives);
    config.inactivity_timeout =
        Some(SSH_INACTIVITY_TIMEOUT.max(effective_timeout.saturating_add(Duration::from_secs(1))));
    config
}

/// Computes the temporary `russh-sftp` request timeout used during `sftp.init()` so slow
/// `sftp-server` startup (e.g. NAS disk spin-up with `--connect-timeout > 30`) is bounded by
/// `connect_timeout` rather than cut short by `request_timeout_secs`.
pub(crate) fn sftp_init_timeout_secs(request_timeout_secs: u64, connect_timeout: Duration) -> u64 {
    request_timeout_secs.max(connect_timeout.as_secs().saturating_add(1))
}

/// Establishes one authenticated SFTP session: TCP + SSH handshake with strict host-key
/// verification, profile authentication (including SSH agent RPCs), SFTP subsystem channel, and
/// `SSH_FXP_VERSION` exchange (which advertises the server's v3 extensions such as
/// `posix-rename@openssh.com`).
///
/// The ENTIRE sequence is bounded by `spec.connect_timeout`, and `russh` keepalive / inactivity
/// timeouts plus the temporary `sftp.init()` timeout scale with `spec.connect_timeout` so stalled
/// handshakes, auth/agent RPCs, or dead peers can never hang while longer user-configured connect
/// timeouts (`61..=600s`) are never cut short prematurely.
pub(crate) async fn connect_session(spec: &SessionSpec) -> Result<PooledSession, StorageError> {
    let handler = SftpClientHandler {
        verifier: spec.known_hosts.clone(),
        host: spec.host.clone(),
        port: spec.port,
    };
    let config = Arc::new(build_ssh_client_config(
        spec.connect_timeout,
        spec.sftp_config.request_timeout_secs,
    ));

    let establish = async {
        let mut handle = russh::client::connect(config, (spec.host.as_str(), spec.port), handler)
            .await
            .map_err(map_handler_error)?;

        authenticate(&mut handle, spec).await?;

        let channel = handle
            .channel_open_session()
            .await
            .map_err(map_russh_error)?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(map_russh_error)?;
        let stream = channel.into_stream();
        let mut init_sftp_config = spec.sftp_config.clone();
        init_sftp_config.request_timeout_secs =
            sftp_init_timeout_secs(spec.sftp_config.request_timeout_secs, spec.connect_timeout);
        let sftp = RawSftpSession::new_with_config(stream, init_sftp_config);
        let version = sftp.init().await.map_err(|err| map_sftp_error(&err))?;
        sftp.set_timeout(spec.sftp_config.request_timeout_secs);

        Ok(PooledSession {
            handle,
            sftp,
            extensions: version.extensions,
        })
    };

    tokio::time::timeout(spec.connect_timeout, establish)
        .await
        .map_err(|_| {
            StorageError::Transient(format!(
                "SFTP session establishment to {}:{} timed out after {:?}",
                spec.host, spec.port, spec.connect_timeout
            ))
        })?
}

/// Runs the profile's authentication method against an authenticated-channel `Handle`.
async fn authenticate(
    handle: &mut russh::client::Handle<SftpClientHandler>,
    spec: &SessionSpec,
) -> Result<(), StorageError> {
    match spec.auth_method {
        SftpAuthMethod::KeyFile => authenticate_key_file(handle, spec).await,
        SftpAuthMethod::SshAgent => authenticate_agent(handle, spec).await,
        SftpAuthMethod::Password => authenticate_password(handle, spec).await,
    }
}

async fn authenticate_key_file(
    handle: &mut russh::client::Handle<SftpClientHandler>,
    spec: &SessionSpec,
) -> Result<(), StorageError> {
    let key_path = spec.private_key_path.as_ref().ok_or_else(|| {
        StorageError::PermissionDenied(
            "SFTP key_file authentication requires a private_key_path in the remote profile"
                .to_owned(),
        )
    })?;

    // Load the key WITHOUT a passphrase first: an unencrypted key never touches the `SecretStore`
    // (headless-safe for `key_file` auth, `docs/specs/remote.md` §8.2.3). Only an encrypted key
    // fetches its optional stored passphrase (never logged or echoed).
    let key = match load_secret_key(key_path, None) {
        Ok(key) => key,
        Err(russh::keys::Error::KeyIsEncrypted) => {
            let passphrase = spec
                .secret_store
                .get_secret(&spec.passphrase_secret_key)
                .await
                .map_err(|err| {
                    StorageError::PermissionDenied(format!(
                        "SFTP private key '{}' is encrypted; failed to read its passphrase \
                         from the secret store: {err}",
                        key_path.display()
                    ))
                })?
                .ok_or_else(|| {
                    StorageError::PermissionDenied(format!(
                        "SFTP private key '{}' is encrypted but no passphrase is stored under \
                         'sumsync:remote:sftp:key_passphrase:v1:<profile>'; store it with \
                         `sumsync remote add sftp --key <path>` or use an unencrypted key",
                        key_path.display()
                    ))
                })?;
            load_secret_key(key_path, Some(passphrase.expose_secret()))
                .map_err(|err| map_key_load_error(err, key_path, true))?
        }
        Err(err) => return Err(map_key_load_error(err, key_path, false)),
    };

    let candidates = if key.algorithm().is_rsa() {
        rsa_hash_candidates(handle).await
    } else {
        vec![None]
    };

    let key_arc = Arc::new(key);
    let mut last_failure = None;
    for hash_alg in candidates {
        let wrapped = PrivateKeyWithHashAlg::new(Arc::clone(&key_arc), hash_alg);
        match handle
            .authenticate_publickey(spec.username.clone(), wrapped)
            .await
        {
            Ok(result) if result.success() => return Ok(()),
            Ok(_) => {
                last_failure = Some(StorageError::PermissionDenied(format!(
                    "SFTP public key authentication for user '{}' with key '{}' was rejected by {}:{}",
                    spec.username,
                    key_path.display(),
                    spec.host,
                    spec.port
                )));
            }
            Err(err) => return Err(map_russh_error(err)),
        }
    }
    Err(last_failure.unwrap_or_else(|| {
        StorageError::PermissionDenied("SFTP public key authentication failed".to_owned())
    }))
}

async fn authenticate_password(
    handle: &mut russh::client::Handle<SftpClientHandler>,
    spec: &SessionSpec,
) -> Result<(), StorageError> {
    let password = spec
        .secret_store
        .get_secret(&spec.password_secret_key)
        .await
        .map_err(|err| {
            StorageError::PermissionDenied(format!(
                "failed to read the SFTP password from the secret store: {err}"
            ))
        })?
        .ok_or_else(|| {
            StorageError::PermissionDenied(format!(
                "SFTP password secret '{}' is missing; re-create the profile with \
                 `sumsync remote add sftp --name <profile> --password-stdin`",
                spec.password_secret_key
            ))
        })?;

    let result = handle
        .authenticate_password(spec.username.clone(), password.expose_secret())
        .await
        .map_err(map_russh_error)?;
    if result.success() {
        Ok(())
    } else {
        Err(StorageError::PermissionDenied(format!(
            "SFTP password authentication for user '{}' was rejected by {}:{}",
            spec.username, spec.host, spec.port
        )))
    }
}

#[cfg(unix)]
async fn authenticate_agent(
    handle: &mut russh::client::Handle<SftpClientHandler>,
    spec: &SessionSpec,
) -> Result<(), StorageError> {
    let agent = AgentClient::connect_env().await.map_err(|err| {
        StorageError::PermissionDenied(format!(
            "failed to connect to the local SSH agent ($SSH_AUTH_SOCK): {err}"
        ))
    })?;
    authenticate_with_agent(handle, spec, agent).await
}

#[cfg(windows)]
async fn authenticate_agent(
    handle: &mut russh::client::Handle<SftpClientHandler>,
    spec: &SessionSpec,
) -> Result<(), StorageError> {
    // Prefer the Windows built-in OpenSSH agent named pipe, then fall back to Pageant.
    const OPENSSH_AGENT_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";
    match AgentClient::connect_named_pipe(OPENSSH_AGENT_PIPE).await {
        Ok(agent) => authenticate_with_agent(handle, spec, agent).await,
        Err(pipe_err) => {
            let agent = AgentClient::connect_pageant()
                .await
                .map_err(|pageant_err| {
                    StorageError::PermissionDenied(format!(
                        "failed to connect to a local SSH agent (named pipe: {pipe_err}; Pageant: \
                     {pageant_err}); start the OpenSSH Authentication Agent service or Pageant"
                    ))
                })?;
            authenticate_with_agent(handle, spec, agent).await
        }
    }
}

#[cfg(not(any(unix, windows)))]
async fn authenticate_agent(
    _handle: &mut russh::client::Handle<SftpClientHandler>,
    _spec: &SessionSpec,
) -> Result<(), StorageError> {
    Err(StorageError::Unsupported {
        endpoint: "sftp".to_owned(),
        op: "ssh_agent authentication".to_owned(),
    })
}

/// Tries every identity held by the agent until one authenticates successfully.
async fn authenticate_with_agent<S>(
    handle: &mut russh::client::Handle<SftpClientHandler>,
    spec: &SessionSpec,
    mut agent: AgentClient<S>,
) -> Result<(), StorageError>
where
    S: russh::keys::agent::client::AgentStream + Unpin + Send + 'static,
{
    let identities = agent.request_identities().await.map_err(|err| {
        StorageError::PermissionDenied(format!("SSH agent identity request failed: {err}"))
    })?;
    if identities.is_empty() {
        return Err(StorageError::PermissionDenied(
            "the local SSH agent holds no identities; add a key with `ssh-add`".to_owned(),
        ));
    }

    let mut last_failure = None;
    for identity in identities {
        let is_rsa = match &identity {
            AgentIdentity::PublicKey { key, .. } => key.algorithm().is_rsa(),
            AgentIdentity::Certificate { certificate, .. } => certificate.algorithm().is_rsa(),
        };
        let candidates = if is_rsa {
            rsa_hash_candidates(handle).await
        } else {
            vec![None]
        };
        for hash_alg in candidates {
            let auth_result = match &identity {
                AgentIdentity::PublicKey { key, .. } => {
                    handle
                        .authenticate_publickey_with(
                            spec.username.clone(),
                            key.clone(),
                            hash_alg,
                            &mut agent,
                        )
                        .await
                }
                AgentIdentity::Certificate { certificate, .. } => {
                    handle
                        .authenticate_certificate_with(
                            spec.username.clone(),
                            certificate.clone(),
                            hash_alg,
                            &mut agent,
                        )
                        .await
                }
            };
            match auth_result {
                Ok(result) if result.success() => return Ok(()),
                Ok(_) => {
                    last_failure = Some(StorageError::PermissionDenied(format!(
                        "SFTP agent authentication for user '{}' was rejected by {}:{}",
                        spec.username, spec.host, spec.port
                    )));
                }
                Err(err) => {
                    last_failure = Some(StorageError::PermissionDenied(format!(
                        "SSH agent signing failed during SFTP authentication: {err}"
                    )));
                }
            }
        }
    }
    Err(last_failure.unwrap_or_else(|| {
        StorageError::PermissionDenied("SFTP agent authentication failed".to_owned())
    }))
}

/// Computes the RSA signature-hash candidates to try, preferring the server-indicated `rsa-sha2-*`
/// algorithm and falling back to legacy `ssh-rsa` (SHA-1) only when the server announces it.
async fn rsa_hash_candidates(
    handle: &russh::client::Handle<SftpClientHandler>,
) -> Vec<Option<HashAlg>> {
    match handle.best_supported_rsa_hash().await {
        Ok(Some(Some(alg))) => vec![Some(alg)],
        // Server supports `server-sig-algs` but only legacy `ssh-rsa` (SHA-1).
        Ok(Some(None)) => vec![None],
        // No `server-sig-algs` info: try modern `rsa-sha2-*` first, then legacy `ssh-rsa`.
        Ok(None) | Err(_) => vec![Some(HashAlg::Sha256), Some(HashAlg::Sha512), None],
    }
}

fn map_key_load_error(
    err: russh::keys::Error,
    key_path: &Path,
    had_passphrase: bool,
) -> StorageError {
    match err {
        russh::keys::Error::KeyIsEncrypted => StorageError::PermissionDenied(format!(
            "SFTP private key '{}' is encrypted but no usable passphrase is stored; add the key \
             passphrase to the secret store (key 'sumsync:remote:sftp:key_passphrase:v1:<profile>'){} \
             or use an unencrypted key",
            key_path.display(),
            if had_passphrase {
                " (the stored passphrase was rejected)"
            } else {
                ""
            }
        )),
        russh::keys::Error::IO(io_err) if io_err.kind() == ErrorKind::NotFound => {
            StorageError::PermissionDenied(format!(
                "SFTP private key file '{}' does not exist",
                key_path.display()
            ))
        }
        russh::keys::Error::IO(io_err) if io_err.kind() == ErrorKind::PermissionDenied => {
            StorageError::PermissionDenied(format!(
                "SFTP private key file '{}' is not readable: {io_err}",
                key_path.display()
            ))
        }
        other => StorageError::PermissionDenied(format!(
            "failed to load SFTP private key '{}': {other}",
            key_path.display()
        )),
    }
}

// ============================================================================
// Canonical error mapping (§8.3.5)
// ============================================================================

fn map_handler_error(err: HandlerError) -> StorageError {
    match err {
        HandlerError::Storage(storage) => storage,
        HandlerError::Russh(russh_err) => map_russh_error(russh_err),
    }
}

/// Maps a `russh` transport/handshake error to the canonical [`StorageError`] matrix (§8.3.5):
/// host unreachable / DNS failure -> `RootUnavailable`; auth failure / host-key rejection ->
/// `PermissionDenied`; TCP reset / timeout / SSH disconnect -> `Transient`.
pub(crate) fn map_russh_error(err: russh::Error) -> StorageError {
    match err {
        russh::Error::IO(io_err) => map_connect_io_error(&io_err),
        russh::Error::ConnectionTimeout
        | russh::Error::KeepaliveTimeout
        | russh::Error::InactivityTimeout => {
            StorageError::Transient(format!("SSH connection timed out: {err}"))
        }
        russh::Error::Disconnect | russh::Error::HUP => {
            StorageError::Transient(format!("SSH session disconnected: {err}"))
        }
        russh::Error::UnknownKey => StorageError::PermissionDenied(
            "SSH server host key was rejected during verification".to_owned(),
        ),
        russh::Error::WrongServerSig => StorageError::PermissionDenied(
            "SSH server signature verification failed (possible man-in-the-middle)".to_owned(),
        ),
        russh::Error::UnsupportedAuthMethod | russh::Error::NoAuthMethod => {
            StorageError::PermissionDenied(format!("SSH authentication rejected: {err}"))
        }
        russh::Error::ChannelOpenFailure(reason) => StorageError::RootUnavailable(format!(
            "SSH channel could not be opened (the SFTP subsystem may be unavailable): {reason:?}"
        )),
        russh::Error::Keys(keys_err) => map_keys_error(keys_err),
        other => StorageError::Transient(format!("SSH error: {other}")),
    }
}

/// Maps a TCP-connect `io::Error` during SSH establishment. DNS failures and refused/unreachable
/// hosts are `RootUnavailable`; resets/timeouts are `Transient`.
fn map_connect_io_error(err: &io::Error) -> StorageError {
    match err.kind() {
        ErrorKind::TimedOut
        | ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::BrokenPipe
        | ErrorKind::WriteZero => StorageError::Transient(format!("SSH connection error: {err}")),
        ErrorKind::PermissionDenied => {
            StorageError::PermissionDenied(format!("SSH connection denied: {err}"))
        }
        // Refused/unreachable hosts (ConnectionRefused, HostUnreachable, AddrNotAvailable,
        // NotFound, AddrInUse) and DNS resolution failures mean the root is unreachable.
        _ => StorageError::RootUnavailable(format!("host unreachable: {err}")),
    }
}

fn map_keys_error(err: russh::keys::Error) -> StorageError {
    match err {
        russh::keys::Error::KeyIsEncrypted => StorageError::PermissionDenied(
            "SSH private key is encrypted; a passphrase is required".to_owned(),
        ),
        other => StorageError::PermissionDenied(format!("SSH key error: {other}")),
    }
}

/// Maps a `russh-sftp` client error to the canonical [`StorageError`] matrix (§8.3.5).
pub(crate) fn map_sftp_error(err: &SftpError) -> StorageError {
    match err {
        SftpError::Status(status) => match status.status_code {
            StatusCode::Ok => StorageError::Transient("unexpected SFTP Ok status".to_owned()),
            StatusCode::Eof => StorageError::Permanent("unexpected SFTP end-of-file".to_owned()),
            StatusCode::NoSuchFile => StorageError::Permanent(format!(
                "no such file or directory on the SFTP server: {}",
                status.error_message
            )),
            StatusCode::PermissionDenied => StorageError::PermissionDenied(format!(
                "SFTP permission denied: {}",
                status.error_message
            )),
            StatusCode::Failure => {
                StorageError::Transient(format!("SFTP server failure: {}", status.error_message))
            }
            StatusCode::BadMessage => StorageError::Permanent(format!(
                "SFTP bad message from server: {}",
                status.error_message
            )),
            StatusCode::NoConnection | StatusCode::ConnectionLost => {
                StorageError::Transient("SFTP connection lost".to_owned())
            }
            StatusCode::OpUnsupported => StorageError::Permanent(format!(
                "SFTP operation unsupported by server: {}",
                status.error_message
            )),
        },
        SftpError::IO(message) => StorageError::Transient(format!("SFTP I/O error: {message}")),
        SftpError::Timeout => StorageError::Transient("SFTP request timed out".to_owned()),
        SftpError::Limited(message) => {
            StorageError::Permanent(format!("SFTP limit exceeded: {message}"))
        }
        SftpError::UnexpectedPacket => {
            StorageError::Transient("unexpected SFTP packet (session desynchronized)".to_owned())
        }
        SftpError::UnexpectedBehavior(message) => {
            StorageError::Transient(format!("unexpected SFTP server behavior: {message}"))
        }
    }
}

/// Returns `true` when a `russh-sftp` error indicates the underlying SSH channel/session is dead
/// (transport-level), meaning the pooled session must be discarded rather than reused. Clean
/// protocol-level statuses (`NoSuchFile`, `PermissionDenied`, `Failure`, `BadMessage`,
/// `OpUnsupported`) and client-side `Limited` errors leave the session healthy.
pub(crate) fn sftp_error_is_transport(err: &SftpError) -> bool {
    match err {
        SftpError::Status(status) => matches!(
            status.status_code,
            StatusCode::NoConnection | StatusCode::ConnectionLost
        ),
        SftpError::IO(_)
        | SftpError::Timeout
        | SftpError::UnexpectedPacket
        | SftpError::UnexpectedBehavior(_) => true,
        SftpError::Limited(_) => false,
    }
}

// ============================================================================
// Pooled session + bounded reconnecting pool
// ============================================================================

/// One authenticated SFTP session: a `russh` `Handle` (SSH transport) plus a `RawSftpSession`
/// (SFTP protocol) and the server-advertised v3 extensions captured at `SSH_FXP_VERSION`.
pub(crate) struct PooledSession {
    handle: russh::client::Handle<SftpClientHandler>,
    sftp: RawSftpSession,
    extensions: HashMap<String, String>,
}

impl PooledSession {
    fn sftp(&self) -> &RawSftpSession {
        &self.sftp
    }

    fn extensions(&self) -> &HashMap<String, String> {
        &self.extensions
    }

    /// Best-effort graceful shutdown: closes the SFTP channel stream and disconnects SSH so the
    /// background session task does not leak.
    async fn close(self) {
        let _ = self.sftp.close_session();
        let _ = self
            .handle
            .disconnect(
                russh::Disconnect::ByApplication,
                "SumSync SFTP session closed",
                "en",
            )
            .await;
    }
}

/// State shared by the pool and every outstanding [`SessionGuard`].
struct PoolShared {
    spec: Arc<SessionSpec>,
    max_sessions: usize,
    semaphore: Arc<Semaphore>,
    /// Warm idle sessions awaiting reuse. A `std::sync::Mutex` is sufficient (and required, since
    /// [`SessionGuard`]'s `Drop` must return sessions without an async context): locking is only
    /// ever held for an instantaneous `pop`/`push`.
    idle: std::sync::Mutex<Vec<PooledSession>>,
}

/// Bounded pool of SFTP sessions matching `max_concurrency`, with transparent reconnect on idle
/// drop or transport-level failure (§8.4.1).
#[derive(Clone)]
pub(crate) struct SftpPool {
    shared: Arc<PoolShared>,
}

impl SftpPool {
    pub fn new(spec: Arc<SessionSpec>, max_sessions: usize) -> Self {
        let max_sessions = max_sessions.max(1);
        Self {
            shared: Arc::new(PoolShared {
                spec,
                max_sessions,
                semaphore: Arc::new(Semaphore::new(max_sessions)),
                idle: std::sync::Mutex::new(Vec::new()),
            }),
        }
    }

    /// Acquires a session lease (blocking up to `max_concurrency` concurrent leases). Reuses a
    /// healthy idle session when available, otherwise establishes (or reconnects) a new one.
    pub async fn acquire(&self) -> Result<SessionGuard, StorageError> {
        let permit = self
            .shared
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| StorageError::Transient("SFTP session pool closed".to_owned()))?;

        let idle_session = {
            let mut idle = lock_idle(&self.shared.idle);
            idle.pop()
        };

        let session = match idle_session {
            Some(session) => {
                // Transparent reconnect: validate the idle session with a cheap, side-effect-free
                // request; if it has dropped, close it and establish a fresh session.
                if session.sftp().realpath(".").await.is_ok() {
                    session
                } else {
                    session.close().await;
                    self.connect_new().await?
                }
            }
            None => self.connect_new().await?,
        };

        Ok(SessionGuard {
            shared: Arc::clone(&self.shared),
            permit: Some(permit),
            session: Some(session),
            broken: false,
        })
    }

    async fn connect_new(&self) -> Result<PooledSession, StorageError> {
        connect_session(&self.shared.spec).await
    }
}

fn lock_idle(
    idle: &std::sync::Mutex<Vec<PooledSession>>,
) -> std::sync::MutexGuard<'_, Vec<PooledSession>> {
    idle.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// RAII lease on one pooled [`PooledSession`]. Returning the session to the idle queue (or closing
/// it when broken / the pool is full) happens in [`Drop`], so every code path — including early
/// error returns — releases the lease exactly once.
pub(crate) struct SessionGuard {
    shared: Arc<PoolShared>,
    /// Held purely for its `Drop` (releases the pool semaphore credit when the lease ends); the
    /// value itself is never read, hence the targeted allow.
    #[allow(dead_code)]
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
    session: Option<PooledSession>,
    broken: bool,
}

/// RAII guard that marks a [`SessionGuard`]'s `broken` flag `true` if dropped before being
/// explicitly disarmed (e.g., on task abort, `tokio::select!` cancellation, or early exit after a
/// transport failure).
pub(crate) struct PoisonOnDrop<'a> {
    broken: &'a mut bool,
    armed: bool,
}

impl<'a> PoisonOnDrop<'a> {
    pub(crate) fn new(broken: &'a mut bool) -> Self {
        Self {
            broken,
            armed: true,
        }
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PoisonOnDrop<'_> {
    fn drop(&mut self) {
        if self.armed {
            *self.broken = true;
        }
    }
}

impl SessionGuard {
    /// Returns the server-advertised SFTP v3 extensions negotiated for this session.
    pub fn extensions(&self) -> &HashMap<String, String> {
        self.session
            .as_ref()
            .expect("SessionGuard session is active until Drop")
            .extensions()
    }

    /// Returns `true` when a prior request encountered a transport-level failure, meaning the
    /// underlying session is dead and callers should skip best-effort `close`/`remove` RPCs to
    /// avoid waiting on another request timeout.
    pub fn is_broken(&self) -> bool {
        self.broken
    }

    /// Borrows the underlying [`RawSftpSession`] and this guard's `broken` flag as disjoint
    /// references so pipelined read/write helpers can multiplex requests while poisoning the
    /// session on transport errors or future cancellation via [`PoisonOnDrop`].
    pub(crate) fn sftp_raw_parts(&mut self) -> (&RawSftpSession, &mut bool) {
        let sftp = self
            .session
            .as_ref()
            .expect("SessionGuard session is active until Drop")
            .sftp();
        (sftp, &mut self.broken)
    }

    /// Runs one SFTP request on the leased session, automatically marking the session broken and
    /// mapping the error when the failure is transport-level (§8.3.5).
    ///
    /// The closure must return a boxed future borrowing the session reference (the higher-ranked
    /// bound ties the future's lifetime to the `&RawSftpSession` argument), e.g.
    /// `guard.call(|s| Box::pin(s.remove(path))).await`.
    pub async fn call<T, F>(&mut self, f: F) -> Result<T, StorageError>
    where
        F: for<'a> FnOnce(&'a RawSftpSession) -> SftpCallFuture<'a, T>,
    {
        self.call_raw(f).await.map_err(|err| map_sftp_error(&err))
    }

    /// Like [`Self::call`], but returns the raw `russh-sftp` error (marking the session broken on
    /// transport-level failures) so callers can inspect protocol statuses such as `Eof`.
    ///
    /// If the returned future is dropped while pending (e.g., task abort or `tokio::select!`
    /// cancellation), the session is conservatively marked broken so [`SessionGuard::drop`]
    /// closes it instead of returning a session with an orphaned in-flight request to the pool.
    pub async fn call_raw<T, F>(&mut self, f: F) -> Result<T, SftpError>
    where
        F: for<'a> FnOnce(&'a RawSftpSession) -> SftpCallFuture<'a, T>,
    {
        let sftp = self
            .session
            .as_ref()
            .expect("SessionGuard session is active until Drop")
            .sftp();
        let mut poison = PoisonOnDrop::new(&mut self.broken);
        let result = f(sftp).await;
        match result {
            Ok(value) => {
                poison.disarm();
                Ok(value)
            }
            Err(err) => {
                if !sftp_error_is_transport(&err) {
                    poison.disarm();
                }
                Err(err)
            }
        }
    }

    /// Renames `oldpath` -> `newpath`, selecting the mechanism from `replace` (§8.4.1).
    ///
    /// OpenSSH's `posix-rename@openssh.com` extension is a bare `rename(2)`: it carries ONLY
    /// `oldpath` + `newpath` (no flags) and ALWAYS atomically overwrites an existing destination,
    /// so it is used for authorized overwrites (`replace == true`). The no-clobber path
    /// (`replace == false`, i.e. `expected_target.exists == false`) instead uses the standard
    /// SFTP v3 `RENAME`, which OpenSSH refuses (`SSH_FX_FAILURE`) when the destination exists.
    pub async fn posix_rename(
        &mut self,
        oldpath: &str,
        newpath: &str,
        replace: bool,
    ) -> Result<(), StorageError> {
        if !replace {
            // No-clobber: standard RENAME fails when the destination already exists.
            let old = oldpath.to_owned();
            let new = newpath.to_owned();
            self.call(move |s| Box::pin(s.rename(old, new))).await?;
            return Ok(());
        }
        // Atomic overwrite via posix-rename@openssh.com (oldpath + newpath only, no flags).
        let data = encode_posix_rename(oldpath, newpath);
        let packet = self
            .call(move |sftp| Box::pin(sftp.extended(POSIX_RENAME_EXTENSION, data)))
            .await?;
        match packet {
            // OpenSSH answers posix-rename with SSH_FXP_STATUS (Ok), NOT an ExtendedReply.
            Packet::Status(status) if status.status_code == StatusCode::Ok => Ok(()),
            Packet::Status(status) => {
                // Server rejected the rename (e.g. source vanished): map to the canonical error.
                // The session stays healthy (protocol-level reply).
                Err(map_sftp_error(&SftpError::Status(status)))
            }
            Packet::ExtendedReply(_) => Ok(()),
            other => Err(StorageError::Transient(format!(
                "unexpected packet in posix-rename reply: {other:?}"
            ))),
        }
    }
}

/// Boxed future returned by [`SessionGuard::call`] / [`SessionGuard::call_raw`] closures; the
/// `'a` lifetime ties the future to the borrowed [`RawSftpSession`] (required because a named
/// `Fut` type parameter cannot express borrowing the higher-ranked session reference).
pub(crate) type SftpCallFuture<'a, T> =
    Pin<Box<dyn std::future::Future<Output = Result<T, SftpError>> + Send + 'a>>;

/// Encodes a `posix-rename@openssh.com` `SSH_FXP_EXTENDED` request body: `string oldpath`,
/// `string newpath` (SSH wire format: big-endian length-prefixed strings). OpenSSH's posix-rename
/// carries NO flags — it is always an atomic `rename(2)` that overwrites an existing destination.
fn encode_posix_rename(oldpath: &str, newpath: &str) -> Vec<u8> {
    let mut data = Vec::with_capacity(oldpath.len() + newpath.len() + 8);
    push_ssh_string(&mut data, oldpath.as_bytes());
    push_ssh_string(&mut data, newpath.as_bytes());
    data
}

fn push_ssh_string(data: &mut Vec<u8>, bytes: &[u8]) {
    // SSH wire strings carry a `uint32` length; SFTP paths are far below this bound, so the
    // conversion is infallible in practice (fail loudly rather than silently truncate).
    let len = u32::try_from(bytes.len()).expect("SFTP path length exceeds u32::MAX");
    data.extend_from_slice(&len.to_be_bytes());
    data.extend_from_slice(bytes);
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let Some(session) = self.session.take() else {
            return;
        };

        if !self.broken {
            let mut idle = lock_idle(&self.shared.idle);
            if idle.len() < self.shared.max_sessions {
                idle.push(session);
                return;
            }
        }

        // Broken session or a full idle queue: close it off the async Drop path (best effort).
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move { session.close().await });
        }
        // If no runtime is active (process shutting down), the session is simply dropped; the OS
        // reclaims the socket and the remote server reaps the session.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KnownHostsPolicy;
    use crate::mock::TestSftpServer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn map_sftp_error_and_transport_classification() {
        assert!(matches!(
            map_sftp_error(&SftpError::Timeout),
            StorageError::Transient(_)
        ));
        assert!(sftp_error_is_transport(&SftpError::Timeout));
        assert!(sftp_error_is_transport(&SftpError::IO("reset".to_owned())));
        assert!(sftp_error_is_transport(&SftpError::UnexpectedPacket));
        assert!(sftp_error_is_transport(&SftpError::UnexpectedBehavior(
            "bad".to_owned()
        )));
        assert!(!sftp_error_is_transport(&SftpError::Limited(
            "too big".to_owned()
        )));
        assert!(matches!(
            map_sftp_error(&SftpError::Limited("too big".to_owned())),
            StorageError::Permanent(_)
        ));
        for code in [StatusCode::NoConnection, StatusCode::ConnectionLost] {
            let err = SftpError::Status(russh_sftp::protocol::Status {
                id: 1,
                status_code: code,
                error_message: "lost".to_owned(),
                language_tag: "en-US".to_owned(),
            });
            assert!(matches!(map_sftp_error(&err), StorageError::Transient(_)));
            assert!(sftp_error_is_transport(&err));
        }
    }

    #[tokio::test]
    async fn ssh_agent_empty_identities_fails_closed() {
        let root = std::env::temp_dir().join(format!(
            "sumsync_agent_empty_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let server = TestSftpServer::start(root.clone(), true)
            .await
            .expect("start mock SFTP server");

        let client_cfg = Arc::new(russh::client::Config::default());
        let kh_path = root.join("known_hosts");
        std::fs::write(
            &kh_path,
            format!(
                "[127.0.0.1]:{} {}\n",
                server.port(),
                server.host_key_public_openssh().trim()
            ),
        )
        .expect("write known_hosts");
        let verifier = KnownHostsVerifier::new(kh_path, KnownHostsPolicy::Strict);
        let mut handle = russh::client::connect(
            client_cfg,
            ("127.0.0.1", server.port()),
            SftpClientHandler {
                verifier,
                host: "127.0.0.1".to_owned(),
                port: server.port(),
            },
        )
        .await
        .expect("connect SSH");

        // Minimal in-process SSH agent responder returning SSH_AGENT_IDENTITIES_ANSWER (type 12)
        // with count = 0.
        let (client_stream, mut server_stream) = tokio::io::duplex(256);
        let agent_task = tokio::spawn(async move {
            let mut len_buf = [0u8; 4];
            if server_stream.read_exact(&mut len_buf).await.is_ok() {
                let len = u32::from_be_bytes(len_buf) as usize;
                let mut req = vec![0u8; len];
                let _ = server_stream.read_exact(&mut req).await;
                // Response: length=5, msg_type=12 (SSH_AGENT_IDENTITIES_ANSWER), nkeys=0
                let resp: [u8; 9] = [0, 0, 0, 5, 12, 0, 0, 0, 0];
                let _ = server_stream.write_all(&resp).await;
                let _ = server_stream.flush().await;
            }
        });

        let spec = SessionSpec {
            host: "127.0.0.1".to_owned(),
            port: server.port(),
            username: "testuser".to_owned(),
            auth_method: SftpAuthMethod::SshAgent,
            private_key_path: None,
            known_hosts: KnownHostsVerifier::new(
                root.join("known_hosts"),
                KnownHostsPolicy::Strict,
            ),
            secret_store: Arc::new(sumsync_storage::MemorySecretStore::new()),
            password_secret_key: "unused".to_owned(),
            passphrase_secret_key: "unused".to_owned(),
            connect_timeout: Duration::from_secs(5),
            sftp_config: russh_sftp::client::Config::default(),
        };
        let agent = AgentClient::connect(client_stream);
        let err = authenticate_with_agent(&mut handle, &spec, agent)
            .await
            .unwrap_err();
        assert!(
            matches!(err, StorageError::PermissionDenied(ref msg) if msg.contains("no identities")),
            "expected PermissionDenied for empty SSH agent, got {err:?}"
        );

        let _ = agent_task.await;
        server.shutdown();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn ssh_agent_unreachable_and_broken_transport_fail_closed() {
        let root = std::env::temp_dir().join(format!(
            "sumsync_agent_unreach_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let server = TestSftpServer::start(root.clone(), true)
            .await
            .expect("start mock SFTP server");

        let client_cfg = Arc::new(russh::client::Config::default());
        let kh_path = root.join("known_hosts");
        std::fs::write(
            &kh_path,
            format!(
                "[127.0.0.1]:{} {}\n",
                server.port(),
                server.host_key_public_openssh().trim()
            ),
        )
        .expect("write known_hosts");
        let verifier = KnownHostsVerifier::new(kh_path.clone(), KnownHostsPolicy::Strict);
        let mut handle = russh::client::connect(
            client_cfg,
            ("127.0.0.1", server.port()),
            SftpClientHandler {
                verifier,
                host: "127.0.0.1".to_owned(),
                port: server.port(),
            },
        )
        .await
        .expect("connect SSH");

        let spec = SessionSpec {
            host: "127.0.0.1".to_owned(),
            port: server.port(),
            username: "testuser".to_owned(),
            auth_method: SftpAuthMethod::SshAgent,
            private_key_path: None,
            known_hosts: KnownHostsVerifier::new(kh_path, KnownHostsPolicy::Strict),
            secret_store: Arc::new(sumsync_storage::MemorySecretStore::new()),
            password_secret_key: "unused".to_owned(),
            passphrase_secret_key: "unused".to_owned(),
            connect_timeout: Duration::from_secs(5),
            sftp_config: russh_sftp::client::Config::default(),
        };

        // 1. Closed / broken SSH agent stream fails closed with PermissionDenied.
        let (client_stream, server_stream) = tokio::io::duplex(64);
        drop(server_stream);
        let agent = AgentClient::connect(client_stream);
        let err = authenticate_with_agent(&mut handle, &spec, agent)
            .await
            .unwrap_err();
        assert!(
            matches!(err, StorageError::PermissionDenied(ref msg) if msg.contains("identity request failed")),
            "expected PermissionDenied for broken SSH agent transport, got {err:?}"
        );

        // 2. Unreachable agent socket via authenticate_agent fails closed on Unix/Windows
        //    (when no live SSH agent is bound on this host).
        #[cfg(unix)]
        {
            let missing_sock = root.join("nonexistent-agent.sock");
            // SAFETY: single test-scoped env var check on a nonexistent path isn't needed if we
            // test `AgentClient::connect_uds` directly, avoiding mutating process env in parallel tests.
            let uds_err = AgentClient::connect_uds(&missing_sock).await;
            assert!(uds_err.is_err(), "nonexistent agent socket must fail");
        }
        #[cfg(windows)]
        {
            let missing_pipe =
                format!(r"\\.\pipe\sumsync-nonexistent-agent-{}", std::process::id());
            let pipe_err = AgentClient::connect_named_pipe(&missing_pipe).await;
            assert!(pipe_err.is_err(), "nonexistent agent named pipe must fail");
        }

        server.shutdown();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ssh_client_config_and_init_timeout_scale_with_connect_and_request_timeouts() {
        // Default 30s connect + 30s request keeps the baseline keepalive_max=3 and
        // inactivity_timeout=60s.
        let cfg_30 = build_ssh_client_config(Duration::from_secs(30), 30);
        assert_eq!(cfg_30.keepalive_interval, Some(SSH_KEEPALIVE_INTERVAL));
        assert_eq!(cfg_30.keepalive_max, 3);
        assert_eq!(cfg_30.inactivity_timeout, Some(Duration::from_secs(60)));

        // 60s scales keepalive_max=4 (disconnect at 75s) and inactivity_timeout=61s so neither
        // races the 60s outer connect_timeout.
        let cfg_60 = build_ssh_client_config(Duration::from_secs(60), 30);
        assert_eq!(cfg_60.keepalive_max, 4);
        assert_eq!(cfg_60.inactivity_timeout, Some(Duration::from_secs(61)));

        // 61s..=600s scale keepalive_max and inactivity_timeout above connect_timeout.
        let cfg_61 = build_ssh_client_config(Duration::from_secs(61), 30);
        assert_eq!(cfg_61.keepalive_max, 5);
        assert_eq!(cfg_61.inactivity_timeout, Some(Duration::from_secs(62)));

        let cfg_120 = build_ssh_client_config(Duration::from_secs(120), 30);
        assert_eq!(cfg_120.keepalive_max, 8);
        assert_eq!(cfg_120.inactivity_timeout, Some(Duration::from_secs(121)));

        let cfg_600 = build_ssh_client_config(Duration::from_secs(600), 30);
        assert_eq!(cfg_600.keepalive_max, 40);
        assert_eq!(cfg_600.inactivity_timeout, Some(Duration::from_secs(601)));

        // Long request_timeout (> connect_timeout & > 60s) also scales keepalive_max and
        // inactivity_timeout so slow SFTP RPCs (e.g. huge readdir) are never killed by russh.
        let cfg_req_180 = build_ssh_client_config(Duration::from_secs(30), 180);
        assert_eq!(cfg_req_180.keepalive_max, 12);
        assert_eq!(
            cfg_req_180.inactivity_timeout,
            Some(Duration::from_secs(181))
        );

        let cfg_req_3600 = build_ssh_client_config(Duration::from_secs(30), 3_600);
        assert_eq!(cfg_req_3600.keepalive_max, 240);
        assert_eq!(
            cfg_req_3600.inactivity_timeout,
            Some(Duration::from_secs(3_601))
        );

        // sftp.init() temporary timeout stays >= request_timeout_secs and >= connect_timeout + 1s.
        assert_eq!(sftp_init_timeout_secs(30, Duration::from_secs(10)), 30);
        assert_eq!(sftp_init_timeout_secs(30, Duration::from_secs(30)), 31);
        assert_eq!(sftp_init_timeout_secs(30, Duration::from_secs(90)), 91);
        assert_eq!(sftp_init_timeout_secs(30, Duration::from_secs(600)), 601);
        assert_eq!(sftp_init_timeout_secs(180, Duration::from_secs(30)), 180);
    }

    #[tokio::test]
    async fn connect_session_sftp_init_honors_connect_timeout_above_request_timeout_and_restores_it()
     {
        use secrecy::SecretString;
        use sumsync_storage::{MemorySecretStore, SecretStore};

        let root = std::env::temp_dir().join(format!(
            "sumsync_sftp_init_timeout_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let server = TestSftpServer::start(root.clone(), true)
            .await
            .expect("start mock SFTP server");
        // Delay SSH_FXP_INIT longer than `request_timeout_secs = 1` but shorter than
        // `connect_timeout = 5s`.
        server.set_init_delay(Duration::from_millis(1_500));

        let kh_path = root.join("known_hosts");
        std::fs::write(
            &kh_path,
            format!(
                "[127.0.0.1]:{} {}\n",
                server.port(),
                server.host_key_public_openssh().trim()
            ),
        )
        .expect("write known_hosts");

        let store = Arc::new(MemorySecretStore::new());
        store
            .set_secret(
                "sumsync:remote:sftp:password:v1:init-slow",
                SecretString::from("pw".to_owned()),
            )
            .await
            .expect("store password");

        let spec = SessionSpec {
            host: "127.0.0.1".to_owned(),
            port: server.port(),
            username: "testuser".to_owned(),
            auth_method: SftpAuthMethod::Password,
            private_key_path: None,
            known_hosts: KnownHostsVerifier::new(kh_path, KnownHostsPolicy::Strict),
            secret_store: store,
            password_secret_key: "sumsync:remote:sftp:password:v1:init-slow".to_owned(),
            passphrase_secret_key: "unused".to_owned(),
            connect_timeout: Duration::from_secs(5),
            sftp_config: russh_sftp::client::Config {
                request_timeout_secs: 1,
                ..russh_sftp::client::Config::default()
            },
        };

        // 1. Session establishment MUST succeed despite init_delay (1.5s) > request_timeout_secs (1s).
        let session = connect_session(&spec)
            .await
            .expect("sftp.init() must honor connect_timeout > request_timeout_secs");

        // 2. Post-init request timeout MUST be restored to `request_timeout_secs` (1s), NOT left
        //    at `connect_timeout + 1s` (6s).
        server.set_opendir_delay("", Duration::from_secs(4));
        let started = std::time::Instant::now();
        let err = session
            .sftp
            .opendir(".")
            .await
            .expect_err("restored 1s request_timeout_secs must time out stalled opendir");
        let elapsed = started.elapsed();
        assert!(
            matches!(err, SftpError::Timeout),
            "expected SftpError::Timeout after restoring request_timeout_secs, got {err:?}"
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "post-init request timeout was not restored to 1s (took {elapsed:?})"
        );

        server.shutdown();
        let _ = std::fs::remove_dir_all(&root);
    }
}
