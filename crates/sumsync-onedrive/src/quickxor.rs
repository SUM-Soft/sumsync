//! Pure-Rust 160-bit `QuickXorHash` provider checksum (**Invariant I9**).
//!
//! # Security Notice — Non-Cryptographic Provider Checksum
//! `QuickXorHash` is classified as [`sumsync_model::HashStrength::ProviderChecksum`].
//! It is a fast, **non-cryptographic** checksum defined by Microsoft OneDrive and
//! SharePoint (`file.hashes.quickXorHash`). It is **not** collision-resistant and
//! **must never** be presented or relied upon as a cryptographic integrity proof.

use sumsync_model::{ContentHash, HashAlgorithm};
use sumsync_storage::QuickXorHasher;

/// Official Microsoft OneDrive `QuickXorHash` base64 digest for an empty (0-byte) file.
pub const EMPTY_QUICK_XOR_HASH: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAA=";

/// Streaming pure-Rust implementation of Microsoft's 160-bit `QuickXorHash`.
///
/// Matches Microsoft Graph's `file.hashes.quickXorHash` standard Base64 format (28 ASCII
/// characters ending with `=`). Delegates directly to [`QuickXorHasher`] so local and
/// OneDrive endpoints always share a single canonical implementation.
///
/// # Non-Cryptographic Warning
/// This checksum is **non-cryptographic** (`HashStrength::ProviderChecksum`) and must
/// never be treated as a cryptographic integrity proof.
#[derive(Debug, Clone, Default)]
pub struct QuickXorHash {
    inner: QuickXorHasher,
}

impl QuickXorHash {
    /// Creates a new streaming `QuickXorHash` instance.
    pub fn new() -> Self {
        Self {
            inner: QuickXorHasher::new(),
        }
    }

    /// Feeds a slice of bytes into the streaming checksum state.
    pub fn update(&mut self, bytes: &[u8]) {
        self.inner.update(bytes);
    }

    /// Finalizes and returns the raw 20-byte (160-bit) digest.
    pub fn finalize_bytes(self) -> [u8; 20] {
        self.inner.finalize_bytes()
    }

    /// Finalizes and encodes the digest as standard RFC 4648 Base64 (28 chars ending in `=`),
    /// matching Microsoft Graph's `file.hashes.quickXorHash`.
    pub fn finalize_base64(self) -> String {
        self.inner.finalize_base64()
    }

    /// Finalizes and returns a typed [`ContentHash`] with [`HashAlgorithm::QuickXor`].
    pub fn finalize(self) -> ContentHash {
        ContentHash {
            alg: HashAlgorithm::QuickXor,
            value: self.finalize_base64(),
        }
    }

    /// Computes the typed [`ContentHash`] for a single byte slice.
    pub fn digest(bytes: &[u8]) -> ContentHash {
        let mut hasher = Self::new();
        hasher.update(bytes);
        hasher.finalize()
    }

    /// Computes the standard Base64 `QuickXorHash` string for a single byte slice.
    pub fn digest_base64(bytes: &[u8]) -> String {
        let mut hasher = Self::new();
        hasher.update(bytes);
        hasher.finalize_base64()
    }
}
