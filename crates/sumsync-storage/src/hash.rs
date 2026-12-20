//! Pure-Rust content hashers supporting [`HashAlgorithm::Blake3`], [`HashAlgorithm::Sha256`],
//! and Microsoft's 160-bit [`HashAlgorithm::QuickXor`].

use sumsync_model::{ContentHash, HashAlgorithm};

/// Computes the canonical [`ContentHash`] of `data` using `alg`.
pub fn compute_bytes_hash(data: &[u8], alg: HashAlgorithm) -> ContentHash {
    let mut hasher = ContentHasher::new(alg);
    hasher.update(data);
    hasher.finalize()
}

/// Streaming content hasher dispatching to `Blake3`, `Sha256`, or `QuickXor`.
#[derive(Debug, Clone)]
pub enum ContentHasher {
    Blake3(Box<blake3::Hasher>),
    Sha256(Sha256Hasher),
    QuickXor(QuickXorHasher),
}

impl ContentHasher {
    /// Creates a new streaming hasher for `alg`.
    pub fn new(alg: HashAlgorithm) -> Self {
        match alg {
            HashAlgorithm::Blake3 => Self::Blake3(Box::new(blake3::Hasher::new())),
            HashAlgorithm::Sha256 => Self::Sha256(Sha256Hasher::new()),
            HashAlgorithm::QuickXor => Self::QuickXor(QuickXorHasher::new()),
        }
    }

    /// Feeds a chunk of bytes into the hasher.
    pub fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Blake3(h) => {
                h.update(bytes);
            }
            Self::Sha256(h) => h.update(bytes),
            Self::QuickXor(h) => h.update(bytes),
        }
    }

    /// Finalizes and returns the canonical [`ContentHash`].
    pub fn finalize(self) -> ContentHash {
        match self {
            Self::Blake3(h) => ContentHash {
                alg: HashAlgorithm::Blake3,
                value: h.finalize().to_hex().to_string(),
            },
            Self::Sha256(h) => ContentHash {
                alg: HashAlgorithm::Sha256,
                value: h.finalize_hex(),
            },
            Self::QuickXor(h) => ContentHash {
                alg: HashAlgorithm::QuickXor,
                value: h.finalize_base64(),
            },
        }
    }
}

/// Pure-Rust FIPS 180-4 SHA-256 streaming hasher.
#[derive(Debug, Clone)]
pub struct Sha256Hasher {
    state: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    total_len: u64,
}

impl Sha256Hasher {
    const INIT: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    /// Creates a new SHA-256 hasher.
    pub fn new() -> Self {
        Self {
            state: Self::INIT,
            buffer: [0u8; 64],
            buffer_len: 0,
            total_len: 0,
        }
    }

    /// Feeds bytes into the SHA-256 state.
    pub fn update(&mut self, mut input: &[u8]) {
        self.total_len = self.total_len.wrapping_add(input.len() as u64);

        if self.buffer_len > 0 {
            let take = (64 - self.buffer_len).min(input.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&input[..take]);
            self.buffer_len += take;
            input = &input[take..];

            if self.buffer_len == 64 {
                let block = self.buffer;
                Self::compress(&mut self.state, &block);
                self.buffer_len = 0;
            }
        }

        let (chunks, rem) = input.as_chunks::<64>();
        for block in chunks {
            Self::compress(&mut self.state, block);
        }

        if !rem.is_empty() {
            self.buffer[..rem.len()].copy_from_slice(rem);
            self.buffer_len = rem.len();
        }
    }

    /// Finalizes and returns the 32-byte digest.
    pub fn finalize_bytes(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;

        if self.buffer_len > 56 {
            self.buffer[self.buffer_len..64].fill(0);
            let block = self.buffer;
            Self::compress(&mut self.state, &block);
            self.buffer = [0u8; 64];
            self.buffer_len = 0;
        } else {
            self.buffer[self.buffer_len..56].fill(0);
        }

        self.buffer[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buffer;
        Self::compress(&mut self.state, &block);

        let mut out = [0u8; 32];
        for (idx, word) in self.state.iter().enumerate() {
            out[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// Finalizes and encodes as 64 lowercase hexadecimal characters.
    pub fn finalize_hex(self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let digest = self.finalize_bytes();
        let mut hex = String::with_capacity(64);
        for b in digest {
            hex.push(HEX[(b >> 4) as usize] as char);
            hex.push(HEX[(b & 0x0f) as usize] as char);
        }
        hex
    }

    #[allow(clippy::many_single_char_names)]
    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

        for (round_k, word) in Self::K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(*round_k)
                .wrapping_add(*word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
}

impl Default for Sha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

/// Pure-Rust implementation of Microsoft's 160-bit `QuickXorHash` algorithm
/// (used by OneDrive Personal, OneDrive for Business, and SharePoint).
#[derive(Debug, Clone)]
pub struct QuickXorHasher {
    data: [u8; 20],
    shift_so_far: usize,
    length_so_far: u64,
}

impl QuickXorHasher {
    const WIDTH_BITS: usize = 160;
    const SHIFT: usize = 11;

    /// Creates a new `QuickXorHash` streaming hasher.
    pub fn new() -> Self {
        Self {
            data: [0u8; 20],
            shift_so_far: 0,
            length_so_far: 0,
        }
    }

    /// Feeds bytes into the `QuickXorHash` state.
    pub fn update(&mut self, bytes: &[u8]) {
        for &b in bytes {
            let byte_idx = self.shift_so_far / 8;
            let bit_offset = self.shift_so_far % 8;

            self.data[byte_idx] ^= b << bit_offset;
            if bit_offset > 0 {
                self.data[(byte_idx + 1) % 20] ^= b >> (8 - bit_offset);
            }

            self.shift_so_far = (self.shift_so_far + Self::SHIFT) % Self::WIDTH_BITS;
        }
        self.length_so_far = self.length_so_far.wrapping_add(bytes.len() as u64);
    }

    /// Finalizes and returns the 20-byte (160-bit) digest.
    pub fn finalize_bytes(mut self) -> [u8; 20] {
        let len_bytes = self.length_so_far.to_le_bytes();
        for (i, &lb) in len_bytes.iter().enumerate() {
            self.data[12 + i] ^= lb;
        }
        self.data
    }

    /// Finalizes and encodes as 28 standard Base64 characters (with trailing `=`).
    pub fn finalize_base64(self) -> String {
        encode_base64_20(&self.finalize_bytes())
    }
}

impl Default for QuickXorHasher {
    fn default() -> Self {
        Self::new()
    }
}

/// Encodes a fixed 20-byte digest into standard RFC 4648 Base64 (28 chars ending in `'='`).
fn encode_base64_20(bytes: &[u8; 20]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(28);

    let mut i = 0;
    while i + 3 <= bytes.len() {
        let n =
            (u32::from(bytes[i]) << 16) | (u32::from(bytes[i + 1]) << 8) | u32::from(bytes[i + 2]);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
        i += 3;
    }

    // 20 % 3 == 2 remaining bytes (bytes[18], bytes[19])
    let n = (u32::from(bytes[18]) << 16) | (u32::from(bytes[19]) << 8);
    out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
    out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
    out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
    out.push('=');

    out
}
