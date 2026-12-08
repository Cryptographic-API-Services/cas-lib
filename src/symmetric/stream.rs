//! Streaming AEAD: the STREAM construction (Hoang, Reyhanitabar, Rogaway,
//! Vizár), for messages too large to hold in memory at once.
//!
//! A message is split into chunks, and each is sealed with the AEAD under the
//! nonce `prefix || BE32(chunk index) || last-chunk flag` (STREAM-BE32). The
//! index stops chunks from being reordered, dropped or duplicated, and the flag
//! marks the final chunk, so a stream cut short fails to decrypt.
//!
//! # Wire format
//!
//! ```text
//! stream = header || chunk_0 || chunk_1 || ... || chunk_n
//! header = the random nonce prefix: 7 bytes (AES-256-GCM, ChaCha20-Poly1305)
//!          or 19 bytes (XChaCha20-Poly1305)
//! chunk_i = ciphertext || 16-byte tag
//! ```
//!
//! Every chunk except the last carries exactly `chunk_size` bytes of plaintext
//! (so it is `chunk_size + 16` bytes); the last carries 0 to `chunk_size` bytes.
//! A reader therefore takes `chunk_size + 16` bytes at a time and treats the
//! chunk that ends the stream as the last one. The chunk size isn't in the
//! header: both sides must use the same one.
//!
//! # Using it
//!
//! [`CASStreamEncryptor::new`] returns the header to write first.
//! [`encrypt_next`](CASStreamEncryptor::encrypt_next) seals a full chunk and
//! [`encrypt_last`](CASStreamEncryptor::encrypt_last) seals the final one and
//! consumes the encryptor. [`CASStreamDecryptor`] mirrors it: the stream is
//! only complete, and the plaintext only trustworthy as a whole, once
//! [`decrypt_last`](CASStreamDecryptor::decrypt_last) succeeds. After any
//! error a decryptor refuses every further chunk.

use aead_stream::{DecryptorBE32, EncryptorBE32};
use aes_gcm::aead::KeyInit;
use aes_gcm::Aes256Gcm;
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use zeroize::Zeroizing;

use crate::error::{CasError, CasResult};
use crate::random::os_random::random_bytes;

/// The AEAD under a stream. All three take a 32-byte key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CASStreamCipher {
    /// AES-256-GCM, with a 7-byte header.
    Aes256Gcm,
    /// ChaCha20-Poly1305, with a 7-byte header.
    ChaCha20Poly1305,
    /// XChaCha20-Poly1305, with a 19-byte header: a random prefix that long
    /// is safe for any practical number of streams under one key.
    XChaCha20Poly1305,
}

impl CASStreamCipher {
    /// The key length, in bytes, for every stream cipher.
    pub const KEY_LEN: usize = 32;

    /// The header (nonce prefix) length, in bytes: the AEAD's nonce length
    /// minus the 5 bytes STREAM-BE32 uses for the index and flag.
    pub const fn header_len(self) -> usize {
        match self {
            CASStreamCipher::Aes256Gcm | CASStreamCipher::ChaCha20Poly1305 => 7,
            CASStreamCipher::XChaCha20Poly1305 => 19,
        }
    }
}

/// The tag length of every chunk, in bytes.
pub const STREAM_TAG_LEN: usize = 16;

/// The largest chunk size, in bytes: 16 MiB.
pub const MAX_CHUNK_SIZE: usize = 1 << 24;

fn check_chunk_size(chunk_size: usize) -> CasResult<()> {
    if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
        return Err(CasError::InvalidParameters);
    }
    Ok(())
}

/// Builds a STREAM object of `$kind` (`EncryptorBE32` / `DecryptorBE32`) for
/// the chosen cipher. The header has already been checked to be the right
/// length for it.
macro_rules! stream_object {
    ($kind:ident, $inner:ident, $cipher:expr, $key:expr, $header:expr) => {
        match $cipher {
            CASStreamCipher::Aes256Gcm => $inner::Aes256Gcm($kind::from_aead(
                Aes256Gcm::new_from_slice($key).map_err(|_| CasError::InvalidKey)?,
                &$header.try_into().map_err(|_| CasError::InvalidNonce)?,
            )),
            CASStreamCipher::ChaCha20Poly1305 => $inner::ChaCha20Poly1305($kind::from_aead(
                ChaCha20Poly1305::new_from_slice($key).map_err(|_| CasError::InvalidKey)?,
                &$header.try_into().map_err(|_| CasError::InvalidNonce)?,
            )),
            CASStreamCipher::XChaCha20Poly1305 => $inner::XChaCha20Poly1305($kind::from_aead(
                XChaCha20Poly1305::new_from_slice($key).map_err(|_| CasError::InvalidKey)?,
                &$header.try_into().map_err(|_| CasError::InvalidNonce)?,
            )),
        }
    };
}

enum EncryptorInner {
    Aes256Gcm(EncryptorBE32<Aes256Gcm>),
    ChaCha20Poly1305(EncryptorBE32<ChaCha20Poly1305>),
    XChaCha20Poly1305(EncryptorBE32<XChaCha20Poly1305>),
}

enum DecryptorInner {
    Aes256Gcm(DecryptorBE32<Aes256Gcm>),
    ChaCha20Poly1305(DecryptorBE32<ChaCha20Poly1305>),
    XChaCha20Poly1305(DecryptorBE32<XChaCha20Poly1305>),
}

/// Encrypts a stream chunk by chunk. See the [module docs](self) for the
/// wire format. Deliberately not `Debug`: it holds the key schedule.
pub struct CASStreamEncryptor {
    inner: EncryptorInner,
    chunk_size: usize,
}

impl CASStreamEncryptor {
    /// Starts a stream under `key` (32 bytes) with chunks of `chunk_size`
    /// plaintext bytes. Returns the encryptor and the random header, which
    /// goes first in the stream.
    ///
    /// Returns [`CasError::InvalidKey`] for a key that isn't 32 bytes,
    /// [`CasError::InvalidParameters`] if `chunk_size` is 0 or more than
    /// [`MAX_CHUNK_SIZE`], and [`CasError::RngFailed`] if the random number
    /// generator fails. `key` is zeroized before returning.
    pub fn new(cipher: CASStreamCipher, key: Vec<u8>, chunk_size: usize) -> CasResult<(Self, Vec<u8>)> {
        let key = Zeroizing::new(key);
        if key.len() != CASStreamCipher::KEY_LEN {
            return Err(CasError::InvalidKey);
        }
        check_chunk_size(chunk_size)?;
        let header = random_bytes(cipher.header_len())?;
        let inner = stream_object!(EncryptorBE32, EncryptorInner, cipher, &key, header.as_slice());
        Ok((CASStreamEncryptor { inner, chunk_size }, header))
    }

    /// Seals the next chunk, which must be exactly `chunk_size` bytes, and
    /// returns `ciphertext || tag`.
    ///
    /// Returns [`CasError::InvalidInput`] for a chunk of another length, and
    /// [`CasError::EncryptionFailed`] once 2^32 - 1 chunks have been sealed.
    pub fn encrypt_next(&mut self, chunk: Vec<u8>) -> CasResult<Vec<u8>> {
        if chunk.len() != self.chunk_size {
            return Err(CasError::InvalidInput);
        }
        let sealed = match &mut self.inner {
            EncryptorInner::Aes256Gcm(e) => e.encrypt_next(chunk.as_slice()),
            EncryptorInner::ChaCha20Poly1305(e) => e.encrypt_next(chunk.as_slice()),
            EncryptorInner::XChaCha20Poly1305(e) => e.encrypt_next(chunk.as_slice()),
        };
        sealed.map_err(|_| CasError::EncryptionFailed)
    }

    /// Seals the final chunk, 0 to `chunk_size` bytes, marking it as the last,
    /// and consumes the encryptor.
    ///
    /// Returns [`CasError::InvalidInput`] for a chunk longer than `chunk_size`.
    pub fn encrypt_last(self, chunk: Vec<u8>) -> CasResult<Vec<u8>> {
        if chunk.len() > self.chunk_size {
            return Err(CasError::InvalidInput);
        }
        let sealed = match self.inner {
            EncryptorInner::Aes256Gcm(e) => e.encrypt_last(chunk.as_slice()),
            EncryptorInner::ChaCha20Poly1305(e) => e.encrypt_last(chunk.as_slice()),
            EncryptorInner::XChaCha20Poly1305(e) => e.encrypt_last(chunk.as_slice()),
        };
        sealed.map_err(|_| CasError::EncryptionFailed)
    }
}

/// Decrypts a stream chunk by chunk. See the [module docs](self) for the
/// wire format. Deliberately not `Debug`: it holds the key schedule.
pub struct CASStreamDecryptor {
    inner: DecryptorInner,
    chunk_size: usize,
    /// Set by any error; every later call fails.
    poisoned: bool,
}

impl CASStreamDecryptor {
    /// Opens a stream that starts with `header`, under `key` (32 bytes), with
    /// chunks of `chunk_size` plaintext bytes.
    ///
    /// Returns [`CasError::InvalidKey`] for a key that isn't 32 bytes,
    /// [`CasError::InvalidNonce`] for a header of the wrong length for
    /// `cipher`, and [`CasError::InvalidParameters`] if `chunk_size` is 0 or
    /// more than [`MAX_CHUNK_SIZE`]. `key` is zeroized before returning.
    pub fn new(cipher: CASStreamCipher, key: Vec<u8>, header: Vec<u8>, chunk_size: usize) -> CasResult<Self> {
        let key = Zeroizing::new(key);
        if key.len() != CASStreamCipher::KEY_LEN {
            return Err(CasError::InvalidKey);
        }
        if header.len() != cipher.header_len() {
            return Err(CasError::InvalidNonce);
        }
        check_chunk_size(chunk_size)?;
        let inner = stream_object!(DecryptorBE32, DecryptorInner, cipher, &key, header.as_slice());
        Ok(CASStreamDecryptor { inner, chunk_size, poisoned: false })
    }

    /// Opens the next chunk, which must be exactly `chunk_size + 16` bytes.
    ///
    /// Returns [`CasError::InvalidInput`] for a chunk of another length, and
    /// [`CasError::DecryptionFailed`] if it doesn't authenticate at this
    /// position (tampered, reordered, duplicated, or actually the last chunk).
    /// After any error, every later call returns
    /// [`CasError::DecryptionFailed`].
    pub fn decrypt_next(&mut self, chunk: Vec<u8>) -> CasResult<Vec<u8>> {
        if self.poisoned {
            return Err(CasError::DecryptionFailed);
        }
        self.poisoned = true;
        if chunk.len() != self.chunk_size + STREAM_TAG_LEN {
            return Err(CasError::InvalidInput);
        }
        let opened = match &mut self.inner {
            DecryptorInner::Aes256Gcm(d) => d.decrypt_next(chunk.as_slice()),
            DecryptorInner::ChaCha20Poly1305(d) => d.decrypt_next(chunk.as_slice()),
            DecryptorInner::XChaCha20Poly1305(d) => d.decrypt_next(chunk.as_slice()),
        }
        .map_err(|_| CasError::DecryptionFailed)?;
        self.poisoned = false;
        Ok(opened)
    }

    /// Opens the final chunk (16 to `chunk_size + 16` bytes) and consumes the
    /// decryptor. Only when this succeeds is the stream known to be complete.
    ///
    /// Returns [`CasError::InvalidInput`] for a chunk of an impossible length,
    /// and [`CasError::DecryptionFailed`] if it isn't the authentic last chunk
    /// at this position (for example because the stream was truncated), or if
    /// an earlier call failed.
    pub fn decrypt_last(self, chunk: Vec<u8>) -> CasResult<Vec<u8>> {
        if self.poisoned {
            return Err(CasError::DecryptionFailed);
        }
        if chunk.len() < STREAM_TAG_LEN || chunk.len() > self.chunk_size + STREAM_TAG_LEN {
            return Err(CasError::InvalidInput);
        }
        match self.inner {
            DecryptorInner::Aes256Gcm(d) => d.decrypt_last(chunk.as_slice()),
            DecryptorInner::ChaCha20Poly1305(d) => d.decrypt_last(chunk.as_slice()),
            DecryptorInner::XChaCha20Poly1305(d) => d.decrypt_last(chunk.as_slice()),
        }
        .map_err(|_| CasError::DecryptionFailed)
    }
}
