//! Random bytes from the operating system's random number generator
//! (`getrandom`), the same source cas-lib draws its own keys, nonces and salts
//! from.
//!
//! Use it for keys the caller supplies to an algorithm, such as HMAC, CMAC and
//! HKDF keys, rather than deriving them from passwords or other strings.

use std::mem::MaybeUninit;

use zeroize::Zeroizing;

use crate::error::{CasError, CasResult};

/// The most bytes [`random_bytes`] returns in one call: 1 MiB.
///
/// The length comes from the caller, often across an FFI boundary, and a
/// failed allocation aborts the process, so it is bounded. Keys, nonces and
/// salts are at most a few hundred bytes; call again for more.
pub const MAX_RANDOM_BYTES: usize = 1 << 20;

/// The size of the stack buffer the bytes are drawn into before being copied
/// into the result.
const CHUNK_LEN: usize = 4096;

/// Returns `length` bytes from the operating system's random number generator.
///
/// A `length` of 0 returns an empty `Vec`.
///
/// Returns [`CasError::InvalidParameters`] if `length` is more than
/// [`MAX_RANDOM_BYTES`], and [`CasError::RngFailed`] if the operating system's
/// random number generator fails. It never panics.
///
/// The bytes are owned by the caller. When they are a key, zeroize them when
/// done (FFI layers: before freeing them).
pub fn random_bytes(length: usize) -> CasResult<Vec<u8>> {
    if length > MAX_RANDOM_BYTES {
        return Err(CasError::InvalidParameters);
    }
    // Allocated once at its final size, so it never reallocates and leaves a
    // copy behind, and zeroized if the RNG fails partway through.
    let mut bytes = Zeroizing::new(Vec::with_capacity(length));
    // Drawn into an uninitialised buffer, as in `aead_helpers::random_bytes`:
    // filling a zeroed one reads to CodeQL as a hard-coded key. It is zeroized
    // on drop, so the result is the only copy.
    let mut chunk = Zeroizing::new([MaybeUninit::<u8>::uninit(); CHUNK_LEN]);
    while bytes.len() < length {
        let wanted = (length - bytes.len()).min(CHUNK_LEN);
        let filled =
            getrandom::fill_uninit(&mut chunk[..wanted]).map_err(|_| CasError::RngFailed)?;
        bytes.extend_from_slice(filled);
    }
    Ok(std::mem::take(&mut *bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returns_the_requested_length() {
        for length in [0, 1, 16, 32, 64, CHUNK_LEN - 1, CHUNK_LEN, CHUNK_LEN + 1, 3 * CHUNK_LEN + 7] {
            assert_eq!(random_bytes(length).unwrap().len(), length);
        }
    }

    #[test]
    fn returns_the_largest_allowed_length() {
        assert_eq!(random_bytes(MAX_RANDOM_BYTES).unwrap().len(), MAX_RANDOM_BYTES);
    }

    #[test]
    fn rejects_a_length_over_the_cap() {
        assert_eq!(random_bytes(MAX_RANDOM_BYTES + 1), Err(CasError::InvalidParameters));
        assert_eq!(random_bytes(usize::MAX), Err(CasError::InvalidParameters));
    }

    #[test]
    fn zero_length_is_empty() {
        assert_eq!(random_bytes(0).unwrap(), Vec::<u8>::new());
    }

    /// A sanity check, not a statistical test: two 32-byte draws colliding,
    /// or one being all zeros, has probability 2^-256.
    #[test]
    fn two_calls_differ() {
        let a = random_bytes(32).unwrap();
        let b = random_bytes(32).unwrap();
        assert_ne!(a, b);
        assert_ne!(a, vec![0u8; 32]);
    }

    /// Every chunk is filled, not just the first: the last bytes of a
    /// multi-chunk draw aren't left zeroed.
    #[test]
    fn fills_every_chunk() {
        let bytes = random_bytes(2 * CHUNK_LEN + 32).unwrap();
        assert_ne!(&bytes[2 * CHUNK_LEN..], &[0u8; 32][..]);
    }
}
