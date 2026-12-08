use crate::error::CasResult;

/// The ANSI X9.63 KDF (also SEC 1 section 3.6.1 and NIST SP 800-56C's
/// one-step KDF with a hash, counter after the secret): derives key material
/// from a shared secret, such as an ECDH result in ECIES, as
/// `Hash(Z || counter || SharedInfo)` blocks. One unit struct per hash:
/// [`CASX963KdfSha256`] and [`CASX963KdfSha512`].
///
/// Prefer HKDF ([`CASHKDF`](super::cas_hkdf::CASHKDF)) for new designs; use
/// this where a protocol requires X9.63.
pub trait CASX963Kdf {
    /// The hash output length, in bytes.
    const HASH_LEN: usize;
    /// The longest output, in bytes: 255 blocks, the same cap as HKDF. The
    /// length is caller-controlled, so it is bounded.
    const MAX_OUTPUT_LEN: usize = 255 * Self::HASH_LEN;

    /// Derives `length` bytes from `shared_secret` (`Z`) and `shared_info`
    /// (which may be empty).
    ///
    /// Returns [`CasError::InvalidKey`](crate::error::CasError::InvalidKey) if
    /// `shared_secret` is empty, and
    /// [`CasError::InvalidParameters`](crate::error::CasError::InvalidParameters)
    /// if `length` is 0 or more than [`MAX_OUTPUT_LEN`](CASX963Kdf::MAX_OUTPUT_LEN).
    /// `shared_secret` is zeroized before returning; the output is a secret the
    /// caller owns.
    fn derive(shared_secret: Vec<u8>, shared_info: Vec<u8>, length: usize) -> CasResult<Vec<u8>>;
}

/// The ANSI X9.63 KDF with SHA-256.
pub struct CASX963KdfSha256;

/// The ANSI X9.63 KDF with SHA-512.
pub struct CASX963KdfSha512;
