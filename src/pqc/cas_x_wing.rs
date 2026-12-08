use crate::error::CasResult;
use crate::pqc::cas_pqc::{MlKemEncapResult, MlKemKeyPair};

/// X-Wing: a hybrid post-quantum KEM that combines X25519 and ML-KEM-768 with
/// a SHA3-256 combiner, so a shared secret stays secure if either component
/// holds (draft-connolly-cfrg-xwing-kem-06).
///
/// It has the same shape as [`CASMlKem`](crate::pqc::cas_ml_kem::CASMlKem)
/// and returns the same result structs, so it is a drop-in alternative to
/// ML-KEM-768:
///
/// | | Length |
/// |---|---|
/// | Public (encapsulation) key: ML-KEM-768 key `||` X25519 key | 1216 bytes |
/// | Secret (decapsulation) key: a seed both halves are derived from | 32 bytes |
/// | Ciphertext: ML-KEM-768 ciphertext `||` X25519 ephemeral key | 1120 bytes |
/// | Shared secret | 32 bytes |
///
/// The ML-KEM-768 half of a public key gets the FIPS 203 modulus check before
/// use. A tampered ciphertext, or one for another key, decapsulates to a
/// different, unrelated secret rather than an error (implicit rejection).
pub trait CASXWingKem {
    /// Length of the public (encapsulation) key, in bytes.
    const PUBLIC_KEY_LEN: usize = 1216;
    /// Length of the secret (decapsulation) key seed, in bytes.
    const SECRET_KEY_LEN: usize = 32;
    /// Length of a ciphertext, in bytes.
    const CIPHERTEXT_LEN: usize = 1120;
    /// Length of the shared secret, in bytes.
    const SHARED_SECRET_LEN: usize = 32;

    /// Generates a key pair from a seed drawn from the operating system's
    /// random number generator.
    ///
    /// `secret_key` is the 32-byte seed. It is secret and owned by the
    /// caller, who must zeroize it when done (FFI layers: before freeing it).
    fn generate_key_pair() -> MlKemKeyPair;

    /// Encapsulates a fresh shared secret to `public_key`, returning the
    /// ciphertext to send and the shared secret to keep.
    ///
    /// Returns [`CasError::InvalidKey`](crate::error::CasError::InvalidKey) if
    /// the key is not [`PUBLIC_KEY_LEN`](CASXWingKem::PUBLIC_KEY_LEN) bytes or
    /// its ML-KEM-768 half fails the FIPS 203 modulus check.
    fn encapsulate(public_key: Vec<u8>) -> CasResult<MlKemEncapResult>;

    /// Decapsulates `ciphertext` with `secret_key`, returning the shared
    /// secret.
    ///
    /// Returns [`CasError::InvalidKey`](crate::error::CasError::InvalidKey) if
    /// the key is not [`SECRET_KEY_LEN`](CASXWingKem::SECRET_KEY_LEN) bytes,
    /// and [`CasError::InvalidInput`](crate::error::CasError::InvalidInput) if
    /// the ciphertext is not [`CIPHERTEXT_LEN`](CASXWingKem::CIPHERTEXT_LEN)
    /// bytes. `secret_key` is zeroized before returning.
    fn decapsulate(secret_key: Vec<u8>, ciphertext: Vec<u8>) -> CasResult<Vec<u8>>;
}

/// X-Wing (X25519 + ML-KEM-768).
pub struct CASXWing;
