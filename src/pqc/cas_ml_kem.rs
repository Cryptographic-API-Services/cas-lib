use crate::error::CasResult;
use crate::pqc::cas_pqc::{MlKemEncapResult, MlKemKeyPair};

/// ML-KEM (FIPS 203): module-lattice-based key encapsulation.
///
/// Implemented for one unit struct per FIPS 203 parameter set, mirroring the
/// `MlKem512` / `MlKem768` / `MlKem1024` types of RustCrypto's `ml-kem` crate:
///
/// | Struct | Parameter set | NIST security category | Public key | Secret key | Ciphertext |
/// |---|---|---|---|---|---|
/// | [`CASMlKem512`] | ML-KEM-512 | 1 | 800 bytes | 1632 bytes | 768 bytes |
/// | [`CASMlKem768`] | ML-KEM-768 | 3 | 1184 bytes | 2400 bytes | 1088 bytes |
/// | [`CASMlKem1024`] | ML-KEM-1024 | 5 | 1568 bytes | 3168 bytes | 1568 bytes |
///
/// The shared secret is 32 bytes in every parameter set. The secret key is the
/// FIPS 203 expanded decapsulation key, `dk_pke || ek || H(ek) || z`, the
/// encoding the `ml_kem_1024_*` functions have always returned, so keys stored
/// from them work with [`CASMlKem1024`]. Every key is checked before use: the
/// FIPS 203 modulus check on public keys (section 7.2) and hash check on secret
/// keys (section 7.3). Keys and ciphertexts of one parameter set are rejected
/// by the others.
pub trait CASMlKem {
    /// Length of the encoded public (encapsulation) key, in bytes.
    const PUBLIC_KEY_LEN: usize;
    /// Length of the expanded secret (decapsulation) key, in bytes.
    const SECRET_KEY_LEN: usize;
    /// Length of a ciphertext, in bytes.
    const CIPHERTEXT_LEN: usize;
    /// Length of the shared secret, in bytes.
    const SHARED_SECRET_LEN: usize = 32;

    /// Generates a key pair.
    ///
    /// `secret_key` is secret and owned by the caller, who must zeroize it when
    /// done (FFI layers: before freeing it).
    fn generate_key_pair() -> MlKemKeyPair;

    /// Encapsulates a fresh shared secret to `public_key`, returning the
    /// ciphertext to send and the shared secret to keep.
    ///
    /// Returns [`CasError::InvalidKey`](crate::error::CasError::InvalidKey) if
    /// the key has the wrong length for this parameter set or fails the FIPS 203
    /// modulus check.
    fn encapsulate(public_key: Vec<u8>) -> CasResult<MlKemEncapResult>;

    /// Decapsulates `ciphertext` with `secret_key`, returning the shared secret.
    ///
    /// A ciphertext that was tampered with, or encapsulated to another key,
    /// gives a different, pseudorandom secret rather than an error (FIPS 203
    /// implicit rejection), so authenticate whatever the secret protects.
    ///
    /// Returns [`CasError::InvalidKey`](crate::error::CasError::InvalidKey) if
    /// the key has the wrong length or fails the FIPS 203 hash check, and
    /// [`CasError::InvalidInput`](crate::error::CasError::InvalidInput) if the
    /// ciphertext has the wrong length. `secret_key` is zeroized before
    /// returning.
    fn decapsulate(secret_key: Vec<u8>, ciphertext: Vec<u8>) -> CasResult<Vec<u8>>;
}

/// ML-KEM-512 (NIST security category 1).
pub struct CASMlKem512;

/// ML-KEM-768 (NIST security category 3), the set most protocols use (TLS
/// X25519MLKEM768, X-Wing).
pub struct CASMlKem768;

/// ML-KEM-1024 (NIST security category 5).
pub struct CASMlKem1024;
