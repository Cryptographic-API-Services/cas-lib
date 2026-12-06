use crate::error::CasResult;
use crate::pqc::cas_pqc::MlDsaKeyPair;

/// ML-DSA (FIPS 204): module-lattice-based digital signatures.
///
/// Implemented for one unit struct per FIPS 204 parameter set, mirroring the
/// `MlDsa44` / `MlDsa65` / `MlDsa87` parameter types of RustCrypto's `ml-dsa`
/// crate:
///
/// | Struct | Parameter set | NIST security category | Verification key | Signature |
/// |---|---|---|---|---|
/// | [`CASMlDsa44`] | ML-DSA-44 | 2 | 1312 bytes | 2420 bytes |
/// | [`CASMlDsa65`] | ML-DSA-65 | 3 | 1952 bytes | 3309 bytes |
/// | [`CASMlDsa87`] | ML-DSA-87 | 5 | 2592 bytes | 4627 bytes |
///
/// Every parameter set serializes its signing key as the 32-byte seed `xi`,
/// the preferred FIPS 204 private-key representation. Signing uses the pure
/// (non-prehashed) interface, the deterministic variant and an empty context
/// string. Keys and signatures of one parameter set are rejected by the others.
pub trait CASMlDsa {
    /// Length of the serialized signing key (its seed), in bytes.
    const SIGNING_KEY_LEN: usize;
    /// Length of the encoded verification key, in bytes.
    const VERIFICATION_KEY_LEN: usize;
    /// Length of an encoded signature, in bytes.
    const SIGNATURE_LEN: usize;

    /// Generates a signing/verification key pair.
    ///
    /// `signing_key` is the 32-byte seed. It is secret and owned by the caller,
    /// who must zeroize it when done (FFI layers: before freeing it).
    fn generate_signing_and_verification_key() -> MlDsaKeyPair;

    /// Signs `message` with `signing_key` (deterministic, empty context).
    ///
    /// Returns [`CasError::InvalidKey`](crate::error::CasError::InvalidKey) if
    /// the signing key is not a seed of [`SIGNING_KEY_LEN`](CASMlDsa::SIGNING_KEY_LEN)
    /// bytes. `signing_key` is zeroized before returning.
    fn sign_message(message: Vec<u8>, signing_key: Vec<u8>) -> CasResult<Vec<u8>>;

    /// Verifies `signature` over `message` under `verification_key`.
    ///
    /// Returns `Ok(true)` if the signature is valid and `Ok(false)` if it is
    /// not. Returns [`CasError::InvalidKey`](crate::error::CasError::InvalidKey)
    /// or [`CasError::InvalidSignature`](crate::error::CasError::InvalidSignature)
    /// if the verification key or signature has the wrong length for this
    /// parameter set.
    fn verify_signature(message: Vec<u8>, signature: Vec<u8>, verification_key: Vec<u8>) -> CasResult<bool>;
}

/// ML-DSA-44 (NIST security category 2).
pub struct CASMlDsa44;

/// ML-DSA-65 (NIST security category 3).
pub struct CASMlDsa65;

/// ML-DSA-87 (NIST security category 5).
pub struct CASMlDsa87;
