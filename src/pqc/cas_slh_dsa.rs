use crate::error::CasResult;
use crate::pqc::cas_pqc::SlhDsaKeyPair;

/// SLH-DSA (FIPS 205): stateless hash-based digital signatures.
///
/// Implemented for one unit struct per FIPS 205 parameter set, mirroring the
/// parameter-set types of RustCrypto's `slh-dsa` crate. Each set is a hash
/// family (SHA-2 or SHAKE), a security category and a trade-off: `s` sets have
/// small signatures and slow signing, `f` sets sign fast with larger
/// signatures. Verification is fast for all of them.
///
/// | Structs | NIST security category | Signing key | Verification key | Signature (`s` / `f`) |
/// |---|---|---|---|---|
/// | [`CASSlhDsaSha2_128s`], [`CASSlhDsaSha2_128f`], [`CASSlhDsaShake128s`], [`CASSlhDsaShake128f`] | 1 | 64 bytes | 32 bytes | 7856 / 17088 bytes |
/// | [`CASSlhDsaSha2_192s`], [`CASSlhDsaSha2_192f`], [`CASSlhDsaShake192s`], [`CASSlhDsaShake192f`] | 3 | 96 bytes | 48 bytes | 16224 / 35664 bytes |
/// | [`CASSlhDsaSha2_256s`], [`CASSlhDsaSha2_256f`], [`CASSlhDsaShake256s`], [`CASSlhDsaShake256f`] | 5 | 128 bytes | 64 bytes | 29792 / 49856 bytes |
///
/// Keys use the FIPS 205 encodings: the signing key is
/// `SK.seed || SK.prf || PK.seed || PK.root` and the verification key is
/// `PK.seed || PK.root`. Signing uses the pure (non-prehashed) interface and
/// the deterministic variant. `sign_message` and `verify_signature` use an
/// empty context string; the `*_with_context` methods take one (up to
/// [`MAX_CONTEXT_LEN`](CASSlhDsa::MAX_CONTEXT_LEN) bytes), and a signature only
/// verifies with the context it was made with. Keys and signatures of one
/// parameter set are rejected by the others.
pub trait CASSlhDsa {
    /// Length of the encoded signing key, in bytes.
    const SIGNING_KEY_LEN: usize;
    /// Length of the encoded verification key, in bytes.
    const VERIFICATION_KEY_LEN: usize;
    /// Length of an encoded signature, in bytes.
    const SIGNATURE_LEN: usize;
    /// The longest context string FIPS 205 allows, in bytes.
    const MAX_CONTEXT_LEN: usize = 255;

    /// Generates a signing/verification key pair from seeds drawn from the
    /// operating system's random number generator.
    ///
    /// `signing_key` is secret and owned by the caller, who must zeroize it
    /// when done (FFI layers: before freeing it).
    ///
    /// # Panics
    ///
    /// Panics if the operating system's random number generator (`getrandom`)
    /// fails, like x25519-dalek's `StaticSecret::random`.
    fn generate_signing_and_verification_key() -> SlhDsaKeyPair;

    /// Signs `message` with `signing_key` (deterministic, empty context).
    ///
    /// Returns [`CasError::InvalidKey`](crate::error::CasError::InvalidKey) if
    /// the signing key has the wrong length for this parameter set.
    /// `signing_key` is zeroized before returning.
    fn sign_message(message: Vec<u8>, signing_key: Vec<u8>) -> CasResult<Vec<u8>>;

    /// Verifies `signature` over `message` under `verification_key` (empty
    /// context).
    ///
    /// Returns `Ok(true)` if the signature is valid and `Ok(false)` if it is
    /// not. Returns [`CasError::InvalidKey`](crate::error::CasError::InvalidKey)
    /// or [`CasError::InvalidSignature`](crate::error::CasError::InvalidSignature)
    /// if the verification key or signature has the wrong length for this
    /// parameter set.
    fn verify_signature(message: Vec<u8>, signature: Vec<u8>, verification_key: Vec<u8>) -> CasResult<bool>;

    /// Signs `message` with `signing_key` under the FIPS 205 context string
    /// `context` (deterministic). An empty context gives the same signature as
    /// [`sign_message`](CASSlhDsa::sign_message).
    ///
    /// Returns [`CasError::InvalidParameters`](crate::error::CasError::InvalidParameters)
    /// if `context` is longer than [`MAX_CONTEXT_LEN`](CASSlhDsa::MAX_CONTEXT_LEN)
    /// bytes, and [`CasError::InvalidKey`](crate::error::CasError::InvalidKey)
    /// if the signing key has the wrong length. `signing_key` is zeroized
    /// before returning.
    fn sign_message_with_context(message: Vec<u8>, context: Vec<u8>, signing_key: Vec<u8>) -> CasResult<Vec<u8>>;

    /// Verifies `signature` over `message` under `verification_key` and the
    /// FIPS 205 context string `context`.
    ///
    /// Returns `Ok(false)` for a signature made with another context.
    /// Returns [`CasError::InvalidParameters`](crate::error::CasError::InvalidParameters)
    /// if `context` is longer than [`MAX_CONTEXT_LEN`](CASSlhDsa::MAX_CONTEXT_LEN)
    /// bytes, and the errors of [`verify_signature`](CASSlhDsa::verify_signature)
    /// for a malformed key or signature.
    fn verify_signature_with_context(
        message: Vec<u8>,
        signature: Vec<u8>,
        context: Vec<u8>,
        verification_key: Vec<u8>,
    ) -> CasResult<bool>;
}

/// SLH-DSA-SHA2-128s (NIST security category 1, small signatures).
pub struct CASSlhDsaSha2_128s;
/// SLH-DSA-SHA2-128f (NIST security category 1, fast signing).
pub struct CASSlhDsaSha2_128f;
/// SLH-DSA-SHA2-192s (NIST security category 3, small signatures).
pub struct CASSlhDsaSha2_192s;
/// SLH-DSA-SHA2-192f (NIST security category 3, fast signing).
pub struct CASSlhDsaSha2_192f;
/// SLH-DSA-SHA2-256s (NIST security category 5, small signatures).
pub struct CASSlhDsaSha2_256s;
/// SLH-DSA-SHA2-256f (NIST security category 5, fast signing).
pub struct CASSlhDsaSha2_256f;
/// SLH-DSA-SHAKE-128s (NIST security category 1, small signatures).
pub struct CASSlhDsaShake128s;
/// SLH-DSA-SHAKE-128f (NIST security category 1, fast signing). The set the
/// deprecated `slh_dsa` free functions use.
pub struct CASSlhDsaShake128f;
/// SLH-DSA-SHAKE-192s (NIST security category 3, small signatures).
pub struct CASSlhDsaShake192s;
/// SLH-DSA-SHAKE-192f (NIST security category 3, fast signing).
pub struct CASSlhDsaShake192f;
/// SLH-DSA-SHAKE-256s (NIST security category 5, small signatures).
pub struct CASSlhDsaShake256s;
/// SLH-DSA-SHAKE-256f (NIST security category 5, fast signing).
pub struct CASSlhDsaShake256f;
