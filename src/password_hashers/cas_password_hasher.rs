use crate::error::CasResult;

pub struct Pbkdf2Result {
    pub password: Vec<u8>,
    pub salt: Vec<u8>
}

/// PBKDF2 (RFC 8018) with an HMAC-SHA-2 PRF, as .NET `Rfc2898DeriveBytes`,
/// WebCrypto and OpenSSL produce it. One unit struct per PRF:
/// [`CASPbkdf2Sha256`], [`CASPbkdf2Sha384`] and [`CASPbkdf2Sha512`].
///
/// The older `pbkdf2::derivation` / `derivation_with_salt` functions use
/// HMAC-SHA3-256 and are unchanged, so keys derived with them still match.
pub trait CASPbkdf2 {
    /// The smallest iteration count accepted: 600,000, the same floor as the
    /// HMAC-SHA3-256 functions (#114) and OWASP's figure for HMAC-SHA256.
    const MIN_ITERATIONS: u32 = 600_000;
    /// The shortest salt accepted, in bytes.
    const MIN_SALT_LENGTH: usize = 16;
    /// The longest derived key, in bytes.
    const MAX_KEY_LENGTH: usize = 1024;

    /// Derives a `key_length`-byte key with a fresh random 16-byte salt.
    /// Returns the key and the raw salt bytes; store the salt and iteration
    /// count to derive the same key again with
    /// [`derive_with_salt`](CASPbkdf2::derive_with_salt).
    ///
    /// Returns [`CasError::InvalidParameters`](crate::error::CasError::InvalidParameters)
    /// if `iterations` is below [`MIN_ITERATIONS`](CASPbkdf2::MIN_ITERATIONS)
    /// or `key_length` is 0 or above [`MAX_KEY_LENGTH`](CASPbkdf2::MAX_KEY_LENGTH),
    /// and [`CasError::RngFailed`](crate::error::CasError::RngFailed) if the
    /// random number generator fails.
    fn derive(password: Vec<u8>, iterations: u32, key_length: usize) -> CasResult<Pbkdf2Result>;

    /// Derives a `key_length`-byte key from `password` and `salt`.
    ///
    /// Returns [`CasError::InvalidParameters`](crate::error::CasError::InvalidParameters)
    /// if `iterations` is below [`MIN_ITERATIONS`](CASPbkdf2::MIN_ITERATIONS),
    /// `salt` is shorter than [`MIN_SALT_LENGTH`](CASPbkdf2::MIN_SALT_LENGTH)
    /// bytes, or `key_length` is 0 or above [`MAX_KEY_LENGTH`](CASPbkdf2::MAX_KEY_LENGTH).
    /// `password` is zeroized before returning.
    fn derive_with_salt(password: Vec<u8>, salt: Vec<u8>, iterations: u32, key_length: usize) -> CasResult<Vec<u8>>;
}

/// PBKDF2-HMAC-SHA256.
pub struct CASPbkdf2Sha256;
/// PBKDF2-HMAC-SHA384.
pub struct CASPbkdf2Sha384;
/// PBKDF2-HMAC-SHA512.
pub struct CASPbkdf2Sha512;
