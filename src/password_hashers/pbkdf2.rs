use argon2::password_hash::phc::Salt;
use hmac::SimpleHmac;
use pbkdf2::pbkdf2;
use sha3::Sha3_256;

use hmac::Hmac;
use sha2::{Sha256, Sha384, Sha512};
use zeroize::Zeroizing;

use super::cas_password_hasher::{CASPbkdf2, CASPbkdf2Sha256, CASPbkdf2Sha384, CASPbkdf2Sha512, Pbkdf2Result};
use crate::error::{CasError, CasResult};
use crate::random::os_random::random_bytes;

/// The smallest iteration count `derivation` and `derivation_with_salt` accept.
///
/// This matches the OWASP recommendation for PBKDF2-HMAC-SHA256; the same
/// floor is applied to the HMAC-SHA3-256 PRF used here.
pub const MIN_ITERATIONS: u32 = 600_000;

/// The shortest salt, in bytes, `derivation_with_salt` accepts.
pub const MIN_SALT_LENGTH: usize = 16;

/// Derives a 256-bit key using PBKDF2-HMAC-SHA3-256 with a freshly generated salt.
/// Returns the derived key and salt as a Pbkdf2Result; store both the salt and the
/// iteration count so the key can be re-derived with `derivation_with_salt`.
///
/// Returns `CasError::InvalidParameters` if `number_of_iterations` is below
/// [`MIN_ITERATIONS`].
pub fn derivation(password_vec: Vec<u8>, number_of_iterations: u32) -> CasResult<Pbkdf2Result> {
    // 16 random bytes, returned as their 22-character unpadded "B64" (PHC salt string)
    // encoding, so the caller can store the salt and reuse it. Callers already store
    // salts in this shape, so it must not change.
    let mut salt_bytes = [0u8; Salt::RECOMMENDED_LENGTH];
    getrandom::fill(&mut salt_bytes).map_err(|_| CasError::PasswordHashingFailed)?;
    let salt = Salt::new(&salt_bytes)
        .map_err(|_| CasError::PasswordHashingFailed)?
        .to_salt_string()
        .as_bytes()
        .to_vec();
    let key = derivation_with_salt(password_vec, number_of_iterations, salt.clone())?;
    Ok(Pbkdf2Result {
        password: key,
        salt,
    })
}

/// Derives a 256-bit key using PBKDF2-HMAC-SHA3-256 with the given salt.
/// Returns the derived key as a vector of bytes.
///
/// Returns `CasError::InvalidParameters` if `number_of_iterations` is below
/// [`MIN_ITERATIONS`] or `salt` is shorter than [`MIN_SALT_LENGTH`] bytes.
pub fn derivation_with_salt(password_vec: Vec<u8>, number_of_iterations: u32, salt: Vec<u8>) -> CasResult<Vec<u8>> {
    if number_of_iterations < MIN_ITERATIONS || salt.len() < MIN_SALT_LENGTH {
        return Err(CasError::InvalidParameters);
    }
    // sha3 0.12 no longer exposes a block-level core, so it cannot be used with
    // `Hmac` (or `pbkdf2_hmac_array`, which is built on it). `SimpleHmac` computes
    // the same HMAC over any `Digest`, so the derived key is unchanged.
    let mut key = vec![0u8; 32];
    pbkdf2::<SimpleHmac<Sha3_256>>(&password_vec, &salt, number_of_iterations, &mut key)
        .map_err(|_| CasError::PasswordHashingFailed)?;
    Ok(key)
}

macro_rules! impl_cas_pbkdf2 {
    ($($ty:ty => $hash:ty),* $(,)?) => {$(
        impl CASPbkdf2 for $ty {
            fn derive(password: Vec<u8>, iterations: u32, key_length: usize) -> CasResult<Pbkdf2Result> {
                let salt = random_bytes(Self::MIN_SALT_LENGTH)?;
                let key = Self::derive_with_salt(password, salt.clone(), iterations, key_length)?;
                Ok(Pbkdf2Result { password: key, salt })
            }

            fn derive_with_salt(password: Vec<u8>, salt: Vec<u8>, iterations: u32, key_length: usize) -> CasResult<Vec<u8>> {
                let password = Zeroizing::new(password);
                if iterations < Self::MIN_ITERATIONS
                    || salt.len() < Self::MIN_SALT_LENGTH
                    || key_length == 0
                    || key_length > Self::MAX_KEY_LENGTH
                {
                    return Err(CasError::InvalidParameters);
                }
                let mut key = vec![0u8; key_length];
                pbkdf2::<Hmac<$hash>>(&password, &salt, iterations, &mut key)
                    .map_err(|_| CasError::PasswordHashingFailed)?;
                Ok(key)
            }
        }
    )*};
}

impl_cas_pbkdf2! {
    CASPbkdf2Sha256 => Sha256,
    CASPbkdf2Sha384 => Sha384,
    CASPbkdf2Sha512 => Sha512,
}
