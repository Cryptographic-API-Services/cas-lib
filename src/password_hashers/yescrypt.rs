use yescrypt::{
    password_hash::{Error as PasswordHashError, PasswordHasher, PasswordVerifier},
    Mode, Params, PasswordHashRef, Yescrypt,
};

use crate::error::{CasError, CasResult};

/// The smallest `cpu_memory_cost` (log₂ N) accepted when hashing.
pub const MIN_LOG_N: u8 = 10;
/// The largest `cpu_memory_cost` (log₂ N) accepted when hashing or found in a
/// stored hash being verified. With [`MAX_BLOCK_SIZE`] that is
/// 128 · 32 · 2^20 bytes = 4 GiB, the same ceiling as scrypt.
pub const MAX_LOG_N: u8 = 20;
/// The largest `block_size` (`r`) accepted when hashing or verifying. The
/// smallest is 1.
pub const MAX_BLOCK_SIZE: u32 = 32;
/// The largest `parallelism` (`p`) accepted when hashing or verifying. The
/// smallest is 1.
pub const MAX_PARALLELISM: u32 = 16;

/// yescrypt, the password hash in `/etc/shadow` on current Debian, Fedora and
/// Arch (`$y$` modular-crypt strings).
pub struct CASYescrypt;

impl CASYescrypt {
    /// Hashes a password with yescrypt's default parameters (N = 4096,
    /// r = 32, p = 1: 16 MiB, the reference implementation's defaults and what
    /// `mkpasswd -m yescrypt` uses) and a random 16-byte salt. Returns a `$y$`
    /// modular-crypt string that embeds the salt and parameters: store it as
    /// is and pass it to [`verify_password`](Self::verify_password).
    pub fn hash_password(password_to_hash: String) -> CasResult<String> {
        hash(&password_to_hash, Params::default())
    }

    /// Hashes a password with custom parameters and a random 16-byte salt.
    ///
    /// - `cpu_memory_cost`: log₂ of `N`, from [`MIN_LOG_N`] (10) to [`MAX_LOG_N`] (20).
    /// - `block_size`: `r`, from 1 to [`MAX_BLOCK_SIZE`] (32).
    /// - `parallelism`: `p`, from 1 to [`MAX_PARALLELISM`] (16).
    ///
    /// Memory use is about 128 · r · N bytes. Returns
    /// [`CasError::InvalidParameters`] for a parameter outside its range, so a
    /// caller-chosen cost can't exhaust memory.
    pub fn hash_password_customized(
        password_to_hash: String,
        cpu_memory_cost: u8,
        block_size: u32,
        parallelism: u32,
    ) -> CasResult<String> {
        if !(MIN_LOG_N..=MAX_LOG_N).contains(&cpu_memory_cost)
            || !(1..=MAX_BLOCK_SIZE).contains(&block_size)
            || !(1..=MAX_PARALLELISM).contains(&parallelism)
        {
            return Err(CasError::InvalidParameters);
        }
        let params = Params::new(Mode::default(), 1u64 << cpu_memory_cost, block_size, parallelism)
            .map_err(|_| CasError::InvalidParameters)?;
        hash(&password_to_hash, params)
    }

    /// Verifies a password against a `$y$` hash. Returns `Ok(true)` if the
    /// password matches and `Ok(false)` if it does not.
    ///
    /// The memory parameters come from the stored hash, so they are checked
    /// against the same upper bounds as hashing before any work is done.
    /// Returns [`CasError::InvalidParameters`] if `N` exceeds 2^[`MAX_LOG_N`],
    /// `r` exceeds [`MAX_BLOCK_SIZE`] or `p` exceeds [`MAX_PARALLELISM`], and
    /// [`CasError::PasswordHashingFailed`] if the string is not a well-formed
    /// yescrypt hash. Hashes below [`MIN_LOG_N`] still verify, so older hashes keep
    /// working.
    pub fn verify_password(hashed_password: String, password_to_verify: String) -> CasResult<bool> {
        let hash = PasswordHashRef::new(&hashed_password).map_err(|_| CasError::PasswordHashingFailed)?;
        if hash.id() != "y" {
            return Err(CasError::PasswordHashingFailed);
        }
        let params: Params = hash
            .fields()
            .next()
            .ok_or(CasError::PasswordHashingFailed)?
            .as_str()
            .parse()
            .map_err(|_| CasError::PasswordHashingFailed)?;
        if params.n() > 1u64 << MAX_LOG_N || params.r() > MAX_BLOCK_SIZE || params.p() > MAX_PARALLELISM {
            return Err(CasError::InvalidParameters);
        }
        // Only a wrong password is `Ok(false)`; a hash that can't be parsed
        // (say, with its digest field missing) is an error.
        match Yescrypt::default().verify_password(password_to_verify.as_bytes(), hash) {
            Ok(()) => Ok(true),
            Err(PasswordHashError::PasswordInvalid) => Ok(false),
            Err(_) => Err(CasError::PasswordHashingFailed),
        }
    }
}

/// Hashes with a random 16-byte salt from the OS RNG; an RNG failure is an
/// error, not a panic.
fn hash(password: &str, params: Params) -> CasResult<String> {
    Ok(Yescrypt::from(params)
        .hash_password(password.as_bytes())
        .map_err(|_| CasError::PasswordHashingFailed)?
        .to_string())
}
