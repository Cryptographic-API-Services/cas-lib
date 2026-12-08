use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

use super::cas_x963::{CASX963Kdf, CASX963KdfSha256, CASX963KdfSha512};
use crate::error::{CasError, CasResult};

macro_rules! impl_x963 {
    ($($ty:ty => $hash:ty, $hash_len:literal);* $(;)?) => {$(
        impl CASX963Kdf for $ty {
            const HASH_LEN: usize = $hash_len;

            fn derive(shared_secret: Vec<u8>, shared_info: Vec<u8>, length: usize) -> CasResult<Vec<u8>> {
                let shared_secret = Zeroizing::new(shared_secret);
                if shared_secret.is_empty() {
                    return Err(CasError::InvalidKey);
                }
                if length == 0 || length > Self::MAX_OUTPUT_LEN {
                    return Err(CasError::InvalidParameters);
                }
                // Zeroized if derivation fails partway; moved out without a copy.
                let mut key = Zeroizing::new(vec![0u8; length]);
                ansi_x963_kdf::derive_key_into::<$hash>(&shared_secret, &shared_info, &mut key)
                    .map_err(|_| CasError::InvalidParameters)?;
                Ok(std::mem::take(&mut *key))
            }
        }
    )*};
}

impl_x963! {
    CASX963KdfSha256 => Sha256, 32;
    CASX963KdfSha512 => Sha512, 64;
}
