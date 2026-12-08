//! More AEAD modes, each a unit struct implementing [`CASAeadSeal`]: the
//! extended-nonce XChaCha20-Poly1305 and XAES-256-GCM, the nonce-misuse
//! resistant AES-SIV, and AES-CCM, AES-EAX and AES-OCB3 for protocols that
//! require them.
//!
//! As with every [`CASAeadSeal`], `seal` draws the nonce from the operating
//! system's random number generator and returns `nonce || ciphertext || tag`
//! (AES-SIV: `nonce || tag || ciphertext`, its synthetic IV first), and `open`
//! takes that blob back. There are no caller-supplied-nonce functions.

use aes::{Aes128, Aes256};
use aes_gcm::aead::array::typenum::{Unsigned, U12, U16};
use aes_gcm::aead::KeySizeUser;

use crate::error::CasResult;
use crate::random::os_random::random_bytes;
use crate::symmetric::aead_helpers;
use crate::symmetric::cas_symmetric_encryption::CASAeadSeal;

/// XChaCha20-Poly1305: ChaCha20-Poly1305 with a 192-bit nonce, which is safe
/// to draw at random for any practical number of messages under one key.
/// 32-byte key, 24-byte nonce, 16-byte tag.
pub struct CASXChacha20Poly1305;

/// XAES-256-GCM (C2SP): AES-256-GCM with a 192-bit nonce, from which a
/// per-message key is derived, so random nonces are safe for any practical
/// number of messages. 32-byte key, 24-byte nonce, 16-byte tag.
pub struct CASXAES256Gcm;

/// AES-128-SIV (RFC 5297, CMAC-based), nonce-misuse resistant: reusing a
/// nonce reveals only whether two messages (with the same AAD) are equal.
/// It is deterministic for a given key, nonce and AAD, so `seal`'s random
/// nonce still matters. 32-byte key (two AES-128 keys), 16-byte nonce,
/// 16-byte tag (the synthetic IV, placed before the ciphertext).
pub struct CASAES128SivCmac;

/// AES-256-SIV (RFC 5297, CMAC-based); see [`CASAES128SivCmac`]. 64-byte key
/// (two AES-256 keys), 16-byte nonce, 16-byte tag.
pub struct CASAES256SivCmac;

/// AES-128-CCM (NIST SP 800-38C) with a 12-byte nonce and a 16-byte tag, as
/// in TLS 1.3's `TLS_AES_128_CCM_SHA256`. 16-byte key.
///
/// CCM's nonce length limits the message length: with a 12-byte nonce a
/// message can be at most 2^24 - 1 bytes (16 MiB). `seal` returns
/// [`CasError::EncryptionFailed`](crate::error::CasError::EncryptionFailed)
/// for a longer one.
pub struct CASAES128Ccm;

/// AES-256-CCM with a 12-byte nonce and a 16-byte tag (messages up to
/// 16 MiB; see [`CASAES128Ccm`]). 32-byte key.
pub struct CASAES256Ccm;

/// AES-128-EAX with a 16-byte nonce and a 16-byte tag. 16-byte key.
pub struct CASAES128Eax;

/// AES-256-EAX with a 16-byte nonce and a 16-byte tag. 32-byte key.
pub struct CASAES256Eax;

/// AES-128-OCB3 (RFC 7253) with a 12-byte nonce and a 16-byte tag. 16-byte
/// key.
pub struct CASAES128Ocb3;

/// AES-256-OCB3 (RFC 7253) with a 12-byte nonce and a 16-byte tag. 32-byte
/// key.
pub struct CASAES256Ocb3;

macro_rules! impl_aead_seal {
    ($($ty:ty => $aead:ty),* $(,)?) => {$(
        impl CASAeadSeal for $ty {
            const NONCE_LEN: usize = aead_helpers::nonce_len::<$aead>();
            const KEY_LEN: usize = <<$aead as KeySizeUser>::KeySize as Unsigned>::USIZE;

            fn seal(key: Vec<u8>, plaintext: Vec<u8>, aad: Option<Vec<u8>>) -> CasResult<Vec<u8>> {
                aead_helpers::seal::<$aead>(&key, &plaintext, aad.as_deref())
            }

            fn open(key: Vec<u8>, sealed: Vec<u8>, aad: Option<Vec<u8>>) -> CasResult<Vec<u8>> {
                aead_helpers::open::<$aead>(&key, &sealed, aad.as_deref())
            }
        }

        impl $ty {
            /// Generates a random key of [`KEY_LEN`](CASAeadSeal::KEY_LEN)
            /// bytes from the operating system's random number generator.
            ///
            /// The key is secret and owned by the caller, who must zeroize it
            /// when done. Returns [`CasError::RngFailed`](crate::error::CasError::RngFailed)
            /// if the random number generator fails.
            pub fn generate_key() -> CasResult<Vec<u8>> {
                random_bytes(<Self as CASAeadSeal>::KEY_LEN)
            }
        }
    )*};
}

impl_aead_seal! {
    CASXChacha20Poly1305 => chacha20poly1305::XChaCha20Poly1305,
    CASXAES256Gcm => xaes_256_gcm::Xaes256Gcm,
    CASAES128SivCmac => aes_siv::Aes128SivAead,
    CASAES256SivCmac => aes_siv::Aes256SivAead,
    CASAES128Ccm => ccm::Ccm<Aes128, U16, U12>,
    CASAES256Ccm => ccm::Ccm<Aes256, U16, U12>,
    CASAES128Eax => eax::Eax<Aes128>,
    CASAES256Eax => eax::Eax<Aes256>,
    CASAES128Ocb3 => ocb3::Ocb3<Aes128>,
    CASAES256Ocb3 => ocb3::Ocb3<Aes256>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_and_nonce_lengths() {
        // Not `key` / `nonce`: CodeQL treats arguments with those names as
        // key and nonce material, and these are lengths.
        fn check<A: CASAeadSeal>(key_len: usize, nonce_len: usize) {
            assert_eq!((A::KEY_LEN, A::NONCE_LEN), (key_len, nonce_len));
        }
        check::<CASXChacha20Poly1305>(32, 24);
        check::<CASXAES256Gcm>(32, 24);
        check::<CASAES128SivCmac>(32, 16);
        check::<CASAES256SivCmac>(64, 16);
        check::<CASAES128Ccm>(16, 12);
        check::<CASAES256Ccm>(32, 12);
        check::<CASAES128Eax>(16, 16);
        check::<CASAES256Eax>(32, 16);
        check::<CASAES128Ocb3>(16, 12);
        check::<CASAES256Ocb3>(32, 12);
    }
}
