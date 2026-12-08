// The secret keys this module hands out and accepts are the "expanded"
// decapsulation keys. `ml-kem` 0.3 deprecated that encoding in favour of 64-byte
// seeds; it is kept here so keys stored by existing callers keep working.
#![allow(deprecated)]

use ml_kem::{
    Decapsulate, Encapsulate, ExpandedKeyEncoding, Kem, KeyExport, MlKem1024, MlKem512, MlKem768,
};
use sha3::{Digest, Sha3_256};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{CasError, CasResult};
use crate::pqc::cas_ml_kem::{CASMlKem, CASMlKem1024, CASMlKem512, CASMlKem768};
use crate::pqc::cas_pqc::{MlKemEncapResult, MlKemKeyPair};

/// Length of the seed `rho` at the end of an encapsulation key, after the
/// byte-encoded polynomial vector (384 * k bytes).
const RHO_LEN: usize = 32;
/// Length of `H(ek)`, and of `z`, in a decapsulation key.
const HASH_LEN: usize = 32;
/// The ML-KEM field modulus.
const MLKEM_Q: u16 = 3329;

/// FIPS 203 section 7.2 encapsulation key check (modulus check): every 12-bit
/// coefficient of the encoded polynomial vector must be reduced modulo q. The
/// `ml-kem` crate does not perform this check when decoding a key.
///
/// `public_key` must already have the parameter set's length.
pub(crate) fn encapsulation_key_is_valid(public_key: &[u8]) -> bool {
    public_key[..public_key.len() - RHO_LEN].chunks_exact(3).all(|chunk| {
        let low = u16::from(chunk[0]) | (u16::from(chunk[1] & 0x0f) << 8);
        let high = u16::from(chunk[1] >> 4) | (u16::from(chunk[2]) << 4);
        low < MLKEM_Q && high < MLKEM_Q
    })
}

/// FIPS 203 section 7.3 decapsulation key check (hash check): the hash stored
/// in the key must equal SHA3-256 of the encapsulation key embedded in it. The
/// key is laid out as `dk_pke (384k) || ek (384k + 32) || H(ek) (32) || z (32)`.
///
/// `secret_key` must already have the length that goes with an encapsulation
/// key of `public_key_len` bytes.
fn decapsulation_key_is_valid(secret_key: &[u8], public_key_len: usize) -> bool {
    let ek_offset = public_key_len - RHO_LEN;
    let hash_offset = ek_offset + public_key_len;
    let embedded_key = &secret_key[ek_offset..hash_offset];
    let stored_hash = &secret_key[hash_offset..hash_offset + HASH_LEN];
    Sha3_256::digest(embedded_key).as_slice() == stored_hash
}

// `ml-kem` keeps the trait its key types are generic over private, so the
// `CASMlKem` impls are generated per parameter set, over the concrete type
// aliases in `ml_kem::ml_kem_512`, `ml_kem_768` and `ml_kem_1024`.
macro_rules! impl_cas_ml_kem {
    ($($ty:ty => $params:ty, $module:ident, k = $k:literal, ciphertext = $ct_len:literal);* $(;)?) => {$(
        impl CASMlKem for $ty {
            const PUBLIC_KEY_LEN: usize = 384 * $k + RHO_LEN;
            const SECRET_KEY_LEN: usize = 384 * $k + Self::PUBLIC_KEY_LEN + 2 * HASH_LEN;
            const CIPHERTEXT_LEN: usize = $ct_len;

            fn generate_key_pair() -> MlKemKeyPair {
                // `DecapsulationKey` zeroizes itself on drop.
                let (dk, ek) = <$params as Kem>::generate_keypair();
                let mut expanded = dk.to_expanded_bytes();
                let secret_key = expanded.to_vec();
                expanded.as_mut_slice().zeroize();
                MlKemKeyPair {
                    secret_key,
                    public_key: ek.to_bytes().to_vec(),
                }
            }

            fn encapsulate(public_key: Vec<u8>) -> CasResult<MlKemEncapResult> {
                if public_key.len() != Self::PUBLIC_KEY_LEN {
                    return Err(CasError::InvalidKey);
                }
                if !encapsulation_key_is_valid(&public_key) {
                    return Err(CasError::InvalidKey);
                }
                let ek_bytes = public_key.as_slice().try_into().map_err(|_| CasError::InvalidKey)?;
                let ek = ml_kem::$module::EncapsulationKey::new(&ek_bytes)
                    .map_err(|_| CasError::InvalidKey)?;
                let (ct, mut ss) = ek.encapsulate();
                let shared_secret = ss.to_vec();
                ss.as_mut_slice().zeroize();
                Ok(MlKemEncapResult {
                    ciphertext: ct.to_vec(),
                    shared_secret,
                })
            }

            fn decapsulate(secret_key: Vec<u8>, ciphertext: Vec<u8>) -> CasResult<Vec<u8>> {
                let secret_key = Zeroizing::new(secret_key);
                if secret_key.len() != Self::SECRET_KEY_LEN {
                    return Err(CasError::InvalidKey);
                }
                if ciphertext.len() != Self::CIPHERTEXT_LEN {
                    return Err(CasError::InvalidInput);
                }
                if !decapsulation_key_is_valid(&secret_key, Self::PUBLIC_KEY_LEN) {
                    return Err(CasError::InvalidKey);
                }

                let mut dk_bytes: ml_kem::$module::ExpandedDecapsulationKey =
                    secret_key.as_slice().try_into().map_err(|_| CasError::InvalidKey)?;
                let dk = ml_kem::$module::DecapsulationKey::from_expanded_bytes(&dk_bytes);
                dk_bytes.as_mut_slice().zeroize();
                let dk = dk.map_err(|_| CasError::InvalidKey)?;

                let ct: ml_kem::$module::Ciphertext =
                    ciphertext.as_slice().try_into().map_err(|_| CasError::InvalidInput)?;

                let mut ss = dk.decapsulate(&ct);
                let shared_secret = ss.to_vec();
                ss.as_mut_slice().zeroize();
                Ok(shared_secret)
            }
        }
    )*};
}

impl_cas_ml_kem! {
    CASMlKem512 => MlKem512, ml_kem_512, k = 2, ciphertext = 768;
    CASMlKem768 => MlKem768, ml_kem_768, k = 3, ciphertext = 1088;
    CASMlKem1024 => MlKem1024, ml_kem_1024, k = 4, ciphertext = 1568;
}

/// Generates an ML-KEM-1024 key pair.
#[deprecated(note = "use `<CASMlKem1024 as CASMlKem>::generate_key_pair`")]
pub fn ml_kem_1024_generate() -> MlKemKeyPair {
    <CASMlKem1024 as CASMlKem>::generate_key_pair()
}

/// Encapsulates to an ML-KEM-1024 public key.
#[deprecated(note = "use `<CASMlKem1024 as CASMlKem>::encapsulate`")]
pub fn ml_kem_1024_encapsulate(public_key: Vec<u8>) -> CasResult<MlKemEncapResult> {
    <CASMlKem1024 as CASMlKem>::encapsulate(public_key)
}

/// Decapsulates an ML-KEM-1024 ciphertext.
#[deprecated(note = "use `<CASMlKem1024 as CASMlKem>::decapsulate`")]
pub fn ml_kem_1024_decapsulate(secret_key: Vec<u8>, ciphertext: Vec<u8>) -> CasResult<Vec<u8>> {
    <CASMlKem1024 as CASMlKem>::decapsulate(secret_key, ciphertext)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The constants match FIPS 203 table 3 and what the `ml-kem` crate
    /// actually produces.
    #[test]
    fn lengths_match_fips_203() {
        fn check<M: CASMlKem>(ek: usize, dk: usize, ct: usize) {
            assert_eq!((M::PUBLIC_KEY_LEN, M::SECRET_KEY_LEN, M::CIPHERTEXT_LEN), (ek, dk, ct));
            let keys = M::generate_key_pair();
            assert_eq!((keys.public_key.len(), keys.secret_key.len()), (ek, dk));
            let encap = M::encapsulate(keys.public_key).unwrap();
            assert_eq!(encap.ciphertext.len(), ct);
            assert_eq!(encap.shared_secret.len(), M::SHARED_SECRET_LEN);
        }
        check::<CASMlKem512>(800, 1632, 768);
        check::<CASMlKem768>(1184, 2400, 1088);
        check::<CASMlKem1024>(1568, 3168, 1568);
    }
}
