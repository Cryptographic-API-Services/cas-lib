use x_wing::{
    Ciphertext, Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey, Kem, KeyExport,
    XWingKem, DECAPSULATION_KEY_SIZE,
};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{CasError, CasResult};
use crate::pqc::cas_ml_kem::{CASMlKem, CASMlKem768};
use crate::pqc::cas_pqc::{MlKemEncapResult, MlKemKeyPair};
use crate::pqc::cas_x_wing::{CASXWing, CASXWingKem};
use crate::pqc::ml_kem::encapsulation_key_is_valid;

impl CASXWingKem for CASXWing {
    fn generate_key_pair() -> MlKemKeyPair {
        // `DecapsulationKey` zeroizes its seed on drop.
        let (dk, ek) = XWingKem::generate_keypair();
        MlKemKeyPair {
            secret_key: dk.as_bytes().to_vec(),
            public_key: ek.to_bytes().to_vec(),
        }
    }

    fn encapsulate(public_key: Vec<u8>) -> CasResult<MlKemEncapResult> {
        if public_key.len() != Self::PUBLIC_KEY_LEN {
            return Err(CasError::InvalidKey);
        }
        // The key is the ML-KEM-768 encapsulation key followed by the 32-byte
        // X25519 public key; the `ml-kem` crate skips the FIPS 203 check.
        if !encapsulation_key_is_valid(&public_key[..CASMlKem768::PUBLIC_KEY_LEN]) {
            return Err(CasError::InvalidKey);
        }
        let ek = EncapsulationKey::try_from(public_key.as_slice()).map_err(|_| CasError::InvalidKey)?;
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
        let seed: Zeroizing<[u8; DECAPSULATION_KEY_SIZE]> = Zeroizing::new(
            secret_key.as_slice().try_into().map_err(|_| CasError::InvalidKey)?,
        );
        let ct = Ciphertext::try_from(ciphertext.as_slice()).map_err(|_| CasError::InvalidInput)?;
        let dk = DecapsulationKey::from(*seed);
        let mut ss = dk.decapsulate(&ct);
        let shared_secret = ss.to_vec();
        ss.as_mut_slice().zeroize();
        Ok(shared_secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x_wing::Decapsulator;

    #[test]
    fn lengths_match_the_draft() {
        assert_eq!(x_wing::ENCAPSULATION_KEY_SIZE, CASXWing::PUBLIC_KEY_LEN);
        assert_eq!(x_wing::DECAPSULATION_KEY_SIZE, CASXWing::SECRET_KEY_LEN);
        assert_eq!(x_wing::CIPHERTEXT_SIZE, CASXWing::CIPHERTEXT_LEN);
        let keys = CASXWing::generate_key_pair();
        assert_eq!((keys.public_key.len(), keys.secret_key.len()), (1216, 32));
        // The public key is the one the seed derives.
        let seed: [u8; 32] = keys.secret_key.as_slice().try_into().unwrap();
        assert_eq!(DecapsulationKey::from(seed).encapsulation_key().to_bytes().to_vec(), keys.public_key);
    }
}
