#[cfg(test)]
mod random {
    use cas_lib::error::CasError;
    use cas_lib::kdf::cas_hkdf::{CASHkdfSha256, CASHKDF};
    use cas_lib::message::{
        cas_cmac::{CMACAES128, CMACAES256},
        cas_hmac::CASHMAC,
        cmac::CASCMAC,
        hmac::HMACSha256,
    };
    use cas_lib::random::os_random::{random_bytes, MAX_RANDOM_BYTES};

    #[test]
    fn lengths_up_to_the_cap() {
        for length in [0, 1, 32, 1000, 65_536, MAX_RANDOM_BYTES] {
            assert_eq!(random_bytes(length).unwrap().len(), length);
        }
        assert_eq!(MAX_RANDOM_BYTES, 1_048_576);
    }

    #[test]
    fn over_the_cap_is_invalid_parameters() {
        let err = random_bytes(MAX_RANDOM_BYTES + 1).unwrap_err();
        assert_eq!(err, CasError::InvalidParameters);
        assert_eq!(err.error_code(), 6);
    }

    #[test]
    fn rng_failed_has_code_14() {
        assert_eq!(CasError::RngFailed.error_code(), 14);
    }

    #[test]
    fn hmac_key_signs_and_verifies() {
        let key = random_bytes(32).unwrap();
        let message = b"message to authenticate".to_vec();
        let tag = HMACSha256::sign(key.clone(), message.clone()).unwrap();
        assert!(HMACSha256::verify(key, message.clone(), tag.clone()).unwrap());
        let other_key = random_bytes(32).unwrap();
        assert!(!HMACSha256::verify(other_key, message, tag).unwrap());
    }

    #[test]
    fn cmac_keys_sign_and_verify() {
        let message = b"message to authenticate".to_vec();

        let key = random_bytes(16).unwrap();
        let tag = CMACAES128::sign(key.clone(), message.clone()).unwrap();
        assert!(CMACAES128::verify(key, message.clone(), tag).unwrap());

        let key = random_bytes(32).unwrap();
        let tag = CMACAES256::sign(key.clone(), message.clone()).unwrap();
        assert!(CMACAES256::verify(key, message, tag).unwrap());
    }

    #[test]
    fn hkdf_salt_and_key() {
        let ikm = random_bytes(32).unwrap();
        let salt = random_bytes(32).unwrap();
        let a = CASHkdfSha256::derive(salt.clone(), ikm.clone(), b"a".to_vec(), 32).unwrap();
        let b = CASHkdfSha256::derive(salt, ikm, b"a".to_vec(), 32).unwrap();
        assert_eq!(a, b);
    }
}
