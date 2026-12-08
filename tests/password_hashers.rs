#[cfg(test)]
mod password_hashers {
    use std::path::Path;
    use cas_lib::{
        error::CasError,
        password_hashers::{
            argon2::{self, CASArgon, KDF_SALT_LENGTH, MIN_SALT_LENGTH},
            bcrypt::{CASBCrypt, BCRYPT_MAX_COST, BCRYPT_MAX_PASSWORD_BYTES, BCRYPT_MIN_COST},
            pbkdf2,
            scrypt::{self, CASScrypt},
        },
        symmetric::{
            aes::{CASAES128, CASAES256},
            cas_symmetric_encryption::{CASAES128Encryption, CASAES256Encryption},
        },
    };
    /// A fresh 20-character alphanumeric password for tests whose outcome does not
    /// depend on its value. Each byte from the OS random number generator is mapped
    /// onto the 62-character alphabet; the slight modulo bias is fine for test data.
    fn random_password() -> String {
        const ALPHANUMERIC: &[u8] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        random_salt(20)
            .into_iter()
            .map(|b| char::from(ALPHANUMERIC[usize::from(b) % ALPHANUMERIC.len()]))
            .collect()
    }

    /// A fresh salt of `len` bytes for tests whose outcome does not depend on its value.
    fn random_salt(len: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; len];
        getrandom::fill(&mut bytes).expect("getrandom failure");
        bytes
    }

    #[test]
    pub fn argon2_hash_with_parameters() {
        let password = random_password();
        let hash = CASArgon::hash_password_parameters(1024, 5, 5, password.clone()).unwrap();
        let verification = CASArgon::verify_password(hash, password).unwrap();
        assert_eq!(true, verification);
    }

    #[test]
    pub fn argon2_memory_cost_overflow_is_rejected() {
        // memory_cost is in MiB and multiplied by 1024. 4_194_304 * 1024 wraps to 0 and
        // 4_194_305 * 1024 wraps to 1024 (1 MiB) in release builds; both must be errors,
        // never a panic or a silently weaker hash.
        for memory_cost in [4_194_304, 4_194_305, u32::MAX] {
            assert_eq!(
                CASArgon::hash_password_parameters(memory_cost, 1, 1, random_password()),
                Err(CasError::InvalidParameters),
                "memory_cost {memory_cost} MiB was accepted"
            );
        }
    }

    #[test]
    pub fn argon2_memory_cost_is_in_mebibytes() {
        let hash = CASArgon::hash_password_parameters(19, 1, 1, random_password()).unwrap();
        assert!(hash.contains("m=19456,"), "19 MiB should be stored as m=19456 KiB: {hash}");
    }

    #[test]
    pub fn argon2_rejects_parameters_outside_bounds() {
        let cases = [
            (argon2::MIN_MEMORY_COST_MIB - 1, 1, 1),
            (argon2::MAX_MEMORY_COST_MIB + 1, 1, 1),
            (argon2::MIN_MEMORY_COST_MIB, 0, 1),
            (argon2::MIN_MEMORY_COST_MIB, argon2::MAX_ITERATIONS + 1, 1),
            (argon2::MIN_MEMORY_COST_MIB, 1, 0),
            (argon2::MIN_MEMORY_COST_MIB, 1, argon2::MAX_PARALLELISM + 1),
        ];
        for (m, t, p) in cases {
            assert_eq!(
                CASArgon::hash_password_parameters(m, t, p, random_password()),
                Err(CasError::InvalidParameters),
                "accepted m={m} MiB, t={t}, p={p}"
            );
        }
    }

    #[test]
    pub fn argon2_bounds_are_documented_values() {
        assert_eq!(
            (argon2::MIN_MEMORY_COST_MIB, argon2::MAX_MEMORY_COST_MIB),
            (19, 4096)
        );
        assert_eq!((argon2::MIN_ITERATIONS, argon2::MAX_ITERATIONS), (1, 10));
        assert_eq!((argon2::MIN_PARALLELISM, argon2::MAX_PARALLELISM), (1, 16));
    }

    #[test]
    pub fn argon2_verify_rejects_hashes_over_the_bounds_before_hashing() {
        // A stored hash chooses its own cost. These would ask for 4 TiB of memory, a
        // huge iteration count or parallelism; verify must refuse them up front.
        let salt = "c29tZXNhbHRzb21lc2FsdA";
        let digest = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        for params in [
            format!("m={},t=1,p=1", (argon2::MAX_MEMORY_COST_MIB + 1) * 1024),
            format!("m=19456,t={},p=1", argon2::MAX_ITERATIONS + 1),
            format!("m=19456,t=1,p={}", argon2::MAX_PARALLELISM + 1),
            "m=4294967295,t=4294967295,p=255".to_string(),
        ] {
            let hostile = format!("$argon2id$v=19${params}${salt}${digest}");
            assert_eq!(
                CASArgon::verify_password(hostile.clone(), random_password()),
                Err(CasError::InvalidParameters),
                "verified {hostile}"
            );
        }
    }

    #[test]
    pub fn argon2_verify_still_accepts_hashes_below_the_hashing_minimums() {
        // Older hashes may use less memory than MIN_MEMORY_COST_MIB; they must verify.
        use ::argon2::{Algorithm, Argon2, Params, PasswordHasher, Version};
        let password = random_password();
        let weak = Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(8 * 1024, 1, 1, None).unwrap())
            .hash_password(password.as_bytes())
            .unwrap()
            .to_string();
        assert!(CASArgon::verify_password(weak.clone(), password).unwrap());
        assert!(!CASArgon::verify_password(weak, random_password()).unwrap());
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// Argon2id v0x13, m = 19456 KiB, t = 2, p = 1, salt = 00..0f. Expected values
    /// from the libargon2 reference implementation (argon2-cffi `hash_secret_raw`).
    /// They pin the KDF parameters: a key derived from a stored salt must never change.
    #[test]
    pub fn argon2_derive_with_salt_known_answer() {
        let password = b"correct horse battery staple".to_vec();
        let salt: Vec<u8> = (0u8..16).collect();
        assert_eq!(
            CASArgon::derive_aes_128_key_with_salt(password.clone(), salt.clone()).unwrap(),
            hex("911d4ab546d03a49b9d668aa5f1619cd")
        );
        assert_eq!(
            CASArgon::derive_aes_256_key_with_salt(password, salt).unwrap(),
            hex("818259b6310026a8e0dbac5d2e6927abcfdb07b32258fac4f61b18b80f929085")
        );
    }

    #[test]
    pub fn argon2_derive_with_salt_rederives_the_same_key() {
        let password = random_password().into_bytes();
        let salt = CASArgon::generate_salt();
        assert_eq!(salt.len(), KDF_SALT_LENGTH);
        let key = CASArgon::derive_aes_256_key_with_salt(password.clone(), salt.clone()).unwrap();
        let again = CASArgon::derive_aes_256_key_with_salt(password.clone(), salt).unwrap();
        assert_eq!(key, again);

        // A different salt, or a different password, gives a different key.
        let other_salt = CASArgon::derive_aes_256_key_with_salt(password, CASArgon::generate_salt()).unwrap();
        assert_ne!(key, other_salt);

        let nonce = CASAES256::generate_nonce();
        let encrypted = CASAES256::encrypt_plaintext(key, nonce.clone(), b"hello".to_vec()).unwrap();
        assert_eq!(CASAES256::decrypt_ciphertext(again, nonce, encrypted).unwrap(), b"hello");
    }

    #[test]
    pub fn argon2_generate_salt_is_random_and_kdf_salt_length() {
        let first = CASArgon::generate_salt();
        let second = CASArgon::generate_salt();
        assert_eq!(first.len(), KDF_SALT_LENGTH);
        assert_eq!(second.len(), KDF_SALT_LENGTH);
        assert_ne!(first, second);
    }

    #[test]
    pub fn argon2_derive_with_salt_rejects_short_salt() {
        // A random salt one byte too short.
        let mut short = CASArgon::generate_salt();
        short.truncate(MIN_SALT_LENGTH - 1);
        assert!(matches!(
            CASArgon::derive_aes_128_key_with_salt(b"pw".to_vec(), short.clone()),
            Err(CasError::InvalidParameters)
        ));
        assert!(matches!(
            CASArgon::derive_aes_256_key_with_salt(b"pw".to_vec(), short),
            Err(CasError::InvalidParameters)
        ));
        let mut exact = CASArgon::generate_salt();
        exact.truncate(MIN_SALT_LENGTH);
        assert!(CASArgon::derive_aes_128_key_with_salt(b"pw".to_vec(), exact).is_ok());
    }

    #[test]
    #[allow(deprecated)]
    pub fn argon2_derive_aes_128_and_encrypt() {
        let password = random_password().into_bytes();
        let key = CASArgon::derive_aes_128_key(password).unwrap();
        let nonce = CASAES128::generate_nonce();
        let path = Path::new("tests/test.docx");
        let file_bytes: Vec<u8> = std::fs::read(path).unwrap();

        let encrypted = CASAES128::encrypt_plaintext(key.clone(), nonce.clone(), file_bytes.clone()).unwrap();
        let decrypted = CASAES128::decrypt_ciphertext(key, nonce, encrypted).unwrap();
        assert_eq!(file_bytes, decrypted);
    }

    #[test]
    #[allow(deprecated)]
    pub fn argon2_derive_aes_256_and_encrypt() {
        let password = random_password().into_bytes();
        let key = CASArgon::derive_aes_256_key(password).unwrap();
        let nonce = CASAES128::generate_nonce();
        let path = Path::new("tests/test.docx");
        let file_bytes: Vec<u8> = std::fs::read(path).unwrap();

        let encrypted = CASAES256::encrypt_plaintext(key.clone(), nonce.clone(), file_bytes.clone()).unwrap();
        let decrypted = CASAES256::decrypt_ciphertext(key, nonce, encrypted).unwrap();
        assert_eq!(file_bytes, decrypted);
    }

    #[test]
    pub fn argon2_hash_password() {
        let password = random_password();
        let hash = CASArgon::hash_password(password.clone()).unwrap();
        let verification = CASArgon::verify_password(hash, password).unwrap();
        assert_eq!(true, verification);
    }

    /// PHC strings made by cas-lib 0.7.1 (`argon2` 0.5.3 / `scrypt` 0.11.0, `password-hash`
    /// 0.5) from the password below. Hashes stored by earlier releases must keep verifying
    /// after the move to `password-hash` 0.6.
    const COMPAT_PASSWORD: &str = "correct horse battery staple";
    const ARGON2_HASH_FROM_0_7: &str = "$argon2id$v=19$m=19456,t=2,p=1$E2dTu7riGIydQy598q/Dgg$vASV7ismJs/pOUy9jYDv0QcHyIsa2dpjl2WW8V65V5M";
    const ARGON2_PARAMETERS_HASH_FROM_0_7: &str = "$argon2id$v=19$m=19456,t=2,p=1$aIBUf5HTZQj3JRv6WHVptA$kxRUG9xATda+N8mOv2hLbQH2OibfcgP3Q6TyN5UZx1w";
    const SCRYPT_HASH_FROM_0_7: &str = "$scrypt$ln=17,r=8,p=1$mxOjLUfBVXvNm795PPCdtg$bJVsGbuFqHEMrtpHJLjDhFrxZrXoQtgO4ExWnXjin10";
    const SCRYPT_CUSTOMIZED_HASH_FROM_0_7: &str = "$scrypt$ln=10,r=8,p=1$KZzIPdmajsf/5EMVUs3SuA$BlrXt7ri5m9zJ4Zy7lj7pUCEvQc7Tg1AfgoBb7/+77k";

    #[test]
    pub fn argon2_verifies_hashes_from_earlier_releases() {
        for hash in [ARGON2_HASH_FROM_0_7, ARGON2_PARAMETERS_HASH_FROM_0_7] {
            assert!(CASArgon::verify_password(hash.to_string(), COMPAT_PASSWORD.to_string()).unwrap(), "{hash}");
            assert!(!CASArgon::verify_password(hash.to_string(), "correct horse battery stapler".to_string()).unwrap(), "{hash}");
        }
    }

    #[test]
    pub fn scrypt_verifies_hashes_from_earlier_releases() {
        for hash in [SCRYPT_HASH_FROM_0_7, SCRYPT_CUSTOMIZED_HASH_FROM_0_7] {
            assert!(CASScrypt::verify_password(hash.to_string(), COMPAT_PASSWORD.to_string()).unwrap(), "{hash}");
            assert!(!CASScrypt::verify_password(hash.to_string(), "correct horse battery stapler".to_string()).unwrap(), "{hash}");
        }
    }

    /// The default cost parameters, output length (32 bytes = 43 "B64" chars) and salt
    /// length (16 bytes = 22 chars) must not change with a dependency upgrade.
    #[test]
    pub fn default_parameters_are_unchanged() {
        let fields = |hash: &str| hash.split('$').map(str::to_string).collect::<Vec<_>>();

        let argon2 = fields(&CASArgon::hash_password(random_password()).unwrap());
        assert_eq!(&argon2[1..4], ["argon2id", "v=19", "m=19456,t=2,p=1"]);
        assert_eq!((argon2[4].len(), argon2[5].len()), (22, 43));

        let scrypt = fields(&CASScrypt::hash_password(random_password()).unwrap());
        assert_eq!(&scrypt[1..3], ["scrypt", "ln=17,r=8,p=1"]);
        assert_eq!((scrypt[3].len(), scrypt[4].len()), (22, 43));

        let customized = fields(&CASScrypt::hash_password_customized(random_password(), 10, 4, 2).unwrap());
        assert_eq!(&customized[1..3], ["scrypt", "ln=10,r=4,p=2"]);
        assert_eq!((customized[3].len(), customized[4].len()), (22, 43));
    }

    #[test]
    pub fn scrypt_hash_password() {
        let password = random_password();
        let hash = CASScrypt::hash_password(password.clone()).unwrap();
        let verification = CASScrypt::verify_password(hash, password).unwrap();
        assert_eq!(true, verification);
    }

    #[test]
    pub fn scrypt_hash_password_customized() {
        let password = random_password();
        let hash = CASScrypt::hash_password_customized(password.clone(), 17, 8, 1).unwrap();
        let verification = CASScrypt::verify_password(hash, password).unwrap();
        assert_eq!(true, verification);
    }

    #[test]
    pub fn scrypt_rejects_parameters_outside_bounds() {
        let cases = [
            (scrypt::MIN_LOG_N - 1, 8, 1),
            (scrypt::MAX_LOG_N + 1, 8, 1),
            (40, 8, 1), // 128 PiB, from the issue
            (scrypt::MIN_LOG_N, 0, 1),
            (scrypt::MIN_LOG_N, scrypt::MAX_BLOCK_SIZE + 1, 1),
            (scrypt::MIN_LOG_N, 8, 0),
            (scrypt::MIN_LOG_N, 8, scrypt::MAX_PARALLELISM + 1),
        ];
        for (log_n, r, p) in cases {
            assert_eq!(
                CASScrypt::hash_password_customized(random_password(), log_n, r, p),
                Err(CasError::InvalidParameters),
                "accepted log_n={log_n}, r={r}, p={p}"
            );
        }
    }

    #[test]
    pub fn scrypt_accepts_the_bounds_themselves() {
        let password = random_password();
        let hash = CASScrypt::hash_password_customized(password.clone(), scrypt::MIN_LOG_N, 1, 1).unwrap();
        assert!(CASScrypt::verify_password(hash, password).unwrap());
        assert_eq!((scrypt::MIN_LOG_N, scrypt::MAX_LOG_N), (10, 20));
        assert_eq!((scrypt::MAX_BLOCK_SIZE, scrypt::MAX_PARALLELISM), (32, 16));
    }

    #[test]
    pub fn scrypt_verify_rejects_hashes_over_the_bounds_before_hashing() {
        let salt = "c29tZXNhbHRzb21lc2FsdA";
        let digest = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        for params in [
            format!("ln={},r=8,p=1", scrypt::MAX_LOG_N + 1),
            format!("ln=17,r={},p=1", scrypt::MAX_BLOCK_SIZE + 1),
            format!("ln=17,r=8,p={}", scrypt::MAX_PARALLELISM + 1),
            "ln=40,r=8,p=1".to_string(),
        ] {
            let hostile = format!("$scrypt${params}${salt}${digest}");
            assert_eq!(
                CASScrypt::verify_password(hostile.clone(), random_password()),
                Err(CasError::InvalidParameters),
                "verified {hostile}"
            );
        }
    }

    #[test]
    pub fn bcrypt_rejects_costs_outside_bounds() {
        for cost in [0, 4, BCRYPT_MIN_COST - 1, BCRYPT_MAX_COST + 1, 31] {
            assert_eq!(
                CASBCrypt::hash_password_customized(random_password(), cost),
                Err(CasError::InvalidParameters),
                "accepted cost {cost}"
            );
        }
        assert_eq!((BCRYPT_MIN_COST, BCRYPT_MAX_COST), (10, 16));
    }

    #[test]
    pub fn bcrypt_verify_rejects_costs_over_the_maximum_before_hashing() {
        // A $2b$31$ hash would take hours to check. It must be refused immediately.
        let hostile = format!(
            "$2b${:02}$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie",
            BCRYPT_MAX_COST + 1
        );
        assert_eq!(
            CASBCrypt::verify_password(hostile, random_password()),
            Err(CasError::InvalidParameters)
        );
        let hours = "$2b$31$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie".to_string();
        assert_eq!(
            CASBCrypt::verify_password(hours, random_password()),
            Err(CasError::InvalidParameters)
        );
    }

    #[test]
    pub fn bcrypt_hash_password() {
        let password = random_password();
        let hash = CASBCrypt::hash_password(password.clone()).unwrap();
        let verification = CASBCrypt::verify_password(hash, password).unwrap();
        assert_eq!(true, verification);
    }

    #[test]
    pub fn bcrypt_hash_password_customized() {
        let password = random_password();
        let hash = CASBCrypt::hash_password_customized(password.clone(), 12).unwrap();
        let verification = CASBCrypt::verify_password(hash, password).unwrap();
        assert_eq!(true, verification);
    }

    #[test]
    pub fn bcrypt_accepts_72_byte_password() {
        let password = "x".repeat(BCRYPT_MAX_PASSWORD_BYTES);
        assert_eq!(password.len(), 72);
        let hash = CASBCrypt::hash_password_customized(password.clone(), BCRYPT_MIN_COST).unwrap();
        assert!(CASBCrypt::verify_password(hash.clone(), password).unwrap());
        // Changing the last of the 72 bytes changes the result: no byte is dropped.
        let last_byte_differs = format!("{}y", "x".repeat(71));
        assert!(!CASBCrypt::verify_password(hash, last_byte_differs).unwrap());
    }

    #[test]
    pub fn bcrypt_accepts_72_byte_multibyte_password() {
        // 24 three-byte characters: 24 chars, 72 bytes.
        let password = "€".repeat(24);
        assert_eq!(password.len(), 72);
        let hash = CASBCrypt::hash_password_customized(password.clone(), BCRYPT_MIN_COST).unwrap();
        assert!(CASBCrypt::verify_password(hash, password).unwrap());
    }

    #[test]
    pub fn bcrypt_rejects_73_byte_password_on_hash() {
        let password = "x".repeat(73);
        assert_eq!(
            CASBCrypt::hash_password(password.clone()),
            Err(CasError::InvalidParameters)
        );
        assert_eq!(
            CASBCrypt::hash_password_customized(password, BCRYPT_MIN_COST),
            Err(CasError::InvalidParameters)
        );
        // The limit is in bytes: 25 three-byte characters is 75 bytes.
        assert_eq!(
            CASBCrypt::hash_password_customized("€".repeat(25), BCRYPT_MIN_COST),
            Err(CasError::InvalidParameters)
        );
    }

    #[test]
    pub fn bcrypt_rejects_73_byte_password_on_verify() {
        let hash = CASBCrypt::hash_password_customized(random_password(), BCRYPT_MIN_COST).unwrap();
        assert_eq!(
            CASBCrypt::verify_password(hash, "x".repeat(73)),
            Err(CasError::InvalidParameters)
        );
    }

    #[test]
    pub fn bcrypt_passwords_sharing_first_72_bytes_are_not_equal() {
        let prefix = "x".repeat(72);
        let first = format!("{}first", prefix);
        let second = format!("{}second", prefix);

        // Neither long password can be hashed, so they cannot collide.
        assert_eq!(
            CASBCrypt::hash_password_customized(first, BCRYPT_MIN_COST),
            Err(CasError::InvalidParameters)
        );

        // A long password no longer verifies against a hash of its first 72 bytes.
        let prefix_hash = CASBCrypt::hash_password_customized(prefix.clone(), BCRYPT_MIN_COST).unwrap();
        assert!(CASBCrypt::verify_password(prefix_hash.clone(), prefix).unwrap());
        assert_eq!(
            CASBCrypt::verify_password(prefix_hash, second),
            Err(CasError::InvalidParameters)
        );
    }

    #[test]
    pub fn bcrypt_verifies_hash_from_truncating_version() {
        // bcrypt of "x" * 100 with cost 5, made by a truncating implementation
        // (the vector from the `bcrypt` crate's own tests, produced with Python's
        // bcrypt). It is the hash of the first 72 bytes, so the 72-byte password
        // still verifies while the original 100-byte input is now rejected.
        let legacy_hash = "$2a$05$......................YgIDy4hFBdVlc/6LHnD9mX488r9cLd2".to_string();
        assert!(CASBCrypt::verify_password(legacy_hash.clone(), "x".repeat(72)).unwrap());
        assert!(!CASBCrypt::verify_password(legacy_hash.clone(), "x".repeat(71)).unwrap());
        assert_eq!(
            CASBCrypt::verify_password(legacy_hash, "x".repeat(100)),
            Err(CasError::InvalidParameters)
        );
    }

    #[test]
    pub fn bcrypt_verifies_hash_created_before_length_check() {
        // Earlier versions of this crate hashed with plain `bcrypt::hash`.
        let password = random_password();
        let wrong_password = random_password();
        assert_ne!(password, wrong_password);
        let old_hash = bcrypt::hash(&password, 4).unwrap();
        assert!(CASBCrypt::verify_password(old_hash.clone(), password).unwrap());
        assert!(!CASBCrypt::verify_password(old_hash, wrong_password).unwrap());

        // Hashes made elsewhere (Python's bcrypt, from the `bcrypt` crate's tests). Known-answer
        // vectors live in tests/data/, like the other algorithms' test vectors.
        let vectors = std::fs::read_to_string("tests/data/bcrypt/known_answers.txt").unwrap();
        let mut checked = 0;
        for line in vectors.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let (password, hash) = line.split_once(' ').expect("each vector is `<password> <hash>`");
            assert!(
                CASBCrypt::verify_password(hash.to_string(), password.to_string()).unwrap(),
                "known-answer hash {hash} did not verify"
            );
            checked += 1;
        }
        assert!(checked > 0, "no bcrypt known-answer vectors found");
    }

    fn hex_to_bytes(hex: &str) -> Vec<u8> {
        let hex = hex.trim();
        assert_eq!(hex.len() % 2, 0, "hex input must have an even number of characters");

        let mut out = Vec::with_capacity(hex.len() / 2);
        for i in (0..hex.len()).step_by(2) {
            let byte = u8::from_str_radix(&hex[i..i + 2], 16).expect("invalid hex digit");
            out.push(byte);
        }

        out
    }

    macro_rules! pbkdf2_vectors {
        ($($password:expr, $salt:expr, $rounds:expr, $expected_hex:expr;)*) => {
            $(
                let derived = pbkdf2::derivation_with_salt($password.to_vec(), $rounds, $salt.to_vec()).unwrap();
                assert_eq!(
                    derived,
                    hex_to_bytes($expected_hex),
                    "PBKDF2-HMAC-SHA3-256 mismatch for password {:?}, salt {:?}, iterations {}",
                    $password,
                    $salt,
                    $rounds
                );
            )*
        };
    }

    // PBKDF2-HMAC-SHA3-256 known answers at the minimum iteration count and salt length, in the
    // style of RFC 6070 (https://www.rfc-editor.org/rfc/rfc6070). The expected values were
    // computed independently with OpenSSL through Python's
    // `hashlib.pbkdf2_hmac("sha3_256", password, salt, iterations)`, so they also pin the PRF:
    // keys derived before the minimums were introduced stay derivable.
    #[test]
    pub fn pbkdf2_sha3_known_answer_vectors() {
        pbkdf2_vectors!(
            b"password", b"saltSALTsaltSALT", 600_000,
                "09b0b25930ec6de36f4035300c0f0e30b82643df38291dc2ff6c67a32b42d568";
            b"passwordPASSWORDpassword", b"saltSALTsaltSALTsaltSALTsaltSALTsalt", 600_000,
                "0f2b39323f7523a6eef386c4458b0c5e055fb5f9349655cf704b31244751a95f";
            b"pass\0word", b"sa\0ltsa\0ltsa\0lt\0", 600_001,
                "3ff5f88bfbd68d52fcbe84b1d0f0fbc7e0e44bdb87621b384a50f0fe22eb39bc";
        );
    }

    #[test]
    pub fn pbkdf2_minimums_are_exposed() {
        assert_eq!(pbkdf2::MIN_ITERATIONS, 600_000);
        assert_eq!(pbkdf2::MIN_SALT_LENGTH, 16);
    }

    #[test]
    pub fn pbkdf2_accepts_exact_minimums() {
        let salt = random_salt(pbkdf2::MIN_SALT_LENGTH);
        let key = pbkdf2::derivation_with_salt(random_password().into_bytes(), pbkdf2::MIN_ITERATIONS, salt).unwrap();
        assert_eq!(key.len(), 32);
    }

    #[test]
    pub fn pbkdf2_rejects_iterations_below_minimum() {
        let salt = random_salt(pbkdf2::MIN_SALT_LENGTH);
        for iterations in [0, 1, 4_096, pbkdf2::MIN_ITERATIONS - 1] {
            assert_eq!(
                pbkdf2::derivation_with_salt(random_password().into_bytes(), iterations, salt.clone()),
                Err(CasError::InvalidParameters),
                "derivation_with_salt accepted {iterations} iterations"
            );
            assert!(
                matches!(pbkdf2::derivation(random_password().into_bytes(), iterations), Err(CasError::InvalidParameters)),
                "derivation accepted {iterations} iterations"
            );
        }
    }

    #[test]
    pub fn pbkdf2_rejects_salt_below_minimum() {
        for salt_length in [0, 1, 8, pbkdf2::MIN_SALT_LENGTH - 1] {
            assert_eq!(
                pbkdf2::derivation_with_salt(random_password().into_bytes(), pbkdf2::MIN_ITERATIONS, random_salt(salt_length)),
                Err(CasError::InvalidParameters),
                "derivation_with_salt accepted a {salt_length}-byte salt"
            );
        }
    }

    #[test]
    pub fn pbkdf2_derivation_round_trip_reuses_salt() {
        let password = random_password().into_bytes();
        let rounds = pbkdf2::MIN_ITERATIONS;
        let result = pbkdf2::derivation(password.clone(), rounds).unwrap();

        assert_eq!(result.password.len(), 32);
        assert!(result.salt.len() >= pbkdf2::MIN_SALT_LENGTH);

        let recomputed = pbkdf2::derivation_with_salt(password, rounds, result.salt.clone()).unwrap();
        assert_eq!(recomputed, result.password);
    }

    #[test]
    pub fn pbkdf2_derivation_salt_shape_is_unchanged() {
        // Callers store this salt: it is 16 random bytes as a 22-character unpadded
        // "B64" (PHC salt) string, as returned by every earlier release.
        let result = pbkdf2::derivation(random_password().into_bytes(), pbkdf2::MIN_ITERATIONS).unwrap();
        assert_eq!(result.salt.len(), 22);
        assert!(result
            .salt
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/'));
    }
}

/// PBKDF2-HMAC-SHA2 (`CASPbkdf2`, #161) against an independent implementation:
/// vectors from Python's `hashlib.pbkdf2_hmac` (OpenSSL) in
/// `tests/data/pbkdf2/hashlib-cross-check.json`. Wycheproof's PBKDF2 files use
/// iteration counts below the 600,000 floor, so the API can't run them.
#[cfg(test)]
mod pbkdf2_sha2 {
    use cas_lib::error::CasError;
    use cas_lib::password_hashers::cas_password_hasher::{CASPbkdf2, CASPbkdf2Sha256, CASPbkdf2Sha384, CASPbkdf2Sha512};
    use cas_lib::random::os_random::random_bytes;
    use serde_json::Value;

    // Random passwords and salts: CodeQL flags literal ones, even in tests.
    fn password() -> Vec<u8> {
        random_bytes(12).unwrap()
    }

    fn decode_hex(hex: &str) -> Vec<u8> {
        (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
    }

    fn derive_with_salt(prf: &str) -> fn(Vec<u8>, Vec<u8>, u32, usize) -> cas_lib::error::CasResult<Vec<u8>> {
        match prf {
            "sha256" => CASPbkdf2Sha256::derive_with_salt,
            "sha384" => CASPbkdf2Sha384::derive_with_salt,
            "sha512" => CASPbkdf2Sha512::derive_with_salt,
            other => panic!("unknown PRF {other}"),
        }
    }

    #[test]
    fn matches_python_hashlib() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/pbkdf2/hashlib-cross-check.json");
        let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let cases = file["tests"].as_array().unwrap();
        assert_eq!(cases.len(), 12);
        for case in cases {
            let field = |k: &str| decode_hex(case[k].as_str().unwrap());
            let key = derive_with_salt(case["prf"].as_str().unwrap())(
                field("password"),
                field("salt"),
                case["iterations"].as_u64().unwrap() as u32,
                case["keyLength"].as_u64().unwrap() as usize,
            )
            .unwrap();
            assert_eq!(key, field("key"), "{} {} iterations", case["prf"], case["iterations"]);
        }
    }

    #[test]
    fn derive_uses_a_fresh_raw_salt_and_round_trips() {
        let pw = password();
        let a = CASPbkdf2Sha256::derive(pw.clone(), 600_000, 32).unwrap();
        let b = CASPbkdf2Sha256::derive(pw.clone(), 600_000, 32).unwrap();
        assert_eq!((a.salt.len(), a.password.len()), (16, 32));
        assert_ne!(a.salt, b.salt);
        assert_ne!(a.password, b.password);
        assert_eq!(CASPbkdf2Sha256::derive_with_salt(pw.clone(), a.salt, 600_000, 32).unwrap(), a.password);
        // A longer key is a different length, with the shorter one as its prefix.
        let long = CASPbkdf2Sha512::derive(pw.clone(), 600_000, 100).unwrap();
        assert_eq!(long.password.len(), 100);
        let short = CASPbkdf2Sha512::derive_with_salt(pw, long.salt, 600_000, 64).unwrap();
        assert_eq!(long.password[..64], short);
    }

    #[test]
    fn parameters_are_bounded() {
        let salt = random_bytes(16).unwrap();
        for (iterations, salt, key_length) in [
            (599_999, salt.clone(), 32),
            (0, salt.clone(), 32),
            (600_000, random_bytes(15).unwrap(), 32),
            (600_000, Vec::new(), 32),
            (600_000, salt.clone(), 0),
            (600_000, salt.clone(), 1025),
        ] {
            assert_eq!(
                CASPbkdf2Sha384::derive_with_salt(password(), salt, iterations, key_length),
                Err(CasError::InvalidParameters)
            );
        }
        assert_eq!(CASPbkdf2Sha256::derive(password(), 1000, 32).map(|_| ()), Err(CasError::InvalidParameters));
        assert_eq!(CASPbkdf2Sha256::derive_with_salt(password(), salt, 600_000, 1024).unwrap().len(), 1024);
    }

    #[test]
    fn prfs_differ_and_sha3_functions_are_unchanged() {
        use cas_lib::password_hashers::pbkdf2::derivation_with_salt;
        let (pw, salt) = (password(), random_bytes(16).unwrap());
        let sha256 = CASPbkdf2Sha256::derive_with_salt(pw.clone(), salt.clone(), 600_000, 32).unwrap();
        let sha512 = CASPbkdf2Sha512::derive_with_salt(pw.clone(), salt.clone(), 600_000, 32).unwrap();
        let sha3 = derivation_with_salt(pw, 600_000, salt).unwrap();
        assert_ne!(sha256, sha512);
        assert_ne!(sha256, sha3);
    }
}

/// yescrypt (#161): the `$y$` hashes the reference implementation produces
/// (`tests/data/yescrypt/TESTS-OK-plaintext.txt`), round trips and the
/// parameter bounds.
#[cfg(test)]
mod yescrypt {
    use cas_lib::error::CasError;
    use cas_lib::password_hashers::yescrypt::{CASYescrypt, MAX_LOG_N};
    use cas_lib::random::os_random::random_bytes;

    /// A random password: CodeQL flags literal ones, even in tests.
    fn password() -> String {
        random_bytes(12).unwrap().iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The "Plaintext" `$y$` lines of openwall/yescrypt's TESTS-OK, all hashes of
    /// "pleaseletmein" over a range of N, r, p and both yescrypt flavors.
    #[test]
    fn verifies_reference_hashes() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/yescrypt/TESTS-OK-plaintext.txt");
        let hashes: Vec<String> = std::fs::read_to_string(path).unwrap().lines().map(str::to_string).collect();
        assert_eq!(hashes.len(), 18);
        for hash in hashes {
            assert_eq!(CASYescrypt::verify_password(hash.clone(), "pleaseletmein".to_string()), Ok(true), "{hash}");
            assert_eq!(CASYescrypt::verify_password(hash.clone(), "pleaseletmeim".to_string()), Ok(false), "{hash}");
        }
    }

    #[test]
    fn hash_and_verify() {
        let pw = password();
        let hash = CASYescrypt::hash_password(pw.clone()).unwrap();
        assert!(hash.starts_with("$y$"));
        assert_ne!(hash, CASYescrypt::hash_password(pw.clone()).unwrap(), "fresh salt");
        assert_eq!(CASYescrypt::verify_password(hash.clone(), pw.clone()), Ok(true));
        assert_eq!(CASYescrypt::verify_password(hash, password()), Ok(false));

        let custom = CASYescrypt::hash_password_customized(pw.clone(), 11, 8, 2).unwrap();
        assert_eq!(CASYescrypt::verify_password(custom, pw), Ok(true));
    }

    #[test]
    fn hashing_parameters_are_bounded() {
        for (log_n, r, p) in [(9, 8, 1), (21, 8, 1), (12, 0, 1), (12, 33, 1), (12, 8, 0), (12, 8, 17)] {
            assert_eq!(
                CASYescrypt::hash_password_customized(password(), log_n, r, p),
                Err(CasError::InvalidParameters),
                "N = 2^{log_n}, r = {r}, p = {p}"
            );
        }
        assert_eq!(MAX_LOG_N, 20);
    }

    #[test]
    fn verify_rejects_oversized_and_malformed_hashes() {
        // N = 2^21 (the `j` flavor encodes log2 N - 1 in the next character).
        let reference = "$y$jC4$LdJMENpBABJJ3hIHjB1B$jVg4HoqqpbmQv/NCpin.QCMagJ8o4QX7lXdzvVV0xFC";
        let oversized = reference.replace("$y$jC4$", "$y$jK4$");
        assert_eq!(CASYescrypt::verify_password(oversized, "pleaseletmein".to_string()), Err(CasError::InvalidParameters));
        for malformed in ["", "$y$", "not a hash", "$2b$12$abcdefghijklmnopqrstuu", "$y$jC4$LdJMENpBABJJ3hIHjB1B"] {
            assert_eq!(
                CASYescrypt::verify_password(malformed.to_string(), password()),
                Err(CasError::PasswordHashingFailed),
                "{malformed:?}"
            );
        }
    }
}
