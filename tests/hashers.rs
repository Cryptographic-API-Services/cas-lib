use std::path::Path;

use cas_lib::hashers::{blake2::CASBlake2, cas_hasher::CASHasher, sha::CASSHA, sha2::CASSHA2};
use cas_lib::hashers::cas_digest::*;

#[cfg(test)]
mod hashers {
    use super::*;
    use std::fs;

    #[derive(Debug)]
    struct RspCase {
        message: Vec<u8>,
        digest: Vec<u8>,
    }

    fn decode_hex(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0, "hex input must have an even length");

        hex.as_bytes()
            .chunks(2)
            .map(|chunk| {
                let byte = std::str::from_utf8(chunk).unwrap();
                u8::from_str_radix(byte, 16).unwrap()
            })
            .collect()
    }

    fn parse_rsp_file(path: &str) -> Vec<RspCase> {
        let contents = fs::read_to_string(path).unwrap();
        let mut len_bits: Option<usize> = None;
        let mut msg_hex: Option<String> = None;
        let mut cases = Vec::new();

        for line in contents.lines() {
            let line = line.trim();

            if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
                continue;
            }

            if let Some(value) = line.strip_prefix("Len = ") {
                len_bits = Some(value.parse::<usize>().unwrap());
                continue;
            }

            if let Some(value) = line.strip_prefix("Msg = ") {
                msg_hex = Some(value.to_string());
                continue;
            }

            if let Some(value) = line.strip_prefix("MD = ") {
                let len_bits = len_bits.take().unwrap();
                let msg_hex = msg_hex.take().unwrap();
                let digest = decode_hex(value);
                let message = if len_bits == 0 {
                    Vec::new()
                } else {
                    assert_eq!(len_bits % 8, 0, "only byte-aligned vectors are supported");
                    let message = decode_hex(&msg_hex);
                    assert_eq!(message.len(), len_bits / 8);
                    message
                };

                cases.push(RspCase { message, digest });
            }
        }

        cases
    }

    fn assert_sha3_256_vectors(path: &str) {
        for case in parse_rsp_file(path) {
            let hash = <CASSHA as CASHasher>::hash_256(case.message.clone());
            assert_eq!(hash, case.digest);
            assert!(<CASSHA as CASHasher>::verify_256(case.digest, case.message));
        }
    }

    fn assert_sha3_512_vectors(path: &str) {
        for case in parse_rsp_file(path) {
            let hash = <CASSHA as CASHasher>::hash_512(case.message.clone());
            assert_eq!(hash, case.digest);
            assert!(<CASSHA as CASHasher>::verify_512(case.digest, case.message));
        }
    }

    fn assert_sha2_256_vectors(path: &str) {
        for case in parse_rsp_file(path) {
            let hash = <CASSHA2 as CASHasher>::hash_256(case.message.clone());
            assert_eq!(hash, case.digest);
            assert!(<CASSHA2 as CASHasher>::verify_256(case.digest, case.message));
        }
    }

    /// Runs a SHAVS (CAVP) `.rsp` file through a `CASDigest` struct.
    fn assert_digest_vectors<D: CASDigest>(path: &str) {
        let cases = parse_rsp_file(path);
        assert!(!cases.is_empty(), "{path}: no vectors");
        for case in cases {
            assert_eq!(D::hash(case.message.clone()), case.digest, "{path}");
            assert!(D::verify(case.digest, case.message), "{path}");
        }
    }

    macro_rules! shavs_tests {
        ($($short:ident, $long:ident => $d:ty, $file:literal;)*) => {$(
            #[test]
            fn $short() {
                assert_digest_vectors::<$d>(concat!("tests/data/hashers/", $file, "ShortMsg.rsp"));
            }

            #[test]
            fn $long() {
                assert_digest_vectors::<$d>(concat!("tests/data/hashers/", $file, "LongMsg.rsp"));
            }
        )*};
    }

    // NIST CAVP SHAVS byte-oriented vectors (shabytetestvectors.zip and
    // sha-3bytetestvectors.zip), every SHA-2 and SHA-3 width.
    shavs_tests! {
        digest_sha224_short_msg, digest_sha224_long_msg => CASSha224, "SHA224";
        digest_sha256_short_msg, digest_sha256_long_msg => CASSha256, "SHA256";
        digest_sha384_short_msg, digest_sha384_long_msg => CASSha384, "SHA384";
        digest_sha512_short_msg, digest_sha512_long_msg => CASSha512, "SHA512";
        digest_sha512_224_short_msg, digest_sha512_224_long_msg => CASSha512_224, "SHA512_224";
        digest_sha512_256_short_msg, digest_sha512_256_long_msg => CASSha512_256, "SHA512_256";
        digest_sha3_224_short_msg, digest_sha3_224_long_msg => CASSha3_224, "SHA3_224";
        digest_sha3_256_short_msg, digest_sha3_256_long_msg => CASSha3_256, "SHA3_256";
        digest_sha3_384_short_msg, digest_sha3_384_long_msg => CASSha3_384, "SHA3_384";
        digest_sha3_512_short_msg, digest_sha3_512_long_msg => CASSha3_512, "SHA3_512";
    }

    /// Ascon-Hash256 against the reference implementation's KATs (messages of
    /// 0 to 64 bytes, every padding position of the 8-byte rate several
    /// times). See `tests/data/ascon/README.md`.
    #[test]
    fn digest_ascon_hash256_reference_kat() {
        let text = fs::read_to_string("tests/data/ascon/LWC_HASH_KAT_128_256-first-65.txt").unwrap();
        let mut checked = 0;
        for block in text.replace("\r\n", "\n").split("\n\n").filter(|b| !b.trim().is_empty()) {
            let field = |name: &str| {
                block
                    .lines()
                    .find_map(|line| line.strip_prefix(name))
                    .unwrap_or_else(|| panic!("missing {name} in {block}"))
                    .trim()
                    .to_string()
            };
            let (message, digest) = (decode_hex(&field("Msg =")), decode_hex(&field("MD =")));
            assert_eq!(message.len(), checked, "messages are 0, 1, 2, ... bytes");
            assert_eq!(<CASAsconHash256 as CASDigest>::hash(message.clone()), digest, "Count {}", checked + 1);
            assert!(<CASAsconHash256 as CASDigest>::verify(digest, message));
            checked += 1;
        }
        assert_eq!(checked, 65);
    }

    /// Ascon-Hash256 against the byte-aligned NIST ACVP (SP 800-232) cases.
    #[test]
    fn digest_ascon_hash256_acvp() {
        let text = fs::read_to_string("tests/data/ascon/hash256-acvp-byte-aligned.json").unwrap();
        let file: serde_json::Value = serde_json::from_str(&text).unwrap();
        let tests = file["tests"].as_array().unwrap();
        assert_eq!(tests.len(), 12);
        for test in tests {
            let len = test["len"].as_u64().unwrap() as usize;
            let message = if len == 0 { Vec::new() } else { decode_hex(test["msg"].as_str().unwrap()) };
            assert_eq!(message.len() * 8, len);
            let digest = decode_hex(test["md"].as_str().unwrap());
            assert_eq!(<CASAsconHash256 as CASDigest>::hash(message.clone()), digest, "tcId {}", test["tcId"]);
            assert!(<CASAsconHash256 as CASDigest>::verify(digest, message));
        }
    }

    /// The `CASHasher` methods and the `CASDigest` structs are the same
    /// functions.
    #[test]
    fn cas_hasher_matches_cas_digest() {
        let data = b"same digest either way".to_vec();
        assert_eq!(<CASSHA2 as CASHasher>::hash_256(data.clone()), CASSha256::hash(data.clone()));
        assert_eq!(<CASSHA2 as CASHasher>::hash_512(data.clone()), CASSha512::hash(data.clone()));
        assert_eq!(<CASSHA as CASHasher>::hash_256(data.clone()), CASSha3_256::hash(data.clone()));
        assert_eq!(<CASSHA as CASHasher>::hash_512(data.clone()), CASSha3_512::hash(data.clone()));
        assert_eq!(<CASBlake2 as CASHasher>::hash_256(data.clone()), CASBlake2s256::hash(data.clone()));
        assert_eq!(<CASBlake2 as CASHasher>::hash_512(data.clone()), CASBlake2b512::hash(data));
    }

    fn assert_sha2_512_vectors(path: &str) {
        for case in parse_rsp_file(path) {
            let hash = <CASSHA2 as CASHasher>::hash_512(case.message.clone());
            assert_eq!(hash, case.digest);
            assert!(<CASSHA2 as CASHasher>::verify_512(case.digest, case.message));
        }
    }

    #[test]
    fn test_sha_256_compare_fail() {
        let path = Path::new("tests/test.docx");
        let file_bytes: Vec<u8> = std::fs::read(path).unwrap();
        let hash = <CASSHA as CASHasher>::hash_256(file_bytes);

        let path_2 = Path::new("tests/test2.docx");
        let file_bytes_2: Vec<u8> = std::fs::read(path_2).unwrap();
        let hash_2 = <CASSHA as CASHasher>::hash_256(file_bytes_2);

        assert_ne!(hash, hash_2);
    }

    #[test]
    fn test_sha_256_success() {
        let path = Path::new("tests/test.docx");
        let file_bytes: Vec<u8> = std::fs::read(path).unwrap();
        let hash = <CASSHA as CASHasher>::hash_256(file_bytes);

        let file_bytes_2: Vec<u8> = std::fs::read(path).unwrap();
        let hash_2 = <CASSHA as CASHasher>::hash_256(file_bytes_2);

        assert_eq!(hash, hash_2);
    }

    #[test]
    fn test_sha_512_compare_fail() {
        let path = Path::new("tests/test.docx");
        let file_bytes: Vec<u8> = std::fs::read(path).unwrap();
        let hash = <CASSHA as CASHasher>::hash_512(file_bytes);

        let path_2 = Path::new("tests/test2.docx");
        let file_bytes_2: Vec<u8> = std::fs::read(path_2).unwrap();
        let hash_2 = <CASSHA as CASHasher>::hash_512(file_bytes_2);

        assert_ne!(hash, hash_2);
    }

    #[test]
    fn test_sha_512_success() {
        let path = Path::new("tests/test.docx");
        let file_bytes: Vec<u8> = std::fs::read(path).unwrap();
        let hash = <CASSHA as CASHasher>::hash_512(file_bytes);

        let file_bytes_2: Vec<u8> = std::fs::read(path).unwrap();
        let hash_2 = <CASSHA as CASHasher>::hash_512(file_bytes_2);

        assert_eq!(hash, hash_2);
    }

    #[test]
    fn test_sha3_256_short_msg_rsp_vectors() {
        assert_sha3_256_vectors("tests/data/hashers/SHA3_256ShortMsg.rsp");
    }

    #[test]
    fn test_sha3_256_long_msg_rsp_vectors() {
        assert_sha3_256_vectors("tests/data/hashers/SHA3_256LongMsg.rsp");
    }

    #[test]
    fn test_sha3_512_short_msg_rsp_vectors() {
        assert_sha3_512_vectors("tests/data/hashers/SHA3_512ShortMsg.rsp");
    }

    #[test]
    fn test_sha3_512_long_msg_rsp_vectors() {
        assert_sha3_512_vectors("tests/data/hashers/SHA3_512LongMsg.rsp");
    }

    // Issue #115: `CASSHA` is SHA-3, not SHA-2. Pin the "abc" digests from
    // FIPS 202 / FIPS 180-4 so the docs naming SHA3-256 / SHA3-512 stay true,
    // and check that a SHA-2 digest of the same input does not verify.
    #[test]
    fn test_cassha_is_sha3_not_sha2() {
        let data = b"abc".to_vec();
        let sha3_256 = <CASSHA as CASHasher>::hash_256(data.clone());
        let sha3_512 = <CASSHA as CASHasher>::hash_512(data.clone());
        assert_eq!(
            sha3_256,
            decode_hex("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")
        );
        assert_eq!(
            sha3_512,
            decode_hex("b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0")
        );

        let sha2_256 = <CASSHA2 as CASHasher>::hash_256(data.clone());
        let sha2_512 = <CASSHA2 as CASHasher>::hash_512(data.clone());
        assert_ne!(sha3_256, sha2_256);
        assert_ne!(sha3_512, sha2_512);
        assert!(!<CASSHA as CASHasher>::verify_256(sha2_256, data.clone()));
        assert!(!<CASSHA as CASHasher>::verify_512(sha2_512, data));
    }

    #[test]
    fn test_sha2_256_compare_fail() {
        let path = Path::new("tests/test.docx");
        let file_bytes: Vec<u8> = std::fs::read(path).unwrap();
        let hash = <CASSHA2 as CASHasher>::hash_256(file_bytes);

        let path_2 = Path::new("tests/test2.docx");
        let file_bytes_2: Vec<u8> = std::fs::read(path_2).unwrap();
        let hash_2 = <CASSHA2 as CASHasher>::hash_256(file_bytes_2);

        assert_ne!(hash, hash_2);
    }

    #[test]
    fn test_sha2_512_compare_fail() {
        let path = Path::new("tests/test.docx");
        let file_bytes: Vec<u8> = std::fs::read(path).unwrap();
        let hash = <CASSHA2 as CASHasher>::hash_512(file_bytes);

        let path_2 = Path::new("tests/test2.docx");
        let file_bytes_2: Vec<u8> = std::fs::read(path_2).unwrap();
        let hash_2 = <CASSHA2 as CASHasher>::hash_512(file_bytes_2);

        assert_ne!(hash, hash_2);
    }

    #[test]
    fn test_sha2_256_verify_rejects_wrong_digest() {
        let data = b"cas-lib sha2".to_vec();
        let mut digest = <CASSHA2 as CASHasher>::hash_256(data.clone());
        assert_eq!(digest.len(), 32);
        digest[0] ^= 0x01;
        assert!(!<CASSHA2 as CASHasher>::verify_256(digest, data));
    }

    #[test]
    fn test_sha2_512_verify_rejects_wrong_digest() {
        let data = b"cas-lib sha2".to_vec();
        let mut digest = <CASSHA2 as CASHasher>::hash_512(data.clone());
        assert_eq!(digest.len(), 64);
        digest[0] ^= 0x01;
        assert!(!<CASSHA2 as CASHasher>::verify_512(digest, data));
    }

    #[test]
    fn test_sha2_256_short_msg_rsp_vectors() {
        assert_sha2_256_vectors("tests/data/hashers/SHA256ShortMsg.rsp");
    }

    #[test]
    fn test_sha2_256_long_msg_rsp_vectors() {
        assert_sha2_256_vectors("tests/data/hashers/SHA256LongMsg.rsp");
    }

    #[test]
    fn test_sha2_512_short_msg_rsp_vectors() {
        assert_sha2_512_vectors("tests/data/hashers/SHA512ShortMsg.rsp");
    }

    #[test]
    fn test_sha2_512_long_msg_rsp_vectors() {
        assert_sha2_512_vectors("tests/data/hashers/SHA512LongMsg.rsp");
    }
}

/// Issue #113: every `verify_*` compares digests in constant time and rejects a
/// digest of the wrong length up front. These tests pin down the accept/reject
/// behaviour for each of the six `CASHasher` verify functions and every
/// `CASDigest` struct.
#[cfg(test)]
mod constant_time_verify {
    use super::*;

    type HashFn = fn(Vec<u8>) -> Vec<u8>;
    type VerifyFn = fn(Vec<u8>, Vec<u8>) -> bool;

    fn all_verifiers() -> Vec<(&'static str, HashFn, VerifyFn, usize)> {
        vec![
            ("sha3-256", <CASSHA as CASHasher>::hash_256, <CASSHA as CASHasher>::verify_256, 32),
            ("sha3-512", <CASSHA as CASHasher>::hash_512, <CASSHA as CASHasher>::verify_512, 64),
            ("sha2-256", <CASSHA2 as CASHasher>::hash_256, <CASSHA2 as CASHasher>::verify_256, 32),
            ("sha2-512", <CASSHA2 as CASHasher>::hash_512, <CASSHA2 as CASHasher>::verify_512, 64),
            ("blake2s-256", <CASBlake2 as CASHasher>::hash_256, <CASBlake2 as CASHasher>::verify_256, 32),
            ("blake2b-512", <CASBlake2 as CASHasher>::hash_512, <CASBlake2 as CASHasher>::verify_512, 64),
            ("CASSha224", CASSha224::hash, CASSha224::verify, 28),
            ("CASSha256", CASSha256::hash, CASSha256::verify, 32),
            ("CASSha384", CASSha384::hash, CASSha384::verify, 48),
            ("CASSha512", CASSha512::hash, CASSha512::verify, 64),
            ("CASSha512_224", CASSha512_224::hash, CASSha512_224::verify, 28),
            ("CASSha512_256", CASSha512_256::hash, CASSha512_256::verify, 32),
            ("CASSha3_224", CASSha3_224::hash, CASSha3_224::verify, 28),
            ("CASSha3_256", CASSha3_256::hash, CASSha3_256::verify, 32),
            ("CASSha3_384", CASSha3_384::hash, CASSha3_384::verify, 48),
            ("CASSha3_512", CASSha3_512::hash, CASSha3_512::verify, 64),
            ("CASBlake2s256", CASBlake2s256::hash, CASBlake2s256::verify, 32),
            ("CASBlake2b512", CASBlake2b512::hash, CASBlake2b512::verify, 64),
            ("CASAsconHash256", CASAsconHash256::hash, CASAsconHash256::verify, 32),
        ]
    }

    fn data() -> Vec<u8> {
        b"cas-lib constant-time verify".to_vec()
    }

    #[test]
    fn accepts_correct_digest() {
        for (name, hash, verify, len) in all_verifiers() {
            let digest = hash(data());
            assert_eq!(digest.len(), len, "{name}: unexpected digest length");
            assert!(verify(digest, data()), "{name}: correct digest rejected");
        }
    }

    #[test]
    fn rejects_digest_with_one_byte_changed() {
        for (name, hash, verify, len) in all_verifiers() {
            // Flip a byte at the start, middle and end in turn, so a comparison that
            // only looked at some positions would be caught.
            for index in [0, len / 2, len - 1] {
                let mut digest = hash(data());
                digest[index] ^= 0x01;
                assert!(
                    !verify(digest, data()),
                    "{name}: digest with byte {index} changed was accepted"
                );
            }
        }
    }

    #[test]
    fn rejects_digest_of_wrong_length() {
        for (name, hash, verify, _) in all_verifiers() {
            let digest = hash(data());

            let mut truncated = digest.clone();
            truncated.pop();
            assert!(!verify(truncated, data()), "{name}: truncated digest accepted");

            let mut extended = digest.clone();
            extended.push(0);
            assert!(!verify(extended, data()), "{name}: extended digest accepted");

            // A correct prefix of the other output size must not verify either.
            let mut doubled = digest.clone();
            doubled.extend_from_slice(&digest);
            assert!(!verify(doubled, data()), "{name}: doubled digest accepted");
        }
    }

    #[test]
    fn rejects_empty_digest() {
        for (name, _, verify, _) in all_verifiers() {
            assert!(!verify(Vec::new(), data()), "{name}: empty digest accepted");
            assert!(!verify(Vec::new(), Vec::new()), "{name}: empty digest of empty data accepted");
        }
    }
}
