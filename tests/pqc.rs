mod common;

#[cfg(test)]
mod pqc {
    use cas_lib::{hashers::sha::CASSHA, pqc::{cas_ml_kem::{CASMlKem, CASMlKem1024}, cas_pqc::MlKemKeyPair, cas_slh_dsa::{CASSlhDsa, CASSlhDsaShake128f}}};
    use cas_lib::hashers::cas_hasher::CASHasher;

    #[test]
    pub fn round_trip_mlkem1024() {
        let secret_key_public_key: MlKemKeyPair = CASMlKem1024::generate_key_pair();
        let ct = CASMlKem1024::encapsulate(secret_key_public_key.public_key).expect("encapsulate failed");
        let ss_receiver = CASMlKem1024::decapsulate(secret_key_public_key.secret_key, ct.ciphertext).expect("decapsulate failed");
        assert_eq!(ss_receiver, ct.shared_secret);
    }

    #[test]
    pub fn slh_dsa_sign_verify_pass() {
        let to_hash = b"Lets HashThis".to_vec();
        let hash = <CASSHA as CASHasher>::hash_512(to_hash.clone());

        let keys = CASSlhDsaShake128f::generate_signing_and_verification_key();
        let signature = CASSlhDsaShake128f::sign_message(hash.clone(), keys.signing_key).unwrap();
        let is_valid = CASSlhDsaShake128f::verify_signature(hash, signature, keys.verification_key).unwrap();
        assert_eq!(true, is_valid);
    }

    #[test]
    pub fn slh_dsa_sign_verify_fail() {
        let to_hash = b"Lets HashThis".to_vec();
        let hash = <CASSHA as CASHasher>::hash_512(to_hash.clone());

        let keys = CASSlhDsaShake128f::generate_signing_and_verification_key();
        let signature = CASSlhDsaShake128f::sign_message(hash, keys.signing_key).unwrap();
        let is_valid = CASSlhDsaShake128f::verify_signature(to_hash, signature, keys.verification_key).unwrap();
        assert_eq!(false, is_valid);
    }
}

/// Project Wycheproof known-answer tests for ML-DSA-44, -65 and -87 (FIPS 204).
///
/// Every `CASMlDsa` parameter set uses the pure (non-prehashed) external
/// signing interface and the deterministic signing variant with an empty
/// context. These vectors match that configuration:
///
/// - `mldsa_<n>_sign_seed_test.json` exposes each group's 32-byte
///   `privateSeed`, which is exactly the seed our signing key serializes to, so
///   deterministic signing must reproduce the expected `sig` byte-for-byte.
/// - `mldsa_<n>_verify_test.json` provides `publicKey` / `msg` / `sig` /
///   `result` triples; `valid` cases must verify and `invalid` cases must not.
///
/// Cases with a context string go through `sign_message_with_context` /
/// `verify_signature_with_context`, the others through `sign_message` /
/// `verify_signature`. The files are downloaded on first use; see
/// `tests/data/wycheproof/README.md`.
#[cfg(test)]
mod ml_dsa_kat {
    use cas_lib::error::CasResult;
    use cas_lib::pqc::cas_ml_dsa::{CASMlDsa, CASMlDsa44, CASMlDsa65, CASMlDsa87};
    use serde_json::Value;
    use crate::common::wycheproof::load;

    fn decode_hex(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0, "hex input must have an even length");
        hex.as_bytes()
            .chunks(2)
            .map(|chunk| u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap())
            .collect()
    }

    /// Reads a required hex-encoded field into bytes.
    fn hex_field(obj: &Value, key: &str) -> Vec<u8> {
        decode_hex(obj[key].as_str().unwrap_or_else(|| panic!("missing field `{key}`")))
    }

    /// Reads an optional hex-encoded field (absent or JSON `null` -> `None`).
    fn opt_hex_field(obj: &Value, key: &str) -> Option<Vec<u8>> {
        obj.get(key).and_then(Value::as_str).map(decode_hex)
    }

    /// A test's context string; absent means empty.
    fn ctx(test: &Value) -> Vec<u8> {
        opt_hex_field(test, "ctx").unwrap_or_default()
    }

    /// Signs through the plain API for an empty context, and the context API
    /// otherwise.
    fn sign<M: CASMlDsa>(msg: Vec<u8>, ctx: Vec<u8>, seed: Vec<u8>) -> CasResult<Vec<u8>> {
        if ctx.is_empty() {
            M::sign_message(msg, seed)
        } else {
            M::sign_message_with_context(msg, ctx, seed)
        }
    }

    /// Verifies through the plain API for an empty context, and the context API
    /// otherwise.
    fn verify<M: CASMlDsa>(msg: Vec<u8>, sig: Vec<u8>, ctx: Vec<u8>, public_key: Vec<u8>) -> CasResult<bool> {
        if ctx.is_empty() {
            M::verify_signature(msg, sig, public_key)
        } else {
            M::verify_signature_with_context(msg, sig, ctx, public_key)
        }
    }

    /// Whether a test carries the given Wycheproof flag.
    fn has_flag(test: &Value, flag: &str) -> bool {
        test.get("flags")
            .and_then(Value::as_array)
            .is_some_and(|flags| flags.iter().any(|f| f.as_str() == Some(flag)))
    }

    fn sign_seed_vectors_reproduce_signatures<M: CASMlDsa>(file_name: &str) {
        let file = load(file_name);
        let mut checked = 0usize;

        for group in file["testGroups"].as_array().expect("testGroups array") {
            let seed = hex_field(group, "privateSeed");
            // A few groups carry `publicKey: null`; the round-trip verify below is
            // only attempted when the public key is present.
            let public_key = opt_hex_field(group, "publicKey");

            for test in group["tests"].as_array().expect("tests array") {
                // Skip the "external mu" cases, which supply a pre-computed `mu`
                // instead of a `msg`; the public API signs a message, not a mu.
                if test.get("msg").is_none() {
                    continue;
                }
                // Skip randomized (hedged) signatures: they are produced with a
                // non-zero rnd, so our deterministic signer cannot reproduce them.
                if has_flag(test, "Randomized") {
                    continue;
                }

                let msg = hex_field(test, "msg");
                let ctx = ctx(test);
                let tc = &test["tcId"];

                // The `invalid` message-based cases are malformed-length private
                // seeds and over-long contexts, which signing must reject.
                if test["result"].as_str() == Some("invalid") {
                    assert!(
                        sign::<M>(msg, ctx, seed.clone()).is_err(),
                        "{file_name}: signing should reject tcId {tc} ({})",
                        test["comment"]
                    );
                    checked += 1;
                    continue;
                }

                let expected_sig = hex_field(test, "sig");
                let produced = sign::<M>(msg.clone(), ctx.clone(), seed.clone())
                    .unwrap_or_else(|err| panic!("{file_name}: sign errored for tcId {tc}: {err:?}"));
                assert_eq!(
                    produced, expected_sig,
                    "{file_name}: deterministic signature mismatch for tcId {tc}"
                );

                // When the group carries a public key, the produced signature must
                // also verify under it.
                if let Some(public_key) = &public_key {
                    let verified = verify::<M>(msg, produced, ctx, public_key.clone())
                        .unwrap_or_else(|err| panic!("{file_name}: verify errored for tcId {tc}: {err:?}"));
                    assert!(verified, "{file_name}: round-trip verification failed for tcId {tc}");
                }

                checked += 1;
            }
        }

        assert!(checked > 0, "{file_name}: no sign vectors were exercised");
        println!("{file_name}: {checked} vectors checked");
    }

    fn verify_vectors_accept_valid_reject_invalid<M: CASMlDsa>(file_name: &str) {
        let file = load(file_name);
        let mut checked = 0usize;

        for group in file["testGroups"].as_array().expect("testGroups array") {
            let public_key = hex_field(group, "publicKey");

            for test in group["tests"].as_array().expect("tests array") {
                let msg = hex_field(test, "msg");
                let sig = hex_field(test, "sig");
                let ctx = ctx(test);
                let tc = &test["tcId"];
                let expected_valid = match test["result"].as_str() {
                    Some("valid") => true,
                    Some("invalid") => false,
                    other => panic!("{file_name}: unexpected result {other:?} for tcId {tc}"),
                };

                // A malformed signature is rejected at the parse step (`Err`); for
                // an `invalid` case that is an acceptable "does not verify" outcome.
                let verified = verify::<M>(msg, sig, ctx, public_key.clone()).unwrap_or(false);
                assert_eq!(
                    verified, expected_valid,
                    "{file_name}: verification result mismatch for tcId {tc} ({})",
                    test["comment"]
                );

                checked += 1;
            }
        }

        assert!(checked > 0, "{file_name}: no verify vectors were exercised");
        println!("{file_name}: {checked} vectors checked");
    }

    #[test]
    fn ml_dsa_44_sign_seed() {
        sign_seed_vectors_reproduce_signatures::<CASMlDsa44>("mldsa_44_sign_seed_test.json");
    }

    #[test]
    fn ml_dsa_65_sign_seed() {
        sign_seed_vectors_reproduce_signatures::<CASMlDsa65>("mldsa_65_sign_seed_test.json");
    }

    #[test]
    fn ml_dsa_87_sign_seed() {
        sign_seed_vectors_reproduce_signatures::<CASMlDsa87>("mldsa_87_sign_seed_test.json");
    }

    #[test]
    fn ml_dsa_44_verify() {
        verify_vectors_accept_valid_reject_invalid::<CASMlDsa44>("mldsa_44_verify_test.json");
    }

    #[test]
    fn ml_dsa_65_verify() {
        verify_vectors_accept_valid_reject_invalid::<CASMlDsa65>("mldsa_65_verify_test.json");
    }

    #[test]
    fn ml_dsa_87_verify() {
        verify_vectors_accept_valid_reject_invalid::<CASMlDsa87>("mldsa_87_verify_test.json");
    }
}

/// API-contract tests for `CASMlDsa` (FIPS 204), run for every parameter set:
/// encoded sizes, deterministic signing, tamper detection, rejection of keys
/// and signatures from another parameter set, and the `CasError` mapping for
/// malformed inputs that FFI consumers rely on.
#[cfg(test)]
mod ml_dsa_api {
    use cas_lib::error::CasError;
    use cas_lib::pqc::cas_ml_dsa::{CASMlDsa, CASMlDsa44, CASMlDsa65, CASMlDsa87};

    /// Expands one test body into a `#[test]` per parameter set.
    macro_rules! for_each_param_set {
        ($($name:ident => |$m:ident| $body:block)*) => {
            mod ml_dsa_44 { use super::*; $(#[test] fn $name() { type $m = CASMlDsa44; $body })* }
            mod ml_dsa_65 { use super::*; $(#[test] fn $name() { type $m = CASMlDsa65; $body })* }
            mod ml_dsa_87 { use super::*; $(#[test] fn $name() { type $m = CASMlDsa87; $body })* }
        };
    }

    #[test]
    fn key_and_signature_sizes_match_fips_204() {
        fn check<M: CASMlDsa>(vk_len: usize, sig_len: usize) {
            assert_eq!(M::SIGNING_KEY_LEN, 32);
            assert_eq!(M::VERIFICATION_KEY_LEN, vk_len);
            assert_eq!(M::SIGNATURE_LEN, sig_len);

            let keys = M::generate_signing_and_verification_key();
            assert_eq!(keys.signing_key.len(), 32);
            assert_eq!(keys.verification_key.len(), vk_len);
            let signature = M::sign_message(b"size check".to_vec(), keys.signing_key).unwrap();
            assert_eq!(signature.len(), sig_len);
        }
        check::<CASMlDsa44>(1312, 2420);
        check::<CASMlDsa65>(1952, 3309);
        check::<CASMlDsa87>(2592, 4627);
    }

    #[test]
    fn parameter_sets_reject_each_others_keys_and_signatures() {
        fn check<A: CASMlDsa, B: CASMlDsa>() {
            let keys = A::generate_signing_and_verification_key();
            let message = b"cross parameter set".to_vec();
            let signature = A::sign_message(message.clone(), keys.signing_key.clone()).unwrap();
            let other = B::generate_signing_and_verification_key();

            // Seeds are 32 bytes in every parameter set, so B accepts A's seed but
            // derives a different key from it: the signature must not verify.
            let b_signature = B::sign_message(message.clone(), keys.signing_key).unwrap();
            assert_ne!(b_signature.len(), signature.len());
            assert_eq!(
                B::verify_signature(message.clone(), signature.clone(), other.verification_key),
                Err(CasError::InvalidSignature)
            );
            assert_eq!(
                B::verify_signature(message, b_signature, keys.verification_key),
                Err(CasError::InvalidKey)
            );
        }
        check::<CASMlDsa44, CASMlDsa65>();
        check::<CASMlDsa44, CASMlDsa87>();
        check::<CASMlDsa65, CASMlDsa44>();
        check::<CASMlDsa65, CASMlDsa87>();
        check::<CASMlDsa87, CASMlDsa44>();
        check::<CASMlDsa87, CASMlDsa65>();
    }

    #[test]
    #[allow(deprecated)]
    fn deprecated_free_functions_are_ml_dsa_65() {
        use cas_lib::pqc::ml_dsa;
        let keys = ml_dsa::generate_signing_and_verification_key();
        assert_eq!(keys.verification_key.len(), CASMlDsa65::VERIFICATION_KEY_LEN);
        let message = b"old api".to_vec();
        let signature = ml_dsa::sign_message(message.clone(), keys.signing_key.clone()).unwrap();
        assert_eq!(signature, CASMlDsa65::sign_message(message.clone(), keys.signing_key).unwrap());
        assert!(ml_dsa::verify_signature(message.clone(), signature.clone(), keys.verification_key.clone()).unwrap());
        assert!(CASMlDsa65::verify_signature(message, signature, keys.verification_key).unwrap());
    }

    for_each_param_set! {
        sign_verify_round_trips => |M| {
            let message = b"Lets HashThis".to_vec();
            let keys = M::generate_signing_and_verification_key();
            let signature = M::sign_message(message.clone(), keys.signing_key).unwrap();
            assert!(M::verify_signature(message, signature, keys.verification_key).unwrap());
        }

        key_generation_produces_distinct_keys => |M| {
            let a = M::generate_signing_and_verification_key();
            let b = M::generate_signing_and_verification_key();
            assert_ne!(a.signing_key, b.signing_key);
            assert_ne!(a.verification_key, b.verification_key);
        }

        signing_is_deterministic => |M| {
            let keys = M::generate_signing_and_verification_key();
            let message = b"deterministic".to_vec();
            let first = M::sign_message(message.clone(), keys.signing_key.clone()).unwrap();
            let second = M::sign_message(message, keys.signing_key).unwrap();
            assert_eq!(first, second);
        }

        different_messages_produce_different_signatures => |M| {
            let keys = M::generate_signing_and_verification_key();
            let a = M::sign_message(b"message a".to_vec(), keys.signing_key.clone()).unwrap();
            let b = M::sign_message(b"message b".to_vec(), keys.signing_key).unwrap();
            assert_ne!(a, b);
        }

        empty_message_round_trips => |M| {
            let keys = M::generate_signing_and_verification_key();
            let signature = M::sign_message(Vec::new(), keys.signing_key).unwrap();
            assert!(M::verify_signature(Vec::new(), signature, keys.verification_key).unwrap());
        }

        large_message_round_trips => |M| {
            let keys = M::generate_signing_and_verification_key();
            let message: Vec<u8> = (0..1_000_000u32).map(|i| i as u8).collect();
            let signature = M::sign_message(message.clone(), keys.signing_key).unwrap();
            assert!(M::verify_signature(message, signature, keys.verification_key).unwrap());
        }

        signature_does_not_verify_under_another_key => |M| {
            let signer = M::generate_signing_and_verification_key();
            let other = M::generate_signing_and_verification_key();
            let message = b"wrong key".to_vec();
            let signature = M::sign_message(message.clone(), signer.signing_key).unwrap();
            assert!(!M::verify_signature(message, signature, other.verification_key).unwrap());
        }

        single_bit_flip_in_message_is_rejected => |M| {
            let keys = M::generate_signing_and_verification_key();
            let message = b"flip a bit in me".to_vec();
            let signature = M::sign_message(message.clone(), keys.signing_key).unwrap();

            for byte in [0, message.len() / 2, message.len() - 1] {
                let mut tampered = message.clone();
                tampered[byte] ^= 0x01;
                assert!(
                    !M::verify_signature(tampered, signature.clone(), keys.verification_key.clone()).unwrap(),
                    "tampered message byte {byte} still verified"
                );
            }
        }

        tampered_signature_is_rejected => |M| {
            let keys = M::generate_signing_and_verification_key();
            let message = b"tamper with the signature".to_vec();
            let signature = M::sign_message(message.clone(), keys.signing_key).unwrap();

            // Cover the challenge (c~), the response z, and the trailing hint bytes.
            for byte in [0, 100, M::SIGNATURE_LEN / 2, M::SIGNATURE_LEN - 1] {
                let mut tampered = signature.clone();
                tampered[byte] ^= 0x01;
                // A malformed hint encoding is rejected at parse time (`Err`); either
                // way the signature must not verify.
                let verified = M::verify_signature(message.clone(), tampered, keys.verification_key.clone())
                    .unwrap_or(false);
                assert!(!verified, "tampered signature byte {byte} still verified");
            }
        }

        tampered_verification_key_is_rejected => |M| {
            let keys = M::generate_signing_and_verification_key();
            let message = b"tamper with the key".to_vec();
            let signature = M::sign_message(message.clone(), keys.signing_key).unwrap();

            let mut tampered_vk = keys.verification_key.clone();
            tampered_vk[M::VERIFICATION_KEY_LEN / 2] ^= 0x01;
            let verified = M::verify_signature(message, signature, tampered_vk).unwrap_or(false);
            assert!(!verified);
        }

        all_zero_signature_is_rejected => |M| {
            let keys = M::generate_signing_and_verification_key();
            let verified = M::verify_signature(b"zeros".to_vec(), vec![0u8; M::SIGNATURE_LEN], keys.verification_key)
                .unwrap_or(false);
            assert!(!verified);
        }

        sign_rejects_malformed_signing_key => |M| {
            // Malformed keys are derived from a real key pair rather than
            // hard-coded, so CodeQL's rust/hard-coded-cryptographic-value
            // query does not flag them.
            let keys = M::generate_signing_and_verification_key();
            let mut extended = keys.signing_key.clone();
            extended.push(keys.signing_key[0]);

            for bad_sk in [
                Vec::new(),
                keys.signing_key[..1].to_vec(),
                keys.signing_key[..M::SIGNING_KEY_LEN - 1].to_vec(),
                extended,
                keys.verification_key,
            ] {
                assert_eq!(
                    M::sign_message(b"msg".to_vec(), bad_sk.clone()),
                    Err(CasError::InvalidKey),
                    "signing key of length {} was accepted",
                    bad_sk.len()
                );
            }
        }

        verify_rejects_malformed_verification_key => |M| {
            let keys = M::generate_signing_and_verification_key();
            let signature = M::sign_message(b"msg".to_vec(), keys.signing_key.clone()).unwrap();
            let mut extended = keys.verification_key.clone();
            extended.push(keys.verification_key[0]);

            for bad_vk in [
                Vec::new(),
                keys.verification_key[..M::VERIFICATION_KEY_LEN - 1].to_vec(),
                extended,
                keys.signing_key,
            ] {
                assert_eq!(
                    M::verify_signature(b"msg".to_vec(), signature.clone(), bad_vk.clone()),
                    Err(CasError::InvalidKey),
                    "verification key of length {} was accepted",
                    bad_vk.len()
                );
            }
        }

        verify_rejects_malformed_signature_length => |M| {
            let keys = M::generate_signing_and_verification_key();
            let message = b"msg".to_vec();
            let signature = M::sign_message(message.clone(), keys.signing_key).unwrap();

            let truncated = signature[..M::SIGNATURE_LEN - 1].to_vec();
            let mut extended = signature.clone();
            extended.push(0);

            for bad_sig in [Vec::new(), truncated, extended] {
                assert_eq!(
                    M::verify_signature(message.clone(), bad_sig.clone(), keys.verification_key.clone()),
                    Err(CasError::InvalidSignature),
                    "signature of length {} was accepted",
                    bad_sig.len()
                );
            }
        }

        context_round_trips_and_binds_the_signature => |M| {
            let keys = M::generate_signing_and_verification_key();
            let message = b"signed under a context".to_vec();
            let context = b"my-app/v1 firmware".to_vec();
            let signature =
                M::sign_message_with_context(message.clone(), context.clone(), keys.signing_key).unwrap();
            assert_eq!(signature.len(), M::SIGNATURE_LEN);
            assert!(M::verify_signature_with_context(
                message.clone(), signature.clone(), context, keys.verification_key.clone()
            ).unwrap());
            // Not under another context, nor the empty one.
            assert!(!M::verify_signature_with_context(
                message.clone(), signature.clone(), b"my-app/v1 update".to_vec(), keys.verification_key.clone()
            ).unwrap());
            assert!(!M::verify_signature(message, signature, keys.verification_key).unwrap());
        }

        empty_context_is_the_plain_api => |M| {
            let keys = M::generate_signing_and_verification_key();
            let message = b"empty context".to_vec();
            let plain = M::sign_message(message.clone(), keys.signing_key.clone()).unwrap();
            let with_empty =
                M::sign_message_with_context(message.clone(), Vec::new(), keys.signing_key).unwrap();
            assert_eq!(plain, with_empty);
            assert!(M::verify_signature_with_context(message, plain, Vec::new(), keys.verification_key).unwrap());
        }

        context_length_is_capped_at_255_bytes => |M| {
            assert_eq!(M::MAX_CONTEXT_LEN, 255);
            let keys = M::generate_signing_and_verification_key();
            let message = b"long context".to_vec();
            let longest = vec![0x63; M::MAX_CONTEXT_LEN];
            let signature =
                M::sign_message_with_context(message.clone(), longest.clone(), keys.signing_key.clone()).unwrap();
            assert!(M::verify_signature_with_context(
                message.clone(), signature.clone(), longest, keys.verification_key.clone()
            ).unwrap());

            let too_long = vec![0x63; M::MAX_CONTEXT_LEN + 1];
            assert_eq!(
                M::sign_message_with_context(message.clone(), too_long.clone(), keys.signing_key),
                Err(CasError::InvalidParameters)
            );
            assert_eq!(
                M::verify_signature_with_context(message, signature, too_long, keys.verification_key),
                Err(CasError::InvalidParameters)
            );
        }
    }
}

/// API-contract tests for `CASMlKem` (FIPS 203), run for every parameter set:
/// round trips, the FIPS 203 key checks, implicit rejection, rejection of
/// another parameter set's keys and ciphertexts, and the `CasError` mapping.
/// The Wycheproof vectors are in `tests/wycheproof.rs`.
#[cfg(test)]
mod ml_kem_api {
    use cas_lib::error::CasError;
    use cas_lib::pqc::cas_ml_kem::{CASMlKem, CASMlKem1024, CASMlKem512, CASMlKem768};

    /// Expands one test body into a `#[test]` per parameter set.
    macro_rules! for_each_param_set {
        ($($name:ident => |$m:ident| $body:block)*) => {
            mod ml_kem_512 { use super::*; $(#[test] fn $name() { type $m = CASMlKem512; $body })* }
            mod ml_kem_768 { use super::*; $(#[test] fn $name() { type $m = CASMlKem768; $body })* }
            mod ml_kem_1024 { use super::*; $(#[test] fn $name() { type $m = CASMlKem1024; $body })* }
        };
    }

    for_each_param_set! {
        round_trip_gives_the_same_secret => |M| {
            let keys = M::generate_key_pair();
            let encap = M::encapsulate(keys.public_key).unwrap();
            assert_eq!(encap.shared_secret.len(), M::SHARED_SECRET_LEN);
            let shared = M::decapsulate(keys.secret_key, encap.ciphertext).unwrap();
            assert_eq!(shared, encap.shared_secret);
        }

        keys_and_encapsulations_are_fresh => |M| {
            let a = M::generate_key_pair();
            let b = M::generate_key_pair();
            assert_ne!(a.secret_key, b.secret_key);
            assert_ne!(a.public_key, b.public_key);
            let first = M::encapsulate(a.public_key.clone()).unwrap();
            let second = M::encapsulate(a.public_key).unwrap();
            assert_ne!(first.ciphertext, second.ciphertext);
            assert_ne!(first.shared_secret, second.shared_secret);
        }

        public_key_is_embedded_in_the_secret_key => |M| {
            // dk = dk_pke (384k) || ek || H(ek) || z
            let keys = M::generate_key_pair();
            let offset = M::PUBLIC_KEY_LEN - 32;
            assert_eq!(&keys.secret_key[offset..offset + M::PUBLIC_KEY_LEN], &keys.public_key[..]);
        }

        tampered_ciphertext_gives_a_different_secret => |M| {
            // FIPS 203 implicit rejection: no error, an unrelated secret.
            let keys = M::generate_key_pair();
            let encap = M::encapsulate(keys.public_key).unwrap();
            for byte in [0, M::CIPHERTEXT_LEN / 2, M::CIPHERTEXT_LEN - 1] {
                let mut tampered = encap.ciphertext.clone();
                tampered[byte] ^= 0x01;
                let shared = M::decapsulate(keys.secret_key.clone(), tampered).unwrap();
                assert_ne!(shared, encap.shared_secret, "tampered ciphertext byte {byte}");
            }
        }

        ciphertext_for_another_key_gives_a_different_secret => |M| {
            let recipient = M::generate_key_pair();
            let other = M::generate_key_pair();
            let encap = M::encapsulate(recipient.public_key).unwrap();
            let shared = M::decapsulate(other.secret_key, encap.ciphertext).unwrap();
            assert_ne!(shared, encap.shared_secret);
        }

        encapsulate_rejects_wrong_length_keys => |M| {
            let keys = M::generate_key_pair();
            let mut extended = keys.public_key.clone();
            extended.push(keys.public_key[0]);
            // Public bytes only: CodeQL treats anything derived from the secret
            // key, even its length in an assert message, as logged cleartext.
            let doubled = [keys.public_key.clone(), keys.public_key.clone()].concat();
            for bad in [Vec::new(), keys.public_key[..M::PUBLIC_KEY_LEN - 1].to_vec(), extended, doubled] {
                assert_eq!(M::encapsulate(bad.clone()).map(|_| ()), Err(CasError::InvalidKey), "length {}", bad.len());
            }
        }

        encapsulate_rejects_unreduced_coefficients => |M| {
            // FIPS 203 section 7.2: a 12-bit coefficient >= q = 3329. All-ones
            // bytes encode 4095 in both coefficients of the first three bytes.
            let keys = M::generate_key_pair();
            let mut bad = keys.public_key;
            bad[0] = 0xff;
            bad[1] = 0xff;
            bad[2] = 0xff;
            assert_eq!(M::encapsulate(bad).map(|_| ()), Err(CasError::InvalidKey));
        }

        decapsulate_rejects_wrong_lengths => |M| {
            let keys = M::generate_key_pair();
            let encap = M::encapsulate(keys.public_key.clone()).unwrap();
            for bad in [Vec::new(), keys.secret_key[..M::SECRET_KEY_LEN - 1].to_vec(), keys.public_key.clone()] {
                assert_eq!(M::decapsulate(bad, encap.ciphertext.clone()), Err(CasError::InvalidKey));
            }
            let mut long_ct = encap.ciphertext.clone();
            long_ct.push(0);
            for bad in [Vec::new(), encap.ciphertext[..M::CIPHERTEXT_LEN - 1].to_vec(), long_ct] {
                assert_eq!(M::decapsulate(keys.secret_key.clone(), bad), Err(CasError::InvalidInput));
            }
        }

        decapsulate_rejects_keys_failing_the_hash_check => |M| {
            // FIPS 203 section 7.3: H(ek) stored in dk must match the ek in dk.
            let keys = M::generate_key_pair();
            let encap = M::encapsulate(keys.public_key).unwrap();
            let ek_offset = M::PUBLIC_KEY_LEN - 32;
            let hash_offset = ek_offset + M::PUBLIC_KEY_LEN;
            for byte in [ek_offset, hash_offset - 1, hash_offset, hash_offset + 31] {
                let mut bad = keys.secret_key.clone();
                bad[byte] ^= 0x01;
                assert_eq!(
                    M::decapsulate(bad, encap.ciphertext.clone()),
                    Err(CasError::InvalidKey),
                    "secret key byte {byte} changed"
                );
            }
        }
    }

    #[test]
    fn parameter_sets_reject_each_others_keys_and_ciphertexts() {
        fn check<A: CASMlKem, B: CASMlKem>() {
            let a = A::generate_key_pair();
            let b = B::generate_key_pair();
            let a_encap = A::encapsulate(a.public_key.clone()).unwrap();
            assert_eq!(B::encapsulate(a.public_key).map(|_| ()), Err(CasError::InvalidKey));
            assert_eq!(B::decapsulate(a.secret_key, B::encapsulate(b.public_key).unwrap().ciphertext), Err(CasError::InvalidKey));
            assert_eq!(B::decapsulate(b.secret_key, a_encap.ciphertext), Err(CasError::InvalidInput));
        }
        check::<CASMlKem512, CASMlKem768>();
        check::<CASMlKem512, CASMlKem1024>();
        check::<CASMlKem768, CASMlKem512>();
        check::<CASMlKem768, CASMlKem1024>();
        check::<CASMlKem1024, CASMlKem512>();
        check::<CASMlKem1024, CASMlKem768>();
    }

    #[test]
    #[allow(deprecated)]
    fn deprecated_free_functions_are_ml_kem_1024() {
        use cas_lib::pqc::ml_kem::{ml_kem_1024_decapsulate, ml_kem_1024_encapsulate, ml_kem_1024_generate};
        // Keys from the old functions work with the trait, and the reverse.
        let old = ml_kem_1024_generate();
        assert_eq!((old.public_key.len(), old.secret_key.len()), (CASMlKem1024::PUBLIC_KEY_LEN, CASMlKem1024::SECRET_KEY_LEN));
        let encap = CASMlKem1024::encapsulate(old.public_key).unwrap();
        assert_eq!(ml_kem_1024_decapsulate(old.secret_key, encap.ciphertext).unwrap(), encap.shared_secret);

        let new = CASMlKem1024::generate_key_pair();
        let encap = ml_kem_1024_encapsulate(new.public_key).unwrap();
        assert_eq!(CASMlKem1024::decapsulate(new.secret_key, encap.ciphertext).unwrap(), encap.shared_secret);
    }
}

/// Known-answer tests for SLH-DSA (FIPS 205), every parameter set, from NIST
/// ACVP (usnistgov/ACVP-Server@975de31eb83d87039ec88934fdc47d8c312b892d).
/// Wycheproof has no SLH-DSA vectors. See `tests/data/slh-dsa/README.md`.
///
/// - `keyGen-internalProjection.json` is ACVP's `SLH-DSA-keyGen-FIPS205`
///   file, unchanged: 10 key pairs per set from `(skSeed, skPrf, pkSeed)`. Key
///   generation draws those seeds from the OS RNG and calls
///   `slh_keygen_internal`, which must reproduce the ACVP keys byte for byte.
/// - `sigGen-deterministic-pure.json` is extracted from ACVP's
///   `SLH-DSA-sigGen-FIPS205` file (38 MB): the deterministic, pure,
///   external-interface cases, which is what the public API implements. Three
///   per set, one of them with an empty context, each with the SHA-256 of the
///   expected signature, so the signatures are checked byte for byte without
///   committing them.
#[cfg(test)]
mod slh_dsa_kat {
    use cas_lib::hashers::{cas_hasher::CASHasher, sha2::CASSHA2};
    use cas_lib::pqc::cas_slh_dsa::*;
    use serde_json::Value;
    use slh_dsa::{signature::Keypair, ParameterSet, SigningKey};
    use std::sync::OnceLock;

    static KEYGEN: OnceLock<Value> = OnceLock::new();
    static SIGGEN: OnceLock<Value> = OnceLock::new();

    fn load(name: &str) -> Value {
        let path = format!("{}/tests/data/slh-dsa/{name}", env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("{path}: {err}"));
        serde_json::from_str(&text).unwrap_or_else(|err| panic!("{path}: {err}"))
    }

    fn decode_hex(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0, "hex input must have an even length");
        hex.as_bytes()
            .chunks(2)
            .map(|chunk| u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap())
            .collect()
    }

    fn hex_field(obj: &Value, key: &str) -> Vec<u8> {
        decode_hex(obj[key].as_str().unwrap_or_else(|| panic!("missing field `{key}`")))
    }

    /// `slh_keygen_internal` reproduces every ACVP key pair of the set, in the
    /// encoding the public API takes.
    fn keygen<S: CASSlhDsa, P: ParameterSet>(name: &str) {
        let file = KEYGEN.get_or_init(|| load("keyGen-internalProjection.json"));
        let group = file["testGroups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|group| group["parameterSet"] == name)
            .unwrap_or_else(|| panic!("no keyGen group for {name}"));
        let tests = group["tests"].as_array().unwrap();
        assert_eq!(tests.len(), 10, "{name}");

        for test in tests {
            let (sk, pk) = (hex_field(test, "sk"), hex_field(test, "pk"));
            assert_eq!((sk.len(), pk.len()), (S::SIGNING_KEY_LEN, S::VERIFICATION_KEY_LEN), "{name}");
            let key = SigningKey::<P>::slh_keygen_internal(
                &hex_field(test, "skSeed"),
                &hex_field(test, "skPrf"),
                &hex_field(test, "pkSeed"),
            );
            assert_eq!(key.to_vec(), sk, "{name} tcId {}", test["tcId"]);
            assert_eq!(key.verifying_key().to_bytes().to_vec(), pk, "{name} tcId {}", test["tcId"]);
        }
    }

    /// Signing reproduces the ACVP signatures (by SHA-256), and they verify
    /// under their context only.
    fn siggen<S: CASSlhDsa>(name: &str) {
        let file = SIGGEN.get_or_init(|| load("sigGen-deterministic-pure.json"));
        let cases: Vec<&Value> = file["tests"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|case| case["parameterSet"] == name)
            .collect();
        assert_eq!(cases.len(), 3, "{name}");
        assert!(cases.iter().any(|case| case["context"] == ""), "{name}: no empty-context case");

        for case in cases {
            let tc = &case["tcId"];
            let (sk, pk) = (hex_field(case, "sk"), hex_field(case, "pk"));
            let (message, context) = (hex_field(case, "message"), hex_field(case, "context"));

            // The empty-context case goes through the plain API.
            let signature = if context.is_empty() {
                S::sign_message(message.clone(), sk).unwrap()
            } else {
                S::sign_message_with_context(message.clone(), context.clone(), sk).unwrap()
            };
            assert_eq!(signature.len(), S::SIGNATURE_LEN, "{name} tcId {tc}");
            assert_eq!(case["signatureLen"].as_u64(), Some(S::SIGNATURE_LEN as u64), "{name} tcId {tc}");
            assert_eq!(
                CASSHA2::hash_256(signature.clone()),
                hex_field(case, "signatureSha256"),
                "{name} tcId {tc}: signature differs from ACVP"
            );

            assert!(S::verify_signature_with_context(message.clone(), signature.clone(), context.clone(), pk.clone()).unwrap());
            if context.is_empty() {
                assert!(S::verify_signature(message, signature, pk).unwrap());
            } else {
                assert!(!S::verify_signature(message, signature, pk).unwrap(), "{name} tcId {tc}: verified without its context");
            }
        }
    }

    #[test]
    fn vector_files_cover_every_parameter_set() {
        let keygen = KEYGEN.get_or_init(|| load("keyGen-internalProjection.json"));
        assert_eq!(keygen["testGroups"].as_array().unwrap().len(), 12);
        let siggen = SIGGEN.get_or_init(|| load("sigGen-deterministic-pure.json"));
        assert_eq!(siggen["tests"].as_array().unwrap().len(), 36);
    }

    /// `s` sets sign slowly; unoptimized (debug) builds skip them. CI runs
    /// the tests with `--release`.
    macro_rules! acvp_tests {
        ($($(#[$attr:meta])* $test:ident => $name:literal, $s:ty, $p:ty;)*) => {$(
            #[test]
            $(#[$attr])*
            fn $test() {
                keygen::<$s, $p>($name);
                siggen::<$s>($name);
            }
        )*};
    }

    acvp_tests! {
        #[cfg_attr(debug_assertions, ignore = "slow unoptimized: run with --release")]
        sha2_128s => "SLH-DSA-SHA2-128s", CASSlhDsaSha2_128s, slh_dsa::Sha2_128s;
        sha2_128f => "SLH-DSA-SHA2-128f", CASSlhDsaSha2_128f, slh_dsa::Sha2_128f;
        #[cfg_attr(debug_assertions, ignore = "slow unoptimized: run with --release")]
        sha2_192s => "SLH-DSA-SHA2-192s", CASSlhDsaSha2_192s, slh_dsa::Sha2_192s;
        sha2_192f => "SLH-DSA-SHA2-192f", CASSlhDsaSha2_192f, slh_dsa::Sha2_192f;
        #[cfg_attr(debug_assertions, ignore = "slow unoptimized: run with --release")]
        sha2_256s => "SLH-DSA-SHA2-256s", CASSlhDsaSha2_256s, slh_dsa::Sha2_256s;
        sha2_256f => "SLH-DSA-SHA2-256f", CASSlhDsaSha2_256f, slh_dsa::Sha2_256f;
        #[cfg_attr(debug_assertions, ignore = "slow unoptimized: run with --release")]
        shake_128s => "SLH-DSA-SHAKE-128s", CASSlhDsaShake128s, slh_dsa::Shake128s;
        shake_128f => "SLH-DSA-SHAKE-128f", CASSlhDsaShake128f, slh_dsa::Shake128f;
        #[cfg_attr(debug_assertions, ignore = "slow unoptimized: run with --release")]
        shake_192s => "SLH-DSA-SHAKE-192s", CASSlhDsaShake192s, slh_dsa::Shake192s;
        shake_192f => "SLH-DSA-SHAKE-192f", CASSlhDsaShake192f, slh_dsa::Shake192f;
        #[cfg_attr(debug_assertions, ignore = "slow unoptimized: run with --release")]
        shake_256s => "SLH-DSA-SHAKE-256s", CASSlhDsaShake256s, slh_dsa::Shake256s;
        shake_256f => "SLH-DSA-SHAKE-256f", CASSlhDsaShake256f, slh_dsa::Shake256f;
    }
}

/// API-contract tests for `CASSlhDsa` (FIPS 205), for every parameter set:
/// encoded sizes, fresh keys, tamper detection, context binding and the
/// 255-byte context cap, and the `CasError` mapping for malformed inputs.
#[cfg(test)]
mod slh_dsa_api {
    use cas_lib::error::CasError;
    use cas_lib::pqc::cas_slh_dsa::*;

    /// Signing with an `s` set takes up to about a second in a release build
    /// (and minutes unoptimized, so debug builds skip those sets), so each
    /// set's contract is one test that signs twice.
    fn api_contract<S: CASSlhDsa>() {
        let keys = S::generate_signing_and_verification_key();
        let vk = keys.verification_key.clone();
        assert_eq!(keys.signing_key.len(), S::SIGNING_KEY_LEN);
        assert_eq!(vk.len(), S::VERIFICATION_KEY_LEN);
        // The verification key, PK.seed || PK.root, is the second half of the
        // signing key.
        assert_eq!(&keys.signing_key[S::SIGNING_KEY_LEN / 2..], &vk[..]);
        let other = S::generate_signing_and_verification_key();
        assert_ne!(other.signing_key, keys.signing_key);

        let message = b"SLH-DSA contract".to_vec();
        let signature = S::sign_message(message.clone(), keys.signing_key.clone()).unwrap();
        assert_eq!(signature.len(), S::SIGNATURE_LEN);
        assert!(S::verify_signature(message.clone(), signature.clone(), vk.clone()).unwrap());
        assert!(!S::verify_signature(b"other message".to_vec(), signature.clone(), vk.clone()).unwrap());
        assert!(!S::verify_signature(message.clone(), signature.clone(), other.verification_key).unwrap());
        for byte in [0, S::SIGNATURE_LEN / 2, S::SIGNATURE_LEN - 1] {
            let mut tampered = signature.clone();
            tampered[byte] ^= 0x01;
            let verified = S::verify_signature(message.clone(), tampered, vk.clone()).unwrap_or(false);
            assert!(!verified, "tampered signature byte {byte} still verified");
        }

        // A signature made under a context verifies under that context only.
        let context = vec![0x63; S::MAX_CONTEXT_LEN];
        let with_context =
            S::sign_message_with_context(message.clone(), context.clone(), keys.signing_key.clone()).unwrap();
        assert!(S::verify_signature_with_context(message.clone(), with_context.clone(), context.clone(), vk.clone()).unwrap());
        assert!(!S::verify_signature(message.clone(), with_context.clone(), vk.clone()).unwrap());
        assert!(!S::verify_signature_with_context(message.clone(), with_context.clone(), b"other".to_vec(), vk.clone()).unwrap());
        assert!(!S::verify_signature_with_context(message.clone(), signature.clone(), context, vk.clone()).unwrap());
        assert!(S::verify_signature_with_context(message.clone(), signature.clone(), Vec::new(), vk.clone()).unwrap());

        let too_long = vec![0x63; S::MAX_CONTEXT_LEN + 1];
        assert_eq!(
            S::sign_message_with_context(message.clone(), too_long.clone(), keys.signing_key.clone()),
            Err(CasError::InvalidParameters)
        );
        assert_eq!(
            S::verify_signature_with_context(message.clone(), with_context, too_long, vk.clone()),
            Err(CasError::InvalidParameters)
        );

        let mut extended = keys.signing_key.clone();
        extended.push(keys.signing_key[0]);
        for bad_sk in [Vec::new(), keys.signing_key[..S::SIGNING_KEY_LEN - 1].to_vec(), extended, vk.clone()] {
            let len = bad_sk.len();
            assert_eq!(S::sign_message(message.clone(), bad_sk), Err(CasError::InvalidKey), "signing key of length {len}");
        }
        let mut extended = vk.clone();
        extended.push(vk[0]);
        for bad_vk in [Vec::new(), vk[..S::VERIFICATION_KEY_LEN - 1].to_vec(), extended, keys.signing_key.clone()] {
            let len = bad_vk.len();
            assert_eq!(
                S::verify_signature(message.clone(), signature.clone(), bad_vk),
                Err(CasError::InvalidKey),
                "verification key of length {len}"
            );
        }
        let mut extended = signature.clone();
        extended.push(0);
        for bad_sig in [Vec::new(), signature[..S::SIGNATURE_LEN - 1].to_vec(), extended] {
            let len = bad_sig.len();
            assert_eq!(
                S::verify_signature(message.clone(), bad_sig, vk.clone()),
                Err(CasError::InvalidSignature),
                "signature of length {len}"
            );
        }
    }

    macro_rules! api_tests {
        ($($(#[$attr:meta])* $test:ident => $s:ty),* $(,)?) => {$(
            #[test]
            $(#[$attr])*
            fn $test() {
                api_contract::<$s>();
            }
        )*};
    }

    api_tests! {
        #[cfg_attr(debug_assertions, ignore = "slow unoptimized: run with --release")]
        sha2_128s => CASSlhDsaSha2_128s,
        sha2_128f => CASSlhDsaSha2_128f,
        #[cfg_attr(debug_assertions, ignore = "slow unoptimized: run with --release")]
        sha2_192s => CASSlhDsaSha2_192s,
        sha2_192f => CASSlhDsaSha2_192f,
        #[cfg_attr(debug_assertions, ignore = "slow unoptimized: run with --release")]
        sha2_256s => CASSlhDsaSha2_256s,
        sha2_256f => CASSlhDsaSha2_256f,
        #[cfg_attr(debug_assertions, ignore = "slow unoptimized: run with --release")]
        shake_128s => CASSlhDsaShake128s,
        shake_128f => CASSlhDsaShake128f,
        #[cfg_attr(debug_assertions, ignore = "slow unoptimized: run with --release")]
        shake_192s => CASSlhDsaShake192s,
        shake_192f => CASSlhDsaShake192f,
        #[cfg_attr(debug_assertions, ignore = "slow unoptimized: run with --release")]
        shake_256s => CASSlhDsaShake256s,
        shake_256f => CASSlhDsaShake256f,
    }

    /// Sets with the same lengths but another hash family, or another
    /// trade-off, reject each other's signatures.
    #[test]
    fn parameter_sets_reject_each_others_signatures() {
        let message = b"cross parameter set".to_vec();
        let keys = CASSlhDsaShake128f::generate_signing_and_verification_key();
        let signature = CASSlhDsaShake128f::sign_message(message.clone(), keys.signing_key).unwrap();
        let vk = keys.verification_key;

        // Same key and signature lengths, SHA-2 instead of SHAKE.
        assert!(!CASSlhDsaSha2_128f::verify_signature(message.clone(), signature.clone(), vk.clone()).unwrap());
        // Same key lengths, the small-signature trade-off.
        assert_eq!(
            CASSlhDsaShake128s::verify_signature(message.clone(), signature.clone(), vk.clone()),
            Err(CasError::InvalidSignature)
        );
        // Another security category.
        assert_eq!(CASSlhDsaShake192f::verify_signature(message, signature, vk), Err(CasError::InvalidKey));
    }

    #[test]
    #[allow(deprecated)]
    fn deprecated_free_functions_are_shake_128f() {
        use cas_lib::pqc::slh_dsa;
        let keys = slh_dsa::generate_signing_and_verification_key();
        assert_eq!(keys.signing_key.len(), CASSlhDsaShake128f::SIGNING_KEY_LEN);
        let message = b"old api".to_vec();
        let signature = slh_dsa::sign_message(message.clone(), keys.signing_key.clone()).unwrap();
        assert_eq!(signature, CASSlhDsaShake128f::sign_message(message.clone(), keys.signing_key).unwrap());
        assert!(slh_dsa::verify_signature(message.clone(), signature.clone(), keys.verification_key.clone()).unwrap());
        assert!(CASSlhDsaShake128f::verify_signature(message, signature, keys.verification_key).unwrap());
    }
}

/// X-Wing (draft-connolly-cfrg-xwing-kem-06): the draft's Appendix C vectors
/// (`tests/data/x-wing/draft-06-test-vectors.json`) and the API contract.
#[cfg(test)]
mod x_wing {
    use cas_lib::error::CasError;
    use cas_lib::pqc::cas_ml_kem::{CASMlKem, CASMlKem768};
    use cas_lib::pqc::cas_x_wing::{CASXWing, CASXWingKem};
    use serde_json::Value;
    use x_wing::{Decapsulator, DecapsulationKey, KeyExport};

    fn decode_hex(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0, "hex input must have an even length");
        hex.as_bytes()
            .chunks(2)
            .map(|chunk| u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap())
            .collect()
    }

    fn vectors() -> Vec<Value> {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/x-wing/draft-06-test-vectors.json");
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn field(vector: &Value, key: &str) -> Vec<u8> {
        decode_hex(vector[key].as_str().unwrap())
    }

    #[test]
    fn draft_vectors() {
        let vectors = vectors();
        assert_eq!(vectors.len(), 3);
        for vector in &vectors {
            let (sk, pk, ct, ss) = (field(vector, "sk"), field(vector, "pk"), field(vector, "ct"), field(vector, "ss"));
            // Key generation uses the 32-byte seed as the secret key.
            assert_eq!(sk, field(vector, "seed"));

            // Decapsulation through the public API.
            assert_eq!(CASXWing::decapsulate(sk.clone(), ct.clone()).unwrap(), ss);

            // The public key the seed derives, and deterministic encapsulation
            // with the vector's randomness (the crate's `hazmat` API, which the
            // public, randomized `encapsulate` calls with OS randomness).
            let seed: [u8; 32] = sk.as_slice().try_into().unwrap();
            let dk = DecapsulationKey::from(seed);
            assert_eq!(dk.encapsulation_key().to_bytes().to_vec(), pk);
            let eseed: [u8; 64] = field(vector, "eseed").try_into().unwrap();
            let (det_ct, det_ss) = dk.encapsulation_key().encapsulate_deterministic(&eseed.into());
            assert_eq!((det_ct.to_vec(), det_ss.to_vec()), (ct, ss));

            // The vector's public key works with the public API.
            let encap = CASXWing::encapsulate(pk).unwrap();
            assert_eq!(CASXWing::decapsulate(sk, encap.ciphertext).unwrap(), encap.shared_secret);
        }
    }

    #[test]
    fn round_trip_and_fresh_keys() {
        let keys = CASXWing::generate_key_pair();
        assert_eq!((keys.public_key.len(), keys.secret_key.len()), (CASXWing::PUBLIC_KEY_LEN, CASXWing::SECRET_KEY_LEN));
        let encap = CASXWing::encapsulate(keys.public_key.clone()).unwrap();
        assert_eq!(encap.ciphertext.len(), CASXWing::CIPHERTEXT_LEN);
        assert_eq!(encap.shared_secret.len(), CASXWing::SHARED_SECRET_LEN);
        assert_eq!(CASXWing::decapsulate(keys.secret_key.clone(), encap.ciphertext.clone()).unwrap(), encap.shared_secret);

        let again = CASXWing::encapsulate(keys.public_key).unwrap();
        assert_ne!(again.ciphertext, encap.ciphertext);
        assert_ne!(again.shared_secret, encap.shared_secret);
        let other = CASXWing::generate_key_pair();
        assert_ne!(other.secret_key, keys.secret_key);
    }

    #[test]
    fn tampered_or_misdirected_ciphertext_gives_a_different_secret() {
        let keys = CASXWing::generate_key_pair();
        let encap = CASXWing::encapsulate(keys.public_key).unwrap();
        // The ML-KEM ciphertext, and the X25519 share at the end (bytes 1088..1120).
        for byte in [0, 500, 1087, 1088, 1119] {
            let mut tampered = encap.ciphertext.clone();
            tampered[byte] ^= 0x01;
            let shared = CASXWing::decapsulate(keys.secret_key.clone(), tampered).unwrap();
            assert!(shared != encap.shared_secret, "tampered ciphertext byte {byte}");
        }
        let other = CASXWing::generate_key_pair();
        assert!(CASXWing::decapsulate(other.secret_key, encap.ciphertext).unwrap() != encap.shared_secret);
    }

    #[test]
    fn wrong_lengths_are_rejected() {
        let keys = CASXWing::generate_key_pair();
        let encap = CASXWing::encapsulate(keys.public_key.clone()).unwrap();

        let mut long_pk = keys.public_key.clone();
        long_pk.push(0);
        let ml_kem_768 = CASMlKem768::generate_key_pair();
        for bad in [Vec::new(), keys.public_key[..CASXWing::PUBLIC_KEY_LEN - 1].to_vec(), long_pk, ml_kem_768.public_key] {
            assert_eq!(CASXWing::encapsulate(bad).map(|_| ()), Err(CasError::InvalidKey));
        }

        let mut long_sk = keys.secret_key.clone();
        long_sk.push(0);
        for bad in [Vec::new(), keys.secret_key[..31].to_vec(), long_sk] {
            assert_eq!(CASXWing::decapsulate(bad, encap.ciphertext.clone()), Err(CasError::InvalidKey));
        }

        let mut long_ct = encap.ciphertext.clone();
        long_ct.push(0);
        for bad in [Vec::new(), encap.ciphertext[..CASXWing::CIPHERTEXT_LEN - 1].to_vec(), long_ct] {
            assert_eq!(CASXWing::decapsulate(keys.secret_key.clone(), bad), Err(CasError::InvalidInput));
        }
    }

    #[test]
    fn ml_kem_half_gets_the_fips_203_modulus_check() {
        // 0xFF 0xFF 0xFF encodes two 12-bit coefficients of 4095 >= q = 3329.
        let mut bad = CASXWing::generate_key_pair().public_key;
        bad[..3].copy_from_slice(&[0xff; 3]);
        assert_eq!(CASXWing::encapsulate(bad).map(|_| ()), Err(CasError::InvalidKey));
    }
}
