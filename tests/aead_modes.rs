//! The AEAD modes in `cas_lib::symmetric::aead_modes` (issue #155): the
//! `CASAeadSeal` contract for each, and the RFC 7253 (OCB3) and C2SP
//! (XAES-256-GCM) vectors through `open`. Wycheproof vectors for
//! XChaCha20-Poly1305, AES-SIV, AES-CCM and AES-EAX are in `tests/wycheproof.rs`.

use cas_lib::error::CasError;
use cas_lib::symmetric::aead_modes::*;
use cas_lib::symmetric::cas_symmetric_encryption::CASAeadSeal;
use serde_json::Value;

const TAG_LEN: usize = 16;

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "hex input must have an even length");
    hex.as_bytes()
        .chunks(2)
        .map(|chunk| u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap())
        .collect()
}

fn load(name: &str) -> Value {
    let path = format!("{}/tests/data/aead/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hex(obj: &Value, key: &str) -> Vec<u8> {
    decode_hex(obj[key].as_str().unwrap())
}

macro_rules! for_each_mode {
    ($($name:ident => |$a:ident| $body:block)*) => {
        $(mod $name {
            use super::*;
            #[test] fn xchacha20_poly1305() { type $a = CASXChacha20Poly1305; $body }
            #[test] fn xaes_256_gcm() { type $a = CASXAES256Gcm; $body }
            #[test] fn aes_128_siv() { type $a = CASAES128SivCmac; $body }
            #[test] fn aes_256_siv() { type $a = CASAES256SivCmac; $body }
            #[test] fn aes_128_ccm() { type $a = CASAES128Ccm; $body }
            #[test] fn aes_256_ccm() { type $a = CASAES256Ccm; $body }
            #[test] fn aes_128_eax() { type $a = CASAES128Eax; $body }
            #[test] fn aes_256_eax() { type $a = CASAES256Eax; $body }
            #[test] fn aes_128_ocb3() { type $a = CASAES128Ocb3; $body }
            #[test] fn aes_256_ocb3() { type $a = CASAES256Ocb3; $body }
        })*
    };
}

/// `generate_key` for each mode, as a function pointer (it's an inherent
/// method, not part of `CASAeadSeal`).
trait GenerateKey {
    fn key() -> Vec<u8>;
}

macro_rules! generate_key {
    ($($ty:ty),*) => {$(
        impl GenerateKey for $ty {
            fn key() -> Vec<u8> {
                <$ty>::generate_key().unwrap()
            }
        }
    )*};
}

generate_key!(
    CASXChacha20Poly1305, CASXAES256Gcm, CASAES128SivCmac, CASAES256SivCmac, CASAES128Ccm,
    CASAES256Ccm, CASAES128Eax, CASAES256Eax, CASAES128Ocb3, CASAES256Ocb3
);

for_each_mode! {
    generate_key_has_key_len_and_is_fresh => |A| {
        let key = A::key();
        assert_eq!(key.len(), A::KEY_LEN);
        assert_ne!(key, A::key());
    }

    round_trip_with_and_without_aad => |A| {
        let key = A::key();
        for plaintext in [Vec::new(), b"x".to_vec(), vec![0x5a; 1000]] {
            let sealed = A::seal(key.clone(), plaintext.clone(), None).unwrap();
            assert_eq!(sealed.len(), A::NONCE_LEN + plaintext.len() + TAG_LEN);
            assert_eq!(A::open(key.clone(), sealed, None).unwrap(), plaintext);

            let aad = Some(b"header".to_vec());
            let sealed = A::seal(key.clone(), plaintext.clone(), aad.clone()).unwrap();
            assert_eq!(A::open(key.clone(), sealed, aad).unwrap(), plaintext);
        }
        // `None` is the same as empty AAD.
        let sealed = A::seal(key.clone(), b"m".to_vec(), Some(Vec::new())).unwrap();
        assert_eq!(A::open(key, sealed, None).unwrap(), b"m");
    }

    every_seal_uses_a_fresh_nonce => |A| {
        let key = A::key();
        let a = A::seal(key.clone(), b"same".to_vec(), None).unwrap();
        let b = A::seal(key, b"same".to_vec(), None).unwrap();
        assert_ne!(a[..A::NONCE_LEN], b[..A::NONCE_LEN]);
        assert_ne!(a, b);
    }

    tampering_is_detected => |A| {
        let key = A::key();
        let sealed = A::seal(key.clone(), b"attack at dawn".to_vec(), Some(b"aad".to_vec())).unwrap();
        for byte in [0, A::NONCE_LEN, sealed.len() / 2, sealed.len() - 1] {
            let mut tampered = sealed.clone();
            tampered[byte] ^= 0x01;
            assert_eq!(
                A::open(key.clone(), tampered, Some(b"aad".to_vec())),
                Err(CasError::DecryptionFailed),
                "byte {byte}"
            );
        }
        assert_eq!(A::open(key.clone(), sealed.clone(), Some(b"aaD".to_vec())), Err(CasError::DecryptionFailed));
        assert_eq!(A::open(key, sealed.clone(), None), Err(CasError::DecryptionFailed));
        assert_eq!(A::open(A::key(), sealed, Some(b"aad".to_vec())), Err(CasError::DecryptionFailed));
    }

    short_blobs_and_bad_keys_are_rejected => |A| {
        let key = A::key();
        for len in [0, A::NONCE_LEN, A::NONCE_LEN + TAG_LEN - 1] {
            assert_eq!(A::open(key.clone(), vec![0; len], None), Err(CasError::InvalidInput), "length {len}");
        }
        let mut long_key = key.clone();
        long_key.push(0);
        for bad in [Vec::new(), key[..A::KEY_LEN - 1].to_vec(), long_key] {
            assert_eq!(A::seal(bad.clone(), b"m".to_vec(), None), Err(CasError::InvalidKey));
            assert_eq!(A::open(bad, vec![0; 64], None), Err(CasError::InvalidKey));
        }
    }
}

/// RFC 7253 Appendix A: AES-128-OCB3 with a 96-bit nonce and 128-bit tag.
/// `C` is `ciphertext || tag`, so `nonce || C` is a sealed blob.
#[test]
fn ocb3_rfc7253_vectors() {
    let file = load("ocb3-rfc7253.json");
    let key = hex(&file, "key");
    let cases = file["tests"].as_array().unwrap();
    assert_eq!(cases.len(), 16);
    for case in cases {
        let sealed = [hex(case, "nonce"), hex(case, "ciphertext")].concat();
        let opened = CASAES128Ocb3::open(key.clone(), sealed, Some(hex(case, "aad"))).unwrap();
        assert_eq!(opened, hex(case, "plaintext"), "nonce {}", case["nonce"]);
    }
}

/// The C2SP XAES-256-GCM test vectors; `Ciphertext` is `ciphertext || tag`.
#[test]
fn xaes_256_gcm_c2sp_vectors() {
    let file = load("xaes-256-gcm-c2sp.json");
    let cases = file["tests"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for case in cases {
        let sealed = [hex(case, "nonce"), hex(case, "ciphertext")].concat();
        let opened = CASXAES256Gcm::open(hex(case, "key"), sealed, Some(hex(case, "aad"))).unwrap();
        assert_eq!(opened, hex(case, "plaintext"));
    }
}

/// The existing AEADs report their key lengths through the trait too.
#[test]
fn key_len_of_the_existing_aeads() {
    use cas_lib::sponges::ascon_aead::AsconAead;
    use cas_lib::symmetric::{aes::*, aes_gcm_siv::*, chacha20poly1305::CASChacha20Poly1305};
    assert_eq!(<CASAES128 as CASAeadSeal>::KEY_LEN, 16);
    assert_eq!(<CASAES256 as CASAeadSeal>::KEY_LEN, 32);
    assert_eq!(<CASAES128SIV as CASAeadSeal>::KEY_LEN, 16);
    assert_eq!(<CASAES256SIV as CASAeadSeal>::KEY_LEN, 32);
    assert_eq!(<CASChacha20Poly1305 as CASAeadSeal>::KEY_LEN, 32);
    assert_eq!(<AsconAead as CASAeadSeal>::KEY_LEN, 16);
}

/// CCM with a 12-byte nonce has a 3-byte length field: messages up to
/// 2^24 - 1 bytes seal, longer ones fail cleanly.
#[test]
fn ccm_message_length_limit() {
    let key = CASAES128Ccm::generate_key().unwrap();
    let max = (1 << 24) - 1;
    let sealed = CASAES128Ccm::seal(key.clone(), vec![0x42; max], None).unwrap();
    assert_eq!(CASAES128Ccm::open(key.clone(), sealed, None).unwrap().len(), max);
    assert_eq!(CASAES128Ccm::seal(key, vec![0x42; max + 1], None), Err(CasError::EncryptionFailed));
}
