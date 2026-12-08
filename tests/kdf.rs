//! HKDF and ANSI X9.63 KDF tests. The HKDF known-answer tests are the Wycheproof
//! `hkdf_sha256`, `hkdf_sha384` and `hkdf_sha512` files in `tests/wycheproof.rs`,
//! which also cover empty salts; the X9.63 ones are NIST CAVP's
//! `tests/data/kdf/ansx963_2001.rsp`.
//! Inputs here are random: CodeQL flags literal salts and keys, even in tests.

use cas_lib::error::CasError;
use cas_lib::kdf::cas_hkdf::{CASHkdfSha256, CASHkdfSha384, CASHkdfSha512, CASHKDF};
use cas_lib::kdf::cas_x963::{CASX963Kdf, CASX963KdfSha256, CASX963KdfSha512};
fn random(len: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    getrandom::fill(&mut bytes).expect("getrandom failure");
    bytes
}

/// One PRK, several `expand` calls with distinct `info`: the keys differ, and
/// each matches what `derive` gives for the same inputs.
fn one_prk_many_keys<H: CASHKDF>() {
    let salt = random(H::HASH_LEN);
    let ikm = random(96);
    let prk = H::extract(salt.clone(), ikm.clone());
    assert_eq!(prk.len(), H::HASH_LEN);

    let send = H::expand(prk.clone(), b"chat/v1 send".to_vec(), 32).unwrap();
    let receive = H::expand(prk, b"chat/v1 receive".to_vec(), 32).unwrap();
    assert_eq!(send.len(), 32);
    assert_ne!(send, receive);
    assert_eq!(send, H::derive(salt, ikm, b"chat/v1 send".to_vec(), 32).unwrap());
}

#[test]
fn sha256_one_prk_many_keys() {
    one_prk_many_keys::<CASHkdfSha256>();
}

#[test]
fn sha512_one_prk_many_keys() {
    one_prk_many_keys::<CASHkdfSha384>();
    one_prk_many_keys::<CASHkdfSha512>();
}

fn output_length_limits<H: CASHKDF>() {
    let prk = random(H::HASH_LEN);
    let ikm = random(32);
    let max = H::MAX_OUTPUT_LEN;
    assert_eq!(max, 255 * H::HASH_LEN);

    assert_eq!(H::expand(prk.clone(), Vec::new(), 1).unwrap().len(), 1);
    assert_eq!(H::expand(prk.clone(), Vec::new(), max).unwrap().len(), max);
    assert_eq!(H::expand(prk.clone(), Vec::new(), 0), Err(CasError::InvalidParameters));
    assert_eq!(H::expand(prk, Vec::new(), max + 1), Err(CasError::InvalidParameters));

    assert_eq!(H::derive(Vec::new(), ikm.clone(), Vec::new(), max).unwrap().len(), max);
    assert_eq!(H::derive(Vec::new(), ikm.clone(), Vec::new(), 0), Err(CasError::InvalidParameters));
    assert_eq!(H::derive(Vec::new(), ikm, Vec::new(), max + 1), Err(CasError::InvalidParameters));
}

#[test]
fn sha256_output_length_limits() {
    output_length_limits::<CASHkdfSha256>();
}

#[test]
fn sha512_output_length_limits() {
    output_length_limits::<CASHkdfSha384>();
    output_length_limits::<CASHkdfSha512>();
}

/// RFC 5869 section 2.3: the PRK must be at least `HashLen` bytes.
fn short_prk_is_rejected<H: CASHKDF>() {
    let prk = random(H::HASH_LEN + 1);
    assert_eq!(
        H::expand(prk[..H::HASH_LEN - 1].to_vec(), Vec::new(), 32),
        Err(CasError::InvalidKey)
    );
    assert!(H::expand(prk, Vec::new(), 32).is_ok());
}

#[test]
fn sha256_short_prk_is_rejected() {
    short_prk_is_rejected::<CASHkdfSha256>();
}

#[test]
fn sha512_short_prk_is_rejected() {
    short_prk_is_rejected::<CASHkdfSha384>();
    short_prk_is_rejected::<CASHkdfSha512>();
}

#[test]
fn sha256_and_sha512_differ() {
    let ikm = random(32);
    let okm256 = CASHkdfSha256::derive(Vec::new(), ikm.clone(), Vec::new(), 32).unwrap();
    let okm512 = CASHkdfSha512::derive(Vec::new(), ikm.clone(), Vec::new(), 32).unwrap();
    assert_ne!(okm256, okm512);
    assert_eq!(CASHkdfSha256::extract(Vec::new(), ikm.clone()).len(), 32);
    assert_eq!(CASHkdfSha512::extract(Vec::new(), ikm).len(), 64);
}

#[test]
fn hkdf_sha384_lengths() {
    assert_eq!((CASHkdfSha384::HASH_LEN, CASHkdfSha384::MAX_OUTPUT_LEN), (48, 12240));
}

/// `(Z, SharedInfo, key_data)` from the `[SHA-256]` / `[SHA-512]` sections of
/// the NIST CAVP SP 800-135 ANS X9.63-2001 file. The other hashes are skipped.
fn x963_vectors(hash: &str) -> Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/kdf/ansx963_2001.rsp")).unwrap();
    let (mut section, mut z, mut info) = (String::new(), None, None);
    let mut cases = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.starts_with("[SHA") {
            section = line.to_string();
        } else if let Some(v) = line.strip_prefix("Z = ") {
            z = Some(hex(v));
        } else if let Some(v) = line.strip_prefix("SharedInfo =") {
            info = Some(hex(v.trim()));
        } else if let Some(v) = line.strip_prefix("key_data = ") {
            let (z, info) = (z.take().unwrap(), info.take().unwrap());
            if section == format!("[{hash}]") {
                cases.push((z, info, hex(v)));
            }
        }
    }
    cases
}

fn x963_cavp<K: CASX963Kdf>(hash: &str) {
    let cases = x963_vectors(hash);
    // Two groups per hash: without and with SharedInfo, 10 cases each.
    assert_eq!(cases.len(), 20, "{hash}");
    assert!(cases.iter().any(|(_, info, _)| info.is_empty()) && cases.iter().any(|(_, info, _)| !info.is_empty()));
    for (z, info, expected) in cases {
        assert_eq!(K::derive(z, info, expected.len()).unwrap(), expected, "{hash}");
    }
}

#[test]
fn x963_sha256_cavp() {
    x963_cavp::<CASX963KdfSha256>("SHA-256");
}

#[test]
fn x963_sha512_cavp() {
    x963_cavp::<CASX963KdfSha512>("SHA-512");
}

fn x963_contract<K: CASX963Kdf>(hash_len: usize) {
    assert_eq!((K::HASH_LEN, K::MAX_OUTPUT_LEN), (hash_len, 255 * hash_len));
    let z = random(32);
    let info = random(16);
    // Output longer than one block, and a shorter output is a prefix of it.
    let long = K::derive(z.clone(), info.clone(), 3 * hash_len + 5).unwrap();
    assert_eq!(K::derive(z.clone(), info.clone(), 7).unwrap(), long[..7]);
    assert_ne!(K::derive(z.clone(), random(16), 32).unwrap(), long[..32]);
    assert_eq!(K::derive(z.clone(), info.clone(), K::MAX_OUTPUT_LEN).unwrap().len(), K::MAX_OUTPUT_LEN);

    assert_eq!(K::derive(z.clone(), info.clone(), 0), Err(CasError::InvalidParameters));
    assert_eq!(K::derive(z, info.clone(), K::MAX_OUTPUT_LEN + 1), Err(CasError::InvalidParameters));
    assert_eq!(K::derive(Vec::new(), info, 32), Err(CasError::InvalidKey));
}

#[test]
fn x963_sha256_contract() {
    x963_contract::<CASX963KdfSha256>(32);
}

#[test]
fn x963_sha512_contract() {
    x963_contract::<CASX963KdfSha512>(64);
}
