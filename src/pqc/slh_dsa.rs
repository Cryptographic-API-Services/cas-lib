use std::mem::MaybeUninit;

// `slh-dsa` does not re-export typenum; this is the same `typenum` crate (there
// is only one version in the build), so `Unsigned` is the trait its key and
// signature lengths implement.
use aes_gcm::aead::array::typenum::Unsigned;
use slh_dsa::signature::Keypair;
use slh_dsa::*;
use zeroize::Zeroizing;

use crate::error::{CasError, CasResult};
use crate::pqc::cas_pqc::SlhDsaKeyPair;
use crate::pqc::cas_slh_dsa::*;

/// The security parameter n of `P`, in bytes: the length of each of the three
/// key-generation seeds (`SK.seed`, `SK.prf`, `PK.seed`).
///
/// slh-dsa keeps n in a crate-private trait, so it is read from the public
/// serialized key length instead: FIPS 205 section 9.1 encodes a private key as
/// `SK.seed || SK.prf || PK.seed || PK.root` (4n bytes).
const fn seed_len<P: ParameterSet>() -> usize {
    <<P as SigningKeyLen>::SkLen as Unsigned>::USIZE / 4
}

/// The largest n of any FIPS 205 parameter set (the 256-bit sets).
const MAX_SEED_LEN: usize = 32;

/// Builds the key pair from `SK.seed`, `SK.prf` and `PK.seed`, n bytes each
/// (FIPS 205 `slh_keygen_internal`).
fn key_pair_from_seeds<P: ParameterSet>(sk_seed: &[u8], sk_prf: &[u8], pk_seed: &[u8]) -> SlhDsaKeyPair {
    // `slh_keygen_internal` panics on seeds of the wrong length.
    debug_assert!([sk_seed.len(), sk_prf.len(), pk_seed.len()] == [seed_len::<P>(); 3]);
    // `SigningKey` zeroizes itself on drop.
    let sk = SigningKey::<P>::slh_keygen_internal(sk_seed, sk_prf, pk_seed);
    SlhDsaKeyPair {
        // Encoded straight into the returned `Vec`, with no intermediate copy.
        signing_key: sk.to_vec(),
        verification_key: sk.verifying_key().to_bytes().to_vec(),
    }
}

fn generate<P: ParameterSet>() -> SlhDsaKeyPair {
    // FIPS 205 slh_keygen (Algorithm 21): draw SK.seed, SK.prf and PK.seed, n
    // bytes each, and run slh_keygen_internal. slh-dsa's `SigningKey::new`
    // does exactly this, in this order, but takes an infallible `CryptoRng`,
    // which the OS RNG (`getrandom::SysRng`) is not; these seeds come straight
    // from the OS RNG into a buffer zeroized on drop.
    let n = seed_len::<P>();
    let mut buf = Zeroizing::new([MaybeUninit::<u8>::uninit(); 3 * MAX_SEED_LEN]);
    let seeds = getrandom::fill_uninit(&mut buf[..3 * n]).expect("getrandom failure");
    let (sk_seed, rest) = seeds.split_at(n);
    let (sk_prf, pk_seed) = rest.split_at(n);
    key_pair_from_seeds::<P>(sk_seed, sk_prf, pk_seed)
}

/// Rejects a FIPS 205 context string longer than 255 bytes.
fn check_context(context: &[u8]) -> CasResult<()> {
    if context.len() > <CASSlhDsaShake128f as CASSlhDsa>::MAX_CONTEXT_LEN {
        return Err(CasError::InvalidParameters);
    }
    Ok(())
}

fn sign<P: ParameterSet>(message: Vec<u8>, context: Vec<u8>, signing_key: Vec<u8>) -> CasResult<Vec<u8>> {
    let signing_key = Zeroizing::new(signing_key);
    check_context(&context)?;
    let key = SigningKey::<P>::try_from(signing_key.as_slice()).map_err(|_| CasError::InvalidKey)?;
    // `None`: the deterministic variant (opt_rand = PK.seed).
    let signature = key
        .try_sign_with_context(&message, &context, None)
        .map_err(|_| CasError::SigningFailed)?;
    Ok(signature.to_bytes().to_vec())
}

fn verify<P: ParameterSet>(
    message: Vec<u8>,
    signature: Vec<u8>,
    context: Vec<u8>,
    verification_key: Vec<u8>,
) -> CasResult<bool> {
    check_context(&context)?;
    let vk = VerifyingKey::<P>::try_from(verification_key.as_slice()).map_err(|_| CasError::InvalidKey)?;
    let sig = Signature::<P>::try_from(signature.as_slice()).map_err(|_| CasError::InvalidSignature)?;
    Ok(vk.try_verify_with_context(&message, &context, &sig).is_ok())
}

macro_rules! impl_cas_slh_dsa {
    ($($ty:ty => $params:ty),* $(,)?) => {$(
        impl CASSlhDsa for $ty {
            const SIGNING_KEY_LEN: usize = <<$params as SigningKeyLen>::SkLen as Unsigned>::USIZE;
            const VERIFICATION_KEY_LEN: usize = <<$params as VerifyingKeyLen>::VkLen as Unsigned>::USIZE;
            const SIGNATURE_LEN: usize = <<$params as SignatureLen>::SigLen as Unsigned>::USIZE;

            fn generate_signing_and_verification_key() -> SlhDsaKeyPair {
                generate::<$params>()
            }

            fn sign_message(message: Vec<u8>, signing_key: Vec<u8>) -> CasResult<Vec<u8>> {
                sign::<$params>(message, Vec::new(), signing_key)
            }

            fn verify_signature(message: Vec<u8>, signature: Vec<u8>, verification_key: Vec<u8>) -> CasResult<bool> {
                verify::<$params>(message, signature, Vec::new(), verification_key)
            }

            fn sign_message_with_context(message: Vec<u8>, context: Vec<u8>, signing_key: Vec<u8>) -> CasResult<Vec<u8>> {
                sign::<$params>(message, context, signing_key)
            }

            fn verify_signature_with_context(
                message: Vec<u8>,
                signature: Vec<u8>,
                context: Vec<u8>,
                verification_key: Vec<u8>,
            ) -> CasResult<bool> {
                verify::<$params>(message, signature, context, verification_key)
            }
        }
    )*};
}

impl_cas_slh_dsa! {
    CASSlhDsaSha2_128s => Sha2_128s,
    CASSlhDsaSha2_128f => Sha2_128f,
    CASSlhDsaSha2_192s => Sha2_192s,
    CASSlhDsaSha2_192f => Sha2_192f,
    CASSlhDsaSha2_256s => Sha2_256s,
    CASSlhDsaSha2_256f => Sha2_256f,
    CASSlhDsaShake128s => Shake128s,
    CASSlhDsaShake128f => Shake128f,
    CASSlhDsaShake192s => Shake192s,
    CASSlhDsaShake192f => Shake192f,
    CASSlhDsaShake256s => Shake256s,
    CASSlhDsaShake256f => Shake256f,
}

// Every set's n fits the seed buffer in `generate`.
const _: () = assert!(seed_len::<Sha2_256s>() == MAX_SEED_LEN && seed_len::<Shake256f>() == MAX_SEED_LEN);

/// Generates an SLH-DSA-SHAKE-128f key pair.
#[deprecated(note = "use `<CASSlhDsaShake128f as CASSlhDsa>::generate_signing_and_verification_key`")]
pub fn generate_signing_and_verification_key() -> SlhDsaKeyPair {
    <CASSlhDsaShake128f as CASSlhDsa>::generate_signing_and_verification_key()
}

/// Signs a message with an SLH-DSA-SHAKE-128f signing key.
#[deprecated(note = "use `<CASSlhDsaShake128f as CASSlhDsa>::sign_message`")]
pub fn sign_message(message: Vec<u8>, signing_key: Vec<u8>) -> CasResult<Vec<u8>> {
    <CASSlhDsaShake128f as CASSlhDsa>::sign_message(message, signing_key)
}

/// Verifies an SLH-DSA-SHAKE-128f signature.
#[deprecated(note = "use `<CASSlhDsaShake128f as CASSlhDsa>::verify_signature`")]
pub fn verify_signature(message: Vec<u8>, signature: Vec<u8>, verification_key: Vec<u8>) -> CasResult<bool> {
    <CASSlhDsaShake128f as CASSlhDsa>::verify_signature(message, signature, verification_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::convert::Infallible;
    use slh_dsa::signature::rand_core::{TryCryptoRng, TryRng};

    /// An infallible "RNG" that hands out fixed bytes in order, so
    /// `SigningKey::new` can be fed known seeds. With `Error = Infallible`,
    /// rand_core's blanket impls make it a `CryptoRng`.
    struct Replay<'a>(&'a [u8]);

    impl TryRng for Replay<'_> {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> core::result::Result<u32, Infallible> {
            unimplemented!("SigningKey::new only calls fill_bytes")
        }
        fn try_next_u64(&mut self) -> core::result::Result<u64, Infallible> {
            unimplemented!("SigningKey::new only calls fill_bytes")
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> core::result::Result<(), Infallible> {
            let (head, tail) = self.0.split_at(dest.len());
            dest.copy_from_slice(head);
            self.0 = tail;
            Ok(())
        }
    }

    impl TryCryptoRng for Replay<'_> {}

    /// `key_pair_from_seeds` must build the same key as `SigningKey::new` when
    /// that is given the same bytes from its RNG, i.e. our seed order and
    /// lengths match what `new` draws.
    fn matches_signing_key_new<P: ParameterSet>(n: usize) {
        assert_eq!(seed_len::<P>(), n);
        for fill in [0x00u8, 0x5a, 0xff] {
            let seeds: Vec<u8> = (0..3 * n).map(|i| fill ^ i as u8).collect();
            let mut rng = Replay(&seeds);
            let expected = SigningKey::<P>::new(&mut rng);
            assert!(rng.0.is_empty(), "SigningKey::new must draw exactly 3n bytes");

            let key_pair = key_pair_from_seeds::<P>(&seeds[..n], &seeds[n..2 * n], &seeds[2 * n..]);
            assert_eq!(key_pair.signing_key, expected.to_vec());
            assert_eq!(key_pair.verification_key, expected.verifying_key().to_bytes().to_vec());
        }
    }

    #[test]
    fn key_pair_from_seeds_matches_signing_key_new() {
        matches_signing_key_new::<Sha2_128s>(16);
        matches_signing_key_new::<Sha2_128f>(16);
        matches_signing_key_new::<Sha2_192s>(24);
        matches_signing_key_new::<Sha2_192f>(24);
        matches_signing_key_new::<Sha2_256s>(32);
        matches_signing_key_new::<Sha2_256f>(32);
        matches_signing_key_new::<Shake128s>(16);
        matches_signing_key_new::<Shake128f>(16);
        matches_signing_key_new::<Shake192s>(24);
        matches_signing_key_new::<Shake192f>(24);
        matches_signing_key_new::<Shake256s>(32);
        matches_signing_key_new::<Shake256f>(32);
    }

    /// NIST ACVP SLH-DSA-keyGen-FIPS205, SLH-DSA-SHAKE-128f, tcId 31
    /// (every set's vectors are in `tests/pqc.rs`).
    #[test]
    fn key_pair_from_seeds_matches_acvp_vector() {
        let seeds: [u8; 48] = [
            0x39, 0x56, 0xab, 0x39, 0x1b, 0x4d, 0x22, 0xfc, 0x90, 0x7a, 0xf0, 0x74, 0x03, 0x26, 0xd0, 0x61,
            0xab, 0x0e, 0xb2, 0x06, 0x43, 0x6f, 0x2b, 0x86, 0xeb, 0xe0, 0x86, 0xd7, 0x77, 0x39, 0xb3, 0xe4,
            0x56, 0x50, 0x5c, 0x22, 0x9f, 0x4e, 0x7f, 0xa6, 0xb2, 0x01, 0x71, 0x4c, 0x7d, 0xcc, 0x9d, 0xa3,
        ];
        let pk_root = [
            0x66, 0x57, 0x8f, 0x1f, 0x24, 0xc3, 0xfe, 0x37, 0x1c, 0x97, 0xc1, 0x4c, 0xe0, 0xe7, 0x9c, 0xdc,
        ];
        let key_pair = key_pair_from_seeds::<Shake128f>(&seeds[..16], &seeds[16..32], &seeds[32..]);
        assert_eq!(key_pair.verification_key, [&seeds[32..], &pk_root[..]].concat());
        assert_eq!(key_pair.signing_key, [&seeds[..], &pk_root[..]].concat());
    }

    #[test]
    fn lengths_match_fips_205() {
        fn check<S: CASSlhDsa>(sk: usize, vk: usize, sig: usize) {
            assert_eq!((S::SIGNING_KEY_LEN, S::VERIFICATION_KEY_LEN, S::SIGNATURE_LEN), (sk, vk, sig));
        }
        check::<CASSlhDsaSha2_128s>(64, 32, 7856);
        check::<CASSlhDsaSha2_128f>(64, 32, 17088);
        check::<CASSlhDsaSha2_192s>(96, 48, 16224);
        check::<CASSlhDsaSha2_192f>(96, 48, 35664);
        check::<CASSlhDsaSha2_256s>(128, 64, 29792);
        check::<CASSlhDsaSha2_256f>(128, 64, 49856);
        check::<CASSlhDsaShake128s>(64, 32, 7856);
        check::<CASSlhDsaShake128f>(64, 32, 17088);
        check::<CASSlhDsaShake192s>(96, 48, 16224);
        check::<CASSlhDsaShake192f>(96, 48, 35664);
        check::<CASSlhDsaShake256s>(128, 64, 29792);
        check::<CASSlhDsaShake256f>(128, 64, 49856);
    }
}
