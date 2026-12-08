use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Generate, KeyExport, KeyInit, KeySizeUser, Keypair,
    MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature, SignatureEncoding, Signer, SigningKey,
    Verifier, VerifyingKey,
};
use ml_dsa::common::array::typenum::Unsigned;
use zeroize::Zeroizing;

use crate::error::{CasError, CasResult};
use crate::pqc::cas_ml_dsa::{CASMlDsa, CASMlDsa44, CASMlDsa65, CASMlDsa87};
use crate::pqc::cas_pqc::MlDsaKeyPair;

// The `CASMlDsa` impls are thin wrappers over these helpers, which are generic
// over the `ml-dsa` crate's parameter-set types the same way its `SigningKey<P>`
// and `VerifyingKey<P>` are.

fn generate<P: MlDsaParams>() -> MlDsaKeyPair {
    // `SigningKey` zeroizes itself on drop.
    let signing_key = SigningKey::<P>::generate();
    let seed = Zeroizing::new(signing_key.to_bytes());
    MlDsaKeyPair {
        signing_key: seed.to_vec(),
        verification_key: signing_key.verifying_key().to_bytes().to_vec(),
    }
}

/// Rejects a FIPS 204 context string longer than 255 bytes.
fn check_context<M: CASMlDsa>(context: &[u8]) -> CasResult<()> {
    if context.len() > M::MAX_CONTEXT_LEN {
        return Err(CasError::InvalidParameters);
    }
    Ok(())
}

fn sign<P: MlDsaParams>(message: Vec<u8>, signing_key: Vec<u8>) -> CasResult<Vec<u8>> {
    let signing_key = Zeroizing::new(signing_key);
    let key = SigningKey::<P>::new_from_slice(&signing_key).map_err(|_| CasError::InvalidKey)?;
    let signature: Signature<P> = key.try_sign(&message).map_err(|_| CasError::SigningFailed)?;
    Ok(signature.to_vec())
}

/// Deterministic signing with a context string; the caller has checked its
/// length.
fn sign_with_context<P: MlDsaParams>(message: Vec<u8>, context: &[u8], signing_key: Vec<u8>) -> CasResult<Vec<u8>> {
    let signing_key = Zeroizing::new(signing_key);
    let key = SigningKey::<P>::new_from_slice(&signing_key).map_err(|_| CasError::InvalidKey)?;
    let signature = key
        .expanded_key()
        .sign_deterministic(&message, context)
        .map_err(|_| CasError::SigningFailed)?;
    Ok(signature.to_vec())
}

fn verify<P: MlDsaParams>(message: Vec<u8>, signature: Vec<u8>, verification_key: Vec<u8>) -> CasResult<bool> {
    let vk = VerifyingKey::<P>::new_from_slice(&verification_key).map_err(|_| CasError::InvalidKey)?;
    let sig = Signature::<P>::try_from(signature.as_slice()).map_err(|_| CasError::InvalidSignature)?;
    Ok(vk.verify(&message, &sig).is_ok())
}

/// Verification with a context string; the caller has checked its length.
fn verify_with_context<P: MlDsaParams>(
    message: Vec<u8>,
    signature: Vec<u8>,
    context: &[u8],
    verification_key: Vec<u8>,
) -> CasResult<bool> {
    let vk = VerifyingKey::<P>::new_from_slice(&verification_key).map_err(|_| CasError::InvalidKey)?;
    let sig = Signature::<P>::try_from(signature.as_slice()).map_err(|_| CasError::InvalidSignature)?;
    Ok(vk.verify_with_context(&message, context, &sig))
}

macro_rules! impl_cas_ml_dsa {
    ($($ty:ty => $params:ty),* $(,)?) => {$(
        impl CASMlDsa for $ty {
            const SIGNING_KEY_LEN: usize = <SigningKey<$params> as KeySizeUser>::KeySize::USIZE;
            const VERIFICATION_KEY_LEN: usize = <EncodedVerifyingKey<$params> as ArrayLen>::LEN;
            const SIGNATURE_LEN: usize = <EncodedSignature<$params> as ArrayLen>::LEN;

            fn generate_signing_and_verification_key() -> MlDsaKeyPair {
                generate::<$params>()
            }

            fn sign_message(message: Vec<u8>, signing_key: Vec<u8>) -> CasResult<Vec<u8>> {
                sign::<$params>(message, signing_key)
            }

            fn verify_signature(message: Vec<u8>, signature: Vec<u8>, verification_key: Vec<u8>) -> CasResult<bool> {
                verify::<$params>(message, signature, verification_key)
            }

            fn sign_message_with_context(message: Vec<u8>, context: Vec<u8>, signing_key: Vec<u8>) -> CasResult<Vec<u8>> {
                // Zeroized here too in case the context is rejected; `take`
                // moves the key on without copying it.
                let mut signing_key = Zeroizing::new(signing_key);
                check_context::<Self>(&context)?;
                sign_with_context::<$params>(message, &context, std::mem::take(&mut *signing_key))
            }

            fn verify_signature_with_context(
                message: Vec<u8>,
                signature: Vec<u8>,
                context: Vec<u8>,
                verification_key: Vec<u8>,
            ) -> CasResult<bool> {
                check_context::<Self>(&context)?;
                verify_with_context::<$params>(message, signature, &context, verification_key)
            }
        }
    )*};
}

/// Reads the length of a fixed-size `hybrid_array::Array` type in a const context.
trait ArrayLen {
    const LEN: usize;
}

impl<N: ml_dsa::common::array::ArraySize> ArrayLen for ml_dsa::common::array::Array<u8, N> {
    const LEN: usize = N::USIZE;
}

impl_cas_ml_dsa! {
    CASMlDsa44 => MlDsa44,
    CASMlDsa65 => MlDsa65,
    CASMlDsa87 => MlDsa87,
}

/// Generates an ML-DSA-65 key pair.
#[deprecated(note = "use `<CASMlDsa65 as CASMlDsa>::generate_signing_and_verification_key`")]
pub fn generate_signing_and_verification_key() -> MlDsaKeyPair {
    <CASMlDsa65 as CASMlDsa>::generate_signing_and_verification_key()
}

/// Signs a message with an ML-DSA-65 signing key.
#[deprecated(note = "use `<CASMlDsa65 as CASMlDsa>::sign_message`")]
pub fn sign_message(message: Vec<u8>, signing_key: Vec<u8>) -> CasResult<Vec<u8>> {
    <CASMlDsa65 as CASMlDsa>::sign_message(message, signing_key)
}

/// Verifies an ML-DSA-65 signature.
#[deprecated(note = "use `<CASMlDsa65 as CASMlDsa>::verify_signature`")]
pub fn verify_signature(message: Vec<u8>, signature: Vec<u8>, verification_key: Vec<u8>) -> CasResult<bool> {
    <CASMlDsa65 as CASMlDsa>::verify_signature(message, signature, verification_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_match_fips_204() {
        assert_eq!((CASMlDsa44::SIGNING_KEY_LEN, CASMlDsa44::VERIFICATION_KEY_LEN, CASMlDsa44::SIGNATURE_LEN), (32, 1312, 2420));
        assert_eq!((CASMlDsa65::SIGNING_KEY_LEN, CASMlDsa65::VERIFICATION_KEY_LEN, CASMlDsa65::SIGNATURE_LEN), (32, 1952, 3309));
        assert_eq!((CASMlDsa87::SIGNING_KEY_LEN, CASMlDsa87::VERIFICATION_KEY_LEN, CASMlDsa87::SIGNATURE_LEN), (32, 2592, 4627));
    }
}
