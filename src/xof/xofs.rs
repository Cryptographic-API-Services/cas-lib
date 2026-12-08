use ascon_xof128::{AsconCxof128, AsconXof128};
use cshake::{CShake128, CShake256};
use k12::{CustomKt128, CustomKt256, Kt128, Kt256};
use shake::digest::{CustomizedInit, ExtendableOutput, TryCustomizedInit, Update};
use shake::{Shake128, Shake256};

use crate::error::{CasError, CasResult};
use crate::xof::cas_xof::*;

/// Rejects an output length of 0 or above [`CASXof::MAX_OUTPUT_LEN`] (the
/// same for every XOF).
fn check_output_len(output_len: usize) -> CasResult<()> {
    if output_len == 0 || output_len > <CASShake128 as CASXof>::MAX_OUTPUT_LEN {
        return Err(CasError::InvalidParameters);
    }
    Ok(())
}

/// Absorbs `data` and squeezes `output_len` bytes. The caller has checked the
/// length.
fn squeeze<X: Update + ExtendableOutput>(mut hasher: X, data: &[u8], output_len: usize) -> Vec<u8> {
    hasher.update(data);
    hasher.finalize_boxed(output_len).into_vec()
}

macro_rules! impl_cas_xof {
    ($($ty:ty => $new:expr),* $(,)?) => {$(
        impl CASXof for $ty {
            fn hash(data: Vec<u8>, output_len: usize) -> CasResult<Vec<u8>> {
                check_output_len(output_len)?;
                Ok(squeeze($new, &data, output_len))
            }
        }
    )*};
}

impl_cas_xof! {
    CASShake128 => Shake128::default(),
    CASShake256 => Shake256::default(),
    CASCShake128 => CShake128::default(),
    CASCShake256 => CShake256::default(),
    CASTurboShake128 => turboshake::TurboShake128::default(),
    CASTurboShake256 => turboshake::TurboShake256::default(),
    CASKt128 => Kt128::default(),
    CASKt256 => Kt256::default(),
    CASAsconXof128 => AsconXof128::default(),
    CASAsconCxof128 => AsconCxof128::try_new_customized(&[]).expect("an empty customization string is valid"),
}

macro_rules! impl_cas_customizable_xof {
    ($($ty:ty => $hasher:ty),* $(,)?) => {$(
        impl CASCustomizableXof for $ty {
            fn hash_customized(data: Vec<u8>, customization: Vec<u8>, output_len: usize) -> CasResult<Vec<u8>> {
                check_output_len(output_len)?;
                Ok(squeeze(<$hasher>::new_customized(&customization), &data, output_len))
            }
        }
    )*};
}

impl_cas_customizable_xof! {
    CASCShake128 => CShake128,
    CASCShake256 => CShake256,
    CASKt128 => CustomKt128,
    CASKt256 => CustomKt256,
}

impl CASCustomizableXof for CASAsconCxof128 {
    fn hash_customized(data: Vec<u8>, customization: Vec<u8>, output_len: usize) -> CasResult<Vec<u8>> {
        check_output_len(output_len)?;
        // Ascon-CXOF128 limits the customization string to 2048 bits.
        let hasher = AsconCxof128::try_new_customized(&customization).map_err(|_| CasError::InvalidParameters)?;
        Ok(squeeze(hasher, &data, output_len))
    }
}

macro_rules! impl_cshake_function_name {
    ($($ty:ty => $hasher:ty),* $(,)?) => {$(
        impl $ty {
            /// Hashes `data` under the NIST SP 800-185 function name `N` and
            /// customization string `S`, returning `output_len` bytes.
            ///
            /// `function_name` is reserved for functions NIST defines on top
            /// of cSHAKE (KMAC, TupleHash, ParallelHash); applications should
            /// leave it empty and use [`hash_customized`](CASCustomizableXof::hash_customized).
            /// With both empty, the output is the SHAKE output.
            ///
            /// Returns [`CasError::InvalidParameters`] if `output_len` is 0 or
            /// more than [`MAX_OUTPUT_LEN`](CASXof::MAX_OUTPUT_LEN).
            pub fn hash_with_function_name(
                data: Vec<u8>,
                function_name: Vec<u8>,
                customization: Vec<u8>,
                output_len: usize,
            ) -> CasResult<Vec<u8>> {
                check_output_len(output_len)?;
                let hasher = <$hasher>::new_with_function_name(&function_name, &customization);
                Ok(squeeze(hasher, &data, output_len))
            }
        }
    )*};
}

impl_cshake_function_name! {
    CASCShake128 => CShake128,
    CASCShake256 => CShake256,
}
