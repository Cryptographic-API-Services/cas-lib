use sha2::digest::{typenum::Unsigned, OutputSizeUser};
use sha2::Digest;

use super::cas_digest::*;
use super::cas_hasher::digests_match;

// Every hash crate here is on `digest` 0.11, so they share the `Digest` trait
// re-exported by `sha2`.
macro_rules! impl_cas_digest {
    ($($ty:ty => $hasher:ty),* $(,)?) => {$(
        impl CASDigest for $ty {
            const OUTPUT_LEN: usize = <<$hasher as OutputSizeUser>::OutputSize as Unsigned>::USIZE;

            fn hash(data: Vec<u8>) -> Vec<u8> {
                <$hasher>::digest(&data).to_vec()
            }

            fn verify(digest: Vec<u8>, data: Vec<u8>) -> bool {
                digests_match(&digest, &<$hasher>::digest(&data))
            }
        }
    )*};
}

impl_cas_digest! {
    CASSha224 => sha2::Sha224,
    CASSha256 => sha2::Sha256,
    CASSha384 => sha2::Sha384,
    CASSha512 => sha2::Sha512,
    CASSha512_224 => sha2::Sha512_224,
    CASSha512_256 => sha2::Sha512_256,
    CASSha3_224 => sha3::Sha3_224,
    CASSha3_256 => sha3::Sha3_256,
    CASSha3_384 => sha3::Sha3_384,
    CASSha3_512 => sha3::Sha3_512,
    CASBlake2s256 => blake2::Blake2s256,
    CASBlake2b512 => blake2::Blake2b512,
    CASAsconHash256 => ascon_hash256::AsconHash256,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_lengths() {
        fn check<D: CASDigest>(len: usize) {
            assert_eq!(D::OUTPUT_LEN, len);
            assert_eq!(D::hash(b"abc".to_vec()).len(), len);
        }
        check::<CASSha224>(28);
        check::<CASSha256>(32);
        check::<CASSha384>(48);
        check::<CASSha512>(64);
        check::<CASSha512_224>(28);
        check::<CASSha512_256>(32);
        check::<CASSha3_224>(28);
        check::<CASSha3_256>(32);
        check::<CASSha3_384>(48);
        check::<CASSha3_512>(64);
        check::<CASBlake2s256>(32);
        check::<CASBlake2b512>(64);
        check::<CASAsconHash256>(32);
    }
}
