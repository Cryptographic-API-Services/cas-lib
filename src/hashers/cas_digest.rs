/// A fixed-length hash function: one unit struct per algorithm and output width.
///
/// | Struct | Algorithm | Standard | Digest length |
/// |---|---|---|---|
/// | [`CASSha224`] | SHA-224 | FIPS 180-4 | 28 bytes |
/// | [`CASSha256`] | SHA-256 | FIPS 180-4 | 32 bytes |
/// | [`CASSha384`] | SHA-384 | FIPS 180-4 | 48 bytes |
/// | [`CASSha512`] | SHA-512 | FIPS 180-4 | 64 bytes |
/// | [`CASSha512_224`] | SHA-512/224 | FIPS 180-4 | 28 bytes |
/// | [`CASSha512_256`] | SHA-512/256 | FIPS 180-4 | 32 bytes |
/// | [`CASSha3_224`] | SHA3-224 | FIPS 202 | 28 bytes |
/// | [`CASSha3_256`] | SHA3-256 | FIPS 202 | 32 bytes |
/// | [`CASSha3_384`] | SHA3-384 | FIPS 202 | 48 bytes |
/// | [`CASSha3_512`] | SHA3-512 | FIPS 202 | 64 bytes |
/// | [`CASBlake2s256`] | BLAKE2s-256 | RFC 7693 | 32 bytes |
/// | [`CASBlake2b512`] | BLAKE2b-512 | RFC 7693 | 64 bytes |
/// | [`CASAsconHash256`] | Ascon-Hash256 | NIST SP 800-232 | 32 bytes |
///
/// Unlike [`CASHasher`](super::cas_hasher::CASHasher), which has a 256- and a
/// 512-bit method per family, each struct here is one width, so a family
/// doesn't need every width. The `CASHasher` methods give the same digests as
/// the matching structs (`CASSHA2::hash_256` is [`CASSha256::hash`], and so
/// on).
///
/// Hashing can't fail, so both methods return their value directly.
pub trait CASDigest {
    /// The digest length, in bytes.
    const OUTPUT_LEN: usize;

    /// Hashes `data` and returns the [`OUTPUT_LEN`](CASDigest::OUTPUT_LEN)-byte
    /// digest.
    fn hash(data: Vec<u8>) -> Vec<u8>;

    /// Hashes `data` and compares the result with `digest` in constant time.
    ///
    /// Returns `false` for a digest of the wrong length (including an empty
    /// one) without comparing: the length is fixed by the algorithm, so that
    /// leaks nothing.
    fn verify(digest: Vec<u8>, data: Vec<u8>) -> bool;
}

/// SHA-224 (FIPS 180-4).
pub struct CASSha224;
/// SHA-256 (FIPS 180-4).
pub struct CASSha256;
/// SHA-384 (FIPS 180-4).
pub struct CASSha384;
/// SHA-512 (FIPS 180-4).
pub struct CASSha512;
/// SHA-512/224 (FIPS 180-4): SHA-512 with its own initial value, truncated to
/// 224 bits.
pub struct CASSha512_224;
/// SHA-512/256 (FIPS 180-4): SHA-512 with its own initial value, truncated to
/// 256 bits. Usually faster than SHA-256 on 64-bit CPUs without SHA
/// extensions.
pub struct CASSha512_256;
/// SHA3-224 (FIPS 202).
pub struct CASSha3_224;
/// SHA3-256 (FIPS 202).
pub struct CASSha3_256;
/// SHA3-384 (FIPS 202).
pub struct CASSha3_384;
/// SHA3-512 (FIPS 202).
pub struct CASSha3_512;
/// BLAKE2s-256 (RFC 7693).
pub struct CASBlake2s256;
/// BLAKE2b-512 (RFC 7693).
pub struct CASBlake2b512;
/// Ascon-Hash256 (NIST SP 800-232), the lightweight hash that pairs with
/// Ascon-AEAD128.
pub struct CASAsconHash256;
