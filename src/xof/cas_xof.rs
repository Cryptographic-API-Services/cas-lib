use crate::error::CasResult;

/// An extendable-output function (XOF): a hash that returns as many bytes as
/// the caller asks for. One unit struct per function:
///
/// | Struct | Function | Standard | Customization |
/// |---|---|---|---|
/// | [`CASShake128`], [`CASShake256`] | SHAKE128, SHAKE256 | FIPS 202 | none |
/// | [`CASCShake128`], [`CASCShake256`] | cSHAKE128, cSHAKE256 | NIST SP 800-185 | customization string `S`, and function name `N` through `hash_with_function_name` |
/// | [`CASTurboShake128`], [`CASTurboShake256`] | TurboSHAKE128, TurboSHAKE256 | RFC 9861 | none (the default domain-separation byte, 0x1F) |
/// | [`CASKt128`], [`CASKt256`] | KT128 (KangarooTwelve), KT256 | RFC 9861 | customization string |
/// | [`CASAsconXof128`] | Ascon-XOF128 | NIST SP 800-232 | none |
/// | [`CASAsconCxof128`] | Ascon-CXOF128 | NIST SP 800-232 | customization string, up to 256 bytes |
///
/// The functions with a customization string also implement
/// [`CASCustomizableXof`]. For a fixed-length hash, see
/// [`CASDigest`](crate::hashers::cas_digest::CASDigest).
pub trait CASXof {
    /// The most bytes one call returns: 1 MiB. The length comes from the
    /// caller, often across an FFI boundary, and a failed allocation aborts
    /// the process, so it is bounded.
    const MAX_OUTPUT_LEN: usize = 1 << 20;

    /// Hashes `data` and returns `output_len` bytes of output (with an empty
    /// customization string or the default domain separation, where the
    /// function has one).
    ///
    /// Returns [`CasError::InvalidParameters`](crate::error::CasError::InvalidParameters)
    /// if `output_len` is 0 or more than [`MAX_OUTPUT_LEN`](CASXof::MAX_OUTPUT_LEN).
    /// A shorter output is a prefix of a longer one for the same input.
    fn hash(data: Vec<u8>, output_len: usize) -> CasResult<Vec<u8>>;
}

/// An XOF with a customization string: the same input under different
/// customization strings gives unrelated output, which separates the uses of
/// one function (for example `b"my-app/v1 key id"` and `b"my-app/v1 mask"`).
pub trait CASCustomizableXof: CASXof {
    /// Hashes `data` under `customization` and returns `output_len` bytes.
    ///
    /// Returns [`CasError::InvalidParameters`](crate::error::CasError::InvalidParameters)
    /// if `output_len` is 0 or more than [`MAX_OUTPUT_LEN`](CASXof::MAX_OUTPUT_LEN),
    /// or if the customization string is longer than the function allows
    /// (256 bytes for Ascon-CXOF128; the others have no limit).
    fn hash_customized(data: Vec<u8>, customization: Vec<u8>, output_len: usize) -> CasResult<Vec<u8>>;
}

/// SHAKE128 (FIPS 202).
pub struct CASShake128;
/// SHAKE256 (FIPS 202).
pub struct CASShake256;
/// cSHAKE128 (NIST SP 800-185). With an empty customization string and
/// function name it is SHAKE128.
pub struct CASCShake128;
/// cSHAKE256 (NIST SP 800-185). With an empty customization string and
/// function name it is SHAKE256.
pub struct CASCShake256;
/// TurboSHAKE128 (RFC 9861): Keccak-p with 12 rounds, about twice as fast as
/// SHAKE128, with the default domain-separation byte 0x1F.
///
/// Other domain-separation bytes aren't offered: `turboshake` takes the byte
/// as a const generic, and covering all 127 values at run time would add
/// about 490 KB to every binary that links cas-lib.
pub struct CASTurboShake128;
/// TurboSHAKE256 (RFC 9861): Keccak-p with 12 rounds, about twice as fast as
/// SHAKE256, with the default domain-separation byte 0x1F (see
/// [`CASTurboShake128`]).
pub struct CASTurboShake256;
/// KT128, also called KangarooTwelve (RFC 9861): tree hashing over
/// TurboSHAKE128, fast on long inputs.
pub struct CASKt128;
/// KT256 (RFC 9861): tree hashing over TurboSHAKE256.
pub struct CASKt256;
/// Ascon-XOF128 (NIST SP 800-232).
pub struct CASAsconXof128;
/// Ascon-CXOF128 (NIST SP 800-232), with a customization string of up to 256
/// bytes.
pub struct CASAsconCxof128;
