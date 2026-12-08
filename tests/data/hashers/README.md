# SHA-2 and SHA-3 known-answer test vectors

NIST CAVP SHAVS byte-oriented vectors, consumed by
[`tests/hashers.rs`](../../hashers.rs): every `*ShortMsg.rsp` and `*LongMsg.rsp`
file runs through the matching `CASDigest` struct, and the SHA-256, SHA-512,
SHA3-256 and SHA3-512 files also through the `CASHasher` methods.

The files are copied unchanged from NIST's
[`shabytetestvectors.zip`](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip)
(SHA-2; SHA-256 of the zip as downloaded on 2026-12-07
`929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8`) and
[`sha-3bytetestvectors.zip`](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/sha-3bytetestvectors.zip)
(SHA-3; `cd07701af2e47f5cc889d642528b4bf11f8b6eb55797c7307a96828ed8d8fc8c`).
The Monte Carlo (`*Monte.rsp`) files are not used.

| Struct | Files |
|---|---|
| `CASSha224` | `SHA224ShortMsg.rsp`, `SHA224LongMsg.rsp` |
| `CASSha256`, `CASSHA2::*_256` | `SHA256ShortMsg.rsp`, `SHA256LongMsg.rsp` |
| `CASSha384` | `SHA384ShortMsg.rsp`, `SHA384LongMsg.rsp` |
| `CASSha512`, `CASSHA2::*_512` | `SHA512ShortMsg.rsp`, `SHA512LongMsg.rsp` |
| `CASSha512_224` | `SHA512_224ShortMsg.rsp`, `SHA512_224LongMsg.rsp` |
| `CASSha512_256` | `SHA512_256ShortMsg.rsp`, `SHA512_256LongMsg.rsp` |
| `CASSha3_224` | `SHA3_224ShortMsg.rsp`, `SHA3_224LongMsg.rsp` |
| `CASSha3_256`, `CASSHA::*_256` | `SHA3_256ShortMsg.rsp`, `SHA3_256LongMsg.rsp` |
| `CASSha3_384` | `SHA3_384ShortMsg.rsp`, `SHA3_384LongMsg.rsp` |
| `CASSha3_512`, `CASSHA::*_512` | `SHA3_512ShortMsg.rsp`, `SHA3_512LongMsg.rsp` |

Ascon-Hash256 vectors are in [`../ascon/`](../ascon/README.md).
