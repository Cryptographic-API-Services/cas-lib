# Ascon-Hash256 test vectors (NIST SP 800-232)

Consumed by `digest_ascon_hash256_*` in [`tests/hashers.rs`](../../hashers.rs)
for `CASAsconHash256`.

## `LWC_HASH_KAT_128_256-first-65.txt`

The first 65 cases (messages of 0 to 64 bytes) of
`crypto_hash/asconhash256/LWC_HASH_KAT_128_256.txt` from the Ascon reference
implementation, [ascon/ascon-c](https://github.com/ascon/ascon-c) at commit
`446347f21b209f3921c65ece70027c366cbe1693` (the full file is 1.1 MB, 1025
cases, SHA-256 `b7d6fbc51362f0d62bc7e57b21f3e83242983434a7c92320a4956d915749df17`).
Ascon absorbs 8 bytes at a time, so 0 to 64 bytes hit every padding position
eight times. The cases are copied unchanged.

## `hash256-acvp-byte-aligned.json`

The 12 byte-aligned cases (`len % 8 == 0`) of
`gen-val/json-files/Ascon-Hash256-SP800-232/internalProjection.json` from
[usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server) at commit
`975de31eb83d87039ec88934fdc47d8c312b892d` (SHA-256
`643274a80f256c517c2fbb34fca4eda13b6526d48f6f9387ad22ae6a515d0136`). The other
48 cases hash bit strings, which a byte API can't express. Each case keeps
`tcId`, `len` (in bits), `msg` and `md`.
