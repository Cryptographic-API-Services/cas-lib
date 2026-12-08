# Wycheproof test vectors

The Project Wycheproof JSON files are **not checked in**. The tests download
them, unmodified, from [C2SP/wycheproof](https://github.com/C2SP/wycheproof)
(`testvectors_v1/`) and cache them under `target/tmp/wycheproof/<commit>/`. The
helper is [`tests/common/wycheproof.rs`](../../common/wycheproof.rs).

- **Always latest:** every run, local or CI, resolves upstream `main` to its
  current commit (logged as `Wycheproof vectors: C2SP/wycheproof@<sha> (main)`)
  and tests against it. Files are only downloaded again when that commit
  changes. This matches the cas-dotnet-sdk and cas-typescript-sdk approach.
- **New failures:** a Wycheproof test that fails without any change here means
  upstream added a case the library (or the test) does not handle yet. That is
  intended: the build fails until it is fixed.
- **Reproducing a run:** set `WYCHEPROOF_REF` to the commit from its log. A tag
  or another branch works too.

  ```bash
  WYCHEPROOF_REF=<sha-or-tag> cargo test --test pqc --test aes_kw
  ```

- **Requirements:** `git` (to resolve the ref) and `curl` (to download) on
  `PATH`, plus network access.
- **Offline:** if the ref cannot be resolved and vectors were downloaded
  before, the last resolved commit is reused with a warning. `cargo clean`
  empties the cache.
- **Adding a file:** call `common::wycheproof::load("<upstream file name>")`
  from the test and add a row below.

Wycheproof is licensed under the Apache License 2.0; see
<https://github.com/C2SP/wycheproof/blob/main/LICENSE>.

| File | Exercised by |
|---|---|
| `aes_gcm_test.json` | `aes_gcm` in [`tests/wycheproof.rs`](../../wycheproof.rs) (AAD and non-AAD APIs) |
| `aes_gcm_siv_test.json` | `aes_gcm_siv` in `tests/wycheproof.rs` (AAD and non-AAD APIs) |
| `chacha20_poly1305_test.json` | `chacha20_poly1305` in `tests/wycheproof.rs` (AAD and non-AAD APIs) |
| `ascon_sp800_232_aead128_test.json` | `ascon_aead128` in `tests/wycheproof.rs` (AAD and non-AAD APIs) |
| `xchacha20_poly1305_test.json` | `aead_modes::xchacha20_poly1305_vectors` in `tests/wycheproof.rs` (through `open`; 192-bit nonces only) |
| `aead_aes_siv_cmac_test.json` | `aead_modes::aes_siv_cmac_vectors` in `tests/wycheproof.rs` (through `open`; 256- and 512-bit keys, 128-bit nonces) |
| `aes_ccm_test.json` | `aead_modes::aes_ccm_vectors` in `tests/wycheproof.rs` (through `open`; 96-bit nonces, 128-bit tags) |
| `aes_eax_test.json` | `aead_modes::aes_eax_vectors` in `tests/wycheproof.rs` (through `open`; 128-bit nonces) |
| `hmac_sha{256,384,512}_test.json`, `hmac_sha3_{256,384,512}_test.json` | `hmac` in `tests/wycheproof.rs` |
| `aes_cmac_test.json` | `cmac` in `tests/wycheproof.rs` (AES-192 cases skipped: no AES-192 CMAC; invalid key sizes must return `InvalidKey`) |
| `hkdf_sha256_test.json`, `hkdf_sha384_test.json`, `hkdf_sha512_test.json` | `hkdf` in `tests/wycheproof.rs` (`derive`, and `extract` + `expand`) |
| `x25519_test.json` | `x25519` in `tests/wycheproof.rs` |
| `ed25519_test.json` | `ed25519` in `tests/wycheproof.rs` |
| `ecdsa_secp{256r1_sha256,384r1_sha384,521r1_sha512,256k1_sha256}_test.json` | `ecdsa::*_der_vectors` in `tests/wycheproof.rs` (`verify_der`) |
| `ecdsa_secp{256r1_sha256,384r1_sha384,521r1_sha512,256k1_sha256}_p1363_test.json` | `ecdsa::*_p1363_vectors` in `tests/wycheproof.rs` (`verify`) |
| `ecdsa_secp256k1_sha256_bitcoin_test.json` | `ecdsa::secp256k1_bitcoin_low_s_vectors` in `tests/wycheproof.rs` (`verify_der_low_s`) |
| `ecdh_secp{256r1,384r1,521r1}_pem_test.json` | `ecdh::p{256,384,521}_vectors` in `tests/wycheproof.rs` |
| `ecdh_secp256k1_test.json` | `ecdh::secp256k1_vectors` in `tests/wycheproof.rs` (private scalar wrapped in PKCS#8, SPKI DER armored as PEM) |
| `mlkem_{512,768,1024}_semi_expanded_decaps_test.json` | `ml_kem::ml_kem_{512,768,1024}_decapsulation_vectors` in `tests/wycheproof.rs` |
| `mlkem_{512,768,1024}_encaps_test.json` | `ml_kem::ml_kem_{512,768,1024}_encapsulation_rejects_invalid_keys` in `tests/wycheproof.rs` (invalid keys only) |
| `rsa_signature_{2048,3072,4096,8192}_sha256_test.json` | `rsa_signatures::rs256_verify_vectors` in `tests/wycheproof.rs` |
| `rsa_signature_2048_sha{224,384,512}_test.json` | `rsa_signatures::rs256_rejects_other_hashes` in `tests/wycheproof.rs` (`valid` cases only) |
| `rsa_pkcs1_{2048,3072,4096}_sig_gen_test.json` | `rsa_signatures::rs256_sign_vectors` in `tests/wycheproof.rs` |
| `rsa_pss_{2048,3072,4096}_sha256_mgf1_32_test.json` | `rsa_signatures::ps256_verify_vectors` in `tests/wycheproof.rs` |
| `rsa_pss_2048_sha256_mgf1_0_test.json` | `rsa_signatures::ps256_rejects_other_salt_lengths` in `tests/wycheproof.rs` (`valid` cases only) |
| `aes_wrap_test.json` | `aes_kw_wycheproof_vectors` in [`tests/aes_kw.rs`](../../aes_kw.rs) |
| `aes_kwp_test.json` | `aes_kwp_wycheproof_vectors` in [`tests/aes_kw.rs`](../../aes_kw.rs) |
| `mldsa_{44,65,87}_sign_seed_test.json` | `ml_dsa_kat::ml_dsa_{44,65,87}_sign_seed` in [`tests/pqc.rs`](../../pqc.rs) |
| `mldsa_{44,65,87}_verify_test.json` | `ml_dsa_kat::ml_dsa_{44,65,87}_verify` in [`tests/pqc.rs`](../../pqc.rs) |

Every test in `tests/wycheproof.rs` asserts that the cases it ran plus the cases
it skipped equal the file's `numberOfTests`, and prints both counts (visible
with `-- --nocapture`).

## Result semantics

Wycheproof's `result` is three-way. `valid` and `invalid` are asserted.
`acceptable` passes either way, except where the algorithm defines a single
correct output: X25519 `acceptable` cases must still produce the expected
shared secret. The exception is a low-order public key, whose expected shared
secret is all zeros (Wycheproof flag `ZeroSharedSecret`): `diffie_hellman`
rejects those, and the test requires `CasError::InvalidKey` for them.

ECDSA files have only `valid` and `invalid` cases. For ECDH, `acceptable`
cases (compressed points, unusual but harmless encodings) may be rejected, but
if `diffie_hellman` accepts one it must return the expected shared secret.

secp256k1 high-S signatures are `valid` in the plain and `_p1363` files
(standard ECDSA) and `invalid` in the `_bitcoin` file (BIP-62 / BIP-146). The
plain files therefore run against `verify` / `verify_der`, which accept them,
and the bitcoin file against `verify_der_low_s`, which rejects them.

## Skipped cases

Only what the public API cannot express is skipped.

- **AES-GCM, AES-KW / AES-KWP: 192-bit keys** — the library exposes only 128-
  and 256-bit keys.
- **Cases with AAD, in the tests of the non-AAD APIs** — `encrypt_plaintext`
  / `decrypt_ciphertext` (and Ascon's `encrypt` / `decrypt`) take no AAD. Every
  AEAD also has an `*_with_aad` API, and its test runs those cases.
- **Nonce sizes the API does not accept** are not skipped: the test asserts
  that encryption and decryption reject them.
- **HMAC truncated-tag groups** — the library returns the full tag, so these
  compare the leading bytes and do not call `verify`.
- **ML-KEM `valid` encapsulation cases** — encapsulation is randomized and
  takes no `m`, so only the invalid-key cases can be checked.
- **RSA `sig_gen` groups for hashes other than SHA-256** — `sign` is RS256
  only. Also the two e = 3 SHA-256 groups whose keys have unbalanced
  (1364/684-bit) primes: `rsa` 0.10 refuses to decode them, so the test
  asserts that signing with them returns `InvalidPemKey` instead.
- **RSA files for other parameters** (`rsa_signature_2048_sha{224,384,512}`,
  `rsa_pss_2048_sha256_mgf1_0`) — only their `valid` cases run, and each must
  be rejected. Their `invalid` cases include signatures that are deliberately
  correct for SHA-256 or a 32-byte salt.
- **ML-DSA** — `cas_lib::pqc::cas_ml_dsa` (ML-DSA-44, -65 and -87) uses the pure (non-prehashed)
  external interface and deterministic signing. Cases with a `ctx` run through
  `sign_message_with_context` / `verify_signature_with_context`. Cases with a
  precomputed `mu`, or a randomized (hedged) signature, cannot be expressed
  through that API.

`CASRSA::sign` / `verify` are RSASSA-PKCS1-v1_5 with SHA-256 (RS256) and
`sign_pss` / `verify_pss` are RSASSA-PSS with SHA-256, MGF1-SHA-256 and a
32-byte salt (PS256). Both hash the message themselves, so each vector's `msg`
is passed as is.

The ML-DSA `sign_seed` file is used rather than a NIST ACVP `sigGen` file
because ACVP supplies the expanded private key, whereas the API is seed-based:
each group's 32-byte `privateSeed` is exactly what the signing key serializes
to, so deterministic signing must reproduce the expected `sig` byte for byte.

## Not covered

- **HPKE** — the library uses DHKEM(X25519, HKDF-SHA256) with HKDF-SHA512 and
  AES-256-GCM. The `hpke_x25519_*` files have no group with that combination.
- **ML-KEM seed-form files** (`mlkem_1024_test.json`, `mlkem_1024_keygen_seed_test.json`)
  — the API takes the expanded 3168-byte key and has no seed-based key generation.
- **ML-DSA `sign_noseed` files** (`mldsa_{44,65,87}_sign_noseed`) — the API is
  seed-based, and these files give only the expanded private key.
- **RSA 1024 / 1536-bit `sig_gen` files** — below the 2048-bit minimum.
- **Other RSA hash, MGF and salt variants** (`rsa_signature_*` for SHA-1,
  SHA-3, SHA-512/t, and 3072/4096-bit non-SHA-256; `rsa_pss_*` other than
  SHA-256 / MGF1-SHA-256 with a 32-byte salt, including the `_params` files)
  and **RSA-OAEP** — the library exposes only RS256 and PS256 signatures and
  no RSA encryption.
- **ECDSA with other hashes** (`ecdsa_*_sha3_*`, `_shake*`, `_sha512` for
  P-256 and secp256k1, `_sha256` / `_sha512` for P-384) — each curve signs
  and verifies with one hash only: SHA-256 for P-256 and secp256k1, SHA-384
  for P-384, SHA-512 for P-521.
- **ECDH `_ecpoint` and `_webcrypto` files**, and the `asn` files for the
  NIST curves — the API takes PEM, and the `_pem` files hold the same cases
  in that form. secp256k1 has no `_pem` file, so its `asn` file is used.
- **PBKDF2** — the library uses HMAC-SHA3-256; Wycheproof has PBKDF2 vectors
  for HMAC-SHA1/224/256/384/512 only.
- **HKDF-SHA1 / SHA-384** — the `kdf` module exposes only HKDF-SHA256 and
  HKDF-SHA512.
- **SHA-2 / SHA-3 / BLAKE2, SLH-DSA, Argon2, bcrypt, scrypt, Zstandard** —
  Wycheproof has no vectors for them. SHA-2 and SHA-3 are covered by the NIST
  files in `tests/data/hashers/`.
