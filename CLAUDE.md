# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

`cas-lib` is a Rust cryptographic abstraction library that wraps [RustCrypto](https://github.com/RustCrypto) and [Dalek-Cryptography](https://github.com/dalek-cryptography) crates behind a unified trait-based API. It targets FFI consumers (C, TypeScript, Python, .NET) and is published to crates.io.

## Commands

```bash
# Build
cargo build --release

# Run all tests
cargo test

# Run a single test file (e.g. symmetric, password_hashers, hashers, etc.)
cargo test --test symmetric

# Run a specific test by name within a file
cargo test --test password_hashers argon2

# Publish (requires CARGO_REGISTRY_TOKEN)
cargo publish
```

## Architecture

### Trait-Based Module Pattern

Most cryptographic modules follow the same two-file pattern:

- `cas_<module>.rs` — defines the public trait(s) and the concrete unit struct(s) that implement them
- `<algorithm>.rs` — contains the trait `impl` block with the actual cryptographic logic

For example, `password_hashers/cas_password_hasher.rs` declares the `CASPasswordHasher` trait and the `CASArgon2` / `CASBcrypt` / etc. unit structs; `password_hashers/argon2.rs` provides the implementation.

A few modules deviate: `asymmetric` puts its trait in `types.rs` with the `impl` in `cas_rsa.rs` (inverting the naming), and `pqc` has one trait per scheme (`CASMlKem`, `CASMlDsa`, `CASSlhDsa` in `cas_ml_kem.rs`, `cas_ml_dsa.rs`, `cas_slh_dsa.rs`) with one unit struct per parameter set, whose impls a macro generates in `ml_kem.rs`, `ml_dsa.rs` and `slh_dsa.rs`; the older free functions there (`ml_kem_1024_*`, and `generate_signing_and_verification_key` / `sign_message` / `verify_signature`) are deprecated aliases for ML-KEM-1024, ML-DSA-65 and SLH-DSA-SHAKE-128f. X-Wing is `CASXWingKem` / `CASXWing` (`cas_x_wing.rs`, `x_wing.rs`), shaped like `CASMlKem`.

All modules are declared and made public in [src/lib.rs](src/lib.rs). Note that `lib.rs` only declares the module tree — it does not add any top-level `pub use` re-exports, so consumers reference items by their full module path (e.g. `cas_lib::symmetric::cas_symmetric_encryption::CASAES256Encryption`).

### Modules

| Module | Algorithms |
|---|---|
| `symmetric` | AES-128-GCM, AES-256-GCM, AES-KW/KWP, ChaCha20-Poly1305; `aead_modes`: XChaCha20-Poly1305, XAES-256-GCM, AES-SIV, AES-CCM, AES-EAX, AES-OCB3 (seal / open only); `stream`: STREAM-BE32 chunked AEAD over AES-256-GCM and (X)ChaCha20-Poly1305 (stateful `CASStreamEncryptor` / `CASStreamDecryptor`) |
| `hashers` | SHA-2 (224, 256, 384, 512, 512/224, 512/256), SHA-3 (224, 256, 384, 512), BLAKE2b-512, BLAKE2s-256, Ascon-Hash256. `CASHasher` has the 256/512-bit pairs; `CASDigest` (`cas_digest.rs`, impls in `digests.rs`) has one struct per algorithm and width |
| `password_hashers` | Argon2, bcrypt, scrypt, yescrypt, PBKDF2 (HMAC-SHA3-256 free functions; HMAC-SHA256/384/512 via `CASPbkdf2`) |
| `asymmetric` | RSA (key generation, RS256 and PS256 sign/verify) |
| `signatures` | Ed25519 |
| `ecc` | ECDSA (P1363 and DER signatures) and ECDH over P-256, P-384, P-521 and secp256k1, with PEM keys |
| `key_exchange` | X25519 |
| `hybrid` | HPKE |
| `sponges` | ASCON-AEAD |
| `message` | HMAC (SHA-256/384/512, SHA3-256/384/512), CMAC (AES-128, AES-256) |
| `kdf` | HKDF-SHA256, HKDF-SHA384, HKDF-SHA512 (extract, expand, derive); ANSI X9.63 KDF with SHA-256 / SHA-512 (`CASX963Kdf`) |
| `random` | Random bytes from the OS random number generator (`getrandom`), up to 1 MiB per call |
| `pqc` | ML-KEM (512, 768, 1024), X-Wing (X25519 + ML-KEM-768), ML-DSA (44, 65, 87), SLH-DSA (all 12 FIPS 205 sets); context strings for ML-DSA and SLH-DSA |
| `xof` | SHAKE128/256, cSHAKE128/256, TurboSHAKE128/256 (default domain byte only), KT128/KT256, Ascon-XOF128, Ascon-CXOF128; output capped at 1 MiB |
| `compression` | Zstandard |

### Data Conventions

- Binary inputs/outputs use `Vec<u8>`.
- Asymmetric keys are PEM-encoded strings.
- Every AEAD (AES-GCM, AES-GCM-SIV, ChaCha20-Poly1305, Ascon-AEAD and the `symmetric/aead_modes.rs` modes) implements `CASAeadSeal` (`symmetric/cas_symmetric_encryption.rs`): `seal` draws the nonce internally from the OS random number generator (`getrandom`) and returns `nonce || ciphertext || tag` (AES-SIV: `nonce || tag || ciphertext`), and `open` splits it back apart. Both take optional AAD; `NONCE_LEN` and `KEY_LEN` give the lengths. This is the recommended API, and the only one the `aead_modes` structs have (plus `generate_key()`).
- The older `encrypt_plaintext` / `decrypt_ciphertext` (Ascon: `encrypt` / `decrypt`) and `*_with_aad` functions take a caller-supplied nonce (from `generate_nonce`); the caller must never reuse a nonce under the same key, and each such function documents that risk. Every AEAD has an `*_with_aad` variant; HPKE `encrypt` / `decrypt` take an `aad` argument.
- Secret key material: zeroize intermediate secret buffers the crate allocates (use `zeroize::Zeroizing`; to return such a buffer without a copy, `std::mem::take(&mut *buf)`). Returned secrets stay plain `Vec<u8>`/`String` owned by the caller: the FFI binding layers must zero them before freeing. Structs holding secrets must not derive `Debug`; write a `Debug` impl that redacts the secret fields (see `src/pqc/cas_pqc.rs`).
- Never decode untrusted input into an unbounded buffer: an abort on allocation failure can't be caught across the FFI boundary. `compression::zstd::decompress` caps output at `DEFAULT_MAX_DECOMPRESSED_SIZE` (64 MiB) and the decoder window at 2^27 bytes; `decompress_with_limit` takes an explicit cap and returns `CasError::DecompressionLimitExceeded` past it.
- Fallible operations return `CasResult<T>` (`Result<T, CasError>` from [src/error.rs](src/error.rs)) rather than panicking — a panic unwinding across the FFI boundary is undefined behavior. Infallible operations (e.g. hashing in `hashers`) return their value directly. The `CasError` variants map to stable numeric codes consumed by the FFI binding crates; that mapping is an append-only ABI contract (see the doc comment on `CasError`).

### Test Vectors

NIST/FIPS known-answer test vectors are committed in [tests/data/](tests/data/) and are consumed by the integration tests in [tests/symmetric.rs](tests/symmetric.rs), [tests/password_hashers.rs](tests/password_hashers.rs) (PBKDF2-SHA2 cross-checks in [tests/data/pbkdf2/](tests/data/pbkdf2/README.md), yescrypt reference hashes in [tests/data/yescrypt/](tests/data/yescrypt/README.md)), [tests/hashers.rs](tests/hashers.rs) (SHA-2/SHA-3 in [tests/data/hashers/](tests/data/hashers/README.md), Ascon-Hash256 in [tests/data/ascon/](tests/data/ascon/README.md)), [tests/message.rs](tests/message.rs) (HMAC, CMAC), [tests/kdf.rs](tests/kdf.rs) (NIST X9.63 vectors in [tests/data/kdf/](tests/data/kdf/README.md)), [tests/xof.rs](tests/xof.rs) ([tests/data/xof/](tests/data/xof/README.md)), [tests/aead_modes.rs](tests/aead_modes.rs) (RFC 7253 OCB3 and C2SP XAES-256-GCM in [tests/data/aead/](tests/data/aead/README.md)), [tests/asymmetric.rs](tests/asymmetric.rs), [tests/ecc.rs](tests/ecc.rs), and [tests/pqc.rs](tests/pqc.rs) (NIST ACVP SLH-DSA keyGen and sigGen vectors in [tests/data/slh-dsa/](tests/data/slh-dsa/), X-Wing draft vectors in [tests/data/x-wing/](tests/data/x-wing/README.md)). When adding a new algorithm or variant, add the corresponding test vectors there.

Project Wycheproof vectors are **not** committed. [tests/common/wycheproof.rs](tests/common/wycheproof.rs) resolves upstream `main` of `C2SP/wycheproof` to its current commit on every test run (via `git ls-remote`), downloads the files with `curl`, and caches them per commit under `target/tmp/wycheproof/`. Tests therefore need network access, and a new upstream case the library gets wrong fails the build by design; set `WYCHEPROOF_REF` to a commit SHA to reproduce an earlier run. They are consumed by [tests/wycheproof.rs](tests/wycheproof.rs), [tests/aes_kw.rs](tests/aes_kw.rs) and [tests/pqc.rs](tests/pqc.rs); see [tests/data/wycheproof/README.md](tests/data/wycheproof/README.md) for details and adding files.

### Usage Examples

Usage examples for every public API live in [docs/EXAMPLES.md](docs/EXAMPLES.md). **Whenever you add, change, or remove a public API (a new algorithm, a new trait method or free function, a changed signature or return type), update the examples in the same change**: add a complete, runnable `fn main()` example for anything new, fix any example that no longer compiles, and keep the Table of Contents in sync. Examples must use the real module paths and handle `CasResult` (e.g. `.unwrap()` or `?`) so they compile when pasted into a fresh crate that depends on `cas-lib`.

### CI and releases

- The toolchain is pinned in [rust-toolchain.toml](rust-toolchain.toml); rustup installs it on first use. Every workflow runs cargo with `--locked`, and actions are pinned to commit SHAs (keep the `# vX.Y.Z` comment when bumping one).
- PRs run `cargo build --release --locked` and `cargo test --release --locked` on Linux, Windows, and macOS (`.github/workflows/linux-pr.yml`, `.github/workflows/windows-pr.yml`, `.github/workflows/macos-pr.yml`).
- `cargo audit` (`.github/workflows/audit.yml`) checks `Cargo.lock` against the RustSec database on every PR, on pushes to `main`, and weekly, since new advisories land without any change here. Vulnerabilities and `unsound`/`yanked` warnings fail it; `unmaintained` ones don't. cargo-audit's version is pinned in the workflow. Run it locally with `cargo install cargo-audit --locked` and then `cargo audit --deny unsound --deny yanked`. Fix an advisory with a targeted `cargo update -p <crate>`, not a blanket `cargo update`, and raise the floor in `Cargo.toml` when downstream crates must not resolve the vulnerable version. Don't ignore an advisory without saying why in the PR.
- Dependabot (`.github/dependabot.yml`) opens weekly PRs for `cargo` and `github-actions` after a 7-day cooldown. Cargo patch updates come grouped in one PR, minor and major updates come one PR each (a minor bump of a 0.x crate is breaking), and action updates come in one PR. Titles are `chore(deps): …` / `ci(deps): …`, so they pass the PR title check.
- **PR titles must follow [Conventional Commits](https://www.conventionalcommits.org/)** (`.github/workflows/pr-title.yml`). PRs are squash-merged, so the title becomes the commit that release-plz turns into a `CHANGELOG.md` line: `feat:` → Added, `fix:` → Fixed, `security:` → Security, `docs:` → Documentation, anything else → Other. Use `!` (e.g. `feat!:`) for a breaking change.
- Releases use [release-plz](https://release-plz.dev) (`release-plz.toml`, `.github/workflows/publish-main.yml`). Each push to `main` tests and packages the crate, publishes to crates.io only if the `Cargo.toml` version isn't published yet (then tags `v<version>` and creates a GitHub Release from the `CHANGELOG.md` entry), and opens or updates a release PR that bumps the version and writes the changelog. **Don't bump the version or edit `CHANGELOG.md` by hand in feature PRs**; merge the release PR instead. `publish-main.yml` keeps that name because the crates.io trusted publisher is bound to it.

The dev profile sets `opt-level = 3` for `crypto-bigint` and `crypto-primes` (used by the `rsa` crate) to keep RSA key generation fast during local development. It does the same for `slh-dsa`, `sha2` and `keccak`, but SLH-DSA signing with the small-signature (`s`) parameter sets is still too slow unoptimized, so those tests in `tests/pqc.rs` are `#[cfg_attr(debug_assertions, ignore)]`: run `cargo test --release` (as CI does) to include them.

## Security alert (post-quantum migration)

[`SECURITY-ALERT.md`](SECURITY-ALERT.md) tracks the post-quantum (PQC) migration and supply-chain status for all four CAS repositories. Read it before changing cryptographic algorithms, dependencies or publish workflows. When you change anything it describes, update it in the same PR, following the maintenance notes at the top of the file, and make the same change in the other three repositories (cas-lib, cas-core-lib, cas-typescript-sdk, cas-dotnet-sdk).
