# Examples

This document provides runnable examples for each cryptographic module in `cas-lib`.
Most examples follow the same pattern described in
[issue #7](https://github.com/Cryptographic-API-Services/cas-lib/issues/7): read a file
from disk, get its bytes, and perform the cryptographic operation on them.

To try any of these:

```bash
cargo new cas-demo
cd cas-demo
cargo add cas-lib
# paste an example into src/main.rs, then:
cargo run
```

> **Note on "Digital Signature".** This item appeared on the original
> checklist in issue #7, but the standalone Digital Signature implementation
> was removed from the library (it did little beyond what the hashers already
> provide). Use [ECDSA](#signatures-ecdsa), [Ed25519](#signatures-ed25519) or
> [RSA sign/verify](#asymmetric-rsa) instead.

## Table of Contents

- [Password Hashers](#password-hashers)
- [Symmetric](#symmetric)
- [Hashers](#hashers)
- [Extendable-Output Functions (XOF)](#extendable-output-functions-xof)
- [Asymmetric (RSA)](#asymmetric-rsa)
- [Signatures (Ed25519)](#signatures-ed25519)
- [Signatures (ECDSA)](#signatures-ecdsa)
- [Key Exchange (X25519)](#key-exchange-x25519)
- [Key Exchange (ECDH)](#key-exchange-ecdh)
- [Message Authentication (HMAC)](#message-authentication-hmac)
- [Message Authentication (CMAC)](#message-authentication-cmac)
- [Key Derivation (HKDF)](#key-derivation-hkdf)
- [Random Bytes](#random-bytes)
- [Hybrid (HPKE)](#hybrid-hpke)
- [Sponges (ASCON-AEAD)](#sponges-ascon-aead)
- [Compression (Zstandard)](#compression-zstandard)
- [Post-Quantum (ML-KEM, ML-DSA, SLH-DSA)](#post-quantum-ml-kem-ml-dsa-slh-dsa)
- [Handling Secret Key Material](#handling-secret-key-material)
- [Error Handling](#error-handling)

## Password Hashers

`CASArgon`, `CASBCrypt`, `CASScrypt` and `CASYescrypt` each expose
`hash_password` (with a random salt and sensible default parameters), a
customized variant, and `verify_password`. Hashes are returned as self-describing PHC / modular-crypt
strings that embed the salt and parameters, so store the string as-is and pass
it back to `verify_password` later. `verify_password` returns `Ok(false)` for a
wrong password and an `Err` only when the stored hash cannot be parsed or, for
bcrypt, when the password is longer than 72 bytes (see [BCrypt](#bcrypt)).

### Argon2
```rust
use cas_lib::password_hashers::argon2::CASArgon;

fn main() {
    let password = "HashThisBadPassword".to_string();

    // Argon2id with the library defaults.
    let hash = CASArgon::hash_password(password.clone()).unwrap();
    println!("{}", hash);

    println!("correct: {}", CASArgon::verify_password(hash.clone(), password.clone()).unwrap()); // true
    println!("wrong:   {}", CASArgon::verify_password(hash, "nope".to_string()).unwrap()); // false

    // Custom parameters: memory cost in MiB, iterations, parallelism.
    let tuned_hash = CASArgon::hash_password_parameters(64, 3, 4, password.clone()).unwrap();
    println!("tuned verifies: {}", CASArgon::verify_password(tuned_hash, password).unwrap()); // true
}
```

#### Deriving an AES key from a password

`derive_aes_128_key_with_salt` / `derive_aes_256_key_with_salt` stretch a
password and salt into a 16- or 32-byte key with Argon2id (19 MiB, 2 iterations,
1 lane, fixed by the `KDF_*` constants so a stored salt keeps giving the same
key). Generate the salt once with `CASArgon::generate_salt()`, store it next to the
data (it is not secret), and pass the same password and salt to derive the key
again. Salts shorter than `MIN_SALT_LENGTH` (16 bytes) return
`CasError::InvalidParameters`.

```rust
use cas_lib::password_hashers::argon2::CASArgon;
use cas_lib::symmetric::{aes::CASAES256, cas_symmetric_encryption::CASAES256Encryption};

fn main() {
    let password = b"correct horse battery staple".to_vec();

    // Encrypting: make a new salt and keep it with the ciphertext.
    let salt = CASArgon::generate_salt();
    let key = CASArgon::derive_aes_256_key_with_salt(password.clone(), salt.clone()).unwrap();
    assert_eq!(key.len(), 32);
    let nonce = <CASAES256 as CASAES256Encryption>::generate_nonce();
    let ciphertext =
        <CASAES256 as CASAES256Encryption>::encrypt_plaintext(key, nonce.clone(), b"hello".to_vec())
            .unwrap();

    // Decrypting later: the same password and stored salt give the same key.
    let key_again = CASArgon::derive_aes_256_key_with_salt(password, salt).unwrap();
    let plaintext =
        <CASAES256 as CASAES256Encryption>::decrypt_ciphertext(key_again, nonce, ciphertext).unwrap();
    assert_eq!(plaintext, b"hello");
}
```

The older `derive_aes_128_key` / `derive_aes_256_key` are deprecated: they use a
random salt and throw it away, so the key can never be derived again.

### BCrypt

bcrypt uses at most 72 bytes of a password (`BCRYPT_MAX_PASSWORD_BYTES`). The
limit counts UTF-8 bytes, not characters. `hash_password`,
`hash_password_customized` and `verify_password` return
`Err(CasError::InvalidParameters)` for a longer password instead of silently
truncating it, so two passwords that share their first 72 bytes are never
treated as equal. Use [Argon2](#argon2) or [SCrypt](#scrypt) if you need to
accept longer passwords.

```rust
use cas_lib::error::CasError;
use cas_lib::password_hashers::bcrypt::{CASBCrypt, BCRYPT_MAX_PASSWORD_BYTES};

fn main() {
    let password = "HashThisBadPassword".to_string();

    // Default cost (12).
    let hash = CASBCrypt::hash_password(password.clone()).unwrap();
    println!("{}", hash);
    println!("verified: {}", CASBCrypt::verify_password(hash, password.clone()).unwrap()); // true

    // Custom cost (10-16, see BCRYPT_MIN_COST / BCRYPT_MAX_COST); each +1 doubles the work.
    let hash = CASBCrypt::hash_password_customized(password.clone(), 10).unwrap();
    println!("verified: {}", CASBCrypt::verify_password(hash.clone(), password).unwrap()); // true

    // Passwords longer than 72 bytes are rejected on both hash and verify.
    let too_long = "x".repeat(BCRYPT_MAX_PASSWORD_BYTES + 1);
    assert_eq!(CASBCrypt::hash_password(too_long.clone()), Err(CasError::InvalidParameters));
    assert_eq!(CASBCrypt::verify_password(hash, too_long), Err(CasError::InvalidParameters));
}
```

### SCrypt
```rust
use cas_lib::password_hashers::scrypt::CASScrypt;

fn main() {
    let password = "HashThisBadPassword".to_string();

    let hash = CASScrypt::hash_password(password.clone()).unwrap();
    println!("{}", hash);
    println!("verified: {}", CASScrypt::verify_password(hash, password.clone()).unwrap()); // true

    // Custom parameters: log2(N) = 15, r = 8, p = 1.
    let hash = CASScrypt::hash_password_customized(password.clone(), 15, 8, 1).unwrap();
    println!("verified: {}", CASScrypt::verify_password(hash, password).unwrap()); // true
}
```

### PBKDF2

The `pbkdf2` module exposes free functions that derive a 32-byte key with
PBKDF2-HMAC-SHA3-256. `derivation` generates a salt and returns it alongside
the key; store the salt and iteration count so `derivation_with_salt` can
re-derive the identical key later. Both return `CasResult` and reject an
iteration count below `MIN_ITERATIONS` (600,000) or a salt shorter than
`MIN_SALT_LENGTH` (16 bytes) with `CasError::InvalidParameters`.

```rust
use cas_lib::error::CasError;
use cas_lib::password_hashers::pbkdf2::{
    derivation, derivation_with_salt, MIN_ITERATIONS, MIN_SALT_LENGTH,
};

fn main() {
    let password = b"HashThisBadPassword".to_vec();
    let iterations = MIN_ITERATIONS; // 600_000

    // First time: derive a key and get a fresh salt back.
    let result = derivation(password.clone(), iterations).unwrap();
    println!("key length: {}", result.password.len()); // 32

    // Later: the same password + salt + iterations re-derives the same key.
    let rederived = derivation_with_salt(password.clone(), iterations, result.salt).unwrap();
    assert_eq!(result.password, rederived);

    // Too few iterations or too short a salt is rejected.
    let short_salt = vec![0u8; MIN_SALT_LENGTH - 1];
    assert_eq!(
        derivation_with_salt(password.clone(), iterations, short_salt),
        Err(CasError::InvalidParameters)
    );
    assert!(matches!(
        derivation(password, 1_000),
        Err(CasError::InvalidParameters)
    ));
}
```

#### PBKDF2 with HMAC-SHA-256 / 384 / 512

`CASPbkdf2Sha256`, `CASPbkdf2Sha384` and `CASPbkdf2Sha512` implement the
`CASPbkdf2` trait with the SHA-2 PRFs that .NET `Rfc2898DeriveBytes`, WebCrypto
and OpenSSL use, so keys derived here match theirs. `derive(password,
iterations, key_length)` draws a random 16-byte salt and returns it (as raw
bytes) with the key; `derive_with_salt(password, salt, iterations, key_length)`
derives the same key again. The same floors apply as above: at least
`MIN_ITERATIONS` (600,000) and a 16-byte salt. `key_length` is 1 to
`MAX_KEY_LENGTH` (1024) bytes. The HMAC-SHA3-256 functions above are unchanged.

```rust
use cas_lib::password_hashers::cas_password_hasher::{CASPbkdf2, CASPbkdf2Sha256, CASPbkdf2Sha512};

fn main() {
    let password = b"HashThisBadPassword".to_vec();

    // A 32-byte key from PBKDF2-HMAC-SHA256 with a fresh salt.
    let result = CASPbkdf2Sha256::derive(password.clone(), 600_000, 32).unwrap();
    println!("key {} bytes, salt {} bytes", result.password.len(), result.salt.len()); // 32, 16

    // The same password, salt and iteration count give the same key.
    let again = CASPbkdf2Sha256::derive_with_salt(password.clone(), result.salt, 600_000, 32).unwrap();
    assert_eq!(again, result.password);

    // PBKDF2-HMAC-SHA512 with a 64-byte key.
    let result = CASPbkdf2Sha512::derive(password, 600_000, 64).unwrap();
    assert_eq!(result.password.len(), 64);
}
```

### yescrypt

`CASYescrypt` produces the `$y$` hashes in `/etc/shadow` on current Debian,
Fedora and Arch. `hash_password` uses the reference defaults (N = 4096, r = 32,
p = 1: 16 MiB, what `mkpasswd -m yescrypt` uses).
`hash_password_customized(password, cpu_memory_cost, block_size, parallelism)`
takes log₂ N from 10 to 20, r from 1 to 32 and p from 1 to 16. `verify_password`
checks a stored hash's N, r and p against the same upper bounds before doing
any work, so a hostile hash can't exhaust memory; it accepts `$y$` hashes from
other implementations.

```rust
use cas_lib::password_hashers::yescrypt::CASYescrypt;

fn main() {
    let hash = CASYescrypt::hash_password("HashThisBadPassword".to_string()).unwrap();
    println!("{}", hash); // $y$j9T$...

    println!("correct: {}", CASYescrypt::verify_password(hash.clone(), "HashThisBadPassword".to_string()).unwrap()); // true
    println!("wrong:   {}", CASYescrypt::verify_password(hash, "nope".to_string()).unwrap()); // false

    // A hash made by the yescrypt reference implementation.
    let reference = "$y$jC4$LdJMENpBABJJ3hIHjB1B$jVg4HoqqpbmQv/NCpin.QCMagJ8o4QX7lXdzvVV0xFC";
    assert!(CASYescrypt::verify_password(reference.to_string(), "pleaseletmein".to_string()).unwrap());
}
```


## Symmetric

The symmetric module exposes AES-128-GCM, AES-256-GCM, AES-128/256-GCM-SIV,
ChaCha20-Poly1305, and AES key wrapping. Keys come from `generate_key` (via
the operating system's random number generator, `getrandom`). Each operation returns a `Result`, so handle the error (here with
`.unwrap()`).

There are two ways to encrypt with an AEAD:

- **`seal` / `open` (recommended).** Every AEAD implements the `CASAeadSeal`
  trait. `seal` draws a fresh random nonce for every call and returns
  `nonce || ciphertext || tag`; `open` splits that blob apart and decrypts it.
  You never handle a nonce, so you cannot reuse one by mistake. See
  [Seal and open](#seal-and-open-recommended).
- **Caller-supplied nonce.** `encrypt_plaintext` / `decrypt_ciphertext` and the
  `*_with_aad` variants take a nonce you generate with `generate_nonce` and
  must store next to the ciphertext. `encrypt_plaintext` returns the ciphertext
  with the authentication tag appended; pass that same output back to
  `decrypt_ciphertext`. **Never reuse a nonce with the same key:** for AES-GCM
  and ChaCha20-Poly1305 that reveals the XOR of the two plaintexts and lets an
  attacker forge messages.

### Seal and open (recommended)

`seal(key, plaintext, aad)` and `open(key, sealed, aad)` work the same way for
every AEAD. `aad` is optional additional authenticated data: it is not
encrypted or stored in the output, but `open` fails unless it gets the same
value. `None` is the same as empty AAD. `NONCE_LEN` gives the length of the
nonce prefix and `KEY_LEN` the key length. `open` rejects a blob that is too short to hold a nonce and a tag
with `CasError::InvalidInput`, and a tampered blob or wrong AAD with
`CasError::DecryptionFailed`.

AES-256-GCM:

```rust
use cas_lib::error::CasError;
use cas_lib::symmetric::{
    aes::CASAES256,
    cas_symmetric_encryption::{CASAES256Encryption, CASAeadSeal},
};

fn main() {
    let key = <CASAES256 as CASAES256Encryption>::generate_key();
    let plaintext = b"attack at dawn".to_vec();
    let aad = b"message-id:42".to_vec();

    // The nonce is generated internally and prepended to the output.
    let sealed = CASAES256::seal(key.clone(), plaintext.clone(), Some(aad.clone())).unwrap();
    assert_eq!(sealed.len(), CASAES256::NONCE_LEN + plaintext.len() + 16);

    let opened = CASAES256::open(key.clone(), sealed.clone(), Some(aad)).unwrap();
    assert_eq!(opened, plaintext);

    // Different AAD, or none at all, is rejected.
    let wrong_aad = CASAES256::open(key.clone(), sealed.clone(), Some(b"message-id:43".to_vec()));
    assert_eq!(wrong_aad, Err(CasError::DecryptionFailed));
    assert!(CASAES256::open(key.clone(), sealed, None).is_err());

    // Sealing the same message twice gives different output: a new nonce each time.
    let a = CASAES256::seal(key.clone(), plaintext.clone(), None).unwrap();
    let b = CASAES256::seal(key, plaintext, None).unwrap();
    assert_ne!(a, b);
}
```

AES-128-GCM, with the sealed blob written to and read back from a file:

```rust
use cas_lib::symmetric::{
    aes::CASAES128,
    cas_symmetric_encryption::{CASAES128Encryption, CASAeadSeal},
};

fn main() {
    let key = <CASAES128 as CASAES128Encryption>::generate_key();
    let plaintext = b"quarterly numbers".to_vec();

    // The blob carries its own nonce, so it is all you need to store.
    let sealed = CASAES128::seal(key.clone(), plaintext.clone(), None).unwrap();
    std::fs::write("sealed.bin", &sealed).unwrap();

    let from_disk = std::fs::read("sealed.bin").unwrap();
    let opened = CASAES128::open(key, from_disk, None).unwrap();
    assert_eq!(opened, plaintext);
}
```

AES-256-GCM-SIV and AES-128-GCM-SIV:

```rust
use cas_lib::symmetric::{
    aes_gcm_siv::{CASAES128SIV, CASAES256SIV},
    cas_symmetric_encryption::{CASAES128SIVEncryption, CASAES256SIVEncryption, CASAeadSeal},
};

fn main() {
    let plaintext = b"database row 17".to_vec();
    let aad = b"table:users".to_vec();

    let key256 = <CASAES256SIV as CASAES256SIVEncryption>::generate_key();
    let sealed = CASAES256SIV::seal(key256.clone(), plaintext.clone(), Some(aad.clone())).unwrap();
    let opened = CASAES256SIV::open(key256, sealed, Some(aad.clone())).unwrap();
    assert_eq!(opened, plaintext);

    let key128 = <CASAES128SIV as CASAES128SIVEncryption>::generate_key();
    let sealed = CASAES128SIV::seal(key128.clone(), plaintext.clone(), Some(aad.clone())).unwrap();
    let opened = CASAES128SIV::open(key128, sealed, Some(aad)).unwrap();
    assert_eq!(opened, plaintext);
}
```

ChaCha20-Poly1305:

```rust
use cas_lib::symmetric::{
    cas_symmetric_encryption::{CASAeadSeal, Chacha20Poly1305Encryption},
    chacha20poly1305::CASChacha20Poly1305,
};

fn main() {
    let key = <CASChacha20Poly1305 as Chacha20Poly1305Encryption>::generate_key();
    let plaintext = b"hello from chacha".to_vec();

    let sealed = CASChacha20Poly1305::seal(key.clone(), plaintext.clone(), None).unwrap();
    assert_eq!(sealed.len(), CASChacha20Poly1305::NONCE_LEN + plaintext.len() + 16);

    let opened = CASChacha20Poly1305::open(key.clone(), sealed.clone(), None).unwrap();
    assert_eq!(opened, plaintext);

    // A truncated blob is an error, not a panic.
    let truncated = sealed[..CASChacha20Poly1305::NONCE_LEN].to_vec();
    assert!(CASChacha20Poly1305::open(key, truncated, None).is_err());
}
```

Ascon-AEAD128 implements the same trait; see
[Sponges (ASCON-AEAD)](#sponges-ascon-aead).

A random 96-bit nonce is safe for about 2^32 messages under one key (AES-GCM,
AES-GCM-SIV, ChaCha20-Poly1305). Rotate the key well before that.

### AES-256 GCM Mode
```rust
use std::{fs::File, io::Write, path::Path};

use cas_lib::symmetric::{aes::CASAES256, cas_symmetric_encryption::CASAES256Encryption};

fn main() {
    // Read the original file from disk.
    let path = Path::new("MikeMulchrone_Resume2024.docx");
    let file_bytes: Vec<u8> = std::fs::read(path).unwrap();

    // Generate a fresh key and nonce, then encrypt and write the ciphertext to disk.
    let aes_nonce = <CASAES256 as CASAES256Encryption>::generate_nonce();
    let aes_key = <CASAES256 as CASAES256Encryption>::generate_key();
    let encrypted_bytes = <CASAES256 as CASAES256Encryption>::encrypt_plaintext(
        aes_key.clone(),
        aes_nonce.clone(),
        file_bytes.clone(),
    )
    .unwrap();
    let mut file = File::create("encrypted.docx").unwrap();
    file.write_all(&encrypted_bytes).unwrap();

    // Decrypt with the same key and nonce; the result matches the original file.
    let decrypted_bytes =
        <CASAES256 as CASAES256Encryption>::decrypt_ciphertext(aes_key, aes_nonce, encrypted_bytes)
            .unwrap();
    let mut file = File::create("decrypted.docx").unwrap();
    file.write_all(&decrypted_bytes).unwrap();

    assert_eq!(file_bytes, decrypted_bytes);
}
```

### AES-128 GCM Mode
```rust
use std::{fs::File, io::Write, path::Path};

use cas_lib::symmetric::{aes::CASAES128, cas_symmetric_encryption::CASAES128Encryption};

fn main() {
    let path = Path::new("MikeMulchrone_Resume2024.docx");
    let file_bytes: Vec<u8> = std::fs::read(path).unwrap();

    let aes_nonce = <CASAES128 as CASAES128Encryption>::generate_nonce();
    let aes_key = <CASAES128 as CASAES128Encryption>::generate_key();
    let encrypted_bytes = <CASAES128 as CASAES128Encryption>::encrypt_plaintext(
        aes_key.clone(),
        aes_nonce.clone(),
        file_bytes.clone(),
    )
    .unwrap();
    let mut file = File::create("encrypted.docx").unwrap();
    file.write_all(&encrypted_bytes).unwrap();

    let decrypted_bytes =
        <CASAES128 as CASAES128Encryption>::decrypt_ciphertext(aes_key, aes_nonce, encrypted_bytes)
            .unwrap();
    let mut file = File::create("decrypted.docx").unwrap();
    file.write_all(&decrypted_bytes).unwrap();

    assert_eq!(file_bytes, decrypted_bytes);
}
```

### AES GCM Mode with AAD

Both AES types also implement the `CASAES256AadEncryption` / `CASAES128AadEncryption`
traits, which take additional authenticated data (AAD). The AAD is not encrypted, but
it is bound to the authentication tag: decryption only succeeds when the same AAD is
supplied, so any tampering with it is detected. These functions take a
caller-supplied nonce; `seal` / `open` accept AAD too and manage the nonce for you.

```rust
use cas_lib::symmetric::{
    aes::CASAES256,
    cas_symmetric_encryption::{CASAES256AadEncryption, CASAES256Encryption},
};

fn main() {
    let plaintext: Vec<u8> = std::fs::read("MikeMulchrone_Resume2024.docx").unwrap();
    let aad = b"file-id:1234".to_vec();

    let aes_nonce = <CASAES256 as CASAES256Encryption>::generate_nonce();
    let aes_key = <CASAES256 as CASAES256Encryption>::generate_key();
    let encrypted_bytes = <CASAES256 as CASAES256AadEncryption>::encrypt_plaintext_with_aad(
        aes_key.clone(),
        aes_nonce.clone(),
        plaintext.clone(),
        aad.clone(),
    )
    .unwrap();

    // Decryption requires the same AAD; a different AAD returns an error.
    let decrypted_bytes = <CASAES256 as CASAES256AadEncryption>::decrypt_ciphertext_with_aad(
        aes_key,
        aes_nonce,
        encrypted_bytes,
        aad,
    )
    .unwrap();

    assert_eq!(plaintext, decrypted_bytes);
}
```

### ChaCha20-Poly1305
```rust
use std::{fs::File, io::Write, path::Path};

use cas_lib::symmetric::{
    cas_symmetric_encryption::Chacha20Poly1305Encryption, chacha20poly1305::CASChacha20Poly1305,
};

fn main() {
    let path = Path::new("MikeMulchrone_Resume2024.docx");
    let file_bytes: Vec<u8> = std::fs::read(path).unwrap();

    let nonce = <CASChacha20Poly1305 as Chacha20Poly1305Encryption>::generate_nonce();
    let key = <CASChacha20Poly1305 as Chacha20Poly1305Encryption>::generate_key();
    let encrypted_bytes = <CASChacha20Poly1305 as Chacha20Poly1305Encryption>::encrypt_plaintext(
        key.clone(),
        nonce.clone(),
        file_bytes.clone(),
    )
    .unwrap();
    let mut file = File::create("encrypted.docx").unwrap();
    file.write_all(&encrypted_bytes).unwrap();

    let decrypted_bytes =
        <CASChacha20Poly1305 as Chacha20Poly1305Encryption>::decrypt_ciphertext(
            key,
            nonce,
            encrypted_bytes,
        )
        .unwrap();
    let mut file = File::create("decrypted.docx").unwrap();
    file.write_all(&decrypted_bytes).unwrap();

    assert_eq!(file_bytes, decrypted_bytes);
}
```

### ChaCha20-Poly1305 with AAD

`CASChacha20Poly1305` also implements `Chacha20Poly1305AadEncryption`, which
binds additional authenticated data under a caller-supplied nonce.

```rust
use cas_lib::symmetric::{
    cas_symmetric_encryption::{Chacha20Poly1305AadEncryption, Chacha20Poly1305Encryption},
    chacha20poly1305::CASChacha20Poly1305,
};

fn main() {
    let key = <CASChacha20Poly1305 as Chacha20Poly1305Encryption>::generate_key();
    // Use a fresh nonce for every message encrypted under this key.
    let nonce = <CASChacha20Poly1305 as Chacha20Poly1305Encryption>::generate_nonce();
    let plaintext = b"payload".to_vec();
    let aad = b"packet-header".to_vec();

    let ciphertext = CASChacha20Poly1305::encrypt_plaintext_with_aad(
        key.clone(),
        nonce.clone(),
        plaintext.clone(),
        aad.clone(),
    )
    .unwrap();

    // The wrong AAD fails authentication.
    assert!(CASChacha20Poly1305::decrypt_ciphertext_with_aad(
        key.clone(),
        nonce.clone(),
        ciphertext.clone(),
        b"other-header".to_vec(),
    )
    .is_err());

    let decrypted =
        CASChacha20Poly1305::decrypt_ciphertext_with_aad(key, nonce, ciphertext, aad).unwrap();
    assert_eq!(decrypted, plaintext);
}
```

### AES Key Wrapping (AES-KW / AES-KWP)

The `CASAES256KeyWrap` / `CASAES128KeyWrap` traits implement AES Key Wrap
(RFC 3394 / NIST SP 800-38F KW) and AES Key Wrap with Padding (RFC 5649 / KWP).
They protect a data key under a key-encryption key (KEK), so the KEK can be
rotated by re-wrapping the data key instead of re-encrypting all the data.
`wrap_key` requires key data that is a multiple of 8 bytes and at least 16
bytes; `wrap_key_with_padding` accepts any length from 1 byte up.

```rust
use cas_lib::symmetric::{
    aes_kw::CASAES256KW, cas_symmetric_encryption::CASAES256KeyWrap,
};

fn main() {
    // The data key encrypts your data; the KEK only ever wraps the data key.
    let kek = <CASAES256KW as CASAES256KeyWrap>::generate_kek();
    let data_key = <CASAES256KW as CASAES256KeyWrap>::generate_kek();

    let wrapped =
        <CASAES256KW as CASAES256KeyWrap>::wrap_key(kek.clone(), data_key.clone()).unwrap();

    // Rotate the KEK: unwrap with the old KEK, re-wrap with a new one.
    // The data key never changes, so the data does not need re-encrypting.
    let new_kek = <CASAES256KW as CASAES256KeyWrap>::generate_kek();
    let recovered = <CASAES256KW as CASAES256KeyWrap>::unwrap_key(kek, wrapped).unwrap();
    let rewrapped =
        <CASAES256KW as CASAES256KeyWrap>::wrap_key(new_kek.clone(), recovered).unwrap();

    let unwrapped =
        <CASAES256KW as CASAES256KeyWrap>::unwrap_key(new_kek, rewrapped).unwrap();
    assert_eq!(unwrapped, data_key);
}
```

Use the padded variant (KWP) for key material whose length is not a multiple of
8 bytes, such as a 5-byte secret or a serialized private key. A value wrapped
with `wrap_key_with_padding` must be unwrapped with `unwrap_key_with_padding`.
`CASAES128KW` implements the same API with a 16-byte KEK.

```rust
use cas_lib::symmetric::{
    aes_kw::CASAES128KW, cas_symmetric_encryption::CASAES128KeyWrap,
};

fn main() {
    let kek = <CASAES128KW as CASAES128KeyWrap>::generate_kek();
    assert_eq!(kek.len(), 16);

    // 5 bytes: not a multiple of 8, so plain wrap_key would reject it.
    let secret = b"hello".to_vec();
    assert!(<CASAES128KW as CASAES128KeyWrap>::wrap_key(kek.clone(), secret.clone()).is_err());

    let wrapped =
        <CASAES128KW as CASAES128KeyWrap>::wrap_key_with_padding(kek.clone(), secret.clone())
            .unwrap();
    let unwrapped =
        <CASAES128KW as CASAES128KeyWrap>::unwrap_key_with_padding(kek, wrapped).unwrap();
    assert_eq!(unwrapped, secret);
}
```

### AES-GCM-SIV

`CASAES256SIV` / `CASAES128SIV` provide AES-GCM-SIV (RFC 8452), a
nonce-misuse-resistant AEAD. Accidentally reusing a nonce with GCM-SIV only
reveals whether two messages were identical, instead of breaking
confidentiality and authenticity as it does with plain GCM. Still generate a
fresh nonce for each message. The API mirrors the AES-GCM types.

```rust
use cas_lib::symmetric::{
    aes_gcm_siv::CASAES256SIV, cas_symmetric_encryption::CASAES256SIVEncryption,
};

fn main() {
    let file_bytes: Vec<u8> = std::fs::read("secret.docx").unwrap();

    let key = <CASAES256SIV as CASAES256SIVEncryption>::generate_key();
    let nonce = <CASAES256SIV as CASAES256SIVEncryption>::generate_nonce();

    let encrypted_bytes = <CASAES256SIV as CASAES256SIVEncryption>::encrypt_plaintext(
        key.clone(),
        nonce.clone(),
        file_bytes.clone(),
    )
    .unwrap();
    let decrypted_bytes =
        <CASAES256SIV as CASAES256SIVEncryption>::decrypt_ciphertext(key, nonce, encrypted_bytes)
            .unwrap();

    assert_eq!(file_bytes, decrypted_bytes);
}
```

#### AES-GCM-SIV with AAD

`CASAES256SIV` / `CASAES128SIV` also implement `CASAES256SIVAadEncryption` /
`CASAES128SIVAadEncryption`, which bind additional authenticated data under a
caller-supplied nonce.

```rust
use cas_lib::symmetric::{
    aes_gcm_siv::{CASAES128SIV, CASAES256SIV},
    cas_symmetric_encryption::{
        CASAES128SIVAadEncryption, CASAES128SIVEncryption, CASAES256SIVAadEncryption,
        CASAES256SIVEncryption,
    },
};

fn main() {
    let plaintext = b"record body".to_vec();
    let aad = b"record-id:9".to_vec();

    let key = <CASAES256SIV as CASAES256SIVEncryption>::generate_key();
    let nonce = <CASAES256SIV as CASAES256SIVEncryption>::generate_nonce();
    let ciphertext = CASAES256SIV::encrypt_plaintext_with_aad(
        key.clone(),
        nonce.clone(),
        plaintext.clone(),
        aad.clone(),
    )
    .unwrap();
    let decrypted =
        CASAES256SIV::decrypt_ciphertext_with_aad(key, nonce, ciphertext, aad.clone()).unwrap();
    assert_eq!(decrypted, plaintext);

    let key = <CASAES128SIV as CASAES128SIVEncryption>::generate_key();
    let nonce = <CASAES128SIV as CASAES128SIVEncryption>::generate_nonce();
    let ciphertext = CASAES128SIV::encrypt_plaintext_with_aad(
        key.clone(),
        nonce.clone(),
        plaintext.clone(),
        aad,
    )
    .unwrap();
    // The wrong AAD fails authentication.
    assert!(CASAES128SIV::decrypt_ciphertext_with_aad(key, nonce, ciphertext, b"x".to_vec())
        .is_err());
}
```

### More AEAD modes (XChaCha20-Poly1305, XAES-256-GCM, AES-SIV, AES-CCM, AES-EAX, AES-OCB3)

`cas_lib::symmetric::aead_modes` adds more modes, each a unit struct with only
the recommended `seal` / `open` (`CASAeadSeal`) and a `generate_key()` that
returns a random `KEY_LEN`-byte key:

| Struct | Mode | Key | Nonce | Notes |
|---|---|---|---|---|
| `CASXChacha20Poly1305` | XChaCha20-Poly1305 | 32 | 24 | Random nonces are safe for any practical number of messages |
| `CASXAES256Gcm` | XAES-256-GCM (C2SP) | 32 | 24 | The same, built on AES-256-GCM |
| `CASAES128SivCmac`, `CASAES256SivCmac` | AES-SIV (RFC 5297) | 32 / 64 | 16 | Nonce-misuse resistant; the tag comes before the ciphertext |
| `CASAES128Ccm`, `CASAES256Ccm` | AES-CCM, 16-byte tag | 16 / 32 | 12 | As in TLS 1.3; messages up to 16 MiB |
| `CASAES128Eax`, `CASAES256Eax` | AES-EAX | 16 / 32 | 16 | |
| `CASAES128Ocb3`, `CASAES256Ocb3` | AES-OCB3 (RFC 7253) | 16 / 32 | 12 | |

Every tag is 16 bytes. For new designs prefer XChaCha20-Poly1305 or
XAES-256-GCM: their 192-bit nonces remove the 2^32-message limit of the 96-bit
ones. AES-SIV is deterministic for a given key, nonce and AAD, so reusing a
nonce only reveals whether two messages are equal; `seal` still draws a fresh
nonce. AES-CCM, AES-EAX and AES-OCB3 are here for protocols that require them.

```rust
use cas_lib::symmetric::aead_modes::{CASAES256SivCmac, CASXChacha20Poly1305};
use cas_lib::symmetric::cas_symmetric_encryption::CASAeadSeal;

fn main() {
    let file_bytes: Vec<u8> = std::fs::read("file_a.docx").unwrap();

    let key = CASXChacha20Poly1305::generate_key().unwrap();
    let sealed = CASXChacha20Poly1305::seal(key.clone(), file_bytes.clone(), None).unwrap();
    assert_eq!(sealed.len(), CASXChacha20Poly1305::NONCE_LEN + file_bytes.len() + 16);
    let opened = CASXChacha20Poly1305::open(key, sealed, None).unwrap();
    assert_eq!(opened, file_bytes);

    // AES-256-SIV takes a 64-byte key.
    let key = CASAES256SivCmac::generate_key().unwrap();
    assert_eq!(key.len(), CASAES256SivCmac::KEY_LEN); // 64
    let aad = Some(b"record 7".to_vec());
    let sealed = CASAES256SivCmac::seal(key.clone(), b"secret".to_vec(), aad.clone()).unwrap();
    println!("{}", String::from_utf8(CASAES256SivCmac::open(key, sealed, aad).unwrap()).unwrap());
### Streaming AEAD (STREAM)

`seal` needs the whole message in memory. For large files or uploads,
`cas_lib::symmetric::stream` encrypts chunk by chunk with the STREAM
construction (STREAM-BE32) over AES-256-GCM, ChaCha20-Poly1305 or
XChaCha20-Poly1305 (`CASStreamCipher`, 32-byte key). Each chunk is
authenticated with its position and whether it is the last, so chunks can't be
reordered, dropped or duplicated, and a stream cut short fails to decrypt.

- `CASStreamEncryptor::new(cipher, key, chunk_size)` returns the encryptor and
  a random header (7 bytes, or 19 for XChaCha20-Poly1305) to write first.
  `encrypt_next` takes exactly `chunk_size` bytes; `encrypt_last` takes the
  final 0 to `chunk_size` bytes and consumes the encryptor. Each returns
  `ciphertext || tag` (16 bytes of tag).
- `CASStreamDecryptor::new(cipher, key, header, chunk_size)` mirrors it:
  `decrypt_next` takes `chunk_size + 16` bytes, and `decrypt_last` the final
  chunk. The stream is only complete once `decrypt_last` succeeds; after any
  error the decryptor refuses every further chunk.

A serialized stream is `header || chunk || chunk || ...`, every chunk but the
last `chunk_size + 16` bytes long, so a reader takes that many bytes at a time
and treats the chunk at the end of the input as the last. Both sides must use
the same `chunk_size` (1 byte to 16 MiB); it isn't stored in the stream.

```rust
use cas_lib::random::os_random::random_bytes;
use cas_lib::symmetric::stream::{
    CASStreamCipher, CASStreamDecryptor, CASStreamEncryptor, STREAM_TAG_LEN,
};

const CHUNK: usize = 64 * 1024;

fn main() {
    let key = random_bytes(CASStreamCipher::KEY_LEN).unwrap();
    let file_bytes: Vec<u8> = std::fs::read("file_a.docx").unwrap();
    let cipher = CASStreamCipher::XChaCha20Poly1305;

    // Encrypt: the header, then one sealed chunk per CHUNK bytes of input.
    let (mut encryptor, header) = CASStreamEncryptor::new(cipher, key.clone(), CHUNK).unwrap();
    let mut stream = header;
    let mut chunks = file_bytes.chunks(CHUNK).peekable();
    loop {
        let chunk = chunks.next().unwrap_or(&[]).to_vec();
        if chunks.peek().is_none() || chunk.len() < CHUNK {
            stream.extend(encryptor.encrypt_last(chunk).unwrap());
            break;
        }
        stream.extend(encryptor.encrypt_next(chunk).unwrap());
    }

    // Decrypt: split the same way; the chunk at the end is the last.
    let (header, body) = stream.split_at(cipher.header_len());
    let mut decryptor = CASStreamDecryptor::new(cipher, key, header.to_vec(), CHUNK).unwrap();
    let sealed: Vec<&[u8]> = body.chunks(CHUNK + STREAM_TAG_LEN).collect();
    let mut plaintext = Vec::new();
    for chunk in &sealed[..sealed.len() - 1] {
        plaintext.extend(decryptor.decrypt_next(chunk.to_vec()).unwrap());
    }
    plaintext.extend(decryptor.decrypt_last(sealed[sealed.len() - 1].to_vec()).unwrap());
    assert_eq!(plaintext, file_bytes);
    println!("{} bytes through {} chunks", plaintext.len(), sealed.len());
}
```

### Importing and deriving AES keys

Every AES type also offers `key_from_vec`, which validates an existing key
(returning `CasError::InvalidKey` on the wrong length), and
`key_from_x25519_shared_secret`, which derives a key of the right size from an
[X25519](#key-exchange-x25519) shared secret with HKDF-SHA256. This is how two
parties turn a key exchange into a shared encryption key.

`key_from_x25519_shared_secret(shared_secret, public_key_a, public_key_b)` takes
the shared secret and **both** parties' 32-byte public keys, in either order (they
are sorted internally, so each side can pass its own key first). The HKDF `info`
is `"cas-lib/v1/x25519-hkdf-sha256/<cipher>" || 0x00 || min(pk_a, pk_b) || max(pk_a, pk_b)`,
so:

- the key is bound to the cipher and key size: the AES-128 key is not a prefix of
  the AES-256 key, and AES-GCM and AES-GCM-SIV keys from one secret are unrelated;
- the key is bound to the public keys: both peers get the same key only if they
  saw the same two public keys.

It returns `CasError::InvalidKey` if any input is not 32 bytes or the shared
secret is all zeros. Keys derived by cas-lib 0.4 and earlier are different, so
both peers must upgrade together.

If you don't need to manage the exchange yourself, [HPKE](#hybrid-hpke) does the
key exchange, key derivation and encryption in one step, with standard (RFC 9180)
domain separation.

```rust
use cas_lib::key_exchange::{cas_key_exchange::CASKeyExchange, x25519::X25519};
use cas_lib::symmetric::{aes::CASAES256, cas_symmetric_encryption::CASAES256Encryption};

fn main() {
    // Alice and Bob exchange public keys and agree on a shared secret.
    let alice = X25519::generate_secret_and_public_key();
    let bob = X25519::generate_secret_and_public_key();
    let alice_shared = X25519::diffie_hellman(alice.secret_key, bob.public_key.clone()).unwrap();
    let bob_shared = X25519::diffie_hellman(bob.secret_key, alice.public_key.clone()).unwrap();

    // Each side derives the same AES-256 key, passing both public keys (own key
    // first here; the order doesn't matter).
    let alice_key = <CASAES256 as CASAES256Encryption>::key_from_x25519_shared_secret(
        alice_shared,
        alice.public_key.clone(),
        bob.public_key.clone(),
    )
    .unwrap();
    let bob_key = <CASAES256 as CASAES256Encryption>::key_from_x25519_shared_secret(
        bob_shared,
        bob.public_key,
        alice.public_key,
    )
    .unwrap();
    assert_eq!(alice_key, bob_key);

    // Alice encrypts, Bob decrypts. The nonce travels alongside the ciphertext.
    let nonce = <CASAES256 as CASAES256Encryption>::generate_nonce();
    let ciphertext = <CASAES256 as CASAES256Encryption>::encrypt_plaintext(
        alice_key,
        nonce.clone(),
        b"meet at noon".to_vec(),
    )
    .unwrap();
    let plaintext =
        <CASAES256 as CASAES256Encryption>::decrypt_ciphertext(bob_key, nonce, ciphertext).unwrap();
    assert_eq!(plaintext, b"meet at noon");

    // key_from_vec validates key bytes you already have (e.g. loaded from storage).
    let stored_key = vec![7u8; 32];
    let key = <CASAES256 as CASAES256Encryption>::key_from_vec(stored_key).unwrap();
    assert_eq!(key.len(), 32);
    assert!(<CASAES256 as CASAES256Encryption>::key_from_vec(vec![0u8; 31]).is_err());
}
```


## Hashers

The hashers module provides SHA-3, SHA-2 and BLAKE2 digests (256- and 512-bit)
via the `CASHasher` trait, and every SHA-2 and SHA-3 width plus Ascon-Hash256
via the `CASDigest` trait (see [Every width](#every-width-casdigest)). The example below uses `CASSHA`, which is SHA-3
(FIPS 202): `hash_256` / `verify_256` use SHA3-256 and `hash_512` / `verify_512`
use SHA3-512. These are not SHA-256 / SHA-512, so a `CASSHA` digest will not
match a SHA-2 digest of the same data. A digest is deterministic, so hashing the
same file twice produces equal output, while two different files produce
different output. The
example below reads two files from disk and demonstrates both the `true`
(identical content) and `false` (different content) comparison cases described in
issue #7. `verify_256` / `verify_512` re-hash the data and compare it against a
previously produced digest in constant time; a digest of the wrong length (for
example a 64-byte digest passed to `verify_256`, or an empty one) returns `false`.

```rust
use std::path::Path;

use cas_lib::hashers::{cas_hasher::CASHasher, sha::CASSHA};

fn main() {
    // Hash the first file.
    let path = Path::new("file_a.docx");
    let file_a: Vec<u8> = std::fs::read(path).unwrap();
    let hash_a = <CASSHA as CASHasher>::hash_256(file_a.clone()); // SHA3-256

    // Hashing the SAME file again yields the SAME digest -> true.
    let hash_a_again = <CASSHA as CASHasher>::hash_256(file_a.clone());
    println!("same file matches: {}", hash_a == hash_a_again); // true

    // Hashing a DIFFERENT file yields a DIFFERENT digest -> false.
    let path_b = Path::new("file_b.docx");
    let file_b: Vec<u8> = std::fs::read(path_b).unwrap();
    let hash_b = <CASSHA as CASHasher>::hash_256(file_b);
    println!("different file matches: {}", hash_a == hash_b); // false

    // verify_256 re-hashes the data and checks it against an existing digest.
    let verified = <CASSHA as CASHasher>::verify_256(hash_a, file_a);
    println!("verify_256: {}", verified); // true

    // SHA3-512 variants are also available:
    //   <CASSHA as CASHasher>::hash_512(data);
    //   <CASSHA as CASHasher>::verify_512(digest, data);
}
```

### SHA-2 (SHA-256 / SHA-512)

`CASSHA` above uses SHA-3. For SHA-2 (FIPS 180-4) use `CASSHA2`, which implements
the same `CASHasher` trait: `hash_256` / `verify_256` use SHA-256 (32-byte digest)
and `hash_512` / `verify_512` use SHA-512 (64-byte digest).

```rust
use cas_lib::hashers::{cas_hasher::CASHasher, sha2::CASSHA2};

fn main() {
    let data = b"abc".to_vec();

    // SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    let digest = <CASSHA2 as CASHasher>::hash_256(data.clone());
    println!("sha-256 length: {}", digest.len()); // 32

    let verified = <CASSHA2 as CASHasher>::verify_256(digest, data.clone());
    println!("verify_256: {}", verified); // true

    let digest_512 = <CASSHA2 as CASHasher>::hash_512(data.clone());
    println!("sha-512 length: {}", digest_512.len()); // 64
    println!("verify_512: {}", <CASSHA2 as CASHasher>::verify_512(digest_512, data)); // true
}
```

### BLAKE2 (BLAKE2s-256 / BLAKE2b-512)

`CASBlake2` implements `CASHasher` too: `hash_256` / `verify_256` use
BLAKE2s-256 and `hash_512` / `verify_512` use BLAKE2b-512. BLAKE2 is a fast
alternative to SHA-2/SHA-3 for checksums and content addressing.

```rust
use cas_lib::hashers::{blake2::CASBlake2, cas_hasher::CASHasher};

fn main() {
    let file_bytes: Vec<u8> = std::fs::read("file_a.docx").unwrap();

    let digest = <CASBlake2 as CASHasher>::hash_256(file_bytes.clone());
    println!("blake2s-256 length: {}", digest.len()); // 32
    println!("verify_256: {}", <CASBlake2 as CASHasher>::verify_256(digest, file_bytes.clone())); // true

    let digest_512 = <CASBlake2 as CASHasher>::hash_512(file_bytes.clone());
    println!("blake2b-512 length: {}", digest_512.len()); // 64
    println!("verify_512: {}", <CASBlake2 as CASHasher>::verify_512(digest_512, file_bytes)); // true
}
```

### Every width (`CASDigest`)

`CASDigest` has one unit struct per algorithm and output width, so a family
doesn't need a 256- and a 512-bit variant. Each struct has `OUTPUT_LEN`,
`hash(data)` and `verify(digest, data)`. `verify` compares in constant time and
returns `false` for a digest of the wrong length. The structs for the widths
`CASHasher` already has give the same digests (`CASSha256::hash` is
`CASSHA2::hash_256`).

| Struct | Algorithm | Digest length |
|---|---|---|
| `CASSha224`, `CASSha256`, `CASSha384`, `CASSha512` | SHA-224 / 256 / 384 / 512 (FIPS 180-4) | 28 / 32 / 48 / 64 bytes |
| `CASSha512_224`, `CASSha512_256` | SHA-512/224, SHA-512/256 (FIPS 180-4) | 28 / 32 bytes |
| `CASSha3_224`, `CASSha3_256`, `CASSha3_384`, `CASSha3_512` | SHA3-224 / 256 / 384 / 512 (FIPS 202) | 28 / 32 / 48 / 64 bytes |
| `CASBlake2s256`, `CASBlake2b512` | BLAKE2s-256, BLAKE2b-512 (RFC 7693) | 32 / 64 bytes |
| `CASAsconHash256` | Ascon-Hash256 (NIST SP 800-232) | 32 bytes |

SHA-384 is the hash in TLS 1.3's AES-256 suites and in ES384 / RS384 / PS384.
SHA-512/256 is usually faster than SHA-256 on 64-bit CPUs without SHA
instructions. Ascon-Hash256 pairs with [Ascon-AEAD128](#sponges-ascon-aead) on
small devices.

```rust
use cas_lib::hashers::cas_digest::{
    CASAsconHash256, CASDigest, CASSha384, CASSha3_224, CASSha512_256,
};

fn main() {
    let data = b"abc".to_vec();

    // SHA-384("abc") = cb00753f45a35e8bb5a03d699ac65007272c32ab0eded163...
    let digest = CASSha384::hash(data.clone());
    assert_eq!(digest.len(), CASSha384::OUTPUT_LEN); // 48
    println!("sha-384 verify: {}", CASSha384::verify(digest, data.clone())); // true

    println!("sha-512/256: {} bytes", CASSha512_256::hash(data.clone()).len()); // 32
    println!("sha3-224: {} bytes", CASSha3_224::hash(data.clone()).len()); // 28

    let ascon = CASAsconHash256::hash(data.clone());
    // A digest of the wrong length never verifies.
    println!("truncated verify: {}", CASAsconHash256::verify(ascon[..16].to_vec(), data)); // false
}
```

Code that works with any of them takes a `CASDigest` type parameter:

```rust
use cas_lib::hashers::cas_digest::{CASDigest, CASSha256, CASSha3_256};

fn fingerprint<D: CASDigest>(file: &[u8]) -> Vec<u8> {
    D::hash(file.to_vec())
}

fn main() {
    let file_bytes: Vec<u8> = std::fs::read("file_a.docx").unwrap();
    println!("sha-256:  {} bytes", fingerprint::<CASSha256>(&file_bytes).len()); // 32
    println!("sha3-256: {} bytes", fingerprint::<CASSha3_256>(&file_bytes).len()); // 32
}
```


## Extendable-Output Functions (XOF)

An XOF is a hash that returns as many bytes as you ask for, so one function
can produce a 16-byte identifier, a 64-byte key or a long mask. The `xof`
module has one unit struct per function, all implementing `CASXof`:
`hash(data, output_len)`. A shorter output is always a prefix of a longer one
for the same input. `output_len` must be between 1 and `MAX_OUTPUT_LEN`
(1 MiB); anything else returns `CasError::InvalidParameters`.

| Struct | Function | Standard |
|---|---|---|
| `CASShake128`, `CASShake256` | SHAKE128, SHAKE256 | FIPS 202 |
| `CASCShake128`, `CASCShake256` | cSHAKE128, cSHAKE256 | NIST SP 800-185 |
| `CASTurboShake128`, `CASTurboShake256` | TurboSHAKE128, TurboSHAKE256 (12 rounds, about twice as fast as SHAKE) | RFC 9861 |
| `CASKt128`, `CASKt256` | KT128 (KangarooTwelve), KT256: tree hashing, fast on long inputs | RFC 9861 |
| `CASAsconXof128`, `CASAsconCxof128` | Ascon-XOF128, Ascon-CXOF128 (lightweight) | NIST SP 800-232 |

The functions that take a customization string (cSHAKE, KT128, KT256 and
Ascon-CXOF128) also implement `CASCustomizableXof`:
`hash_customized(data, customization, output_len)`. Different customization
strings give unrelated output for the same input, which keeps the uses of one
function apart. Ascon-CXOF128 allows up to 256 bytes of customization.
cSHAKE also has `hash_with_function_name(data, function_name, customization,
output_len)` for the NIST-defined function names (KMAC, TupleHash,
ParallelHash); applications should leave the function name empty. TurboSHAKE
uses its default domain-separation byte, 0x1F.

```rust
use cas_lib::error::CasError;
use cas_lib::xof::cas_xof::{CASCShake256, CASCustomizableXof, CASKt128, CASShake256, CASXof};

fn main() {
    let file_bytes: Vec<u8> = std::fs::read("file_a.docx").unwrap();

    // As many bytes as you need; a shorter output is a prefix of a longer one.
    let long = CASShake256::hash(file_bytes.clone(), 64).unwrap();
    let short = CASShake256::hash(file_bytes.clone(), 16).unwrap();
    assert_eq!(short, long[..16]);

    // Customization strings keep different uses apart.
    let id = CASCShake256::hash_customized(file_bytes.clone(), b"my-app/v1 file id".to_vec(), 32).unwrap();
    let mask = CASCShake256::hash_customized(file_bytes.clone(), b"my-app/v1 mask".to_vec(), 32).unwrap();
    assert_ne!(id, mask);

    // KT128 (KangarooTwelve) is fast on large inputs.
    let digest = CASKt128::hash(file_bytes.clone(), 32).unwrap();
    println!("kt128: {} bytes", digest.len()); // 32

    // The output length must be 1..=MAX_OUTPUT_LEN (1 MiB).
    assert_eq!(CASShake256::hash(file_bytes, 0), Err(CasError::InvalidParameters));
}
```

Code that works with any XOF takes a `CASXof` type parameter:

```rust
use cas_lib::xof::cas_xof::{CASAsconXof128, CASTurboShake128, CASXof};

fn derive_id<X: CASXof>(data: &[u8]) -> Vec<u8> {
    X::hash(data.to_vec(), 16).unwrap()
}

fn main() {
    println!("turboshake128: {} bytes", derive_id::<CASTurboShake128>(b"hello").len()); // 16
    println!("ascon-xof128: {} bytes", derive_id::<CASAsconXof128>(b"hello").len()); // 16
}
```

For a fixed-length hash, see [Every width](#every-width-casdigest) under
Hashers. An XOF is not a password hash and not a key derivation function for
low-entropy secrets: use [Argon2](#argon2) for passwords and
[HKDF](#key-derivation-hkdf) for shared secrets.

## Asymmetric (RSA)

The asymmetric module wraps RSA signatures. Keys are PEM-encoded strings: the
private key is PKCS#8 and the public key is PKCS#1. `generate_rsa_keys` accepts
2048, 3072 or 4096 bits, and every signing and verifying function returns
`CasError::InvalidParameters` when given the PEM of a key smaller than 2048
bits.

Two signature schemes are offered. Both hash the message with SHA-256 inside
the library, so pass the document itself (any length), not a digest of it:

| Functions | Scheme | JWS name |
|---|---|---|
| `sign_pss` / `verify_pss` | RSASSA-PSS, SHA-256, MGF1-SHA-256, 32-byte salt. **Recommended for new designs.** Randomized: each signature differs. | `PS256` |
| `sign` / `verify` | RSASSA-PKCS1-v1_5 with SHA-256. Deterministic. Use it to interoperate with RS256 verifiers such as OpenSSL (`openssl dgst -sha256 -verify`), WebCrypto (`RSASSA-PKCS1-v1_5`) and JWS. | `RS256` |

`verify` and `verify_pss` return `Ok(false)` for a signature that does not
match, and an error only for a key that cannot be used.

> **Breaking change after 0.4.** Up to 0.4, `sign` / `verify` padded the
> caller's bytes with no `DigestInfo` prefix and did not hash them. Signatures
> made that way do not verify with the current `verify`; re-sign the data.

### RSASSA-PSS (PS256)

```rust
use cas_lib::asymmetric::{
    cas_rsa::CASRSA,
    types::{CASRSAEncryption, RSAKeyPairResult},
};

fn main() {
    // Generate a 3072-bit RSA key pair (PEM-encoded strings).
    let key_pair: RSAKeyPairResult = CASRSA::generate_rsa_keys(3072).unwrap();

    // Read the document to sign.
    let document: Vec<u8> = std::fs::read("contract.pdf").unwrap();

    // Sign with the private key. The document is hashed with SHA-256 inside.
    let signature = CASRSA::sign_pss(key_pair.private_key, document.clone()).unwrap();

    // Verify with the public key -> true when the document is unmodified.
    let is_valid = CASRSA::verify_pss(key_pair.public_key.clone(), document.clone(), signature.clone()).unwrap();
    println!("signature valid: {}", is_valid); // true

    // A modified document gives Ok(false), not an error.
    let mut tampered = document;
    tampered.push(0);
    let is_valid = CASRSA::verify_pss(key_pair.public_key, tampered, signature).unwrap();
    println!("tampered valid: {}", is_valid); // false
}
```

### RSASSA-PKCS1-v1_5 (RS256)

```rust
use cas_lib::asymmetric::{
    cas_rsa::CASRSA,
    types::{CASRSAEncryption, RSAKeyPairResult},
};

fn main() {
    // Generate a 2048-bit RSA key pair (PEM-encoded strings).
    let key_pair: RSAKeyPairResult = CASRSA::generate_rsa_keys(2048).unwrap();

    // Read the document to sign.
    let document: Vec<u8> = std::fs::read("contract.pdf").unwrap();

    // Sign with the private key. The document is hashed with SHA-256 inside,
    // and the signature is a standard RS256 signature.
    let signature = CASRSA::sign(key_pair.private_key, document.clone()).unwrap();

    // Verify with the public key -> true when the document is unmodified.
    let is_valid = CASRSA::verify(key_pair.public_key, document, signature).unwrap();
    println!("signature valid: {}", is_valid); // true
}
```


## Signatures (Ed25519)

The signatures module provides Ed25519. `get_ed25519_key_pair` returns a key
pair; signing produces a 64-byte signature plus the 32-byte verification
(public) key. You can verify either with the full key pair or with just the
public key — the latter is what a remote verifier would typically hold.

```rust
use cas_lib::signatures::ed25519::{
    ed25519_sign_with_key_pair, ed25519_verify_with_public_key, get_ed25519_key_pair,
};

fn main() {
    // Generate a key pair.
    let key_pair = get_ed25519_key_pair();

    // Read the message/document to sign from disk.
    let message: Vec<u8> = std::fs::read("message.txt").unwrap();

    // Sign with the key pair.
    let signature = ed25519_sign_with_key_pair(key_pair.key_pair, message.clone()).unwrap();

    // A verifier holding only the public key can confirm the signature -> true.
    let is_valid =
        ed25519_verify_with_public_key(signature.public_key, signature.signature, message).unwrap();
    println!("signature valid: {}", is_valid); // true
}
```

The signer can also verify with the key pair it holds, via
`ed25519_verify_with_key_pair`. Both verify functions use strict verification
(small-order `R` components and weak public keys are rejected), so they always
agree. Verification returns `Ok(false)` for a valid signature over different
bytes, and an `Err` only for malformed keys or signatures.

```rust
use cas_lib::signatures::ed25519::{
    ed25519_sign_with_key_pair, ed25519_verify_with_key_pair, get_ed25519_key_pair,
};

fn main() {
    let key_pair = get_ed25519_key_pair();
    let message = b"pay bob 10".to_vec();

    let signature = ed25519_sign_with_key_pair(key_pair.key_pair.clone(), message.clone()).unwrap();

    let ok = ed25519_verify_with_key_pair(
        key_pair.key_pair.clone(),
        signature.signature.clone(),
        message,
    )
    .unwrap();
    println!("original message: {}", ok); // true

    let tampered =
        ed25519_verify_with_key_pair(key_pair.key_pair, signature.signature, b"pay bob 1000".to_vec())
            .unwrap();
    println!("tampered message: {}", tampered); // false
}
```


## Signatures (ECDSA)

The ecc module implements ECDSA over four curves. Each struct implements the
`CASEcdsa` trait and hashes the message itself with the curve's standard hash,
so pass the message, not a digest:

| Struct | Curve | Hash | JOSE `alg` | P1363 signature |
|---|---|---|---|---|
| `CASEcdsaP256` | NIST P-256 | SHA-256 | `ES256` | 64 bytes |
| `CASEcdsaP384` | NIST P-384 | SHA-384 | `ES384` | 96 bytes |
| `CASEcdsaP521` | NIST P-521 | SHA-512 | `ES512` | 132 bytes |
| `CASEcdsaSecp256k1` | secp256k1 | SHA-256 | `ES256K` | 64 bytes |

- **Keys** are PEM. `generate_key_pair` returns an `EcKeyPair` with a PKCS#8
  private key (`-----BEGIN PRIVATE KEY-----`) and an SPKI public key
  (`-----BEGIN PUBLIC KEY-----`). SEC1 `EC PRIVATE KEY` PEMs are accepted as
  input too. A key for another curve, or one that cannot be parsed, is
  rejected with `CasError::InvalidPemKey`.
- **Signatures** come in two encodings. `sign` / `verify` use the fixed-size
  IEEE P1363 `r || s`, which JOSE (JWS/JWT), COSE and WebCrypto use.
  `sign_der` / `verify_der` use ASN.1 DER, which X.509, TLS and OpenSSL use.
- **Signing is deterministic** (RFC 6979): the same key and message always give
  the same signature.
- **`verify` returns `Ok(false)`** for any signature that doesn't verify,
  including one that is malformed or in the other encoding.
- **secp256k1 high-S signatures.** `sign` always produces low-S signatures.
  `verify` / `verify_der` follow standard ECDSA and accept high-S ones too.
  `CASEcdsaSecp256k1::verify_low_s` / `verify_der_low_s` reject them, as
  Bitcoin (BIP-62 / BIP-146) and Ethereum require.

```rust
use cas_lib::ecc::cas_ecdsa::{CASEcdsa, CASEcdsaP256, CASEcdsaSecp256k1};
use cas_lib::error::CasError;

fn main() {
    let message = b"message to sign".to_vec();

    // ES256: ECDSA over P-256 with SHA-256.
    let key_pair = CASEcdsaP256::generate_key_pair().unwrap();
    println!("{}", key_pair.public_key); // -----BEGIN PUBLIC KEY----- ...

    // P1363 (r || s), as JWS / JWT and WebCrypto use.
    let signature = CASEcdsaP256::sign(key_pair.private_key.clone(), message.clone()).unwrap();
    assert_eq!(signature.len(), 64);
    let is_valid = CASEcdsaP256::verify(key_pair.public_key.clone(), message.clone(), signature).unwrap();
    println!("es256 valid: {}", is_valid); // true

    // ASN.1 DER, as X.509, TLS and OpenSSL use.
    let der = CASEcdsaP256::sign_der(key_pair.private_key.clone(), message.clone()).unwrap();
    let is_valid = CASEcdsaP256::verify_der(key_pair.public_key.clone(), b"tampered".to_vec(), der).unwrap();
    println!("tampered message valid: {}", is_valid); // false

    // A key for another curve is an error, not a failed verification.
    let k1_pair = CASEcdsaSecp256k1::generate_key_pair().unwrap();
    let wrong_curve = CASEcdsaP256::sign(k1_pair.private_key.clone(), message.clone());
    assert_eq!(wrong_curve, Err(CasError::InvalidPemKey));

    // ES256K. Signatures from `sign` are low-S, so the strict check accepts them.
    let signature = CASEcdsaSecp256k1::sign(k1_pair.private_key.clone(), message.clone()).unwrap();
    let is_valid = CASEcdsaSecp256k1::verify_low_s(k1_pair.public_key, message, signature).unwrap();
    println!("es256k low-s valid: {}", is_valid); // true
}
```

## Key Exchange (X25519)

The key_exchange module implements X25519 Diffie-Hellman. Each party generates a
secret/public key pair; combining your secret key with the other party's public
key yields a shared secret that is identical on both sides.

`diffie_hellman` returns `CasError::InvalidKey` if either key is not 32 bytes, or
if the other party's public key is a low-order point. Such a key forces the
all-zero shared secret whatever your secret key is, so an attacker who sends one
would know the "shared" secret; the exchange fails instead.

Don't use the shared secret as a key directly. Turn it into a symmetric key with
[`key_from_x25519_shared_secret`](#importing-and-deriving-aes-keys) on the AES
types, which binds the key to the cipher and to both public keys, or use
[HPKE](#hybrid-hpke), which does the exchange, derivation and encryption together.

```rust
use cas_lib::error::CasError;
use cas_lib::key_exchange::{
    cas_key_exchange::CASKeyExchange,
    x25519::{X25519, X25519SecretPublicKeyResult},
};

fn main() {
    // Each party generates a secret + public key pair.
    let alice: X25519SecretPublicKeyResult = X25519::generate_secret_and_public_key();
    let bob: X25519SecretPublicKeyResult = X25519::generate_secret_and_public_key();

    // Each side combines their own secret with the other's public key.
    let alice_shared = X25519::diffie_hellman(alice.secret_key, bob.public_key).unwrap();
    let bob_shared = X25519::diffie_hellman(bob.secret_key, alice.public_key).unwrap();

    // Both sides derive the SAME shared secret -> true.
    println!("shared secrets match: {}", alice_shared == bob_shared); // true

    // A low-order public key (here u = 0) is rejected rather than yielding the
    // all-zero shared secret.
    let me = X25519::generate_secret_and_public_key();
    let low_order_key = vec![0u8; 32];
    assert_eq!(
        X25519::diffie_hellman(me.secret_key, low_order_key),
        Err(CasError::InvalidKey)
    );
}
```


## Key Exchange (ECDH)

The ecc module also implements elliptic-curve Diffie-Hellman on the same four
curves: `CASEcdhP256`, `CASEcdhP384`, `CASEcdhP521` and `CASEcdhSecp256k1`, each
implementing the `CASEcdh` trait.

- **Keys** are PEM, exactly as for [ECDSA](#signatures-ecdsa).
- **Peer key validation.** `diffie_hellman` checks the peer's public key
  before using it. A key that cannot be parsed, is for another curve, or holds
  a point that is not on the curve is rejected with `CasError::InvalidPemKey`.
  That check is what stops invalid-curve attacks.
- **The shared secret** is the raw x-coordinate of the shared point: 32 bytes
  for P-256 and secp256k1, 48 for P-384, 66 for P-521. This is the same value
  as WebCrypto `deriveBits` and OpenSSL `EVP_PKEY_derive`.

Don't use the shared secret as a key directly. Derive one with
[HKDF](#key-derivation-hkdf), using an `info` that names your protocol and both
public keys. ECDH also doesn't authenticate either party: make sure the peer's
public key really is theirs, for example by checking an ECDSA signature over it.

```rust
use cas_lib::ecc::cas_ecdh::{CASEcdh, CASEcdhP256};
use cas_lib::kdf::cas_hkdf::{CASHkdfSha256, CASHKDF};
use cas_lib::symmetric::{aes::CASAES256, cas_symmetric_encryption::CASAeadSeal};

fn main() {
    // Each party generates a key pair and sends the other its public key.
    let alice = CASEcdhP256::generate_key_pair().unwrap();
    let bob = CASEcdhP256::generate_key_pair().unwrap();

    // Both sides compute the same 32-byte shared secret.
    let alice_secret = CASEcdhP256::diffie_hellman(alice.private_key.clone(), bob.public_key.clone()).unwrap();
    let bob_secret = CASEcdhP256::diffie_hellman(bob.private_key.clone(), alice.public_key.clone()).unwrap();
    assert_eq!(alice_secret, bob_secret);

    // Derive an AES-256 key from it, bound to the protocol and both public keys.
    let mut info = b"my-app/v1/ecdh-p256/aes-256-gcm".to_vec();
    info.extend_from_slice(alice.public_key.as_bytes());
    info.extend_from_slice(bob.public_key.as_bytes());
    let alice_key = CASHkdfSha256::derive(Vec::new(), alice_secret, info.clone(), 32).unwrap();
    let bob_key = CASHkdfSha256::derive(Vec::new(), bob_secret, info, 32).unwrap();

    // Alice encrypts and Bob decrypts.
    let sealed = CASAES256::seal(alice_key, b"hello bob".to_vec(), None).unwrap();
    let opened = CASAES256::open(bob_key, sealed, None).unwrap();
    println!("{}", String::from_utf8(opened).unwrap()); // hello bob
}
```

## Message Authentication (HMAC)

The message module provides HMAC (RFC 2104) over SHA-2 and SHA-3. `sign`
produces a tag over a message using a shared key; `verify` recomputes the tag
and compares it in constant time, so a correct key + message + tag verifies as
`true` and anything else (including a truncated tag) as `false`. Every variant
implements the same `CASHMAC` trait:

| Struct | Hash | Tag length |
|---|---|---|
| `HMACSha256` | SHA-256 | 32 bytes |
| `HMACSha384` | SHA-384 | 48 bytes |
| `HMACSha512` | SHA-512 | 64 bytes |
| `HMACSha3_256` | SHA3-256 | 32 bytes |
| `HMACSha3_384` | SHA3-384 | 48 bytes |
| `HMACSha3_512` | SHA3-512 | 64 bytes |

`HMAC` is a deprecated alias for `HMACSha256`.

```rust
use cas_lib::message::{
    cas_hmac::CASHMAC,
    hmac::{HMACSha256, HMACSha3_256, HMACSha512},
};
use cas_lib::random::os_random::random_bytes;

fn main() {
    // A random 32-byte shared key (see Random Bytes), and the message bytes
    // (read a file here in practice).
    let key: Vec<u8> = random_bytes(32).unwrap();
    let message: Vec<u8> = b"message to authenticate".to_vec();

    // Produce an authentication tag (HMAC-SHA-256).
    let tag = HMACSha256::sign(key.clone(), message.clone()).unwrap();

    // Verify the tag with the same key and message -> true.
    let is_valid = HMACSha256::verify(key.clone(), message.clone(), tag).unwrap();
    println!("hmac-sha256 valid: {}", is_valid); // true

    // Same API with HMAC-SHA-512 ...
    let tag = HMACSha512::sign(key.clone(), message.clone()).unwrap();
    assert_eq!(tag.len(), 64);
    let is_valid = HMACSha512::verify(key.clone(), message.clone(), tag).unwrap();
    println!("hmac-sha512 valid: {}", is_valid); // true

    // ... and with HMAC-SHA3-256. A modified message does not verify.
    let tag = HMACSha3_256::sign(key.clone(), message).unwrap();
    let is_valid = HMACSha3_256::verify(key, b"tampered".to_vec(), tag).unwrap();
    println!("hmac-sha3-256 valid: {}", is_valid); // false
}
```


## Message Authentication (CMAC)

CMAC (NIST SP 800-38B; RFC 4493 for AES-128) is a MAC built on the AES block
cipher instead of a hash. `CMACAES128` takes a 16-byte key and `CMACAES256` a
32-byte key; both produce a 16-byte tag and implement the `CASCMAC` trait.
`sign` returns `CasError::InvalidKey` for a key of the wrong length, and
`verify` compares the full tag in constant time (a truncated or tampered tag
verifies as `false`). Any uniformly random key of the right length works, for
example one from the AES key generators or from
[`random_bytes`](#random-bytes).

```rust
use cas_lib::message::{cmac::CASCMAC, cas_cmac::{CMACAES128, CMACAES256}};
use cas_lib::symmetric::aes::{CASAES128, CASAES256};
use cas_lib::symmetric::cas_symmetric_encryption::{CASAES128Encryption, CASAES256Encryption};

fn main() {
    let message: Vec<u8> = b"message to authenticate".to_vec();

    // AES-128-CMAC with a random 16-byte key.
    let key = <CASAES128 as CASAES128Encryption>::generate_key();
    let tag = CMACAES128::sign(key.clone(), message.clone()).unwrap();
    assert_eq!(tag.len(), 16);
    let is_valid = CMACAES128::verify(key, message.clone(), tag).unwrap();
    println!("aes-128-cmac valid: {}", is_valid); // true

    // AES-256-CMAC with a random 32-byte key.
    let key = <CASAES256 as CASAES256Encryption>::generate_key();
    let tag = CMACAES256::sign(key.clone(), message.clone()).unwrap();

    // A modified message does not verify.
    let is_valid = CMACAES256::verify(key, b"tampered".to_vec(), tag).unwrap();
    println!("aes-256-cmac valid: {}", is_valid); // false
}
```

## Key Derivation (HKDF)

The kdf module implements HKDF (RFC 5869) with HMAC-SHA-256 (`CASHkdfSha256`),
HMAC-SHA-384 (`CASHkdfSha384`) and HMAC-SHA-512 (`CASHkdfSha512`); all implement
the `CASHKDF` trait. Use it
to turn a shared secret (from X25519, ML-KEM, or several of them concatenated)
into keys. It is not a password hash: for passwords use
[Argon2](#argon2).

- `extract(salt, ikm)` returns a pseudorandom key (PRK) of `HASH_LEN` bytes
  (32 or 64). An empty `salt` means "no salt", i.e. `HASH_LEN` zero bytes.
- `expand(prk, info, length)` derives `length` bytes for the purpose named by
  `info`. Expanding one PRK with distinct `info` values gives unrelated keys.
  It returns `CasError::InvalidKey` if `prk` is shorter than `HASH_LEN`.
- `derive(salt, ikm, info, length)` is `extract` followed by one `expand`.

`expand` and `derive` return `CasError::InvalidParameters` if `length` is 0 or
more than `MAX_OUTPUT_LEN` (`255 * HASH_LEN`: 8160 bytes for SHA-256, 12240 for
SHA-384, 16320 for SHA-512). The PRK and the derived keys are secrets you own: zeroize them when
done (see [Handling Secret Key Material](#handling-secret-key-material)).

```rust
use cas_lib::kdf::cas_hkdf::{CASHkdfSha256, CASHkdfSha512, CASHKDF};
use cas_lib::key_exchange::{cas_key_exchange::CASKeyExchange, x25519::X25519};

fn main() {
    // Both parties end up with the same X25519 shared secret.
    let alice = X25519::generate_secret_and_public_key();
    let bob = X25519::generate_secret_and_public_key();
    let shared = X25519::diffie_hellman(alice.secret_key, bob.public_key.clone()).unwrap();

    // Extract once (the salt is public, e.g. a session id), then expand one key
    // per purpose. Each side gets the same two keys.
    let session_id = b"session-1234".to_vec();
    let prk = CASHkdfSha512::extract(session_id.clone(), shared.clone());
    let send_key = CASHkdfSha512::expand(prk.clone(), b"my-app/v1 send".to_vec(), 32).unwrap();
    let receive_key = CASHkdfSha512::expand(prk, b"my-app/v1 receive".to_vec(), 32).unwrap();
    assert_ne!(send_key, receive_key);

    // Extract and expand in one call gives the same key.
    let same = CASHkdfSha512::derive(session_id, shared.clone(), b"my-app/v1 send".to_vec(), 32).unwrap();
    assert_eq!(same, send_key);

    // HKDF-SHA256, no salt, 16-byte output.
    let key = CASHkdfSha256::derive(Vec::new(), shared, b"my-app/v1 aes-128".to_vec(), 16).unwrap();
    println!("hkdf-sha256 key: {} bytes", key.len()); // 16

    // Lengths outside 1..=MAX_OUTPUT_LEN are rejected.
    assert_eq!(CASHkdfSha256::MAX_OUTPUT_LEN, 8160);
    assert!(CASHkdfSha256::derive(Vec::new(), vec![1], Vec::new(), 8161).is_err());
}
```

### ANSI X9.63 KDF

`CASX963KdfSha256` and `CASX963KdfSha512` implement `CASX963Kdf`, the ANSI
X9.63 / SEC 1 KDF that ECIES and some other protocols specify:
`derive(shared_secret, shared_info, length)` hashes
`Z || counter || SharedInfo` blocks. Prefer HKDF for new designs. An empty
shared secret returns `CasError::InvalidKey`; a `length` of 0 or more than
`MAX_OUTPUT_LEN` (255 hash blocks) returns `CasError::InvalidParameters`.

```rust
use cas_lib::ecc::cas_ecdh::{CASEcdh, CASEcdhP256};
use cas_lib::kdf::cas_x963::{CASX963Kdf, CASX963KdfSha256};

fn main() {
    // An ECDH shared secret, as in ECIES.
    let alice = CASEcdhP256::generate_key_pair().unwrap();
    let bob = CASEcdhP256::generate_key_pair().unwrap();
    let shared = CASEcdhP256::diffie_hellman(alice.private_key, bob.public_key).unwrap();

    // 32 bytes for an AES-256 key, bound to the protocol's SharedInfo.
    let key = CASX963KdfSha256::derive(shared, b"my-app/v1 ecies".to_vec(), 32).unwrap();
    println!("x9.63 key: {} bytes", key.len()); // 32
}
```

## Random Bytes

`random_bytes(length)` returns `length` bytes from the operating system's random
number generator (`getrandom`), the same source the library uses for its own
keys, nonces and salts. Use it for keys you pass to an algorithm yourself, such
as HMAC, CMAC and HKDF keys, instead of deriving them from a password or other
string (to derive a key from a password, use [Argon2](#argon2)).

- A `length` of 0 returns an empty `Vec`.
- More than `MAX_RANDOM_BYTES` (1 MiB) returns `CasError::InvalidParameters`.
  Call it again for more.
- If the operating system's random number generator fails, it returns
  `CasError::RngFailed` instead of panicking.

A key it returns is a secret you own: zeroize it when done (see
[Handling Secret Key Material](#handling-secret-key-material)).

```rust
use cas_lib::error::CasError;
use cas_lib::message::{cas_hmac::CASHMAC, hmac::HMACSha512};
use cas_lib::random::os_random::{random_bytes, MAX_RANDOM_BYTES};

fn main() {
    // A 64-byte HMAC-SHA-512 key.
    let key = random_bytes(64).unwrap();
    let tag = HMACSha512::sign(key.clone(), b"message".to_vec()).unwrap();
    println!("valid: {}", HMACSha512::verify(key, b"message".to_vec(), tag).unwrap()); // true

    // A 16-byte HKDF salt, stored next to the data (it isn't secret).
    let salt = random_bytes(16).unwrap();
    println!("salt: {} bytes", salt.len()); // 16

    // Zero bytes is an empty Vec; more than MAX_RANDOM_BYTES (1 MiB) is rejected.
    assert!(random_bytes(0).unwrap().is_empty());
    assert_eq!(random_bytes(MAX_RANDOM_BYTES + 1), Err(CasError::InvalidParameters));
}
```

## Hybrid (HPKE)

The hybrid module implements HPKE (Hybrid Public Key Encryption). The recipient
generates a key pair. A sender encrypts to the recipient's
public key, producing an encapsulated key, the ciphertext, and an authentication
tag. The recipient decrypts using their private key plus those three values.
Both `encrypt` and `decrypt` take additional authenticated data (`aad`) as their
last argument; pass an empty vector when there is none.

```rust
use std::path::Path;

use cas_lib::hybrid::{cas_hybrid::CASHybrid, hpke::CASHPKE};

fn main() {
    // Read the file to encrypt.
    let file_bytes: Vec<u8> = std::fs::read(Path::new("secret.docx")).unwrap();

    // Both sides use the same application-specific info string.
    let info_str = b"my-app/v1/file-encryption".to_vec();

    // Recipient generates a key pair (the third value is a random info string; see below).
    let (private_key, public_key, _) = CASHPKE::generate_key_pair();

    // Sender encrypts to the recipient's public key.
    let (encapped_key, ciphertext, tag) =
        CASHPKE::encrypt(file_bytes.clone(), public_key, info_str.clone(), Vec::new()).unwrap();

    // Recipient decrypts with their private key + the encapsulated key + tag.
    let decrypted_bytes =
        CASHPKE::decrypt(ciphertext, private_key, encapped_key, tag, info_str, Vec::new())
            .unwrap();

    assert_eq!(file_bytes, decrypted_bytes);
    println!("hpke round-trip succeeded");
}
```

The `info` value binds the derived keys to a context, and decryption fails if a
different one is supplied. Use a fixed, application-specific string that both
sides already know, so keys for one purpose can't be used for another.
`generate_key_pair` also returns a random `info`, and `CASHPKE::generate_info_str()`
makes another (a random 16-byte UUID), but a random value gives no domain
separation and has to be sent along with every message.

```rust
use cas_lib::hybrid::{cas_hybrid::CASHybrid, hpke::CASHPKE};

fn main() {
    let (private_key, public_key, _) = CASHPKE::generate_key_pair();
    let info = b"my-app/v1/chat".to_vec();

    let (encapped_key, ciphertext, tag) =
        CASHPKE::encrypt(b"hello".to_vec(), public_key, info.clone(), Vec::new()).unwrap();

    // A mismatched info string is rejected.
    let wrong_info = b"my-app/v1/file-encryption".to_vec();
    assert!(CASHPKE::decrypt(
        ciphertext.clone(),
        private_key.clone(),
        encapped_key.clone(),
        tag.clone(),
        wrong_info,
        Vec::new()
    )
    .is_err());

    let plaintext =
        CASHPKE::decrypt(ciphertext, private_key, encapped_key, tag, info, Vec::new()).unwrap();
    assert_eq!(plaintext, b"hello");
}
```

`aad` binds data that travels in the clear, such as a message header or record
id, to the ciphertext. It is not encrypted or returned by `encrypt`, so the
recipient must already have it; decryption fails if it differs.

```rust
use cas_lib::error::CasError;
use cas_lib::hybrid::{cas_hybrid::CASHybrid, hpke::CASHPKE};

fn main() {
    let (private_key, public_key, _) = CASHPKE::generate_key_pair();
    let info = b"my-app/v1/mail".to_vec();
    let header = b"to:alice;msg-id:1001".to_vec();

    let (encapped_key, ciphertext, tag) =
        CASHPKE::encrypt(b"hello alice".to_vec(), public_key, info.clone(), header.clone())
            .unwrap();

    // A modified header is detected.
    let tampered = CASHPKE::decrypt(
        ciphertext.clone(),
        private_key.clone(),
        encapped_key.clone(),
        tag.clone(),
        info.clone(),
        b"to:mallory;msg-id:1001".to_vec(),
    );
    assert_eq!(tampered, Err(CasError::DecryptionFailed));

    let plaintext =
        CASHPKE::decrypt(ciphertext, private_key, encapped_key, tag, info, header).unwrap();
    assert_eq!(plaintext, b"hello alice");
}
```


## Sponges (ASCON-AEAD)

The sponges module provides ASCON-AEAD (Ascon-AEAD128, NIST SP 800-232), a
lightweight authenticated cipher with a 16-byte key and a 16-byte nonce. As
with the symmetric module, `AsconAead` implements `CASAeadSeal`, so `seal` /
`open` manage the nonce for you (recommended). `encrypt` / `decrypt` take a
nonce from `generate_nonce` instead; never reuse a nonce with the same key.

```rust
use cas_lib::sponges::{ascon_aead::AsconAead, cas_ascon_aead::CASAsconAead};
use cas_lib::symmetric::cas_symmetric_encryption::CASAeadSeal;

fn main() {
    let key = <AsconAead as CASAsconAead>::generate_key();
    let plaintext = b"sensor reading 21.5C".to_vec();
    let aad = b"device:7".to_vec();

    // `nonce || ciphertext || tag`, with a fresh 16-byte nonce.
    let sealed = AsconAead::seal(key.clone(), plaintext.clone(), Some(aad.clone())).unwrap();
    assert_eq!(sealed.len(), AsconAead::NONCE_LEN + plaintext.len() + 16);

    let opened = AsconAead::open(key.clone(), sealed.clone(), Some(aad)).unwrap();
    assert_eq!(opened, plaintext);

    // The wrong AAD is rejected.
    assert!(AsconAead::open(key, sealed, Some(b"device:8".to_vec())).is_err());
}
```

With a caller-supplied nonce:

```rust
use std::{fs::File, io::Write, path::Path};

use cas_lib::sponges::{ascon_aead::AsconAead, cas_ascon_aead::CASAsconAead};

fn main() {
    let path = Path::new("secret.docx");
    let file_bytes: Vec<u8> = std::fs::read(path).unwrap();

    let nonce = <AsconAead as CASAsconAead>::generate_nonce();
    let key = <AsconAead as CASAsconAead>::generate_key();

    let encrypted_bytes =
        <AsconAead as CASAsconAead>::encrypt(key.clone(), nonce.clone(), file_bytes.clone())
            .unwrap();
    let mut file = File::create("encrypted.docx").unwrap();
    file.write_all(&encrypted_bytes).unwrap();

    let decrypted_bytes =
        <AsconAead as CASAsconAead>::decrypt(key, nonce, encrypted_bytes).unwrap();
    let mut file = File::create("decrypted.docx").unwrap();
    file.write_all(&decrypted_bytes).unwrap();

    assert_eq!(file_bytes, decrypted_bytes);
}
```

`AsconAead` also implements `CASAsconAeadAad`, which binds additional
authenticated data under a caller-supplied nonce:

```rust
use cas_lib::sponges::{
    ascon_aead::AsconAead,
    cas_ascon_aead::{CASAsconAead, CASAsconAeadAad},
};

fn main() {
    let key = <AsconAead as CASAsconAead>::generate_key();
    let nonce = <AsconAead as CASAsconAead>::generate_nonce();
    let plaintext = b"firmware chunk 3".to_vec();
    let aad = b"version:2.1".to_vec();

    let ciphertext = AsconAead::encrypt_plaintext_with_aad(
        key.clone(),
        nonce.clone(),
        plaintext.clone(),
        aad.clone(),
    )
    .unwrap();

    // The wrong AAD fails authentication.
    assert!(AsconAead::decrypt_ciphertext_with_aad(
        key.clone(),
        nonce.clone(),
        ciphertext.clone(),
        b"version:2.2".to_vec(),
    )
    .is_err());

    let decrypted = AsconAead::decrypt_ciphertext_with_aad(key, nonce, ciphertext, aad).unwrap();
    assert_eq!(decrypted, plaintext);
}
```


## Compression (Zstandard)

The compression module wraps Zstandard. `compress` takes the data and a
compression level (0-22; higher means smaller but slower); `decompress` restores
the original bytes exactly.

`decompress` produces at most `DEFAULT_MAX_DECOMPRESSED_SIZE` (64 MiB) of output.
A few kilobytes of crafted input can expand to gigabytes (a "decompression
bomb"), so anything larger returns `CasError::DecompressionLimitExceeded`
instead of exhausting memory. Frames that declare a back-reference window larger
than 128 MiB, invalid data, and pre-v0.8 "legacy" Zstandard frames return
`CasError::CompressionFailed`.

```rust
use cas_lib::compression::zstd::{compress, decompress};

fn main() {
    // Read a file from disk.
    let original: Vec<u8> = std::fs::read("large_log.txt").unwrap();

    // Compress at level 9.
    let compressed: Vec<u8> = compress(original.clone(), 9).unwrap();
    println!(
        "compressed {} bytes down to {} bytes",
        original.len(),
        compressed.len()
    );

    // Decompress back to the original bytes (up to 64 MiB).
    let decompressed: Vec<u8> = decompress(compressed).unwrap();
    assert_eq!(original, decompressed);
}
```

Use `decompress_with_limit` to set the limit yourself: lower it for small
messages from untrusted sources, or raise it for large trusted archives. Pick
the largest output you actually expect, since memory use grows with the limit.

```rust
use cas_lib::compression::zstd::{compress, decompress_with_limit};
use cas_lib::error::CasError;

fn main() {
    let message = vec![b'a'; 10_000];
    let compressed = compress(message.clone(), 3).unwrap();

    // Within the limit: decompresses normally.
    let decompressed = decompress_with_limit(compressed.clone(), 16 * 1024).unwrap();
    assert_eq!(decompressed, message);

    // Over the limit: decoding stops early with a dedicated error.
    match decompress_with_limit(compressed, 1024) {
        Err(CasError::DecompressionLimitExceeded) => println!("rejected: output over 1 KiB"),
        other => panic!("unexpected result: {:?}", other.map(|d| d.len())),
    }
}
```


## Post-Quantum (ML-KEM, ML-DSA, SLH-DSA)

The `pqc` module covers NIST's post-quantum standards in every parameter set.
Each set is a unit struct implementing its scheme's trait (`CASMlKem`,
`CASMlDsa`, `CASSlhDsa`), so code that works with any set takes a type
parameter. Keys, ciphertexts, and signatures are raw bytes.

The RustCrypto `ml-kem`, `ml-dsa` and `slh-dsa` crates underneath are pre-1.0 and
have not been independently audited. The result structs (`MlKemKeyPair` and the
rest) hold `Vec<u8>` fields and are not FFI types: copy the fields out rather than
passing a struct across an FFI boundary by value.

### ML-KEM-512 / ML-KEM-768 / ML-KEM-1024 (FIPS 203)

ML-KEM is a key-encapsulation mechanism: the sender encapsulates to the
recipient's public key, producing a ciphertext and a 32-byte shared secret; the
recipient decapsulates the ciphertext to recover the same secret. Use the shared
secret as a symmetric key, for example with AES-256-GCM.

| Struct | NIST category | Public key | Secret key | Ciphertext |
|---|---|---|---|---|
| `CASMlKem512` | 1 | 800 bytes | 1632 bytes | 768 bytes |
| `CASMlKem768` | 3 | 1184 bytes | 2400 bytes | 1088 bytes |
| `CASMlKem1024` | 5 | 1568 bytes | 3168 bytes | 1568 bytes |

ML-KEM-768 is the set most protocols use (TLS X25519MLKEM768, X-Wing). The
secret key is the FIPS 203 expanded decapsulation key. Every key is checked
before use (the FIPS 203 modulus check on public keys and hash check on secret
keys), and one that fails returns `CasError::InvalidKey`, as does a key of
another parameter set. A tampered ciphertext is not an error: it decapsulates to
a different, unrelated secret (implicit rejection), so authenticate whatever the
secret protects, as AES-GCM does below.

```rust
use cas_lib::pqc::cas_ml_kem::{CASMlKem, CASMlKem768};
use cas_lib::symmetric::{aes::CASAES256, cas_symmetric_encryption::CASAES256Encryption};

fn main() {
    // Recipient generates a key pair and publishes the public key.
    let recipient = CASMlKem768::generate_key_pair();

    // Sender encapsulates: the ciphertext goes to the recipient, the secret stays local.
    let encap = CASMlKem768::encapsulate(recipient.public_key).unwrap();

    // Recipient recovers the same shared secret.
    let shared_secret = CASMlKem768::decapsulate(recipient.secret_key, encap.ciphertext).unwrap();
    assert_eq!(shared_secret, encap.shared_secret);

    // The 32-byte secret works directly as an AES-256 key.
    let key = <CASAES256 as CASAES256Encryption>::key_from_vec(shared_secret).unwrap();
    let nonce = <CASAES256 as CASAES256Encryption>::generate_nonce();
    let file_bytes: Vec<u8> = std::fs::read("secret.docx").unwrap();
    let ciphertext =
        <CASAES256 as CASAES256Encryption>::encrypt_plaintext(key, nonce, file_bytes).unwrap();
    println!("encrypted {} bytes", ciphertext.len());
}
```

Code that works with any parameter set takes a `CASMlKem` type parameter:

```rust
use cas_lib::pqc::cas_ml_kem::{CASMlKem, CASMlKem1024, CASMlKem512, CASMlKem768};

fn exchange<M: CASMlKem>(name: &str) {
    let keys = M::generate_key_pair();
    let encap = M::encapsulate(keys.public_key).unwrap();
    let shared_secret = M::decapsulate(keys.secret_key, encap.ciphertext.clone()).unwrap();
    assert_eq!(shared_secret, encap.shared_secret);
    println!("{name}: {} byte ciphertext", encap.ciphertext.len());
}

fn main() {
    exchange::<CASMlKem512>("ML-KEM-512");
    exchange::<CASMlKem768>("ML-KEM-768");
    exchange::<CASMlKem1024>("ML-KEM-1024");
}
```

The free functions in `cas_lib::pqc::ml_kem` (`ml_kem_1024_generate`,
`ml_kem_1024_encapsulate`, `ml_kem_1024_decapsulate`) are deprecated aliases for
`CASMlKem1024`, with the same key format.

### X-Wing (hybrid X25519 + ML-KEM-768)

X-Wing (draft-connolly-cfrg-xwing-kem) combines X25519 and ML-KEM-768 with a
SHA3-256 combiner, so the shared secret stays secure as long as either one
holds: a hedge while ML-KEM is young. `CASXWing` implements `CASXWingKem`,
which has the same methods and result structs as `CASMlKem`, so it drops in
where ML-KEM-768 is used.

| | Length |
|---|---|
| Public key (ML-KEM-768 key, then X25519 key) | 1216 bytes |
| Secret key (a seed both halves derive from) | 32 bytes |
| Ciphertext | 1120 bytes |
| Shared secret | 32 bytes |

As with ML-KEM, a tampered ciphertext decapsulates to an unrelated secret
rather than an error, so authenticate what the secret protects. The ML-KEM-768
half of a public key gets the FIPS 203 modulus check.

```rust
use cas_lib::pqc::cas_x_wing::{CASXWing, CASXWingKem};
use cas_lib::symmetric::{aes::CASAES256, cas_symmetric_encryption::CASAeadSeal};

fn main() {
    // Recipient: generate a key pair and publish the public key.
    let recipient = CASXWing::generate_key_pair();

    // Sender: encapsulate, send the ciphertext, keep the secret.
    let encap = CASXWing::encapsulate(recipient.public_key).unwrap();

    // Recipient: recover the same 32-byte secret.
    let shared_secret = CASXWing::decapsulate(recipient.secret_key, encap.ciphertext).unwrap();
    assert_eq!(shared_secret, encap.shared_secret);

    // Use it as an AES-256-GCM key.
    let sealed = CASAES256::seal(shared_secret.clone(), b"hello".to_vec(), None).unwrap();
    let opened = CASAES256::open(shared_secret, sealed, None).unwrap();
    assert_eq!(opened, b"hello");
}
```

### ML-DSA-44 / ML-DSA-65 / ML-DSA-87 (FIPS 204)

ML-DSA is a lattice-based signature scheme with small signatures and fast
signing. Each FIPS 204 parameter set is a unit struct implementing the
`CASMlDsa` trait, mirroring the `MlDsa44` / `MlDsa65` / `MlDsa87` types of the
RustCrypto `ml-dsa` crate:

| Struct | NIST category | Verification key | Signature |
|---|---|---|---|
| `CASMlDsa44` | 2 | 1312 bytes | 2420 bytes |
| `CASMlDsa65` | 3 | 1952 bytes | 3309 bytes |
| `CASMlDsa87` | 5 | 2592 bytes | 4627 bytes |

The signing key is serialized as its 32-byte seed in every parameter set.
Signing is deterministic. `sign_message` and `verify_signature` use an empty
context string; to bind a signature to its purpose, see
[Context strings](#context-strings-ml-dsa-and-slh-dsa). Keys and signatures are
not interchangeable between parameter sets.

```rust
use cas_lib::pqc::cas_ml_dsa::{CASMlDsa, CASMlDsa65};

fn main() {
    let key_pair = <CASMlDsa65 as CASMlDsa>::generate_signing_and_verification_key();
    let document: Vec<u8> = std::fs::read("contract.pdf").unwrap();

    let signature =
        <CASMlDsa65 as CASMlDsa>::sign_message(document.clone(), key_pair.signing_key).unwrap();
    assert_eq!(signature.len(), CASMlDsa65::SIGNATURE_LEN);

    let is_valid = <CASMlDsa65 as CASMlDsa>::verify_signature(
        document,
        signature.clone(),
        key_pair.verification_key.clone(),
    )
    .unwrap();
    println!("signature valid: {}", is_valid); // true

    let tampered = <CASMlDsa65 as CASMlDsa>::verify_signature(
        b"other".to_vec(),
        signature,
        key_pair.verification_key,
    )
    .unwrap();
    println!("tampered valid: {}", tampered); // false
}
```

Code that works with any parameter set takes a `CASMlDsa` type parameter:

```rust
use cas_lib::pqc::cas_ml_dsa::{CASMlDsa, CASMlDsa44, CASMlDsa65, CASMlDsa87};

fn sign_and_verify<M: CASMlDsa>(name: &str, message: &[u8]) {
    let key_pair = M::generate_signing_and_verification_key();
    let signature = M::sign_message(message.to_vec(), key_pair.signing_key).unwrap();
    let is_valid =
        M::verify_signature(message.to_vec(), signature.clone(), key_pair.verification_key).unwrap();
    println!("{name}: {} byte signature, valid: {is_valid}", signature.len());
}

fn main() {
    let message = b"post-quantum hello";
    sign_and_verify::<CASMlDsa44>("ML-DSA-44", message);
    sign_and_verify::<CASMlDsa65>("ML-DSA-65", message);
    sign_and_verify::<CASMlDsa87>("ML-DSA-87", message);
}
```

The free functions in `cas_lib::pqc::ml_dsa` (`generate_signing_and_verification_key`,
`sign_message`, `verify_signature`) are deprecated aliases for `CASMlDsa65`.

### SLH-DSA (FIPS 205)

SLH-DSA is a stateless hash-based signature scheme. It relies only on the
security of the underlying hash function, which makes it a conservative choice,
at the cost of much larger signatures than ML-DSA. All 12 FIPS 205 parameter
sets are unit structs implementing the `CASSlhDsa` trait, which has the same
shape as `CASMlDsa`. A set is a hash family (SHA-2 or SHAKE), a security
category, and a trade-off: `s` sets have small signatures and slow signing, `f`
sets sign quickly with larger signatures. Verification is fast in all of them.

| Structs | NIST category | Signing key | Verification key | Signature (`s` / `f`) |
|---|---|---|---|---|
| `CASSlhDsaSha2_128s`, `CASSlhDsaSha2_128f`, `CASSlhDsaShake128s`, `CASSlhDsaShake128f` | 1 | 64 bytes | 32 bytes | 7856 / 17088 bytes |
| `CASSlhDsaSha2_192s`, `CASSlhDsaSha2_192f`, `CASSlhDsaShake192s`, `CASSlhDsaShake192f` | 3 | 96 bytes | 48 bytes | 16224 / 35664 bytes |
| `CASSlhDsaSha2_256s`, `CASSlhDsaSha2_256f`, `CASSlhDsaShake256s`, `CASSlhDsaShake256f` | 5 | 128 bytes | 64 bytes | 29792 / 49856 bytes |

Keys use the FIPS 205 encodings, and signing is deterministic. Keys and
signatures are not interchangeable between parameter sets.

```rust
use cas_lib::pqc::cas_slh_dsa::{CASSlhDsa, CASSlhDsaSha2_128s};

fn main() {
    let key_pair = CASSlhDsaSha2_128s::generate_signing_and_verification_key();
    let message: Vec<u8> = std::fs::read("message.txt").unwrap();

    let signature = CASSlhDsaSha2_128s::sign_message(message.clone(), key_pair.signing_key).unwrap();
    println!("signature length: {}", signature.len()); // 7856

    let is_valid =
        CASSlhDsaSha2_128s::verify_signature(message, signature, key_pair.verification_key).unwrap();
    println!("signature valid: {}", is_valid); // true
}
```

The free functions in `cas_lib::pqc::slh_dsa` (`generate_signing_and_verification_key`,
`sign_message`, `verify_signature`) are deprecated aliases for `CASSlhDsaShake128f`.

### Context strings (ML-DSA and SLH-DSA)

FIPS 204 and FIPS 205 let a signature be bound to a context string of up to 255
bytes (`MAX_CONTEXT_LEN`). A signature made with `sign_message_with_context`
verifies only through `verify_signature_with_context` with the same context, so
a signature made for one purpose can't be passed off as another. An empty
context gives the same signatures as `sign_message` / `verify_signature`. A
context longer than 255 bytes returns `CasError::InvalidParameters`.

```rust
use cas_lib::error::CasError;
use cas_lib::pqc::cas_ml_dsa::{CASMlDsa, CASMlDsa87};
use cas_lib::pqc::cas_slh_dsa::{CASSlhDsa, CASSlhDsaShake256f};

fn main() {
    let firmware = b"firmware image".to_vec();
    let context = b"my-app/v1 firmware".to_vec();

    let ml_dsa = CASMlDsa87::generate_signing_and_verification_key();
    let signature = CASMlDsa87::sign_message_with_context(
        firmware.clone(),
        context.clone(),
        ml_dsa.signing_key.clone(),
    )
    .unwrap();

    // It verifies under its own context ...
    let vk = ml_dsa.verification_key;
    assert!(CASMlDsa87::verify_signature_with_context(
        firmware.clone(), signature.clone(), context.clone(), vk.clone()
    )
    .unwrap());
    // ... but not under another one, or none.
    assert!(!CASMlDsa87::verify_signature_with_context(
        firmware.clone(), signature.clone(), b"my-app/v1 config".to_vec(), vk.clone()
    )
    .unwrap());
    assert!(!CASMlDsa87::verify_signature(firmware.clone(), signature, vk).unwrap());

    // SLH-DSA takes the same arguments.
    let slh_dsa = CASSlhDsaShake256f::generate_signing_and_verification_key();
    let signature = CASSlhDsaShake256f::sign_message_with_context(
        firmware.clone(),
        context.clone(),
        slh_dsa.signing_key,
    )
    .unwrap();
    let is_valid = CASSlhDsaShake256f::verify_signature_with_context(
        firmware.clone(), signature, context, slh_dsa.verification_key
    )
    .unwrap();
    println!("slh-dsa valid: {}", is_valid); // true

    // Contexts are at most 255 bytes.
    let too_long = vec![0u8; CASMlDsa87::MAX_CONTEXT_LEN + 1];
    assert_eq!(
        CASMlDsa87::sign_message_with_context(firmware, too_long, ml_dsa.signing_key),
        Err(CasError::InvalidParameters)
    );
}
```


## Handling Secret Key Material

`cas-lib` zeroizes the intermediate secret buffers it allocates itself (for
example the HKDF output and Argon2 derived keys and its copies of X25519 and Ed25519
secret keys). Secrets it **returns** are plain `Vec<u8>` (or, for PEM private
keys, `String`) values that you own: generated and derived keys, private keys
and shared secrets. Zeroize them once you no longer need them. FFI binding
layers must zero these buffers before freeing them.

The post-quantum result structs (`MlKemKeyPair`, `MlKemEncapResult`,
`MlKemSharedSecret`, `SlhDsaKeyPair`, `MlDsaKeyPair`) and the ECDSA / ECDH
`EcKeyPair` implement `zeroize::Zeroize`, and their `Debug` output replaces each
secret field with `[REDACTED; N bytes]`, so logging one with `{:?}` does not
print the key. They
do not zeroize on drop, so that you can still move their fields out.

This example uses the [`zeroize`](https://crates.io/crates/zeroize) crate
directly; add it with `cargo add zeroize`.

```rust
use cas_lib::pqc::cas_ml_kem::{CASMlKem, CASMlKem1024};
use cas_lib::symmetric::{aes::CASAES256, cas_symmetric_encryption::CASAES256Encryption};
use zeroize::{Zeroize, Zeroizing};

fn main() {
    // Wrap a returned key in `Zeroizing` so it is wiped when it goes out of scope.
    let key = Zeroizing::new(<CASAES256 as CASAES256Encryption>::generate_key());
    let nonce = <CASAES256 as CASAES256Encryption>::generate_nonce();
    let ciphertext = <CASAES256 as CASAES256Encryption>::encrypt_plaintext(
        key.to_vec(), // takes ownership of the key bytes, so pass a copy and keep `key` wrapped
        nonce,
        b"hello".to_vec(),
    )
    .unwrap();
    println!("encrypted {} bytes", ciphertext.len());

    // Secret fields are redacted when a result struct is logged.
    let mut recipient = CASMlKem1024::generate_key_pair();
    println!("{:?}", recipient); // MlKemKeyPair { secret_key: [REDACTED; 3168 bytes], public_key: [...] }

    let mut encap = CASMlKem1024::encapsulate(recipient.public_key.clone()).unwrap();
    let mut shared_secret =
        CASMlKem1024::decapsulate(recipient.secret_key.clone(), encap.ciphertext.clone()).unwrap();
    assert_eq!(shared_secret, encap.shared_secret);

    // Wipe the secrets explicitly once they are no longer needed.
    shared_secret.zeroize();
    encap.zeroize();
    recipient.zeroize();
    assert!(recipient.secret_key.is_empty());
}
```


## Error Handling

Every fallible operation returns `CasResult<T>` (an alias for
`Result<T, CasError>`) rather than panicking. The examples above call
`.unwrap()` for brevity; in real code, match on the error or propagate it with
`?`. `CasError` implements `std::error::Error` and `Display`, and
`error_code()` returns the stable numeric code that the FFI bindings expose.

```rust
use cas_lib::error::{CasError, CasResult};
use cas_lib::symmetric::{aes::CASAES256, cas_symmetric_encryption::CASAES256Encryption};

fn decrypt_file(key: Vec<u8>, nonce: Vec<u8>, path: &str) -> CasResult<Vec<u8>> {
    let ciphertext = std::fs::read(path).map_err(|_| CasError::InvalidInput)?;
    <CASAES256 as CASAES256Encryption>::decrypt_ciphertext(key, nonce, ciphertext)
}

fn main() {
    let key = <CASAES256 as CASAES256Encryption>::generate_key();
    let nonce = <CASAES256 as CASAES256Encryption>::generate_nonce();
    let ciphertext =
        <CASAES256 as CASAES256Encryption>::encrypt_plaintext(key, nonce.clone(), b"hi".to_vec())
            .unwrap();
    std::fs::write("encrypted.bin", &ciphertext).unwrap();

    // Decrypting with the wrong key fails authentication instead of panicking.
    let wrong_key = <CASAES256 as CASAES256Encryption>::generate_key();
    match decrypt_file(wrong_key, nonce, "encrypted.bin") {
        Ok(_) => println!("unexpected success"),
        Err(CasError::DecryptionFailed) => println!("tag mismatch, as expected"),
        Err(e) => println!("other error {} (code {})", e, e.error_code()),
    }

    // Wrong-length inputs are rejected up front.
    let err = <CASAES256 as CASAES256Encryption>::encrypt_plaintext(vec![0; 5], vec![0; 12], vec![])
        .unwrap_err();
    assert_eq!(err, CasError::InvalidKey);
    println!("{} (code {})", err, err.error_code()); // invalid key: ... (code 1)
}
```
