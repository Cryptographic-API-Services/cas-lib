# PBKDF2-HMAC-SHA2 cross-check vectors

`hashlib-cross-check.json` holds 12 vectors for `CASPbkdf2Sha256`,
`CASPbkdf2Sha384` and `CASPbkdf2Sha512`, consumed by `pbkdf2_sha2` in
[`tests/password_hashers.rs`](../../password_hashers.rs).

They were computed with an independent implementation, Python 3.13.4's
`hashlib.pbkdf2_hmac` (OpenSSL 3.0.16), for each PRF over four inputs: an ASCII
password with a 16-byte salt, an empty password, a UTF-8 password with a 32-byte
salt at 1,000,000 iterations, and a 100-byte key (longer than one PRF block).
Iteration counts are 600,000 or more because the API refuses fewer.

Published PBKDF2 vectors (RFC 6070, RFC 7914, Wycheproof's `pbkdf2_hmacsha*`
files) use iteration counts below that floor, so they can't run through the API.

To regenerate, for `prf` in `sha256`, `sha384`, `sha512`:

```python
hashlib.pbkdf2_hmac(prf, password, salt, iterations, key_length)
```
