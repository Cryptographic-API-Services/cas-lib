# AEAD test vectors (OCB3, XAES-256-GCM)

Consumed by [`tests/aead_modes.rs`](../../aead_modes.rs) through `open`, with the
sealed blob built as `nonce || ciphertext || tag`. Wycheproof has no vectors for
these two modes; XChaCha20-Poly1305, AES-SIV, AES-CCM and AES-EAX are tested
against Wycheproof in `tests/wycheproof.rs`.

- `ocb3-rfc7253.json`: the 16 `(N, A, P, C)` tuples of
  [RFC 7253](https://www.rfc-editor.org/rfc/rfc7253.txt) Appendix A (AES-128,
  96-bit nonce, 128-bit tag; `C` is `ciphertext || tag`), transcribed from the
  RFC text (SHA-256 `c32892a848c40853a13f2ac087c7a847707a1d9d5d22678c84125954f7e72545`).
- `xaes-256-gcm-c2sp.json`: the two test vectors of
  [C2SP XAES-256-GCM](https://github.com/C2SP/C2SP/blob/036496465e60816d209d67dbf550e5f3d7c79d81/XAES-256-GCM.md)
  (`Ciphertext` is `ciphertext || tag`). The spec's quoted ASCII values are
  stored hex-encoded. SHA-256 of the spec file:
  `bcce71811d53d1d19f0298dc52746fd4f92f42bc4aec55abad5d2bd1ab9b2810`.
