# KDF test vectors

`ansx963_2001.rsp` is NIST CAVP's ANS X9.63-2001 KDF file from the SP 800-135
component test vectors,
[`ansx963_2001.zip`](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/components/800-135testvectors/ansx963_2001.zip)
(downloaded 2026-12-07; zip SHA-256
`6aa7c067660f388fd2418c010bf592ed856a50761e4acf384bc7e0db3f20d161`), copied
unchanged. [`tests/kdf.rs`](../../kdf.rs) runs its `[SHA-256]` and `[SHA-512]`
sections (with and without SharedInfo, 20 cases each) through
`CASX963KdfSha256` and `CASX963KdfSha512`; the SHA-1, SHA-224 and SHA-384
sections are skipped.

HKDF's known-answer tests are Wycheproof's `hkdf_sha*` files, downloaded at
test time (see [`../wycheproof/README.md`](../wycheproof/README.md)).
