# yescrypt reference hashes

`TESTS-OK-plaintext.txt` holds the 18 `Plaintext: '$y$…'` hashes of
[`TESTS-OK`](https://github.com/openwall/yescrypt/blob/caa931d1217c490cd0d59284ad4a5d6ea68209f1/TESTS-OK)
in the yescrypt reference implementation (openwall/yescrypt at
`caa931d1217c490cd0d59284ad4a5d6ea68209f1`), one per line. All are hashes of the
password `pleaseletmein`, made by the reference `crypt` interface over a range of
N, r, p and both the `j` (YESCRYPT_RW) and `/` (YESCRYPT_WORM) flavors. They are
consumed by `yescrypt::verifies_reference_hashes` in
[`tests/password_hashers.rs`](../../password_hashers.rs).

The `Encrypted:` lines (hash encryption with a secret key) and the ROM-based
hashes in the same file are not used: the API supports neither.
