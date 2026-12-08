# X-Wing test vectors

`draft-06-test-vectors.json` holds the three test vectors of
[draft-connolly-cfrg-xwing-kem-06](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-06.txt),
Appendix C, consumed by `x_wing::draft_vectors` in [`tests/pqc.rs`](../../pqc.rs).

The file is a copy of `tests/test-vectors.json` from the `x-wing` 0.1.1 crate
(RustCrypto/KEMs). Each vector's `seed`, `sk`, `pk`, `eseed`, `ct` and `ss` were
checked field by field against the draft's Appendix C text (SHA-256 of the draft
`318cae42b369fbe544d9dc1527bce5b00769ee1593db40b8d3abf72ea4537530`) before it
was committed. SHA-256 of this file:
`a8726596f4c7629590f727b1bbeb483f6932292fbf5fd85c9cbb803190014f00`.

`sk` is the 32-byte decapsulation seed (equal to `seed`); `eseed` is the 64
bytes of encapsulation randomness, which the test feeds to the crate's
deterministic (`hazmat`) encapsulation, since the public API draws it from the
OS RNG.
