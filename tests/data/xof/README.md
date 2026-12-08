# Extendable-output function test vectors

Consumed by [`tests/xof.rs`](../../xof.rs). Upstream files were downloaded on
2026-12-07; the SHA-256 of each is given so the extracts can be checked.

| File | Function | Source |
|---|---|---|
| `SHAKE{128,256}{ShortMsg,LongMsg,VariableOut}.rsp` | SHAKE128, SHAKE256 | NIST CAVP [`shakebytetestvectors.zip`](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/shakebytetestvectors.zip) (`debfebc3157b3ceea002b84ca38476420389a3bf7e97dc5f53ea4689a16de4c7`), unchanged. The Monte Carlo files are not used. |
| `cshake128-acvp.json`, `cshake256-acvp.json` | cSHAKE128, cSHAKE256 | Extract of NIST ACVP `cSHAKE-128-1.0` (`a5fc118d…`) and `cSHAKE-256-1.0` (`a9c56eb3…`) |
| `ascon-xof128-acvp.json`, `ascon-cxof128-acvp.json` | Ascon-XOF128, Ascon-CXOF128 | Extract of NIST ACVP `Ascon-XOF128-SP800-232` (`66efeb34…`) and `Ascon-CXOF128-SP800-232` (`a387c6d9…`) |
| `LWC_XOF_KAT_128_512-first-65.txt` | Ascon-XOF128 | Cases 1–65 (messages of 0–64 bytes) of `crypto_hash/asconxof128/LWC_XOF_KAT_128_512.txt` (`d7f5a23f…`) |
| `LWC_CXOF_KAT_128_512-subset.txt` | Ascon-CXOF128 | The 81 cases of `crypto_cxof/asconcxof128/LWC_CXOF_KAT_128_512.txt` (`abcbb0cc…`) whose message and customization lengths are both in {0, 1, 7, 8, 9, 15, 16, 17, 32} bytes |
| `rfc9861.json` | TurboSHAKE128/256, KT128, KT256 | [RFC 9861](https://www.rfc-editor.org/rfc/rfc9861.txt) section 5 (`ce6d2bc4…`) |

ACVP files are `gen-val/json-files/<name>/internalProjection.json` from
[usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server) at
`975de31eb83d87039ec88934fdc47d8c312b892d`; the extracts keep the AFT cases
whose message (and Ascon customization) is whole bytes, since the API takes
bytes. Their outputs are bit lengths (`outLen`): the tests request
`ceil(outLen / 8)` bytes and compare the whole bytes, which is exact because an
XOF output is a prefix of any longer one. The Ascon reference KATs are from
[ascon/ascon-c](https://github.com/ascon/ascon-c) at
`446347f21b209f3921c65ece70027c366cbe1693`, copied block for block.

`rfc9861.json` holds every KT128 and KT256 vector and every TurboSHAKE vector
with the default domain-separation byte (0x1F); the 12 vectors with other
bytes are left out because the API uses the default. `ptn(n)` messages are
stored as their length and rebuilt in the test (the bytes 00 to FA, repeated).
Vectors that give only the last bytes of a long output have `lastBytes`.

The extracts were made with a short Python script: for the ACVP files, keep
`testType == "AFT"` cases with `len % 8 == 0` (and `csLen % 8 == 0`), copying
`tcId`, `len`, `msg`, `functionName`, `customization`, `cs`, `csLen`, `outLen`,
`md`, and the group's `hexCustomization`; for the RFC, parse each
`Function(M=…, D=…|C=…, length)` header and the hex block after it.
