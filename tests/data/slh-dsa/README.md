# SLH-DSA test vectors (FIPS 205)

NIST ACVP vectors for all 12 SLH-DSA parameter sets, from
[usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server) at commit
`975de31eb83d87039ec88934fdc47d8c312b892d`. Project Wycheproof has no SLH-DSA
vectors. They are consumed by `slh_dsa_kat` in [`tests/pqc.rs`](../../pqc.rs).

## `keyGen-internalProjection.json`

`gen-val/json-files/SLH-DSA-keyGen-FIPS205/internalProjection.json`, unchanged
(SHA-256 `d7c53a1b6450087047b57aae83a5a51a0ac89ecdb23ebe071e83fbb69ae9d920`).
Ten key pairs per parameter set, each built from `skSeed`, `skPrf` and
`pkSeed`. Key generation draws those three seeds from the OS RNG and calls
`slh_keygen_internal`, which must reproduce `sk` and `pk` byte for byte.

## `sigGen-deterministic-pure.json`

An extract of `gen-val/json-files/SLH-DSA-sigGen-FIPS205/internalProjection.json`
(38 MB, SHA-256 `62b42e7c27fda5de8a94aba2943ae413b59b6ea08141f3bc035b1eceae235dba`),
which is too big to commit. It keeps the groups the public API implements
(`deterministic: true`, `signatureInterface: "external"`, `preHash: "pure"`)
and, per parameter set, three cases: the shortest-message case with an empty
context and the two shortest with a context. Each case keeps `sk`, `pk`,
`message` and `context`, and replaces the expected `signature` (up to 49,856
bytes) with its length and SHA-256, so signing is still checked byte for byte.

To regenerate it from the upstream file:

```python
import hashlib, json, sys

src, dst = sys.argv[1], sys.argv[2]
data = json.load(open(src))
out = []
for g in data["testGroups"]:
    if not (g["deterministic"] and g["signatureInterface"] == "external" and g["preHash"] == "pure"):
        continue
    tests = sorted(g["tests"], key=lambda t: (len(t["message"]), t["tcId"]))
    empty = [t for t in tests if t["context"] == ""][:1]
    with_ctx = [t for t in tests if t["context"] != ""][:3 - len(empty)]
    for t in sorted(empty + with_ctx, key=lambda t: t["tcId"]):
        out.append({
            "tgId": g["tgId"], "tcId": t["tcId"], "parameterSet": g["parameterSet"],
            "sk": t["sk"], "pk": t["pk"], "message": t["message"], "context": t["context"],
            "signatureLen": len(t["signature"]) // 2,
            "signatureSha256": hashlib.sha256(bytes.fromhex(t["signature"])).hexdigest(),
        })
json.dump({"source": "usnistgov/ACVP-Server@975de31eb83d87039ec88934fdc47d8c312b892d gen-val/json-files/SLH-DSA-sigGen-FIPS205/internalProjection.json",
           "selection": "deterministic, signatureInterface external, preHash pure; per parameter set the shortest-message case with an empty context and the shortest with a context (3 cases)",
           "tests": out}, open(dst, "w", newline="\n"), indent=1)
```
