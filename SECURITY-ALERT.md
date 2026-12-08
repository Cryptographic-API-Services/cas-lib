<!--
AGENT MAINTENANCE NOTES (not rendered on GitHub)

This file is kept identical across cas-lib, cas-core-lib, cas-typescript-sdk and
cas-dotnet-sdk, except for the section headed "This repository". When you update
it in one repo, make the same change in the other three.

How to update:
1. Re-check every claim against its primary source (links under "Sources").
   Prefer nsa.gov, nist.gov, rustfoundation.org, blog.rust-lang.org,
   github.blog, docs.npmjs.com, learn.microsoft.com and devblogs.microsoft.com
   over news coverage. Never state a date or fact from memory.
2. Re-check "This repository" against the code: the algorithms in src/, the
   publish workflow in .github/workflows/, and the dependency versions in
   Cargo.toml / package.json / the .csproj.
3. Update "Last reviewed", then add one line to "Change log" saying what changed.
   Do not delete earlier change-log lines.
4. Do not predict a date for Q-Day. Report only what sources state.
5. Keep it short. Link out for detail instead of copying it in.

Watch for:
- New NSA/CISA/NIST guidance or CNSA 2.0 deadline changes.
- GitHub Actions issuing post-quantum-signed OIDC tokens, and crates.io, npm
  or NuGet accepting them.
- npm or NuGet publishing post-quantum plans for registry auth or Trusted Publishing.
- RustCrypto ml-kem, ml-dsa or slh-dsa reaching 1.0 or completing an audit.
- RustSec advisories against any cryptographic dependency.
- Algorithms added to or removed from cas-lib.
-->

# Security Alert: Post-Quantum Cryptography Migration

| | |
|---|---|
| **Status** | Active |
| **Issued** | 2026-12-06 |
| **Last reviewed** | 2026-12-06 |
| **Applies to** | cas-lib, cas-core-lib, cas-typescript-sdk, cas-dotnet-sdk |

## Summary

On December 2, 2026 the NSA told owners, operators and vendors of National Security Systems to immediately accelerate the move to post-quantum cryptography (PQC). The same day, major technology companies issued a joint statement backing the guidance. Cryptographic API Services already ships the NIST PQC standards. **If you use RSA, X25519, Ed25519 or HPKE from these libraries to protect long-lived data or identities, plan your move to the PQC algorithms below now.**

## What happened

- **NSA (Dec 2, 2026):** a press release and the advisory *Immediate Actions to Push Toward Post-Quantum*. Priorities include inventorying cryptography, moving to TLS 1.3 with post-quantum or hybrid key exchange, and reissuing certificates. The advisory flags elliptic curves other than P-384/P-521, and EdDSA, during inventory.
- **NSA, CISA and ONCD:** frontier AI companies disclosed discoveries affecting some cryptography in use today. The agencies said these are not an immediate, widespread threat.
- **Industry:** Amazon, Anthropic, Apple, Cloudflare, Google, Meta, Microsoft, OpenAI and Oracle backed the guidance in a joint statement. It sets no deadline. Anthropic and OpenAI said the weaknesses they found do not affect NIST's post-quantum standards.

## Algorithm status in Cryptographic API Services

**Post-quantum (use for new designs):**

| Purpose | Algorithm | Standard |
|---|---|---|
| Key encapsulation | ML-KEM-1024 | FIPS 203 |
| Signatures | ML-DSA-65 | FIPS 204 |
| Signatures (hash-based, conservative) | SLH-DSA-SHAKE-128f | FIPS 205 |

**Symmetric (quantum-resistant at 256-bit keys):** AES-256-GCM, AES-256-GCM-SIV, ChaCha20-Poly1305. Prefer AES-256 over AES-128 for data that must stay confidential for many years.

**Quantum-vulnerable (plan to migrate):** RSA, X25519 key exchange, Ed25519 signatures, and HPKE (its KEM is X25519-HKDF-SHA256). Data encrypted today with these can be recorded now and decrypted later ("harvest now, decrypt later").

> **Caveat:** the RustCrypto `ml-kem`, `ml-dsa` and `slh-dsa` crates underneath cas-lib are pre-1.0 and have not been independently audited. Weigh that against your threat model.

## Supply chain

Every package release uses **Trusted Publishing**: the release job exchanges a short-lived GitHub Actions OIDC token for a one-time registry credential, so no long-lived registry token is stored. Only the publish job can request an OIDC token, and it runs in a `release` environment that requires reviewer approval.

Registry PQC status as of the last review:

- **crates.io:** downloads already support post-quantum key exchange. GitHub's OIDC tokens are not yet post-quantum signed, and the crates.io team is making changes to accept them once GitHub does (Rust Foundation, Dec 4, 2026).
- **npm and NuGet:** no public post-quantum plan for Trusted Publishing found yet. Under review.

## This repository

`cas-lib` holds the cryptographic implementations every other CAS package uses. The PQC functions are in [`src/pqc/`](src/pqc/) and wrap the RustCrypto `ml-kem`, `ml-dsa` and `slh-dsa` crates. cas-lib provides every FIPS 203, 204 and 205 parameter set: ML-KEM-512/768/1024 (`CASMlKem`), ML-DSA-44/65/87 (`CASMlDsa`) and the 12 SLH-DSA sets (`CASSlhDsa`), with FIPS 204/205 context strings, plus the X-Wing hybrid KEM (X25519 + ML-KEM-768, `CASXWing`), which stays secure if either half holds. The SDKs expose them as they adopt each cas-lib release. Examples: [docs/EXAMPLES.md](docs/EXAMPLES.md), section "Post-Quantum (ML-KEM, ML-DSA, SLH-DSA)".

- **Published to:** [crates.io](https://crates.io/crates/cas-lib) via Trusted Publishing from [`.github/workflows/publish-main.yml`](.github/workflows/publish-main.yml). The crates.io trusted publisher is bound to that file name, so don't rename it.
- **Dependency checks:** [`.github/workflows/audit.yml`](.github/workflows/audit.yml) checks dependencies against RustSec advisories, as the Rust Foundation recommends.

## Sources

- NSA: [NSA Advises Immediate Transition to Post-Quantum Cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) (2026-12-02)
- NSA: [Immediate Actions to Push Toward Post-Quantum](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)
- NSA: [Post-Quantum Cryptography Resource Hub](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/)
- [Joint statement on transition to post-quantum cryptography](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography) (2026-12-02)
- [Joint statement from Anthropic and OpenAI on recent advances in cryptography](https://www.anthropic.com/news/joint-statement-cryptography)
- The Record: [Feds: AI firms disclosed 'recent discoveries' on cryptography](https://therecord.media/cisa-oncd-nsa-cryptography-warnings-quantum-resistance-guidance)
- CSO Online: [NSA urges immediate post-quantum shift](https://www.csoonline.com/article/4256210/nsa-urges-immediate-post-quantum-shift-after-ai-labs-report-cryptography-breakthroughs.html)
- Rust Foundation: [Rust, Post-Quantum Cryptography, and You](https://rustfoundation.org/media/rust-post-quantum-cryptography-and-you/) (2026-12-04)
- NIST: [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)
- Trusted Publishing: [crates.io](https://crates.io/docs/trusted-publishing), [npm](https://docs.npmjs.com/trusted-publishers), [NuGet](https://learn.microsoft.com/nuget/nuget-org/trusted-publishing)

## Change log

- 2026-12-06: Initial alert after the NSA advisory and industry joint statement.
