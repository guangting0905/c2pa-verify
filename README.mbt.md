# c2pa-verify

Pure MoonBit, **read-only** C2PA (Content Credentials) verifier for JPEG, PNG and WebP.

> Status: **v0.1.0, verify-only subset — not C2PA certified and not a complete implementation of C2PA 2.5.**
> The API and report codes may change before 1.0. Verified on `wasm-gc`, `wasm` and `js`;
> the `native` target is not verified yet because the development machine had no C compiler.

`c2pa-verify` locates a C2PA manifest store inside an image container, parses its JUMBF/CBOR/COSE structure, verifies the claim signature and X.509 chain against caller-supplied trust anchors, checks claim assertion hashes and the `c2pa.hash.data` hard binding, and returns a structured `VerifyReport` (plus JSON).

It does **not** create, sign or edit manifests.

- **Package Registry**: [guangting0905/c2pa-verify on mooncakes.io](https://mooncakes.io/docs/guangting0905/c2pa-verify) (published as `0.1.0`)

## Installation

Requires the MoonBit toolchain with `moonc >= 1.0.0-rc3` (developed and verified with
`moon 0.1.20261218` / `moonc v1.0.0-rc3`, `moonbitlang/x 0.5.10`,
`moonbitstack/mooncred 0.10.0`, `moonbitstack/mooncrypt 0.7.0`).

Add the library to an existing MoonBit module:

```sh
moon add guangting0905/c2pa-verify
```

Or build the CLI from source:

```sh
git clone https://github.com/guangting0905/c2pa-verify
cd c2pa-verify
moon build cmd/main --target wasm-gc
```

## What is implemented

| Layer | Supported | Notes |
|---|---|---|
| Container | JPEG APP11, PNG `caBX`, WebP RIFF `C2PA` chunk | 8-byte APP11 JUMBF header is stripped and fragments concatenated |
| JUMBF | `jumb` superboxes, `jumd` description boxes, `cbor` content boxes | strict bounds checks; real-world JUMBF with unknown padding boxes is not supported yet |
| Claim | CBOR claim map, `claim_generator`, `claim_generator_info`, `assertions[]`, `alg` | `alg` defaults to `sha256` |
| Signature | COSE_Sign1 (tag 18), detached or embedded claim payload | ES256 / ES384 / ES512 on P-256 / P-384 / P-521 with SHA-256/384/512 |
| Certificates | `x5chain` (single bstr or array), leaf CN, validity window, issuer signatures | trust anchors are PEM/DER certificates supplied by the caller |
| Assertions | claim assertion hashes over assertion superbox payloads; `c2pa.actions`; `c2pa.hash.data` | SHA-256 / SHA-384 / SHA-512; multiple exclusions and overlapping exclusions |
| Report | `Valid` / `Untrusted` / `Invalid`, issue codes, JSON | `signature_valid` and `trusted` are reported separately |

## Explicitly not supported

- signing, claim generation, manifest embedding or editing;
- soft bindings / watermarks / remote manifests;
- media other than JPEG, PNG and WebP (no audio, video, PDF, AVIF/HEIC);
- the official C2PA Trust List, revocation (OCSP/CRL), RFC 3161 timestamps;
- PS256/PS384/PS512, RS256, EdDSA or other algorithms not listed above;
- `c2pa.hash.boxes`, `c2pa.hash.collection.data`, `c2pa.hash.segment`, `c2pa.hash.bmff.*`;
- JUMBF extended-size boxes larger than 4 GiB and non-standard gaps/padding between boxes;
- C2PA conformance certification of any kind.

Unsupported algorithms and malformed inputs fail closed with an issue code; they are never silently accepted.

## Trust semantics

- **Valid**: signature, assertion hashes and hard binding pass, and the certificate chain validates to a supplied trust anchor (including validity time when `now != 0`).
- **Untrusted**: all cryptographic/content checks pass, but no trust anchor matched (or no anchor was supplied; issue `trust.not_evaluated`).
- **Invalid**: any structural, signature, assertion-hash or hard-binding check failed, or the input has no manifest.

`signature_valid` only means the cryptographic checks passed; it never means the content is true. `now = 0` skips certificate time validation (useful for deterministic offline tests); callers verifying live assets should pass the current Unix timestamp.

## Library usage

```moonbit nocheck
// data: full asset bytes; anchor_der: an Array[Bytes] of DER certificates
let options = @lib.VerifyOptions::new(trust_anchors=[anchor_der], now=1767312000L)
let report = @lib.verify(data, options)
println(report.to_json())
```

## Runnable examples

A minimal library-usage example lives in `examples/minimal/`: it reads one image and one
DER trust anchor, calls `@lib.verify`, prints the verdict, signer and the JSON report.

```sh
moon run examples/minimal -- testdata/valid.png testdata/anchor.der
```

Expected output (the fixtures and anchor are in `testdata/`, signed by a throwaway P-256 CA):

```text
verdict: valid
signer: c2pa-verify Test Signer
{"verdict":"valid","container":"png","has_manifest":true,"signature_valid":true,"hard_binding_valid":true,"trusted":true,"signer":"c2pa-verify Test Signer","claim_generator":"c2pa-verify-test/0.1","actions":["c2pa.created","c2pa.edited"],"assertions":["c2pa.actions","c2pa.hash.data"],"issues":[]}
```

The CLI is the second runnable example; it accepts JPEG, PNG and WebP and prints a human
or JSON report.

## CLI

```sh
moon run cmd/main -- report testdata/valid.png --trust testdata/anchor.pem --now 1767312000
moon run cmd/main -- verify testdata/valid.png --trust testdata/anchor.pem --json
```

The first command prints:

```text
verdict: valid
container: png
has_manifest: true
signature_valid: true
hard_binding_valid: true
trusted: true
signer: c2pa-verify Test Signer
claim_generator: c2pa-verify-test/0.1
actions: c2pa.created, c2pa.edited
```

Exit codes: `0` valid, `1` untrusted (or `verify` with any non-valid verdict), `2` invalid, `3` usage / I/O error.

`testdata/anchor.pem` and all files in `testdata/` are synthetic test data signed by a throwaway key. Never trust that root for real assets.

## Verification

```sh
moon check --deny-warn
moon test --target wasm-gc
moon test --target wasm
moon test --target js
moon test --target wasm-gc --release
moon fmt   # then check: git diff --exit-code
```

CI runs check, format diff, wasm-gc/wasm/js tests and builds the CLI. The `native` target is
not part of CI yet; it needs a system C compiler and remains unverified.

## Test fixtures

Fixtures in `testdata/` and `fixtures_wbtest.mbt` are generated by `scripts/gen_fixtures.py` using a fresh P-256 root and leaf certificate. The script requires Python 3 with `cryptography`, `cbor2` and `Pillow`:

```sh
python scripts/gen_fixtures.py
```

Private keys are generated in memory and never written to disk.

## Layout

- `container.mbt` — JPEG/PNG/WebP manifest store location
- `jumbf.mbt` — JUMBF box tree parser
- `cose.mbt` — COSE_Sign1, ECDSA verification, X.509 chain checks
- `hash.mbt` — hashing with exclusion ranges
- `cbor_util.mbt`, `util.mbt` — CBOR/byte helpers
- `types.mbt` — public report/options types and JSON serialization
- `verify.mbt` — verification pipeline
- `cmd/main/` — CLI (uses `moonbitlang/x/fs`)
- `examples/minimal/` — minimal library-usage example
- `testdata/` — synthetic fixtures and anchor certificate
- `scripts/gen_fixtures.py` — regenerates `testdata/` and the embedded test fixtures
- `docs/` — project application and due-diligence notes

## References and attribution

Implemented from the public C2PA Technical Specification 2.5 (2026-10) and ISO/IEC 19566-5 concepts. No code is copied from reference projects.

Manual interoperability check (2026-12-24): assets signed by `c2patool` 0.29.1 (`alg: es256`, PNG / JPEG / WebP) verified as `valid`, with `signature_valid`, `hard_binding_valid` and `trusted` all true, against the public `es256.pub` test certificate from `contentauth/c2pa-rs` (test data, not committed). See `NOTICE` for third-party licenses.

## Author

`guangting0905`

## License

Apache-2.0. See `LICENSE` and `NOTICE`.
