# Merkle Mountain Range for TypeScript

[![CI](https://github.com/Vanaheimr/MerkleMountainRange.TS/actions/workflows/ci.yml/badge.svg)](https://github.com/Vanaheimr/MerkleMountainRange.TS/actions/workflows/ci.yml)
[![Nightly](https://github.com/Vanaheimr/MerkleMountainRange.TS/actions/workflows/nightly.yml/badge.svg)](https://github.com/Vanaheimr/MerkleMountainRange.TS/actions/workflows/nightly.yml)
[![Conformance CI](https://img.shields.io/github/actions/workflow/status/Vanaheimr/MMRConformanceTests/ci.yml?branch=master&label=Conformance%20CI)](https://github.com/Vanaheimr/MMRConformanceTests/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/%40vanaheimr%2Fmmr.svg)](https://www.npmjs.com/package/@vanaheimr/mmr)

Append-only Merkle Mountain Range (MMR) library for tamper-evident append-only log files with ECDSA/EdDSA/Post-Quantum signatures, RFC 3161 trusted timestamping, and RFC 4998 long-term validation.
Implemented in pure-TypeScript [`@noble/*`](https://paulmillr.com/noble/) cryptography (`@noble/hashes`, `@noble/curves`, `@noble/post-quantum`) — running across Node.js 24.11+, Deno, Bun, and modern browsers.

## Features

- **MMR Core**: 1-based canonical post-order positions (`MmrPosition`), SHA-256 4-tag domain separation (`0x00` Leaf, `0x01` Internal, `0x02` Bag, `0x03` Root), `InMemoryMmrStore`, `FileMmrStore` (`VHRMMR01`) with crash-truncation of incomplete peak rollups, inclusion proofs (current & historical), and consistency proofs (`VHRPRF01`).
- **SecureLog & RotatingSecureLog**: `VHRLOG01` preamble with extensible `FrameFormat` registry, legacy preamble-less log compatibility, read-only inspection (`openReadOnly`), 3-file (+ `producers.idx`) power-loss recovery, cross-process writer locking (`DirectoryWriterLock` / `.vmmr.lock`), atomic bounded FIFO `ReplayProtectionStore`, and segmented `RotatingSecureLog` (`VHRSEG01` genesis anchors with gap detection).
- **AsyncSecureLog**: Bounded queue with batch flushing, backpressure, and contiguous watermark-based `flush()` barriers.
- **Snapshot Signing & Verification (22 Algorithms)**: Canonical `VHRSNAP2` (and `VHRSNAP1` reader) + `VHRSGN01` envelope, classical ECDSA (P-256/384/521), Ed25519, Ed448, FIPS 204 ML-DSA-44/65/87, FIPS 205 SLH-DSA-SHA2-128s/f/192s/f/256s/f, **8 Hybrid Classical+PQC (`VHRHYB01`)** algorithms, signer certificate lifetime/key-binding/chain validation, and RFC 3161 trusted timestamping.
- **RFC 4998 ERS**: `EvidenceRecord` with DER IMPLICIT tagging, §5.1 time-stamp renewal, §5.2 hash-tree renewal, monotonicity and renewal-before-expiry checks.
- **CLI (`vmmr`)**: `selftest`, `info`, `append`, `prove`, `verify-proof`, `verify` (read-only by default, `--recover`), `verify-chain`, `check-vectors`, `sign`, `verify-snapshot`, `keygen`, `ers` with `--json`, `--quiet`, `--verbose` flags.


## Conformance & Interoperability

Cross-implementation binary wire-format compatibility, frozen golden test vectors, official NIST ACVP FIPS 204 & 205 KATs, 22-algorithm cryptographic cross-verification, RFC 3161 / RFC 4998 ERS interop, OpenSSL CLI checks, differential fuzzing, and comparative benchmarks are verified continuously in: **[Vanaheimr/MMRConformanceTests](https://github.com/Vanaheimr/MMRConformanceTests)**

Sibling implementations & tools tested for byte-for-byte interoperability:
- **C# / .NET 11**: [Vanaheimr/MerkleMountainRange.NET](https://github.com/Vanaheimr/MerkleMountainRange.NET)
- **Rust**: [Vanaheimr/MerkleMountainRange.RS](https://github.com/Vanaheimr/MerkleMountainRange.RS)
- **Browser Validator WebApp**: [Vanaheimr/MMRValidator](https://github.com/Vanaheimr/MMRValidator) ([Live Demo](https://vanaheimr.github.io/MMRValidator/))


## Installation

```bash
npm install @vanaheimr/mmr
```

## Build, Lint & Test

```bash
npm run typecheck
npm run lint
npm run build
npm test
npm run test:browser
npm run test:coverage
npm run selftest
npm run verify
```

## Entrypoints

- **`@vanaheimr/mmr`** (`"browser"` / `"default"` or `@vanaheimr/mmr/browser`): 100% browser-safe core (`MmrPosition`, `Sha256MmrHasher`, `InMemoryMmrStore`, `MerkleMountainRange`, `FrameFormat`, `SnapshotRecord`, `SignedSnapshot`, `NobleLocalSigner`/`Verifier`, `HybridLocalSigner`/`Verifier`, `x509`, `Rfc3161TimestampClient`, `SnapshotSigner`/`Verifier`, `EvidenceRecord`) with zero `node:*` imports or `Buffer` usage (verified via `tsconfig.browser.json` and headless Chromium E2E).
- **`@vanaheimr/mmr/asn1`**: Browser-safe minimal ASN.1 DER reader/writer primitives.
- **`@vanaheimr/mmr`** (`"node"` or `@vanaheimr/mmr/node`): Full Node.js API adding `FileMmrStore`, `DirectoryWriterLock`, `SecureLog`, `RotatingSecureLog`, `AsyncSecureLog`, `ReplayProtectionStore`, and filesystem PEM/snapshot/ERS helpers.
- **`vmmr`** CLI (`bin`): `selftest`, `info`, `append`, `prove`, `verify-proof`, `verify`, `verify-chain`, `check-vectors`, `sign`, `verify-snapshot`, `keygen`, `ers`.

