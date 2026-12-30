# Changelog

All notable changes to `@vanaheimr/mmr` are documented in this file.

## [0.2.0] - 2026-12-30

### Added
- **Hybrid Classical + Post-Quantum Signatures (`VHRHYB01`)**: Full support for all 8 composite hybrid algorithms (22 algorithms total) combining classical ECDSA/EdDSA with FIPS 204 ML-DSA and FIPS 205 SLH-DSA using dual-signature verification and domain-separated `VHRHYB01` pre-images:
  - `HybridEd25519MlDsa44`, `HybridEcdsaP256MlDsa44`
  - `HybridEd25519MlDsa65`, `HybridEcdsaP384MlDsa65`
  - `HybridEd448MlDsa87`, `HybridEcdsaP521MlDsa87`
  - `HybridEd25519SlhDsaSha2_128f`, `HybridEcdsaP256SlhDsaSha2_128f`
- **Portable Proofs & Expanded `vmmr` CLI**:
  - `vmmr prove` & `vmmr verify-proof` exchanging canonical `VHRPRF01` JSON inclusion and consistency proofs across `.NET`, TypeScript, Rust, and browser verifiers.
  - `vmmr append`, `vmmr verify-chain`, and `vmmr check-vectors` (validating frozen conformance vectors).
- **Cross-Process Writer File Locking**: `DirectoryWriterLock` (`.vmmr.lock`) protecting single-writer `SecureLog` and `RotatingSecureLog` directories against concurrent multi-process writes.
- **Browser ASN.1 Subpath Export**: Added `@vanaheimr/mmr/asn1` browser-safe export alongside `@vanaheimr/mmr/browser` and `@vanaheimr/mmr/node`.
- **Real Headless Chromium Browser E2E Test**: `npm run test:browser` (`tests/browser-e2e.mjs`) verifying `dist/browser/index.js` directly inside Chromium.
- **`prepare` Script & Release Workflow**: Added `prepare: "tsup"` for git dependencies and `.github/workflows/release.yml` for tag-based verification and releases.

### Security & Hardening
- **Read-Only CLI Verification by Default**: `info`, `verify`, and `verify-chain` open logs read-only without mutating files on disk; recovery requires explicit `--recover`.
- **Fail-Closed Revocation Check**: `--check-revocation` now fails closed instead of silently ignoring unimplemented checks.
- **X.509 / RFC 3161 / RFC 4998 ERS Hardening**: Stricter ASN.1 bounds, chain/EKU/lifetime validation, symlink traversal protection, atomic `ReplayProtectionStore` persistence, `RotatingSecureLog` segment-gap rejection, and `VHRSNAP1` raw-bytes preservation.

## [0.1.0] - 2026-12-30

### Added
- Wire-format compatible TypeScript implementation of the Vanaheimr Merkle Mountain Range (MMR) specification (`VHRMMR01`, `VHRLOG01`, `VHRSEG01`, `VHRSNAP2`/`VHRSNAP1`, `VHRSGN01`, RFC 3161, RFC 4998 ERS).
- Pure-TypeScript `@noble/*` cryptography (`@noble/hashes`, `@noble/curves`, `@noble/post-quantum`) covering all 14 algorithms: ECDSA (P-256/384/521), Ed25519, Ed448, FIPS 204 ML-DSA (44/65/87), and FIPS 205 SLH-DSA-SHA2 (128s/f, 192s/f, 256s/f).
- Pure-TypeScript X.509 certificate parser, chain validator, and RSA PKCS#1 v1.5 / RSA-PSS verifier (`x509.ts`).
- Dual-target ESM package built with `tsup`:
  - Browser-safe entrypoint (`@vanaheimr/mmr` `"browser"` / `"default"` and `@vanaheimr/mmr/browser`) with zero `node:*` imports or `Buffer` usage (enforced by `tsconfig.browser.json`).
  - Full Node.js entrypoint (`@vanaheimr/mmr` `"node"` and `@vanaheimr/mmr/node`) adding `FileMmrStore`, `SecureLog`, `RotatingSecureLog`, `AsyncSecureLog`, `ReplayProtectionStore`, and filesystem PEM/snapshot/ERS helpers.
  - `vmmr` CLI (`selftest`, `info`, `verify`, `sign`, `verify-snapshot`, `keygen`, `ers`).
- 149+ Vitest unit tests, ESLint (`typescript-eslint` `recommendedTypeChecked`), and 3-way conformance verification against `MerkleMountainRange.NET`, `MerkleMountainRange.RS`, and OpenSSL CLI in `Vanaheimr/MMRConformanceTests`.
