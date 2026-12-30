# Changelog

All notable changes to `@vanaheimr/mmr` are documented in this file.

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
