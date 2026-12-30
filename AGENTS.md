# AGENTS.md

Guidance for AI coding agents working in this repository (`@vanaheimr/mmr` / `MerkleMountainRange.TS`).

## Project Overview

`@vanaheimr/mmr` is the pure-TypeScript dual **Browser + Node.js** implementation of the Vanaheimr **Merkle Mountain Range (MMR)**, conforming to [MMRConformanceTests/SPEC.md](https://github.com/Vanaheimr/MMRConformanceTests/blob/master/SPEC.md):

- Zero native addons; pure-TS `@noble/hashes`, `@noble/curves`, and `@noble/post-quantum` cryptography
- **Browser entrypoint (`dist/browser/index.js`)** strictly free of `node:*` built-ins and `Buffer` (verified statically via `tsconfig.browser.json` and dynamically in real headless Chromium via `tests/browser-e2e.mjs`)
- **Node entrypoint (`dist/node/index.js`)** adding `FileMmrStore`, `SecureLog` (with `openReadOnly`, 3-file full-payload recovery, and `.vmmr.lock` cross-process `DirectoryWriterLock`), `ReplayProtectionStore` (atomic temp+fsync+rename compaction), `RotatingSecureLog` (`VHRSEG01`), `AsyncSecureLog`, and filesystem helpers
- **22 signature algorithms**: ECDSA (P-256/384/521), Ed25519, Ed448, FIPS 204 ML-DSA (44/65/87), FIPS 205 SLH-DSA-SHA2 (128s/f–256s/f), and **8 Hybrid Classical+PQC (`VHRHYB01`)** algorithms
- Pure-TS ASN.1 DER, X.509 certificate & chain validator (EKU, KeyUsage, `pathLenConstraint`, RSA-PSS params), RFC 3161 TSA client/verifier, and RFC 4998 `EvidenceRecord`
- Full `vmmr` CLI (`selftest`, `info`, `verify`, `append`, `prove`, `verify-proof`, `verify-chain`, `sign`, `verify-snapshot`, `keygen`, `ers`, `check-vectors`)

## Repository Layout

```text
├── src/
│   ├── browser.ts                     # Browser-safe entrypoint (zero node:* / Buffer)
│   ├── index.ts                       # Node.js entrypoint (browser exports + FS/SecureLog/FileLock)
│   ├── version.ts                     # Centralized package/tool version constants
│   ├── core/                          # MmrPosition, Sha256MmrHasher, InMemoryMmrStore, MerkleMountainRange, FrameFormat, SecureLog, RotatingSecureLog, ReplayProtectionStore
│   ├── async/                         # AsyncSecureLog (bounded queue, AbortSignal cleanup, flush watermark)
│   ├── node/                          # FileMmrStore, DirectoryWriterLock (.vmmr.lock), PEM/file I/O helpers
│   ├── signing/                       # SignatureAlgorithm, Noble/Hybrid signers & verifiers, ASN.1, X.509, RFC 3161, SnapshotRecord/SignedSnapshot, Ers/
│   └── cli/                           # main.ts (with realpathSync symlink check), cliArgs.ts, commands.ts, jsonOutput.ts
├── tests/                             # Vitest unit/CLI/fuzz suites + tests/browser-e2e.mjs (real Playwright Chromium)
├── tsup.config.ts                     # Dual ESM targets: browser, node, asn1, cli
├── tsconfig.json / tsconfig.browser.json
└── eslint.config.mjs                  # ESLint 10 + typescript-eslint (--max-warnings=0)
```

## Build, Lint & Test Commands

```bash
npm ci
npm run typecheck        # Checks both Node and Browser tsconfigs
npm run lint             # ESLint (--max-warnings=0)
npm run build            # tsup build (dist/browser, dist/node, dist/asn1, dist/cli)
npm test                 # Vitest suite (14 files)
npm run test:browser     # Real headless Chromium E2E test of dist/browser/index.js
npm run selftest         # Built-in CLI self-tests
npm run verify           # Full pipeline: typecheck + lint + build + test + selftest
```

## Critical Invariants & Security Rules

- **Strict browser purity:** Never import `node:*` modules or use global `Buffer` anywhere reachable from `src/browser.ts` or `src/signing/asn1.ts`.
- **Fail-closed crypto & X.509:**
  - `checkRevocation` / `--check-revocation` MUST throw `NotSupportedError` (CLI exit code `2`) rather than silently succeeding.
  - Reject omitted RFC 3161 nonces, enforce CMS `contentType == id-ct-TSTInfo`, enforce TSA `id-kp-timeStamping` EKU, `KeyUsage`, `pathLenConstraint`, unknown critical extensions, `MAX_ASN1_DEPTH = 64`, and HTTP 4 MiB cap.
  - Zeroize secret material in `close()`; keep `secretKeyBytes` private.
- **Read-only CLI & lockfile hygiene:** `info`, `verify`, `sign`, `prove`, `verify-chain` MUST open read-only and fail on missing directories without creating files. `SecureLog.open()` acquires `.vmmr.lock` (`DirectoryWriterLock`) and releases it cleanly on `close()` and process `exit`; `openReadOnly()` never touches `.vmmr.lock`.
- **CLI symlinks:** Preserve `fs.realpathSync` in `src/cli/main.ts` so `npx vmmr` and global npm symlinks execute properly.
- **Git dependency support:** Keep `"prepare": "tsup"` in `package.json` and ignore `*.tgz` in `.gitignore`.

## Verification Checklist Before Finishing Changes

1. `npm run typecheck` and `npm run lint` pass with **0 errors and 0 warnings**.
2. `npm run build` succeeds and `dist/browser/index.js` contains zero `node:*` imports and zero `Buffer` references.
3. `npm test`, `npm run test:browser`, and `npm run selftest` all pass.
4. Push commits to `origin`, `git1`, and `git2`.
