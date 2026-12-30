/**
 * Browser-safe (runtime-neutral) entrypoint for `@vanaheimr/mmr`.
 * Contains zero `node:*` imports and zero `Buffer` references — runs identically
 * in modern web browsers, Deno, Bun, Cloudflare Workers, and Node.js 24.11+.
 */

export { MmrPosition } from "./core/mmrPosition.js";
export { fixedTimeEquals, type MmrHasher, Sha256MmrHasher } from "./core/hasher.js";
export { InMemoryMmrStore, InvalidDataError, type MmrStore } from "./core/store.js";
export type {
  AppendOptions,
  AppendResult,
  MmrConsistencyProof,
  MmrInclusionProof,
  Snapshot,
} from "./core/proofs.js";
export { MerkleMountainRange } from "./core/mmr.js";
export { DefaultFrameFormat, FrameFormat } from "./core/frameFormat.js";

export {
  type HashAlgorithmName,
  HashAlgorithmOids,
  hashAlgForOid,
  hashData,
  oidForHashAlg,
  parseHashName,
  PqcBackend,
  SignatureAlgorithm,
  SignatureAlgorithmInfo,
  tryMapHashOid,
} from "./signing/signatureAlgorithm.js";
export {
  BrowserLocalSignerFactory as LocalSignerFactory,
  BrowserLocalVerifierFactory as LocalVerifierFactory,
  type LocalSigner,
  type LocalVerifier,
  NobleLocalSigner,
  NobleLocalVerifier,
} from "./signing/localSigner.js";
export {
  type ParsedX509Certificate,
  parseX509Certificate,
  validateCertificateChain,
  verifySignatureWithSpki,
} from "./signing/x509.js";
export { compareOrdinal, SnapshotRecord } from "./signing/snapshotRecord.js";
export { SignedSnapshot } from "./signing/signedSnapshot.js";
export {
  Rfc3161TimestampClient,
  type TsaTokenInfo,
  type TsaVerifyResult,
} from "./signing/rfc3161.js";
export { SnapshotSigner } from "./signing/snapshotSigner.js";
export {
  SnapshotVerifier,
  type VerificationResult,
  type VerifyOptions,
} from "./signing/snapshotVerifier.js";
export {
  type ArchiveTimeStamp,
  type ArchiveTimeStampChain,
  type ErsVerificationDetail,
  type ErsVerifyOptions,
  EvidenceRecord,
} from "./signing/ers/evidenceRecord.js";
