/**
 * Node.js entrypoint for `@vanaheimr/mmr`.
 * Re-exports the complete browser-safe core plus Node.js filesystem-backed stores,
 * SecureLog / RotatingSecureLog / AsyncSecureLog, and PEM/snapshot/ERS file helpers.
 */

export { PACKAGE_NAME, PACKAGE_VERSION, TOOL_VERSION } from "./version.js";
export { MmrPosition } from "./core/mmrPosition.js";
export { fixedTimeEquals, type MmrHasher, Sha256MmrHasher } from "./core/hasher.js";
export {
  InMemoryMmrStore,
  InvalidDataError,
  type MmrStore,
  NotSupportedError,
} from "./core/store.js";
export type {
  AppendOptions,
  AppendResult,
  MmrConsistencyProof,
  MmrInclusionProof,
  Snapshot,
} from "./core/proofs.js";
export { MerkleMountainRange } from "./core/mmr.js";
export { DefaultFrameFormat, FrameFormat } from "./core/frameFormat.js";

export { DirectoryWriterLock } from "./node/fileLock.js";
export { FileMmrStore } from "./node/fileMmrStore.js";
export { type Logger, ReplayProtectionStore } from "./core/replayProtectionStore.js";
export { type LogEntry, SecureLog, type SecureLogOpenOptions } from "./core/secureLog.js";
export {
  type ChainVerificationResult,
  type RotatingAppendResult,
  RotatingSecureLog,
  type RotatingSecureLogOpenOptions,
  type RotationPolicy,
  SegmentGenesisAnchor,
} from "./core/rotatingSecureLog.js";
export { AsyncSecureLog, type AsyncSecureLogOptions } from "./async/asyncSecureLog.js";

export {
  getHybridComponents,
  type HashAlgorithmName,
  HashAlgorithmOids,
  hashAlgForOid,
  hashData,
  isHybrid,
  oidForHashAlg,
  parseHashName,
  PqcBackend,
  SignatureAlgorithm,
  SignatureAlgorithmInfo,
  tryMapHashOid,
} from "./signing/signatureAlgorithm.js";
export {
  buildHybridPreImage,
  HybridLocalSigner,
  HybridLocalVerifier,
  type LocalSigner,
  type LocalVerifier,
  NobleLocalSigner,
  NobleLocalVerifier,
  type SoftwareLocalSigner,
  type SoftwareLocalVerifier,
} from "./signing/localSigner.js";
export {
  buildNodeStandardAttributes,
  loadSignerFromPemFile,
  loadTrustAnchorsFromPemFile,
  loadVerifierFromPemFile,
  LocalSignerFactory,
  LocalVerifierFactory,
  readEvidenceRecordFile,
  readSignedSnapshotFile,
  writeEvidenceRecordFile,
  writeSignedSnapshotFile,
} from "./node/io.js";
export {
  OID_EKU_TIMESTAMPING,
  type ParsedX509Certificate,
  parseX509Certificate,
  type ValidateChainOptions,
  validateCertificateChain,
  verifySignatureWithSpki,
} from "./signing/x509.js";
export { compareOrdinal, SnapshotRecord } from "./signing/snapshotRecord.js";
export { SignedSnapshot } from "./signing/signedSnapshot.js";
export {
  DEFAULT_MAX_TSA_RESPONSE_BYTES,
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
