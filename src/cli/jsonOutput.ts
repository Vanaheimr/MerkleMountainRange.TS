export function writeJson(value: unknown, out: NodeJS.WritableStream = process.stdout): void {
  const cleaned = stripUndefinedAndNull(value);
  out.write(JSON.stringify(cleaned, null, 2) + "\n");
}

function stripUndefinedAndNull(value: unknown): unknown {
  if (value === null || value === undefined) return undefined;
  if (Array.isArray(value)) return value.map((v) => (v === undefined ? null : stripUndefinedAndNull(v)));
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (v === null || v === undefined) continue;
      out[k] = stripUndefinedAndNull(v);
    }
    return out;
  }
  return value;
}

export interface InfoJsonResult {
  Command: string;
  Directory: string;
  Entries: number;
  MmrSize: number;
  LeafCount: number;
  FrameFormat: string;
  Root: string;
}

export interface SnapshotCheckJson {
  File?: string;
  RootMatches: boolean;
  LocalSignatureValid: boolean;
  LocalSignatureAlgorithmOid: string;
  Rfc3161TokenPresent: boolean;
  Rfc3161TokenValid: boolean;
  Rfc3161Timestamp?: string;
  Rfc3161SignerSubject?: string;
  SignerCertificatePresent: boolean;
  SignerCertificateValidAtSignTime: boolean;
  SignerCertificateTrusted: boolean;
  SignerCertificateNotBefore?: string;
  SignerCertificateNotAfter?: string;
}

export interface VerifyJsonResult {
  Command: string;
  Directory?: string;
  EntriesChecked: number;
  EntriesFailed: number;
  InternalConsistency: boolean;
  RecomputedRoot: string;
  SnapshotCheck?: SnapshotCheckJson;
  Verified: boolean;
  Warnings: string[];
}

export interface VerifySnapshotJsonResult {
  Command: string;
  File: string;
  SignerId: string;
  CreatedAt: string;
  MmrSize: number;
  LeafCount: number;
  Root: string;
  LocalSignatureAlgorithmOid: string;
  LocalSignatureAlgorithmName?: string;
  LocalSignatureValid: boolean;
  Rfc3161TokenPresent: boolean;
  Rfc3161TokenValid: boolean;
  Rfc3161Timestamp?: string;
  Rfc3161SignerSubject?: string;
  SignerCertificatePresent: boolean;
  SignerCertificateValidAtSignTime: boolean;
  SignerCertificateTrusted: boolean;
  SignerCertificateNotBefore?: string;
  SignerCertificateNotAfter?: string;
  Attributes?: Record<string, string>;
  Verified: boolean;
  Warnings: string[];
}

export interface ErsAtsJson {
  ChainIndex: number;
  AtsIndex: number;
  Timestamp?: string;
  Valid: boolean;
  Warnings: string[];
}

export interface ErsVerifyJsonResult {
  Command: string;
  File: string;
  Data: string;
  ChainCount: number;
  DigestAlgorithmOids: string[];
  ArchiveTimeStamps: ErsAtsJson[];
  Verified: boolean;
}

export interface AppendJsonResult {
  Command: string;
  Directory: string;
  LeafIndex: number;
  LeafPosition: number;
  MmrSize: number;
  LeafCount: number;
  Root: string;
}

export interface VerifyChainJsonResult {
  Command: string;
  Directory: string;
  Verified: boolean;
  SegmentCount: number;
}

export interface CheckVectorsJsonResult {
  Command: string;
  Verified: boolean;
  ChecksRun: number;
  Failures: string[];
}

export interface InclusionProofJson {
  Format: "VHRPRF01";
  Type: "inclusion";
  LeafIndex: number;
  LeafPosition: number;
  MmrSize: number;
  Root: string;
  LeafHash: string;
  Path: string[];
  Peaks: string[];
  PeakIndex: number;
}

export interface ConsistencyProofJson {
  Format: "VHRPRF01";
  Type: "consistency";
  OldSize: number;
  NewSize: number;
  OldRoot: string;
  NewRoot: string;
  OldPeaks: string[];
  NewPeaks: string[];
  ClimbHashes: string[];
}

export interface VerifyInclusionProofJsonResult {
  Command: "verify-proof";
  Type: "inclusion";
  Verified: boolean;
  LeafIndex: number;
  LeafPosition: number;
  MmrSize: number;
  ExpectedRoot: string;
}

export interface VerifyConsistencyProofJsonResult {
  Command: "verify-proof";
  Type: "consistency";
  Verified: boolean;
  OldSize: number;
  NewSize: number;
  OldRoot: string;
  NewRoot: string;
}
