import fs from "node:fs";
import os from "node:os";
import { InvalidDataError } from "../core/store.js";
import { parsePemBlocks } from "../signing/asn1.js";
import { EvidenceRecord } from "../signing/ers/evidenceRecord.js";
import {
  BrowserLocalSignerFactory,
  BrowserLocalVerifierFactory,
  type LocalSigner,
  type SoftwareLocalSigner,
  type SoftwareLocalVerifier,
} from "../signing/localSigner.js";
import { Rfc3161TimestampClient } from "../signing/rfc3161.js";
import type { SignatureAlgorithm } from "../signing/signatureAlgorithm.js";
import { SignedSnapshot } from "../signing/signedSnapshot.js";
import type { ParsedX509Certificate } from "../signing/x509.js";
import { TOOL_VERSION } from "../version.js";

/** Loads a {@link SoftwareLocalSigner} (standalone or hybrid) from PEM files on disk (Node.js). */
export function loadSignerFromPemFile(
  privatePemPath: string,
  options: {
    publicPemPath?: string | null;
    certPemPath?: string | null;
    algorithm?: SignatureAlgorithm | null;
  } = {},
): SoftwareLocalSigner {
  const privPem = fs.readFileSync(privatePemPath, "utf8");
  let certDer: Uint8Array | null = null;
  if (options.certPemPath) {
    const certBlocks = parsePemBlocks(fs.readFileSync(options.certPemPath, "utf8"));
    const certBlock = certBlocks.find(
      (b) => b.type === "CERTIFICATE" || b.type === "X509 CERTIFICATE",
    );
    if (!certBlock) throw new InvalidDataError("No CERTIFICATE block in cert PEM file.");
    certDer = certBlock.der;
  }

  return BrowserLocalSignerFactory.fromPkcs8Pem(privPem, {
    expectedAlgorithm: options.algorithm ?? null,
    certificateDer: certDer,
  });
}

/** Loads a {@link SoftwareLocalVerifier} (standalone or hybrid) from a PEM public key file on disk (Node.js). */
export function loadVerifierFromPemFile(
  publicPemPath: string,
  expectedOid?: string,
): SoftwareLocalVerifier {
  return BrowserLocalVerifierFactory.fromSpkiPem(fs.readFileSync(publicPemPath, "utf8"), expectedOid);
}

/** Loads X.509 trust anchor certificates from a PEM bundle file on disk (Node.js). */
export function loadTrustAnchorsFromPemFile(pemBundlePath: string): ParsedX509Certificate[] {
  return Rfc3161TimestampClient.parseTrustAnchorsFromPem(fs.readFileSync(pemBundlePath, "utf8"));
}

/** Reads and parses a {@link SignedSnapshot} (`VHRSGN01`) from disk (Node.js). */
export function readSignedSnapshotFile(filePath: string): SignedSnapshot {
  return SignedSnapshot.parse(new Uint8Array(fs.readFileSync(filePath)));
}

/** Serializes and writes a {@link SignedSnapshot} (`VHRSGN01`) to disk (Node.js). */
export function writeSignedSnapshotFile(snapshot: SignedSnapshot, filePath: string): void {
  fs.writeFileSync(filePath, snapshot.serialize());
}

/** Reads and decodes an RFC 4998 {@link EvidenceRecord} from disk (Node.js). */
export function readEvidenceRecordFile(filePath: string): EvidenceRecord {
  return EvidenceRecord.decode(new Uint8Array(fs.readFileSync(filePath)));
}

/** Encodes and writes an RFC 4998 {@link EvidenceRecord} to disk (Node.js). */
export function writeEvidenceRecordFile(record: EvidenceRecord, filePath: string): void {
  fs.writeFileSync(filePath, record.encode());
}

/** Builds standard audit attributes enriched with Node.js host/process/OS metadata. */
export function buildNodeStandardAttributes(
  options: {
    operatorId?: string | null;
    buildHash?: string | null;
    customTool?: string | null;
  } = {},
): Record<string, string> {
  const dict: Record<string, string> = {
    host: os.hostname(),
    process_id: String(process.pid),
    tool_version: options.customTool ?? TOOL_VERSION,
    os: `${os.platform()} ${os.release()}`,
    runtime: `node ${process.version}`,
  };
  if (options.operatorId != null) dict.operator = options.operatorId;
  if (options.buildHash != null) dict.build_hash = options.buildHash;
  return dict;
}

/** Node.js factory supporting both PEM string and filesystem PEM loading (standalone + hybrid). */
export class LocalSignerFactory {
  static generate(algorithm: SignatureAlgorithm): SoftwareLocalSigner {
    return BrowserLocalSignerFactory.generate(algorithm);
  }

  static fromPkcs8Der(
    der: Uint8Array,
    options: { expectedAlgorithm?: SignatureAlgorithm | null; certificateDer?: Uint8Array | null } = {},
  ): SoftwareLocalSigner {
    return BrowserLocalSignerFactory.fromPkcs8Der(der, options);
  }

  static fromPkcs8Pem(
    pem: string,
    options: { expectedAlgorithm?: SignatureAlgorithm | null; certificateDer?: Uint8Array | null } = {},
  ): SoftwareLocalSigner {
    return BrowserLocalSignerFactory.fromPkcs8Pem(pem, options);
  }

  static loadFromPem(
    privatePemPath: string,
    publicPemPath?: string | null,
    certPemPath?: string | null,
    algorithm?: SignatureAlgorithm | null,
  ): SoftwareLocalSigner {
    return loadSignerFromPemFile(privatePemPath, {
      publicPemPath,
      certPemPath,
      algorithm,
    });
  }

  static exportPrivateKeyPem(signer: LocalSigner): string {
    return BrowserLocalSignerFactory.exportPrivateKeyPem(signer);
  }

  static exportPublicKeyPem(signer: LocalSigner): string {
    return BrowserLocalSignerFactory.exportPublicKeyPem(signer);
  }
}

/** Node.js verifier factory supporting both PEM string and filesystem PEM loading (standalone + hybrid). */
export class LocalVerifierFactory {
  static fromSpkiDer(der: Uint8Array, expectedOid?: string): SoftwareLocalVerifier {
    return BrowserLocalVerifierFactory.fromSpkiDer(der, expectedOid);
  }

  static fromSpkiPem(pem: string, expectedOid?: string): SoftwareLocalVerifier {
    return BrowserLocalVerifierFactory.fromSpkiPem(pem, expectedOid);
  }

  static loadFromPem(publicPemPath: string, expectedOid?: string): SoftwareLocalVerifier {
    return loadVerifierFromPemFile(publicPemPath, expectedOid);
  }
}
