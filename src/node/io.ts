import fs from "node:fs";
import os from "node:os";
import { InvalidDataError } from "../core/store.js";
import { parsePemBlocks } from "../signing/asn1.js";
import { EvidenceRecord } from "../signing/ers/evidenceRecord.js";
import {
  type LocalSigner,
  NobleLocalSigner,
  NobleLocalVerifier,
} from "../signing/localSigner.js";
import { Rfc3161TimestampClient } from "../signing/rfc3161.js";
import type { SignatureAlgorithm } from "../signing/signatureAlgorithm.js";
import { SignedSnapshot } from "../signing/signedSnapshot.js";
import type { ParsedX509Certificate } from "../signing/x509.js";

/** Loads a {@link NobleLocalSigner} from PEM files on disk (Node.js). */
export function loadSignerFromPemFile(
  privatePemPath: string,
  options: {
    publicPemPath?: string | null;
    certPemPath?: string | null;
    algorithm?: SignatureAlgorithm | null;
  } = {},
): NobleLocalSigner {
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

  return NobleLocalSigner.fromPkcs8Pem(privPem, {
    expectedAlgorithm: options.algorithm ?? null,
    certificateDer: certDer,
  });
}

/** Loads a {@link NobleLocalVerifier} from a PEM public key file on disk (Node.js). */
export function loadVerifierFromPemFile(
  publicPemPath: string,
  expectedOid?: string,
): NobleLocalVerifier {
  return NobleLocalVerifier.fromSpkiPem(fs.readFileSync(publicPemPath, "utf8"), expectedOid);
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
    tool_version: options.customTool ?? "@vanaheimr/mmr 0.1.0",
    os: `${os.platform()} ${os.release()}`,
    runtime: `node ${process.version}`,
  };
  if (options.operatorId != null) dict.operator = options.operatorId;
  if (options.buildHash != null) dict.build_hash = options.buildHash;
  return dict;
}

/** Node.js factory supporting both PEM string and filesystem PEM loading. */
export class LocalSignerFactory {
  static generate(algorithm: SignatureAlgorithm): NobleLocalSigner {
    return NobleLocalSigner.generate(algorithm);
  }

  static fromPkcs8Pem(
    pem: string,
    options: { expectedAlgorithm?: SignatureAlgorithm | null; certificateDer?: Uint8Array | null } = {},
  ): NobleLocalSigner {
    return NobleLocalSigner.fromPkcs8Pem(pem, options);
  }

  static loadFromPem(
    privatePemPath: string,
    publicPemPath?: string | null,
    certPemPath?: string | null,
    algorithm?: SignatureAlgorithm | null,
  ): NobleLocalSigner {
    return loadSignerFromPemFile(privatePemPath, {
      publicPemPath,
      certPemPath,
      algorithm,
    });
  }

  static exportPrivateKeyPem(signer: LocalSigner): string {
    if (signer instanceof NobleLocalSigner) return signer.exportPrivateKeyPem();
    throw new Error("Signer does not support PEM export.");
  }

  static exportPublicKeyPem(signer: LocalSigner): string {
    if (signer instanceof NobleLocalSigner) return signer.exportPublicKeyPem();
    throw new Error("Signer does not support PEM export.");
  }
}

/** Node.js verifier factory supporting both PEM string and filesystem PEM loading. */
export class LocalVerifierFactory {
  static fromSpkiPem(pem: string, expectedOid?: string): NobleLocalVerifier {
    return NobleLocalVerifier.fromSpkiPem(pem, expectedOid);
  }

  static loadFromPem(publicPemPath: string, expectedOid?: string): NobleLocalVerifier {
    return loadVerifierFromPemFile(publicPemPath, expectedOid);
  }
}
