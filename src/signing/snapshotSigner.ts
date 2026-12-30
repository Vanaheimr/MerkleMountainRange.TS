import crypto from "node:crypto";
import os from "node:os";
import type { Snapshot } from "../core/secureLog.js";
import type { LocalSigner } from "./localSigner.js";
import type { Rfc3161TimestampClient } from "./rfc3161.js";
import type { HashAlgorithmName } from "./signatureAlgorithm.js";
import { SignedSnapshot } from "./signedSnapshot.js";
import { SnapshotRecord } from "./snapshotRecord.js";

export class SnapshotSigner {
  private readonly signer: LocalSigner;
  private readonly tsa: Rfc3161TimestampClient | null;
  private readonly tsaHashAlg: HashAlgorithmName;

  constructor(
    signer: LocalSigner,
    timestampAuthority: Rfc3161TimestampClient | null = null,
    tsaHashAlgorithm: HashAlgorithmName = "SHA256",
  ) {
    this.signer = signer;
    this.tsa = timestampAuthority;
    this.tsaHashAlg = tsaHashAlgorithm;
  }

  async sign(
    snapshot: Snapshot,
    signerId: string,
    options: {
      attributes?: Readonly<Record<string, string>> | null;
      hashAlgorithmId?: number;
      signal?: AbortSignal;
    } = {},
  ): Promise<SignedSnapshot> {
    if (options.signal?.aborted) {
      throw options.signal.reason ?? new Error("Operation aborted.");
    }

    const nonce = new Uint8Array(crypto.randomBytes(16));
    const record = new SnapshotRecord({
      mmrSize: snapshot.mmrSize,
      leafCount: snapshot.leafCount,
      hashAlgorithmId: options.hashAlgorithmId ?? SnapshotRecord.HASH_ALG_SHA256,
      root: snapshot.root,
      createdAt: new Date(),
      nonce,
      signerId,
      attributes: options.attributes ?? null,
    });

    const canonical = record.toCanonicalBytes();
    const localSig = await this.signer.signAsync(canonical, options.signal);

    let tsaToken: Uint8Array | null = null;
    if (this.tsa) {
      tsaToken = await this.tsa.requestToken(canonical, this.tsaHashAlg, {
        signal: options.signal,
      });
    }

    return new SignedSnapshot({
      record,
      rfc3161Token: tsaToken,
      localSignatureAlgorithmOid: this.signer.algorithmOid,
      localSignature: localSig,
      signerCertificateDer: this.signer.certificateDer,
    });
  }

  /**
   * Builds a standard attribute bag containing operator/host/tool version metadata.
   */
  static standardAttributes(options: {
    operatorId?: string | null;
    buildHash?: string | null;
    customTool?: string | null;
  } = {}): Record<string, string> {
    const dict: Record<string, string> = {
      host: os.hostname(),
      process_id: String(process.pid),
      tool_version: options.customTool ?? "@vanaheimr/mmr 1.0.0",
      os: `${os.platform()} ${os.release()}`,
      runtime: `node ${process.version}`,
    };
    if (options.operatorId != null) dict.operator = options.operatorId;
    if (options.buildHash != null) dict.build_hash = options.buildHash;
    return dict;
  }
}
