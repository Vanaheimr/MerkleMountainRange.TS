import type { Snapshot } from "../core/proofs.js";
import { TOOL_VERSION } from "../version.js";
import { randomBytes } from "./asn1.js";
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

    const nonce = randomBytes(16);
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

  static standardAttributes(
    options: {
      operatorId?: string | null;
      buildHash?: string | null;
      customTool?: string | null;
      host?: string | null;
      runtime?: string | null;
    } = {},
  ): Record<string, string> {
    const dict: Record<string, string> = {
      tool_version: options.customTool ?? TOOL_VERSION,
    };
    if (options.host != null) dict.host = options.host;
    if (options.runtime != null) dict.runtime = options.runtime;
    if (options.operatorId != null) dict.operator = options.operatorId;
    if (options.buildHash != null) dict.build_hash = options.buildHash;
    return dict;
  }
}
