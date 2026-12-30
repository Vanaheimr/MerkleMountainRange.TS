import type { ParsedX509Certificate } from "../x509.js";
import { fixedTimeEquals } from "../../core/hasher.js";
import { InvalidDataError, NotSupportedError } from "../../core/store.js";
import {
  compareBytes,
  concatBytes,
  decodeIntegerBigInt,
  decodeOid,
  derAlgorithmIdentifier,
  derContextTag,
  derInteger,
  derOctetString,
  derSequence,
  parseDer,
  TAG_INTEGER,
  TAG_OCTET_STRING,
  TAG_OID,
  TAG_SEQUENCE,
  type DerNode,
} from "../asn1.js";
import { Rfc3161TimestampClient } from "../rfc3161.js";
import {
  type HashAlgorithmName,
  hashAlgForOid,
  hashData,
  oidForHashAlg,
} from "../signatureAlgorithm.js";
import type { SignedSnapshot } from "../signedSnapshot.js";

/**
 * A single ArchiveTimeStamp according to RFC 4998 §4.1:
 *   ArchiveTimeStamp ::= SEQUENCE {
 *     digestAlgorithm [0] IMPLICIT AlgorithmIdentifier OPTIONAL,
 *     attributes      [1] IMPLICIT Attributes OPTIONAL,
 *     reducedHashtree [2] IMPLICIT SEQUENCE OF PartialHashtree OPTIONAL,
 *     timeStamp           ContentInfo
 *   }
 */
export interface ArchiveTimeStamp {
  readonly timeStampToken: Uint8Array;
  readonly digestAlgorithmOid?: string | null;
  readonly reducedHashtree?: Uint8Array[][] | null;
}

export interface ArchiveTimeStampChain {
  readonly archiveTimeStamps: ArchiveTimeStamp[];
}

export interface ErsVerifyOptions {
  readonly trustAnchors?: ParsedX509Certificate[] | null;
  readonly extraCandidates?: ParsedX509Certificate[] | null;
  readonly checkRevocation?: boolean;
}

export interface ErsVerificationDetail {
  readonly chainIndex: number;
  readonly atsIndex: number;
  readonly timestamp: Date | null;
  readonly valid: boolean;
  readonly warnings: string[];
}

/**
 * Standards-compliant Evidence Record according to RFC 4998 for long-term validation:
 *  - Time-stamp renewal (RFC 4998 §5.1): timestamps H(prev_TST_der).
 *  - Hash-tree renewal (RFC 4998 §5.2): computes h_seq = H_new(DER(prevArchiveTimeStampSequence))
 *    and h_data = H_new(originalData), stores them as a binary-sorted PartialHashtree in
 *    reducedHashtree [2], and timestamps H_new(sort(h_data, h_seq)[0] || sort(h_data, h_seq)[1]).
 */
export class EvidenceRecord {
  readonly chains: ArchiveTimeStampChain[];
  readonly digestAlgorithmOids: string[];

  constructor(chains: ArchiveTimeStampChain[], digestAlgorithmOids: string[]) {
    if (chains.length === 0) {
      throw new Error("Evidence record must contain at least one chain.");
    }
    if (chains.length !== digestAlgorithmOids.length) {
      throw new Error(
        "chains.length must match digestAlgorithmOids.length (one OID per chain).",
      );
    }
    for (let i = 0; i < chains.length; i++) {
      if (chains[i].archiveTimeStamps.length === 0) {
        throw new Error(`Evidence record chain ${i} must contain at least one ATS.`);
      }
      const chainOid = digestAlgorithmOids[i];
      for (const ats of chains[i].archiveTimeStamps) {
        if (ats.digestAlgorithmOid && ats.digestAlgorithmOid !== chainOid) {
          throw new InvalidDataError(
            `ArchiveTimeStamp digestAlgorithm OID (${ats.digestAlgorithmOid}) does not match chain ${i} OID (${chainOid}).`,
          );
        }
      }
    }

    this.chains = chains.map((c) => ({ archiveTimeStamps: [...c.archiveTimeStamps] }));
    this.digestAlgorithmOids = [...digestAlgorithmOids];
  }

  static fromSignedSnapshot(
    signed: SignedSnapshot,
    chainHashAlgorithm: HashAlgorithmName = "SHA256",
  ): EvidenceRecord {
    if (!signed.rfc3161Token) {
      throw new Error("Signed snapshot has no RFC 3161 token to promote.");
    }
    const oid = oidForHashAlg(chainHashAlgorithm);
    const ats: ArchiveTimeStamp = {
      timeStampToken: Uint8Array.from(signed.rfc3161Token),
      digestAlgorithmOid: oid,
      reducedHashtree: null,
    };
    return new EvidenceRecord([{ archiveTimeStamps: [ats] }], [oid]);
  }

  static async create(
    originalData: Uint8Array,
    tsa: Rfc3161TimestampClient,
    hashAlgorithm: HashAlgorithmName = "SHA256",
    signal?: AbortSignal,
  ): Promise<EvidenceRecord> {
    const tstDer = await tsa.requestToken(originalData, hashAlgorithm, { signal });
    const oid = oidForHashAlg(hashAlgorithm);
    const ats: ArchiveTimeStamp = {
      timeStampToken: tstDer,
      digestAlgorithmOid: oid,
      reducedHashtree: null,
    };
    return new EvidenceRecord([{ archiveTimeStamps: [ats] }], [oid]);
  }

  // ---------------- Renewal ----------------

  async renewTimestamp(
    tsa: Rfc3161TimestampClient,
    signal?: AbortSignal,
  ): Promise<EvidenceRecord> {
    const lastChain = this.chains[this.chains.length - 1];
    const lastAts = lastChain.archiveTimeStamps[lastChain.archiveTimeStamps.length - 1];
    const oid = this.digestAlgorithmOids[this.digestAlgorithmOids.length - 1];
    const hashAlg = hashAlgForOid(oid);

    const newTstDer = await tsa.requestToken(lastAts.timeStampToken, hashAlg, { signal });
    return this.appendTimestampRenewal(newTstDer);
  }

  appendTimestampRenewal(newTimeStampTokenDer: Uint8Array): EvidenceRecord {
    const lastChain = this.chains[this.chains.length - 1];
    const oid = this.digestAlgorithmOids[this.digestAlgorithmOids.length - 1];
    const newAts: ArchiveTimeStamp = {
      timeStampToken: Uint8Array.from(newTimeStampTokenDer),
      digestAlgorithmOid: oid,
      reducedHashtree: null,
    };
    const newChains = [...this.chains];
    newChains[newChains.length - 1] = {
      archiveTimeStamps: [...lastChain.archiveTimeStamps, newAts],
    };
    return new EvidenceRecord(newChains, this.digestAlgorithmOids);
  }

  async renewHashAlgorithm(
    originalData: Uint8Array,
    newHashAlgorithm: HashAlgorithmName,
    tsa: Rfc3161TimestampClient,
    signal?: AbortSignal,
  ): Promise<EvidenceRecord> {
    const { rootHash, reducedHashtree } = this.prepareHashTreeRenewal(
      originalData,
      newHashAlgorithm,
    );
    const newTstDer = await tsa.requestTokenForHash(rootHash, newHashAlgorithm, { signal });
    return this.appendHashTreeRenewal(newTstDer, newHashAlgorithm, reducedHashtree);
  }

  prepareHashTreeRenewal(
    originalData: Uint8Array,
    newHashAlgorithm: HashAlgorithmName,
  ): { rootHash: Uint8Array; reducedHashtree: Uint8Array[][] } {
    const prevSeqDer = encodeArchiveTimeStampSequence(this.chains, this.chains.length);
    const hSeq = hashData(prevSeqDer, newHashAlgorithm);
    const hData = hashData(originalData, newHashAlgorithm);

    const firstLevel = [hData, hSeq].sort(compareBytes);
    const rootHash = hashData(concatBytes(firstLevel), newHashAlgorithm);
    return { rootHash, reducedHashtree: [firstLevel] };
  }

  appendHashTreeRenewal(
    newTimeStampTokenDer: Uint8Array,
    newHashAlgorithm: HashAlgorithmName,
    reducedHashtree: Uint8Array[][],
  ): EvidenceRecord {
    const newOid = oidForHashAlg(newHashAlgorithm);
    const newAts: ArchiveTimeStamp = {
      timeStampToken: Uint8Array.from(newTimeStampTokenDer),
      digestAlgorithmOid: newOid,
      reducedHashtree,
    };
    return new EvidenceRecord(
      [...this.chains, { archiveTimeStamps: [newAts] }],
      [...this.digestAlgorithmOids, newOid],
    );
  }

  // ---------------- Verification ----------------

  verify(
    originalData: Uint8Array,
    options: ErsVerifyOptions = {},
  ): { valid: boolean; details: ErsVerificationDetail[] } {
    if (options.checkRevocation) {
      throw new NotSupportedError(
        "Certificate revocation checking (CRL/OCSP) is not supported in pure TypeScript.",
      );
    }

    const details: ErsVerificationDetail[] = [];
    let prevTimestamp: Date | null = null;
    let prevSignerNotAfter: Date | null = null;

    for (let i = 0; i < this.chains.length; i++) {
      const chain = this.chains[i];
      const chainOid = this.digestAlgorithmOids[i];
      const chainHashAlg = hashAlgForOid(chainOid);

      for (let j = 0; j < chain.archiveTimeStamps.length; j++) {
        const ats = chain.archiveTimeStamps[j];
        const atsWarnings: string[] = [];

        if (ats.digestAlgorithmOid && ats.digestAlgorithmOid !== chainOid) {
          atsWarnings.push(
            `ATS digestAlgorithm OID (${ats.digestAlgorithmOid}) does not match chain ${i} digestAlgorithm OID (${chainOid}).`,
          );
          details.push({
            chainIndex: i,
            atsIndex: j,
            timestamp: null,
            valid: false,
            warnings: atsWarnings,
          });
          return { valid: false, details };
        }
        const atsHashAlg = chainHashAlg;

        let expectedRootHash: Uint8Array = new Uint8Array(0);
        let treeValid: boolean;

        if (i === 0 && j === 0) {
          const hData = hashData(originalData, atsHashAlg);
          const red = reduceHashTree(hData, ats.reducedHashtree ?? null, atsHashAlg, atsWarnings);
          treeValid = red.valid;
          expectedRootHash = red.rootHash;
        } else if (j === 0) {
          const prevSeqDer = encodeArchiveTimeStampSequence(this.chains, i);
          const hSeq = hashData(prevSeqDer, atsHashAlg);
          const hData = hashData(originalData, atsHashAlg);

          if (!ats.reducedHashtree || ats.reducedHashtree.length === 0) {
            atsWarnings.push("RFC 4998 §5.2 hash-tree renewal requires a reducedHashtree.");
            treeValid = false;
          } else {
            const red = reduceHashTree(hData, ats.reducedHashtree, atsHashAlg, atsWarnings);
            treeValid = red.valid;
            expectedRootHash = red.rootHash;
            if (treeValid && !containsHashInTree(ats.reducedHashtree, hSeq)) {
              atsWarnings.push(
                "Hash of previous ArchiveTimeStampSequence is missing from reducedHashtree.",
              );
              treeValid = false;
            }
          }
        } else {
          const prevTst = chain.archiveTimeStamps[j - 1].timeStampToken;
          const hPrev = hashData(prevTst, atsHashAlg);
          const red = reduceHashTree(hPrev, ats.reducedHashtree ?? null, atsHashAlg, atsWarnings);
          treeValid = red.valid;
          expectedRootHash = red.rootHash;
        }

        if (!treeValid) {
          details.push({
            chainIndex: i,
            atsIndex: j,
            timestamp: null,
            valid: false,
            warnings: atsWarnings,
          });
          return { valid: false, details };
        }

        const tsaRes = Rfc3161TimestampClient.verifyTokenForHash(
          ats.timeStampToken,
          expectedRootHash,
          {
            hashAlgorithm: atsHashAlg,
            trustAnchors: options.trustAnchors ?? null,
            extraCandidates: options.extraCandidates ?? null,
          },
        );
        atsWarnings.push(...tsaRes.warnings);

        let ok = tsaRes.valid;
        const ts = tsaRes.timestamp;

        if (ok && ts && prevTimestamp && ts.getTime() < prevTimestamp.getTime()) {
          atsWarnings.push(
            `ATS timestamp ${ts.toISOString()} precedes previous timestamp ${prevTimestamp.toISOString()}.`,
          );
          ok = false;
        }

        if (ok && (i > 0 || j > 0)) {
          if (!prevSignerNotAfter) {
            atsWarnings.push(
              "Cannot verify renewal-before-expiry: previous TSA signer certificate expiry is missing.",
            );
            ok = false;
          } else if (ts && ts.getTime() > prevSignerNotAfter.getTime()) {
            atsWarnings.push(
              `Renewal timestamp ${ts.toISOString()} is after expiration of previous TSA certificate (${prevSignerNotAfter.toISOString()}).`,
            );
            ok = false;
          }
        }

        details.push({
          chainIndex: i,
          atsIndex: j,
          timestamp: ts,
          valid: ok,
          warnings: atsWarnings,
        });

        if (!ok) return { valid: false, details };

        prevTimestamp = ts;
        prevSignerNotAfter = tsaRes.signerCertificate
          ? tsaRes.signerCertificate.validTo
          : null;
      }
    }

    return { valid: true, details };
  }

  // ---------------- ASN.1 DER I/O (RFC 4998 IMPLICIT TAGS) ----------------

  encode(): Uint8Array {
    // Deduplicate top-level digestAlgorithms preserving order
    const seen = new Set<string>();
    const algIds: Uint8Array[] = [];
    for (const oid of this.digestAlgorithmOids) {
      if (!seen.has(oid)) {
        seen.add(oid);
        algIds.push(derAlgorithmIdentifier(oid, false));
      }
    }

    const atsSeq = encodeArchiveTimeStampSequence(this.chains, this.chains.length);
    return derSequence([derInteger(1), derSequence(algIds), atsSeq]);
  }

  static decode(der: Uint8Array): EvidenceRecord {
    try {
      const seq = parseDer(der);
      if (seq.tag !== TAG_SEQUENCE) {
        throw new InvalidDataError("EvidenceRecord is not a SEQUENCE.");
      }
      const items = seq.children();
      if (items.length < 3) {
        throw new InvalidDataError("EvidenceRecord SEQUENCE too short.");
      }
      if (items[0].tag !== TAG_INTEGER) {
        throw new InvalidDataError("EvidenceRecord missing version INTEGER.");
      }
      const version = decodeIntegerBigInt(items[0].content);
      if (version !== 1n) {
        throw new InvalidDataError(`Unsupported EvidenceRecord version ${version}.`);
      }

      if (items[1].tag !== TAG_SEQUENCE) {
        throw new InvalidDataError("EvidenceRecord missing digestAlgorithms SEQUENCE.");
      }
      const topLevelOids: string[] = [];
      for (const algNode of items[1].children()) {
        if (algNode.tag !== TAG_SEQUENCE) {
          throw new InvalidDataError("EvidenceRecord digestAlgorithm is not a SEQUENCE.");
        }
        const algParts = algNode.children();
        if (algParts.length === 0 || algParts[0].tag !== TAG_OID) {
          throw new InvalidDataError("EvidenceRecord digestAlgorithm missing OID.");
        }
        topLevelOids.push(decodeOid(algParts[0].content));
      }

      // Final untagged element is archiveTimeStampSequence; skip optional [0]/[1] tags
      let atsSeqNode: DerNode | null = null;
      let atsSeqIndex = -1;
      for (let idx = 2; idx < items.length; idx++) {
        if (items[idx].tagClass === 2 && (items[idx].tagNumber === 0 || items[idx].tagNumber === 1)) {
          continue;
        }
        atsSeqNode = items[idx];
        atsSeqIndex = idx;
        break;
      }
      if (!atsSeqNode || atsSeqNode.tag !== TAG_SEQUENCE) {
        throw new InvalidDataError("Missing archiveTimeStampSequence.");
      }
      if (atsSeqIndex !== items.length - 1) {
        throw new InvalidDataError("Unexpected trailing elements in EvidenceRecord SEQUENCE.");
      }
      const chainNodes = atsSeqNode.children();
      if (chainNodes.length === 0) {
        throw new InvalidDataError("archiveTimeStampSequence must not be empty.");
      }

      const chains: ArchiveTimeStampChain[] = [];
      const chainDigestOids: string[] = [];

      for (let cIdx = 0; cIdx < chainNodes.length; cIdx++) {
        const chainSeq = chainNodes[cIdx];
        if (chainSeq.tag !== TAG_SEQUENCE) {
          throw new InvalidDataError("ArchiveTimeStampChain is not a SEQUENCE.");
        }
        const atsNodes = chainSeq.children();
        if (atsNodes.length === 0) {
          throw new InvalidDataError("ArchiveTimeStampChain must not be empty.");
        }

        const atsList: ArchiveTimeStamp[] = [];
        let chainOid: string | null = null;

        for (const atsNode of atsNodes) {
          if (atsNode.tag !== TAG_SEQUENCE) {
            throw new InvalidDataError("ArchiveTimeStamp is not a SEQUENCE.");
          }
          let atsDigestOid: string | null = null;
          let reducedTree: Uint8Array[][] | null = null;
          let tstDer: Uint8Array | null = null;

          const atsFields = atsNode.children();
          for (let fIdx = 0; fIdx < atsFields.length; fIdx++) {
            const field = atsFields[fIdx];
            if (field.tagClass === 2) {
              if (tstDer !== null) {
                throw new InvalidDataError("Unexpected field after ArchiveTimeStamp timeStamp.");
              }
              if (field.tagNumber === 0) {
                // [0] IMPLICIT AlgorithmIdentifier
                const algParts = field.children();
                if (algParts.length === 0 || algParts[0].tag !== TAG_OID) {
                  throw new InvalidDataError("Invalid ATS [0] digestAlgorithm.");
                }
                atsDigestOid = decodeOid(algParts[0].content);
              } else if (field.tagNumber === 1) {
                // [1] IMPLICIT Attributes (ignored)
              } else if (field.tagNumber === 2) {
                // [2] IMPLICIT SEQUENCE OF PartialHashtree
                reducedTree = decodeReducedHashtree(field);
              } else {
                throw new InvalidDataError(
                  `Unexpected context tag [${field.tagNumber}] in ArchiveTimeStamp.`,
                );
              }
              continue;
            }
            if (fIdx !== atsFields.length - 1) {
              throw new InvalidDataError("Unexpected trailing fields in ArchiveTimeStamp.");
            }
            tstDer = Uint8Array.from(field.raw);
          }

          if (!tstDer) {
            throw new InvalidDataError("ATS without timestamp ContentInfo.");
          }

          let derivedOid = atsDigestOid;
          if (!derivedOid) {
            const info = Rfc3161TimestampClient.tryReadTokenInfo(tstDer);
            if (info?.hashAlgorithmOid) {
              derivedOid = info.hashAlgorithmOid;
            }
          }
          if (chainOid && derivedOid && derivedOid !== chainOid) {
            throw new InvalidDataError(
              `Inconsistent digestAlgorithm OID within chain ${cIdx}: expected ${chainOid}, got ${derivedOid}.`,
            );
          }
          chainOid ??= derivedOid;

          atsList.push({
            timeStampToken: tstDer,
            digestAlgorithmOid: atsDigestOid,
            reducedHashtree: reducedTree,
          });
        }

        if (!chainOid) {
          if (cIdx < topLevelOids.length) chainOid = topLevelOids[cIdx];
          else if (topLevelOids.length === 1) chainOid = topLevelOids[0];
          else throw new InvalidDataError(`Cannot determine digestAlgorithm for chain ${cIdx}.`);
        }

        chains.push({ archiveTimeStamps: atsList });
        chainDigestOids.push(chainOid);
      }

      return new EvidenceRecord(chains, chainDigestOids);
    } catch (err) {
      if (err instanceof InvalidDataError) throw err;
      throw new InvalidDataError(`Malformed EvidenceRecord DER: ${(err as Error).message}`);
    }
  }

  static oidForHashAlg = oidForHashAlg;
  static hashAlgForOid = hashAlgForOid;
}

function encodeArchiveTimeStampSequence(
  chains: ArchiveTimeStampChain[],
  chainCount: number,
): Uint8Array {
  const encodedChains: Uint8Array[] = [];
  for (let i = 0; i < chainCount; i++) {
    const chain = chains[i];
    const encodedAtsList: Uint8Array[] = [];

    for (const ats of chain.archiveTimeStamps) {
      const fields: Uint8Array[] = [];

      // [0] IMPLICIT AlgorithmIdentifier OPTIONAL
      if (ats.digestAlgorithmOid) {
        const algIdContent = derAlgorithmIdentifier(ats.digestAlgorithmOid, false);
        // Strip outer SEQUENCE tag+len to re-tag as [0] IMPLICIT constructed (0xA0)
        const inner = parseDer(algIdContent).content;
        fields.push(derContextTag(0, true, inner));
      }

      // [2] IMPLICIT SEQUENCE OF PartialHashtree OPTIONAL
      if (ats.reducedHashtree && ats.reducedHashtree.length > 0) {
        const partials: Uint8Array[] = [];
        for (const partial of ats.reducedHashtree) {
          const octets = partial.map((h) => derOctetString(h));
          partials.push(derSequence(octets));
        }
        fields.push(derContextTag(2, true, concatBytes(partials)));
      }

      // timeStamp ContentInfo (already DER-encoded)
      fields.push(ats.timeStampToken);
      encodedAtsList.push(derSequence(fields));
    }

    encodedChains.push(derSequence(encodedAtsList));
  }
  return derSequence(encodedChains);
}

function decodeReducedHashtree(node: DerNode): Uint8Array[][] {
  const levels: Uint8Array[][] = [];
  for (const levelNode of node.children()) {
    if (levelNode.tag !== TAG_SEQUENCE) {
      throw new InvalidDataError("PartialHashtree is not a SEQUENCE.");
    }
    const hashes: Uint8Array[] = [];
    for (const hNode of levelNode.children()) {
      if (hNode.tag !== TAG_OCTET_STRING) {
        throw new InvalidDataError("PartialHashtree entry is not an OCTET STRING.");
      }
      hashes.push(Uint8Array.from(hNode.content));
    }
    levels.push(hashes);
  }
  return levels;
}

function reduceHashTree(
  leafHash: Uint8Array,
  reducedHashtree: Uint8Array[][] | null,
  hashAlg: HashAlgorithmName,
  warnings: string[],
): { valid: boolean; rootHash: Uint8Array } {
  if (!reducedHashtree || reducedHashtree.length === 0) {
    return { valid: true, rootHash: leafHash };
  }

  let current = leafHash;
  for (let level = 0; level < reducedHashtree.length; level++) {
    const partial = reducedHashtree[level];
    if (partial.length === 0) {
      warnings.push(`PartialHashtree at level ${level} is empty.`);
      return { valid: false, rootHash: new Uint8Array(0) };
    }

    if (level === 0) {
      if (!containsHash(partial, current)) {
        warnings.push("Data object hash is not present in PartialHashtree[0].");
        return { valid: false, rootHash: new Uint8Array(0) };
      }
      if (partial.length === 1) {
        // RFC 4998 §4.2: a single-element PartialHashtree[0] passes the hash through without re-hashing
        current = partial[0];
      } else {
        const sorted = [...partial].sort(compareBytes);
        current = hashData(concatBytes(sorted), hashAlg);
      }
    } else {
      const combined: Uint8Array[] = [];
      let alreadyIncluded = false;
      for (const h of partial) {
        if (fixedTimeEquals(h, current)) alreadyIncluded = true;
        combined.push(h);
      }
      if (!alreadyIncluded) combined.push(current);
      const sorted = combined.sort(compareBytes);
      current = hashData(concatBytes(sorted), hashAlg);
    }
  }

  return { valid: true, rootHash: current };
}

function containsHash(hashes: Uint8Array[], target: Uint8Array): boolean {
  for (const h of hashes) {
    if (fixedTimeEquals(h, target)) return true;
  }
  return false;
}

function containsHashInTree(tree: Uint8Array[][], target: Uint8Array): boolean {
  for (const level of tree) {
    if (containsHash(level, target)) return true;
  }
  return false;
}
