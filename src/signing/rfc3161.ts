import fs from "node:fs";
import { fixedTimeEquals } from "../core/hasher.js";
import { InvalidDataError } from "../core/store.js";
import {
  bytesEqual,
  bytesToHex,
  decodeGeneralizedTime,
  decodeIntegerBigInt,
  decodeOid,
  derAlgorithmIdentifier,
  derBoolean,
  derInteger,
  derIntegerFromUnsignedBytes,
  derOctetString,
  derOid,
  derSequence,
  derWrap,
  parseDer,
  parsePemBlocks,
  randomBytes,
  TAG_INTEGER,
  TAG_OCTET_STRING,
  TAG_OID,
  TAG_SEQUENCE,
  TAG_SET,
  type DerNode,
} from "./asn1.js";
import {
  type HashAlgorithmName,
  hashData,
  oidForHashAlg,
  tryMapHashOid,
} from "./signatureAlgorithm.js";
import {
  type ParsedX509Certificate,
  parseX509Certificate,
  validateCertificateChain,
  verifySignatureWithSpki,
} from "./x509.js";

const OID_SIGNED_DATA = "1.2.840.113549.1.7.2";
const OID_TST_INFO = "1.2.840.113549.1.9.16.1.4";
const OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4";

export interface TsaVerifyResult {
  readonly valid: boolean;
  readonly timestamp: Date | null;
  readonly signerCertificate: ParsedX509Certificate | null;
  readonly warnings: string[];
}

export interface TsaTokenInfo {
  readonly hashAlgorithmOid: string;
  readonly hashedMessage: Uint8Array;
  readonly timestamp: Date;
  readonly serialNumber: bigint;
  readonly nonce: bigint | null;
  readonly tstInfoDer: Uint8Array;
  readonly certificates: ParsedX509Certificate[];
  readonly signerCertificate: ParsedX509Certificate | null;
  readonly signerInfo: ParsedSignerInfo | null;
}

interface ParsedSignerInfo {
  readonly sidType: "issuerAndSerial" | "ski";
  readonly issuerDer?: Uint8Array;
  readonly serialBytes?: Uint8Array;
  readonly ski?: Uint8Array;
  readonly digestAlgOid: string;
  readonly signedAttrsRaw?: Uint8Array;
  readonly signedAttrsNodes?: DerNode[];
  readonly sigAlgOid: string;
  readonly signature: Uint8Array;
}

export { validateCertificateChain };

/**
 * HTTP client and pure-TS offline verifier for RFC 3161 Timestamp Authorities.
 */
export class Rfc3161TimestampClient {
  readonly tsaUrl: string;
  readonly timeoutMs: number;

  constructor(tsaUrl: string, timeoutMs = 30_000) {
    this.tsaUrl = tsaUrl;
    this.timeoutMs = timeoutMs;
  }

  async requestToken(
    data: Uint8Array,
    hashAlgorithm: HashAlgorithmName = "SHA256",
    options: { requestSignerCertificates?: boolean; requestedPolicyOid?: string; signal?: AbortSignal } = {},
  ): Promise<Uint8Array> {
    const hash = hashData(data, hashAlgorithm);
    return this.requestTokenForHash(hash, hashAlgorithm, options);
  }

  async requestTokenForHash(
    hash: Uint8Array,
    hashAlgorithm: HashAlgorithmName = "SHA256",
    options: { requestSignerCertificates?: boolean; requestedPolicyOid?: string; signal?: AbortSignal } = {},
  ): Promise<Uint8Array> {
    const reqCert = options.requestSignerCertificates ?? true;
    const nonceBytes = randomBytes(8);
    nonceBytes[0] &= 0x7f;
    if (nonceBytes.every((b) => b === 0)) nonceBytes[7] = 1;
    const expectedNonce = BigInt("0x" + bytesToHex(nonceBytes));

    const hashOid = oidForHashAlg(hashAlgorithm);
    const msgImprint = derSequence([derAlgorithmIdentifier(hashOid, true), derOctetString(hash)]);
    const reqFields: Uint8Array[] = [derInteger(1), msgImprint];
    if (options.requestedPolicyOid) {
      reqFields.push(derOid(options.requestedPolicyOid));
    }
    reqFields.push(derIntegerFromUnsignedBytes(nonceBytes));
    if (reqCert) {
      reqFields.push(derBoolean(true));
    }
    const reqDer = derSequence(reqFields);

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    const onOuterAbort = () => controller.abort();
    options.signal?.addEventListener("abort", onOuterAbort, { once: true });

    let respBytes: Uint8Array;
    try {
      const resp = await fetch(this.tsaUrl, {
        method: "POST",
        headers: { "Content-Type": "application/timestamp-query" },
        body: Uint8Array.from(reqDer),
        signal: controller.signal,
      });
      if (!resp.ok) {
        throw new Error(`TSA HTTP error ${resp.status} ${resp.statusText}`);
      }
      const ct = resp.headers.get("content-type")?.split(";")[0].trim().toLowerCase();
      if (ct !== "application/timestamp-reply") {
        throw new InvalidDataError(`TSA returned wrong content-type: ${ct}`);
      }
      respBytes = new Uint8Array(await resp.arrayBuffer());
    } finally {
      clearTimeout(timer);
      options.signal?.removeEventListener("abort", onOuterAbort);
    }

    return extractTokenFromTimeStampResp(respBytes, expectedNonce);
  }

  static verifyToken(
    tokenDer: Uint8Array,
    originalData: Uint8Array,
    options: {
      hashAlgorithm?: HashAlgorithmName | null;
      trustAnchors?: ParsedX509Certificate[] | null;
      extraCandidates?: ParsedX509Certificate[] | null;
    } = {},
  ): TsaVerifyResult {
    const warnings: string[] = [];
    const parsed = parseTimeStampToken(tokenDer, options.extraCandidates ?? [], warnings);
    if (!parsed) {
      return { valid: false, timestamp: null, signerCertificate: null, warnings };
    }

    const effectiveHash = resolveHashAlg(parsed.hashAlgorithmOid, options.hashAlgorithm, warnings);
    if (!effectiveHash) {
      return { valid: false, timestamp: null, signerCertificate: null, warnings };
    }

    const dataHash = hashData(originalData, effectiveHash);
    return verifyParsedTokenForHash(
      parsed,
      dataHash,
      options.trustAnchors ?? null,
      options.extraCandidates ?? [],
      warnings,
    );
  }

  static verifyTokenForHash(
    tokenDer: Uint8Array,
    expectedHash: Uint8Array,
    options: {
      hashAlgorithm?: HashAlgorithmName | null;
      trustAnchors?: ParsedX509Certificate[] | null;
      extraCandidates?: ParsedX509Certificate[] | null;
    } = {},
  ): TsaVerifyResult {
    const warnings: string[] = [];
    const parsed = parseTimeStampToken(tokenDer, options.extraCandidates ?? [], warnings);
    if (!parsed) {
      return { valid: false, timestamp: null, signerCertificate: null, warnings };
    }

    const effectiveHash = resolveHashAlg(parsed.hashAlgorithmOid, options.hashAlgorithm, warnings);
    if (!effectiveHash) {
      return { valid: false, timestamp: null, signerCertificate: null, warnings };
    }

    return verifyParsedTokenForHash(
      parsed,
      expectedHash,
      options.trustAnchors ?? null,
      options.extraCandidates ?? [],
      warnings,
    );
  }

  static tryReadTokenInfo(
    tokenDer: Uint8Array,
  ): {
    timestamp: Date;
    signerCertificate: ParsedX509Certificate | null;
    hashAlgorithmOid: string;
  } | null {
    const parsed = parseTimeStampToken(tokenDer, [], []);
    if (!parsed) return null;
    return {
      timestamp: parsed.timestamp,
      signerCertificate: parsed.signerCertificate,
      hashAlgorithmOid: parsed.hashAlgorithmOid,
    };
  }

  static parseTrustAnchorsFromPem(pem: string): ParsedX509Certificate[] {
    const blocks = parsePemBlocks(pem);
    const certs: ParsedX509Certificate[] = [];
    for (const b of blocks) {
      if (b.type === "CERTIFICATE" || b.type === "X509 CERTIFICATE") {
        certs.push(parseX509Certificate(b.der));
      }
    }
    return certs;
  }

  static loadTrustAnchorsFromPem(pemBundlePath: string): ParsedX509Certificate[] {
    return Rfc3161TimestampClient.parseTrustAnchorsFromPem(fs.readFileSync(pemBundlePath, "utf8"));
  }
}

function resolveHashAlg(
  tokenHashOid: string,
  explicit: HashAlgorithmName | null | undefined,
  warnings: string[],
): HashAlgorithmName | null {
  if (explicit) return explicit;
  const mapped = tryMapHashOid(tokenHashOid);
  if (mapped) return mapped;
  warnings.push(`Unsupported hash algorithm in TSA token: ${tokenHashOid}`);
  return null;
}

function extractTokenFromTimeStampResp(respBytes: Uint8Array, expectedNonce: bigint): Uint8Array {
  const root = parseDer(respBytes);
  if (root.tag !== TAG_SEQUENCE) throw new InvalidDataError("TimeStampResp is not a SEQUENCE.");
  const items = root.children();
  if (items.length < 1) throw new InvalidDataError("Empty TimeStampResp.");

  const pkiStatusInfo = items[0].children();
  if (pkiStatusInfo.length < 1 || pkiStatusInfo[0].tag !== TAG_INTEGER) {
    throw new InvalidDataError("Invalid PKIStatusInfo.");
  }
  const status = decodeIntegerBigInt(pkiStatusInfo[0].content);
  if (status !== 0n && status !== 1n) {
    throw new InvalidDataError(`TSA rejected request with PKIStatus ${status}.`);
  }
  if (items.length < 2) {
    throw new InvalidDataError("TimeStampResp missing timeStampToken.");
  }

  const tokenDer = Uint8Array.from(items[1].raw);
  const parsed = parseTimeStampToken(tokenDer, [], []);
  if (!parsed) throw new InvalidDataError("Invalid timeStampToken in TSA response.");
  if (parsed.nonce !== null && parsed.nonce !== expectedNonce) {
    throw new InvalidDataError("TSA response nonce mismatch.");
  }
  return tokenDer;
}

function parseTimeStampToken(
  tokenDer: Uint8Array,
  extraCandidates: ParsedX509Certificate[],
  warnings: string[],
): TsaTokenInfo | null {
  try {
    const contentInfo = parseDer(tokenDer);
    if (contentInfo.tag !== TAG_SEQUENCE) {
      warnings.push("Token decoding failed: not a ContentInfo SEQUENCE.");
      return null;
    }
    const ciChildren = contentInfo.children();
    if (ciChildren.length < 2 || ciChildren[0].tag !== TAG_OID) {
      warnings.push("Token decoding failed: invalid ContentInfo.");
      return null;
    }
    const contentType = decodeOid(ciChildren[0].content);
    if (contentType !== OID_SIGNED_DATA) {
      warnings.push(`Token decoding failed: expected SignedData OID, got ${contentType}.`);
      return null;
    }
    if (ciChildren[1].tagClass !== 2 || ciChildren[1].tagNumber !== 0) {
      warnings.push("Token decoding failed: missing [0] SignedData content.");
      return null;
    }

    const signedData = parseDer(ciChildren[1].content);
    if (signedData.tag !== TAG_SEQUENCE) {
      warnings.push("Token decoding failed: SignedData is not a SEQUENCE.");
      return null;
    }
    const sdFields = signedData.children();
    if (sdFields.length < 4) {
      warnings.push("Token decoding failed: SignedData too short.");
      return null;
    }

    const encap = sdFields[2].children();
    if (encap.length < 2 || encap[0].tag !== TAG_OID) {
      warnings.push("Token decoding failed: invalid encapContentInfo.");
      return null;
    }
    const eContentType = decodeOid(encap[0].content);
    if (eContentType !== OID_TST_INFO) {
      warnings.push(`Token decoding failed: expected TSTInfo OID, got ${eContentType}.`);
      return null;
    }
    const eContentWrapper = encap[1].children();
    if (eContentWrapper.length < 1 || eContentWrapper[0].tag !== TAG_OCTET_STRING) {
      warnings.push("Token decoding failed: missing TSTInfo OCTET STRING.");
      return null;
    }
    const tstInfoDer = eContentWrapper[0].content;

    const tstInfo = parseDer(tstInfoDer);
    if (tstInfo.tag !== TAG_SEQUENCE) {
      warnings.push("Token decoding failed: TSTInfo not a SEQUENCE.");
      return null;
    }
    const tstFields = tstInfo.children();
    if (tstFields.length < 5) {
      warnings.push("Token decoding failed: TSTInfo too short.");
      return null;
    }

    const msgImprint = tstFields[2].children();
    if (msgImprint.length !== 2 || msgImprint[1].tag !== TAG_OCTET_STRING) {
      warnings.push("Token decoding failed: invalid MessageImprint.");
      return null;
    }
    const hashAlgSeq = msgImprint[0].children();
    const hashAlgorithmOid = decodeOid(hashAlgSeq[0].content);
    const hashedMessage = Uint8Array.from(msgImprint[1].content);
    const serialNumber = decodeIntegerBigInt(tstFields[3].content);
    const timestamp = decodeGeneralizedTime(tstFields[4].content);

    let nonce: bigint | null = null;
    for (let i = 5; i < tstFields.length; i++) {
      if (tstFields[i].tag === TAG_INTEGER) {
        nonce = decodeIntegerBigInt(tstFields[i].content);
        break;
      }
    }

    const certificates: ParsedX509Certificate[] = [];
    let signerInfosNode: DerNode | null = null;
    for (let i = 3; i < sdFields.length; i++) {
      const f = sdFields[i];
      if (f.tagClass === 2 && f.tagNumber === 0) {
        for (const certNode of f.children()) {
          try {
            certificates.push(parseX509Certificate(certNode.raw));
          } catch {
            // ignore non-X.509 certificate choices
          }
        }
      } else if (f.tag === TAG_SET) {
        signerInfosNode = f;
      }
    }

    let signerInfo: ParsedSignerInfo | null = null;
    if (signerInfosNode) {
      const sis = signerInfosNode.children();
      if (sis.length > 0) {
        signerInfo = parseSignerInfo(sis[0]);
      }
    }

    const allCerts = [...certificates, ...extraCandidates];
    const signerCertificate = signerInfo ? matchSignerCert(signerInfo, allCerts) : null;

    return {
      hashAlgorithmOid,
      hashedMessage,
      timestamp,
      serialNumber,
      nonce,
      tstInfoDer,
      certificates,
      signerCertificate,
      signerInfo,
    };
  } catch (err) {
    warnings.push(`Token decoding failed: ${(err as Error).message}`);
    return null;
  }
}

function parseSignerInfo(node: DerNode): ParsedSignerInfo {
  const fields = node.children();
  if (fields.length < 5) throw new InvalidDataError("SignerInfo too short.");

  let idx = 1; // skip version
  const sidNode = fields[idx++];
  let sidType: "issuerAndSerial" | "ski";
  let issuerDer: Uint8Array | undefined;
  let serialBytes: Uint8Array | undefined;
  let ski: Uint8Array | undefined;

  if (sidNode.tag === TAG_SEQUENCE) {
    sidType = "issuerAndSerial";
    const sidParts = sidNode.children();
    issuerDer = sidParts[0].raw;
    serialBytes = sidParts[1].content;
  } else if (sidNode.tagClass === 2 && sidNode.tagNumber === 0) {
    sidType = "ski";
    ski = sidNode.content;
  } else {
    throw new InvalidDataError("Unsupported SignerIdentifier.");
  }

  const digestAlgOid = decodeOid(fields[idx++].children()[0].content);

  let signedAttrsRaw: Uint8Array | undefined;
  let signedAttrsNodes: DerNode[] | undefined;
  if (idx < fields.length && fields[idx].tagClass === 2 && fields[idx].tagNumber === 0) {
    signedAttrsRaw = fields[idx].content;
    signedAttrsNodes = fields[idx].children();
    idx++;
  }

  const sigAlgOid = decodeOid(fields[idx++].children()[0].content);
  const signature = Uint8Array.from(fields[idx++].content);

  return {
    sidType,
    issuerDer,
    serialBytes,
    ski,
    digestAlgOid,
    signedAttrsRaw,
    signedAttrsNodes,
    sigAlgOid,
    signature,
  };
}

function normalizeSerial(bytes: Uint8Array): Uint8Array {
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0) start++;
  return bytes.subarray(start);
}

function matchSignerCert(
  si: ParsedSignerInfo,
  certs: ParsedX509Certificate[],
): ParsedX509Certificate | null {
  for (const cert of certs) {
    if (si.sidType === "issuerAndSerial" && si.issuerDer && si.serialBytes) {
      if (
        bytesEqual(cert.issuerRaw, si.issuerDer) &&
        bytesEqual(normalizeSerial(cert.serialBytes), normalizeSerial(si.serialBytes))
      ) {
        return cert;
      }
    } else if (si.sidType === "ski" && si.ski && cert.ski) {
      if (bytesEqual(cert.ski, si.ski)) {
        return cert;
      }
    }
  }
  return certs.length === 1 ? certs[0] : null;
}

function verifyParsedTokenForHash(
  parsed: TsaTokenInfo,
  expectedHash: Uint8Array,
  trustAnchors: ParsedX509Certificate[] | null,
  extraCandidates: ParsedX509Certificate[],
  warnings: string[],
): TsaVerifyResult {
  if (!fixedTimeEquals(parsed.hashedMessage, expectedHash)) {
    warnings.push("Token signature verification against data hash failed (messageImprint mismatch).");
    return { valid: false, timestamp: null, signerCertificate: null, warnings };
  }

  if (!parsed.signerInfo) {
    warnings.push("Token has no SignerInfo.");
    return { valid: false, timestamp: null, signerCertificate: null, warnings };
  }

  if (!parsed.signerCertificate) {
    warnings.push("Token signature verification failed: signer certificate not found.");
    return { valid: false, timestamp: null, signerCertificate: null, warnings };
  }

  const si = parsed.signerInfo;
  const digestAlg = tryMapHashOid(si.digestAlgOid);
  if (!digestAlg) {
    warnings.push(`Unsupported CMS digest algorithm OID: ${si.digestAlgOid}`);
    return { valid: false, timestamp: null, signerCertificate: null, warnings };
  }

  let dataToVerify: Uint8Array;
  if (si.signedAttrsRaw && si.signedAttrsNodes) {
    const computedDigest = hashData(parsed.tstInfoDer, digestAlg);
    let foundMd = false;
    for (const attr of si.signedAttrsNodes) {
      const parts = attr.children();
      if (parts.length >= 2 && decodeOid(parts[0].content) === OID_MESSAGE_DIGEST) {
        const vals = parts[1].children();
        if (vals.length >= 1 && vals[0].tag === TAG_OCTET_STRING) {
          if (!fixedTimeEquals(vals[0].content, computedDigest)) {
            warnings.push("CMS signedAttrs messageDigest mismatch.");
            return { valid: false, timestamp: null, signerCertificate: null, warnings };
          }
          foundMd = true;
          break;
        }
      }
    }
    if (!foundMd) {
      warnings.push("CMS signedAttrs missing messageDigest attribute.");
      return { valid: false, timestamp: null, signerCertificate: null, warnings };
    }
    dataToVerify = derWrap(TAG_SET, si.signedAttrsRaw);
  } else {
    dataToVerify = parsed.tstInfoDer;
  }

  const sigOk = verifySignatureWithSpki(
    parsed.signerCertificate.spkiDer,
    si.sigAlgOid,
    digestAlg,
    dataToVerify,
    si.signature,
  );
  if (!sigOk) {
    warnings.push("Token signature verification against data hash failed.");
    return { valid: false, timestamp: null, signerCertificate: null, warnings };
  }

  const nb = parsed.signerCertificate.validFrom;
  const na = parsed.signerCertificate.validTo;
  if (parsed.timestamp.getTime() < nb.getTime() || parsed.timestamp.getTime() > na.getTime()) {
    warnings.push(
      `TSA signer certificate not valid at timestamp ${parsed.timestamp.toISOString()} (${nb.toISOString()} .. ${na.toISOString()}).`,
    );
    return { valid: false, timestamp: null, signerCertificate: null, warnings };
  }

  if (trustAnchors && trustAnchors.length > 0) {
    const allExtras = [...parsed.certificates, ...extraCandidates];
    const chainOk = validateCertificateChain(
      parsed.signerCertificate,
      parsed.timestamp,
      trustAnchors,
      allExtras,
      warnings,
    );
    if (!chainOk) {
      return { valid: false, timestamp: null, signerCertificate: null, warnings };
    }
  }

  return {
    valid: true,
    timestamp: parsed.timestamp,
    signerCertificate: parsed.signerCertificate,
    warnings,
  };
}
