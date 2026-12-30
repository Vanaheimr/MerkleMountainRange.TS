import { sha256 } from "@noble/hashes/sha2.js";
import { fixedTimeEquals } from "../core/hasher.js";
import { InvalidDataError } from "../core/store.js";
import {
  bytesEqual,
  bytesToHex,
  decodeAsn1Time,
  decodeIntegerBigInt,
  decodeOid,
  decodeUnsignedBigInt,
  parseDer,
  TAG_BIT_STRING,
  TAG_BOOLEAN,
  TAG_INTEGER,
  TAG_OCTET_STRING,
  TAG_OID,
  TAG_SEQUENCE,
  TAG_SET,
  utf8Decode,
  type DerNode,
} from "./asn1.js";
import { HybridLocalVerifier, NobleLocalVerifier } from "./localSigner.js";
import {
  type HashAlgorithmName,
  hashData,
  SignatureAlgorithmInfo,
  tryMapHashOid,
} from "./signatureAlgorithm.js";

const OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1";
const OID_MGF1 = "1.2.840.113549.1.1.8";
const OID_RSA_PSS = "1.2.840.113549.1.1.10";
const OID_SHA256_RSA = "1.2.840.113549.1.1.11";
const OID_SHA384_RSA = "1.2.840.113549.1.1.12";
const OID_SHA512_RSA = "1.2.840.113549.1.1.13";
const OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1";
const OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2";
const OID_ECDSA_SHA384 = "1.2.840.10045.4.3.3";
const OID_ECDSA_SHA512 = "1.2.840.10045.4.3.4";
const OID_ED25519 = "1.3.101.112";
const OID_ED448 = "1.3.101.113";

const OID_EXT_SKI = "2.5.29.14";
const OID_EXT_KEY_USAGE = "2.5.29.15";
const OID_EXT_BASIC_CONSTRAINTS = "2.5.29.19";
const OID_EXT_EKU = "2.5.29.37";

export const OID_EKU_TIMESTAMPING = "1.3.6.1.5.5.7.3.8";

export const KEY_USAGE_DIGITAL_SIGNATURE = 0x80;
export const KEY_USAGE_KEY_CERT_SIGN = 0x04;

const KNOWN_EXTENSION_OIDS = new Set([
  OID_EXT_SKI,
  OID_EXT_KEY_USAGE,
  "2.5.29.17", // SubjectAlternativeName
  OID_EXT_BASIC_CONSTRAINTS,
  "2.5.29.31", // CRLDistributionPoints
  "2.5.29.32", // CertificatePolicies
  "2.5.29.35", // AuthorityKeyIdentifier
  OID_EXT_EKU,
  "1.3.6.1.5.5.7.1.1", // AuthorityInfoAccess
]);

const RDN_LABELS: Record<string, string> = {
  "2.5.4.3": "CN",
  "2.5.4.6": "C",
  "2.5.4.7": "L",
  "2.5.4.8": "ST",
  "2.5.4.10": "O",
  "2.5.4.11": "OU",
};

/**
 * Pure-TypeScript parsed X.509 certificate (works in Node & browsers with zero `node:crypto`).
 */
export interface ParsedX509Certificate {
  readonly raw: Uint8Array;
  readonly tbsRaw: Uint8Array;
  readonly signatureAlgorithmOid: string;
  readonly signatureAlgorithmParamsRaw: Uint8Array | null;
  readonly signatureBytes: Uint8Array;
  readonly serialBytes: Uint8Array;
  readonly issuerRaw: Uint8Array;
  readonly subjectRaw: Uint8Array;
  readonly subject: string;
  readonly validFrom: Date;
  readonly validTo: Date;
  readonly spkiDer: Uint8Array;
  readonly ca: boolean;
  readonly pathLenConstraint: number | null;
  readonly keyUsage: number | null;
  readonly extendedKeyUsages: string[];
  readonly unknownCriticalExtensionOids: string[];
  readonly ski: Uint8Array | null;
  readonly fingerprint256: string;
}

export interface ValidateChainOptions {
  readonly requireTsaEku?: boolean;
}

export function parseX509Certificate(der: Uint8Array): ParsedX509Certificate {
  try {
    const root = parseDer(der);
    if (root.tag !== TAG_SEQUENCE) {
      throw new InvalidDataError("X.509 certificate is not a SEQUENCE.");
    }
    const top = root.children();
    if (top.length !== 3) throw new InvalidDataError("X.509 certificate must have 3 fields.");

    const tbsNode = top[0];
    const sigAlgNode = top[1];
    const sigBitStr = top[2];

    if (tbsNode.tag !== TAG_SEQUENCE) {
      throw new InvalidDataError("TBSCertificate is not a SEQUENCE.");
    }
    if (sigAlgNode.tag !== TAG_SEQUENCE) {
      throw new InvalidDataError("Certificate signatureAlgorithm is not a SEQUENCE.");
    }
    if (
      sigBitStr.tag !== TAG_BIT_STRING ||
      sigBitStr.content.length < 1 ||
      sigBitStr.content[0] !== 0
    ) {
      throw new InvalidDataError("Invalid certificate signature BIT STRING.");
    }

    const sigAlgFields = sigAlgNode.children();
    if (sigAlgFields.length === 0 || sigAlgFields[0].tag !== TAG_OID) {
      throw new InvalidDataError("Invalid certificate signatureAlgorithm OID.");
    }
    const sigAlgOid = decodeOid(sigAlgFields[0].content);
    const sigAlgParamsRaw =
      sigAlgFields.length >= 2 ? Uint8Array.from(sigAlgFields[1].raw) : null;
    const signatureBytes = Uint8Array.from(sigBitStr.content.subarray(1));

    const tbs = tbsNode.children();
    if (tbs.length === 0) throw new InvalidDataError("Empty TBSCertificate.");

    let idx = 0;
    if (tbs[0].tagClass === 2 && tbs[0].tagNumber === 0) idx++; // optional [0] version
    if (tbs.length - idx < 6) throw new InvalidDataError("TBSCertificate truncated.");

    const serialNode = tbs[idx++];
    if (serialNode.tag !== TAG_INTEGER) {
      throw new InvalidDataError("TBSCertificate serialNumber is not an INTEGER.");
    }
    const serialBytes = Uint8Array.from(serialNode.content);

    const tbsSigAlgNode = tbs[idx++];
    if (!bytesEqual(sigAlgNode.raw, tbsSigAlgNode.raw)) {
      throw new InvalidDataError(
        "Outer Certificate signatureAlgorithm does not match TBSCertificate signature.",
      );
    }

    const issuerNode = tbs[idx++];
    const validityNode = tbs[idx++];
    const subjectNode = tbs[idx++];
    const spkiNode = tbs[idx++];

    if (issuerNode.tag !== TAG_SEQUENCE || subjectNode.tag !== TAG_SEQUENCE) {
      throw new InvalidDataError("Invalid X.509 Name SEQUENCE.");
    }
    if (validityNode.tag !== TAG_SEQUENCE) {
      throw new InvalidDataError("Invalid certificate Validity SEQUENCE.");
    }
    if (spkiNode.tag !== TAG_SEQUENCE) {
      throw new InvalidDataError("Invalid SubjectPublicKeyInfo SEQUENCE.");
    }

    const valParts = validityNode.children();
    if (valParts.length !== 2) throw new InvalidDataError("Invalid certificate Validity.");
    const validFrom = decodeAsn1Time(valParts[0]);
    const validTo = decodeAsn1Time(valParts[1]);

    let ca = false;
    let pathLenConstraint: number | null = null;
    let keyUsage: number | null = null;
    const extendedKeyUsages: string[] = [];
    const unknownCriticalExtensionOids: string[] = [];
    let ski: Uint8Array | null = null;

    for (let i = idx; i < tbs.length; i++) {
      const f = tbs[i];
      if (f.tagClass === 2 && f.tagNumber === 3) {
        const extWrapper = f.children();
        if (extWrapper.length !== 1 || extWrapper[0].tag !== TAG_SEQUENCE) {
          throw new InvalidDataError("Invalid TBSCertificate extensions wrapper.");
        }
        const exts = extWrapper[0].children();
        for (const ext of exts) {
          if (ext.tag !== TAG_SEQUENCE) {
            throw new InvalidDataError("X.509 Extension is not a SEQUENCE.");
          }
          const ef = ext.children();
          if (ef.length < 2 || ef.length > 3 || ef[0].tag !== TAG_OID) {
            throw new InvalidDataError("Invalid X.509 Extension structure.");
          }
          const extOid = decodeOid(ef[0].content);
          let isCritical = false;
          let valNode: DerNode;
          if (ef.length === 3) {
            if (ef[1].tag !== TAG_BOOLEAN || ef[1].content.length !== 1) {
              throw new InvalidDataError("Invalid X.509 Extension critical flag.");
            }
            isCritical = ef[1].content[0] !== 0;
            valNode = ef[2];
          } else {
            valNode = ef[1];
          }
          if (valNode.tag !== TAG_OCTET_STRING) {
            throw new InvalidDataError("X.509 Extension extnValue is not an OCTET STRING.");
          }
          const valOctets = valNode.content;

          if (extOid === OID_EXT_BASIC_CONSTRAINTS) {
            const bcNode = parseDer(valOctets);
            if (bcNode.tag !== TAG_SEQUENCE) {
              throw new InvalidDataError("BasicConstraints is not a SEQUENCE.");
            }
            const bcFields = bcNode.children();
            let bIdx = 0;
            if (bIdx < bcFields.length && bcFields[bIdx].tag === TAG_BOOLEAN) {
              ca = bcFields[bIdx].content.length > 0 && bcFields[bIdx].content[0] !== 0;
              bIdx++;
            }
            if (bIdx < bcFields.length && bcFields[bIdx].tag === TAG_INTEGER) {
              const pl = decodeIntegerBigInt(bcFields[bIdx].content);
              if (pl < 0n || pl > BigInt(Number.MAX_SAFE_INTEGER)) {
                throw new InvalidDataError(`Invalid BasicConstraints pathLenConstraint: ${pl}.`);
              }
              pathLenConstraint = Number(pl);
            }
          } else if (extOid === OID_EXT_KEY_USAGE) {
            const kuNode = parseDer(valOctets);
            if (kuNode.tag !== TAG_BIT_STRING || kuNode.content.length < 1) {
              throw new InvalidDataError("KeyUsage is not a valid BIT STRING.");
            }
            const unusedBits = kuNode.content[0];
            if (unusedBits > 7) {
              throw new InvalidDataError("Invalid unused bits in KeyUsage BIT STRING.");
            }
            if (kuNode.content.length === 1) {
              keyUsage = 0;
            } else {
              let byte0 = kuNode.content[1];
              if (kuNode.content.length === 2 && unusedBits > 0) {
                byte0 &= (0xff << unusedBits) & 0xff;
              }
              keyUsage = byte0;
            }
          } else if (extOid === OID_EXT_EKU) {
            const ekuNode = parseDer(valOctets);
            if (ekuNode.tag !== TAG_SEQUENCE) {
              throw new InvalidDataError("ExtendedKeyUsage is not a SEQUENCE.");
            }
            for (const oidNode of ekuNode.children()) {
              if (oidNode.tag !== TAG_OID) {
                throw new InvalidDataError("ExtendedKeyUsage element is not an OID.");
              }
              extendedKeyUsages.push(decodeOid(oidNode.content));
            }
          } else if (extOid === OID_EXT_SKI) {
            const skiNode = parseDer(valOctets);
            if (skiNode.tag !== TAG_OCTET_STRING) {
              throw new InvalidDataError("SubjectKeyIdentifier is not an OCTET STRING.");
            }
            ski = Uint8Array.from(skiNode.content);
          } else if (isCritical && !KNOWN_EXTENSION_OIDS.has(extOid)) {
            unknownCriticalExtensionOids.push(extOid);
          }
        }
      }
    }

    const rawCopy = Uint8Array.from(der);
    return {
      raw: rawCopy,
      tbsRaw: Uint8Array.from(tbsNode.raw),
      signatureAlgorithmOid: sigAlgOid,
      signatureAlgorithmParamsRaw: sigAlgParamsRaw,
      signatureBytes,
      serialBytes,
      issuerRaw: Uint8Array.from(issuerNode.raw),
      subjectRaw: Uint8Array.from(subjectNode.raw),
      subject: formatName(subjectNode),
      validFrom,
      validTo,
      spkiDer: Uint8Array.from(spkiNode.raw),
      ca,
      pathLenConstraint,
      keyUsage,
      extendedKeyUsages,
      unknownCriticalExtensionOids,
      ski,
      fingerprint256: bytesToHex(sha256(rawCopy)).toUpperCase(),
    };
  } catch (err) {
    if (err instanceof InvalidDataError) throw err;
    throw new InvalidDataError(`Malformed X.509 certificate: ${(err as Error).message}`);
  }
}

function formatName(nameNode: DerNode): string {
  const parts: string[] = [];
  for (const rdn of nameNode.children()) {
    if (rdn.tag !== TAG_SET) continue;
    for (const atv of rdn.children()) {
      const f = atv.children();
      if (f.length < 2 || f[0].tag !== TAG_OID) continue;
      const oid = decodeOid(f[0].content);
      const label = RDN_LABELS[oid] ?? oid;
      const val = utf8Decode(f[1].content);
      parts.push(`${label}=${val}`);
    }
  }
  return parts.join(", ");
}

/**
 * Verifies a signature over `data` using an X.509 SPKI DER public key and signature algorithm OID.
 * Supports ECDSA, Ed25519, Ed448, ML-DSA, SLH-DSA, Hybrid (VHRHYB01), AND RSA PKCS#1 v1.5 / PSS.
 */
export function verifySignatureWithSpki(
  spkiDer: Uint8Array,
  sigAlgOid: string,
  cmsDigestAlg: HashAlgorithmName | null,
  data: Uint8Array,
  signature: Uint8Array,
  sigAlgParamsRaw?: Uint8Array | null,
): boolean {
  try {
    const mappedAlg = SignatureAlgorithmInfo.fromOid(sigAlgOid);
    if (mappedAlg && SignatureAlgorithmInfo.isHybrid(mappedAlg)) {
      return HybridLocalVerifier.fromSpkiDer(spkiDer, sigAlgOid).verify(data, signature);
    }

    if (
      sigAlgOid === OID_ECDSA_SHA256 ||
      sigAlgOid === OID_ECDSA_SHA384 ||
      sigAlgOid === OID_ECDSA_SHA512 ||
      sigAlgOid === OID_ED25519 ||
      sigAlgOid === OID_ED448 ||
      sigAlgOid.startsWith("2.16.840.1.101.3.4.3.")
    ) {
      return NobleLocalVerifier.fromSpkiDer(spkiDer, sigAlgOid).verify(data, signature);
    }

    if (sigAlgOid === OID_EC_PUBLIC_KEY) {
      return NobleLocalVerifier.fromSpkiDer(spkiDer).verify(data, signature);
    }

    if (
      sigAlgOid === OID_SHA256_RSA ||
      sigAlgOid === OID_SHA384_RSA ||
      sigAlgOid === OID_SHA512_RSA ||
      sigAlgOid === OID_RSA_ENCRYPTION
    ) {
      const hashAlg: HashAlgorithmName =
        sigAlgOid === OID_SHA256_RSA
          ? "SHA256"
          : sigAlgOid === OID_SHA384_RSA
            ? "SHA384"
            : sigAlgOid === OID_SHA512_RSA
              ? "SHA512"
              : (cmsDigestAlg ?? "SHA256");
      return verifyRsaPkcs1v15(spkiDer, hashAlg, data, signature);
    }

    if (sigAlgOid === OID_RSA_PSS) {
      const pssParams = parseRsaPssParams(sigAlgParamsRaw ?? null, cmsDigestAlg);
      if (!pssParams) return false;
      return verifyRsaPss(
        spkiDer,
        pssParams.hashAlg,
        pssParams.mgf1HashAlg,
        pssParams.saltLength,
        data,
        signature,
      );
    }

    // Fallback: auto-detect from SPKI
    return NobleLocalVerifier.fromSpkiDer(spkiDer).verify(data, signature);
  } catch {
    return false;
  }
}

/**
 * Validates an X.509 certificate chain from `leaf` up to one of `trustAnchors`
 * at `verificationTime` using pure-TS ASN.1 & `@noble/*` signature verification.
 */
export function validateCertificateChain(
  leaf: ParsedX509Certificate,
  verificationTime: Date,
  trustAnchors: ParsedX509Certificate[],
  extraCandidates: ParsedX509Certificate[] = [],
  warnings: string[] = [],
  options: ValidateChainOptions = {},
): boolean {
  if (trustAnchors.length === 0) return true;

  const isValidAt = (cert: ParsedX509Certificate): boolean =>
    verificationTime.getTime() >= cert.validFrom.getTime() &&
    verificationTime.getTime() <= cert.validTo.getTime();

  const checkCriticalExtensions = (cert: ParsedX509Certificate): boolean => {
    if (cert.unknownCriticalExtensionOids.length > 0) {
      warnings.push(
        `Certificate '${cert.subject}' contains unrecognized critical extension(s): ${cert.unknownCriticalExtensionOids.join(", ")}.`,
      );
      return false;
    }
    return true;
  };

  if (!checkCriticalExtensions(leaf)) return false;

  if (!isValidAt(leaf)) {
    warnings.push(
      `Certificate '${leaf.subject}' is not valid at ${verificationTime.toISOString()} (${leaf.validFrom.toISOString()} .. ${leaf.validTo.toISOString()}).`,
    );
    return false;
  }

  if (leaf.keyUsage !== null && (leaf.keyUsage & KEY_USAGE_DIGITAL_SIGNATURE) === 0) {
    warnings.push(
      `Leaf certificate '${leaf.subject}' KeyUsage does not include digitalSignature.`,
    );
    return false;
  }

  if (options.requireTsaEku && !leaf.extendedKeyUsages.includes(OID_EKU_TIMESTAMPING)) {
    warnings.push(
      `TSA certificate '${leaf.subject}' is missing required ExtendedKeyUsage id-kp-timeStamping (${OID_EKU_TIMESTAMPING}).`,
    );
    return false;
  }

  const checkIssuerConstraints = (
    issuer: ParsedX509Certificate,
    intermediatesBelow: number,
  ): boolean => {
    if (!checkCriticalExtensions(issuer)) return false;
    if (!issuer.ca) {
      warnings.push(`Issuing certificate '${issuer.subject}' does not have BasicConstraints cA=true.`);
      return false;
    }
    if (issuer.keyUsage !== null && (issuer.keyUsage & KEY_USAGE_KEY_CERT_SIGN) === 0) {
      warnings.push(`Issuing CA '${issuer.subject}' KeyUsage does not include keyCertSign.`);
      return false;
    }
    if (issuer.pathLenConstraint !== null && intermediatesBelow > issuer.pathLenConstraint) {
      warnings.push(
        `Issuing CA '${issuer.subject}' pathLenConstraint (${issuer.pathLenConstraint}) violated by ${intermediatesBelow} intermediate CA(s).`,
      );
      return false;
    }
    return true;
  };

  const visited = new Set<string>();
  let current = leaf;
  let intermediatesBelow = 0;

  for (let depth = 0; depth < 10; depth++) {
    if (visited.has(current.fingerprint256)) break;
    visited.add(current.fingerprint256);

    // Direct match to trust anchor
    for (const anchor of trustAnchors) {
      if (anchor.fingerprint256 === current.fingerprint256) {
        if (!checkCriticalExtensions(anchor)) return false;
        if (!isValidAt(anchor)) {
          warnings.push(
            `Trust anchor '${anchor.subject}' expired at ${verificationTime.toISOString()}.`,
          );
          return false;
        }
        return true;
      }
    }

    // Directly issued by a trust anchor
    for (const anchor of trustAnchors) {
      if (
        bytesEqual(current.issuerRaw, anchor.subjectRaw) &&
        verifySignatureWithSpki(
          anchor.spkiDer,
          current.signatureAlgorithmOid,
          null,
          current.tbsRaw,
          current.signatureBytes,
          current.signatureAlgorithmParamsRaw,
        )
      ) {
        if (!isValidAt(anchor)) {
          warnings.push(
            `Trust anchor '${anchor.subject}' not valid at ${verificationTime.toISOString()}.`,
          );
          return false;
        }
        if (!checkIssuerConstraints(anchor, intermediatesBelow)) {
          return false;
        }
        return true;
      }
    }

    // Step through intermediate CA in extraCandidates
    let nextIssuer: ParsedX509Certificate | null = null;
    for (const cand of extraCandidates) {
      if (visited.has(cand.fingerprint256)) continue;
      if (
        bytesEqual(current.issuerRaw, cand.subjectRaw) &&
        verifySignatureWithSpki(
          cand.spkiDer,
          current.signatureAlgorithmOid,
          null,
          current.tbsRaw,
          current.signatureBytes,
          current.signatureAlgorithmParamsRaw,
        )
      ) {
        if (!isValidAt(cand)) {
          warnings.push(
            `Intermediate CA '${cand.subject}' not valid at ${verificationTime.toISOString()}.`,
          );
          return false;
        }
        if (!checkIssuerConstraints(cand, intermediatesBelow)) {
          return false;
        }
        nextIssuer = cand;
        break;
      }
    }
    if (!nextIssuer) break;
    current = nextIssuer;
    intermediatesBelow++;
  }

  warnings.push(
    `Certificate '${leaf.subject}' could not be chained to any provided trust anchor.`,
  );
  return false;
}

// ---------------- Pure-BigInt RSA Verification (for RSA-signed RFC 3161 TSA tokens) ----------------

const MIN_RSA_MODULUS_BITS = 2048;

const DIGEST_INFO_PREFIXES: Record<HashAlgorithmName, Uint8Array> = {
  SHA256: hexToBytes("3031300d060960864801650304020105000420"),
  SHA384: hexToBytes("3041300d060960864801650304020205000430"),
  SHA512: hexToBytes("3051300d060960864801650304020305000440"),
  "SHA3-256": hexToBytes("3031300d060960864801650304020805000420"),
  "SHA3-384": hexToBytes("3041300d060960864801650304020905000430"),
  "SHA3-512": hexToBytes("3051300d060960864801650304020a05000440"),
};

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function parseRsaSpki(spkiDer: Uint8Array): { n: bigint; e: bigint; k: number } {
  const spki = parseDer(spkiDer).children();
  if (spki.length !== 2 || spki[1].tag !== TAG_BIT_STRING || spki[1].content.length < 2) {
    throw new InvalidDataError("Invalid RSA SPKI.");
  }
  const bitStr = spki[1].content;
  if (bitStr[0] !== 0) throw new InvalidDataError("Invalid RSA SPKI BIT STRING.");
  const rsaKey = parseDer(bitStr.subarray(1)).children();
  if (rsaKey.length !== 2 || rsaKey[0].tag !== TAG_INTEGER || rsaKey[1].tag !== TAG_INTEGER) {
    throw new InvalidDataError("Invalid RSAPublicKey.");
  }
  const n = decodeUnsignedBigInt(rsaKey[0].content);
  const e = decodeUnsignedBigInt(rsaKey[1].content);
  const modulusBits = n.toString(2).length;
  if (modulusBits < MIN_RSA_MODULUS_BITS) {
    throw new InvalidDataError(
      `RSA modulus too small (${modulusBits} bits < ${MIN_RSA_MODULUS_BITS} bits).`,
    );
  }
  if (e < 3n || (e & 1n) === 0n || e >= n) {
    throw new InvalidDataError("Invalid RSA public exponent.");
  }
  const k = Math.ceil(modulusBits / 8);
  return { n, e, k };
}

function parseRsaPssParams(
  paramsRaw: Uint8Array | null,
  fallbackDigest: HashAlgorithmName | null,
): { hashAlg: HashAlgorithmName; mgf1HashAlg: HashAlgorithmName; saltLength: number | null } | null {
  if (!paramsRaw) {
    const h = fallbackDigest ?? "SHA256";
    return { hashAlg: h, mgf1HashAlg: h, saltLength: null };
  }

  const seq = parseDer(paramsRaw);
  if (seq.tag !== TAG_SEQUENCE) return null;

  let hashAlg: HashAlgorithmName | null = null;
  let mgf1HashAlg: HashAlgorithmName | null = null;
  let saltLength: number = 20; // RFC 4055 default when omitted

  for (const field of seq.children()) {
    if (field.tagClass !== 2) return null;
    if (field.tagNumber === 0) {
      // [0] HashAlgorithm ::= AlgorithmIdentifier
      const algSeq = field.children();
      if (algSeq.length !== 1 || algSeq[0].tag !== TAG_SEQUENCE) return null;
      const parts = algSeq[0].children();
      if (parts.length === 0 || parts[0].tag !== TAG_OID) return null;
      const mapped = tryMapHashOid(decodeOid(parts[0].content));
      if (!mapped) return null;
      hashAlg = mapped;
    } else if (field.tagNumber === 1) {
      // [1] MaskGenAlgorithm ::= AlgorithmIdentifier (must be MGF1)
      const mgfSeq = field.children();
      if (mgfSeq.length !== 1 || mgfSeq[0].tag !== TAG_SEQUENCE) return null;
      const parts = mgfSeq[0].children();
      if (parts.length < 2 || parts[0].tag !== TAG_OID) return null;
      if (decodeOid(parts[0].content) !== OID_MGF1) return null;
      const innerParts = parts[1].children();
      if (innerParts.length === 0 || innerParts[0].tag !== TAG_OID) return null;
      const mapped = tryMapHashOid(decodeOid(innerParts[0].content));
      if (!mapped) return null;
      mgf1HashAlg = mapped;
    } else if (field.tagNumber === 2) {
      // [2] saltLength INTEGER
      const intNodes = field.children();
      if (intNodes.length !== 1 || intNodes[0].tag !== TAG_INTEGER) return null;
      const sl = decodeIntegerBigInt(intNodes[0].content);
      if (sl < 0n || sl > 1024n) return null;
      saltLength = Number(sl);
    } else if (field.tagNumber === 3) {
      // [3] trailerField INTEGER (must be 1)
      const intNodes = field.children();
      if (intNodes.length !== 1 || intNodes[0].tag !== TAG_INTEGER) return null;
      if (decodeIntegerBigInt(intNodes[0].content) !== 1n) return null;
    } else {
      return null;
    }
  }

  // RFC 4055 defaults omitted [0]/[1] to SHA-1, which is not permitted here
  if (!hashAlg || !mgf1HashAlg) return null;
  return { hashAlg, mgf1HashAlg, saltLength };
}

function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = base % mod;
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) result = (result * b) % mod;
    e >>= 1n;
    b = (b * b) % mod;
  }
  return result;
}

function bigIntToFixedBytes(v: bigint, len: number): Uint8Array {
  const out = new Uint8Array(len);
  let x = v;
  for (let i = len - 1; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

function verifyRsaPkcs1v15(
  spkiDer: Uint8Array,
  hashAlg: HashAlgorithmName,
  data: Uint8Array,
  signature: Uint8Array,
): boolean {
  const { n, e, k } = parseRsaSpki(spkiDer);
  if (signature.length !== k) return false;
  const s = decodeUnsignedBigInt(signature);
  if (s >= n) return false;
  const em = bigIntToFixedBytes(modPow(s, e, n), k);

  const digest = hashData(data, hashAlg);
  const prefix = DIGEST_INFO_PREFIXES[hashAlg];
  const tLen = prefix.length + digest.length;
  if (k < tLen + 11) return false;

  const expected = new Uint8Array(k);
  expected[0] = 0x00;
  expected[1] = 0x01;
  expected.fill(0xff, 2, k - tLen - 1);
  expected[k - tLen - 1] = 0x00;
  expected.set(prefix, k - tLen);
  expected.set(digest, k - digest.length);
  return fixedTimeEquals(em, expected);
}

function verifyRsaPss(
  spkiDer: Uint8Array,
  hashAlg: HashAlgorithmName,
  mgf1HashAlg: HashAlgorithmName,
  expectedSaltLength: number | null,
  data: Uint8Array,
  signature: Uint8Array,
): boolean {
  const { n, e, k } = parseRsaSpki(spkiDer);
  if (signature.length !== k) return false;
  const s = decodeUnsignedBigInt(signature);
  if (s >= n) return false;
  const em = bigIntToFixedBytes(modPow(s, e, n), k);

  const mHash = hashData(data, hashAlg);
  const hLen = mHash.length;
  const emBits = n.toString(2).length - 1;
  const emLen = Math.ceil(emBits / 8);
  if (emLen !== k || em[emLen - 1] !== 0xbc) return false;

  const maskedDbLen = emLen - hLen - 1;
  if (maskedDbLen < 1) return false;
  const maskedDb = em.subarray(0, maskedDbLen);
  const h = em.subarray(maskedDbLen, maskedDbLen + hLen);

  // MGF1 using mgf1HashAlg
  const dbMask = new Uint8Array(maskedDbLen);
  let off = 0;
  for (let ctr = 0; off < maskedDbLen; ctr++) {
    const seed = new Uint8Array(hLen + 4);
    seed.set(h, 0);
    new DataView(seed.buffer).setUint32(hLen, ctr, false);
    const blk = hashData(seed, mgf1HashAlg);
    const take = Math.min(blk.length, maskedDbLen - off);
    dbMask.set(blk.subarray(0, take), off);
    off += take;
  }

  const db = new Uint8Array(maskedDbLen);
  for (let i = 0; i < maskedDbLen; i++) db[i] = maskedDb[i] ^ dbMask[i];
  const topZeroBits = 8 * emLen - emBits;
  if (topZeroBits > 0) db[0] &= 0xff >>> topZeroBits;

  let psEnd = 0;
  while (psEnd < db.length && db[psEnd] === 0x00) psEnd++;
  if (psEnd >= db.length || db[psEnd] !== 0x01) return false;
  const salt = db.subarray(psEnd + 1);
  if (expectedSaltLength !== null && salt.length !== expectedSaltLength) {
    return false;
  }

  const mPrime = new Uint8Array(8 + hLen + salt.length);
  mPrime.set(mHash, 8);
  mPrime.set(salt, 8 + hLen);
  return fixedTimeEquals(hashData(mPrime, hashAlg), h);
}
