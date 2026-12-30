import { ed25519 } from "@noble/curves/ed25519.js";
import { ed448 } from "@noble/curves/ed448.js";
import { p256, p384, p521 } from "@noble/curves/nist.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import {
  slh_dsa_sha2_128f,
  slh_dsa_sha2_128s,
  slh_dsa_sha2_192f,
  slh_dsa_sha2_192s,
  slh_dsa_sha2_256f,
  slh_dsa_sha2_256s,
} from "@noble/post-quantum/slh-dsa.js";
import { InvalidDataError } from "../core/store.js";
import {
  asciiEncode,
  bytesEqual,
  decodeOid,
  derAlgorithmIdentifier,
  derBitString,
  derContextTag,
  derInteger,
  derOctetString,
  derOid,
  derSequence,
  encodePem,
  parseDer,
  parsePemBlocks,
  randomBytes,
  TAG_BIT_STRING,
  TAG_OCTET_STRING,
  TAG_SEQUENCE,
  type DerNode,
} from "./asn1.js";
import { SignatureAlgorithm, SignatureAlgorithmInfo } from "./signatureAlgorithm.js";

/** Pluggable local verifier — counterpart to LocalSigner. */
export interface LocalVerifier {
  readonly algorithmOid: string;
  verify(data: Uint8Array, signature: Uint8Array): boolean;
}

/**
 * Pluggable local signer. Implementations may back onto software keys,
 * HSM, TPM, PKCS#11, or cloud KMS.
 */
export interface LocalSigner {
  readonly algorithmOid: string;
  readonly certificateDer: Uint8Array | null;
  sign(data: Uint8Array): Uint8Array;
  signAsync(data: Uint8Array, signal?: AbortSignal): Promise<Uint8Array>;
  toVerifier(): LocalVerifier;
  close?(): void;
}

const OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1";
const OID_SECP256R1 = "1.2.840.10045.3.1.7";
const OID_SECP384R1 = "1.3.132.0.34";
const OID_SECP521R1 = "1.3.132.0.35";

function ecdsaCurveInfo(alg: SignatureAlgorithm) {
  switch (alg) {
    case SignatureAlgorithm.EcdsaP256Sha256:
      return { curve: p256, curveOid: OID_SECP256R1, scalarLen: 32 };
    case SignatureAlgorithm.EcdsaP384Sha384:
      return { curve: p384, curveOid: OID_SECP384R1, scalarLen: 48 };
    case SignatureAlgorithm.EcdsaP521Sha512:
      return { curve: p521, curveOid: OID_SECP521R1, scalarLen: 66 };
    default:
      throw new Error(`${alg} is not an ECDSA algorithm.`);
  }
}

function mlDsaImpl(alg: SignatureAlgorithm) {
  switch (alg) {
    case SignatureAlgorithm.MlDsa44:
      return ml_dsa44;
    case SignatureAlgorithm.MlDsa65:
      return ml_dsa65;
    case SignatureAlgorithm.MlDsa87:
      return ml_dsa87;
    default:
      throw new Error(`${alg} is not an ML-DSA algorithm.`);
  }
}

function slhDsaImpl(alg: SignatureAlgorithm) {
  switch (alg) {
    case SignatureAlgorithm.SlhDsaSha2_128s:
      return { impl: slh_dsa_sha2_128s, n: 16 };
    case SignatureAlgorithm.SlhDsaSha2_128f:
      return { impl: slh_dsa_sha2_128f, n: 16 };
    case SignatureAlgorithm.SlhDsaSha2_192s:
      return { impl: slh_dsa_sha2_192s, n: 24 };
    case SignatureAlgorithm.SlhDsaSha2_192f:
      return { impl: slh_dsa_sha2_192f, n: 24 };
    case SignatureAlgorithm.SlhDsaSha2_256s:
      return { impl: slh_dsa_sha2_256s, n: 32 };
    case SignatureAlgorithm.SlhDsaSha2_256f:
      return { impl: slh_dsa_sha2_256f, n: 32 };
    default:
      throw new Error(`${alg} is not an SLH-DSA algorithm.`);
  }
}

function padLeft(bytes: Uint8Array, targetLen: number): Uint8Array {
  if (bytes.length === targetLen) return Uint8Array.from(bytes);
  if (bytes.length > targetLen) {
    // Strip leading zero bytes if present
    let start = 0;
    while (bytes.length - start > targetLen && bytes[start] === 0) start++;
    if (bytes.length - start !== targetLen) {
      throw new InvalidDataError(`Key scalar length ${bytes.length} exceeds ${targetLen}.`);
    }
    return Uint8Array.from(bytes.subarray(start));
  }
  const out = new Uint8Array(targetLen);
  out.set(bytes, targetLen - bytes.length);
  return out;
}

function detectAlgFromAlgId(algNode: DerNode): SignatureAlgorithm {
  const fields = algNode.children();
  if (fields.length === 0) throw new InvalidDataError("Empty AlgorithmIdentifier.");
  const oid = decodeOid(fields[0].content);
  if (oid === OID_EC_PUBLIC_KEY && fields.length >= 2) {
    const curveOid = decodeOid(fields[1].content);
    if (curveOid === OID_SECP256R1) return SignatureAlgorithm.EcdsaP256Sha256;
    if (curveOid === OID_SECP384R1) return SignatureAlgorithm.EcdsaP384Sha384;
    if (curveOid === OID_SECP521R1) return SignatureAlgorithm.EcdsaP521Sha512;
    throw new Error(`Unsupported EC curve OID: ${curveOid}`);
  }
  const alg = SignatureAlgorithmInfo.fromOid(oid);
  if (!alg) throw new Error(`Unsupported key OID: ${oid}`);
  return alg;
}

/**
 * Pure-TypeScript local verifier powered by `@noble/curves` and `@noble/post-quantum`.
 * Works identically in Node.js (20+), Deno, Bun, and web browsers.
 */
export class NobleLocalVerifier implements LocalVerifier {
  readonly algorithm: SignatureAlgorithm;
  readonly algorithmOid: string;
  readonly publicKeyBytes: Uint8Array;

  constructor(algorithm: SignatureAlgorithm, publicKeyBytes: Uint8Array) {
    this.algorithm = algorithm;
    this.algorithmOid = SignatureAlgorithmInfo.getOid(algorithm);
    this.publicKeyBytes = Uint8Array.from(publicKeyBytes);
  }

  verify(data: Uint8Array, signature: Uint8Array): boolean {
    try {
      if (SignatureAlgorithmInfo.isEcdsa(this.algorithm)) {
        const { curve } = ecdsaCurveInfo(this.algorithm);
        return curve.verify(signature, data, this.publicKeyBytes, {
          prehash: true,
          format: "der",
          lowS: false,
        });
      }
      if (this.algorithm === SignatureAlgorithm.Ed25519) {
        return ed25519.verify(signature, data, this.publicKeyBytes);
      }
      if (this.algorithm === SignatureAlgorithm.Ed448) {
        return ed448.verify(signature, data, this.publicKeyBytes);
      }
      if (SignatureAlgorithmInfo.isMlDsa(this.algorithm)) {
        return mlDsaImpl(this.algorithm).verify(signature, data, this.publicKeyBytes);
      }
      if (SignatureAlgorithmInfo.isSlhDsa(this.algorithm)) {
        return slhDsaImpl(this.algorithm).impl.verify(signature, data, this.publicKeyBytes);
      }
      return false;
    } catch {
      return false;
    }
  }

  exportPublicKeyDer(): Uint8Array {
    if (SignatureAlgorithmInfo.isEcdsa(this.algorithm)) {
      const { curveOid } = ecdsaCurveInfo(this.algorithm);
      const algId = derSequence([derOid(OID_EC_PUBLIC_KEY), derOid(curveOid)]);
      return derSequence([algId, derBitString(this.publicKeyBytes)]);
    }
    return derSequence([
      derAlgorithmIdentifier(this.algorithmOid, false),
      derBitString(this.publicKeyBytes),
    ]);
  }

  exportPublicKeyPem(): string {
    return encodePem("PUBLIC KEY", this.exportPublicKeyDer());
  }

  static fromSpkiDer(der: Uint8Array, expectedOid?: string): NobleLocalVerifier {
    const seq = parseDer(der);
    if (seq.tag !== TAG_SEQUENCE) throw new InvalidDataError("Invalid SPKI DER.");
    const fields = seq.children();
    if (fields.length !== 2 || fields[1].tag !== TAG_BIT_STRING || fields[1].content.length < 1) {
      throw new InvalidDataError("Invalid SPKI structure.");
    }
    if (fields[1].content[0] !== 0) {
      throw new InvalidDataError("Unexpected unused bits in SPKI BIT STRING.");
    }
    const detected = detectAlgFromAlgId(fields[0]);
    if (SignatureAlgorithmInfo.isHybrid(detected)) {
      throw new InvalidDataError(
        `SPKI contains hybrid algorithm ${detected}; use HybridLocalVerifier or LocalVerifierFactory.`,
      );
    }
    if (expectedOid) {
      const exp = SignatureAlgorithmInfo.fromOid(expectedOid);
      if (!exp) throw new Error(`Unknown signature algorithm OID: ${expectedOid}`);
      if (detected !== exp) {
        throw new InvalidDataError(
          `SPKI public key algorithm ${detected} does not match expected ${exp} (${expectedOid}).`,
        );
      }
    }
    const pubBytes = Uint8Array.from(fields[1].content.subarray(1));
    return new NobleLocalVerifier(detected, pubBytes);
  }

  static fromSpkiPem(pem: string, expectedOid?: string): NobleLocalVerifier {
    const blocks = parsePemBlocks(pem);
    const pubBlock = blocks.find((b) => b.type === "PUBLIC KEY");
    if (!pubBlock) throw new InvalidDataError("Missing PUBLIC KEY PEM block.");
    return NobleLocalVerifier.fromSpkiDer(pubBlock.der, expectedOid);
  }
}

/**
 * Pure-TypeScript local signer powered by `@noble/curves` and `@noble/post-quantum`.
 * Supports all 14 algorithms (ECDSA P-256/384/521, Ed25519, Ed448, ML-DSA-44/65/87,
 * SLH-DSA-SHA2-128s/f/192s/f/256s/f) with full PKCS#8/SPKI PEM interoperability.
 */
export class NobleLocalSigner implements LocalSigner {
  readonly algorithm: SignatureAlgorithm;
  readonly algorithmOid: string;
  private readonly secretKeyBytes: Uint8Array;
  readonly publicKeyBytes: Uint8Array;
  readonly certificateDer: Uint8Array | null;
  /** Optional 32-byte seed for ML-DSA RFC 9881 compact PKCS#8 export. */
  private readonly mlDsaSeed: Uint8Array | null;

  constructor(params: {
    algorithm: SignatureAlgorithm;
    secretKeyBytes: Uint8Array;
    publicKeyBytes: Uint8Array;
    certificateDer?: Uint8Array | null;
    mlDsaSeed?: Uint8Array | null;
  }) {
    this.algorithm = params.algorithm;
    this.algorithmOid = SignatureAlgorithmInfo.getOid(params.algorithm);
    this.secretKeyBytes = Uint8Array.from(params.secretKeyBytes);
    this.publicKeyBytes = Uint8Array.from(params.publicKeyBytes);
    this.certificateDer = params.certificateDer ? Uint8Array.from(params.certificateDer) : null;
    this.mlDsaSeed = params.mlDsaSeed ? Uint8Array.from(params.mlDsaSeed) : null;
  }

  /** Zeroizes secret key material in memory. */
  close(): void {
    this.secretKeyBytes.fill(0);
    this.mlDsaSeed?.fill(0);
  }

  sign(data: Uint8Array): Uint8Array {
    if (SignatureAlgorithmInfo.isEcdsa(this.algorithm)) {
      const { curve } = ecdsaCurveInfo(this.algorithm);
      return curve.sign(data, this.secretKeyBytes, { prehash: true, format: "der" });
    }
    if (this.algorithm === SignatureAlgorithm.Ed25519) {
      return ed25519.sign(data, this.secretKeyBytes);
    }
    if (this.algorithm === SignatureAlgorithm.Ed448) {
      return ed448.sign(data, this.secretKeyBytes);
    }
    if (SignatureAlgorithmInfo.isMlDsa(this.algorithm)) {
      return mlDsaImpl(this.algorithm).sign(data, this.secretKeyBytes);
    }
    if (SignatureAlgorithmInfo.isSlhDsa(this.algorithm)) {
      return slhDsaImpl(this.algorithm).impl.sign(data, this.secretKeyBytes);
    }
    throw new Error(`Unsupported signature algorithm: ${this.algorithm}`);
  }

  signAsync(data: Uint8Array, signal?: AbortSignal): Promise<Uint8Array> {
    if (signal?.aborted) {
      const err =
        signal.reason instanceof Error
          ? signal.reason
          : new Error(typeof signal.reason === "string" ? signal.reason : "Operation aborted.");
      return Promise.reject(err);
    }
    return Promise.resolve(this.sign(data));
  }

  toVerifier(): NobleLocalVerifier {
    return new NobleLocalVerifier(this.algorithm, this.publicKeyBytes);
  }

  exportPrivateKeyDer(): Uint8Array {
    if (SignatureAlgorithmInfo.isEcdsa(this.algorithm)) {
      const { curveOid } = ecdsaCurveInfo(this.algorithm);
      const algId = derSequence([derOid(OID_EC_PUBLIC_KEY), derOid(curveOid)]);
      const ecPriv = derSequence([
        derInteger(1),
        derOctetString(this.secretKeyBytes),
        derContextTag(1, true, derBitString(this.publicKeyBytes)),
      ]);
      return derSequence([derInteger(0), algId, derOctetString(ecPriv)]);
    }

    if (this.algorithm === SignatureAlgorithm.Ed25519 || this.algorithm === SignatureAlgorithm.Ed448) {
      return derSequence([
        derInteger(0),
        derAlgorithmIdentifier(this.algorithmOid, false),
        derOctetString(derOctetString(this.secretKeyBytes)),
      ]);
    }

    if (SignatureAlgorithmInfo.isMlDsa(this.algorithm)) {
      // RFC 9881: [0] IMPLICIT 32-byte seed when available, otherwise OCTET STRING expandedKey
      const inner = this.mlDsaSeed
        ? derContextTag(0, false, this.mlDsaSeed)
        : derOctetString(this.secretKeyBytes);
      return derSequence([
        derInteger(0),
        derAlgorithmIdentifier(this.algorithmOid, false),
        derOctetString(inner),
      ]);
    }

    if (SignatureAlgorithmInfo.isSlhDsa(this.algorithm)) {
      // RFC 9909: raw 4*n bytes directly inside PKCS#8 privateKey OCTET STRING
      return derSequence([
        derInteger(0),
        derAlgorithmIdentifier(this.algorithmOid, false),
        derOctetString(this.secretKeyBytes),
      ]);
    }

    throw new Error(`Unsupported algorithm for PKCS#8 export: ${this.algorithm}`);
  }

  exportPrivateKeyPem(): string {
    return encodePem("PRIVATE KEY", this.exportPrivateKeyDer());
  }

  exportPublicKeyDer(): Uint8Array {
    return this.toVerifier().exportPublicKeyDer();
  }

  exportPublicKeyPem(): string {
    return this.toVerifier().exportPublicKeyPem();
  }

  static generate(
    algorithm: SignatureAlgorithm = SignatureAlgorithm.EcdsaP256Sha256,
  ): NobleLocalSigner {
    if (SignatureAlgorithmInfo.isEcdsa(algorithm)) {
      const { curve } = ecdsaCurveInfo(algorithm);
      const { secretKey } = curve.keygen();
      const publicKey = curve.getPublicKey(secretKey, false); // uncompressed SEC1 for SPKI
      return new NobleLocalSigner({
        algorithm,
        secretKeyBytes: secretKey,
        publicKeyBytes: publicKey,
      });
    }

    if (algorithm === SignatureAlgorithm.Ed25519) {
      const { secretKey, publicKey } = ed25519.keygen();
      return new NobleLocalSigner({
        algorithm,
        secretKeyBytes: secretKey,
        publicKeyBytes: publicKey,
      });
    }

    if (algorithm === SignatureAlgorithm.Ed448) {
      const { secretKey, publicKey } = ed448.keygen();
      return new NobleLocalSigner({
        algorithm,
        secretKeyBytes: secretKey,
        publicKeyBytes: publicKey,
      });
    }

    if (SignatureAlgorithmInfo.isMlDsa(algorithm)) {
      const seed = randomBytes(32);
      const { secretKey, publicKey } = mlDsaImpl(algorithm).keygen(seed);
      return new NobleLocalSigner({
        algorithm,
        secretKeyBytes: secretKey,
        publicKeyBytes: publicKey,
        mlDsaSeed: seed,
      });
    }

    if (SignatureAlgorithmInfo.isSlhDsa(algorithm)) {
      const { impl } = slhDsaImpl(algorithm);
      const { secretKey, publicKey } = impl.keygen();
      return new NobleLocalSigner({
        algorithm,
        secretKeyBytes: secretKey,
        publicKeyBytes: publicKey,
      });
    }

    throw new Error(`Unsupported signature algorithm: ${algorithm}`);
  }

  static fromPkcs8Der(
    der: Uint8Array,
    options: { expectedAlgorithm?: SignatureAlgorithm | null; certificateDer?: Uint8Array | null } = {},
  ): NobleLocalSigner {
    const seq = parseDer(der);
    if (seq.tag !== TAG_SEQUENCE) throw new InvalidDataError("Invalid PKCS#8 DER.");
    const fields = seq.children();
    if (fields.length < 3 || fields[2].tag !== TAG_OCTET_STRING) {
      throw new InvalidDataError("Invalid PKCS#8 structure.");
    }

    const detected = detectAlgFromAlgId(fields[1]);
    if (SignatureAlgorithmInfo.isHybrid(detected)) {
      throw new InvalidDataError(
        `PKCS#8 contains hybrid algorithm ${detected}; use HybridLocalSigner or LocalSignerFactory.`,
      );
    }
    if (options.expectedAlgorithm && detected !== options.expectedAlgorithm) {
      throw new Error(
        `PEM key algorithm ${detected} does not match expected ${options.expectedAlgorithm}.`,
      );
    }
    const alg = detected;

    const privOctets = fields[2].content;

    if (SignatureAlgorithmInfo.isEcdsa(alg)) {
      const { curve, scalarLen } = ecdsaCurveInfo(alg);
      const ecSeq = parseDer(privOctets);
      if (ecSeq.tag !== TAG_SEQUENCE) throw new InvalidDataError("Invalid ECPrivateKey.");
      const ecFields = ecSeq.children();
      if (ecFields.length < 2 || ecFields[1].tag !== TAG_OCTET_STRING) {
        throw new InvalidDataError("Missing EC private key octets.");
      }
      const secretKey = padLeft(ecFields[1].content, scalarLen);
      const publicKey = curve.getPublicKey(secretKey, false);
      return new NobleLocalSigner({
        algorithm: alg,
        secretKeyBytes: secretKey,
        publicKeyBytes: publicKey,
        certificateDer: options.certificateDer ?? null,
      });
    }

    if (alg === SignatureAlgorithm.Ed25519) {
      let raw = privOctets;
      if (raw.length !== 32) {
        const inner = parseDer(raw);
        if (inner.tag !== TAG_OCTET_STRING || inner.content.length !== 32) {
          throw new InvalidDataError("Invalid Ed25519 PKCS#8 key.");
        }
        raw = inner.content;
      }
      return new NobleLocalSigner({
        algorithm: alg,
        secretKeyBytes: raw,
        publicKeyBytes: ed25519.getPublicKey(raw),
        certificateDer: options.certificateDer ?? null,
      });
    }

    if (alg === SignatureAlgorithm.Ed448) {
      let raw = privOctets;
      if (raw.length !== 57) {
        const inner = parseDer(raw);
        if (inner.tag !== TAG_OCTET_STRING || inner.content.length !== 57) {
          throw new InvalidDataError("Invalid Ed448 PKCS#8 key.");
        }
        raw = inner.content;
      }
      return new NobleLocalSigner({
        algorithm: alg,
        secretKeyBytes: raw,
        publicKeyBytes: ed448.getPublicKey(raw),
        certificateDer: options.certificateDer ?? null,
      });
    }

    if (SignatureAlgorithmInfo.isMlDsa(alg)) {
      const impl = mlDsaImpl(alg);
      let seed: Uint8Array | null = null;
      let secretKey: Uint8Array;
      let publicKey: Uint8Array;

      if (privOctets.length === 32) {
        seed = privOctets;
        const kp = impl.keygen(seed);
        secretKey = kp.secretKey;
        publicKey = kp.publicKey;
      } else if (privOctets.length === impl.lengths.secretKey) {
        secretKey = privOctets;
        publicKey = impl.getPublicKey(secretKey);
      } else {
        const inner = parseDer(privOctets);
        if (inner.tagClass === 2 && inner.tagNumber === 0 && inner.content.length === 32) {
          // RFC 9881 [0] IMPLICIT seed
          seed = inner.content;
          const kp = impl.keygen(seed);
          secretKey = kp.secretKey;
          publicKey = kp.publicKey;
        } else if (inner.tag === TAG_OCTET_STRING && inner.content.length === impl.lengths.secretKey) {
          // RFC 9881 expandedKey OCTET STRING
          secretKey = inner.content;
          publicKey = impl.getPublicKey(secretKey);
        } else if (inner.tag === TAG_SEQUENCE) {
          // RFC 9881 both { seed, expandedKey }
          const parts = inner.children();
          if (parts.length >= 1 && parts[0].tag === TAG_OCTET_STRING && parts[0].content.length === 32) {
            seed = parts[0].content;
            const kp = impl.keygen(seed);
            secretKey = kp.secretKey;
            publicKey = kp.publicKey;
          } else {
            throw new InvalidDataError("Invalid ML-DSA PKCS#8 SEQUENCE.");
          }
        } else {
          throw new InvalidDataError(`Unsupported ML-DSA PKCS#8 inner format (len=${privOctets.length}).`);
        }
      }

      return new NobleLocalSigner({
        algorithm: alg,
        secretKeyBytes: secretKey,
        publicKeyBytes: publicKey,
        certificateDer: options.certificateDer ?? null,
        mlDsaSeed: seed,
      });
    }

    if (SignatureAlgorithmInfo.isSlhDsa(alg)) {
      const { impl, n } = slhDsaImpl(alg);
      let raw = privOctets;
      if (raw.length !== 4 * n) {
        const inner = parseDer(raw);
        if (inner.tag === TAG_OCTET_STRING && inner.content.length === 4 * n) {
          raw = inner.content;
        }
      }
      if (raw.length !== 4 * n) {
        throw new InvalidDataError(`Invalid SLH-DSA private key length ${raw.length} (expected ${4 * n}).`);
      }
      return new NobleLocalSigner({
        algorithm: alg,
        secretKeyBytes: raw,
        publicKeyBytes: impl.getPublicKey(raw),
        certificateDer: options.certificateDer ?? null,
      });
    }

    throw new Error(`Unsupported algorithm: ${alg}`);
  }

  static fromPkcs8Pem(
    pem: string,
    options: { expectedAlgorithm?: SignatureAlgorithm | null; certificateDer?: Uint8Array | null } = {},
  ): NobleLocalSigner {
    const blocks = parsePemBlocks(pem);
    const privBlock = blocks.find((b) => b.type === "PRIVATE KEY");
    if (privBlock) {
      return NobleLocalSigner.fromPkcs8Der(privBlock.der, options);
    }
    // Also support SEC1 "EC PRIVATE KEY" PEM
    const ecBlock = blocks.find((b) => b.type === "EC PRIVATE KEY");
    if (ecBlock) {
      const ecSeq = parseDer(ecBlock.der);
      if (ecSeq.tag !== TAG_SEQUENCE) throw new InvalidDataError("Invalid SEC1 EC PRIVATE KEY.");
      const ecFields = ecSeq.children();
      if (ecFields.length < 2 || ecFields[1].tag !== TAG_OCTET_STRING) {
        throw new InvalidDataError("Missing EC private key octets in SEC1 key.");
      }
      let detectedAlg: SignatureAlgorithm | null = null;
      for (const f of ecFields) {
        if (f.tagClass === 2 && f.tagNumber === 0) {
          const inner = f.children();
          if (inner.length === 0) throw new InvalidDataError("Empty SEC1 curve parameters.");
          const curveOid = decodeOid(inner[0].content);
          if (curveOid === OID_SECP256R1) detectedAlg = SignatureAlgorithm.EcdsaP256Sha256;
          else if (curveOid === OID_SECP384R1) detectedAlg = SignatureAlgorithm.EcdsaP384Sha384;
          else if (curveOid === OID_SECP521R1) detectedAlg = SignatureAlgorithm.EcdsaP521Sha512;
        }
      }
      if (detectedAlg && options.expectedAlgorithm && detectedAlg !== options.expectedAlgorithm) {
        throw new Error(
          `PEM key algorithm ${detectedAlg} does not match expected ${options.expectedAlgorithm}.`,
        );
      }
      const alg = detectedAlg ?? options.expectedAlgorithm ?? null;
      if (!alg || !SignatureAlgorithmInfo.isEcdsa(alg)) {
        throw new InvalidDataError("Cannot determine curve from SEC1 EC PRIVATE KEY.");
      }
      const { curve, scalarLen } = ecdsaCurveInfo(alg);
      const secretKey = padLeft(ecFields[1].content, scalarLen);
      return new NobleLocalSigner({
        algorithm: alg,
        secretKeyBytes: secretKey,
        publicKeyBytes: curve.getPublicKey(secretKey, false),
        certificateDer: options.certificateDer ?? null,
      });
    }
    throw new InvalidDataError("Missing PRIVATE KEY PEM block.");
  }
}

// ---------------- Hybrid (Classical + Post-Quantum) Signatures (VHRHYB01) ----------------

const HYBRID_MAGIC = asciiEncode("VHRHYB01");

/**
 * Computes the domain-separated hybrid pre-image per SPEC.md §5.3:
 *   M' = ASCII("VHRHYB01") || uint16_be(len(hybridOid)) || ASCII(hybridOid) || SHA-512(message)
 */
export function buildHybridPreImage(hybridOid: string, message: Uint8Array): Uint8Array {
  const oidBytes = asciiEncode(hybridOid);
  if (oidBytes.length > 0xffff) {
    throw new RangeError(`Hybrid OID too long (${oidBytes.length} bytes).`);
  }
  const digest = sha512(message);
  const out = new Uint8Array(HYBRID_MAGIC.length + 2 + oidBytes.length + digest.length);
  const dv = new DataView(out.buffer, out.byteOffset, out.byteLength);
  let pos = 0;
  out.set(HYBRID_MAGIC, pos);
  pos += HYBRID_MAGIC.length;
  dv.setUint16(pos, oidBytes.length, false);
  pos += 2;
  out.set(oidBytes, pos);
  pos += oidBytes.length;
  out.set(digest, pos);
  return out;
}

/**
 * Pure-TypeScript hybrid (Classical + Post-Quantum) verifier implementing VHRHYB01.
 * Both classical and post-quantum component signatures MUST verify over the domain-separated pre-image.
 */
export class HybridLocalVerifier implements LocalVerifier {
  readonly algorithm: SignatureAlgorithm;
  readonly algorithmOid: string;
  readonly classicalVerifier: NobleLocalVerifier;
  readonly pqcVerifier: NobleLocalVerifier;

  constructor(
    algorithm: SignatureAlgorithm,
    classicalVerifier: NobleLocalVerifier,
    pqcVerifier: NobleLocalVerifier,
  ) {
    const components = SignatureAlgorithmInfo.getHybridComponents(algorithm);
    if (classicalVerifier.algorithm !== components.classical) {
      throw new InvalidDataError(
        `Hybrid ${algorithm} requires classical ${components.classical}, got ${classicalVerifier.algorithm}.`,
      );
    }
    if (pqcVerifier.algorithm !== components.pqc) {
      throw new InvalidDataError(
        `Hybrid ${algorithm} requires PQC ${components.pqc}, got ${pqcVerifier.algorithm}.`,
      );
    }
    this.algorithm = algorithm;
    this.algorithmOid = SignatureAlgorithmInfo.getOid(algorithm);
    this.classicalVerifier = classicalVerifier;
    this.pqcVerifier = pqcVerifier;
  }

  verify(data: Uint8Array, signature: Uint8Array): boolean {
    try {
      if (signature.length < 16) return false;
      if (!bytesEqual(signature.subarray(0, 8), HYBRID_MAGIC)) return false;

      const dv = new DataView(signature.buffer, signature.byteOffset, signature.byteLength);
      const classicalLen = dv.getUint32(8, false);
      const classicalEnd = 12 + classicalLen;
      if (classicalLen === 0 || classicalEnd + 4 > signature.length) return false;

      const pqcLen = dv.getUint32(classicalEnd, false);
      const pqcStart = classicalEnd + 4;
      const pqcEnd = pqcStart + pqcLen;
      if (pqcLen === 0 || pqcEnd !== signature.length) return false;

      const sigClassical = signature.subarray(12, classicalEnd);
      const sigPqc = signature.subarray(pqcStart, pqcEnd);
      const mPrime = buildHybridPreImage(this.algorithmOid, data);

      const classicalOk = this.classicalVerifier.verify(mPrime, sigClassical);
      const pqcOk = this.pqcVerifier.verify(mPrime, sigPqc);
      return classicalOk && pqcOk;
    } catch {
      return false;
    }
  }

  exportPublicKeyDer(): Uint8Array {
    const composite = derSequence([
      derOctetString(this.classicalVerifier.exportPublicKeyDer()),
      derOctetString(this.pqcVerifier.exportPublicKeyDer()),
    ]);
    return derSequence([derAlgorithmIdentifier(this.algorithmOid, false), derBitString(composite)]);
  }

  exportPublicKeyPem(): string {
    return encodePem("PUBLIC KEY", this.exportPublicKeyDer());
  }

  static fromSpkiDer(der: Uint8Array, expectedOid?: string): HybridLocalVerifier {
    const seq = parseDer(der);
    if (seq.tag !== TAG_SEQUENCE) throw new InvalidDataError("Invalid hybrid SPKI DER.");
    const fields = seq.children();
    if (fields.length !== 2 || fields[1].tag !== TAG_BIT_STRING || fields[1].content.length < 1) {
      throw new InvalidDataError("Invalid hybrid SPKI structure.");
    }
    if (fields[1].content[0] !== 0) {
      throw new InvalidDataError("Unexpected unused bits in hybrid SPKI BIT STRING.");
    }
    const detected = detectAlgFromAlgId(fields[0]);
    if (!SignatureAlgorithmInfo.isHybrid(detected)) {
      throw new InvalidDataError(`SPKI algorithm ${detected} is not a hybrid algorithm.`);
    }
    if (expectedOid) {
      const exp = SignatureAlgorithmInfo.fromOid(expectedOid);
      if (!exp) throw new Error(`Unknown signature algorithm OID: ${expectedOid}`);
      if (detected !== exp) {
        throw new InvalidDataError(
          `Hybrid SPKI algorithm ${detected} does not match expected ${exp} (${expectedOid}).`,
        );
      }
    }
    const { classical, pqc } = SignatureAlgorithmInfo.getHybridComponents(detected);
    const composite = parseDer(fields[1].content.subarray(1));
    if (composite.tag !== TAG_SEQUENCE) {
      throw new InvalidDataError("Invalid CompositePublicKey SEQUENCE.");
    }
    const parts = composite.children();
    if (
      parts.length !== 2 ||
      parts[0].tag !== TAG_OCTET_STRING ||
      parts[1].tag !== TAG_OCTET_STRING
    ) {
      throw new InvalidDataError("CompositePublicKey must contain two OCTET STRINGs.");
    }
    const classicalVerifier = NobleLocalVerifier.fromSpkiDer(
      parts[0].content,
      SignatureAlgorithmInfo.getOid(classical),
    );
    const pqcVerifier = NobleLocalVerifier.fromSpkiDer(
      parts[1].content,
      SignatureAlgorithmInfo.getOid(pqc),
    );
    return new HybridLocalVerifier(detected, classicalVerifier, pqcVerifier);
  }

  static fromSpkiPem(pem: string, expectedOid?: string): HybridLocalVerifier {
    const blocks = parsePemBlocks(pem);
    const pubBlock = blocks.find((b) => b.type === "PUBLIC KEY");
    if (!pubBlock) throw new InvalidDataError("Missing PUBLIC KEY PEM block.");
    return HybridLocalVerifier.fromSpkiDer(pubBlock.der, expectedOid);
  }
}

/**
 * Pure-TypeScript hybrid (Classical + Post-Quantum) signer implementing VHRHYB01.
 * Signs with both classical and PQC component signers over the domain-separated pre-image.
 */
export class HybridLocalSigner implements LocalSigner {
  readonly algorithm: SignatureAlgorithm;
  readonly algorithmOid: string;
  readonly certificateDer: Uint8Array | null;
  private readonly classicalSigner: NobleLocalSigner;
  private readonly pqcSigner: NobleLocalSigner;

  constructor(params: {
    algorithm: SignatureAlgorithm;
    classicalSigner: NobleLocalSigner;
    pqcSigner: NobleLocalSigner;
    certificateDer?: Uint8Array | null;
  }) {
    const components = SignatureAlgorithmInfo.getHybridComponents(params.algorithm);
    if (params.classicalSigner.algorithm !== components.classical) {
      throw new InvalidDataError(
        `Hybrid ${params.algorithm} requires classical ${components.classical}, got ${params.classicalSigner.algorithm}.`,
      );
    }
    if (params.pqcSigner.algorithm !== components.pqc) {
      throw new InvalidDataError(
        `Hybrid ${params.algorithm} requires PQC ${components.pqc}, got ${params.pqcSigner.algorithm}.`,
      );
    }
    this.algorithm = params.algorithm;
    this.algorithmOid = SignatureAlgorithmInfo.getOid(params.algorithm);
    this.classicalSigner = params.classicalSigner;
    this.pqcSigner = params.pqcSigner;
    this.certificateDer = params.certificateDer ? Uint8Array.from(params.certificateDer) : null;
  }

  sign(data: Uint8Array): Uint8Array {
    const mPrime = buildHybridPreImage(this.algorithmOid, data);
    const sigClassical = this.classicalSigner.sign(mPrime);
    const sigPqc = this.pqcSigner.sign(mPrime);

    const out = new Uint8Array(8 + 4 + sigClassical.length + 4 + sigPqc.length);
    const dv = new DataView(out.buffer, out.byteOffset, out.byteLength);
    let pos = 0;
    out.set(HYBRID_MAGIC, pos);
    pos += 8;
    dv.setUint32(pos, sigClassical.length, false);
    pos += 4;
    out.set(sigClassical, pos);
    pos += sigClassical.length;
    dv.setUint32(pos, sigPqc.length, false);
    pos += 4;
    out.set(sigPqc, pos);
    return out;
  }

  signAsync(data: Uint8Array, signal?: AbortSignal): Promise<Uint8Array> {
    if (signal?.aborted) {
      const err =
        signal.reason instanceof Error
          ? signal.reason
          : new Error(typeof signal.reason === "string" ? signal.reason : "Operation aborted.");
      return Promise.reject(err);
    }
    return Promise.resolve(this.sign(data));
  }

  toVerifier(): HybridLocalVerifier {
    return new HybridLocalVerifier(
      this.algorithm,
      this.classicalSigner.toVerifier(),
      this.pqcSigner.toVerifier(),
    );
  }

  /** Zeroizes both classical and post-quantum secret key buffers. */
  close(): void {
    this.classicalSigner.close();
    this.pqcSigner.close();
  }

  exportPrivateKeyDer(): Uint8Array {
    const composite = derSequence([
      derOctetString(this.classicalSigner.exportPrivateKeyDer()),
      derOctetString(this.pqcSigner.exportPrivateKeyDer()),
    ]);
    return derSequence([
      derInteger(0),
      derAlgorithmIdentifier(this.algorithmOid, false),
      derOctetString(composite),
    ]);
  }

  exportPrivateKeyPem(): string {
    return encodePem("PRIVATE KEY", this.exportPrivateKeyDer());
  }

  exportPublicKeyDer(): Uint8Array {
    return this.toVerifier().exportPublicKeyDer();
  }

  exportPublicKeyPem(): string {
    return this.toVerifier().exportPublicKeyPem();
  }

  static generate(algorithm: SignatureAlgorithm): HybridLocalSigner {
    const { classical, pqc } = SignatureAlgorithmInfo.getHybridComponents(algorithm);
    const classicalSigner = NobleLocalSigner.generate(classical);
    const pqcSigner = NobleLocalSigner.generate(pqc);
    return new HybridLocalSigner({ algorithm, classicalSigner, pqcSigner });
  }

  static fromPkcs8Der(
    der: Uint8Array,
    options: { expectedAlgorithm?: SignatureAlgorithm | null; certificateDer?: Uint8Array | null } = {},
  ): HybridLocalSigner {
    const seq = parseDer(der);
    if (seq.tag !== TAG_SEQUENCE) throw new InvalidDataError("Invalid hybrid PKCS#8 DER.");
    const fields = seq.children();
    if (fields.length < 3 || fields[2].tag !== TAG_OCTET_STRING) {
      throw new InvalidDataError("Invalid hybrid PKCS#8 structure.");
    }
    const detected = detectAlgFromAlgId(fields[1]);
    if (!SignatureAlgorithmInfo.isHybrid(detected)) {
      throw new InvalidDataError(`PKCS#8 algorithm ${detected} is not a hybrid algorithm.`);
    }
    if (options.expectedAlgorithm && detected !== options.expectedAlgorithm) {
      throw new Error(
        `PEM key algorithm ${detected} does not match expected ${options.expectedAlgorithm}.`,
      );
    }
    const { classical, pqc } = SignatureAlgorithmInfo.getHybridComponents(detected);
    const composite = parseDer(fields[2].content);
    if (composite.tag !== TAG_SEQUENCE) {
      throw new InvalidDataError("Invalid CompositePrivateKey SEQUENCE.");
    }
    const parts = composite.children();
    if (
      parts.length !== 2 ||
      parts[0].tag !== TAG_OCTET_STRING ||
      parts[1].tag !== TAG_OCTET_STRING
    ) {
      throw new InvalidDataError("CompositePrivateKey must contain two OCTET STRINGs.");
    }
    const classicalSigner = NobleLocalSigner.fromPkcs8Der(parts[0].content, {
      expectedAlgorithm: classical,
    });
    const pqcSigner = NobleLocalSigner.fromPkcs8Der(parts[1].content, {
      expectedAlgorithm: pqc,
    });
    return new HybridLocalSigner({
      algorithm: detected,
      classicalSigner,
      pqcSigner,
      certificateDer: options.certificateDer ?? null,
    });
  }

  static fromPkcs8Pem(
    pem: string,
    options: { expectedAlgorithm?: SignatureAlgorithm | null; certificateDer?: Uint8Array | null } = {},
  ): HybridLocalSigner {
    const blocks = parsePemBlocks(pem);
    const privBlock = blocks.find((b) => b.type === "PRIVATE KEY");
    if (!privBlock) throw new InvalidDataError("Missing PRIVATE KEY PEM block.");
    return HybridLocalSigner.fromPkcs8Der(privBlock.der, options);
  }
}

export type SoftwareLocalSigner = NobleLocalSigner | HybridLocalSigner;
export type SoftwareLocalVerifier = NobleLocalVerifier | HybridLocalVerifier;

function isHybridPkcs8Der(der: Uint8Array): boolean {
  const seq = parseDer(der);
  if (seq.tag !== TAG_SEQUENCE) return false;
  const fields = seq.children();
  if (fields.length < 3) return false;
  return SignatureAlgorithmInfo.isHybrid(detectAlgFromAlgId(fields[1]));
}

function isHybridSpkiDer(der: Uint8Array): boolean {
  const seq = parseDer(der);
  if (seq.tag !== TAG_SEQUENCE) return false;
  const fields = seq.children();
  if (fields.length !== 2) return false;
  return SignatureAlgorithmInfo.isHybrid(detectAlgFromAlgId(fields[0]));
}

export class BrowserLocalSignerFactory {
  static generate(algorithm: SignatureAlgorithm): SoftwareLocalSigner {
    if (SignatureAlgorithmInfo.isHybrid(algorithm)) {
      return HybridLocalSigner.generate(algorithm);
    }
    return NobleLocalSigner.generate(algorithm);
  }

  static fromPkcs8Der(
    der: Uint8Array,
    options: { expectedAlgorithm?: SignatureAlgorithm | null; certificateDer?: Uint8Array | null } = {},
  ): SoftwareLocalSigner {
    if (isHybridPkcs8Der(der)) {
      return HybridLocalSigner.fromPkcs8Der(der, options);
    }
    return NobleLocalSigner.fromPkcs8Der(der, options);
  }

  static fromPkcs8Pem(
    pem: string,
    options: { expectedAlgorithm?: SignatureAlgorithm | null; certificateDer?: Uint8Array | null } = {},
  ): SoftwareLocalSigner {
    const blocks = parsePemBlocks(pem);
    const privBlock = blocks.find((b) => b.type === "PRIVATE KEY");
    if (privBlock && isHybridPkcs8Der(privBlock.der)) {
      return HybridLocalSigner.fromPkcs8Der(privBlock.der, options);
    }
    return NobleLocalSigner.fromPkcs8Pem(pem, options);
  }

  static exportPrivateKeyPem(signer: LocalSigner): string {
    if (signer instanceof NobleLocalSigner || signer instanceof HybridLocalSigner) {
      return signer.exportPrivateKeyPem();
    }
    throw new Error("Signer does not support PEM export.");
  }

  static exportPublicKeyPem(signer: LocalSigner): string {
    if (signer instanceof NobleLocalSigner || signer instanceof HybridLocalSigner) {
      return signer.exportPublicKeyPem();
    }
    throw new Error("Signer does not support PEM export.");
  }
}

export class BrowserLocalVerifierFactory {
  static fromSpkiDer(der: Uint8Array, expectedOid?: string): SoftwareLocalVerifier {
    if (isHybridSpkiDer(der)) {
      return HybridLocalVerifier.fromSpkiDer(der, expectedOid);
    }
    return NobleLocalVerifier.fromSpkiDer(der, expectedOid);
  }

  static fromSpkiPem(pem: string, expectedOid?: string): SoftwareLocalVerifier {
    const blocks = parsePemBlocks(pem);
    const pubBlock = blocks.find((b) => b.type === "PUBLIC KEY");
    if (!pubBlock) throw new InvalidDataError("Missing PUBLIC KEY PEM block.");
    return BrowserLocalVerifierFactory.fromSpkiDer(pubBlock.der, expectedOid);
  }
}
