import { ed25519 } from "@noble/curves/ed25519.js";
import { ed448 } from "@noble/curves/ed448.js";
import { p256, p384, p521 } from "@noble/curves/nist.js";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import {
  slh_dsa_sha2_128f,
  slh_dsa_sha2_128s,
  slh_dsa_sha2_192f,
  slh_dsa_sha2_192s,
  slh_dsa_sha2_256f,
  slh_dsa_sha2_256s,
} from "@noble/post-quantum/slh-dsa.js";
import fs from "node:fs";
import { InvalidDataError } from "../core/store.js";
import {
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
    let alg = detected;
    if (expectedOid) {
      const exp = SignatureAlgorithmInfo.fromOid(expectedOid);
      if (!exp) throw new Error(`Unknown signature algorithm OID: ${expectedOid}`);
      alg = exp;
    }
    const pubBytes = Uint8Array.from(fields[1].content.subarray(1));
    return new NobleLocalVerifier(alg, pubBytes);
  }

  static fromSpkiPem(pem: string, expectedOid?: string): NobleLocalVerifier {
    const blocks = parsePemBlocks(pem);
    const pubBlock = blocks.find((b) => b.type === "PUBLIC KEY");
    if (!pubBlock) throw new InvalidDataError("Missing PUBLIC KEY PEM block.");
    return NobleLocalVerifier.fromSpkiDer(pubBlock.der, expectedOid);
  }

  static loadFromPem(pemPath: string, expectedOid?: string): NobleLocalVerifier {
    return NobleLocalVerifier.fromSpkiPem(fs.readFileSync(pemPath, "utf8"), expectedOid);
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
  readonly secretKeyBytes: Uint8Array;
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
    const alg = options.expectedAlgorithm ?? detected;
    if (options.expectedAlgorithm && detected !== options.expectedAlgorithm) {
      if (!(SignatureAlgorithmInfo.isEcdsa(detected) && SignatureAlgorithmInfo.isEcdsa(options.expectedAlgorithm))) {
        throw new Error(`PEM key algorithm ${detected} does not match expected ${options.expectedAlgorithm}.`);
      }
    }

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
      const ecFields = ecSeq.children();
      let alg = options.expectedAlgorithm ?? null;
      for (const f of ecFields) {
        if (f.tagClass === 2 && f.tagNumber === 0) {
          const curveOid = decodeOid(f.children()[0].content);
          if (curveOid === OID_SECP256R1) alg = SignatureAlgorithm.EcdsaP256Sha256;
          else if (curveOid === OID_SECP384R1) alg = SignatureAlgorithm.EcdsaP384Sha384;
          else if (curveOid === OID_SECP521R1) alg = SignatureAlgorithm.EcdsaP521Sha512;
        }
      }
      if (!alg) throw new InvalidDataError("Cannot determine curve from SEC1 EC PRIVATE KEY.");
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

  static loadFromPem(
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
}

/** Backward-compatible aliases. */
export const NodeCryptoLocalSigner = NobleLocalSigner;
export const NodeCryptoLocalVerifier = NobleLocalVerifier;

export class LocalSignerFactory {
  static generate(algorithm: SignatureAlgorithm): NobleLocalSigner {
    return NobleLocalSigner.generate(algorithm);
  }

  static loadFromPem(
    privatePemPath: string,
    publicPemPath?: string | null,
    certPemPath?: string | null,
    algorithm?: SignatureAlgorithm | null,
  ): NobleLocalSigner {
    return NobleLocalSigner.loadFromPem(privatePemPath, {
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

export class LocalVerifierFactory {
  static loadFromPem(pubKeyPemPath: string, signatureAlgorithmOid?: string): NobleLocalVerifier {
    return NobleLocalVerifier.loadFromPem(pubKeyPemPath, signatureAlgorithmOid);
  }
}
