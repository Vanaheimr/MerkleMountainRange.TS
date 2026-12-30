import crypto, { type KeyObject, X509Certificate } from "node:crypto";
import fs from "node:fs";
import { decodeOid, parseDer } from "./asn1.js";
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

function ecdsaHashName(alg: SignatureAlgorithm): string | null {
  switch (alg) {
    case SignatureAlgorithm.EcdsaP256Sha256:
      return "sha256";
    case SignatureAlgorithm.EcdsaP384Sha384:
      return "sha384";
    case SignatureAlgorithm.EcdsaP521Sha512:
      return "sha512";
    default:
      return null;
  }
}

function nodeKeygenSpec(alg: SignatureAlgorithm): { type: string; options?: Record<string, unknown> } {
  switch (alg) {
    case SignatureAlgorithm.EcdsaP256Sha256:
      return { type: "ec", options: { namedCurve: "prime256v1" } };
    case SignatureAlgorithm.EcdsaP384Sha384:
      return { type: "ec", options: { namedCurve: "secp384r1" } };
    case SignatureAlgorithm.EcdsaP521Sha512:
      return { type: "ec", options: { namedCurve: "secp521r1" } };
    case SignatureAlgorithm.Ed25519:
      return { type: "ed25519" };
    case SignatureAlgorithm.Ed448:
      return { type: "ed448" };
    case SignatureAlgorithm.MlDsa44:
      return { type: "ml-dsa-44" };
    case SignatureAlgorithm.MlDsa65:
      return { type: "ml-dsa-65" };
    case SignatureAlgorithm.MlDsa87:
      return { type: "ml-dsa-87" };
    case SignatureAlgorithm.SlhDsaSha2_128s:
      return { type: "slh-dsa-sha2-128s" };
    case SignatureAlgorithm.SlhDsaSha2_128f:
      return { type: "slh-dsa-sha2-128f" };
    case SignatureAlgorithm.SlhDsaSha2_192s:
      return { type: "slh-dsa-sha2-192s" };
    case SignatureAlgorithm.SlhDsaSha2_192f:
      return { type: "slh-dsa-sha2-192f" };
    case SignatureAlgorithm.SlhDsaSha2_256s:
      return { type: "slh-dsa-sha2-256s" };
    case SignatureAlgorithm.SlhDsaSha2_256f:
      return { type: "slh-dsa-sha2-256f" };
  }
}

/** Detects the SignatureAlgorithm from a Node.js KeyObject. */
export function detectKeyAlgorithm(key: KeyObject): SignatureAlgorithm {
  const keyType = key.asymmetricKeyType as string | undefined;
  if (keyType === "ec") {
    const curve = key.asymmetricKeyDetails?.namedCurve;
    if (curve === "prime256v1" || curve === "P-256") return SignatureAlgorithm.EcdsaP256Sha256;
    if (curve === "secp384r1" || curve === "P-384") return SignatureAlgorithm.EcdsaP384Sha384;
    if (curve === "secp521r1" || curve === "P-521") return SignatureAlgorithm.EcdsaP521Sha512;
  }
  if (keyType) {
    try {
      return SignatureAlgorithmInfo.parseName(keyType);
    } catch {
      // fall through to SPKI OID inspection
    }
  }

  // Fallback: inspect SPKI AlgorithmIdentifier OID
  const pub = key.type === "public" ? key : crypto.createPublicKey(key);
  const spkiDer = pub.export({ type: "spki", format: "der" });
  const spkiSeq = parseDer(new Uint8Array(spkiDer)).children();
  const algSeq = spkiSeq[0].children();
  const oid = decodeOid(algSeq[0].content);
  const byOid = SignatureAlgorithmInfo.fromOid(oid);
  if (byOid) return byOid;

  throw new Error(`Unsupported or unrecognized key algorithm (type=${keyType}, oid=${oid}).`);
}

export class NodeCryptoLocalVerifier implements LocalVerifier {
  readonly algorithm: SignatureAlgorithm;
  readonly algorithmOid: string;
  readonly publicKey: KeyObject;

  constructor(publicKey: KeyObject, algorithm?: SignatureAlgorithm) {
    this.publicKey = publicKey;
    this.algorithm = algorithm ?? detectKeyAlgorithm(publicKey);
    this.algorithmOid = SignatureAlgorithmInfo.getOid(this.algorithm);
  }

  verify(data: Uint8Array, signature: Uint8Array): boolean {
    try {
      const hashAlg = ecdsaHashName(this.algorithm);
      if (hashAlg) {
        return crypto.verify(
          hashAlg,
          data,
          { key: this.publicKey, dsaEncoding: "der" },
          signature,
        );
      }
      return crypto.verify(null, data, this.publicKey, signature);
    } catch {
      return false;
    }
  }

  static loadFromPem(pemPath: string, algorithm?: SignatureAlgorithm): NodeCryptoLocalVerifier {
    const pem = fs.readFileSync(pemPath, "utf8");
    const pubKey = crypto.createPublicKey(pem);
    return new NodeCryptoLocalVerifier(pubKey, algorithm);
  }
}

export class NodeCryptoLocalSigner implements LocalSigner {
  readonly algorithm: SignatureAlgorithm;
  readonly algorithmOid: string;
  readonly privateKey: KeyObject;
  readonly publicKey: KeyObject;
  readonly certificateDer: Uint8Array | null;

  constructor(
    privateKey: KeyObject,
    algorithm?: SignatureAlgorithm,
    certificateDer: Uint8Array | null = null,
    publicKey?: KeyObject,
  ) {
    this.privateKey = privateKey;
    this.publicKey = publicKey ?? crypto.createPublicKey(privateKey);
    this.algorithm = algorithm ?? detectKeyAlgorithm(privateKey);
    this.algorithmOid = SignatureAlgorithmInfo.getOid(this.algorithm);
    this.certificateDer = certificateDer;
  }

  sign(data: Uint8Array): Uint8Array {
    const hashAlg = ecdsaHashName(this.algorithm);
    if (hashAlg) {
      return new Uint8Array(
        crypto.sign(hashAlg, data, { key: this.privateKey, dsaEncoding: "der" }),
      );
    }
    return new Uint8Array(crypto.sign(null, data, this.privateKey));
  }

  async signAsync(data: Uint8Array, signal?: AbortSignal): Promise<Uint8Array> {
    if (signal?.aborted) {
      throw signal.reason ?? new Error("Operation aborted.");
    }
    return this.sign(data);
  }

  toVerifier(): LocalVerifier {
    return new NodeCryptoLocalVerifier(this.publicKey, this.algorithm);
  }

  exportPrivateKeyPem(): string {
    return this.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  }

  exportPublicKeyPem(): string {
    return this.publicKey.export({ type: "spki", format: "pem" }).toString();
  }

  static generate(algorithm: SignatureAlgorithm = SignatureAlgorithm.EcdsaP256Sha256): NodeCryptoLocalSigner {
    const spec = nodeKeygenSpec(algorithm);
    // Node.js 26 supports ec, ed25519, ed448, ml-dsa-*, slh-dsa-sha2-* natively
    const kp = (
      crypto.generateKeyPairSync as unknown as (
        type: string,
        options?: Record<string, unknown>,
      ) => { publicKey: KeyObject; privateKey: KeyObject }
    )(spec.type, spec.options);
    return new NodeCryptoLocalSigner(kp.privateKey, algorithm, null, kp.publicKey);
  }

  static loadFromPem(
    privatePemPath: string,
    options: {
      publicPemPath?: string | null;
      certPemPath?: string | null;
      algorithm?: SignatureAlgorithm | null;
    } = {},
  ): NodeCryptoLocalSigner {
    const privPem = fs.readFileSync(privatePemPath, "utf8");
    const privKey = crypto.createPrivateKey(privPem);
    const pubKey = options.publicPemPath
      ? crypto.createPublicKey(fs.readFileSync(options.publicPemPath, "utf8"))
      : crypto.createPublicKey(privKey);

    let certDer: Uint8Array | null = null;
    if (options.certPemPath) {
      const cert = new X509Certificate(fs.readFileSync(options.certPemPath));
      certDer = new Uint8Array(cert.raw);
    }

    const detected = detectKeyAlgorithm(privKey);
    const alg = options.algorithm ?? detected;
    if (options.algorithm && detected !== options.algorithm) {
      // Allow ECDSA curve + explicit hash selection if needed, otherwise verify match
      if (!(SignatureAlgorithmInfo.isEcdsa(detected) && SignatureAlgorithmInfo.isEcdsa(options.algorithm))) {
        throw new Error(`PEM key algorithm ${detected} does not match expected ${options.algorithm}.`);
      }
    }

    return new NodeCryptoLocalSigner(privKey, alg, certDer, pubKey);
  }
}

export class LocalSignerFactory {
  static generate(algorithm: SignatureAlgorithm): NodeCryptoLocalSigner {
    return NodeCryptoLocalSigner.generate(algorithm);
  }

  static loadFromPem(
    privatePemPath: string,
    publicPemPath?: string | null,
    certPemPath?: string | null,
    algorithm?: SignatureAlgorithm | null,
  ): NodeCryptoLocalSigner {
    return NodeCryptoLocalSigner.loadFromPem(privatePemPath, {
      publicPemPath,
      certPemPath,
      algorithm,
    });
  }

  static exportPrivateKeyPem(signer: LocalSigner): string {
    if (signer instanceof NodeCryptoLocalSigner) return signer.exportPrivateKeyPem();
    throw new Error("Signer does not support PEM export.");
  }

  static exportPublicKeyPem(signer: LocalSigner): string {
    if (signer instanceof NodeCryptoLocalSigner) return signer.exportPublicKeyPem();
    throw new Error("Signer does not support PEM export.");
  }
}

export class LocalVerifierFactory {
  static loadFromPem(pubKeyPemPath: string, signatureAlgorithmOid?: string): NodeCryptoLocalVerifier {
    let alg: SignatureAlgorithm | undefined;
    if (signatureAlgorithmOid) {
      alg = SignatureAlgorithmInfo.fromOid(signatureAlgorithmOid);
      if (!alg) {
        throw new Error(`Unknown signature algorithm OID: ${signatureAlgorithmOid}`);
      }
    }
    return NodeCryptoLocalVerifier.loadFromPem(pubKeyPemPath, alg);
  }
}
