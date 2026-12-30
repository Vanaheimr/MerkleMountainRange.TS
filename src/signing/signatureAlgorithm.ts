import { sha256, sha384, sha512 } from "@noble/hashes/sha2.js";
import { sha3_256, sha3_384, sha3_512 } from "@noble/hashes/sha3.js";

/**
 * Supported signature algorithms with canonical names and OIDs.
 */
export enum SignatureAlgorithm {
  EcdsaP256Sha256 = "EcdsaP256Sha256",
  EcdsaP384Sha384 = "EcdsaP384Sha384",
  EcdsaP521Sha512 = "EcdsaP521Sha512",

  Ed25519 = "Ed25519",
  Ed448 = "Ed448",

  // ML-DSA (Dilithium), FIPS 204
  MlDsa44 = "MlDsa44",
  MlDsa65 = "MlDsa65",
  MlDsa87 = "MlDsa87",

  // SLH-DSA (SPHINCS+), FIPS 205
  SlhDsaSha2_128s = "SlhDsaSha2_128s",
  SlhDsaSha2_128f = "SlhDsaSha2_128f",
  SlhDsaSha2_192s = "SlhDsaSha2_192s",
  SlhDsaSha2_192f = "SlhDsaSha2_192f",
  SlhDsaSha2_256s = "SlhDsaSha2_256s",
  SlhDsaSha2_256f = "SlhDsaSha2_256f",

  // Hybrid (Classical + Post-Quantum), VHRHYB01
  HybridEd25519MlDsa44 = "HybridEd25519MlDsa44",
  HybridEcdsaP256MlDsa44 = "HybridEcdsaP256MlDsa44",
  HybridEd25519MlDsa65 = "HybridEd25519MlDsa65",
  HybridEcdsaP384MlDsa65 = "HybridEcdsaP384MlDsa65",
  HybridEd448MlDsa87 = "HybridEd448MlDsa87",
  HybridEcdsaP521MlDsa87 = "HybridEcdsaP521MlDsa87",
  HybridEd25519SlhDsaSha2_128f = "HybridEd25519SlhDsaSha2_128f",
  HybridEcdsaP256SlhDsaSha2_128f = "HybridEcdsaP256SlhDsaSha2_128f",
}

export enum PqcBackend {
  Auto = "auto",
  Noble = "noble",
  Native = "native",
  BouncyCastle = "bouncycastle",
}

export type HashAlgorithmName =
  | "SHA256"
  | "SHA384"
  | "SHA512"
  | "SHA3-256"
  | "SHA3-384"
  | "SHA3-512";

export const HashAlgorithmOids: Record<HashAlgorithmName, string> = {
  SHA256: "2.16.840.1.101.3.4.2.1",
  SHA384: "2.16.840.1.101.3.4.2.2",
  SHA512: "2.16.840.1.101.3.4.2.3",
  "SHA3-256": "2.16.840.1.101.3.4.2.8",
  "SHA3-384": "2.16.840.1.101.3.4.2.9",
  "SHA3-512": "2.16.840.1.101.3.4.2.10",
};

export function oidForHashAlg(alg: HashAlgorithmName): string {
  const oid = HashAlgorithmOids[alg];
  if (!oid) throw new Error(`Hash ${alg} not supported.`);
  return oid;
}

export function tryMapHashOid(oid: string): HashAlgorithmName | undefined {
  switch (oid) {
    case "2.16.840.1.101.3.4.2.1":
      return "SHA256";
    case "2.16.840.1.101.3.4.2.2":
      return "SHA384";
    case "2.16.840.1.101.3.4.2.3":
      return "SHA512";
    case "2.16.840.1.101.3.4.2.8":
      return "SHA3-256";
    case "2.16.840.1.101.3.4.2.9":
      return "SHA3-384";
    case "2.16.840.1.101.3.4.2.10":
      return "SHA3-512";
    default:
      return undefined;
  }
}

export function hashAlgForOid(oid: string): HashAlgorithmName {
  const alg = tryMapHashOid(oid);
  if (!alg) throw new Error(`OID ${oid} not mapped to a hash.`);
  return alg;
}

export function parseHashName(name: string): HashAlgorithmName {
  switch (name.toLowerCase()) {
    case "sha256":
    case "sha-256":
      return "SHA256";
    case "sha384":
    case "sha-384":
      return "SHA384";
    case "sha512":
    case "sha-512":
      return "SHA512";
    case "sha3-256":
    case "sha3256":
      return "SHA3-256";
    case "sha3-384":
    case "sha3384":
      return "SHA3-384";
    case "sha3-512":
    case "sha3512":
      return "SHA3-512";
    default:
      throw new Error(`Unsupported hash: ${name}`);
  }
}

/** Computes a cryptographic hash using `@noble/hashes` (works in Node & browsers). */
export function hashData(data: Uint8Array, alg: HashAlgorithmName): Uint8Array {
  switch (alg) {
    case "SHA256":
      return sha256(data);
    case "SHA384":
      return sha384(data);
    case "SHA512":
      return sha512(data);
    case "SHA3-256":
      return sha3_256(data);
    case "SHA3-384":
      return sha3_384(data);
    case "SHA3-512":
      return sha3_512(data);
  }
}

export class SignatureAlgorithmInfo {
  // Classical
  static readonly OID_ECDSA_WITH_SHA256 = "1.2.840.10045.4.3.2";
  static readonly OID_ECDSA_WITH_SHA384 = "1.2.840.10045.4.3.3";
  static readonly OID_ECDSA_WITH_SHA512 = "1.2.840.10045.4.3.4";

  // EdDSA — RFC 8410
  static readonly OID_ED25519 = "1.3.101.112";
  static readonly OID_ED448 = "1.3.101.113";

  // FIPS 204 — ML-DSA
  static readonly OID_ML_DSA_44 = "2.16.840.1.101.3.4.3.17";
  static readonly OID_ML_DSA_65 = "2.16.840.1.101.3.4.3.18";
  static readonly OID_ML_DSA_87 = "2.16.840.1.101.3.4.3.19";

  // FIPS 205 — SLH-DSA
  static readonly OID_SLH_DSA_SHA2_128S = "2.16.840.1.101.3.4.3.20";
  static readonly OID_SLH_DSA_SHA2_128F = "2.16.840.1.101.3.4.3.21";
  static readonly OID_SLH_DSA_SHA2_192S = "2.16.840.1.101.3.4.3.22";
  static readonly OID_SLH_DSA_SHA2_192F = "2.16.840.1.101.3.4.3.23";
  static readonly OID_SLH_DSA_SHA2_256S = "2.16.840.1.101.3.4.3.24";
  static readonly OID_SLH_DSA_SHA2_256F = "2.16.840.1.101.3.4.3.25";

  // Hybrid (Classical + Post-Quantum) — Vanaheimr VHRHYB01
  static readonly OID_HYBRID_ED25519_ML_DSA_44 = "1.3.6.1.4.1.62850.1.1";
  static readonly OID_HYBRID_ECDSA_P256_ML_DSA_44 = "1.3.6.1.4.1.62850.1.2";
  static readonly OID_HYBRID_ED25519_ML_DSA_65 = "1.3.6.1.4.1.62850.1.3";
  static readonly OID_HYBRID_ECDSA_P384_ML_DSA_65 = "1.3.6.1.4.1.62850.1.4";
  static readonly OID_HYBRID_ED448_ML_DSA_87 = "1.3.6.1.4.1.62850.1.5";
  static readonly OID_HYBRID_ECDSA_P521_ML_DSA_87 = "1.3.6.1.4.1.62850.1.6";
  static readonly OID_HYBRID_ED25519_SLH_DSA_SHA2_128F = "1.3.6.1.4.1.62850.1.7";
  static readonly OID_HYBRID_ECDSA_P256_SLH_DSA_SHA2_128F = "1.3.6.1.4.1.62850.1.8";

  static getOid(alg: SignatureAlgorithm): string {
    switch (alg) {
      case SignatureAlgorithm.EcdsaP256Sha256:
        return this.OID_ECDSA_WITH_SHA256;
      case SignatureAlgorithm.EcdsaP384Sha384:
        return this.OID_ECDSA_WITH_SHA384;
      case SignatureAlgorithm.EcdsaP521Sha512:
        return this.OID_ECDSA_WITH_SHA512;
      case SignatureAlgorithm.Ed25519:
        return this.OID_ED25519;
      case SignatureAlgorithm.Ed448:
        return this.OID_ED448;
      case SignatureAlgorithm.MlDsa44:
        return this.OID_ML_DSA_44;
      case SignatureAlgorithm.MlDsa65:
        return this.OID_ML_DSA_65;
      case SignatureAlgorithm.MlDsa87:
        return this.OID_ML_DSA_87;
      case SignatureAlgorithm.SlhDsaSha2_128s:
        return this.OID_SLH_DSA_SHA2_128S;
      case SignatureAlgorithm.SlhDsaSha2_128f:
        return this.OID_SLH_DSA_SHA2_128F;
      case SignatureAlgorithm.SlhDsaSha2_192s:
        return this.OID_SLH_DSA_SHA2_192S;
      case SignatureAlgorithm.SlhDsaSha2_192f:
        return this.OID_SLH_DSA_SHA2_192F;
      case SignatureAlgorithm.SlhDsaSha2_256s:
        return this.OID_SLH_DSA_SHA2_256S;
      case SignatureAlgorithm.SlhDsaSha2_256f:
        return this.OID_SLH_DSA_SHA2_256F;
      case SignatureAlgorithm.HybridEd25519MlDsa44:
        return this.OID_HYBRID_ED25519_ML_DSA_44;
      case SignatureAlgorithm.HybridEcdsaP256MlDsa44:
        return this.OID_HYBRID_ECDSA_P256_ML_DSA_44;
      case SignatureAlgorithm.HybridEd25519MlDsa65:
        return this.OID_HYBRID_ED25519_ML_DSA_65;
      case SignatureAlgorithm.HybridEcdsaP384MlDsa65:
        return this.OID_HYBRID_ECDSA_P384_ML_DSA_65;
      case SignatureAlgorithm.HybridEd448MlDsa87:
        return this.OID_HYBRID_ED448_ML_DSA_87;
      case SignatureAlgorithm.HybridEcdsaP521MlDsa87:
        return this.OID_HYBRID_ECDSA_P521_ML_DSA_87;
      case SignatureAlgorithm.HybridEd25519SlhDsaSha2_128f:
        return this.OID_HYBRID_ED25519_SLH_DSA_SHA2_128F;
      case SignatureAlgorithm.HybridEcdsaP256SlhDsaSha2_128f:
        return this.OID_HYBRID_ECDSA_P256_SLH_DSA_SHA2_128F;
    }
  }

  static fromOid(oid: string): SignatureAlgorithm | undefined {
    switch (oid) {
      case this.OID_ECDSA_WITH_SHA256:
        return SignatureAlgorithm.EcdsaP256Sha256;
      case this.OID_ECDSA_WITH_SHA384:
        return SignatureAlgorithm.EcdsaP384Sha384;
      case this.OID_ECDSA_WITH_SHA512:
        return SignatureAlgorithm.EcdsaP521Sha512;
      case this.OID_ED25519:
        return SignatureAlgorithm.Ed25519;
      case this.OID_ED448:
        return SignatureAlgorithm.Ed448;
      case this.OID_ML_DSA_44:
        return SignatureAlgorithm.MlDsa44;
      case this.OID_ML_DSA_65:
        return SignatureAlgorithm.MlDsa65;
      case this.OID_ML_DSA_87:
        return SignatureAlgorithm.MlDsa87;
      case this.OID_SLH_DSA_SHA2_128S:
        return SignatureAlgorithm.SlhDsaSha2_128s;
      case this.OID_SLH_DSA_SHA2_128F:
        return SignatureAlgorithm.SlhDsaSha2_128f;
      case this.OID_SLH_DSA_SHA2_192S:
        return SignatureAlgorithm.SlhDsaSha2_192s;
      case this.OID_SLH_DSA_SHA2_192F:
        return SignatureAlgorithm.SlhDsaSha2_192f;
      case this.OID_SLH_DSA_SHA2_256S:
        return SignatureAlgorithm.SlhDsaSha2_256s;
      case this.OID_SLH_DSA_SHA2_256F:
        return SignatureAlgorithm.SlhDsaSha2_256f;
      case this.OID_HYBRID_ED25519_ML_DSA_44:
        return SignatureAlgorithm.HybridEd25519MlDsa44;
      case this.OID_HYBRID_ECDSA_P256_ML_DSA_44:
        return SignatureAlgorithm.HybridEcdsaP256MlDsa44;
      case this.OID_HYBRID_ED25519_ML_DSA_65:
        return SignatureAlgorithm.HybridEd25519MlDsa65;
      case this.OID_HYBRID_ECDSA_P384_ML_DSA_65:
        return SignatureAlgorithm.HybridEcdsaP384MlDsa65;
      case this.OID_HYBRID_ED448_ML_DSA_87:
        return SignatureAlgorithm.HybridEd448MlDsa87;
      case this.OID_HYBRID_ECDSA_P521_ML_DSA_87:
        return SignatureAlgorithm.HybridEcdsaP521MlDsa87;
      case this.OID_HYBRID_ED25519_SLH_DSA_SHA2_128F:
        return SignatureAlgorithm.HybridEd25519SlhDsaSha2_128f;
      case this.OID_HYBRID_ECDSA_P256_SLH_DSA_SHA2_128F:
        return SignatureAlgorithm.HybridEcdsaP256SlhDsaSha2_128f;
      default:
        return undefined;
    }
  }

  static isEcdsa(alg: SignatureAlgorithm): boolean {
    return (
      alg === SignatureAlgorithm.EcdsaP256Sha256 ||
      alg === SignatureAlgorithm.EcdsaP384Sha384 ||
      alg === SignatureAlgorithm.EcdsaP521Sha512
    );
  }

  static isMlDsa(alg: SignatureAlgorithm): boolean {
    return (
      alg === SignatureAlgorithm.MlDsa44 ||
      alg === SignatureAlgorithm.MlDsa65 ||
      alg === SignatureAlgorithm.MlDsa87
    );
  }

  static isSlhDsa(alg: SignatureAlgorithm): boolean {
    return (
      alg === SignatureAlgorithm.SlhDsaSha2_128s ||
      alg === SignatureAlgorithm.SlhDsaSha2_128f ||
      alg === SignatureAlgorithm.SlhDsaSha2_192s ||
      alg === SignatureAlgorithm.SlhDsaSha2_192f ||
      alg === SignatureAlgorithm.SlhDsaSha2_256s ||
      alg === SignatureAlgorithm.SlhDsaSha2_256f
    );
  }

  static isPqc(alg: SignatureAlgorithm): boolean {
    return this.isMlDsa(alg) || this.isSlhDsa(alg);
  }

  static isHybrid(alg: SignatureAlgorithm): boolean {
    switch (alg) {
      case SignatureAlgorithm.HybridEd25519MlDsa44:
      case SignatureAlgorithm.HybridEcdsaP256MlDsa44:
      case SignatureAlgorithm.HybridEd25519MlDsa65:
      case SignatureAlgorithm.HybridEcdsaP384MlDsa65:
      case SignatureAlgorithm.HybridEd448MlDsa87:
      case SignatureAlgorithm.HybridEcdsaP521MlDsa87:
      case SignatureAlgorithm.HybridEd25519SlhDsaSha2_128f:
      case SignatureAlgorithm.HybridEcdsaP256SlhDsaSha2_128f:
        return true;
      default:
        return false;
    }
  }

  static getHybridComponents(alg: SignatureAlgorithm): {
    classical: SignatureAlgorithm;
    pqc: SignatureAlgorithm;
  } {
    switch (alg) {
      case SignatureAlgorithm.HybridEd25519MlDsa44:
        return { classical: SignatureAlgorithm.Ed25519, pqc: SignatureAlgorithm.MlDsa44 };
      case SignatureAlgorithm.HybridEcdsaP256MlDsa44:
        return { classical: SignatureAlgorithm.EcdsaP256Sha256, pqc: SignatureAlgorithm.MlDsa44 };
      case SignatureAlgorithm.HybridEd25519MlDsa65:
        return { classical: SignatureAlgorithm.Ed25519, pqc: SignatureAlgorithm.MlDsa65 };
      case SignatureAlgorithm.HybridEcdsaP384MlDsa65:
        return { classical: SignatureAlgorithm.EcdsaP384Sha384, pqc: SignatureAlgorithm.MlDsa65 };
      case SignatureAlgorithm.HybridEd448MlDsa87:
        return { classical: SignatureAlgorithm.Ed448, pqc: SignatureAlgorithm.MlDsa87 };
      case SignatureAlgorithm.HybridEcdsaP521MlDsa87:
        return { classical: SignatureAlgorithm.EcdsaP521Sha512, pqc: SignatureAlgorithm.MlDsa87 };
      case SignatureAlgorithm.HybridEd25519SlhDsaSha2_128f:
        return { classical: SignatureAlgorithm.Ed25519, pqc: SignatureAlgorithm.SlhDsaSha2_128f };
      case SignatureAlgorithm.HybridEcdsaP256SlhDsaSha2_128f:
        return {
          classical: SignatureAlgorithm.EcdsaP256Sha256,
          pqc: SignatureAlgorithm.SlhDsaSha2_128f,
        };
      default:
        throw new Error(`${alg} is not a hybrid signature algorithm.`);
    }
  }

  static parsePqcBackend(name: string): PqcBackend {
    switch (name.trim().toLowerCase()) {
      case "auto":
        return PqcBackend.Auto;
      case "noble":
        return PqcBackend.Noble;
      case "native":
      case "node":
        return PqcBackend.Native;
      case "bc":
      case "bouncycastle":
        return PqcBackend.BouncyCastle;
      default:
        throw new Error(
          `Unknown PQC backend: ${name} (expected: auto | noble | native | bouncycastle)`,
        );
    }
  }

  static parseName(name: string): SignatureAlgorithm {
    switch (name.replaceAll("_", "-").toLowerCase()) {
      case "ecdsa-p256":
      case "ecdsa-p256-sha256":
        return SignatureAlgorithm.EcdsaP256Sha256;
      case "ecdsa-p384":
      case "ecdsa-p384-sha384":
        return SignatureAlgorithm.EcdsaP384Sha384;
      case "ecdsa-p521":
      case "ecdsa-p521-sha512":
        return SignatureAlgorithm.EcdsaP521Sha512;
      case "ed25519":
        return SignatureAlgorithm.Ed25519;
      case "ed448":
        return SignatureAlgorithm.Ed448;
      case "ml-dsa-44":
      case "mldsa44":
      case "dilithium2":
        return SignatureAlgorithm.MlDsa44;
      case "ml-dsa-65":
      case "mldsa65":
      case "dilithium3":
        return SignatureAlgorithm.MlDsa65;
      case "ml-dsa-87":
      case "mldsa87":
      case "dilithium5":
        return SignatureAlgorithm.MlDsa87;
      case "slh-dsa-sha2-128s":
      case "sphincs-sha2-128s":
        return SignatureAlgorithm.SlhDsaSha2_128s;
      case "slh-dsa-sha2-128f":
      case "sphincs-sha2-128f":
        return SignatureAlgorithm.SlhDsaSha2_128f;
      case "slh-dsa-sha2-192s":
      case "sphincs-sha2-192s":
        return SignatureAlgorithm.SlhDsaSha2_192s;
      case "slh-dsa-sha2-192f":
      case "sphincs-sha2-192f":
        return SignatureAlgorithm.SlhDsaSha2_192f;
      case "slh-dsa-sha2-256s":
      case "sphincs-sha2-256s":
        return SignatureAlgorithm.SlhDsaSha2_256s;
      case "slh-dsa-sha2-256f":
      case "sphincs-sha2-256f":
        return SignatureAlgorithm.SlhDsaSha2_256f;
      case "hybrid-ed25519-ml-dsa-44":
        return SignatureAlgorithm.HybridEd25519MlDsa44;
      case "hybrid-ecdsa-p256-ml-dsa-44":
        return SignatureAlgorithm.HybridEcdsaP256MlDsa44;
      case "hybrid-ed25519-ml-dsa-65":
        return SignatureAlgorithm.HybridEd25519MlDsa65;
      case "hybrid-ecdsa-p384-ml-dsa-65":
        return SignatureAlgorithm.HybridEcdsaP384MlDsa65;
      case "hybrid-ed448-ml-dsa-87":
        return SignatureAlgorithm.HybridEd448MlDsa87;
      case "hybrid-ecdsa-p521-ml-dsa-87":
        return SignatureAlgorithm.HybridEcdsaP521MlDsa87;
      case "hybrid-ed25519-slh-dsa-sha2-128f":
        return SignatureAlgorithm.HybridEd25519SlhDsaSha2_128f;
      case "hybrid-ecdsa-p256-slh-dsa-sha2-128f":
        return SignatureAlgorithm.HybridEcdsaP256SlhDsaSha2_128f;
      default:
        throw new Error(`Unknown signature algorithm: ${name}`);
    }
  }
}

export function isHybrid(alg: SignatureAlgorithm): boolean {
  return SignatureAlgorithmInfo.isHybrid(alg);
}

export function getHybridComponents(alg: SignatureAlgorithm): {
  classical: SignatureAlgorithm;
  pqc: SignatureAlgorithm;
} {
  return SignatureAlgorithmInfo.getHybridComponents(alg);
}
