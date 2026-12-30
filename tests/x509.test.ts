import crypto from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  InvalidDataError,
  NobleLocalSigner,
  parseX509Certificate,
  SignatureAlgorithm,
  validateCertificateChain,
  verifySignatureWithSpki,
} from "../src/index.js";
import {
  asciiEncode,
  derAlgorithmIdentifier,
  derBitString,
  derBoolean,
  derContextTag,
  derInteger,
  derOctetString,
  derOid,
  derSequence,
  derSet,
  derWrap,
  encodePem,
  parsePemBlocks,
  TAG_GENERALIZED_TIME,
  TAG_UTC_TIME,
  TAG_UTF8_STRING,
  utf8Encode,
} from "../src/signing/asn1.js";

function encodeGenTime(d: Date): Uint8Array {
  const pad = (n: number, len = 2) => String(n).padStart(len, "0");
  const s =
    `${pad(d.getUTCFullYear(), 4)}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}` +
    `${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
  return derWrap(TAG_GENERALIZED_TIME, asciiEncode(s));
}

function encodeUtcTime(d: Date): Uint8Array {
  const pad = (n: number, len = 2) => String(n).padStart(len, "0");
  const s =
    `${pad(d.getUTCFullYear() % 100, 2)}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}` +
    `${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
  return derWrap(TAG_UTC_TIME, asciiEncode(s));
}

function rdnName(cn: string, org = "Vanaheimr"): Uint8Array {
  return derSequence([
    derSet([derSequence([derOid("2.5.4.3"), derWrap(TAG_UTF8_STRING, utf8Encode(cn))])]),
    derSet([derSequence([derOid("2.5.4.10"), derWrap(TAG_UTF8_STRING, utf8Encode(org))])]),
  ]);
}

function issueCert(params: {
  subjectCn: string;
  issuerCn: string;
  subjectSpkiDer: Uint8Array;
  issuerSigner: NobleLocalSigner;
  notBefore: Date;
  notAfter: Date;
  isCa?: boolean;
  ski?: Uint8Array;
  useUtcTime?: boolean;
}): Uint8Array {
  const encodeTime = params.useUtcTime ? encodeUtcTime : encodeGenTime;
  const sigAlg = derAlgorithmIdentifier(params.issuerSigner.algorithmOid, false);
  const exts: Uint8Array[] = [
    derSequence([
      derOid("2.5.29.19"),
      derBoolean(true),
      derOctetString(derSequence(params.isCa ? [derBoolean(true)] : [])),
    ]),
  ];
  if (params.ski) {
    exts.push(derSequence([derOid("2.5.29.14"), derOctetString(derOctetString(params.ski))]));
  }
  const tbs = derSequence([
    derContextTag(0, true, derInteger(2)),
    derInteger(42n),
    sigAlg,
    rdnName(params.issuerCn),
    derSequence([encodeTime(params.notBefore), encodeTime(params.notAfter)]),
    rdnName(params.subjectCn),
    params.subjectSpkiDer,
    derContextTag(3, true, derSequence(exts)),
  ]);
  const sig = params.issuerSigner.sign(tbs);
  return derSequence([tbs, sigAlg, derBitString(sig)]);
}

describe("Pure-TS X.509, Chain Validation & RSA/PQC SPKI Verification", () => {
  it.each([
    SignatureAlgorithm.EcdsaP256Sha256,
    SignatureAlgorithm.EcdsaP384Sha384,
    SignatureAlgorithm.Ed25519,
    SignatureAlgorithm.Ed448,
    SignatureAlgorithm.MlDsa65,
    SignatureAlgorithm.SlhDsaSha2_128f,
  ])("parses self-signed X.509 v3 cert and verifies SPKI signature for %s", (alg) => {
    const now = new Date("2026-06-15T12:00:00Z");
    const signer = NobleLocalSigner.generate(alg);
    const ski = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
    const der = issueCert({
      subjectCn: `Signer-${alg}`,
      issuerCn: `Signer-${alg}`,
      subjectSpkiDer: signer.exportPublicKeyDer(),
      issuerSigner: signer,
      notBefore: new Date("2026-01-01T00:00:00Z"),
      notAfter: new Date("2027-01-01T00:00:00Z"),
      isCa: true,
      ski,
      useUtcTime: alg === SignatureAlgorithm.Ed25519,
    });

    const cert = parseX509Certificate(der);
    expect(cert.subject).toContain(`CN=Signer-${alg}`);
    expect(cert.subject).toContain("O=Vanaheimr");
    expect(cert.ca).toBe(true);
    expect(cert.ski).toEqual(ski);
    expect(cert.fingerprint256.length).toBe(64);
    expect(
      verifySignatureWithSpki(
        cert.spkiDer,
        cert.signatureAlgorithmOid,
        null,
        cert.tbsRaw,
        cert.signatureBytes,
      ),
    ).toBe(true);
    expect(validateCertificateChain(cert, now, [cert])).toBe(true);
  });

  it("validates a 2-tier Root CA -> Leaf certificate chain and rejects untrusted root", () => {
    const now = new Date("2026-06-15T12:00:00Z");
    const rootSigner = NobleLocalSigner.generate(SignatureAlgorithm.EcdsaP384Sha384);
    const leafSigner = NobleLocalSigner.generate(SignatureAlgorithm.Ed25519);
    const otherRootSigner = NobleLocalSigner.generate(SignatureAlgorithm.EcdsaP256Sha256);

    const rootCert = parseX509Certificate(
      issueCert({
        subjectCn: "Vanaheimr Root CA",
        issuerCn: "Vanaheimr Root CA",
        subjectSpkiDer: rootSigner.exportPublicKeyDer(),
        issuerSigner: rootSigner,
        notBefore: new Date("2025-01-01T00:00:00Z"),
        notAfter: new Date("2030-01-01T00:00:00Z"),
        isCa: true,
      }),
    );

    const leafCert = parseX509Certificate(
      issueCert({
        subjectCn: "Charging Station 42",
        issuerCn: "Vanaheimr Root CA",
        subjectSpkiDer: leafSigner.exportPublicKeyDer(),
        issuerSigner: rootSigner,
        notBefore: new Date("2026-01-01T00:00:00Z"),
        notAfter: new Date("2027-01-01T00:00:00Z"),
        isCa: false,
      }),
    );

    const otherRoot = parseX509Certificate(
      issueCert({
        subjectCn: "Other Root CA",
        issuerCn: "Other Root CA",
        subjectSpkiDer: otherRootSigner.exportPublicKeyDer(),
        issuerSigner: otherRootSigner,
        notBefore: new Date("2025-01-01T00:00:00Z"),
        notAfter: new Date("2030-01-01T00:00:00Z"),
        isCa: true,
      }),
    );

    expect(leafCert.ca).toBe(false);
    expect(validateCertificateChain(leafCert, now, [rootCert])).toBe(true);

    const warnings: string[] = [];
    expect(validateCertificateChain(leafCert, now, [otherRoot], [], warnings)).toBe(false);
    expect(warnings.length).toBeGreaterThan(0);
  });

  it("rejects tampered TBSCertificate signature in chain validation", () => {
    const now = new Date("2026-06-15T12:00:00Z");
    const rootSigner = NobleLocalSigner.generate(SignatureAlgorithm.EcdsaP256Sha256);
    const leafSigner = NobleLocalSigner.generate(SignatureAlgorithm.EcdsaP256Sha256);

    const rootCert = parseX509Certificate(
      issueCert({
        subjectCn: "Root",
        issuerCn: "Root",
        subjectSpkiDer: rootSigner.exportPublicKeyDer(),
        issuerSigner: rootSigner,
        notBefore: new Date("2025-01-01T00:00:00Z"),
        notAfter: new Date("2030-01-01T00:00:00Z"),
        isCa: true,
      }),
    );

    const leafDer = issueCert({
      subjectCn: "Leaf-Original",
      issuerCn: "Root",
      subjectSpkiDer: leafSigner.exportPublicKeyDer(),
      issuerSigner: rootSigner,
      notBefore: new Date("2026-01-01T00:00:00Z"),
      notAfter: new Date("2027-01-01T00:00:00Z"),
      isCa: false,
    });

    // Flip a byte in the ASCII CN inside TBSCertificate
    const idx = Buffer.from(leafDer).indexOf("Leaf-Original");
    expect(idx).toBeGreaterThan(0);
    const tamperedDer = Uint8Array.from(leafDer);
    tamperedDer[idx] = "X".charCodeAt(0);
    const tamperedLeaf = parseX509Certificate(tamperedDer);

    expect(validateCertificateChain(tamperedLeaf, now, [rootCert])).toBe(false);
  });

  it("rejects expired and not-yet-valid certificates against verification time", () => {
    const signer = NobleLocalSigner.generate(SignatureAlgorithm.EcdsaP256Sha256);
    const cert = parseX509Certificate(
      issueCert({
        subjectCn: "Bounded",
        issuerCn: "Bounded",
        subjectSpkiDer: signer.exportPublicKeyDer(),
        issuerSigner: signer,
        notBefore: new Date("2026-06-01T00:00:00Z"),
        notAfter: new Date("2026-07-01T00:00:00Z"),
        isCa: true,
      }),
    );

    expect(validateCertificateChain(cert, new Date("2026-05-31T23:59:59Z"), [cert])).toBe(false);
    expect(validateCertificateChain(cert, new Date("2026-06-15T00:00:00Z"), [cert])).toBe(true);
    expect(validateCertificateChain(cert, new Date("2026-07-01T00:00:01Z"), [cert])).toBe(false);
  });

  it("verifies RSA-2048 PKCS#1 v1.5 (SHA-256 & SHA-512) signatures with pure-BigInt verifier", () => {
    const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const spkiDer = new Uint8Array(publicKey.export({ type: "spki", format: "der" }));
    const msg = utf8Encode("pure-ts-rsa-pkcs1-v15-verification-test");

    const sig256 = new Uint8Array(crypto.sign("sha256", msg, privateKey));
    expect(verifySignatureWithSpki(spkiDer, "1.2.840.113549.1.1.11", null, msg, sig256)).toBe(true);

    const badSig = Uint8Array.from(sig256);
    badSig[badSig.length - 1] ^= 0x01;
    expect(verifySignatureWithSpki(spkiDer, "1.2.840.113549.1.1.11", null, msg, badSig)).toBe(false);

    const sig512 = new Uint8Array(crypto.sign("sha512", msg, privateKey));
    expect(verifySignatureWithSpki(spkiDer, "1.2.840.113549.1.1.13", null, msg, sig512)).toBe(true);
  });

  it("verifies RSA-2048 RSA-PSS (SHA-256) signatures with pure-BigInt verifier", () => {
    const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const spkiDer = new Uint8Array(publicKey.export({ type: "spki", format: "der" }));
    const msg = utf8Encode("pure-ts-rsa-pss-verification-test");

    const sigPss = new Uint8Array(
      crypto.sign("sha256", msg, {
        key: privateKey,
        padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
        saltLength: 32,
      }),
    );
    expect(verifySignatureWithSpki(spkiDer, "1.2.840.113549.1.1.10", "SHA256", msg, sigPss)).toBe(
      true,
    );

    const badSig = Uint8Array.from(sigPss);
    badSig[0] ^= 0x80;
    expect(verifySignatureWithSpki(spkiDer, "1.2.840.113549.1.1.10", "SHA256", msg, badSig)).toBe(
      false,
    );
  });

  it("rejects malformed DER certificates and round-trips multi-block PEM", () => {
    expect(() => parseX509Certificate(new Uint8Array([0x04, 0x01, 0x00]))).toThrow(InvalidDataError);

    const pem =
      encodePem("CERTIFICATE", new Uint8Array([1, 2, 3])) +
      encodePem("PUBLIC KEY", new Uint8Array([4, 5, 6, 7]));
    const blocks = parsePemBlocks(pem);
    expect(blocks.length).toBe(2);
    expect(blocks[0].type).toBe("CERTIFICATE");
    expect(blocks[0].der).toEqual(new Uint8Array([1, 2, 3]));
    expect(blocks[1].type).toBe("PUBLIC KEY");
    expect(blocks[1].der).toEqual(new Uint8Array([4, 5, 6, 7]));
  });
});
