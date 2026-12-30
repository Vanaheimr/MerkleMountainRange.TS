import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { slh_dsa_sha2_128f } from "@noble/post-quantum/slh-dsa.js";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  LocalSignerFactory,
  LocalVerifierFactory,
  NobleLocalSigner,
  parseX509Certificate,
  SecureLog,
  SignatureAlgorithm,
  SignatureAlgorithmInfo,
  SignedSnapshot,
  SnapshotRecord,
  SnapshotSigner,
  SnapshotVerifier,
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
  TAG_GENERALIZED_TIME,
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

function buildSelfSignedCert(
  signer: NobleLocalSigner,
  cn: string,
  notBefore: Date,
  notAfter: Date,
  isCa = true,
): Uint8Array {
  const name = derSequence([
    derSet([derSequence([derOid("2.5.4.3"), derWrap(TAG_UTF8_STRING, utf8Encode(cn))])]),
  ]);
  const sigAlg = derAlgorithmIdentifier(signer.algorithmOid, false);
  const validity = derSequence([encodeGenTime(notBefore), encodeGenTime(notAfter)]);
  const exts = derSequence([
    derSequence([
      derOid("2.5.29.19"),
      derBoolean(true),
      derOctetString(derSequence(isCa ? [derBoolean(true)] : [])),
    ]),
  ]);
  const tbs = derSequence([
    derContextTag(0, true, derInteger(2)),
    derInteger(1n),
    sigAlg,
    name,
    validity,
    name,
    signer.exportPublicKeyDer(),
    derContextTag(3, true, exts),
  ]);
  const sig = signer.sign(tbs);
  return derSequence([tbs, sigAlg, derBitString(sig)]);
}

const ALL_14_ALGORITHMS: SignatureAlgorithm[] = [
  SignatureAlgorithm.EcdsaP256Sha256,
  SignatureAlgorithm.EcdsaP384Sha384,
  SignatureAlgorithm.EcdsaP521Sha512,
  SignatureAlgorithm.Ed25519,
  SignatureAlgorithm.Ed448,
  SignatureAlgorithm.MlDsa44,
  SignatureAlgorithm.MlDsa65,
  SignatureAlgorithm.MlDsa87,
  SignatureAlgorithm.SlhDsaSha2_128s,
  SignatureAlgorithm.SlhDsaSha2_128f,
  SignatureAlgorithm.SlhDsaSha2_192s,
  SignatureAlgorithm.SlhDsaSha2_192f,
  SignatureAlgorithm.SlhDsaSha2_256s,
  SignatureAlgorithm.SlhDsaSha2_256f,
];

describe("SnapshotSigner & SnapshotVerifier", () => {
  let dir: string;

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "vmmr-sign-"));
  });

  afterEach(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it.each(ALL_14_ALGORITHMS)(
    "signs, reloads PKCS#8 PEM (deriving public key), verifies, and detects tamper for %s",
    async (alg) => {
      const log = SecureLog.open(path.join(dir, `log-${alg}`));
      for (let i = 0; i < 6; i++) log.append(`entry-${alg}-${i}`);
      const snap = log.currentSnapshot();
      log.close();

      const signer = LocalSignerFactory.generate(alg);
      const privPath = path.join(dir, `${alg}.pem`);
      const pubPath = path.join(dir, `${alg}.pub.pem`);
      fs.writeFileSync(privPath, signer.exportPrivateKeyPem(), "utf8");
      fs.writeFileSync(pubPath, signer.exportPublicKeyPem(), "utf8");

      const reloaded = LocalSignerFactory.loadFromPem(privPath);
      const signed = await new SnapshotSigner(reloaded).sign(snap, `signer-${alg}`, {
        attributes: { operator: "alice", alg },
      });
      expect(signed.localSignatureAlgorithmOid).toBe(SignatureAlgorithmInfo.getOid(alg));

      const parsed = SignedSnapshot.parse(signed.serialize());
      const verifier = LocalVerifierFactory.loadFromPem(pubPath, parsed.localSignatureAlgorithmOid);
      const res = SnapshotVerifier.verify(parsed, verifier);
      expect(res.localSignatureValid).toBe(true);
      expect(res.overallValid).toBe(true);

      const badSig = Uint8Array.from(parsed.localSignature);
      badSig[0] ^= 0xff;
      const tampered = new SignedSnapshot({
        record: parsed.record,
        rfc3161Token: parsed.rfc3161Token,
        localSignatureAlgorithmOid: parsed.localSignatureAlgorithmOid,
        localSignature: badSig,
        signerCertificateDer: parsed.signerCertificateDer,
      });
      expect(SnapshotVerifier.verify(tampered, verifier).localSignatureValid).toBe(false);
    },
  );

  it("binds audit attributes to signature and rejects attribute tampering", async () => {
    const signer = NobleLocalSigner.generate(SignatureAlgorithm.EcdsaP256Sha256);
    const snap = { mmrSize: 1n, leafCount: 1n, root: new Uint8Array(32).fill(7) };
    const signed = await new SnapshotSigner(signer).sign(snap, "tt", {
      attributes: { operator: "alice", host: "cp42", build_hash: "deadbeef" },
    });

    const parsed = SignedSnapshot.parse(signed.serialize());
    expect(parsed.record.attributes?.operator).toBe("alice");
    expect(SnapshotVerifier.verify(parsed, signer.toVerifier()).overallValid).toBe(true);

    const badRec = new SnapshotRecord({
      mmrSize: parsed.record.mmrSize,
      leafCount: parsed.record.leafCount,
      hashAlgorithmId: parsed.record.hashAlgorithmId,
      root: parsed.record.root,
      createdAt: parsed.record.createdAt,
      nonce: parsed.record.nonce,
      signerId: parsed.record.signerId,
      attributes: { ...parsed.record.attributes, operator: "mallory" },
    });
    const badSigned = new SignedSnapshot({
      record: badRec,
      localSignatureAlgorithmOid: parsed.localSignatureAlgorithmOid,
      localSignature: parsed.localSignature,
    });
    expect(SnapshotVerifier.verify(badSigned, signer.toVerifier()).localSignatureValid).toBe(false);
  });

  it("rejects mismatched signer certificate public key", async () => {
    const now = Date.now();
    const day = 86_400_000;
    const signerA = NobleLocalSigner.generate(SignatureAlgorithm.EcdsaP256Sha256);
    const signerB = NobleLocalSigner.generate(SignatureAlgorithm.EcdsaP256Sha256);
    const certBDer = buildSelfSignedCert(signerB, "Wrong Key Cert", new Date(now - day), new Date(now + day));

    const snap = { mmrSize: 1n, leafCount: 1n, root: new Uint8Array(32).fill(3) };
    const signed = await new SnapshotSigner(signerA).sign(snap, "node-a");
    const mismatched = new SignedSnapshot({
      record: signed.record,
      localSignatureAlgorithmOid: signed.localSignatureAlgorithmOid,
      localSignature: signed.localSignature,
      signerCertificateDer: certBDer,
    });

    const res = SnapshotVerifier.verify(mismatched, signerA.toVerifier());
    expect(res.localSignatureValid).toBe(true);
    expect(res.overallValid).toBe(false);
    expect(res.warnings.some((w) => w.toLowerCase().includes("public key"))).toBe(true);
  });

  it("validates signer certificate trust anchors, presence, and untrusted anchor rejection", async () => {
    const now = Date.now();
    const day = 86_400_000;
    const baseSigner = NobleLocalSigner.generate(SignatureAlgorithm.EcdsaP256Sha256);
    const certDer = buildSelfSignedCert(baseSigner, "Trusted Signer", new Date(now - day), new Date(now + 10 * day));
    const wrongSigner = NobleLocalSigner.generate(SignatureAlgorithm.EcdsaP256Sha256);
    const wrongAnchor = parseX509Certificate(
      buildSelfSignedCert(wrongSigner, "Untrusted CA", new Date(now - day), new Date(now + 10 * day)),
    );

    const privPath = path.join(dir, "signer.pem");
    const certPath = path.join(dir, "signer.cert.pem");
    fs.writeFileSync(privPath, baseSigner.exportPrivateKeyPem(), "utf8");
    fs.writeFileSync(certPath, encodePem("CERTIFICATE", certDer), "utf8");

    const loadedWithCert = LocalSignerFactory.loadFromPem(privPath, undefined, certPath);
    const snap = { mmrSize: 1n, leafCount: 1n, root: new Uint8Array(32).fill(9) };
    const signed = await new SnapshotSigner(loadedWithCert).sign(snap, "trusted-node");

    const trustedRes = SnapshotVerifier.verify(signed, baseSigner.toVerifier(), {
      signerTrustAnchors: [parseX509Certificate(certDer)],
    });
    expect(trustedRes.overallValid).toBe(true);
    expect(trustedRes.signerCertificateTrusted).toBe(true);
    expect(trustedRes.signerCertificateValidAtSignTime).toBe(true);

    const untrustedRes = SnapshotVerifier.verify(signed, baseSigner.toVerifier(), {
      signerTrustAnchors: [wrongAnchor],
    });
    expect(untrustedRes.overallValid).toBe(false);
    expect(untrustedRes.signerCertificateTrusted).toBe(false);

    // Missing cert when trust anchors required
    const noCertSigned = new SignedSnapshot({
      record: signed.record,
      localSignatureAlgorithmOid: signed.localSignatureAlgorithmOid,
      localSignature: signed.localSignature,
    });
    const missingCertRes = SnapshotVerifier.verify(noCertSigned, baseSigner.toVerifier(), {
      signerTrustAnchors: [parseX509Certificate(certDer)],
    });
    expect(missingCertRes.overallValid).toBe(false);
    expect(missingCertRes.signerCertificatePresent).toBe(false);
  });

  it("rejects signer certificate expired at signing time", async () => {
    const now = Date.now();
    const day = 86_400_000;
    const baseSigner = NobleLocalSigner.generate(SignatureAlgorithm.EcdsaP256Sha256);
    const expiredCertDer = buildSelfSignedCert(
      baseSigner,
      "Expired Signer",
      new Date(now - 30 * day),
      new Date(now - 2 * day),
    );

    const signerWithExpiredCert = NobleLocalSigner.fromPkcs8Der(
      baseSigner.exportPrivateKeyDer(),
      { certificateDer: expiredCertDer },
    );

    const snap = { mmrSize: 1n, leafCount: 1n, root: new Uint8Array(32).fill(4) };
    const signed = await new SnapshotSigner(signerWithExpiredCert).sign(snap, "expired-node");

    const res = SnapshotVerifier.verify(signed, baseSigner.toVerifier());
    expect(res.signerCertificateValidAtSignTime).toBe(false);
    expect(res.overallValid).toBe(false);
  });

  it("honors AbortSignal on async signing", async () => {
    const signer = NobleLocalSigner.generate(SignatureAlgorithm.EcdsaP256Sha256);
    const snap = { mmrSize: 1n, leafCount: 1n, root: new Uint8Array(32) };
    const ac = new AbortController();
    ac.abort(new Error("cancelled"));
    await expect(
      new SnapshotSigner(signer).sign(snap, "hsm", { signal: ac.signal }),
    ).rejects.toThrow("cancelled");
  });

  it("loads both expanded-key and seed-only ML-DSA PKCS#8 encodings", () => {
    const seed = new Uint8Array(32).fill(0x5a);
    const kp = ml_dsa65.keygen(seed);
    const signer = new NobleLocalSigner({
      algorithm: SignatureAlgorithm.MlDsa65,
      secretKeyBytes: kp.secretKey,
      publicKeyBytes: kp.publicKey,
      mlDsaSeed: seed,
    });
    const expandedOnly = new NobleLocalSigner({
      algorithm: SignatureAlgorithm.MlDsa65,
      secretKeyBytes: kp.secretKey,
      publicKeyBytes: kp.publicKey,
      mlDsaSeed: null,
    });
    const expandedDer = expandedOnly.exportPrivateKeyDer();
    const seedDer = signer.exportPrivateKeyDer();
    expect(seedDer.length).toBeLessThan(expandedDer.length);

    const loadedExpanded = NobleLocalSigner.fromPkcs8Der(expandedDer);
    const loadedSeed = NobleLocalSigner.fromPkcs8Der(seedDer);
    const msg = utf8Encode("ml-dsa-pkcs8-check");
    expect(signer.toVerifier().verify(msg, loadedExpanded.sign(msg))).toBe(true);
    expect(signer.toVerifier().verify(msg, loadedSeed.sign(msg))).toBe(true);
  });

  it("loads both raw (RFC 9909) and OCTET-STRING-wrapped SLH-DSA PKCS#8 encodings", () => {
    const kp = slh_dsa_sha2_128f.keygen();
    const signer = new NobleLocalSigner({
      algorithm: SignatureAlgorithm.SlhDsaSha2_128f,
      secretKeyBytes: kp.secretKey,
      publicKeyBytes: kp.publicKey,
    });
    const rawDer = signer.exportPrivateKeyDer();
    const wrappedDer = derSequence([
      derInteger(0),
      derAlgorithmIdentifier(signer.algorithmOid, false),
      derOctetString(derOctetString(kp.secretKey)),
    ]);

    const loadedRaw = NobleLocalSigner.fromPkcs8Der(rawDer);
    const loadedWrapped = NobleLocalSigner.fromPkcs8Der(wrappedDer);
    const msg = utf8Encode("slh-dsa-pkcs8-check");
    expect(signer.toVerifier().verify(msg, loadedRaw.sign(msg))).toBe(true);
    expect(signer.toVerifier().verify(msg, loadedWrapped.sign(msg))).toBe(true);
  });

  it("parses algorithm aliases and classifies ECDSA, EdDSA, and PQC", () => {
    expect(SignatureAlgorithmInfo.parseName("ecdsa-p256")).toBe(SignatureAlgorithm.EcdsaP256Sha256);
    expect(SignatureAlgorithmInfo.parseName("ML-DSA-65")).toBe(SignatureAlgorithm.MlDsa65);
    expect(SignatureAlgorithmInfo.parseName("slh-dsa-sha2-128f")).toBe(
      SignatureAlgorithm.SlhDsaSha2_128f,
    );
    expect(SignatureAlgorithmInfo.isEcdsa(SignatureAlgorithm.EcdsaP384Sha384)).toBe(true);
    expect(SignatureAlgorithmInfo.isPqc(SignatureAlgorithm.MlDsa87)).toBe(true);
    expect(SignatureAlgorithmInfo.isPqc(SignatureAlgorithm.Ed25519)).toBe(false);
    expect(SignatureAlgorithmInfo.fromOid(SignatureAlgorithmInfo.OID_ED448)).toBe(
      SignatureAlgorithm.Ed448,
    );
    expect(SignatureAlgorithmInfo.fromOid("1.2.3.4.5.999")).toBeUndefined();
  });
});
