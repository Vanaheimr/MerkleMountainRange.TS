import { describe, expect, it } from "vitest";
import {
  buildHybridPreImage,
  getHybridComponents,
  HybridLocalSigner,
  HybridLocalVerifier,
  InvalidDataError,
  isHybrid,
  LocalSignerFactory,
  LocalVerifierFactory,
  NobleLocalSigner,
  NobleLocalVerifier,
  NotSupportedError,
  SignatureAlgorithm,
  SignatureAlgorithmInfo,
  SignedSnapshot,
  SnapshotRecord,
  SnapshotSigner,
  SnapshotVerifier,
} from "../src/index.js";
import { asciiEncode, utf8Encode } from "../src/signing/asn1.js";

const ALL_8_HYBRID_ALGORITHMS: Array<{
  alg: SignatureAlgorithm;
  cliName: string;
  oid: string;
}> = [
  {
    alg: SignatureAlgorithm.HybridEd25519MlDsa44,
    cliName: "hybrid-ed25519-ml-dsa-44",
    oid: "1.3.6.1.4.1.62850.1.1",
  },
  {
    alg: SignatureAlgorithm.HybridEcdsaP256MlDsa44,
    cliName: "hybrid-ecdsa-p256-ml-dsa-44",
    oid: "1.3.6.1.4.1.62850.1.2",
  },
  {
    alg: SignatureAlgorithm.HybridEd25519MlDsa65,
    cliName: "hybrid-ed25519-ml-dsa-65",
    oid: "1.3.6.1.4.1.62850.1.3",
  },
  {
    alg: SignatureAlgorithm.HybridEcdsaP384MlDsa65,
    cliName: "hybrid-ecdsa-p384-ml-dsa-65",
    oid: "1.3.6.1.4.1.62850.1.4",
  },
  {
    alg: SignatureAlgorithm.HybridEd448MlDsa87,
    cliName: "hybrid-ed448-ml-dsa-87",
    oid: "1.3.6.1.4.1.62850.1.5",
  },
  {
    alg: SignatureAlgorithm.HybridEcdsaP521MlDsa87,
    cliName: "hybrid-ecdsa-p521-ml-dsa-87",
    oid: "1.3.6.1.4.1.62850.1.6",
  },
  {
    alg: SignatureAlgorithm.HybridEd25519SlhDsaSha2_128f,
    cliName: "hybrid-ed25519-slh-dsa-sha2-128f",
    oid: "1.3.6.1.4.1.62850.1.7",
  },
  {
    alg: SignatureAlgorithm.HybridEcdsaP256SlhDsaSha2_128f,
    cliName: "hybrid-ecdsa-p256-slh-dsa-sha2-128f",
    oid: "1.3.6.1.4.1.62850.1.8",
  },
];

describe("Hybrid (Classical + Post-Quantum) Signatures (VHRHYB01)", () => {
  it.each(ALL_8_HYBRID_ALGORITHMS)(
    "generates, signs, verifies, detects classical/PQC/trailing tamper, and PEM round-trips for $cliName",
    async ({ alg, cliName, oid }) => {
      expect(isHybrid(alg)).toBe(true);
      expect(SignatureAlgorithmInfo.isHybrid(alg)).toBe(true);
      expect(SignatureAlgorithmInfo.getOid(alg)).toBe(oid);
      expect(SignatureAlgorithmInfo.fromOid(oid)).toBe(alg);
      expect(SignatureAlgorithmInfo.parseName(cliName)).toBe(alg);

      const { classical, pqc } = getHybridComponents(alg);
      expect(SignatureAlgorithmInfo.isPqc(classical)).toBe(false);
      expect(SignatureAlgorithmInfo.isPqc(pqc)).toBe(true);

      const signer = LocalSignerFactory.generate(alg);
      expect(signer).toBeInstanceOf(HybridLocalSigner);
      expect(signer.algorithmOid).toBe(oid);

      const msg = utf8Encode(`hybrid-message-${cliName}`);
      const sig = signer.sign(msg);

      // Verify wire header VHRHYB01
      expect(sig.subarray(0, 8)).toEqual(asciiEncode("VHRHYB01"));
      const dv = new DataView(sig.buffer, sig.byteOffset, sig.byteLength);
      const classicalLen = dv.getUint32(8, false);
      const pqcLen = dv.getUint32(12 + classicalLen, false);
      expect(16 + classicalLen + pqcLen).toBe(sig.length);

      const verifier = signer.toVerifier();
      expect(verifier).toBeInstanceOf(HybridLocalVerifier);
      expect(verifier.verify(msg, sig)).toBe(true);

      // Tamper classical signature half -> MUST fail
      const badClassical = Uint8Array.from(sig);
      badClassical[12 + Math.floor(classicalLen / 2)] ^= 0x01;
      expect(verifier.verify(msg, badClassical)).toBe(false);

      // Tamper PQC signature half -> MUST fail
      const badPqc = Uint8Array.from(sig);
      badPqc[16 + classicalLen + Math.floor(pqcLen / 2)] ^= 0x01;
      expect(verifier.verify(msg, badPqc)).toBe(false);

      // Trailing bytes -> MUST fail
      const trailing = new Uint8Array(sig.length + 1);
      trailing.set(sig, 0);
      trailing[sig.length] = 0x00;
      expect(verifier.verify(msg, trailing)).toBe(false);

      // PEM round-trip with auto-detection through factories
      const privPem = signer.exportPrivateKeyPem();
      const pubPem = signer.exportPublicKeyPem();
      const reloadedSigner = LocalSignerFactory.fromPkcs8Pem(privPem);
      const reloadedVerifier = LocalVerifierFactory.fromSpkiPem(pubPem);
      expect(reloadedSigner).toBeInstanceOf(HybridLocalSigner);
      expect(reloadedVerifier).toBeInstanceOf(HybridLocalVerifier);
      expect(reloadedVerifier.verify(msg, reloadedSigner.sign(msg))).toBe(true);

      // Snapshot round-trip
      const snap = { mmrSize: 3n, leafCount: 2n, root: new Uint8Array(32).fill(0x55) };
      const signed = await new SnapshotSigner(reloadedSigner).sign(snap, `hybrid-${cliName}`);
      const parsed = SignedSnapshot.parse(signed.serialize());
      const res = SnapshotVerifier.verify(parsed, reloadedVerifier);
      expect(res.overallValid).toBe(true);
      expect(res.localSignatureValid).toBe(true);

      signer.close();
      reloadedSigner.close();
    },
  );

  it("builds domain-separated pre-image with exact layout", () => {
    const oid = "1.3.6.1.4.1.62850.1.3";
    const pre = buildHybridPreImage(oid, utf8Encode("hello"));
    expect(pre.subarray(0, 8)).toEqual(asciiEncode("VHRHYB01"));
    const dv = new DataView(pre.buffer, pre.byteOffset, pre.byteLength);
    expect(dv.getUint16(8, false)).toBe(oid.length);
    expect(pre.subarray(10, 10 + oid.length)).toEqual(asciiEncode(oid));
    expect(pre.length).toBe(8 + 2 + oid.length + 64);
  });

  it("zeroizes secret material on close()", () => {
    const signer = NobleLocalSigner.generate(SignatureAlgorithm.Ed25519);
    const verifier = signer.toVerifier();
    const msg = utf8Encode("before-close");
    expect(verifier.verify(msg, signer.sign(msg))).toBe(true);

    signer.close();
    // After zeroizing, signing with zeroed key MUST NOT produce a valid signature for original pubkey
    expect(verifier.verify(msg, signer.sign(msg))).toBe(false);
  });

  it("rejects ECDSA curve mismatch on PKCS#8 load and SPKI OID mismatch", () => {
    const p256Signer = NobleLocalSigner.generate(SignatureAlgorithm.EcdsaP256Sha256);
    expect(() =>
      NobleLocalSigner.fromPkcs8Der(p256Signer.exportPrivateKeyDer(), {
        expectedAlgorithm: SignatureAlgorithm.EcdsaP384Sha384,
      }),
    ).toThrow(/does not match expected/);

    expect(() =>
      NobleLocalVerifier.fromSpkiDer(
        p256Signer.exportPublicKeyDer(),
        SignatureAlgorithmInfo.OID_ECDSA_WITH_SHA384,
      ),
    ).toThrow(InvalidDataError);
  });

  it("fails SnapshotVerifier when verifier OID differs from snapshot OID", async () => {
    const edSigner = NobleLocalSigner.generate(SignatureAlgorithm.Ed25519);
    const ecSigner = NobleLocalSigner.generate(SignatureAlgorithm.EcdsaP256Sha256);
    const snap = { mmrSize: 1n, leafCount: 1n, root: new Uint8Array(32).fill(1) };
    const signed = await new SnapshotSigner(edSigner).sign(snap, "node-1");

    const res = SnapshotVerifier.verify(signed, ecSigner.toVerifier());
    expect(res.localSignatureValid).toBe(false);
    expect(res.overallValid).toBe(false);
    expect(res.warnings.some((w) => w.includes("differs from snapshot OID"))).toBe(true);
  });

  it("preserves raw VHRSNAP1 bytes in SignedSnapshot.parse for verification", () => {
    const signer = NobleLocalSigner.generate(SignatureAlgorithm.Ed25519);
    const root = new Uint8Array(32).fill(0x2a);
    const nonce = new Uint8Array(16).fill(0x07);
    const signerIdBytes = utf8Encode("legacy-v1-node");

    // Build genuine VHRSNAP1 record bytes (no trailing attributes block)
    const v1 = new Uint8Array(8 + 8 + 8 + 4 + 4 + 32 + 8 + 4 + 16 + 4 + signerIdBytes.length);
    const dv = new DataView(v1.buffer);
    let p = 0;
    v1.set(asciiEncode("VHRSNAP1"), p);
    p += 8;
    dv.setBigInt64(p, 7n, false);
    p += 8;
    dv.setBigInt64(p, 4n, false);
    p += 8;
    dv.setInt32(p, SnapshotRecord.HASH_ALG_SHA256, false);
    p += 4;
    dv.setInt32(p, root.length, false);
    p += 4;
    v1.set(root, p);
    p += root.length;
    dv.setBigInt64(p, 1_700_000_000_000n, false);
    p += 8;
    dv.setInt32(p, nonce.length, false);
    p += 4;
    v1.set(nonce, p);
    p += nonce.length;
    dv.setInt32(p, signerIdBytes.length, false);
    p += 4;
    v1.set(signerIdBytes, p);

    const sig = signer.sign(v1);
    const signed = new SignedSnapshot({
      record: SnapshotRecord.parseCanonical(v1),
      rawRecordBytes: v1,
      localSignatureAlgorithmOid: signer.algorithmOid,
      localSignature: sig,
    });

    const parsed = SignedSnapshot.parse(signed.serialize());
    expect(parsed.rawRecordBytes).toEqual(v1);
    const res = SnapshotVerifier.verify(parsed, signer.toVerifier());
    expect(res.localSignatureValid).toBe(true);
    expect(res.overallValid).toBe(true);
  });

  it("fails closed with NotSupportedError when revocation checking is requested", async () => {
    const signer = NobleLocalSigner.generate(SignatureAlgorithm.Ed25519);
    const snap = { mmrSize: 1n, leafCount: 1n, root: new Uint8Array(32).fill(2) };
    const signed = await new SnapshotSigner(signer).sign(snap, "rev-node");

    expect(() =>
      SnapshotVerifier.verify(signed, signer.toVerifier(), { checkTsaRevocation: true }),
    ).toThrow(NotSupportedError);
    expect(() =>
      SnapshotVerifier.verify(signed, signer.toVerifier(), { checkSignerRevocation: true }),
    ).toThrow(NotSupportedError);
  });
});
