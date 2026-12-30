import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  LocalSignerFactory,
  LocalVerifierFactory,
  NodeCryptoLocalSigner,
  SecureLog,
  SignatureAlgorithm,
  SignatureAlgorithmInfo,
  SignedSnapshot,
  SnapshotRecord,
  SnapshotSigner,
  SnapshotVerifier,
} from "../src/index.js";

describe("SnapshotSigner & SnapshotVerifier", () => {
  const allAlgs: SignatureAlgorithm[] = [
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
    SignatureAlgorithm.SlhDsaSha2_192f,
    SignatureAlgorithm.SlhDsaSha2_256f,
  ];

  it("signs, serializes, reloads from PEM (deriving public key), and verifies across algorithms", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vmmr-sign-"));
    try {
      const log = SecureLog.open(path.join(dir, "log"));
      for (let i = 0; i < 10; i++) log.append(`entry-${i}`);
      const snap = log.currentSnapshot();
      log.close();

      for (const alg of allAlgs) {
        const signer = LocalSignerFactory.generate(alg);
        const privPath = path.join(dir, `${alg}.pem`);
        const pubPath = path.join(dir, `${alg}.pub.pem`);
        fs.writeFileSync(privPath, signer.exportPrivateKeyPem(), "utf8");
        fs.writeFileSync(pubPath, signer.exportPublicKeyPem(), "utf8");

        // Reload private key only (public key derived automatically)
        const reloaded = LocalSignerFactory.loadFromPem(privPath);
        const ss = new SnapshotSigner(reloaded);
        const signed = await ss.sign(snap, `signer-${alg}`, {
          attributes: { operator: "alice", alg },
        });
        assert.equal(signed.localSignatureAlgorithmOid, SignatureAlgorithmInfo.getOid(alg));

        const parsed = SignedSnapshot.parse(signed.serialize());
        const verifier = LocalVerifierFactory.loadFromPem(pubPath, parsed.localSignatureAlgorithmOid);
        const res = SnapshotVerifier.verify(parsed, verifier);
        assert.equal(res.localSignatureValid, true, `${alg} local sig`);
        assert.equal(res.overallValid, true, `${alg} overall`);

        // Tamper signature -> fails
        const badSig = Uint8Array.from(parsed.localSignature);
        badSig[0] ^= 0xff;
        const tampered = new SignedSnapshot({
          record: parsed.record,
          rfc3161Token: parsed.rfc3161Token,
          localSignatureAlgorithmOid: parsed.localSignatureAlgorithmOid,
          localSignature: badSig,
          signerCertificateDer: parsed.signerCertificateDer,
        });
        assert.equal(SnapshotVerifier.verify(tampered, verifier).localSignatureValid, false, `${alg} tamper`);
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("binds audit attributes to signature and rejects attribute tampering", async () => {
    const signer = NodeCryptoLocalSigner.generate(SignatureAlgorithm.EcdsaP256Sha256);
    const snap = { mmrSize: 1n, leafCount: 1n, root: new Uint8Array(32).fill(7) };
    const signed = await new SnapshotSigner(signer).sign(snap, "tt", {
      attributes: { operator: "alice", host: "cp42", build_hash: "deadbeef" },
    });

    const parsed = SignedSnapshot.parse(signed.serialize());
    assert.equal(parsed.record.attributes?.operator, "alice");
    assert.equal(SnapshotVerifier.verify(parsed, signer.toVerifier()).overallValid, true);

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
    assert.equal(SnapshotVerifier.verify(badSigned, signer.toVerifier()).localSignatureValid, false);
  });

  it("honors AbortSignal on async signing", async () => {
    const signer = NodeCryptoLocalSigner.generate(SignatureAlgorithm.EcdsaP256Sha256);
    const snap = { mmrSize: 1n, leafCount: 1n, root: new Uint8Array(32) };
    const ac = new AbortController();
    ac.abort(new Error("cancelled"));
    await assert.rejects(() =>
      new SnapshotSigner(signer).sign(snap, "hsm", { signal: ac.signal }),
    );
  });
});
