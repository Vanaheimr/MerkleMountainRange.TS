import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import * as browserApi from "../src/browser.js";

describe("Browser-safe entrypoint (src/browser.ts & dist/browser/index.js)", () => {
  it("runs full MMR + proofs + snapshot signing/verification using only browser entrypoint", async () => {
    const hasher = new browserApi.Sha256MmrHasher();
    const store = new browserApi.InMemoryMmrStore(hasher.hashSize);
    const mmr = new browserApi.MerkleMountainRange(store, hasher);
    const enc = new TextEncoder();

    for (let i = 0; i < 12; i++) {
      mmr.append(enc.encode(`browser-event-${i}`));
    }
    const root = mmr.computeRoot();
    const proof = mmr.createInclusionProof(7n);
    expect(browserApi.MerkleMountainRange.verifyInclusionProof(hasher, proof, root)).toBe(true);

    const signer = browserApi.NobleLocalSigner.generate(browserApi.SignatureAlgorithm.MlDsa65);
    const pemPriv = signer.exportPrivateKeyPem();
    const pemPub = signer.exportPublicKeyPem();

    const reloadedSigner = browserApi.LocalSignerFactory.fromPkcs8Pem(pemPriv);
    const reloadedVerifier = browserApi.LocalVerifierFactory.fromSpkiPem(pemPub);

    const signed = await new browserApi.SnapshotSigner(reloadedSigner).sign(
      { mmrSize: mmr.size, leafCount: mmr.leafCount, root },
      "browser-client",
      { attributes: browserApi.SnapshotSigner.standardAttributes({ operatorId: "web-user" }) },
    );

    const parsed = browserApi.SignedSnapshot.parse(signed.serialize());
    const ver = browserApi.SnapshotVerifier.verify(parsed, reloadedVerifier);
    expect(ver.overallValid).toBe(true);
    expect(ver.localSignatureValid).toBe(true);
    expect(parsed.record.attributes?.operator).toBe("web-user");
    mmr.close();

    // Hybrid sign/verify via browser entrypoint
    expect(browserApi.isHybrid(browserApi.SignatureAlgorithm.HybridEd25519MlDsa65)).toBe(true);
    const hybridSigner = browserApi.LocalSignerFactory.generate(
      browserApi.SignatureAlgorithm.HybridEd25519MlDsa65,
    );
    expect(hybridSigner).toBeInstanceOf(browserApi.HybridLocalSigner);
    const hPriv = hybridSigner.exportPrivateKeyPem();
    const hPub = hybridSigner.exportPublicKeyPem();
    const hSigner2 = browserApi.LocalSignerFactory.fromPkcs8Pem(hPriv);
    const hVerifier2 = browserApi.LocalVerifierFactory.fromSpkiPem(hPub);
    expect(hVerifier2).toBeInstanceOf(browserApi.HybridLocalVerifier);
    const hMsg = enc.encode("browser-hybrid-test");
    expect(hVerifier2.verify(hMsg, hSigner2.sign(hMsg))).toBe(true);
    hybridSigner.close();
    hSigner2.close();
  });

  it("exports PACKAGE_VERSION matching package.json", () => {
    const pkgPath = path.resolve(import.meta.dirname, "../package.json");
    const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as { name: string; version: string };
    expect(browserApi.PACKAGE_NAME).toBe(pkg.name);
    expect(browserApi.PACKAGE_VERSION).toBe(pkg.version);
  });

  it("built dist/browser/index.js contains zero node: imports or Buffer references", () => {
    const bundlePath = path.resolve(import.meta.dirname, "../dist/browser/index.js");
    if (!fs.existsSync(bundlePath)) return; // skipped only before first build
    const code = fs.readFileSync(bundlePath, "utf8");
    expect(code).not.toMatch(/["']node:[a-z]+["']/);
    expect(code).not.toMatch(/\bBuffer\b/);
  });
});
