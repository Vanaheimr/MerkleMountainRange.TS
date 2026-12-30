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
  });

  it("built dist/browser/index.js contains zero node: imports or Buffer references", () => {
    const bundlePath = path.resolve(import.meta.dirname, "../dist/browser/index.js");
    if (!fs.existsSync(bundlePath)) return; // skipped only before first build
    const code = fs.readFileSync(bundlePath, "utf8");
    expect(code).not.toMatch(/["']node:[a-z]+["']/);
    expect(code).not.toMatch(/\bBuffer\b/);
  });
});
