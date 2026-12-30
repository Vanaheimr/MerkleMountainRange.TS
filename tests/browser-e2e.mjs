import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".map": "application/json; charset=utf-8",
};

const TEST_PAGE_HTML = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <title>@vanaheimr/mmr Browser E2E</title>
    <script type="importmap">
      {
        "imports": {
          "@noble/hashes/": "/node_modules/@noble/hashes/",
          "@noble/curves/": "/node_modules/@noble/curves/",
          "@noble/post-quantum/": "/node_modules/@noble/post-quantum/"
        }
      }
    </script>
  </head>
  <body>
    <h1>@vanaheimr/mmr Browser E2E</h1>
    <script type="module">
      import * as vmmr from "/dist/browser/index.js";
      window.__vmmr = vmmr;
    </script>
  </body>
</html>
`;

function startStaticServer() {
  const allowedPrefixes = [
    path.join(REPO_ROOT, "dist", "browser") + path.sep,
    path.join(REPO_ROOT, "node_modules", "@noble") + path.sep,
  ];

  const server = http.createServer((req, res) => {
    const reqPath = new URL(req.url ?? "/", "http://127.0.0.1").pathname;

    if (reqPath === "/" || reqPath === "/index.html") {
      res.writeHead(200, { "Content-Type": MIME_TYPES[".html"] });
      res.end(TEST_PAGE_HTML);
      return;
    }

    const relative = reqPath.replace(/^\/+/, "");
    const resolved = path.resolve(REPO_ROOT, relative);
    const allowed = allowedPrefixes.some((prefix) => resolved.startsWith(prefix));
    if (!allowed || !fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end(`Not found: ${reqPath}`);
      return;
    }

    const ext = path.extname(resolved).toLowerCase();
    res.writeHead(200, {
      "Content-Type": MIME_TYPES[ext] ?? "application/octet-stream",
      "Cache-Control": "no-store",
    });
    fs.createReadStream(resolved).pipe(res);
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        reject(new Error("Failed to bind ephemeral HTTP port."));
        return;
      }
      resolve({ server, url: `http://127.0.0.1:${addr.port}/` });
    });
  });
}

async function launchChromium() {
  const attempts = [];
  const envExec = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
  if (envExec) {
    attempts.push({
      label: `executablePath (${envExec})`,
      options: { headless: true, executablePath: envExec },
    });
  }
  attempts.push(
    { label: "bundled chromium", options: { headless: true } },
    { label: "channel: chrome", options: { headless: true, channel: "chrome" } },
    { label: "channel: msedge", options: { headless: true, channel: "msedge" } },
  );

  const errors = [];
  for (const attempt of attempts) {
    try {
      const browser = await chromium.launch(attempt.options);
      return { browser, label: attempt.label };
    } catch (err) {
      errors.push(`- ${attempt.label}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  throw new Error(
    `Failed to launch Chromium via playwright-core.\n${errors.join("\n")}\n` +
      `Run "npx playwright-core install chromium" or set PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH.`,
  );
}

async function main() {
  const bundlePath = path.join(REPO_ROOT, "dist", "browser", "index.js");
  if (!fs.existsSync(bundlePath)) {
    throw new Error(`Missing browser bundle at ${bundlePath}. Run "npm run build" first.`);
  }

  const { server, url } = await startStaticServer();
  let browser;
  try {
    const launched = await launchChromium();
    browser = launched.browser;
    console.log(`[browser-e2e] Launched ${launched.label} (${browser.version()})`);

    const page = await browser.newPage();
    const pageErrors = [];
    const failedRequests = [];

    page.on("pageerror", (err) => {
      pageErrors.push(err instanceof Error ? err.stack ?? err.message : String(err));
    });
    page.on("requestfailed", (req) => {
      failedRequests.push(`${req.url()} (${req.failure()?.errorText ?? "failed"})`);
    });
    page.on("response", (res) => {
      if (res.status() >= 400) {
        failedRequests.push(`${res.status()} ${res.url()}`);
      }
    });

    await page.goto(url, { waitUntil: "networkidle" });
    await page.waitForFunction(() => Boolean(window.__vmmr), { timeout: 15_000 });

    const summary = await page.evaluate(async () => {
      const assertTrue = (cond, msg) => {
        if (!cond) throw new Error(`Browser assertion failed: ${msg}`);
      };
      const bytesEqual = (a, b) =>
        a.length === b.length && a.every((v, i) => v === b[i]);

      // 1. Verify true browser runtime with zero Node polyfills
      assertTrue(typeof window !== "undefined", "typeof window !== 'undefined'");
      assertTrue(typeof process === "undefined", "typeof process === 'undefined'");
      assertTrue(typeof Buffer === "undefined", "typeof Buffer === 'undefined'");

      const vmmr = window.__vmmr;
      const enc = new TextEncoder();

      // 2. MMR + InMemoryMmrStore + Sha256MmrHasher + inclusion & consistency proofs
      const hasher = new vmmr.Sha256MmrHasher();
      const store = new vmmr.InMemoryMmrStore(hasher.hashSize);
      const mmr = new vmmr.MerkleMountainRange(store, hasher);
      const rootsBySize = new Map();
      for (let i = 0; i < 15; i++) {
        const r = mmr.append(enc.encode(`chromium-leaf-${i}`));
        rootsBySize.set(r.newSize, r.root);
      }
      const root = mmr.computeRoot();

      for (let i = 0n; i < 15n; i++) {
        const inc = mmr.createInclusionProof(i);
        assertTrue(
          vmmr.MerkleMountainRange.verifyInclusionProof(hasher, inc, root),
          `inclusion proof valid for leaf ${i}`,
        );
      }
      // Tampered inclusion proof must fail
      const badInc = mmr.createInclusionProof(4n);
      const tamperedHash = Uint8Array.from(badInc.leafHash);
      tamperedHash[0] ^= 0xff;
      assertTrue(
        !vmmr.MerkleMountainRange.verifyInclusionProof(
          hasher,
          { ...badInc, leafHash: tamperedHash },
          root,
        ),
        "tampered inclusion proof rejected",
      );

      // Consistency proofs across multiple historical sizes
      const sizes = [...rootsBySize.keys()];
      const oldSize = sizes[4];
      const newSize = sizes[sizes.length - 1];
      const cons = mmr.createConsistencyProof(oldSize, newSize);
      assertTrue(
        vmmr.MerkleMountainRange.verifyConsistencyProof(
          hasher,
          cons,
          rootsBySize.get(oldSize),
          rootsBySize.get(newSize),
        ),
        `consistency proof ${oldSize} -> ${newSize}`,
      );
      const wrongRoot = Uint8Array.from(rootsBySize.get(newSize));
      wrongRoot[0] ^= 0x01;
      assertTrue(
        !vmmr.MerkleMountainRange.verifyConsistencyProof(
          hasher,
          cons,
          rootsBySize.get(oldSize),
          wrongRoot,
        ),
        "tampered consistency proof rejected",
      );

      // 3. SnapshotRecord V2 + SignedSnapshot serialization/parsing
      const nonce = new Uint8Array(16);
      crypto.getRandomValues(nonce);
      const snapRec = new vmmr.SnapshotRecord({
        mmrSize: mmr.size,
        leafCount: mmr.leafCount,
        hashAlgorithmId: 1,
        root,
        createdAt: new Date("2026-01-15T12:34:56.789Z"),
        nonce,
        signerId: "chromium-e2e",
        attributes: { env: "browser", suite: "e2e" },
      });
      const recBytes = snapRec.toCanonicalBytes();
      const recMagic = new TextDecoder().decode(recBytes.subarray(0, 8));
      assertTrue(recMagic === "VHRSNAP2", `expected VHRSNAP2 magic, got ${recMagic}`);
      const parsedRec = vmmr.SnapshotRecord.parseCanonical(recBytes);
      assertTrue(parsedRec.mmrSize === mmr.size, "SnapshotRecord mmrSize roundtrip");
      assertTrue(parsedRec.leafCount === mmr.leafCount, "SnapshotRecord leafCount roundtrip");
      assertTrue(bytesEqual(parsedRec.root, root), "SnapshotRecord root roundtrip");
      assertTrue(parsedRec.attributes?.env === "browser", "SnapshotRecord attributes roundtrip");

      // 4. Keygen + PEM roundtrip + sign + verify + tamper rejection for all 5 algorithms
      const algorithms = [
        vmmr.SignatureAlgorithm.EcdsaP256Sha256,
        vmmr.SignatureAlgorithm.Ed25519,
        vmmr.SignatureAlgorithm.MlDsa65,
        vmmr.SignatureAlgorithm.SlhDsaSha2_128f,
        vmmr.SignatureAlgorithm.HybridEd25519MlDsa65,
      ];
      const testedAlgs = [];

      for (const alg of algorithms) {
        const signer = vmmr.LocalSignerFactory.generate(alg);
        const privPem = signer.exportPrivateKeyPem();
        const pubPem = signer.exportPublicKeyPem();
        const reloadedSigner = vmmr.LocalSignerFactory.fromPkcs8Pem(privPem);
        const reloadedVerifier = vmmr.LocalVerifierFactory.fromSpkiPem(pubPem);

        const signed = await new vmmr.SnapshotSigner(reloadedSigner).sign(
          { mmrSize: mmr.size, leafCount: mmr.leafCount, root },
          `browser-${alg}`,
          { attributes: { alg: String(alg), runtime: "chromium" } },
        );

        if (alg === vmmr.SignatureAlgorithm.HybridEd25519MlDsa65) {
          const hybMagic = new TextDecoder().decode(signed.localSignature.subarray(0, 8));
          assertTrue(hybMagic === "VHRHYB01", `expected VHRHYB01 hybrid signature, got ${hybMagic}`);
        }

        const wire = signed.serialize();
        const parsedSigned = vmmr.SignedSnapshot.parse(wire);
        const verifyOk = vmmr.SnapshotVerifier.verify(parsedSigned, reloadedVerifier);
        assertTrue(verifyOk.overallValid, `${alg} verification failed`);
        assertTrue(verifyOk.localSignatureValid, `${alg} localSignatureValid failed`);

        // Flip one bit in the signature and verify rejection
        const badSig = Uint8Array.from(parsedSigned.localSignature);
        badSig[badSig.length - 1] ^= 0xff;
        const tampered = new vmmr.SignedSnapshot({
          record: parsedSigned.record,
          rfc3161Token: parsedSigned.rfc3161Token,
          localSignatureAlgorithmOid: parsedSigned.localSignatureAlgorithmOid,
          localSignature: badSig,
          signerCertificateDer: parsedSigned.signerCertificateDer,
        });
        const verifyBad = vmmr.SnapshotVerifier.verify(tampered, reloadedVerifier);
        assertTrue(!verifyBad.overallValid, `${alg} tampered signature was not rejected`);
        assertTrue(!verifyBad.localSignatureValid, `${alg} tampered localSignatureValid was not false`);

        signer.close();
        reloadedSigner.close();
        testedAlgs.push(String(alg));
      }

      // 5. EvidenceRecord (RFC 4998) DER encode/decode inside Chromium
      const sha256Oid = vmmr.EvidenceRecord.oidForHashAlg("SHA256");
      const fakeTst = new Uint8Array([0x30, 0x06, 0x04, 0x04, 0xde, 0xad, 0xbe, 0xef]);
      const h1 = new Uint8Array(32).fill(0x11);
      const h2 = new Uint8Array(32).fill(0x22);
      const er = new vmmr.EvidenceRecord(
        [
          {
            archiveTimeStamps: [
              {
                timeStampToken: fakeTst,
                digestAlgorithmOid: sha256Oid,
                reducedHashtree: [[h1, h2]],
              },
            ],
          },
        ],
        [sha256Oid],
      );
      const erDer = er.encode();
      const decodedEr = vmmr.EvidenceRecord.decode(erDer);
      assertTrue(decodedEr.chains.length === 1, "ERS chain count");
      assertTrue(decodedEr.digestAlgorithmOids[0] === sha256Oid, "ERS digest OID");
      const decodedAts = decodedEr.chains[0].archiveTimeStamps[0];
      assertTrue(bytesEqual(decodedAts.timeStampToken, fakeTst), "ERS TST bytes");
      assertTrue(
        decodedAts.reducedHashtree?.length === 1 &&
          decodedAts.reducedHashtree[0].length === 2 &&
          bytesEqual(decodedAts.reducedHashtree[0][0], h1) &&
          bytesEqual(decodedAts.reducedHashtree[0][1], h2),
        "ERS reducedHashtree roundtrip",
      );
      assertTrue(bytesEqual(decodedEr.encode(), erDer), "ERS canonical DER roundtrip");

      const finalLeafCount = Number(mmr.leafCount);
      const finalMmrSize = Number(mmr.size);
      mmr.close();
      return {
        leafCount: finalLeafCount,
        mmrSize: finalMmrSize,
        testedAlgs,
        erDerBytes: erDer.length,
      };
    });

    assert.equal(pageErrors.length, 0, `Browser page errors:\n${pageErrors.join("\n")}`);
    assert.equal(failedRequests.length, 0, `Failed HTTP requests:\n${failedRequests.join("\n")}`);

    console.log(
      `[browser-e2e] PASS — ${summary.leafCount} leaves (size ${summary.mmrSize}), ` +
        `algorithms=[${summary.testedAlgs.join(", ")}], ERS=${summary.erDerBytes}B`,
    );
  } finally {
    if (browser) {
      await browser.close();
    }
    await new Promise((resolve) => server.close(() => resolve()));
  }
}

await main();
