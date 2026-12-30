import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Writable } from "node:stream";
import { describe, expect, it } from "vitest";
import { extractCommand, positional } from "../src/cli/cliArgs.js";
import { runCli } from "../src/cli/main.js";
import {
  EvidenceRecord,
  hashData,
  NobleLocalSigner,
  oidForHashAlg,
  RotatingSecureLog,
  SecureLog,
  SignatureAlgorithm,
  SignedSnapshot,
  SnapshotRecord,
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
  parseDer,
  TAG_GENERALIZED_TIME,
  TAG_UTF8_STRING,
  utf8Encode,
} from "../src/signing/asn1.js";

function captureIo() {
  let out = "";
  let err = "";
  const stdout = new Writable({
    write(chunk: Buffer | string, _enc: BufferEncoding, cb: (error?: Error | null) => void) {
      out += chunk.toString();
      cb();
    },
  });
  const stderr = new Writable({
    write(chunk: Buffer | string, _enc: BufferEncoding, cb: (error?: Error | null) => void) {
      err += chunk.toString();
      cb();
    },
  });
  return {
    io: { stdout, stderr },
    getStdout: () => out,
    getStderr: () => err,
  };
}

describe("CLI", () => {
  it("extracts commands with leading and trailing global flags", () => {
    const r1 = extractCommand(["--json", "--quiet", "verify", "/tmp/log", "--snapshot", "s.bin"]);
    expect(r1.command).toBe("verify");
    expect(r1.subArgs).toEqual(["--json", "--quiet", "/tmp/log", "--snapshot", "s.bin"]);

    const r2 = extractCommand(["info", "/tmp/log", "--verbose"]);
    expect(r2.command).toBe("info");
    expect(r2.subArgs).toEqual(["/tmp/log", "--verbose"]);
  });

  it("parses positionals without swallowing arguments after boolean flags", () => {
    expect(positional(["--json", "/var/log/cp42"], 0)).toBe("/var/log/cp42");
    expect(
      positional(["--snapshot", "snap.bin", "--check-revocation", "/var/log/cp42"], 0),
    ).toBe("/var/log/cp42");
  });

  it.each(["ecdsa-p384", "ed25519", "ml-dsa-65", "slh-dsa-sha2-128f", "hybrid-ed25519-ml-dsa-65"])(
    "runs end-to-end keygen, info, sign, verify, verify-snapshot, and tamper detection for %s",
    async (alg) => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), `vmmr-cli-${alg}-`));
      try {
        const logDir = path.join(dir, "log");
        const privPath = path.join(dir, "key.pem");
        const pubPath = path.join(dir, "key.pub.pem");
        const snapPath = path.join(dir, "snap.bin");

        const log = SecureLog.open(logDir);
        for (let i = 0; i < 10; i++) log.append(`cli-event-${i}`);
        log.close();

        expect(
          await runCli(["keygen", "--algorithm", alg, "--out", privPath, "--pub", pubPath], captureIo().io),
        ).toBe(0);

        const capInfo = captureIo();
        expect(await runCli(["info", "--json", logDir], capInfo.io)).toBe(0);
        const infoJson = JSON.parse(capInfo.getStdout());
        expect(infoJson.Entries).toBe(10);

        expect(
          await runCli(
            [
              "sign",
              logDir,
              "--algorithm",
              alg,
              "--key",
              privPath,
              "--standard-attrs",
              "--operator",
              "tester@vanaheimr",
              "--attr",
              "env=unit-test",
              "--out",
              snapPath,
            ],
            captureIo().io,
          ),
        ).toBe(0);

        const capVerify = captureIo();
        expect(
          await runCli(["--json", "verify", logDir, "--snapshot", snapPath, "--public-key", pubPath], capVerify.io),
        ).toBe(0);
        const vJson = JSON.parse(capVerify.getStdout());
        expect(vJson.Verified).toBe(true);
        expect(vJson.EntriesChecked).toBe(10);
        expect(vJson.SnapshotCheck.LocalSignatureValid).toBe(true);

        const capSnap = captureIo();
        expect(
          await runCli(["verify-snapshot", "--json", snapPath, "--public-key", pubPath], capSnap.io),
        ).toBe(0);
        const sJson = JSON.parse(capSnap.getStdout());
        expect(sJson.Verified).toBe(true);
        expect(sJson.Attributes.env).toBe("unit-test");

        // Tamper log.dat -> exit code 1
        const logFile = path.join(logDir, "log.dat");
        const raw = fs.readFileSync(logFile);
        raw[raw.length - 1] ^= 0xff;
        fs.writeFileSync(logFile, raw);

        expect(
          await runCli(["--json", "verify", logDir, "--snapshot", snapPath, "--public-key", pubPath], captureIo().io),
        ).toBe(1);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  it("returns expected non-zero exit codes on unknown command, missing files, and bad backend", async () => {
    expect(await runCli(["does-not-exist"], captureIo().io)).toBe(2);
    expect(
      await runCli(["verify-snapshot", "/nonexistent/missing.bin", "--public-key", "/nonexistent/k.pem"], captureIo().io),
    ).toBe(1);
    expect(
      await runCli(["keygen", "--algorithm", "ml-dsa-65", "--pqc-backend", "invalid", "--out", "x.pem"], captureIo().io),
    ).toBe(2);
  });

  it("runs built-in selftest command cleanly", async () => {
    const cap = captureIo();
    expect(await runCli(["selftest"], cap.io)).toBe(0);
    expect(cap.getStdout()).toContain("All tests passed.");
  });

  it("info and verify open read-only by default (fail on missing dir without creating it), and --recover recovers crashed logs", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "vmmr-cli-ro-"));
    try {
      const missing = path.join(tmp, "never-created");
      expect(await runCli(["info", missing], captureIo().io)).toBe(1);
      expect(fs.existsSync(missing)).toBe(false);

      expect(await runCli(["verify", missing], captureIo().io)).toBe(1);
      expect(fs.existsSync(missing)).toBe(false);

      // Crash a log and test read-only vs --recover
      const logDir = path.join(tmp, "crashed");
      const log = SecureLog.open(logDir);
      log.append("ok-0");
      log.append("ok-1");
      log.append("uncommitted-2");
      log.close();
      fs.truncateSync(path.join(logDir, "log.idx"), 2 * 8 + 3);

      // Read-only verify fails without mutating disk
      expect(await runCli(["verify", logDir], captureIo().io)).toBe(1);
      expect(fs.statSync(path.join(logDir, "log.idx")).size).toBe(2 * 8 + 3);

      // verify --recover repairs and verifies
      const capRec = captureIo();
      expect(await runCli(["--json", "verify", logDir, "--recover"], capRec.io)).toBe(0);
      const recJson = JSON.parse(capRec.getStdout());
      expect(recJson.Verified).toBe(true);
      expect(recJson.EntriesChecked).toBe(2);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("supports append, verify-chain, check-vectors, --json before ers, and fail-closed --check-revocation", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "vmmr-cli-new-"));
    try {
      // 1) append command
      const logDir = path.join(tmp, "append-log");
      const capA1 = captureIo();
      expect(
        await runCli(
          ["append", logDir, "--data", "hello-append", "--producer", "cp1", "--seq", "42", "--json"],
          capA1.io,
        ),
      ).toBe(0);
      const a1 = JSON.parse(capA1.getStdout());
      expect(a1.Command).toBe("append");
      expect(a1.LeafIndex).toBe(0);
      expect(a1.LeafPosition).toBe(1);
      expect(a1.LeafCount).toBe(1);

      // Replay idempotency via CLI
      const capA2 = captureIo();
      expect(
        await runCli(
          ["--json", "append", logDir, "--data", "retry-append", "--producer", "cp1", "--seq", "42"],
          capA2.io,
        ),
      ).toBe(0);
      const a2 = JSON.parse(capA2.getStdout());
      expect(a2.LeafIndex).toBe(0);
      expect(a2.LeafCount).toBe(1);

      // 2) verify-chain command
      const chainDir = path.join(tmp, "chain");
      const rlog = RotatingSecureLog.open(chainDir, {
        policy: { maxEntriesPerSegment: 3n, maxBytesPerSegment: 1024 * 1024 },
      });
      for (let i = 0; i < 10; i++) rlog.append(`c-${i}`);
      rlog.close();

      const capChain = captureIo();
      expect(await runCli(["--json", "verify-chain", chainDir], capChain.io)).toBe(0);
      const chainJson = JSON.parse(capChain.getStdout());
      expect(chainJson.Command).toBe("verify-chain");
      expect(chainJson.Verified).toBe(true);
      expect(chainJson.SegmentCount).toBeGreaterThanOrEqual(3);

      // Delete middle segment -> exit 1
      fs.rmSync(path.join(chainDir, "seg-000001"), { recursive: true, force: true });
      const capChainBad = captureIo();
      expect(await runCli(["verify-chain", chainDir, "--json"], capChainBad.io)).toBe(1);
      expect(JSON.parse(capChainBad.getStdout()).Verified).toBe(false);

      // 3) check-vectors against frozen golden-vectors.json
      const vectorsPath = path.resolve(import.meta.dirname, "../../../vectors/golden-vectors.json");
      if (fs.existsSync(vectorsPath)) {
        const capVec = captureIo();
        expect(await runCli(["--json", "check-vectors", vectorsPath], capVec.io)).toBe(0);
        const vecJson = JSON.parse(capVec.getStdout());
        expect(vecJson.Command).toBe("check-vectors");
        expect(vecJson.Verified).toBe(true);
        expect(vecJson.ChecksRun).toBeGreaterThan(50);
        expect(vecJson.Failures).toEqual([]);
      }

      // 4) --json BEFORE ers verify + fail-closed --check-revocation (exit 2)
      const now = Date.now();
      const day = 86_400_000;
      const encodeGenTime = (d: Date) => {
        const pad = (n: number, len = 2) => String(n).padStart(len, "0");
        const s =
          `${pad(d.getUTCFullYear(), 4)}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}` +
          `${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
        return derWrap(TAG_GENERALIZED_TIME, asciiEncode(s));
      };
      const tsaSigner = NobleLocalSigner.generate(SignatureAlgorithm.EcdsaP256Sha256);
      const tsaName = derSequence([
        derSet([derSequence([derOid("2.5.4.3"), derWrap(TAG_UTF8_STRING, utf8Encode("CLI TSA"))])]),
      ]);
      const sigAlg = derAlgorithmIdentifier(tsaSigner.algorithmOid, false);
      const tbs = derSequence([
        derContextTag(0, true, derInteger(2)),
        derInteger(7n),
        sigAlg,
        tsaName,
        derSequence([encodeGenTime(new Date(now - day)), encodeGenTime(new Date(now + 10 * day))]),
        tsaName,
        tsaSigner.exportPublicKeyDer(),
        derContextTag(
          3,
          true,
          derSequence([
            derSequence([
              derOid("2.5.29.37"),
              derBoolean(true),
              derOctetString(derSequence([derOid("1.3.6.1.5.5.7.3.8")])),
            ]),
          ]),
        ),
      ]);
      const tsaCertDer = derSequence([tbs, sigAlg, derBitString(tsaSigner.sign(tbs))]);

      const snapRec = new SnapshotRecord({
        mmrSize: 1n,
        leafCount: 1n,
        hashAlgorithmId: 1,
        root: new Uint8Array(32).fill(0x11),
        createdAt: new Date(now - 60_000),
        nonce: new Uint8Array(16).fill(0x22),
        signerId: "cli-ers",
      });
      const canonical = snapRec.toCanonicalBytes();
      const tstInfoDer = derSequence([
        derInteger(1),
        derOid("1.2.3.4"),
        derSequence([
          derAlgorithmIdentifier(oidForHashAlg("SHA256"), false),
          derOctetString(hashData(canonical, "SHA256")),
        ]),
        derInteger(1n),
        encodeGenTime(new Date(now - 30_000)),
      ]);
      const signedAttrsSet = derSet([
        derSequence([
          derOid("1.2.840.113549.1.9.3"),
          derSet([derOid("1.2.840.113549.1.9.16.1.4")]),
        ]),
        derSequence([
          derOid("1.2.840.113549.1.9.4"),
          derSet([derOctetString(hashData(tstInfoDer, "SHA256"))]),
        ]),
      ]);
      const signerInfo = derSequence([
        derInteger(1),
        derSequence([tsaName, derInteger(7n)]),
        derAlgorithmIdentifier(oidForHashAlg("SHA256"), false),
        derContextTag(0, true, parseDer(signedAttrsSet).content),
        derAlgorithmIdentifier(tsaSigner.algorithmOid, false),
        derOctetString(tsaSigner.sign(signedAttrsSet)),
      ]);
      const tstDer = derSequence([
        derOid("1.2.840.113549.1.7.2"),
        derContextTag(
          0,
          true,
          derSequence([
            derInteger(3),
            derSet([derAlgorithmIdentifier(oidForHashAlg("SHA256"), false)]),
            derSequence([
              derOid("1.2.840.113549.1.9.16.1.4"),
              derContextTag(0, true, derOctetString(tstInfoDer)),
            ]),
            derContextTag(0, true, tsaCertDer),
            derSet([signerInfo]),
          ]),
        ),
      ]);

      const signed = new SignedSnapshot({
        record: snapRec,
        rfc3161Token: tstDer,
        localSignatureAlgorithmOid: tsaSigner.algorithmOid,
        localSignature: tsaSigner.sign(canonical),
      });
      const er = EvidenceRecord.fromSignedSnapshot(signed, "SHA256");

      const snapPath = path.join(tmp, "ers.snap");
      const erPath = path.join(tmp, "ers.er");
      const tsaPemPath = path.join(tmp, "tsa.pem");
      fs.writeFileSync(snapPath, signed.serialize());
      fs.writeFileSync(erPath, er.encode());
      fs.writeFileSync(tsaPemPath, encodePem("CERTIFICATE", tsaCertDer), "utf8");

      const capErs = captureIo();
      expect(
        await runCli(
          ["--json", "ers", "verify", erPath, "--data", snapPath, "--tsa-trust", tsaPemPath],
          capErs.io,
        ),
      ).toBe(0);
      const ersJson = JSON.parse(capErs.getStdout());
      expect(ersJson.Command).toBe("ers verify");
      expect(ersJson.Verified).toBe(true);

      // Fail-closed --check-revocation returns exit code 2
      expect(
        await runCli(
          ["ers", "verify", erPath, "--data", snapPath, "--check-revocation"],
          captureIo().io,
        ),
      ).toBe(2);
      expect(
        await runCli(["verify", logDir, "--check-revocation"], captureIo().io),
      ).toBe(2);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
