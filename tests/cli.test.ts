import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Writable } from "node:stream";
import { describe, expect, it } from "vitest";
import { extractCommand, positional } from "../src/cli/cliArgs.js";
import { runCli } from "../src/cli/main.js";
import { SecureLog } from "../src/index.js";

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

  it.each(["ecdsa-p384", "ed25519", "ml-dsa-65", "slh-dsa-sha2-128f"])(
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
});
