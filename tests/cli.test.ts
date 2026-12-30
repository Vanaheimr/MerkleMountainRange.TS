import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Writable } from "node:stream";
import { describe, it } from "node:test";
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
  it("extracts commands with leading/trailing global flags and parses positionals", () => {
    const r1 = extractCommand(["--json", "--quiet", "verify", "/tmp/log", "--snapshot", "s.bin"]);
    assert.equal(r1.command, "verify");
    assert.deepEqual(r1.subArgs, ["--json", "--quiet", "/tmp/log", "--snapshot", "s.bin"]);

    assert.equal(positional(["--json", "/var/log/cp42"], 0), "/var/log/cp42");
    assert.equal(
      positional(["--snapshot", "snap.bin", "--check-revocation", "/var/log/cp42"], 0),
      "/var/log/cp42",
    );
  });

  it("runs end-to-end keygen, sign, verify, verify-snapshot, and tamper detection", async () => {
    for (const alg of ["ecdsa-p384", "ml-dsa-65"]) {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), `vmmr-cli-${alg}-`));
      try {
        const logDir = path.join(dir, "log");
        const privPath = path.join(dir, "key.pem");
        const pubPath = path.join(dir, "key.pub.pem");
        const snapPath = path.join(dir, "snap.bin");

        const log = SecureLog.open(logDir);
        for (let i = 0; i < 10; i++) log.append(`cli-event-${i}`);
        log.close();

        assert.equal(
          await runCli(["keygen", "--algorithm", alg, "--out", privPath, "--pub", pubPath], captureIo().io),
          0,
        );

        assert.equal(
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
          0,
        );

        const capVerify = captureIo();
        assert.equal(
          await runCli(["--json", "verify", logDir, "--snapshot", snapPath, "--public-key", pubPath], capVerify.io),
          0,
        );
        const vJson = JSON.parse(capVerify.getStdout());
        assert.equal(vJson.Verified, true);
        assert.equal(vJson.EntriesChecked, 10);
        assert.equal(vJson.SnapshotCheck.LocalSignatureValid, true);

        const capSnap = captureIo();
        assert.equal(
          await runCli(["verify-snapshot", "--json", snapPath, "--public-key", pubPath], capSnap.io),
          0,
        );
        const sJson = JSON.parse(capSnap.getStdout());
        assert.equal(sJson.Verified, true);
        assert.equal(sJson.Attributes.env, "unit-test");

        // Tamper log.dat -> exit code 1
        const logFile = path.join(logDir, "log.dat");
        const raw = fs.readFileSync(logFile);
        raw[raw.length - 1] ^= 0xff;
        fs.writeFileSync(logFile, raw);

        assert.equal(
          await runCli(["--json", "verify", logDir, "--snapshot", snapPath, "--public-key", pubPath], captureIo().io),
          1,
        );
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it("returns expected non-zero exit codes on unknown command and missing files", async () => {
    assert.equal(await runCli(["does-not-exist"], captureIo().io), 2);
    assert.equal(
      await runCli(["verify-snapshot", "/nonexistent/missing.bin", "--public-key", "/nonexistent/k.pem"], captureIo().io),
      1,
    );
    assert.equal(
      await runCli(["keygen", "--algorithm", "ml-dsa-65", "--pqc-backend", "invalid", "--out", "x.pem"], captureIo().io),
      2,
    );
  });
});
