import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  DefaultFrameFormat,
  FileMmrStore,
  FrameFormat,
  InvalidDataError,
  MerkleMountainRange,
  ReplayProtectionStore,
  SecureLog,
  Sha256MmrHasher,
} from "../src/index.js";

class TestExtendedFrameFormat extends FrameFormat {
  readonly formatId = 42;
  readonly name = "test-v1";
  readonly headerSize = 16;

  encodeHeader(dest: Uint8Array, timestamp: bigint, payloadLength: number): void {
    const dv = new DataView(dest.buffer, dest.byteOffset, dest.byteLength);
    dv.setBigInt64(0, timestamp, false);
    dv.setInt32(8, payloadLength, false);
    dv.setUint32(12, 0xcafebabe, false);
  }

  decodeHeader(src: Uint8Array): { timestamp: bigint; payloadLength: number } {
    const dv = new DataView(src.buffer, src.byteOffset, src.byteLength);
    const timestamp = dv.getBigInt64(0, false);
    const payloadLength = dv.getInt32(8, false);
    if (dv.getUint32(12, false) !== 0xcafebabe) {
      throw new InvalidDataError("Bad extended frame tag.");
    }
    return { timestamp, payloadLength };
  }
}

describe("SecureLog", () => {
  let dir: string;

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "vmmr-slog-"));
  });

  afterEach(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it("appends, reopens, and verifies 25 entries", () => {
    let expectedRoot: Uint8Array;
    {
      const log = SecureLog.open(dir);
      for (let i = 0; i < 25; i++) log.append(`event-${i}`);
      expectedRoot = log.computeRoot();
      for (let i = 0n; i < 25n; i++) expect(log.verifyEntry(i)).toBe(true);
      log.close();
    }
    {
      const log = SecureLog.open(dir);
      expect(log.entryCount).toBe(25n);
      expect(log.computeRoot()).toEqual(expectedRoot);
      expect(Buffer.from(log.read(12n).payload).toString("utf8")).toBe("event-12");
      log.close();
    }
  });

  it("initializes new log files with DefaultFrameFormat", () => {
    const log = SecureLog.open(dir);
    expect(log.frameFormat.formatId).toBe(DefaultFrameFormat.ID);
    log.close();
  });

  it("verifies inclusion proof created from SecureLog against root", () => {
    const log = SecureLog.open(dir);
    for (let i = 0; i < 16; i++) log.append(`item-${i}`);
    const root = log.computeRoot();
    const proof = log.createInclusionProof(13n);
    expect(MerkleMountainRange.verifyInclusionProof(log.hasher, proof, root)).toBe(true);
    log.close();
  });

  it("throws InvalidDataError and returns false from verifyEntry on corrupted frame length (read-only)", () => {
    {
      const log = SecureLog.open(dir);
      log.append("hello world");
      log.close();
    }
    const logPath = path.join(dir, "log.dat");
    const raw = fs.readFileSync(logPath);
    raw.set([0x7f, 0xff, 0xff, 0xff], 16 + 8);
    fs.writeFileSync(logPath, raw);

    const log = SecureLog.openReadOnly(dir);
    expect(() => log.read(0n)).toThrow(InvalidDataError);
    expect(log.verifyEntry(0n)).toBe(false);
    log.close();
  });

  it("detects single-bit payload tampering via verifyEntry", () => {
    {
      const log = SecureLog.open(dir);
      log.append("untampered-payload");
      log.close();
    }
    const logPath = path.join(dir, "log.dat");
    const raw = fs.readFileSync(logPath);
    raw[raw.length - 1] ^= 0x01;
    fs.writeFileSync(logPath, raw);

    const log = SecureLog.open(dir);
    expect(log.verifyEntry(0n)).toBe(false);
    log.close();
  });

  it("reads and appends legacy log.dat without preamble", () => {
    const hasher = new Sha256MmrHasher();
    const payload0 = Buffer.from("legacy-entry-0", "utf8");
    const frame0 = new Uint8Array(DefaultFrameFormat.instance.headerSize + payload0.length);
    DefaultFrameFormat.instance.encodeHeader(frame0, 1_700_000_000_000_000n, payload0.length);
    frame0.set(payload0, DefaultFrameFormat.instance.headerSize);

    fs.writeFileSync(path.join(dir, "log.dat"), frame0);
    fs.writeFileSync(path.join(dir, "log.idx"), new Uint8Array(8));
    const store = FileMmrStore.open(path.join(dir, "mmr.dat"), hasher.hashSize);
    const mmr = new MerkleMountainRange(store, hasher);
    mmr.append(frame0);
    mmr.close();

    const log = SecureLog.open(dir);
    expect(log.entryCount).toBe(1n);
    expect(log.verifyEntry(0n)).toBe(true);
    expect(Buffer.from(log.read(0n).payload)).toEqual(payload0);
    expect(log.read(0n).fileOffset).toBe(0n);

    log.append("new-entry-1");
    expect(log.entryCount).toBe(2n);
    expect(log.verifyEntry(0n)).toBe(true);
    expect(log.verifyEntry(1n)).toBe(true);
    log.close();
  });

  it("recovers from 3-file power loss and prunes uncommitted replay entries", () => {
    let rootAt3: Uint8Array;
    {
      const log = SecureLog.open(dir);
      for (let i = 0; i < 3; i++) {
        log.append(`ok-${i}`, { producerId: "cp1", producerSequence: BigInt(i) });
      }
      rootAt3 = log.computeRoot();
      log.append("uncommitted-4", { producerId: "cp1", producerSequence: 3n });
      log.close();
    }

    fs.truncateSync(path.join(dir, "log.idx"), 3 * 8 + 3);

    const warnings: string[] = [];
    const recovered = SecureLog.open(dir, {
      logger: { warn: (m) => warnings.push(m) },
    });
    expect(recovered.entryCount).toBe(3n);
    expect(recovered.computeRoot()).toEqual(rootAt3);
    expect(recovered.verifyInternalConsistency()).toBe(true);
    expect(warnings.some((m) => m.includes("recovery"))).toBe(true);

    const retry = recovered.append("retried-4", { producerId: "cp1", producerSequence: 3n });
    expect(retry.leafIndex).toBe(3n);
    expect(recovered.entryCount).toBe(4n);
    expect(recovered.verifyEntry(3n)).toBe(true);
    recovered.close();
  });

  it("openReadOnly throws on missing directory without creating it and rejects writes", () => {
    const missingDir = path.join(dir, "nonexistent-sub");
    expect(() => SecureLog.openReadOnly(missingDir)).toThrow();
    expect(fs.existsSync(missingDir)).toBe(false);

    const missingFile = path.join(dir, "nonexistent-mmr.dat");
    expect(() => FileMmrStore.openReadOnly(missingFile, 32)).toThrow();
    expect(fs.existsSync(missingFile)).toBe(false);

    const rw = SecureLog.open(dir);
    rw.append("entry-0");
    rw.close();

    const ro = SecureLog.openReadOnly(dir);
    expect(ro.readOnly).toBe(true);
    expect(ro.entryCount).toBe(1n);
    expect(ro.verifyEntry(0n)).toBe(true);
    expect(() => ro.append("should-fail")).toThrow(/read-only/i);
    ro.close();
  });

  it("recovers when log.dat is truncated mid-payload of the last entry", () => {
    let rootAt3: Uint8Array;
    let logLenAt3: number;
    {
      const log = SecureLog.open(dir);
      for (let i = 0; i < 3; i++) {
        log.append(`complete-${i}`, { producerId: "cp-trunc", producerSequence: BigInt(i) });
      }
      rootAt3 = log.computeRoot();
      logLenAt3 = log.logFileLength;
      log.append("this-payload-will-be-truncated-mid-way", {
        producerId: "cp-trunc",
        producerSequence: 3n,
      });
      log.close();
    }

    // Keep the 12-byte header of entry 3 intact, but cut off half its payload!
    const logDatPath = path.join(dir, "log.dat");
    fs.truncateSync(logDatPath, logLenAt3 + 12 + 5);

    const recovered = SecureLog.open(dir);
    expect(recovered.entryCount).toBe(3n);
    expect(recovered.computeRoot()).toEqual(rootAt3);
    expect(recovered.verifyInternalConsistency()).toBe(true);
    for (let i = 0n; i < 3n; i++) expect(recovered.verifyEntry(i)).toBe(true);

    // Replay protection entry for rolled-back leaf 3 was pruned so producerSequence 3n can be re-appended
    const retry = recovered.append("redelivered-3", {
      producerId: "cp-trunc",
      producerSequence: 3n,
    });
    expect(retry.leafIndex).toBe(3n);
    expect(recovered.entryCount).toBe(4n);
    recovered.close();
  });

  it("prevents concurrent in-process writers while allowing openReadOnly and releases cleanly on close", () => {
    const baselineExitListeners = process.listenerCount("exit");
    const lockPath = path.join(dir, ".vmmr.lock");

    const writer1 = SecureLog.open(dir);
    try {
      writer1.append("locked-entry-0");
      expect(fs.existsSync(lockPath)).toBe(true);
      const lockInfo = JSON.parse(fs.readFileSync(lockPath, "utf8"));
      expect(lockInfo.pid).toBe(process.pid);
      expect(typeof lockInfo.createdAt).toBe("string");

      // Second read-write open in the same process MUST fail
      expect(() => SecureLog.open(dir)).toThrow(
        /SecureLog directory is already locked by another writer/,
      );

      // Read-only open MUST succeed while writer holds the lock
      const reader = SecureLog.openReadOnly(dir);
      try {
        expect(reader.entryCount).toBe(1n);
        expect(reader.verifyEntry(0n)).toBe(true);
      } finally {
        reader.close();
      }
    } finally {
      writer1.close();
    }

    // Lockfile removed and exit listener unregistered (no leak)
    expect(fs.existsSync(lockPath)).toBe(false);
    expect(process.listenerCount("exit")).toBe(baselineExitListeners);

    // Reopening read-write after close succeeds
    const writer2 = SecureLog.open(dir);
    try {
      writer2.append("locked-entry-1");
      expect(writer2.entryCount).toBe(2n);
    } finally {
      writer2.close();
    }
    expect(fs.existsSync(lockPath)).toBe(false);
    expect(process.listenerCount("exit")).toBe(baselineExitListeners);
  });

  it("releases writer lock if SecureLog.open throws midway", () => {
    const log = SecureLog.open(dir);
    log.append("entry-0");
    log.close();

    // Opening with a mismatched frameFormat throws midway after lock acquisition
    const custom = new TestExtendedFrameFormat();
    expect(() => SecureLog.open(dir, { frameFormat: custom })).toThrow();
    expect(fs.existsSync(path.join(dir, ".vmmr.lock"))).toBe(false);

    // Subsequent normal open succeeds
    const reopened = SecureLog.open(dir);
    expect(reopened.entryCount).toBe(1n);
    reopened.close();
  });

  it("recovers stale .vmmr.lock left by a dead PID", () => {
    const exitedChild = spawnSync(process.execPath, ["-e", "process.exit(0)"]);
    const deadPid = exitedChild.pid;
    expect(deadPid).toBeGreaterThan(0);

    const lockPath = path.join(dir, ".vmmr.lock");
    fs.writeFileSync(
      lockPath,
      JSON.stringify({ pid: deadPid, createdAt: "2020-01-01T00:00:00.000Z" }),
      "utf8",
    );

    const log = SecureLog.open(dir);
    try {
      log.append("after-stale-lock");
      const currentLock = JSON.parse(fs.readFileSync(lockPath, "utf8"));
      expect(currentLock.pid).toBe(process.pid);
    } finally {
      log.close();
    }
    expect(fs.existsSync(lockPath)).toBe(false);
  });

  it("enforces cross-process writer lock while permitting read-only access", async () => {
    const secureLogUrl = pathToFileURL(
      path.resolve(import.meta.dirname, "../src/core/secureLog.ts"),
    ).href;

    const childScript = `
      import module from "node:module";
      module.registerHooks({
        resolve(specifier, ctx, next) {
          try {
            return next(specifier, ctx);
          } catch (err) {
            if (specifier.endsWith(".js")) {
              return next(specifier.slice(0, -3) + ".ts", ctx);
            }
            throw err;
          }
        },
      });
      const { SecureLog } = await import(${JSON.stringify(secureLogUrl)});
      const log = SecureLog.open(process.argv[1]);
      log.append("from-child-writer");
      process.stdout.write("LOCKED\\n");
      process.stdin.resume();
      process.stdin.on("data", () => {
        log.close();
        process.exit(0);
      });
    `;

    const child = spawn(process.execPath, ["--input-type=module", "-e", childScript, dir], {
      stdio: ["pipe", "pipe", "pipe"],
    });

    let stderrText = "";
    child.stderr.on("data", (chunk: Buffer) => {
      stderrText += chunk.toString("utf8");
    });

    try {
      await new Promise<void>((resolve, reject) => {
        let out = "";
        child.stdout.on("data", (chunk: Buffer) => {
          out += chunk.toString("utf8");
          if (out.includes("LOCKED")) resolve();
        });
        child.once("exit", (code) => {
          if (!out.includes("LOCKED")) {
            reject(new Error(`Child exited early (code ${code}): ${stderrText}`));
          }
        });
        child.once("error", reject);
      });

      // Parent read-write open MUST be rejected with child's PID
      expect(() => SecureLog.open(dir)).toThrow(
        new RegExp(`already locked by another writer \\(pid ${child.pid}\\)`),
      );

      // Parent read-only open MUST succeed while child holds lock
      const ro = SecureLog.openReadOnly(dir);
      try {
        expect(ro.entryCount).toBe(1n);
        expect(Buffer.from(ro.read(0n).payload).toString("utf8")).toBe("from-child-writer");
        expect(ro.verifyEntry(0n)).toBe(true);
      } finally {
        ro.close();
      }

      // Ask child to close cleanly and wait for exit
      const exitPromise = new Promise<number | null>((resolve) => {
        child.once("exit", (code) => resolve(code));
      });
      child.stdin.write("quit\n");
      child.stdin.end();
      const exitCode = await exitPromise;
      expect(exitCode).toBe(0);

      // Now parent read-write open MUST succeed
      const parentLog = SecureLog.open(dir);
      try {
        parentLog.append("from-parent-after-child");
        expect(parentLog.entryCount).toBe(2n);
      } finally {
        parentLog.close();
      }
    } finally {
      if (child.exitCode === null) {
        child.kill();
      }
    }
  });
});

describe("ReplayProtectionStore", () => {
  let dir: string;

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "vmmr-replay-"));
  });

  afterEach(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it("returns existing leaf for duplicate producer+sequence", () => {
    const log = SecureLog.open(dir);
    const r1 = log.append("first", { producerId: "cp1", producerSequence: 42n });
    const r2 = log.append("duplicate", { producerId: "cp1", producerSequence: 42n });
    expect(r2.leafIndex).toBe(r1.leafIndex);
    expect(log.entryCount).toBe(1n);
    log.close();
  });

  it("persists same sequence from different producers independently", () => {
    const log = SecureLog.open(dir);
    const r1 = log.append("from-a", { producerId: "cpA", producerSequence: 1n });
    const r2 = log.append("from-b", { producerId: "cpB", producerSequence: 1n });
    expect(r1.leafIndex).toBe(0n);
    expect(r2.leafIndex).toBe(1n);
    expect(log.entryCount).toBe(2n);
    log.close();
  });

  it("survives reopen and creates producers.idx sidecar file", () => {
    {
      const log = SecureLog.open(dir);
      log.append("persisted", { producerId: "cp9", producerSequence: 100n });
      log.close();
    }
    expect(fs.existsSync(path.join(dir, "producers.idx"))).toBe(true);

    const reopened = SecureLog.open(dir);
    const dup = reopened.append("retry", { producerId: "cp9", producerSequence: 100n });
    expect(dup.leafIndex).toBe(0n);
    expect(reopened.entryCount).toBe(1n);
    reopened.close();
  });

  it("deduplicates duplicate producer+sequence within appendBatch", () => {
    const log = SecureLog.open(dir);
    const opts = { producerId: "cp42", producerSequence: 77n };
    const res = log.appendBatch([
      { payload: Buffer.from("first"), options: opts },
      { payload: Buffer.from("second"), options: opts },
      { payload: Buffer.from("third"), options: { producerId: "cp42", producerSequence: 78n } },
    ]);
    expect(log.entryCount).toBe(2n);
    expect(res[0].leafIndex).toBe(0n);
    expect(res[1].leafIndex).toBe(0n);
    expect(res[2].leafIndex).toBe(1n);
    log.close();
  });

  it("truncates corrupted partial tail in producers.idx on reopen", () => {
    const idxPath = path.join(dir, "tail-producers.idx");
    {
      const store = ReplayProtectionStore.open(idxPath);
      store.add("cp1", 1n, 0n);
      store.add("cp1", 2n, 1n);
      store.close();
    }
    fs.appendFileSync(idxPath, Buffer.from([0x00, 0x04, 0x63, 0x70]));

    const reopened = ReplayProtectionStore.open(idxPath);
    expect(reopened.count).toBe(2);
    expect(reopened.tryGet("cp1", 1n)).toBe(0n);
    expect(reopened.tryGet("cp1", 2n)).toBe(1n);
    reopened.close();
  });

  it("evicts oldest FIFO entries and compacts disk when bounded", () => {
    const idxPath = path.join(dir, "bounded-producers.idx");
    const store = ReplayProtectionStore.open(idxPath, 3);
    for (let i = 0; i < 10; i++) store.add("cp1", BigInt(i), BigInt(i));
    expect(store.count).toBe(3);
    expect(store.tryGet("cp1", 0n)).toBeUndefined();
    expect(store.tryGet("cp1", 7n)).toBe(7n);
    expect(store.tryGet("cp1", 9n)).toBe(9n);

    const beforeLen = fs.statSync(idxPath).size;
    store.compact();
    expect(fs.statSync(idxPath).size).toBeLessThan(beforeLen);
    expect(fs.existsSync(`${idxPath}.tmp`)).toBe(false);
    store.close();

    // Reopen after atomic compaction and verify active entries survived intact
    const reopened = ReplayProtectionStore.open(idxPath, 3);
    expect(reopened.count).toBe(3);
    expect(reopened.tryGet("cp1", 7n)).toBe(7n);
    expect(reopened.tryGet("cp1", 8n)).toBe(8n);
    expect(reopened.tryGet("cp1", 9n)).toBe(9n);
    reopened.close();
  });
});

describe("FrameFormat", () => {
  it("round-trips DefaultFrameFormat header", () => {
    const buf = new Uint8Array(DefaultFrameFormat.instance.headerSize);
    const ts = 1_750_000_123_456_789n;
    DefaultFrameFormat.instance.encodeHeader(buf, ts, 4096);
    const decoded = DefaultFrameFormat.instance.decodeHeader(buf);
    expect(decoded.timestamp).toBe(ts);
    expect(decoded.payloadLength).toBe(4096);
  });

  it("throws on unknown format ID", () => {
    expect(() => FrameFormat.byId(9999)).toThrow(/Unknown frame format/i);
  });

  it("registers custom FrameFormat and auto-detects it on reopen", () => {
    const custom = new TestExtendedFrameFormat();
    FrameFormat.register(custom);
    expect(FrameFormat.byId(42)).toBe(custom);

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vmmr-fmt-"));
    try {
      {
        const log = SecureLog.open(dir, { frameFormat: custom });
        log.append("custom-frame-payload");
        expect(log.frameFormat.formatId).toBe(42);
        log.close();
      }
      {
        const log = SecureLog.open(dir);
        expect(log.frameFormat.formatId).toBe(42);
        expect(log.entryCount).toBe(1n);
        expect(log.verifyEntry(0n)).toBe(true);
        log.close();
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
