import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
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

describe("SecureLog, FrameFormat, ReplayProtectionStore", () => {
  it("appends, reopens, verifies entries and proofs", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vmmr-slog-"));
    try {
      let expectedRoot: Uint8Array;
      {
        const log = SecureLog.open(dir);
        for (let i = 0; i < 25; i++) log.append(`event-${i}`);
        expectedRoot = log.computeRoot();
        for (let i = 0n; i < 25n; i++) assert.equal(log.verifyEntry(i), true);
        assert.equal(log.frameFormat.formatId, DefaultFrameFormat.ID);
        log.close();
      }
      {
        const log = SecureLog.open(dir);
        assert.equal(log.entryCount, 25n);
        assert.deepEqual(log.computeRoot(), expectedRoot);
        const proof = log.createInclusionProof(13n);
        assert.equal(MerkleMountainRange.verifyInclusionProof(log.hasher, proof, expectedRoot), true);
        log.close();
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("detects corrupted frame length", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vmmr-corrupt-"));
    try {
      {
        const log = SecureLog.open(dir);
        log.append("hello world");
        log.close();
      }
      const logPath = path.join(dir, "log.dat");
      const raw = fs.readFileSync(logPath);
      raw.set([0x7f, 0xff, 0xff, 0xff], 16 + 8);
      fs.writeFileSync(logPath, raw);

      const log = SecureLog.open(dir);
      assert.throws(() => log.read(0n), InvalidDataError);
      assert.equal(log.verifyEntry(0n), false);
      log.close();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reads and appends legacy log.dat without preamble", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vmmr-legacy-"));
    try {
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
      assert.equal(log.entryCount, 1n);
      assert.equal(log.verifyEntry(0n), true);
      assert.deepEqual(Buffer.from(log.read(0n).payload), payload0);
      assert.equal(log.read(0n).fileOffset, 0n);

      log.append("new-entry-1");
      assert.equal(log.entryCount, 2n);
      assert.equal(log.verifyEntry(0n), true);
      assert.equal(log.verifyEntry(1n), true);
      log.close();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("recovers from 3-file power loss and prunes replay sidecar", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vmmr-power-"));
    try {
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

      // Truncate log.idx to 3*8 + 3 partial bytes
      fs.truncateSync(path.join(dir, "log.idx"), 3 * 8 + 3);

      const warnings: string[] = [];
      const recovered = SecureLog.open(dir, {
        logger: { warn: (m) => warnings.push(m) },
      });
      assert.equal(recovered.entryCount, 3n);
      assert.deepEqual(recovered.computeRoot(), rootAt3);
      assert.equal(recovered.verifyInternalConsistency(), true);
      assert.ok(warnings.some((m) => m.includes("recovery")));

      const retry = recovered.append("retried-4", { producerId: "cp1", producerSequence: 3n });
      assert.equal(retry.leafIndex, 3n);
      assert.equal(recovered.entryCount, 4n);
      assert.equal(recovered.verifyEntry(3n), true);
      recovered.close();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("handles replay deduplication, batching, tail truncation, and bounded FIFO compaction", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vmmr-replay-"));
    try {
      {
        const log = SecureLog.open(dir);
        const opts = { producerId: "cp42", producerSequence: 77n };
        const res = log.appendBatch([
          { payload: Buffer.from("first"), options: opts },
          { payload: Buffer.from("second"), options: opts },
          { payload: Buffer.from("third"), options: { producerId: "cp42", producerSequence: 78n } },
        ]);
        assert.equal(log.entryCount, 2n);
        assert.equal(res[0].leafIndex, 0n);
        assert.equal(res[1].leafIndex, 0n);
        assert.equal(res[2].leafIndex, 1n);
        log.close();
      }

      // Bounded FIFO & compaction + corrupted tail
      const idxPath = path.join(dir, "bounded-producers.idx");
      {
        const store = ReplayProtectionStore.open(idxPath, 3);
        for (let i = 0; i < 10; i++) store.add("cp1", BigInt(i), BigInt(i));
        assert.equal(store.count, 3);
        assert.equal(store.tryGet("cp1", 0n), undefined);
        assert.equal(store.tryGet("cp1", 7n), 7n);
        assert.equal(store.tryGet("cp1", 9n), 9n);
        const beforeLen = fs.statSync(idxPath).size;
        store.compact();
        assert.ok(fs.statSync(idxPath).size < beforeLen);
        store.close();
      }

      fs.appendFileSync(idxPath, Buffer.from([0x00, 0x04, 0x63, 0x70]));
      {
        const reopened = ReplayProtectionStore.open(idxPath, 3);
        assert.equal(reopened.count, 3);
        assert.equal(reopened.tryGet("cp1", 8n), 8n);
        reopened.close();
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("registers and auto-detects custom FrameFormat", () => {
    const custom = new TestExtendedFrameFormat();
    FrameFormat.register(custom);
    assert.equal(FrameFormat.byId(42), custom);

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vmmr-fmt-"));
    try {
      {
        const log = SecureLog.open(dir, { frameFormat: custom });
        log.append("custom-frame-payload");
        assert.equal(log.frameFormat.formatId, 42);
        log.close();
      }
      {
        const log = SecureLog.open(dir);
        assert.equal(log.frameFormat.formatId, 42);
        assert.equal(log.entryCount, 1n);
        assert.equal(log.verifyEntry(0n), true);
        log.close();
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
