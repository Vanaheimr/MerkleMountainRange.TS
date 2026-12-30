import { getEventListeners } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { AsyncSecureLog, SecureLog } from "../src/index.js";

describe("AsyncSecureLog", () => {
  let dir: string;

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "vmmr-async-"));
  });

  afterEach(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it("round-trips 1000 concurrent appends and matches reopened SecureLog root", async () => {
    const total = 1000;
    const alog = AsyncSecureLog.open(dir, { channelCapacity: 128, maxBatchSize: 64 });
    const promises = [];
    for (let i = 0; i < total; i++) {
      promises.push(alog.enqueue(Buffer.from(`async-${i}`)));
    }
    const results = await Promise.all(promises);
    expect(alog.entryCount).toBe(BigInt(total));
    const expectedRoot = results[results.length - 1].root;
    await alog.close();

    const slog = SecureLog.open(dir);
    expect(slog.entryCount).toBe(BigInt(total));
    expect(slog.computeRoot()).toEqual(expectedRoot);
    for (let i = 0n; i < 20n; i++) {
      expect(slog.verifyEntry(i * 49n)).toBe(true);
    }
    slog.close();
  });

  it("flush waits for all previously enqueued entries", async () => {
    const alog = AsyncSecureLog.open(dir, { channelCapacity: 64, maxBatchSize: 16 });
    const pending = [];
    for (let i = 0; i < 50; i++) pending.push(alog.enqueue(Buffer.from(`f-${i}`)));
    await alog.flush();
    expect(alog.entryCount).toBe(50n);
    await Promise.all(pending);
    await alog.close();
  });

  it("flush returns immediately when nothing is pending", async () => {
    const alog = AsyncSecureLog.open(dir);
    await expect(alog.flush()).resolves.toBeUndefined();
    expect(alog.entryCount).toBe(0n);
    await alog.close();
  });

  it("resolves multiple concurrent flush barriers when worker catches up", async () => {
    const alog = AsyncSecureLog.open(dir, { channelCapacity: 64, maxBatchSize: 8 });
    const appends = [];
    for (let i = 0; i < 40; i++) appends.push(alog.enqueue(Buffer.from(`m-${i}`)));

    const f1 = alog.flush();
    for (let i = 40; i < 80; i++) appends.push(alog.enqueue(Buffer.from(`m-${i}`)));
    const f2 = alog.flush();
    const f3 = alog.flush();

    await Promise.all([f1, f2, f3, ...appends]);
    expect(alog.entryCount).toBe(80n);
    await alog.close();
  });

  it("flush is deterministic across repeated bursts", async () => {
    const alog = AsyncSecureLog.open(dir, { channelCapacity: 32, maxBatchSize: 16 });
    let expected = 0n;
    for (let burst = 0; burst < 5; burst++) {
      const batch = [];
      for (let i = 0; i < 25; i++) {
        batch.push(alog.enqueue(Buffer.from(`burst-${burst}-${i}`)));
      }
      await alog.flush();
      expected += 25n;
      expect(alog.entryCount).toBe(expected);
      await Promise.all(batch);
    }
    await alog.close();
  });

  it("canceled enqueue under backpressure does not deadlock flush", async () => {
    const alog = AsyncSecureLog.open(dir, { channelCapacity: 2, maxBatchSize: 2 });
    const p1 = alog.enqueue(Buffer.from("slot-1"));
    const p2 = alog.enqueue(Buffer.from("slot-2"));

    const ac = new AbortController();
    const canceled = alog.enqueue(Buffer.from("blocked-3"), undefined, ac.signal);
    ac.abort(new Error("backpressure-cancel"));
    await expect(canceled).rejects.toThrow("backpressure-cancel");

    await alog.flush();
    await Promise.all([p1, p2]);
    expect(alog.entryCount).toBe(2n);
    await alog.close();
  });

  it("enqueueRange streams async iterable payloads in order", async () => {
    const alog = AsyncSecureLog.open(dir, { channelCapacity: 16, maxBatchSize: 8 });
    async function* gen() {
      for (let i = 0; i < 25; i++) {
        await Promise.resolve();
        yield Buffer.from(`stream-${i}`);
      }
    }
    const indices: bigint[] = [];
    for await (const res of alog.enqueueRange(gen())) {
      indices.push(res.leafIndex);
    }
    expect(indices.length).toBe(25);
    expect(indices[0]).toBe(0n);
    expect(indices[24]).toBe(24n);
    await alog.close();
  });

  it("skips post-enqueue aborted items so they are NOT written and cleans up abort listeners", async () => {
    const alog = AsyncSecureLog.open(dir, { channelCapacity: 16, maxBatchSize: 16 });
    const sharedAc = new AbortController();
    const cancelAc = new AbortController();

    const p1 = alog.enqueue(Buffer.from("keep-1"), undefined, sharedAc.signal);
    const pAbort = alog.enqueue(Buffer.from("drop-2"), undefined, cancelAc.signal);
    const p3 = alog.enqueue(Buffer.from("keep-3"), undefined, sharedAc.signal);

    // Abort pAbort AFTER enqueue() returned while it is still queued
    cancelAc.abort(new Error("post-enqueue-abort"));
    await expect(pAbort).rejects.toThrow("post-enqueue-abort");

    await alog.flush(sharedAc.signal);
    const [r1, r3] = await Promise.all([p1, p3]);
    expect(r1.leafIndex).toBe(0n);
    expect(r3.leafIndex).toBe(1n);
    expect(alog.entryCount).toBe(2n);

    // Verify abort event listeners were cleaned up (no leak!)
    expect(getEventListeners(sharedAc.signal, "abort").length).toBe(0);
    expect(getEventListeners(cancelAc.signal, "abort").length).toBe(0);
    await alog.close();

    const slog = SecureLog.openReadOnly(dir);
    expect(slog.entryCount).toBe(2n);
    expect(Buffer.from(slog.read(0n).payload).toString("utf8")).toBe("keep-1");
    expect(Buffer.from(slog.read(1n).payload).toString("utf8")).toBe("keep-3");
    slog.close();
  });
});
