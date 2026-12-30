import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { AsyncSecureLog, SecureLog } from "../src/index.js";

describe("AsyncSecureLog", () => {
  it("batches async appends with flush watermark barrier", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vmmr-async-"));
    try {
      const total = 1000;
      const alog = AsyncSecureLog.open(dir, { channelCapacity: 128, maxBatchSize: 64 });
      const promises = [];
      for (let i = 0; i < total; i++) {
        promises.push(alog.enqueue(Buffer.from(`async-${i}`)));
      }
      await alog.flush();
      const results = await Promise.all(promises);
      assert.equal(alog.entryCount, BigInt(total));
      const expectedRoot = results[results.length - 1].root;
      await alog.close();

      const slog = SecureLog.open(dir);
      assert.equal(slog.entryCount, BigInt(total));
      assert.deepEqual(slog.computeRoot(), expectedRoot);
      for (let i = 0n; i < 20n; i++) {
        assert.equal(slog.verifyEntry(i * 49n), true);
      }
      slog.close();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
