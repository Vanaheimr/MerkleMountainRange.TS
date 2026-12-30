import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { RotatingSecureLog, SegmentGenesisAnchor, type Snapshot } from "../src/index.js";

describe("RotatingSecureLog", () => {
  it("auto-rotates, writes genesis anchors, and verifies chain across reopen", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vmmr-rot-"));
    try {
      const sealed: Array<{ id: number; snap: Snapshot }> = [];
      const policy = { maxEntriesPerSegment: 5n, maxBytesPerSegment: 1024 * 1024 };

      {
        const rlog = RotatingSecureLog.open(dir, {
          policy,
          onSegmentSealed: (id, snap) => sealed.push({ id, snap }),
        });
        for (let i = 0; i < 14; i++) rlog.append(`charge-event-${i}`);

        assert.ok(rlog.currentSegmentId >= 2);
        assert.equal(sealed.length, rlog.currentSegmentId);
        assert.equal(rlog.verifyChain(), true);

        const seg1 = rlog.openSegment(1);
        const anchor = SegmentGenesisAnchor.tryParse(seg1.read(0n).payload);
        assert.ok(anchor !== null);
        assert.equal(anchor!.previousSegmentId, 0);
        assert.equal(anchor!.previousLeafCount, sealed[0].snap.leafCount);
        assert.equal(anchor!.previousMmrSize, sealed[0].snap.mmrSize);
        assert.deepEqual(anchor!.previousRoot, sealed[0].snap.root);
        seg1.close();
        rlog.close();
      }

      {
        const reopened = RotatingSecureLog.open(dir, { policy });
        const before = reopened.currentSegmentId;
        reopened.append("after-reopen");
        assert.ok(reopened.currentSegmentId >= before);
        assert.equal(reopened.verifyChain(), true);
        reopened.close();
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("prunes oldest segments beyond maxRetainedSegments and detects tampering", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vmmr-rot-prune-"));
    try {
      const policy = {
        maxEntriesPerSegment: 3n,
        maxBytesPerSegment: 1024 * 1024,
        maxRetainedSegments: 2,
      };
      const rlog = RotatingSecureLog.open(dir, { policy });
      for (let i = 0; i < 12; i++) rlog.append(`ev-${i}`);

      const ids = rlog.getSegmentIds();
      assert.equal(ids.length, 2);
      assert.equal(ids[1], rlog.currentSegmentId);
      assert.equal(ids[0], rlog.currentSegmentId - 1);
      assert.equal(rlog.verifyChain(), true);
      rlog.close();

      // Tamper earlier retained segment
      const logFile = path.join(dir, `seg-${String(ids[0]).padStart(6, "0")}`, "log.dat");
      const raw = fs.readFileSync(logFile);
      raw[raw.length - 1] ^= 0xff;
      fs.writeFileSync(logFile, raw);

      const reopened = RotatingSecureLog.open(dir, { policy });
      assert.equal(reopened.verifyChain(), false);
      reopened.close();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
