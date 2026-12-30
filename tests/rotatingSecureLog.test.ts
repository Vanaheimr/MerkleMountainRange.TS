import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { RotatingSecureLog, SegmentGenesisAnchor, type Snapshot } from "../src/index.js";

describe("RotatingSecureLog", () => {
  let dir: string;

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "vmmr-rot-"));
  });

  afterEach(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it("auto-rotates by entry count, writes genesis anchors, and verifies chain across reopen", () => {
    const sealed: Array<{ id: number; snap: Snapshot }> = [];
    const policy = { maxEntriesPerSegment: 5n, maxBytesPerSegment: 1024 * 1024 };

    {
      const rlog = RotatingSecureLog.open(dir, {
        policy,
        onSegmentSealed: (id, snap) => sealed.push({ id, snap }),
      });
      for (let i = 0; i < 14; i++) rlog.append(`charge-event-${i}`);

      expect(rlog.currentSegmentId).toBeGreaterThanOrEqual(2);
      expect(sealed.length).toBe(rlog.currentSegmentId);
      expect(rlog.verifyChain()).toBe(true);

      const seg1 = rlog.openSegment(1);
      const anchor = SegmentGenesisAnchor.tryParse(seg1.read(0n).payload);
      expect(anchor).not.toBeNull();
      expect(anchor!.previousSegmentId).toBe(0);
      expect(anchor!.previousLeafCount).toBe(sealed[0].snap.leafCount);
      expect(anchor!.previousMmrSize).toBe(sealed[0].snap.mmrSize);
      expect(anchor!.previousRoot).toEqual(sealed[0].snap.root);
      seg1.close();
      rlog.close();
    }

    {
      const reopened = RotatingSecureLog.open(dir, { policy });
      const before = reopened.currentSegmentId;
      reopened.append("after-reopen");
      expect(reopened.currentSegmentId).toBeGreaterThanOrEqual(before);
      expect(reopened.verifyChain()).toBe(true);
      reopened.close();
    }
  });

  it("auto-rotates when maxBytesPerSegment is exceeded", () => {
    const policy = { maxEntriesPerSegment: 1000n, maxBytesPerSegment: 256 };
    const rlog = RotatingSecureLog.open(dir, { policy });
    const bigPayload = "x".repeat(120);
    for (let i = 0; i < 6; i++) rlog.append(bigPayload);

    expect(rlog.currentSegmentId).toBeGreaterThanOrEqual(2);
    expect(rlog.verifyChain()).toBe(true);
    rlog.close();
  });

  it("prunes oldest segments beyond maxRetainedSegments while preserving remaining chain", () => {
    const policy = {
      maxEntriesPerSegment: 3n,
      maxBytesPerSegment: 1024 * 1024,
      maxRetainedSegments: 2,
    };
    const rlog = RotatingSecureLog.open(dir, { policy });
    for (let i = 0; i < 12; i++) rlog.append(`ev-${i}`);

    const ids = rlog.getSegmentIds();
    expect(ids.length).toBe(2);
    expect(ids[1]).toBe(rlog.currentSegmentId);
    expect(ids[0]).toBe(rlog.currentSegmentId - 1);
    expect(rlog.verifyChain()).toBe(true);
    rlog.close();
  });

  it("detects tampering in an earlier retained segment via verifyChain", () => {
    const policy = {
      maxEntriesPerSegment: 3n,
      maxBytesPerSegment: 1024 * 1024,
      maxRetainedSegments: 2,
    };
    const rlog = RotatingSecureLog.open(dir, { policy });
    for (let i = 0; i < 12; i++) rlog.append(`ev-${i}`);
    const ids = rlog.getSegmentIds();
    rlog.close();

    const logFile = path.join(dir, `seg-${String(ids[0]).padStart(6, "0")}`, "log.dat");
    const raw = fs.readFileSync(logFile);
    raw[raw.length - 1] ^= 0xff;
    fs.writeFileSync(logFile, raw);

    const reopened = RotatingSecureLog.open(dir, { policy });
    expect(reopened.verifyChain()).toBe(false);
    reopened.close();
  });
});
