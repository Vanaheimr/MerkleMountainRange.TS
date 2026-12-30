import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { MmrPosition } from "../src/index.js";

describe("MmrPosition", () => {
  it("computes heights for known positions", () => {
    const cases: Array<[bigint, number]> = [
      [1n, 0],
      [2n, 0],
      [3n, 1],
      [4n, 0],
      [5n, 0],
      [6n, 1],
      [7n, 2],
      [15n, 3],
    ];
    for (const [pos, expected] of cases) {
      assert.equal(MmrPosition.height(pos), expected, `height(${pos})`);
    }
  });

  it("matches leafCountToSize", () => {
    const expected = [0n, 1n, 3n, 4n, 7n, 8n, 10n, 11n, 15n, 16n, 18n, 19n, 22n];
    for (let i = 0; i < expected.length; i++) {
      assert.equal(MmrPosition.leafCountToSize(BigInt(i)), expected[i]);
    }
  });

  it("computes peaks of size 11 as [7, 10, 11]", () => {
    assert.deepEqual(MmrPosition.peaks(11n), [7n, 10n, 11n]);
  });

  it("leafIndexToPosition never exceeds leafCountToSize", () => {
    for (let li = 0n; li < 200n; li++) {
      const pos = MmrPosition.leafIndexToPosition(li);
      const size = MmrPosition.leafCountToSize(li + 1n);
      assert.ok(pos <= size, `li=${li}`);
    }
  });

  it("validates sizes and largestValidSizeAtOrBelow", () => {
    const cases: Array<[bigint, boolean, bigint]> = [
      [0n, true, 0n],
      [1n, true, 1n],
      [2n, false, 1n],
      [3n, true, 3n],
      [4n, true, 4n],
      [5n, false, 4n],
      [6n, false, 4n],
      [7n, true, 7n],
      [8n, true, 8n],
      [9n, false, 8n],
      [10n, true, 10n],
      [11n, true, 11n],
      [12n, false, 11n],
      [13n, false, 11n],
      [14n, false, 11n],
      [15n, true, 15n],
    ];
    for (const [size, valid, floor] of cases) {
      assert.equal(MmrPosition.isValidSize(size), valid, `isValidSize(${size})`);
      assert.equal(MmrPosition.largestValidSizeAtOrBelow(size), floor, `floor(${size})`);
    }
  });
});
