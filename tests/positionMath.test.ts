import { describe, expect, it } from "vitest";
import { MmrPosition } from "../src/index.js";

describe("MmrPosition", () => {
  it.each<[bigint, number]>([
    [1n, 0],
    [2n, 0],
    [3n, 1],
    [4n, 0],
    [5n, 0],
    [6n, 1],
    [7n, 2],
    [8n, 0],
    [9n, 0],
    [10n, 1],
    [11n, 0],
    [15n, 3],
    [31n, 4],
  ])("computes height(%s) = %i", (pos, expected) => {
    expect(MmrPosition.height(pos)).toBe(expected);
  });

  it.each<[bigint, bigint]>([
    [0n, 0n],
    [1n, 1n],
    [2n, 3n],
    [3n, 4n],
    [4n, 7n],
    [5n, 8n],
    [6n, 10n],
    [7n, 11n],
    [8n, 15n],
    [9n, 16n],
    [10n, 18n],
    [11n, 19n],
    [12n, 22n],
  ])("computes leafCountToSize(%s) = %s", (leaves, expectedSize) => {
    expect(MmrPosition.leafCountToSize(leaves)).toBe(expectedSize);
    expect(MmrPosition.sizeToLeafCount(expectedSize)).toBe(leaves);
  });

  it("computes peaks for sizes 0, 1, 11, and 15", () => {
    expect(MmrPosition.peaks(0n)).toEqual([]);
    expect(MmrPosition.peaks(1n)).toEqual([1n]);
    expect(MmrPosition.peaks(11n)).toEqual([7n, 10n, 11n]);
    expect(MmrPosition.peaks(15n)).toEqual([15n]);
  });

  it("leafIndexToPosition never exceeds leafCountToSize for 0..250", () => {
    for (let li = 0n; li < 250n; li++) {
      const pos = MmrPosition.leafIndexToPosition(li);
      const size = MmrPosition.leafCountToSize(li + 1n);
      expect(pos).toBeLessThanOrEqual(size);
      expect(MmrPosition.height(pos)).toBe(0);
    }
  });

  it.each<[bigint, boolean, bigint]>([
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
  ])("validates size %s (valid=%s, floor=%s)", (size, expectedValid, expectedFloor) => {
    expect(MmrPosition.isValidSize(size)).toBe(expectedValid);
    expect(MmrPosition.largestValidSizeAtOrBelow(size)).toBe(expectedFloor);
  });

  it("rejects non-positive positions and negative counts", () => {
    expect(() => MmrPosition.height(0n)).toThrow(RangeError);
    expect(() => MmrPosition.height(-1n)).toThrow(RangeError);
    expect(() => MmrPosition.leafCountToSize(-1n)).toThrow(RangeError);
    expect(() => MmrPosition.leafIndexToPosition(-1n)).toThrow(RangeError);
  });
});
