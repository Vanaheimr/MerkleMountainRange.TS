/**
 * Pure position math for 1-based canonical MMR indexing.
 * All methods are static and side-effect free.
 */
export class MmrPosition {
  /**
   * Returns the height of the node at `position` (1-based).
   * Leaves have height 0.
   */
  static height(position: bigint): number {
    if (position <= 0n) {
      throw new RangeError(`position must be > 0, got ${position}`);
    }

    let p = position;
    while (!MmrPosition.isAllOnes(p)) {
      const bits = MmrPosition.bitLength(p);
      const jump = (1n << BigInt(bits - 1)) - 1n;
      p -= jump;
    }
    return MmrPosition.bitLength(p) - 1;
  }

  /** True when n has the form 2^k - 1 (n > 0). */
  static isAllOnes(n: bigint): boolean {
    return n > 0n && ((n + 1n) & n) === 0n;
  }

  /** Number of significant bits in n (returns 0 if n <= 0). */
  static bitLength(n: bigint): number {
    if (n <= 0n) return 0;
    return n.toString(2).length;
  }

  /** Number of 1-bits in non-negative bigint n. */
  static popCount(n: bigint): bigint {
    if (n < 0n) {
      throw new RangeError(`popCount expects non-negative integer, got ${n}`);
    }
    let count = 0n;
    let x = n;
    while (x > 0n) {
      x &= x - 1n;
      count++;
    }
    return count;
  }

  /** Returns the MMR size (total node count) for the given leaf count. */
  static leafCountToSize(leafCount: bigint): bigint {
    if (leafCount < 0n) {
      throw new RangeError(`leafCount must be >= 0, got ${leafCount}`);
    }
    if (leafCount === 0n) return 0n;
    return 2n * leafCount - MmrPosition.popCount(leafCount);
  }

  /** Returns the 1-based position of the leaf with the given 0-based leaf index. */
  static leafIndexToPosition(leafIndex: bigint): bigint {
    if (leafIndex < 0n) {
      throw new RangeError(`leafIndex must be >= 0, got ${leafIndex}`);
    }
    return 2n * leafIndex + 1n - MmrPosition.popCount(leafIndex);
  }

  /**
   * Returns the peak positions of an MMR of the given size in
   * left-to-right order (equivalently, descending height order).
   */
  static peaks(mmrSize: bigint): bigint[] {
    const peaks: bigint[] = [];
    if (mmrSize <= 0n) return peaks;

    let pos = 0n;
    let remaining = mmrSize;
    let height = MmrPosition.bitLength(remaining + 1n) - 1;

    while (remaining > 0n && height >= 0) {
      const peakSize = (1n << BigInt(height + 1)) - 1n;
      if (peakSize <= remaining) {
        pos += peakSize;
        peaks.push(pos);
        remaining -= peakSize;
      }
      height--;
    }

    return peaks;
  }

  /**
   * Returns the sibling position and whether `position` is the left child of its parent.
   */
  static sibling(position: bigint, height: number): { siblingPos: bigint; isLeftChild: boolean } {
    const offset = (1n << BigInt(height + 1)) - 1n;
    if (MmrPosition.height(position + 1n) > height) {
      return { siblingPos: position - offset, isLeftChild: false };
    }
    return { siblingPos: position + offset, isLeftChild: true };
  }

  /** Returns the position of the parent node. */
  static parent(position: bigint, height: number, isLeftChild: boolean): bigint {
    return isLeftChild ? position + (1n << BigInt(height + 1)) : position + 1n;
  }

  /** Computes the leaf count from a valid MMR size. */
  static sizeToLeafCount(mmrSize: bigint): bigint {
    if (mmrSize < 0n) {
      throw new RangeError(`mmrSize must be >= 0, got ${mmrSize}`);
    }
    if (mmrSize === 0n) return 0n;
    let leafCount = 0n;
    for (const peakPos of MmrPosition.peaks(mmrSize)) {
      leafCount += 1n << BigInt(MmrPosition.height(peakPos));
    }
    return leafCount;
  }

  /**
   * Checks whether `mmrSize` is a valid MMR size
   * (composed strictly of disjoint perfect binary subtrees of descending heights).
   */
  static isValidSize(mmrSize: bigint): boolean {
    return mmrSize >= 0n && MmrPosition.largestValidSizeAtOrBelow(mmrSize) === mmrSize;
  }

  /**
   * Returns the largest valid MMR size <= `mmrSize`.
   * Used during crash recovery to truncate incomplete peak rollups.
   */
  static largestValidSizeAtOrBelow(mmrSize: bigint): bigint {
    if (mmrSize < 0n) {
      throw new RangeError(`mmrSize must be >= 0, got ${mmrSize}`);
    }
    if (mmrSize === 0n) return 0n;

    let validSize = 0n;
    let remaining = mmrSize;
    let height = MmrPosition.bitLength(remaining + 1n) - 1;

    while (remaining > 0n && height >= 0) {
      const peakSize = (1n << BigInt(height + 1)) - 1n;
      if (peakSize <= remaining) {
        validSize += peakSize;
        remaining -= peakSize;
      }
      height--;
    }

    return validSize;
  }
}
