import { fixedTimeEquals, type MmrHasher } from "./hasher.js";
import { MmrPosition } from "./mmrPosition.js";
import type { AppendResult, MmrConsistencyProof, MmrInclusionProof } from "./proofs.js";
import { InvalidDataError, type MmrStore } from "./store.js";

/**
 * Append-only Merkle Mountain Range with inclusion and consistency proofs.
 */
export class MerkleMountainRange {
  private readonly store: MmrStore;
  readonly hasher: MmrHasher;
  private _leafCount: bigint;

  constructor(store: MmrStore, hasher: MmrHasher) {
    if (store.hashSize !== hasher.hashSize) {
      throw new Error(
        `Hasher hash size ${hasher.hashSize} != store hash size ${store.hashSize}.`,
      );
    }
    if (!MmrPosition.isValidSize(store.size)) {
      throw new InvalidDataError(
        `MMR store size ${store.size} is not a valid MMR size (incomplete rollup?).`,
      );
    }

    this.store = store;
    this.hasher = hasher;
    this._leafCount = MmrPosition.sizeToLeafCount(store.size);
  }

  get size(): bigint {
    return this.store.size;
  }

  get leafCount(): bigint {
    return this._leafCount;
  }

  /** Appends a leaf and merges all adjacent peaks of equal height. */
  append(data: Uint8Array): AppendResult {
    const leafIndex = this._leafCount;
    const leafPos = MmrPosition.leafIndexToPosition(leafIndex);

    const leafHash = this.hasher.hashLeaf(leafPos, data);
    this.store.append(leafHash);

    let currentPos = leafPos;
    let currentHeight = 0;
    let currentHash = leafHash;

    while (true) {
      const nextHeight = MmrPosition.height(currentPos + 1n);
      if (nextHeight !== currentHeight + 1) break;

      const leftSiblingPos = currentPos - ((1n << BigInt(currentHeight + 1)) - 1n);
      const leftHash = this.store.get(leftSiblingPos);

      const parentPos = currentPos + 1n;
      const parentHash = this.hasher.hashInternal(parentPos, leftHash, currentHash);
      this.store.append(parentHash);

      currentPos = parentPos;
      currentHeight++;
      currentHash = parentHash;
    }

    this._leafCount += 1n;
    const root = this.computeRootInternal(this.store.size);
    return {
      leafIndex,
      leafPosition: leafPos,
      leafHash,
      newSize: this.store.size,
      root,
    };
  }

  getLeafHash(leafIndex: bigint): Uint8Array {
    const pos = MmrPosition.leafIndexToPosition(leafIndex);
    if (pos > this.store.size) {
      throw new RangeError(`Leaf ${leafIndex} out of range.`);
    }
    return this.store.get(pos);
  }

  /** Current or historical root hash. */
  computeRoot(mmrSize?: bigint): Uint8Array {
    if (mmrSize === undefined) {
      return this.computeRootInternal(this.store.size);
    }
    if (mmrSize < 0n || mmrSize > this.store.size || !MmrPosition.isValidSize(mmrSize)) {
      throw new RangeError(`Invalid historical mmrSize ${mmrSize}.`);
    }
    return this.computeRootInternal(mmrSize);
  }

  private computeRootInternal(mmrSize: bigint): Uint8Array {
    const peakPositions = MmrPosition.peaks(mmrSize);
    const peakHashes = peakPositions.map((p) => this.store.get(p));
    return MerkleMountainRange.bagPeaks(this.hasher, mmrSize, peakHashes);
  }

  getPeaks(mmrSize?: bigint): Uint8Array[] {
    const target = mmrSize ?? this.store.size;
    if (target < 0n || target > this.store.size || !MmrPosition.isValidSize(target)) {
      throw new RangeError(`Invalid mmrSize ${target}.`);
    }
    return MmrPosition.peaks(target).map((p) => this.store.get(p));
  }

  /**
   * Re-hashes every internal MMR node from its children and compares against stored hashes.
   */
  verifyInternalConsistency(): boolean {
    const size = this.store.size;
    if (!MmrPosition.isValidSize(size)) return false;

    const hashSize = this.store.hashSize;
    const leftBuf = new Uint8Array(hashSize);
    const rightBuf = new Uint8Array(hashSize);

    for (let pos = 1n; pos <= size; pos++) {
      const h = MmrPosition.height(pos);
      if (h === 0) continue;

      const leftPos = pos - (1n << BigInt(h));
      const rightPos = pos - 1n;

      this.store.getInto(leftPos, leftBuf);
      this.store.getInto(rightPos, rightBuf);

      const expected = this.hasher.hashInternal(pos, leftBuf, rightBuf);
      const actual = this.store.get(pos);

      if (!fixedTimeEquals(expected, actual)) return false;
    }
    return true;
  }

  // ---------------- Inclusion Proofs ----------------

  createInclusionProof(leafIndex: bigint, mmrSize?: bigint): MmrInclusionProof {
    const targetSize = mmrSize ?? this.store.size;
    if (targetSize < 0n || targetSize > this.store.size || !MmrPosition.isValidSize(targetSize)) {
      throw new RangeError(`Invalid mmrSize ${targetSize}.`);
    }

    const leafPos = MmrPosition.leafIndexToPosition(leafIndex);
    if (leafPos > targetSize) {
      throw new RangeError(`Leaf ${leafIndex} (pos ${leafPos}) not in MMR of size ${targetSize}.`);
    }

    const leafHash = this.store.get(leafPos);
    const peakPositions = MmrPosition.peaks(targetSize);

    let peakIndex = -1;
    for (let i = 0; i < peakPositions.length; i++) {
      if (peakPositions[i] >= leafPos) {
        peakIndex = i;
        break;
      }
    }
    if (peakIndex < 0) {
      throw new Error("Could not find enclosing peak.");
    }

    const targetPeakPos = peakPositions[peakIndex];
    const path: Uint8Array[] = [];
    let pos = leafPos;
    let height = 0;

    while (pos !== targetPeakPos) {
      const { siblingPos, isLeftChild } = MmrPosition.sibling(pos, height);
      path.push(this.store.get(siblingPos));
      pos = MmrPosition.parent(pos, height, isLeftChild);
      height++;
    }

    const peakHashes = peakPositions.map((p) => this.store.get(p));
    return {
      leafIndex,
      leafPosition: leafPos,
      mmrSize: targetSize,
      leafHash,
      path,
      peaks: peakHashes,
      peakIndex,
    };
  }

  static verifyInclusionProof(
    hasher: MmrHasher,
    proof: MmrInclusionProof,
    expectedRoot: Uint8Array,
  ): boolean {
    if (proof.mmrSize <= 0n || !MmrPosition.isValidSize(proof.mmrSize)) return false;
    if (proof.leafIndex < 0n) return false;
    if (proof.leafPosition !== MmrPosition.leafIndexToPosition(proof.leafIndex)) return false;
    if (proof.leafPosition > proof.mmrSize) return false;
    if (!proof.leafHash || proof.leafHash.length !== hasher.hashSize) return false;
    if (!proof.path || !proof.peaks) return false;

    const peakPositions = MmrPosition.peaks(proof.mmrSize);
    if (peakPositions.length !== proof.peaks.length) return false;
    if (proof.peakIndex < 0 || proof.peakIndex >= peakPositions.length) return false;

    for (const p of proof.peaks) {
      if (!p || p.length !== hasher.hashSize) return false;
    }

    const targetPeakPos = peakPositions[proof.peakIndex];
    const prevPeakPos = proof.peakIndex > 0 ? peakPositions[proof.peakIndex - 1] : 0n;
    if (proof.leafPosition <= prevPeakPos || proof.leafPosition > targetPeakPos) return false;

    let pos = proof.leafPosition;
    let height = 0;
    let currentHash = proof.leafHash;
    let pathIdx = 0;

    while (pos !== targetPeakPos) {
      if (pathIdx >= proof.path.length) return false;
      const siblingHash = proof.path[pathIdx++];
      if (!siblingHash || siblingHash.length !== hasher.hashSize) return false;

      const { isLeftChild } = MmrPosition.sibling(pos, height);
      const parentPos = MmrPosition.parent(pos, height, isLeftChild);
      if (parentPos > targetPeakPos) return false;

      currentHash = isLeftChild
        ? hasher.hashInternal(parentPos, currentHash, siblingHash)
        : hasher.hashInternal(parentPos, siblingHash, currentHash);

      pos = parentPos;
      height++;
    }

    if (pathIdx !== proof.path.length) return false;
    if (!fixedTimeEquals(currentHash, proof.peaks[proof.peakIndex])) return false;

    const computedRoot = MerkleMountainRange.bagPeaks(hasher, proof.mmrSize, proof.peaks);
    return fixedTimeEquals(computedRoot, expectedRoot);
  }

  // ---------------- Consistency Proofs ----------------

  createConsistencyProof(oldSize: bigint, newSize?: bigint): MmrConsistencyProof {
    const targetNew = newSize ?? this.store.size;
    if (oldSize < 0n || oldSize > this.store.size || !MmrPosition.isValidSize(oldSize)) {
      throw new RangeError(`Invalid oldSize ${oldSize}.`);
    }
    if (targetNew < oldSize || targetNew > this.store.size || !MmrPosition.isValidSize(targetNew)) {
      throw new RangeError(`Invalid newSize ${targetNew}.`);
    }

    const oldPeakPositions = MmrPosition.peaks(oldSize);
    const newPeakPositions = MmrPosition.peaks(targetNew);
    const newPeakSet = new Set<bigint>(newPeakPositions);

    const oldPeaks = oldPeakPositions.map((p) => this.store.get(p));
    const newPeaks = newPeakPositions.map((p) => this.store.get(p));

    const climbHashes: Uint8Array[] = [];
    for (const oldPeakPos of oldPeakPositions) {
      let pos = oldPeakPos;
      let height = MmrPosition.height(pos);
      while (!newPeakSet.has(pos)) {
        const { siblingPos, isLeftChild } = MmrPosition.sibling(pos, height);
        climbHashes.push(this.store.get(siblingPos));
        pos = MmrPosition.parent(pos, height, isLeftChild);
        height++;
      }
    }

    return {
      oldSize,
      newSize: targetNew,
      oldPeaks,
      newPeaks,
      climbHashes,
    };
  }

  static verifyConsistencyProof(
    hasher: MmrHasher,
    proof: MmrConsistencyProof,
    oldRoot: Uint8Array,
    newRoot: Uint8Array,
  ): boolean {
    if (proof.oldSize < 0n || proof.newSize < proof.oldSize) return false;
    if (!MmrPosition.isValidSize(proof.oldSize) || !MmrPosition.isValidSize(proof.newSize)) {
      return false;
    }
    if (!proof.oldPeaks || !proof.newPeaks || !proof.climbHashes) return false;

    const oldPeakPositions = MmrPosition.peaks(proof.oldSize);
    const newPeakPositions = MmrPosition.peaks(proof.newSize);

    if (proof.oldPeaks.length !== oldPeakPositions.length) return false;
    if (proof.newPeaks.length !== newPeakPositions.length) return false;

    for (const p of proof.oldPeaks) {
      if (!p || p.length !== hasher.hashSize) return false;
    }
    for (const p of proof.newPeaks) {
      if (!p || p.length !== hasher.hashSize) return false;
    }

    const computedOldRoot = MerkleMountainRange.bagPeaks(hasher, proof.oldSize, proof.oldPeaks);
    if (!fixedTimeEquals(computedOldRoot, oldRoot)) return false;

    const newPeakByPos = new Map<bigint, Uint8Array>();
    for (let i = 0; i < newPeakPositions.length; i++) {
      newPeakByPos.set(newPeakPositions[i], proof.newPeaks[i]);
    }

    let climbIdx = 0;
    for (let i = 0; i < oldPeakPositions.length; i++) {
      let pos = oldPeakPositions[i];
      let height = MmrPosition.height(pos);
      let currentHash = proof.oldPeaks[i];

      while (!newPeakByPos.has(pos)) {
        if (climbIdx >= proof.climbHashes.length) return false;
        const siblingHash = proof.climbHashes[climbIdx++];
        if (!siblingHash || siblingHash.length !== hasher.hashSize) return false;

        const { isLeftChild } = MmrPosition.sibling(pos, height);
        const parentPos = MmrPosition.parent(pos, height, isLeftChild);
        if (parentPos > proof.newSize) return false;

        currentHash = isLeftChild
          ? hasher.hashInternal(parentPos, currentHash, siblingHash)
          : hasher.hashInternal(parentPos, siblingHash, currentHash);

        pos = parentPos;
        height++;
      }

      if (!fixedTimeEquals(currentHash, newPeakByPos.get(pos)!)) return false;
    }

    if (climbIdx !== proof.climbHashes.length) return false;

    const computedNewRoot = MerkleMountainRange.bagPeaks(hasher, proof.newSize, proof.newPeaks);
    return fixedTimeEquals(computedNewRoot, newRoot);
  }

  // ---------------- Helpers ----------------

  /** Right-to-left fold of peak hashes, finalized by hashRoot binding the MMR size. */
  static bagPeaks(hasher: MmrHasher, mmrSize: bigint, peakHashes: Uint8Array[]): Uint8Array {
    if (peakHashes.length === 0) {
      return hasher.hashRoot(mmrSize, new Uint8Array(0));
    }

    let bagged = peakHashes[peakHashes.length - 1];
    for (let i = peakHashes.length - 2; i >= 0; i--) {
      bagged = hasher.hashBag(mmrSize, peakHashes[i], bagged);
    }

    return hasher.hashRoot(mmrSize, bagged);
  }

  flush(): void {
    this.store.flush();
  }

  close(): void {
    this.store.close();
  }
}
