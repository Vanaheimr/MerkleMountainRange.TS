import { sha256 } from "@noble/hashes/sha2.js";

/**
 * Constant-time equality check for byte arrays (pure JS, works in Node & browsers).
 */
export function fixedTimeEquals(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * Hash function with domain separation for the four MMR hashing roles:
 * Leaf, Internal, Bag (folding two peaks), and Root (binding the MMR size).
 */
export interface MmrHasher {
  /** Digest length in bytes. */
  readonly hashSize: number;

  /** Computes the hash for a leaf at the given 1-based position. */
  hashLeaf(position: bigint, data: Uint8Array): Uint8Array;

  /** Computes the hash for an internal node at the given 1-based position. */
  hashInternal(position: bigint, left: Uint8Array, right: Uint8Array): Uint8Array;

  /** Computes the hash when folding two peaks during bagging. */
  hashBag(mmrSize: bigint, left: Uint8Array, right: Uint8Array): Uint8Array;

  /** Finalizes the bagged peak hash into the MMR root, binding the size. */
  hashRoot(mmrSize: bigint, bagged: Uint8Array): Uint8Array;
}

const LEAF_TAG = 0x00;
const INTERNAL_TAG = 0x01;
const BAG_TAG = 0x02;
const ROOT_TAG = 0x03;
const SHA256_SIZE = 32;

/**
 * SHA-256 based hasher with 4-tag domain separation powered by `@noble/hashes`.
 * Tags: 0x00 Leaf, 0x01 Internal, 0x02 Bag, 0x03 Root.
 * Positions and sizes are serialized as 8-byte Big-Endian signed integers.
 */
export class Sha256MmrHasher implements MmrHasher {
  readonly hashSize = SHA256_SIZE;

  hashLeaf(position: bigint, data: Uint8Array): Uint8Array {
    const prefix = new Uint8Array(9);
    prefix[0] = LEAF_TAG;
    new DataView(prefix.buffer).setBigInt64(1, position, false);

    const h = sha256.create();
    h.update(prefix);
    h.update(data);
    return h.digest();
  }

  hashInternal(position: bigint, left: Uint8Array, right: Uint8Array): Uint8Array {
    if (left.length !== SHA256_SIZE) throw new Error("left has wrong size");
    if (right.length !== SHA256_SIZE) throw new Error("right has wrong size");

    const buf = new Uint8Array(1 + 8 + SHA256_SIZE + SHA256_SIZE);
    buf[0] = INTERNAL_TAG;
    new DataView(buf.buffer).setBigInt64(1, position, false);
    buf.set(left, 9);
    buf.set(right, 9 + SHA256_SIZE);
    return sha256(buf);
  }

  hashBag(mmrSize: bigint, left: Uint8Array, right: Uint8Array): Uint8Array {
    if (left.length !== SHA256_SIZE) throw new Error("left has wrong size");
    if (right.length !== SHA256_SIZE) throw new Error("right has wrong size");

    const buf = new Uint8Array(1 + 8 + SHA256_SIZE + SHA256_SIZE);
    buf[0] = BAG_TAG;
    new DataView(buf.buffer).setBigInt64(1, mmrSize, false);
    buf.set(left, 9);
    buf.set(right, 9 + SHA256_SIZE);
    return sha256(buf);
  }

  hashRoot(mmrSize: bigint, bagged: Uint8Array): Uint8Array {
    if (bagged.length === 0) {
      const buf = new Uint8Array(9);
      buf[0] = ROOT_TAG;
      new DataView(buf.buffer).setBigInt64(1, mmrSize, false);
      return sha256(buf);
    }

    if (bagged.length !== SHA256_SIZE) {
      throw new Error("bagged has wrong size");
    }

    const buf = new Uint8Array(1 + 8 + SHA256_SIZE);
    buf[0] = ROOT_TAG;
    new DataView(buf.buffer).setBigInt64(1, mmrSize, false);
    buf.set(bagged, 9);
    return sha256(buf);
  }
}
