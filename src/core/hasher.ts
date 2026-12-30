import { createHash, timingSafeEqual } from "node:crypto";

/**
 * Constant-time equality check for byte arrays.
 */
export function fixedTimeEquals(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  if (a.length === 0) return true;
  return timingSafeEqual(a, b);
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
 * SHA-256 based hasher with 4-tag domain separation.
 * Tags: 0x00 Leaf, 0x01 Internal, 0x02 Bag, 0x03 Root.
 * Positions and sizes are serialized as 8-byte Big-Endian signed integers.
 */
export class Sha256MmrHasher implements MmrHasher {
  readonly hashSize = SHA256_SIZE;

  hashLeaf(position: bigint, data: Uint8Array): Uint8Array {
    const prefix = Buffer.allocUnsafe(9);
    prefix[0] = LEAF_TAG;
    prefix.writeBigInt64BE(position, 1);

    const h = createHash("sha256");
    h.update(prefix);
    h.update(data);
    return new Uint8Array(h.digest());
  }

  hashInternal(position: bigint, left: Uint8Array, right: Uint8Array): Uint8Array {
    if (left.length !== SHA256_SIZE) throw new Error("left has wrong size");
    if (right.length !== SHA256_SIZE) throw new Error("right has wrong size");

    const buf = Buffer.allocUnsafe(1 + 8 + SHA256_SIZE + SHA256_SIZE);
    buf[0] = INTERNAL_TAG;
    buf.writeBigInt64BE(position, 1);
    buf.set(left, 9);
    buf.set(right, 9 + SHA256_SIZE);
    return new Uint8Array(createHash("sha256").update(buf).digest());
  }

  hashBag(mmrSize: bigint, left: Uint8Array, right: Uint8Array): Uint8Array {
    if (left.length !== SHA256_SIZE) throw new Error("left has wrong size");
    if (right.length !== SHA256_SIZE) throw new Error("right has wrong size");

    const buf = Buffer.allocUnsafe(1 + 8 + SHA256_SIZE + SHA256_SIZE);
    buf[0] = BAG_TAG;
    buf.writeBigInt64BE(mmrSize, 1);
    buf.set(left, 9);
    buf.set(right, 9 + SHA256_SIZE);
    return new Uint8Array(createHash("sha256").update(buf).digest());
  }

  hashRoot(mmrSize: bigint, bagged: Uint8Array): Uint8Array {
    if (bagged.length === 0) {
      const buf = Buffer.allocUnsafe(9);
      buf[0] = ROOT_TAG;
      buf.writeBigInt64BE(mmrSize, 1);
      return new Uint8Array(createHash("sha256").update(buf).digest());
    }

    if (bagged.length !== SHA256_SIZE) {
      throw new Error("bagged has wrong size");
    }

    const buf = Buffer.allocUnsafe(1 + 8 + SHA256_SIZE);
    buf[0] = ROOT_TAG;
    buf.writeBigInt64BE(mmrSize, 1);
    buf.set(bagged, 9);
    return new Uint8Array(createHash("sha256").update(buf).digest());
  }
}
