/**
 * Point-in-time snapshot of an MMR state.
 */
export interface Snapshot {
  readonly mmrSize: bigint;
  readonly leafCount: bigint;
  readonly root: Uint8Array;
}

/**
 * Result of an append operation: index, position, and hash of the new leaf,
 * updated MMR size, and resulting root hash.
 */
export interface AppendResult {
  readonly leafIndex: bigint;
  readonly leafPosition: bigint;
  readonly leafHash: Uint8Array;
  readonly newSize: bigint;
  readonly root: Uint8Array;
}

/**
 * Optional parameters for an append operation. When `producerId` is set,
 * SecureLog enables replay protection: duplicate (producerId, producerSequence) pairs
 * return the existing AppendResult without writing a new entry.
 */
export interface AppendOptions {
  readonly producerId?: string | null;
  readonly producerSequence?: bigint;
}

/**
 * An inclusion proof proves that a leaf with a given hash is contained at a
 * specific position in an MMR of size `mmrSize`.
 */
export interface MmrInclusionProof {
  readonly leafIndex: bigint;
  readonly leafPosition: bigint;
  readonly mmrSize: bigint;
  readonly leafHash: Uint8Array;
  readonly path: Uint8Array[];
  readonly peaks: Uint8Array[];
  readonly peakIndex: number;
}

/**
 * Proves that an MMR of size `newSize` is append-only consistent
 * with an earlier MMR of size `oldSize`.
 */
export interface MmrConsistencyProof {
  readonly oldSize: bigint;
  readonly newSize: bigint;
  readonly oldPeaks: Uint8Array[];
  readonly newPeaks: Uint8Array[];
  readonly climbHashes: Uint8Array[];
}
