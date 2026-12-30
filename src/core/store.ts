/** Error thrown when binary/wire data is corrupted or invalid. */
export class InvalidDataError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvalidDataError";
  }
}

/** Error thrown when an operation or security check is not supported in this runtime. */
export class NotSupportedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "NotSupportedError";
  }
}

/**
 * Append-only storage for MMR node hashes, indexed by 1-based position.
 * No gaps are allowed; the MMR is dense in position space.
 */
export interface MmrStore {
  readonly hashSize: number;
  readonly size: bigint;

  append(hash: Uint8Array): void;
  get(position: bigint): Uint8Array;
  getInto(position: bigint, destination: Uint8Array): void;
  flush(): void;
  truncate(newSize: bigint): void;
  close(): void;
}

/** In-memory store for browsers, tests, and embedded scenarios. */
export class InMemoryMmrStore implements MmrStore {
  readonly hashSize: number;
  private hashes: Uint8Array[] = [];

  constructor(hashSize: number) {
    if (!Number.isInteger(hashSize) || hashSize <= 0) {
      throw new RangeError(`hashSize must be positive integer, got ${hashSize}`);
    }
    this.hashSize = hashSize;
  }

  get size(): bigint {
    return BigInt(this.hashes.length);
  }

  append(hash: Uint8Array): void {
    if (hash.length !== this.hashSize) {
      throw new Error(`Expected ${this.hashSize} bytes, got ${hash.length}.`);
    }
    this.hashes.push(Uint8Array.from(hash));
  }

  get(position: bigint): Uint8Array {
    const idx = this.ensureValid(position);
    return Uint8Array.from(this.hashes[idx]);
  }

  getInto(position: bigint, destination: Uint8Array): void {
    const idx = this.ensureValid(position);
    if (destination.length < this.hashSize) {
      throw new Error("Destination too small.");
    }
    destination.set(this.hashes[idx], 0);
  }

  flush(): void {
    // no-op
  }

  truncate(newSize: bigint): void {
    if (newSize < 0n || newSize > BigInt(this.hashes.length)) {
      throw new RangeError(`Invalid truncate size ${newSize}`);
    }
    this.hashes.length = Number(newSize);
  }

  close(): void {
    this.hashes = [];
  }

  private ensureValid(position: bigint): number {
    if (position < 1n || position > BigInt(this.hashes.length)) {
      throw new RangeError(`Position ${position} not in range [1..${this.hashes.length}].`);
    }
    return Number(position - 1n);
  }
}
