import fs from "node:fs";
import { MmrPosition } from "./mmrPosition.js";

/** Error thrown when binary/wire data is corrupted or invalid. */
export class InvalidDataError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvalidDataError";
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

/** In-memory store for tests and embedded scenarios. */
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

const MMR_HEADER_SIZE = 16;
const MMR_MAGIC = Buffer.from("VHRMMR01", "ascii");
const MMR_VERSION = 1;

/**
 * Persistent, append-only file-backed store.
 * Layout: [magic 8B "VHRMMR01"][version 4B BE][hashSize 4B BE] followed by a flat array of
 * fixed-size hashes. Any truncated trailing hash or incomplete peak rollup is truncated on open.
 */
export class FileMmrStore implements MmrStore {
  readonly hashSize: number;
  readonly filePath: string;
  private fd: number;
  private _size: bigint;
  private closed = false;

  static open(filePath: string, hashSize: number): FileMmrStore {
    if (!Number.isInteger(hashSize) || hashSize <= 0) {
      throw new RangeError("Hash size must be positive.");
    }

    const fd = fs.openSync(filePath, fs.constants.O_RDWR | fs.constants.O_CREAT, 0o666);
    try {
      return new FileMmrStore(fd, hashSize, filePath);
    } catch (err) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
      throw err;
    }
  }

  private constructor(fd: number, hashSize: number, filePath: string) {
    this.fd = fd;
    this.hashSize = hashSize;
    this.filePath = filePath;

    const fileLen = BigInt(fs.fstatSync(fd).size);
    if (fileLen === 0n) {
      const header = Buffer.alloc(MMR_HEADER_SIZE);
      MMR_MAGIC.copy(header, 0);
      header.writeInt32BE(MMR_VERSION, 8);
      header.writeInt32BE(hashSize, 12);
      writeExact(fd, header, 0);
      fs.fsyncSync(fd);
      this._size = 0n;
      return;
    }

    if (fileLen < BigInt(MMR_HEADER_SIZE)) {
      throw new InvalidDataError(`File '${filePath}' too small for MMR header.`);
    }

    const headerBuf = Buffer.allocUnsafe(MMR_HEADER_SIZE);
    readExact(fd, headerBuf, 0);
    if (!headerBuf.subarray(0, 8).equals(MMR_MAGIC)) {
      throw new InvalidDataError(`File '${filePath}' has bad magic.`);
    }

    const version = headerBuf.readInt32BE(8);
    const storedHashSize = headerBuf.readInt32BE(12);
    if (version !== MMR_VERSION) {
      throw new InvalidDataError(`Unsupported MMR file version ${version}.`);
    }
    if (storedHashSize !== hashSize) {
      throw new InvalidDataError(
        `Hash size mismatch: stored ${storedHashSize}, requested ${hashSize}.`,
      );
    }

    const hs = BigInt(hashSize);
    const bodyLen = fileLen - BigInt(MMR_HEADER_SIZE);
    let count = bodyLen / hs;
    const extra = bodyLen % hs;
    const validCount = MmrPosition.largestValidSizeAtOrBelow(count);

    if (extra !== 0n || validCount !== count) {
      fs.ftruncateSync(fd, Number(BigInt(MMR_HEADER_SIZE) + validCount * hs));
      fs.fsyncSync(fd);
      count = validCount;
    }

    this._size = count;
  }

  get size(): bigint {
    return this._size;
  }

  append(hash: Uint8Array): void {
    this.ensureOpen();
    if (hash.length !== this.hashSize) {
      throw new Error(`Expected ${this.hashSize} bytes, got ${hash.length}.`);
    }
    const offset = Number(BigInt(MMR_HEADER_SIZE) + this._size * BigInt(this.hashSize));
    writeExact(this.fd, hash, offset);
    this._size += 1n;
  }

  get(position: bigint): Uint8Array {
    const buf = new Uint8Array(this.hashSize);
    this.getInto(position, buf);
    return buf;
  }

  getInto(position: bigint, destination: Uint8Array): void {
    this.ensureOpen();
    if (destination.length < this.hashSize) {
      throw new Error("Destination too small.");
    }
    if (position < 1n || position > this._size) {
      throw new RangeError(`Position ${position} not in range [1..${this._size}].`);
    }
    const offset = Number(BigInt(MMR_HEADER_SIZE) + (position - 1n) * BigInt(this.hashSize));
    readExact(this.fd, destination.subarray(0, this.hashSize), offset);
  }

  flush(): void {
    this.ensureOpen();
    fs.fsyncSync(this.fd);
  }

  truncate(newSize: bigint): void {
    this.ensureOpen();
    if (newSize < 0n || !MmrPosition.isValidSize(newSize)) {
      throw new RangeError(`Truncate target ${newSize} must be a non-negative valid MMR size.`);
    }
    if (newSize > this._size) {
      throw new RangeError(`Cannot truncate from ${this._size} to larger size ${newSize}.`);
    }
    if (newSize === this._size) return;

    const newLen = Number(BigInt(MMR_HEADER_SIZE) + newSize * BigInt(this.hashSize));
    fs.ftruncateSync(this.fd, newLen);
    fs.fsyncSync(this.fd);
    this._size = newSize;
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    try {
      fs.fsyncSync(this.fd);
    } catch {
      // ignore on close
    }
    fs.closeSync(this.fd);
  }

  private ensureOpen(): void {
    if (this.closed) {
      throw new Error("FileMmrStore is closed.");
    }
  }
}

export function readExact(fd: number, dest: Uint8Array, fileOffset: number): void {
  let totalRead = 0;
  while (totalRead < dest.length) {
    const n = fs.readSync(fd, dest, totalRead, dest.length - totalRead, fileOffset + totalRead);
    if (n === 0) {
      throw new InvalidDataError(`Unexpected end of file at offset ${fileOffset + totalRead}.`);
    }
    totalRead += n;
  }
}

export function writeExact(fd: number, src: Uint8Array, fileOffset: number): void {
  let totalWritten = 0;
  while (totalWritten < src.length) {
    const n = fs.writeSync(
      fd,
      src,
      totalWritten,
      src.length - totalWritten,
      fileOffset + totalWritten,
    );
    if (n === 0) {
      throw new Error(`Short write at offset ${fileOffset + totalWritten}.`);
    }
    totalWritten += n;
  }
}
