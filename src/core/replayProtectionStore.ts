import fs from "node:fs";
import path from "node:path";
import { writeExact } from "../node/fileMmrStore.js";

export interface Logger {
  info?(message: string): void;
  warn?(message: string): void;
  error?(message: string): void;
}

const MAX_PRODUCER_ID_LEN = 1024;

interface ReplayEntry {
  producerId: string;
  producerSeq: bigint;
  leafIndex: bigint;
}

/**
 * Sidecar store for replay protection. Maps (producerId, producerSeq) pairs
 * to their corresponding leafIndex.
 *
 * File layout: append-only sequence of records, each formatted as:
 *   [producerIdLen:2 BE][producerId UTF-8][producerSeq:8 BE][leafIndex:8 BE]
 */
export class ReplayProtectionStore {
  private readonly filePath: string;
  private fd: number;
  readonly maxEntries: number;
  private readonly logger?: Logger;
  private readonly map = new Map<string, ReplayEntry>();
  private readonly evictionOrder: string[] = [];
  private evictionHead = 0;
  private fileLen: number;
  private closed = false;

  static open(filePath: string, maxEntries = 0, logger?: Logger): ReplayProtectionStore {
    if (!Number.isInteger(maxEntries) || maxEntries < 0) {
      throw new RangeError("maxEntries must be >= 0 (0 = unlimited).");
    }
    const fd = fs.openSync(filePath, fs.constants.O_RDWR | fs.constants.O_CREAT, 0o666);
    try {
      return new ReplayProtectionStore(filePath, fd, maxEntries, logger);
    } catch (err) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
      throw err;
    }
  }

  private constructor(filePath: string, fd: number, maxEntries: number, logger?: Logger) {
    this.filePath = filePath;
    this.fd = fd;
    this.maxEntries = maxEntries;
    this.logger = logger;
    this.fileLen = fs.fstatSync(fd).size;
    this.replay();
  }

  get count(): number {
    return this.map.size;
  }

  tryGet(producerId: string, producerSeq: bigint): bigint | undefined {
    const key = makeKey(producerId, producerSeq);
    return this.map.get(key)?.leafIndex;
  }

  /** Appends a replay record without calling `fsyncSync`. Call {@link flush} to make durable. */
  addNoFlush(producerId: string, producerSeq: bigint, leafIndex: bigint): boolean {
    const idBytes = Buffer.from(producerId, "utf8");
    if (idBytes.length === 0 || idBytes.length > MAX_PRODUCER_ID_LEN) {
      throw new Error(
        `producerId length must be in 1..=${MAX_PRODUCER_ID_LEN}, got ${idBytes.length}.`,
      );
    }

    const key = makeKey(producerId, producerSeq);
    if (this.map.has(key)) return false;

    const record = encodeRecord(idBytes, producerSeq, leafIndex);
    writeExact(this.fd, record, this.fileLen);
    this.fileLen += record.length;

    this.insertInMemory(key, { producerId, producerSeq, leafIndex });
    return true;
  }

  flush(): void {
    if (!this.closed) {
      fs.fsyncSync(this.fd);
    }
  }

  add(producerId: string, producerSeq: bigint, leafIndex: bigint): void {
    if (this.addNoFlush(producerId, producerSeq, leafIndex)) {
      this.flush();
    }
  }

  pruneLeafIndicesAtOrAbove(validLeafCount: bigint): number {
    if (validLeafCount < 0n) {
      throw new RangeError("validLeafCount must be >= 0.");
    }

    let removed = 0;
    const kept: ReplayEntry[] = [];

    if (this.maxEntries > 0) {
      const keptKeys: string[] = [];
      for (let i = this.evictionHead; i < this.evictionOrder.length; i++) {
        const key = this.evictionOrder[i];
        const entry = this.map.get(key);
        if (!entry) continue;
        if (entry.leafIndex >= validLeafCount) {
          this.map.delete(key);
          removed++;
        } else {
          kept.push(entry);
          keptKeys.push(key);
        }
      }
      this.evictionOrder.length = 0;
      this.evictionHead = 0;
      for (const k of keptKeys) this.evictionOrder.push(k);
    } else {
      for (const [key, entry] of this.map.entries()) {
        if (entry.leafIndex >= validLeafCount) {
          this.map.delete(key);
          removed++;
        } else {
          kept.push(entry);
        }
      }
    }

    if (removed > 0) {
      this.rewriteFile(kept);
      this.logger?.warn?.(
        `ReplayProtectionStore recovery: pruned ${removed} stale entry/entries with leafIndex >= ${validLeafCount}.`,
      );
    }

    return removed;
  }

  compact(): void {
    const entries: ReplayEntry[] = [];
    if (this.maxEntries > 0) {
      for (let i = this.evictionHead; i < this.evictionOrder.length; i++) {
        const entry = this.map.get(this.evictionOrder[i]);
        if (entry) entries.push(entry);
      }
    } else {
      for (const entry of this.map.values()) {
        entries.push(entry);
      }
    }
    this.rewriteFile(entries);
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    fs.closeSync(this.fd);
  }

  private insertInMemory(key: string, entry: ReplayEntry): void {
    if (this.map.has(key)) return;
    this.map.set(key, entry);

    if (this.maxEntries > 0) {
      this.evictionOrder.push(key);
      while (this.map.size > this.maxEntries && this.evictionHead < this.evictionOrder.length) {
        const oldest = this.evictionOrder[this.evictionHead++];
        this.map.delete(oldest);
      }
      if (this.evictionHead > 1024 && this.evictionHead * 2 >= this.evictionOrder.length) {
        this.evictionOrder.splice(0, this.evictionHead);
        this.evictionHead = 0;
      }
    }
  }

  /**
   * Atomically rewrites `producers.idx` via a temp file (`producers.idx.tmp`) + `fsyncSync` + `renameSync`
   * so a crash mid-compaction never loses the existing file.
   */
  private rewriteFile(entries: ReplayEntry[]): void {
    const tmpPath = `${this.filePath}.tmp`;
    const tmpFd = fs.openSync(
      tmpPath,
      fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC,
      0o666,
    );
    let pos = 0;
    try {
      for (const e of entries) {
        const idBytes = Buffer.from(e.producerId, "utf8");
        const rec = encodeRecord(idBytes, e.producerSeq, e.leafIndex);
        writeExact(tmpFd, rec, pos);
        pos += rec.length;
      }
      fs.fsyncSync(tmpFd);
    } catch (err) {
      try {
        fs.closeSync(tmpFd);
      } catch {
        // ignore
      }
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // ignore
      }
      throw err;
    }
    fs.closeSync(tmpFd);

    // Close the existing descriptor before rename (required on Windows) and reopen atomically
    fs.closeSync(this.fd);
    try {
      fs.renameSync(tmpPath, this.filePath);
    } catch (err) {
      this.fd = fs.openSync(this.filePath, fs.constants.O_RDWR | fs.constants.O_CREAT, 0o666);
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // ignore
      }
      throw err;
    }

    this.fd = fs.openSync(this.filePath, fs.constants.O_RDWR | fs.constants.O_CREAT, 0o666);
    this.fileLen = pos;

    if (process.platform !== "win32") {
      try {
        const dirFd = fs.openSync(path.dirname(this.filePath), fs.constants.O_RDONLY);
        try {
          fs.fsyncSync(dirFd);
        } finally {
          fs.closeSync(dirFd);
        }
      } catch {
        // best-effort directory fsync
      }
    }
  }

  private replay(): void {
    let pos = 0;
    const lenBuf = Buffer.allocUnsafe(2);
    const numBuf = Buffer.allocUnsafe(16);

    while (pos < this.fileLen) {
      const recordStart = pos;

      if (!readExactOrFalse(this.fd, lenBuf, pos)) {
        this.truncateTail(recordStart);
        return;
      }
      pos += 2;
      const idLen = lenBuf.readUInt16BE(0);
      if (idLen === 0 || idLen > MAX_PRODUCER_ID_LEN) {
        this.truncateTail(recordStart);
        return;
      }

      const idBuf = Buffer.allocUnsafe(idLen);
      if (!readExactOrFalse(this.fd, idBuf, pos)) {
        this.truncateTail(recordStart);
        return;
      }
      pos += idLen;

      if (!readExactOrFalse(this.fd, numBuf, pos)) {
        this.truncateTail(recordStart);
        return;
      }
      pos += 16;

      const producerSeq = numBuf.readBigInt64BE(0);
      const leafIndex = numBuf.readBigInt64BE(8);
      const producerId = idBuf.toString("utf8");
      const key = makeKey(producerId, producerSeq);
      this.insertInMemory(key, { producerId, producerSeq, leafIndex });
    }
  }

  private truncateTail(validEndPos: number): void {
    const oldLen = this.fileLen;
    fs.ftruncateSync(this.fd, validEndPos);
    fs.fsyncSync(this.fd);
    this.fileLen = validEndPos;
    this.logger?.warn?.(
      `ReplayProtectionStore recovery: truncated corrupted tail from ${oldLen} to ${validEndPos} bytes.`,
    );
  }
}

function makeKey(producerId: string, producerSeq: bigint): string {
  return `${producerId.length}:${producerId}:${producerSeq.toString()}`;
}

function encodeRecord(idBytes: Buffer, producerSeq: bigint, leafIndex: bigint): Buffer {
  const record = Buffer.allocUnsafe(2 + idBytes.length + 16);
  record.writeUInt16BE(idBytes.length, 0);
  idBytes.copy(record, 2);
  record.writeBigInt64BE(producerSeq, 2 + idBytes.length);
  record.writeBigInt64BE(leafIndex, 2 + idBytes.length + 8);
  return record;
}

function readExactOrFalse(fd: number, buf: Uint8Array, offset: number): boolean {
  let total = 0;
  while (total < buf.length) {
    const n = fs.readSync(fd, buf, total, buf.length - total, offset + total);
    if (n === 0) return false;
    total += n;
  }
  return true;
}
