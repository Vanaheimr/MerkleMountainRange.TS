import fs from "node:fs";
import path from "node:path";
import { DefaultFrameFormat, FrameFormat } from "./frameFormat.js";
import { fixedTimeEquals, type MmrHasher, Sha256MmrHasher } from "./hasher.js";
import { MerkleMountainRange } from "./mmr.js";
import { MmrPosition } from "./mmrPosition.js";
import type {
  AppendOptions,
  AppendResult,
  MmrConsistencyProof,
  MmrInclusionProof,
  Snapshot,
} from "./proofs.js";
import { type Logger, ReplayProtectionStore } from "./replayProtectionStore.js";
import { InvalidDataError } from "./store.js";
import { DirectoryWriterLock } from "../node/fileLock.js";
import {
  FileMmrStore,
  readExact,
  toSafeFileOffset,
  writeExact,
} from "../node/fileMmrStore.js";

const LOG_MAGIC = Buffer.from("VHRLOG01", "ascii");
const PREAMBLE_SIZE = 16;

export type { Snapshot };

export interface LogEntry {
  readonly index: bigint;
  readonly fileOffset: bigint;
  readonly timestamp: bigint;
  readonly payload: Uint8Array;
}

export interface SecureLogOpenOptions {
  hasher?: MmrHasher;
  timestampSource?: () => bigint;
  frameFormat?: FrameFormat;
  maxReplayEntries?: number;
  logger?: Logger;
}

/**
 * High-level wrapper over the MMR for tamper-evident logging.
 *
 * Files in the directory:
 *   - log.dat       : 16-byte preamble + frames in configured FrameFormat
 *   - log.idx       : 8-byte BE offsets into log.dat, indexed by leaf index
 *   - mmr.dat       : FileMmrStore containing MMR node hashes
 *   - producers.idx : (optional, created on demand) replay protection sidecar
 */
export class SecureLog {
  private readonly logFd: number;
  private readonly idxFd: number;
  private readonly mmr: MerkleMountainRange;
  private readonly timestampSource: () => bigint;
  readonly frameFormat: FrameFormat;
  readonly readOnly: boolean;
  private readonly firstFrameOffset: number;
  private readonly producersIdxPath: string;
  private readonly maxReplayEntries: number;
  private readonly logger?: Logger;
  private readonly writerLock: DirectoryWriterLock | null;
  private replay?: ReplayProtectionStore;
  private logLen: number;
  private idxLen: number;
  private readonly pendingReplay: Array<{ opts?: AppendOptions; leafIndex: bigint }> = [];
  private readonly pendingReplayIndex = new Map<string, bigint>();
  private closed = false;

  /**
   * Opens an existing SecureLog directory strictly read-only (`O_RDONLY`).
   * Throws ENOENT if the directory or required files do not exist, and NEVER creates or
   * mutates any files on disk.
   */
  static openReadOnly(directory: string, options: SecureLogOpenOptions = {}): SecureLog {
    const stat = fs.statSync(directory); // throws ENOENT if missing
    if (!stat.isDirectory()) {
      const err = new Error(`Not a directory: '${directory}'`) as NodeJS.ErrnoException;
      err.code = "ENOTDIR";
      throw err;
    }

    const actualHasher = options.hasher ?? new Sha256MmrHasher();
    const store = FileMmrStore.openReadOnly(path.join(directory, "mmr.dat"), actualHasher.hashSize);
    let logFd = -1;
    let idxFd = -1;
    try {
      logFd = fs.openSync(path.join(directory, "log.dat"), fs.constants.O_RDONLY);
      idxFd = fs.openSync(path.join(directory, "log.idx"), fs.constants.O_RDONLY);

      const detected = detectFormatReadOnly(logFd, options.frameFormat);
      const idxBytes = fs.fstatSync(idxFd).size;
      if (idxBytes % 8 !== 0) {
        throw new InvalidDataError(
          `log.idx has unrecovered partial trailing bytes (${idxBytes} bytes); open read-write or run with --recover.`,
        );
      }
      const idxLeafCount = BigInt(idxBytes / 8);
      const mmrLeafCount = MmrPosition.sizeToLeafCount(store.size);
      if (idxLeafCount !== mmrLeafCount) {
        throw new InvalidDataError(
          `Unrecovered mismatch between log.idx (${idxLeafCount} entries) and mmr.dat (${mmrLeafCount} leaves); open read-write or run with --recover.`,
        );
      }

      const logLen = fs.fstatSync(logFd).size;
      const mmr = new MerkleMountainRange(store, actualHasher);
      return new SecureLog(
        logFd,
        idxFd,
        logLen,
        idxBytes,
        mmr,
        options.timestampSource,
        detected.format,
        detected.firstFrameOffset,
        path.join(directory, "producers.idx"),
        options.maxReplayEntries ?? 0,
        true,
        null,
        options.logger,
      );
    } catch (err) {
      if (logFd >= 0) {
        try {
          fs.closeSync(logFd);
        } catch {
          // ignore
        }
      }
      if (idxFd >= 0) {
        try {
          fs.closeSync(idxFd);
        } catch {
          // ignore
        }
      }
      store.close();
      throw err;
    }
  }

  static open(directory: string, options: SecureLogOpenOptions = {}): SecureLog {
    const maxReplayEntries = options.maxReplayEntries ?? 0;
    if (!Number.isInteger(maxReplayEntries) || maxReplayEntries < 0) {
      throw new RangeError("maxReplayEntries must be >= 0.");
    }

    fs.mkdirSync(directory, { recursive: true });

    const writerLock = DirectoryWriterLock.acquire(directory);
    const actualHasher = options.hasher ?? new Sha256MmrHasher();
    let store: FileMmrStore | null = null;
    let logFd = -1;
    let idxFd = -1;

    try {
      store = FileMmrStore.open(path.join(directory, "mmr.dat"), actualHasher.hashSize);
      const flags = fs.constants.O_RDWR | fs.constants.O_CREAT;
      logFd = fs.openSync(path.join(directory, "log.dat"), flags, 0o666);
      idxFd = fs.openSync(path.join(directory, "log.idx"), flags, 0o666);

      const detected = initOrDetectFormat(logFd, options.frameFormat);
      const actualFormat = detected.format;
      const firstFrameOffset = detected.firstFrameOffset;

      const producersIdxPath = path.join(directory, "producers.idx");
      const logger = options.logger;

      // 3-file power-loss recovery across log.dat, log.idx, mmr.dat (+ producers.idx)
      const mmrLeafCount = MmrPosition.sizeToLeafCount(store.size);
      let idxBytes = fs.fstatSync(idxFd).size;
      const idxRemainder = idxBytes % 8;
      if (idxRemainder !== 0) {
        const aligned = idxBytes - idxRemainder;
        logger?.warn?.(
          `SecureLog recovery (${directory}): truncating partial log.idx tail from ${idxBytes} to ${aligned} bytes.`,
        );
        fs.ftruncateSync(idxFd, aligned);
        fs.fsyncSync(idxFd);
        idxBytes = aligned;
      }

      const idxLeafCount = BigInt(idxBytes / 8);
      let consistentCount = mmrLeafCount < idxLeafCount ? mmrLeafCount : idxLeafCount;
      let logLen = fs.fstatSync(logFd).size;

      const offsetBuf = Buffer.allocUnsafe(8);
      const headerSize = actualFormat.headerSize;
      const hdrBuf = Buffer.allocUnsafe(headerSize);
      let expectedLogEnd = firstFrameOffset;

      while (consistentCount > 0n) {
        const idxPos = toSafeFileOffset((consistentCount - 1n) * 8n, "log.idx offset");
        readExact(idxFd, offsetBuf, idxPos);
        const lastOffsetBig = offsetBuf.readBigInt64BE(0);
        if (lastOffsetBig < BigInt(firstFrameOffset) || lastOffsetBig > BigInt(logLen - headerSize)) {
          logger?.warn?.(
            `SecureLog recovery (${directory}): rolling back uncommitted entry ${consistentCount - 1n} (offset ${lastOffsetBig} beyond log.dat length ${logLen}).`,
          );
          consistentCount -= 1n;
          continue;
        }

        const lastOffset = toSafeFileOffset(lastOffsetBig, "log.dat frame offset");
        readExact(logFd, hdrBuf, lastOffset);
        let payloadLength: number;
        try {
          payloadLength = actualFormat.decodeHeader(hdrBuf).payloadLength;
        } catch {
          logger?.warn?.(
            `SecureLog recovery (${directory}): rolling back entry ${consistentCount - 1n} with corrupted frame header.`,
          );
          consistentCount -= 1n;
          continue;
        }

        const frameEndBig = lastOffsetBig + BigInt(headerSize) + BigInt(payloadLength);
        if (payloadLength < 0 || frameEndBig > BigInt(logLen)) {
          logger?.warn?.(
            `SecureLog recovery (${directory}): rolling back truncated entry ${consistentCount - 1n} (frame end ${frameEndBig} exceeds log.dat length ${logLen}).`,
          );
          consistentCount -= 1n;
          continue;
        }

        expectedLogEnd = toSafeFileOffset(frameEndBig, "log.dat end offset");
        break;
      }

      if (consistentCount === 0n) {
        expectedLogEnd = firstFrameOffset;
      }

      const rolledBack = consistentCount < mmrLeafCount || consistentCount < idxLeafCount;

      if (consistentCount < mmrLeafCount) {
        const targetMmrSize = MmrPosition.leafCountToSize(consistentCount);
        logger?.warn?.(
          `SecureLog recovery (${directory}): truncating mmr.dat from ${mmrLeafCount} leaves (${store.size} nodes) to ${consistentCount} leaves (${targetMmrSize} nodes).`,
        );
        store.truncate(targetMmrSize);
      }

      const expectedIdxLen = toSafeFileOffset(consistentCount * 8n, "log.idx length");
      if (idxBytes !== expectedIdxLen) {
        logger?.warn?.(
          `SecureLog recovery (${directory}): truncating log.idx from ${idxBytes} to ${expectedIdxLen} bytes.`,
        );
        fs.ftruncateSync(idxFd, expectedIdxLen);
        fs.fsyncSync(idxFd);
        idxBytes = expectedIdxLen;
      }

      if (logLen > expectedLogEnd) {
        logger?.warn?.(
          `SecureLog recovery (${directory}): truncating uncommitted log.dat tail from ${logLen} to ${expectedLogEnd} bytes.`,
        );
        fs.ftruncateSync(logFd, expectedLogEnd);
        fs.fsyncSync(logFd);
        logLen = expectedLogEnd;
      }

      if (rolledBack && fs.existsSync(producersIdxPath)) {
        const replayCleanup = ReplayProtectionStore.open(producersIdxPath, maxReplayEntries, logger);
        try {
          replayCleanup.pruneLeafIndicesAtOrAbove(consistentCount);
        } finally {
          replayCleanup.close();
        }
      }

      const mmr = new MerkleMountainRange(store, actualHasher);
      return new SecureLog(
        logFd,
        idxFd,
        logLen,
        idxBytes,
        mmr,
        options.timestampSource,
        actualFormat,
        firstFrameOffset,
        producersIdxPath,
        maxReplayEntries,
        false,
        writerLock,
        logger,
      );
    } catch (err) {
      if (logFd >= 0) {
        try {
          fs.closeSync(logFd);
        } catch {
          // ignore
        }
      }
      if (idxFd >= 0) {
        try {
          fs.closeSync(idxFd);
        } catch {
          // ignore
        }
      }
      if (store) {
        try {
          store.close();
        } catch {
          // ignore
        }
      }
      writerLock.release();
      throw err;
    }
  }

  private constructor(
    logFd: number,
    idxFd: number,
    logLen: number,
    idxLen: number,
    mmr: MerkleMountainRange,
    timestampSource: (() => bigint) | undefined,
    frameFormat: FrameFormat,
    firstFrameOffset: number,
    producersIdxPath: string,
    maxReplayEntries: number,
    readOnly: boolean,
    writerLock: DirectoryWriterLock | null,
    logger?: Logger,
  ) {
    this.logFd = logFd;
    this.idxFd = idxFd;
    this.logLen = logLen;
    this.idxLen = idxLen;
    this.mmr = mmr;
    this.frameFormat = frameFormat;
    this.firstFrameOffset = firstFrameOffset;
    this.producersIdxPath = producersIdxPath;
    this.maxReplayEntries = maxReplayEntries;
    this.readOnly = readOnly;
    this.writerLock = writerLock;
    this.logger = logger;
    this.timestampSource = timestampSource ?? (() => BigInt(Date.now()) * 1000n);
  }

  get entryCount(): bigint {
    return this.mmr.leafCount;
  }

  get mmrSize(): bigint {
    return this.mmr.size;
  }

  get hasher(): MmrHasher {
    return this.mmr.hasher;
  }

  get logFileLength(): number {
    return this.logLen;
  }

  verifyInternalConsistency(): boolean {
    return this.mmr.verifyInternalConsistency();
  }

  append(payload: string | Uint8Array, options?: AppendOptions): AppendResult {
    this.ensureWritable();
    const bytes = typeof payload === "string" ? Buffer.from(payload, "utf8") : payload;
    const existing = this.tryFindReplayed(options);
    if (existing) return existing;

    const r = this.appendNoFlushInternal(bytes);
    this.flushInternal();
    this.recordReplayProtection(options, r.leafIndex);
    return r;
  }

  appendNoFlush(payload: string | Uint8Array, options?: AppendOptions): AppendResult {
    this.ensureWritable();
    const bytes = typeof payload === "string" ? Buffer.from(payload, "utf8") : payload;
    const existing = this.tryFindReplayed(options);
    if (existing) return existing;

    const r = this.appendNoFlushInternal(bytes);
    this.trackPendingReplay(options, r.leafIndex);
    return r;
  }

  appendBatch(
    entries: Iterable<Uint8Array | { payload: Uint8Array; options?: AppendOptions }>,
  ): AppendResult[] {
    this.ensureWritable();
    const results: AppendResult[] = [];
    for (const item of entries) {
      const payload = item instanceof Uint8Array ? item : item.payload;
      const options = item instanceof Uint8Array ? undefined : item.options;
      const existing = this.tryFindReplayed(options);
      if (existing) {
        results.push(existing);
        continue;
      }
      const r = this.appendNoFlushInternal(payload);
      this.trackPendingReplay(options, r.leafIndex);
      results.push(r);
    }
    this.flushInternal();
    return results;
  }

  flush(): void {
    this.ensureWritable();
    this.flushInternal();
  }

  read(index: bigint): LogEntry {
    if (index < 0n || index >= this.mmr.leafCount) {
      throw new RangeError(`Entry index ${index} out of range [0..${this.mmr.leafCount}).`);
    }

    const offsetBuf = Buffer.allocUnsafe(8);
    readExact(this.idxFd, offsetBuf, toSafeFileOffset(index * 8n, "log.idx offset"));
    const offsetBig = offsetBuf.readBigInt64BE(0);
    if (offsetBig < BigInt(this.firstFrameOffset)) {
      throw new InvalidDataError(
        `Invalid frame offset ${offsetBig} for entry ${index} (firstFrameOffset ${this.firstFrameOffset}).`,
      );
    }
    const offset = toSafeFileOffset(offsetBig, "log.dat frame offset");

    const headerSize = this.frameFormat.headerSize;
    if (offset > this.logLen - headerSize) {
      throw new InvalidDataError(
        `Invalid frame offset ${offset} for entry ${index} (log length ${this.logLen}).`,
      );
    }

    const header = Buffer.allocUnsafe(headerSize);
    readExact(this.logFd, header, offset);
    const { timestamp, payloadLength } = this.frameFormat.decodeHeader(header);

    const remaining = this.logLen - (offset + headerSize);
    if (payloadLength < 0 || payloadLength > remaining) {
      throw new InvalidDataError(
        `Invalid frame payload length ${payloadLength} for entry ${index} (remaining ${remaining} bytes).`,
      );
    }

    const payload = new Uint8Array(payloadLength);
    if (payloadLength > 0) {
      readExact(this.logFd, payload, offset + headerSize);
    }

    return { index, fileOffset: offsetBig, timestamp, payload };
  }

  *readAll(): IterableIterator<LogEntry> {
    const n = this.entryCount;
    for (let i = 0n; i < n; i++) {
      yield this.read(i);
    }
  }

  verifyEntry(index: bigint): boolean {
    let entry: LogEntry;
    try {
      entry = this.read(index);
    } catch (err) {
      if (err instanceof InvalidDataError) return false;
      throw err;
    }

    const headerSize = this.frameFormat.headerSize;
    const frame = new Uint8Array(headerSize + entry.payload.length);
    this.frameFormat.encodeHeader(
      frame.subarray(0, headerSize),
      entry.timestamp,
      entry.payload.length,
    );
    frame.set(entry.payload, headerSize);

    const pos = MmrPosition.leafIndexToPosition(index);
    const expectedHash = this.mmr.hasher.hashLeaf(pos, frame);
    const storedHash = this.mmr.getLeafHash(index);
    return fixedTimeEquals(expectedHash, storedHash);
  }

  createInclusionProof(index: bigint, mmrSize?: bigint): MmrInclusionProof {
    return this.mmr.createInclusionProof(index, mmrSize);
  }

  createConsistencyProof(oldSize: bigint, newSize?: bigint): MmrConsistencyProof {
    return this.mmr.createConsistencyProof(oldSize, newSize);
  }

  computeRoot(mmrSize?: bigint): Uint8Array {
    return this.mmr.computeRoot(mmrSize);
  }

  currentSnapshot(): Snapshot {
    return {
      mmrSize: this.mmr.size,
      leafCount: this.mmr.leafCount,
      root: this.mmr.computeRoot(),
    };
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    try {
      this.replay?.close();
      this.mmr.close();
      fs.closeSync(this.logFd);
      fs.closeSync(this.idxFd);
    } finally {
      this.writerLock?.release();
    }
  }

  private ensureWritable(): void {
    if (this.closed) throw new Error("SecureLog is closed.");
    if (this.readOnly) throw new Error("SecureLog is opened read-only.");
  }

  private trackPendingReplay(options: AppendOptions | undefined, leafIndex: bigint): void {
    this.pendingReplay.push({ opts: options, leafIndex });
    if (options?.producerId != null) {
      const seq = options.producerSequence ?? 0n;
      const key = `${options.producerId.length}:${options.producerId}:${seq.toString()}`;
      if (!this.pendingReplayIndex.has(key)) {
        this.pendingReplayIndex.set(key, leafIndex);
      }
    }
  }

  private tryFindReplayed(options?: AppendOptions): AppendResult | undefined {
    if (options?.producerId == null) return undefined;
    const pid = options.producerId;
    const seq = options.producerSequence ?? 0n;
    const key = `${pid.length}:${pid}:${seq.toString()}`;

    let existingIdx = this.pendingReplayIndex.get(key);
    if (existingIdx === undefined) {
      if (!this.replay && fs.existsSync(this.producersIdxPath)) {
        this.replay = ReplayProtectionStore.open(
          this.producersIdxPath,
          this.maxReplayEntries,
          this.logger,
        );
      }
      if (!this.replay) return undefined;
      existingIdx = this.replay.tryGet(pid, seq);
      if (existingIdx === undefined) return undefined;
    }

    const pos = MmrPosition.leafIndexToPosition(existingIdx);
    const existingHash = this.mmr.getLeafHash(existingIdx);
    return {
      leafIndex: existingIdx,
      leafPosition: pos,
      leafHash: existingHash,
      newSize: this.mmr.size,
      root: this.mmr.computeRoot(),
    };
  }

  private recordReplayProtection(options: AppendOptions | undefined, leafIndex: bigint): void {
    if (options?.producerId == null) return;
    if (!this.replay) {
      this.replay = ReplayProtectionStore.open(
        this.producersIdxPath,
        this.maxReplayEntries,
        this.logger,
      );
    }
    this.replay.add(options.producerId, options.producerSequence ?? 0n, leafIndex);
  }

  private appendNoFlushInternal(payload: Uint8Array): AppendResult {
    if (payload.length > 0x7fffffff) {
      throw new Error("payload too large.");
    }

    const timestamp = this.timestampSource();
    const headerSize = this.frameFormat.headerSize;
    const frame = new Uint8Array(headerSize + payload.length);
    this.frameFormat.encodeHeader(frame.subarray(0, headerSize), timestamp, payload.length);
    frame.set(payload, headerSize);

    const entryOffset = this.logLen;
    writeExact(this.logFd, frame, entryOffset);
    this.logLen += frame.length;

    const mmrResult = this.mmr.append(frame);

    const offsetBuf = Buffer.allocUnsafe(8);
    offsetBuf.writeBigInt64BE(BigInt(entryOffset), 0);
    writeExact(this.idxFd, offsetBuf, this.idxLen);
    this.idxLen += 8;

    return mmrResult;
  }

  private flushInternal(): void {
    fs.fsyncSync(this.logFd);
    fs.fsyncSync(this.idxFd);
    this.mmr.flush();

    let wroteReplay = false;
    while (this.pendingReplay.length > 0) {
      const item = this.pendingReplay.shift()!;
      if (item.opts?.producerId != null) {
        if (!this.replay) {
          this.replay = ReplayProtectionStore.open(
            this.producersIdxPath,
            this.maxReplayEntries,
            this.logger,
          );
        }
        if (
          this.replay.addNoFlush(
            item.opts.producerId,
            item.opts.producerSequence ?? 0n,
            item.leafIndex,
          )
        ) {
          wroteReplay = true;
        }
      }
    }
    if (wroteReplay && this.replay) {
      this.replay.flush();
    }
    this.pendingReplayIndex.clear();
  }
}

function isPartialPreamble(peek: Buffer, len: number): boolean {
  if (len <= 0 || len >= PREAMBLE_SIZE) return false;
  const checkLen = Math.min(len, LOG_MAGIC.length);
  return peek.subarray(0, checkLen).equals(LOG_MAGIC.subarray(0, checkLen));
}

function detectFormatReadOnly(
  logFd: number,
  requestedFormat?: FrameFormat,
): { format: FrameFormat; firstFrameOffset: number } {
  const len = fs.fstatSync(logFd).size;
  if (len === 0) {
    return { format: requestedFormat ?? FrameFormat.default, firstFrameOffset: 0 };
  }

  const peek = Buffer.alloc(PREAMBLE_SIZE);
  const read = fs.readSync(logFd, peek, 0, Math.min(PREAMBLE_SIZE, len), 0);
  if (read >= PREAMBLE_SIZE && peek.subarray(0, 8).equals(LOG_MAGIC)) {
    const formatId = peek[8];
    const fileFormat = FrameFormat.byId(formatId);
    if (requestedFormat && requestedFormat.formatId !== formatId) {
      throw new Error(
        `Requested frame format ${requestedFormat.name} (id ${requestedFormat.formatId}) does not match file's format id ${formatId}.`,
      );
    }
    return { format: fileFormat, firstFrameOffset: PREAMBLE_SIZE };
  }

  if (isPartialPreamble(peek, read)) {
    throw new InvalidDataError("Truncated VHRLOG01 preamble in log.dat.");
  }

  if (requestedFormat && requestedFormat.formatId !== DefaultFrameFormat.ID) {
    throw new Error(
      "Legacy log.dat without preamble detected; only DefaultFrameFormat is supported here.",
    );
  }
  return { format: FrameFormat.default, firstFrameOffset: 0 };
}

function initOrDetectFormat(
  logFd: number,
  requestedFormat?: FrameFormat,
): { format: FrameFormat; firstFrameOffset: number } {
  const len = fs.fstatSync(logFd).size;
  if (len === 0) {
    const fmt = requestedFormat ?? FrameFormat.default;
    const preamble = Buffer.alloc(PREAMBLE_SIZE);
    LOG_MAGIC.copy(preamble, 0);
    preamble[8] = fmt.formatId;
    writeExact(logFd, preamble, 0);
    fs.fsyncSync(logFd);
    return { format: fmt, firstFrameOffset: PREAMBLE_SIZE };
  }

  const peek = Buffer.alloc(PREAMBLE_SIZE);
  const read = fs.readSync(logFd, peek, 0, Math.min(PREAMBLE_SIZE, len), 0);
  if (read >= PREAMBLE_SIZE && peek.subarray(0, 8).equals(LOG_MAGIC)) {
    const formatId = peek[8];
    const fileFormat = FrameFormat.byId(formatId);
    if (requestedFormat && requestedFormat.formatId !== formatId) {
      throw new Error(
        `Requested frame format ${requestedFormat.name} (id ${requestedFormat.formatId}) does not match file's format id ${formatId}.`,
      );
    }
    return { format: fileFormat, firstFrameOffset: PREAMBLE_SIZE };
  }

  if (isPartialPreamble(peek, read)) {
    // Recover partial preamble written before crash (no frame could have been committed)
    const fmt = requestedFormat ?? FrameFormat.default;
    const preamble = Buffer.alloc(PREAMBLE_SIZE);
    LOG_MAGIC.copy(preamble, 0);
    preamble[8] = fmt.formatId;
    fs.ftruncateSync(logFd, 0);
    writeExact(logFd, preamble, 0);
    fs.fsyncSync(logFd);
    return { format: fmt, firstFrameOffset: PREAMBLE_SIZE };
  }

  if (requestedFormat && requestedFormat.formatId !== DefaultFrameFormat.ID) {
    throw new Error(
      "Legacy log.dat without preamble detected; only DefaultFrameFormat is supported here.",
    );
  }
  return { format: FrameFormat.default, firstFrameOffset: 0 };
}
