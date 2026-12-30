import fs from "node:fs";
import path from "node:path";
import type { FrameFormat } from "./frameFormat.js";
import { fixedTimeEquals, type MmrHasher, Sha256MmrHasher } from "./hasher.js";
import type { AppendOptions, AppendResult } from "./proofs.js";
import type { Logger } from "./replayProtectionStore.js";
import { SecureLog, type Snapshot } from "./secureLog.js";
import { InvalidDataError } from "./store.js";

const GENESIS_MAGIC = Buffer.from("VHRSEG01", "ascii");
const SEGMENT_PREFIX = "seg-";

export interface RotationPolicy {
  readonly maxEntriesPerSegment?: bigint;
  readonly maxBytesPerSegment?: number;
  readonly maxRetainedSegments?: number | null;
  readonly maxReplayEntriesPerSegment?: number;
}

interface ResolvedRotationPolicy {
  readonly maxEntriesPerSegment: bigint;
  readonly maxBytesPerSegment: number;
  readonly maxRetainedSegments: number | null;
  readonly maxReplayEntriesPerSegment: number;
}

/**
 * Canonical genesis anchor written as entry 0 of each new segment to cryptographically
 * chain it to the final state (root, size, leaf count) of the previous segment.
 * Wire format: [Magic "VHRSEG01" 8B][prevSegId:4 BE][prevMmrSize:8 BE][prevLeafCount:8 BE][rootLen:4 BE][prevRoot].
 */
export class SegmentGenesisAnchor {
  constructor(
    readonly previousSegmentId: number,
    readonly previousMmrSize: bigint,
    readonly previousLeafCount: bigint,
    readonly previousRoot: Uint8Array,
  ) {}

  toBytes(): Uint8Array {
    const buf = Buffer.allocUnsafe(32 + this.previousRoot.length);
    GENESIS_MAGIC.copy(buf, 0);
    buf.writeInt32BE(this.previousSegmentId, 8);
    buf.writeBigInt64BE(this.previousMmrSize, 12);
    buf.writeBigInt64BE(this.previousLeafCount, 20);
    buf.writeInt32BE(this.previousRoot.length, 28);
    Buffer.from(this.previousRoot).copy(buf, 32);
    return new Uint8Array(buf);
  }

  static tryParse(bytes: Uint8Array): SegmentGenesisAnchor | null {
    if (bytes.length < 32) return null;
    const buf = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (!buf.subarray(0, 8).equals(GENESIS_MAGIC)) return null;

    const prevSegId = buf.readInt32BE(8);
    const prevMmrSize = buf.readBigInt64BE(12);
    const prevLeafCount = buf.readBigInt64BE(20);
    const rootLen = buf.readInt32BE(28);
    if (rootLen < 0 || rootLen !== bytes.length - 32) return null;

    return new SegmentGenesisAnchor(
      prevSegId,
      prevMmrSize,
      prevLeafCount,
      Uint8Array.from(bytes.subarray(32)),
    );
  }
}

export interface RotatingAppendResult {
  readonly segmentId: number;
  readonly entry: AppendResult;
}

export interface RotatingSecureLogOpenOptions {
  policy?: RotationPolicy;
  hasher?: MmrHasher;
  timestampSource?: () => bigint;
  frameFormat?: FrameFormat;
  onSegmentSealed?: (segmentId: number, snapshot: Snapshot) => void;
  logger?: Logger;
}

export interface ChainVerificationResult {
  readonly verified: boolean;
  readonly segmentCount: number;
}

/**
 * Segmented, rotating SecureLog with cryptographic genesis anchors (VHRSEG01)
 * and optional retention pruning.
 */
export class RotatingSecureLog {
  readonly rootDirectory: string;
  readonly policy: ResolvedRotationPolicy;
  readonly readOnly: boolean;
  private readonly hasher: MmrHasher;
  private readonly timestampSource?: () => bigint;
  private readonly frameFormat?: FrameFormat;
  private readonly onSegmentSealed?: (segmentId: number, snapshot: Snapshot) => void;
  private readonly logger?: Logger;
  private current: SecureLog;
  private _currentSegmentId: number;
  private closed = false;

  /**
   * Verifies the entire segment chain in `rootDirectory` strictly read-only without
   * creating directories or mutating any files on disk.
   */
  static verifyChainReadOnly(
    rootDirectory: string,
    options: { hasher?: MmrHasher; frameFormat?: FrameFormat } = {},
  ): ChainVerificationResult {
    const stat = fs.statSync(rootDirectory); // throws ENOENT if missing
    if (!stat.isDirectory()) {
      const err = new Error(`Not a directory: '${rootDirectory}'`) as NodeJS.ErrnoException;
      err.code = "ENOTDIR";
      throw err;
    }

    const actualHasher = options.hasher ?? new Sha256MmrHasher();
    const segIds = discoverSegmentIds(rootDirectory);
    if (segIds.length === 0) {
      return { verified: false, segmentCount: 0 };
    }

    let prevSegId: number | null = null;
    let prevSnap: Snapshot | null = null;

    for (const segId of segIds) {
      if (prevSegId !== null && segId !== prevSegId + 1) {
        return { verified: false, segmentCount: segIds.length };
      }

      let seg: SecureLog;
      try {
        seg = SecureLog.openReadOnly(getSegmentDirectory(rootDirectory, segId), {
          hasher: actualHasher,
          frameFormat: options.frameFormat,
        });
      } catch (err) {
        if (err instanceof InvalidDataError || (err as NodeJS.ErrnoException).code === "ENOENT") {
          return { verified: false, segmentCount: segIds.length };
        }
        throw err;
      }

      try {
        if (!verifySegmentAndAnchor(seg, segId, prevSegId, prevSnap)) {
          return { verified: false, segmentCount: segIds.length };
        }
        prevSegId = segId;
        prevSnap = seg.currentSnapshot();
      } finally {
        seg.close();
      }
    }

    return { verified: true, segmentCount: segIds.length };
  }

  /**
   * Opens an existing RotatingSecureLog strictly read-only.
   * Throws ENOENT if the directory or segments do not exist, and never mutates disk.
   */
  static openReadOnly(
    rootDirectory: string,
    options: RotatingSecureLogOpenOptions = {},
  ): RotatingSecureLog {
    const stat = fs.statSync(rootDirectory);
    if (!stat.isDirectory()) {
      const err = new Error(`Not a directory: '${rootDirectory}'`) as NodeJS.ErrnoException;
      err.code = "ENOTDIR";
      throw err;
    }

    const policy = resolvePolicy(options.policy);
    const actualHasher = options.hasher ?? new Sha256MmrHasher();
    const existing = discoverSegmentIds(rootDirectory);
    if (existing.length === 0) {
      throw new InvalidDataError(`No segments found in '${rootDirectory}'.`);
    }
    const activeId = existing[existing.length - 1];
    const activeLog = SecureLog.openReadOnly(getSegmentDirectory(rootDirectory, activeId), {
      hasher: actualHasher,
      frameFormat: options.frameFormat,
      logger: options.logger,
    });

    return new RotatingSecureLog(
      rootDirectory,
      policy,
      actualHasher,
      options.timestampSource,
      options.frameFormat,
      options.onSegmentSealed,
      options.logger,
      activeLog,
      activeId,
      true,
    );
  }

  static open(
    rootDirectory: string,
    options: RotatingSecureLogOpenOptions = {},
  ): RotatingSecureLog {
    const policy = resolvePolicy(options.policy);

    fs.mkdirSync(rootDirectory, { recursive: true });
    const actualHasher = options.hasher ?? new Sha256MmrHasher();
    const existing = discoverSegmentIds(rootDirectory);
    const activeId = existing.length > 0 ? existing[existing.length - 1] : 0;

    const activeLog = SecureLog.open(getSegmentDirectory(rootDirectory, activeId), {
      hasher: actualHasher,
      timestampSource: options.timestampSource,
      frameFormat: options.frameFormat,
      maxReplayEntries: policy.maxReplayEntriesPerSegment,
      logger: options.logger,
    });

    return new RotatingSecureLog(
      rootDirectory,
      policy,
      actualHasher,
      options.timestampSource,
      options.frameFormat,
      options.onSegmentSealed,
      options.logger,
      activeLog,
      activeId,
      false,
    );
  }

  private constructor(
    rootDirectory: string,
    policy: ResolvedRotationPolicy,
    hasher: MmrHasher,
    timestampSource: (() => bigint) | undefined,
    frameFormat: FrameFormat | undefined,
    onSegmentSealed: ((segmentId: number, snapshot: Snapshot) => void) | undefined,
    logger: Logger | undefined,
    current: SecureLog,
    currentSegmentId: number,
    readOnly: boolean,
  ) {
    this.rootDirectory = rootDirectory;
    this.policy = policy;
    this.hasher = hasher;
    this.timestampSource = timestampSource;
    this.frameFormat = frameFormat;
    this.onSegmentSealed = onSegmentSealed;
    this.logger = logger;
    this.current = current;
    this._currentSegmentId = currentSegmentId;
    this.readOnly = readOnly;
  }

  get currentSegmentId(): number {
    return this._currentSegmentId;
  }

  getSegmentIds(): number[] {
    return discoverSegmentIds(this.rootDirectory);
  }

  currentSnapshot(): Snapshot {
    this.ensureOpen();
    return this.current.currentSnapshot();
  }

  append(payload: string | Uint8Array, options?: AppendOptions): RotatingAppendResult {
    this.ensureWritable();
    const bytes = typeof payload === "string" ? Buffer.from(payload, "utf8") : payload;
    if (this.needsRotation(bytes.length)) {
      this.rotateInternal();
    }
    const entry = this.current.append(bytes, options);
    return { segmentId: this._currentSegmentId, entry };
  }

  rotateNow(): number {
    this.ensureWritable();
    this.rotateInternal();
    return this._currentSegmentId;
  }

  openSegment(segmentId: number): SecureLog {
    const segDir = getSegmentDirectory(this.rootDirectory, segmentId);
    if (!fs.existsSync(segDir)) {
      throw new Error(`Segment ${segmentId} does not exist in '${this.rootDirectory}'.`);
    }
    if (this.readOnly) {
      return SecureLog.openReadOnly(segDir, {
        hasher: this.hasher,
        frameFormat: this.frameFormat,
        logger: this.logger,
      });
    }
    return SecureLog.open(segDir, {
      hasher: this.hasher,
      timestampSource: this.timestampSource,
      frameFormat: this.frameFormat,
      maxReplayEntries: this.policy.maxReplayEntriesPerSegment,
      logger: this.logger,
    });
  }

  verifyChain(): boolean {
    this.ensureOpen();
    if (!this.readOnly) {
      this.current.flush();
    }

    const segIds = discoverSegmentIds(this.rootDirectory);
    if (segIds.length === 0) return false;

    let prevSegId: number | null = null;
    let prevSnap: Snapshot | null = null;

    for (const segId of segIds) {
      // Strictly contiguous segments required: interior deletion MUST fail verification
      if (prevSegId !== null && segId !== prevSegId + 1) {
        return false;
      }

      const isActive = segId === this._currentSegmentId;
      let seg: SecureLog;
      if (isActive) {
        seg = this.current;
      } else {
        try {
          seg = SecureLog.openReadOnly(getSegmentDirectory(this.rootDirectory, segId), {
            hasher: this.hasher,
            frameFormat: this.frameFormat,
            logger: this.logger,
          });
        } catch (err) {
          if (err instanceof InvalidDataError || (err as NodeJS.ErrnoException).code === "ENOENT") {
            return false;
          }
          throw err;
        }
      }

      try {
        if (!verifySegmentAndAnchor(seg, segId, prevSegId, prevSnap)) {
          return false;
        }
        prevSegId = segId;
        prevSnap = seg.currentSnapshot();
      } finally {
        if (!isActive) seg.close();
      }
    }

    return true;
  }

  flush(): void {
    this.ensureWritable();
    this.current.flush();
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.current.close();
  }

  private ensureOpen(): void {
    if (this.closed) throw new Error("RotatingSecureLog is closed.");
  }

  private ensureWritable(): void {
    this.ensureOpen();
    if (this.readOnly) throw new Error("RotatingSecureLog is opened read-only.");
  }

  private needsRotation(incomingPayloadBytes: number): boolean {
    if (this.current.entryCount === 0n) return false;
    if (this.current.entryCount >= this.policy.maxEntriesPerSegment) return true;
    const projected =
      this.current.logFileLength + this.current.frameFormat.headerSize + incomingPayloadBytes;
    return projected > this.policy.maxBytesPerSegment;
  }

  private rotateInternal(): void {
    this.current.flush();
    const sealedId = this._currentSegmentId;
    const sealedSnap = this.current.currentSnapshot();

    this.logger?.info?.(
      `RotatingSecureLog (${this.rootDirectory}): sealing segment ${sealedId} (entries=${sealedSnap.leafCount}, mmrSize=${sealedSnap.mmrSize}).`,
    );

    const nextId = sealedId + 1;
    const nextDir = getSegmentDirectory(this.rootDirectory, nextId);
    const nextLog = SecureLog.open(nextDir, {
      hasher: this.hasher,
      timestampSource: this.timestampSource,
      frameFormat: this.frameFormat,
      maxReplayEntries: this.policy.maxReplayEntriesPerSegment,
      logger: this.logger,
    });

    try {
      const anchor = new SegmentGenesisAnchor(
        sealedId,
        sealedSnap.mmrSize,
        sealedSnap.leafCount,
        sealedSnap.root,
      );
      nextLog.append(anchor.toBytes());
    } catch (err) {
      nextLog.close();
      throw err;
    }

    // Only swap & close old segment AFTER nextLog is initialized and genesis anchor is durable
    const oldLog = this.current;
    this.current = nextLog;
    this._currentSegmentId = nextId;
    oldLog.close();

    if (this.onSegmentSealed) {
      this.onSegmentSealed(sealedId, sealedSnap);
    }

    this.pruneOldSegments();
  }

  private pruneOldSegments(): void {
    if (this.policy.maxRetainedSegments === null) return;
    const segIds = discoverSegmentIds(this.rootDirectory);
    const toDelete = segIds.length - this.policy.maxRetainedSegments;
    for (let i = 0; i < toDelete; i++) {
      const oldId = segIds[i];
      if (oldId === this._currentSegmentId) continue;
      const dir = getSegmentDirectory(this.rootDirectory, oldId);
      try {
        fs.rmSync(dir, { recursive: true, force: true });
        this.logger?.info?.(`RotatingSecureLog: pruned old segment ${oldId} (${dir}).`);
      } catch (err) {
        this.logger?.warn?.(
          `RotatingSecureLog: failed to prune segment ${oldId}: ${(err as Error).message}`,
        );
      }
    }
  }
}

function resolvePolicy(policy?: RotationPolicy): ResolvedRotationPolicy {
  const resolved: ResolvedRotationPolicy = {
    maxEntriesPerSegment: policy?.maxEntriesPerSegment ?? 100_000n,
    maxBytesPerSegment: policy?.maxBytesPerSegment ?? 64 * 1024 * 1024,
    maxRetainedSegments: policy?.maxRetainedSegments ?? null,
    maxReplayEntriesPerSegment: policy?.maxReplayEntriesPerSegment ?? 100_000,
  };

  if (resolved.maxEntriesPerSegment < 2n) {
    throw new RangeError("maxEntriesPerSegment must be >= 2 (room for genesis anchor + data).");
  }
  if (resolved.maxBytesPerSegment <= 0) {
    throw new RangeError("maxBytesPerSegment must be > 0.");
  }
  if (resolved.maxRetainedSegments !== null && resolved.maxRetainedSegments <= 0) {
    throw new RangeError("maxRetainedSegments must be null or >= 1.");
  }
  return resolved;
}

function verifySegmentAndAnchor(
  seg: SecureLog,
  segId: number,
  prevSegId: number | null,
  prevSnap: Snapshot | null,
): boolean {
  if (!seg.verifyInternalConsistency()) return false;

  const count = seg.entryCount;
  for (let i = 0n; i < count; i++) {
    if (!seg.verifyEntry(i)) return false;
  }

  if (prevSegId !== null && prevSnap !== null) {
    if (segId !== prevSegId + 1) return false;
    if (count === 0n) return false;
    const genesis = seg.read(0n);
    const anchor = SegmentGenesisAnchor.tryParse(genesis.payload);
    if (!anchor) return false;

    if (
      anchor.previousSegmentId !== prevSegId ||
      anchor.previousMmrSize !== prevSnap.mmrSize ||
      anchor.previousLeafCount !== prevSnap.leafCount ||
      !fixedTimeEquals(anchor.previousRoot, prevSnap.root)
    ) {
      return false;
    }
  }

  return true;
}

function getSegmentDirectory(rootDir: string, segmentId: number): string {
  return path.join(rootDir, `${SEGMENT_PREFIX}${String(segmentId).padStart(6, "0")}`);
}

function discoverSegmentIds(rootDir: string): number[] {
  const ids: number[] = [];
  if (!fs.existsSync(rootDir)) return ids;

  for (const entry of fs.readdirSync(rootDir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    if (!entry.name.startsWith(SEGMENT_PREFIX)) continue;
    const suffix = entry.name.slice(SEGMENT_PREFIX.length);
    if (/^\d+$/.test(suffix)) {
      ids.push(Number.parseInt(suffix, 10));
    }
  }
  ids.sort((a, b) => a - b);
  return ids;
}
