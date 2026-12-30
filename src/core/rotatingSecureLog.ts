import fs from "node:fs";
import path from "node:path";
import type { FrameFormat } from "./frameFormat.js";
import { fixedTimeEquals, type MmrHasher, Sha256MmrHasher } from "./hasher.js";
import type { AppendOptions, AppendResult } from "./proofs.js";
import type { Logger } from "./replayProtectionStore.js";
import { SecureLog, type Snapshot } from "./secureLog.js";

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

/**
 * Segmented, rotating SecureLog with cryptographic genesis anchors (VHRSEG01)
 * and optional retention pruning.
 */
export class RotatingSecureLog {
  readonly rootDirectory: string;
  readonly policy: ResolvedRotationPolicy;
  private readonly hasher: MmrHasher;
  private readonly timestampSource?: () => bigint;
  private readonly frameFormat?: FrameFormat;
  private readonly onSegmentSealed?: (segmentId: number, snapshot: Snapshot) => void;
  private readonly logger?: Logger;
  private current: SecureLog;
  private _currentSegmentId: number;
  private closed = false;

  static open(
    rootDirectory: string,
    options: RotatingSecureLogOpenOptions = {},
  ): RotatingSecureLog {
    const policy: ResolvedRotationPolicy = {
      maxEntriesPerSegment: options.policy?.maxEntriesPerSegment ?? 100_000n,
      maxBytesPerSegment: options.policy?.maxBytesPerSegment ?? 64 * 1024 * 1024,
      maxRetainedSegments: options.policy?.maxRetainedSegments ?? null,
      maxReplayEntriesPerSegment: options.policy?.maxReplayEntriesPerSegment ?? 100_000,
    };

    if (policy.maxEntriesPerSegment < 2n) {
      throw new RangeError(
        "maxEntriesPerSegment must be >= 2 (room for genesis anchor + data).",
      );
    }
    if (policy.maxBytesPerSegment <= 0) {
      throw new RangeError("maxBytesPerSegment must be > 0.");
    }
    if (policy.maxRetainedSegments !== null && policy.maxRetainedSegments <= 0) {
      throw new RangeError("maxRetainedSegments must be null or >= 1.");
    }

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
    this.ensureOpen();
    const bytes = typeof payload === "string" ? Buffer.from(payload, "utf8") : payload;
    if (this.needsRotation(bytes.length)) {
      this.rotateInternal();
    }
    const entry = this.current.append(bytes, options);
    return { segmentId: this._currentSegmentId, entry };
  }

  rotateNow(): number {
    this.ensureOpen();
    this.rotateInternal();
    return this._currentSegmentId;
  }

  openSegment(segmentId: number): SecureLog {
    const segDir = getSegmentDirectory(this.rootDirectory, segmentId);
    if (!fs.existsSync(segDir)) {
      throw new Error(`Segment ${segmentId} does not exist in '${this.rootDirectory}'.`);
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
    this.current.flush();

    const segIds = discoverSegmentIds(this.rootDirectory);
    if (segIds.length === 0) return true;

    let prevSegId: number | null = null;
    let prevSnap: Snapshot | null = null;

    for (const segId of segIds) {
      const isActive = segId === this._currentSegmentId;
      const seg = isActive
        ? this.current
        : SecureLog.open(getSegmentDirectory(this.rootDirectory, segId), {
            hasher: this.hasher,
            timestampSource: this.timestampSource,
            frameFormat: this.frameFormat,
            maxReplayEntries: this.policy.maxReplayEntriesPerSegment,
            logger: this.logger,
          });

      try {
        if (!seg.verifyInternalConsistency()) return false;

        const count = seg.entryCount;
        for (let i = 0n; i < count; i++) {
          if (!seg.verifyEntry(i)) return false;
        }

        if (prevSegId !== null && prevSnap !== null && segId === prevSegId + 1) {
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

        prevSegId = segId;
        prevSnap = seg.currentSnapshot();
      } finally {
        if (!isActive) seg.close();
      }
    }

    return true;
  }

  flush(): void {
    this.ensureOpen();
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

    this.current.close();

    if (this.onSegmentSealed) {
      this.onSegmentSealed(sealedId, sealedSnap);
    }

    const nextId = sealedId + 1;
    const nextLog = SecureLog.open(getSegmentDirectory(this.rootDirectory, nextId), {
      hasher: this.hasher,
      timestampSource: this.timestampSource,
      frameFormat: this.frameFormat,
      maxReplayEntries: this.policy.maxReplayEntriesPerSegment,
      logger: this.logger,
    });

    const anchor = new SegmentGenesisAnchor(
      sealedId,
      sealedSnap.mmrSize,
      sealedSnap.leafCount,
      sealedSnap.root,
    );
    nextLog.append(anchor.toBytes());

    this.current = nextLog;
    this._currentSegmentId = nextId;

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
