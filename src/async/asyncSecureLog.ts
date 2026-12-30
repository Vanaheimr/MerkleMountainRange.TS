import type { AppendOptions, AppendResult } from "../core/proofs.js";
import type { Logger } from "../core/replayProtectionStore.js";
import { SecureLog, type SecureLogOpenOptions } from "../core/secureLog.js";

interface PendingAppend {
  seq: bigint;
  payload: Uint8Array;
  options?: AppendOptions;
  resolve: (result: AppendResult) => void;
  reject: (err: unknown) => void;
  settled: boolean;
}

interface FlushBarrier {
  threshold: bigint;
  resolve: () => void;
  reject: (err: unknown) => void;
}

export interface AsyncSecureLogOptions extends SecureLogOpenOptions {
  channelCapacity?: number;
  maxBatchSize?: number;
}

function abortError(signal?: AbortSignal): Error {
  if (signal?.reason instanceof Error) return signal.reason;
  if (typeof signal?.reason === "string") return new Error(signal.reason);
  return new Error("Operation aborted.");
}

/**
 * Asynchronous appender with bounded queue, batch flushing, backpressure,
 * and contiguous watermark-based flush barriers.
 */
export class AsyncSecureLog {
  private readonly log: SecureLog;
  private readonly ownsLog: boolean;
  private readonly channelCapacity: number;
  private readonly maxBatchSize: number;
  private readonly logger?: Logger;

  private readonly queue: PendingAppend[] = [];
  private readonly spaceWaiters: Array<() => void> = [];
  private scheduled = false;
  private closing = false;
  private closed = false;

  private nextSeq = 0n;
  private completedWatermark = 0n;
  private readonly completedAboveWatermark = new Set<bigint>();
  private readonly pendingFlushes: FlushBarrier[] = [];
  private drainPromise?: Promise<void>;

  static open(directory: string, options: AsyncSecureLogOptions = {}): AsyncSecureLog {
    const log = SecureLog.open(directory, options);
    return new AsyncSecureLog(log, {
      ownsLog: true,
      channelCapacity: options.channelCapacity,
      maxBatchSize: options.maxBatchSize,
      logger: options.logger,
    });
  }

  constructor(
    log: SecureLog,
    options: {
      ownsLog?: boolean;
      channelCapacity?: number;
      maxBatchSize?: number;
      logger?: Logger;
    } = {},
  ) {
    const channelCapacity = options.channelCapacity ?? 8192;
    const maxBatchSize = options.maxBatchSize ?? 256;
    if (!Number.isInteger(channelCapacity) || channelCapacity < 1) {
      throw new RangeError("channelCapacity must be >= 1");
    }
    if (!Number.isInteger(maxBatchSize) || maxBatchSize < 1) {
      throw new RangeError("maxBatchSize must be >= 1");
    }

    this.log = log;
    this.ownsLog = options.ownsLog ?? false;
    this.channelCapacity = channelCapacity;
    this.maxBatchSize = maxBatchSize;
    this.logger = options.logger;
  }

  get entryCount(): bigint {
    return this.log.entryCount;
  }

  get mmrSize(): bigint {
    return this.log.mmrSize;
  }

  async enqueue(
    payload: Uint8Array,
    options?: AppendOptions,
    signal?: AbortSignal,
  ): Promise<AppendResult> {
    if (this.closing || this.closed) {
      throw new Error("AsyncSecureLog is closed.");
    }
    if (signal?.aborted) {
      throw abortError(signal);
    }

    while (this.queue.length >= this.channelCapacity) {
      if (this.closing || this.closed) {
        throw new Error("AsyncSecureLog is closed.");
      }
      await new Promise<void>((resolve, reject) => {
        const onAbort = () => {
          const idx = this.spaceWaiters.indexOf(onSpace);
          if (idx >= 0) this.spaceWaiters.splice(idx, 1);
          reject(abortError(signal));
        };
        const onSpace = () => {
          signal?.removeEventListener("abort", onAbort);
          resolve();
        };
        signal?.addEventListener("abort", onAbort, { once: true });
        this.spaceWaiters.push(onSpace);
      });
    }

    if (this.closing || this.closed) {
      throw new Error("AsyncSecureLog is closed.");
    }
    if (signal?.aborted) {
      throw abortError(signal);
    }

    const seq = ++this.nextSeq;
    return new Promise<AppendResult>((resolve, reject) => {
      const pending: PendingAppend = {
        seq,
        payload,
        options,
        resolve,
        reject,
        settled: false,
      };
      if (signal) {
        signal.addEventListener(
          "abort",
          () => {
            if (!pending.settled) {
              pending.settled = true;
              pending.reject(abortError(signal));
            }
          },
          { once: true },
        );
      }
      this.queue.push(pending);
      this.scheduleWorker();
    });
  }

  async *enqueueRange(
    source: AsyncIterable<Uint8Array>,
    signal?: AbortSignal,
  ): AsyncIterableIterator<AppendResult> {
    if (this.closing || this.closed) {
      throw new Error("AsyncSecureLog is closed.");
    }
    const inflight: Array<{ promise: Promise<AppendResult>; done: boolean }> = [];
    for await (const payload of source) {
      if (signal?.aborted) {
        throw abortError(signal);
      }
      const entry = {
        promise: this.enqueue(payload, undefined, signal),
        done: false,
      };
      void entry.promise.finally(() => {
        entry.done = true;
      });
      inflight.push(entry);

      while (inflight.length > 0 && inflight[0].done) {
        yield await inflight.shift()!.promise;
      }
    }
    while (inflight.length > 0) {
      yield await inflight.shift()!.promise;
    }
  }

  /** Forces flushing of all previously enqueued entries via a watermark barrier. */
  flush(signal?: AbortSignal): Promise<void> {
    const threshold = this.nextSeq;
    if (this.completedWatermark >= threshold) {
      return Promise.resolve();
    }
    if (signal?.aborted) {
      return Promise.reject(abortError(signal));
    }

    return new Promise<void>((resolve, reject) => {
      const barrier: FlushBarrier = { threshold, resolve, reject };
      if (signal) {
        signal.addEventListener(
          "abort",
          () => {
            const idx = this.pendingFlushes.indexOf(barrier);
            if (idx >= 0) {
              this.pendingFlushes.splice(idx, 1);
              reject(abortError(signal));
            }
          },
          { once: true },
        );
      }
      this.pendingFlushes.push(barrier);
      this.scheduleWorker();
    });
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closing = true;

    // Wake any blocked producers so they observe closing state
    while (this.spaceWaiters.length > 0) {
      this.spaceWaiters.shift()!();
    }

    while (this.drainPromise) {
      const p = this.drainPromise;
      await p;
      if (!this.scheduled && this.queue.length === 0) break;
    }
    if (this.queue.length > 0) {
      this.processAllSync();
    }

    while (this.pendingFlushes.length > 0) {
      this.pendingFlushes.shift()!.reject(new Error("AsyncSecureLog closed."));
    }

    this.closed = true;
    if (this.ownsLog) {
      this.log.close();
    }
  }

  private scheduleWorker(): void {
    if (this.scheduled) return;
    this.scheduled = true;
    this.drainPromise = new Promise<void>((resolve) => {
      setImmediate(() => {
        try {
          this.processNextBatch();
        } finally {
          this.scheduled = false;
          if (this.queue.length > 0) {
            this.scheduleWorker();
          }
          resolve();
        }
      });
    });
  }

  private processAllSync(): void {
    while (this.queue.length > 0) {
      this.processNextBatch();
    }
  }

  private processNextBatch(): void {
    if (this.queue.length === 0) return;

    const batch = this.queue.splice(0, this.maxBatchSize);
    // Notify waiting producers that capacity opened up
    const toWake = Math.min(batch.length, this.spaceWaiters.length);
    for (let i = 0; i < toWake; i++) {
      this.spaceWaiters.shift()!();
    }

    const results: AppendResult[] = [];
    try {
      for (const item of batch) {
        results.push(this.log.appendNoFlush(item.payload, item.options));
      }
      this.log.flush();
    } catch (err) {
      this.logger?.error?.(
        `AsyncSecureLog: batch write/flush failed for ${batch.length} entries: ${(err as Error).message}`,
      );
      for (const item of batch) {
        if (!item.settled) {
          item.settled = true;
          item.reject(err);
        }
      }
      this.markBatchCompleted(batch);
      return;
    }

    for (let i = 0; i < batch.length; i++) {
      if (!batch[i].settled) {
        batch[i].settled = true;
        batch[i].resolve(results[i]);
      }
    }
    this.markBatchCompleted(batch);
  }

  private markBatchCompleted(batch: PendingAppend[]): void {
    for (const item of batch) {
      this.advanceWatermark(item.seq);
    }

    for (let i = this.pendingFlushes.length - 1; i >= 0; i--) {
      if (this.completedWatermark >= this.pendingFlushes[i].threshold) {
        const barrier = this.pendingFlushes.splice(i, 1)[0];
        barrier.resolve();
      }
    }
  }

  private advanceWatermark(seq: bigint): void {
    let wm = this.completedWatermark;
    if (seq === wm + 1n) {
      wm += 1n;
      while (this.completedAboveWatermark.delete(wm + 1n)) {
        wm += 1n;
      }
      this.completedWatermark = wm;
    } else if (seq > wm + 1n) {
      this.completedAboveWatermark.add(seq);
    }
  }
}
