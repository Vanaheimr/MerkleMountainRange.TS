import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const LOCK_FILENAME = ".vmmr.lock";

interface LockFilePayload {
  pid: number;
  createdAt: string;
  token?: string;
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  if (pid === process.pid) return true;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ESRCH") return false;
    // EPERM indicates the process exists under another user/privilege level.
    if (code === "EPERM") return true;
    return false;
  }
}

function readLockPayload(lockPath: string): { exists: boolean; payload: LockFilePayload | null } {
  try {
    const raw = fs.readFileSync(lockPath, "utf8");
    const parsed = JSON.parse(raw) as Partial<LockFilePayload>;
    if (typeof parsed.pid === "number" && Number.isInteger(parsed.pid)) {
      return {
        exists: true,
        payload: {
          pid: parsed.pid,
          createdAt: typeof parsed.createdAt === "string" ? parsed.createdAt : "",
          token: typeof parsed.token === "string" ? parsed.token : undefined,
        },
      };
    }
    return { exists: true, payload: null };
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return { exists: false, payload: null };
    }
    return { exists: true, payload: null };
  }
}

function tryCreateLockFile(lockPath: string, payload: LockFilePayload): boolean {
  let fd = -1;
  try {
    fd = fs.openSync(lockPath, "wx", 0o600);
    const content = JSON.stringify(payload) + "\n";
    fs.writeFileSync(fd, content, "utf8");
    fs.fsyncSync(fd);
    return true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "EEXIST") {
      return false;
    }
    throw err;
  } finally {
    if (fd >= 0) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close errors
      }
    }
  }
}

/**
 * Node-only advisory cross-process exclusive writer lock for a SecureLog directory.
 *
 * Uses atomic `O_CREAT | O_EXCL` (`"wx"`) creation of `.vmmr.lock` containing
 * `{ pid, createdAt, token }`, with stale-PID recovery when the recorded process
 * is no longer alive (`ESRCH`), and automatic cleanup on `release()` or process exit.
 */
export class DirectoryWriterLock {
  readonly lockPath: string;
  private readonly pid: number;
  private readonly token: string;
  private readonly onProcessExit: () => void;
  private released = false;

  static acquire(directory: string): DirectoryWriterLock {
    const lockPath = path.join(directory, LOCK_FILENAME);
    const pid = process.pid;
    const token = crypto.randomUUID();
    const payload: LockFilePayload = {
      pid,
      createdAt: new Date().toISOString(),
      token,
    };

    if (tryCreateLockFile(lockPath, payload)) {
      return new DirectoryWriterLock(lockPath, pid, token);
    }

    // Lock already exists — inspect owning PID for stale-lock recovery.
    const existing = readLockPayload(lockPath);
    if (!existing.exists) {
      // Other writer released concurrently; retry once.
      if (tryCreateLockFile(lockPath, payload)) {
        return new DirectoryWriterLock(lockPath, pid, token);
      }
      const afterRace = readLockPayload(lockPath);
      const holder = afterRace.payload ? String(afterRace.payload.pid) : "unknown";
      throw new Error(`SecureLog directory is already locked by another writer (pid ${holder})`);
    }

    if (existing.payload && !isPidAlive(existing.payload.pid)) {
      // Stale lockfile from a dead process — remove and retry once.
      try {
        fs.unlinkSync(lockPath);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
          throw err;
        }
      }
      if (tryCreateLockFile(lockPath, payload)) {
        return new DirectoryWriterLock(lockPath, pid, token);
      }
      const afterRetry = readLockPayload(lockPath);
      const holder = afterRetry.payload ? String(afterRetry.payload.pid) : "unknown";
      throw new Error(`SecureLog directory is already locked by another writer (pid ${holder})`);
    }

    const holder = existing.payload ? String(existing.payload.pid) : "unknown";
    throw new Error(`SecureLog directory is already locked by another writer (pid ${holder})`);
  }

  private constructor(lockPath: string, pid: number, token: string) {
    this.lockPath = lockPath;
    this.pid = pid;
    this.token = token;
    this.onProcessExit = () => {
      this.release();
    };
    process.on("exit", this.onProcessExit);
  }

  get isReleased(): boolean {
    return this.released;
  }

  release(): void {
    if (this.released) return;
    this.released = true;
    process.off("exit", this.onProcessExit);

    // Only unlink if we still own the lockfile.
    const current = readLockPayload(this.lockPath);
    if (!current.exists) return;
    if (
      current.payload &&
      current.payload.pid === this.pid &&
      current.payload.token === this.token
    ) {
      try {
        fs.unlinkSync(this.lockPath);
      } catch {
        // ignore ENOENT or cleanup errors during shutdown
      }
    }
  }
}
