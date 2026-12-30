/**
 * Abstract frame format for SecureLog entries. A format defines the header
 * structure (timestamp, payload length, optional fields) and encoding/decoding rules.
 *
 * New format-aware log.dat files begin with a 16-byte preamble:
 *   [Magic "VHRLOG01" 8B][formatId 1B][reserved 7B zeros]
 * Legacy files without a preamble remain readable and are implicitly treated as
 * DefaultFrameFormat with firstFrameOffset = 0.
 */
export abstract class FrameFormat {
  private static readonly registry = new Map<number, FrameFormat>();

  /** 1-byte format ID written into the log.dat preamble (0..255). */
  abstract readonly formatId: number;

  /** Human-readable format name. */
  abstract readonly name: string;

  /** Header size in bytes (total frame size = headerSize + payload length). */
  abstract readonly headerSize: number;

  /** Writes the header into `dest` (`dest.length >= headerSize`). */
  abstract encodeHeader(dest: Uint8Array, timestamp: bigint, payloadLength: number): void;

  /** Reads the header from `src`. */
  abstract decodeHeader(src: Uint8Array): { timestamp: bigint; payloadLength: number };

  static get default(): FrameFormat {
    return DefaultFrameFormat.instance;
  }

  /**
   * Registers a custom FrameFormat under its `formatId`.
   * ID 0 (DefaultFrameFormat) is reserved and cannot be overwritten.
   */
  static register(format: FrameFormat): void {
    if (!Number.isInteger(format.formatId) || format.formatId < 0 || format.formatId > 255) {
      throw new RangeError(`formatId must be a byte 0..255, got ${format.formatId}`);
    }
    if (format.formatId === DefaultFrameFormat.ID && format !== DefaultFrameFormat.instance) {
      throw new Error("Frame format id 0 is reserved for DefaultFrameFormat.");
    }
    if (!Number.isInteger(format.headerSize) || format.headerSize <= 0) {
      throw new RangeError("headerSize must be positive.");
    }
    FrameFormat.registry.set(format.formatId, format);
  }

  static tryGetById(id: number): FrameFormat | undefined {
    return FrameFormat.registry.get(id);
  }

  static byId(id: number): FrameFormat {
    const fmt = FrameFormat.registry.get(id);
    if (!fmt) {
      throw new Error(`Unknown frame format id ${id}`);
    }
    return fmt;
  }

  static registeredFormats(): FrameFormat[] {
    return Array.from(FrameFormat.registry.values());
  }
}

/** Default format: 12-byte header [ts:8 BE][len:4 BE]. */
export class DefaultFrameFormat extends FrameFormat {
  static readonly ID = 0;
  static readonly instance = new DefaultFrameFormat();

  readonly formatId = DefaultFrameFormat.ID;
  readonly name = "default";
  readonly headerSize = 12;

  private constructor() {
    super();
  }

  encodeHeader(dest: Uint8Array, timestamp: bigint, payloadLength: number): void {
    if (dest.length < 12) throw new Error("dest too small");
    const dv = new DataView(dest.buffer, dest.byteOffset, dest.byteLength);
    dv.setBigInt64(0, timestamp, false);
    dv.setInt32(8, payloadLength, false);
  }

  decodeHeader(src: Uint8Array): { timestamp: bigint; payloadLength: number } {
    if (src.length < 12) throw new Error("src too small");
    const dv = new DataView(src.buffer, src.byteOffset, src.byteLength);
    const timestamp = dv.getBigInt64(0, false);
    const payloadLength = dv.getInt32(8, false);
    return { timestamp, payloadLength };
  }
}

// Register default format on module load
FrameFormat.register(DefaultFrameFormat.instance);
