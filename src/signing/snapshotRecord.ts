import { InvalidDataError } from "../core/store.js";

const MAGIC_V1 = Buffer.from("VHRSNAP1", "ascii");
const MAGIC_V2 = Buffer.from("VHRSNAP2", "ascii");

/**
 * Canonical, signable snapshot of an MMR state.
 *
 * Format versions:
 *   V1 (magic "VHRSNAP1") — without attributes
 *   V2 (magic "VHRSNAP2") — with attributes bag (signer audit trail)
 *
 * V2 is always used when writing; V1 remains accepted when reading.
 */
export class SnapshotRecord {
  static readonly HASH_ALG_SHA256 = 1;
  static readonly HASH_ALG_SHA384 = 2;
  static readonly HASH_ALG_SHA512 = 3;

  readonly mmrSize: bigint;
  readonly leafCount: bigint;
  readonly hashAlgorithmId: number;
  readonly root: Uint8Array;
  readonly createdAt: Date;
  readonly nonce: Uint8Array;
  readonly signerId: string;
  readonly attributes: Readonly<Record<string, string>> | null;

  constructor(params: {
    mmrSize: bigint;
    leafCount: bigint;
    hashAlgorithmId: number;
    root: Uint8Array;
    createdAt: Date;
    nonce: Uint8Array;
    signerId: string;
    attributes?: Readonly<Record<string, string>> | null;
  }) {
    this.mmrSize = params.mmrSize;
    this.leafCount = params.leafCount;
    this.hashAlgorithmId = params.hashAlgorithmId;
    this.root = Uint8Array.from(params.root);
    this.createdAt = new Date(params.createdAt.getTime());
    this.nonce = Uint8Array.from(params.nonce);
    this.signerId = params.signerId;
    this.attributes = params.attributes ? { ...params.attributes } : null;
  }

  toCanonicalBytes(): Uint8Array {
    const signerIdBytes = Buffer.from(this.signerId, "utf8");
    const attrBlock = encodeAttributes(this.attributes ?? {});

    const len =
      MAGIC_V2.length +
      8 +
      8 +
      4 +
      4 +
      this.root.length +
      8 +
      4 +
      this.nonce.length +
      4 +
      signerIdBytes.length +
      4 +
      attrBlock.length;

    const buf = Buffer.allocUnsafe(len);
    let pos = 0;

    MAGIC_V2.copy(buf, pos);
    pos += 8;

    buf.writeBigInt64BE(this.mmrSize, pos);
    pos += 8;
    buf.writeBigInt64BE(this.leafCount, pos);
    pos += 8;
    buf.writeInt32BE(this.hashAlgorithmId, pos);
    pos += 4;
    buf.writeInt32BE(this.root.length, pos);
    pos += 4;
    buf.set(this.root, pos);
    pos += this.root.length;

    buf.writeBigInt64BE(BigInt(this.createdAt.getTime()), pos);
    pos += 8;
    buf.writeInt32BE(this.nonce.length, pos);
    pos += 4;
    buf.set(this.nonce, pos);
    pos += this.nonce.length;

    buf.writeInt32BE(signerIdBytes.length, pos);
    pos += 4;
    signerIdBytes.copy(buf, pos);
    pos += signerIdBytes.length;

    buf.writeInt32BE(attrBlock.length, pos);
    pos += 4;
    attrBlock.copy(buf, pos);

    return new Uint8Array(buf);
  }

  static parseCanonical(bytes: Uint8Array): SnapshotRecord {
    if (bytes.length < 8) {
      throw new InvalidDataError("Snapshot too short.");
    }
    const buf = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const magic = buf.subarray(0, 8);
    if (magic.equals(MAGIC_V2)) return parseV2(buf.subarray(8));
    if (magic.equals(MAGIC_V1)) return parseV1(buf.subarray(8));
    throw new InvalidDataError("Bad snapshot magic.");
  }
}

function parseV2(s: Buffer): SnapshotRecord {
  const { common, rest } = parseCommonPrefix(s);
  if (rest.length < 4) throw new InvalidDataError("V2 missing attrs len.");
  const attrLen = rest.readInt32BE(0);
  const afterLen = rest.subarray(4);
  if (attrLen < 0 || attrLen > afterLen.length) {
    throw new InvalidDataError("Bad attribute length.");
  }
  if (attrLen !== afterLen.length) {
    throw new InvalidDataError("Unexpected trailing bytes after V2 attributes.");
  }
  const attrs = decodeAttributes(afterLen.subarray(0, attrLen));
  return new SnapshotRecord({
    mmrSize: common.mmrSize,
    leafCount: common.leafCount,
    hashAlgorithmId: common.hashAlgorithmId,
    root: common.root,
    createdAt: common.createdAt,
    nonce: common.nonce,
    signerId: common.signerId,
    attributes: attrs,
  });
}

function parseV1(s: Buffer): SnapshotRecord {
  const { common, rest } = parseCommonPrefix(s);
  if (rest.length !== 0) {
    throw new InvalidDataError("Unexpected trailing bytes in V1 snapshot.");
  }
  return common;
}

function parseCommonPrefix(s: Buffer): { common: SnapshotRecord; rest: Buffer } {
  if (s.length < 24) {
    throw new InvalidDataError("Snapshot truncated before root header.");
  }

  let pos = 0;
  const mmrSize = s.readBigInt64BE(pos);
  pos += 8;
  const leafCount = s.readBigInt64BE(pos);
  pos += 8;
  const hashAlgorithmId = s.readInt32BE(pos);
  pos += 4;
  const rootLen = s.readInt32BE(pos);
  pos += 4;

  if (rootLen < 0 || rootLen > 256 || rootLen > s.length - pos) {
    throw new InvalidDataError("Bad root length.");
  }
  const root = Uint8Array.from(s.subarray(pos, pos + rootLen));
  pos += rootLen;

  if (s.length - pos < 12) {
    throw new InvalidDataError("Snapshot truncated before timestamp/nonce header.");
  }
  const createdMs = s.readBigInt64BE(pos);
  pos += 8;
  const nonceLen = s.readInt32BE(pos);
  pos += 4;

  if (nonceLen < 0 || nonceLen > 256 || nonceLen > s.length - pos) {
    throw new InvalidDataError("Bad nonce length.");
  }
  const nonce = Uint8Array.from(s.subarray(pos, pos + nonceLen));
  pos += nonceLen;

  if (s.length - pos < 4) {
    throw new InvalidDataError("Snapshot truncated before signerId length.");
  }
  const signerIdLen = s.readInt32BE(pos);
  pos += 4;
  if (signerIdLen < 0 || signerIdLen > 1024 || signerIdLen > s.length - pos) {
    throw new InvalidDataError("Bad signerId length.");
  }
  const signerId = s.subarray(pos, pos + signerIdLen).toString("utf8");
  pos += signerIdLen;

  const createdMsNum = Number(createdMs);
  const createdAt = new Date(createdMsNum);
  if (Number.isNaN(createdAt.getTime())) {
    throw new InvalidDataError(`Invalid CreatedAt timestamp ${createdMs}.`);
  }

  return {
    common: new SnapshotRecord({
      mmrSize,
      leafCount,
      hashAlgorithmId,
      root,
      createdAt,
      nonce,
      signerId,
    }),
    rest: s.subarray(pos),
  };
}

/** Ordinal UTF-16 code unit comparison matching C# StringComparer.Ordinal. */
export function compareOrdinal(a: string, b: string): number {
  const minLen = Math.min(a.length, b.length);
  for (let i = 0; i < minLen; i++) {
    const diff = a.charCodeAt(i) - b.charCodeAt(i);
    if (diff !== 0) return diff;
  }
  return a.length - b.length;
}

function encodeAttributes(attrs: Readonly<Record<string, string>>): Buffer {
  const keys = Object.keys(attrs);
  if (keys.length === 0) return Buffer.alloc(0);
  if (keys.length > 0xffff) throw new Error("too many attributes");

  keys.sort(compareOrdinal);
  const encoded: Array<{ k: Buffer; v: Buffer }> = [];
  let total = 2;
  for (const k of keys) {
    const kb = Buffer.from(k, "utf8");
    const vb = Buffer.from(attrs[k], "utf8");
    if (kb.length > 0xffff) throw new Error("attribute key too long");
    total += 2 + kb.length + 4 + vb.length;
    encoded.push({ k: kb, v: vb });
  }

  const buf = Buffer.allocUnsafe(total);
  buf.writeUInt16BE(encoded.length, 0);
  let pos = 2;
  for (const { k, v } of encoded) {
    buf.writeUInt16BE(k.length, pos);
    pos += 2;
    k.copy(buf, pos);
    pos += k.length;
    buf.writeInt32BE(v.length, pos);
    pos += 4;
    v.copy(buf, pos);
    pos += v.length;
  }
  return buf;
}

function decodeAttributes(raw: Buffer): Record<string, string> {
  if (raw.length === 0) return {};
  if (raw.length < 2) throw new InvalidDataError("attrs truncated");

  const count = raw.readUInt16BE(0);
  let pos = 2;
  const dict: Record<string, string> = {};

  for (let i = 0; i < count; i++) {
    if (raw.length - pos < 2) throw new InvalidDataError("attrs truncated");
    const kLen = raw.readUInt16BE(pos);
    pos += 2;
    if (raw.length - pos < kLen) throw new InvalidDataError("attrs truncated");
    const k = raw.subarray(pos, pos + kLen).toString("utf8");
    pos += kLen;

    if (raw.length - pos < 4) throw new InvalidDataError("attrs truncated");
    const vLen = raw.readInt32BE(pos);
    pos += 4;
    if (vLen < 0 || raw.length - pos < vLen) throw new InvalidDataError("attrs truncated");
    const v = raw.subarray(pos, pos + vLen).toString("utf8");
    pos += vLen;

    dict[k] = v;
  }

  if (pos !== raw.length) {
    throw new InvalidDataError("Unexpected trailing bytes in attributes.");
  }
  return dict;
}
