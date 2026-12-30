import { InvalidDataError } from "../core/store.js";
import { asciiEncode, bytesEqual, utf8Decode, utf8Encode } from "./asn1.js";

const MAGIC_V1 = asciiEncode("VHRSNAP1");
const MAGIC_V2 = asciiEncode("VHRSNAP2");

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
    const signerIdBytes = utf8Encode(this.signerId);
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

    const out = new Uint8Array(len);
    const dv = new DataView(out.buffer, out.byteOffset, out.byteLength);
    let pos = 0;

    out.set(MAGIC_V2, pos);
    pos += 8;

    dv.setBigInt64(pos, this.mmrSize, false);
    pos += 8;
    dv.setBigInt64(pos, this.leafCount, false);
    pos += 8;
    dv.setInt32(pos, this.hashAlgorithmId, false);
    pos += 4;
    dv.setInt32(pos, this.root.length, false);
    pos += 4;
    out.set(this.root, pos);
    pos += this.root.length;

    dv.setBigInt64(pos, BigInt(this.createdAt.getTime()), false);
    pos += 8;
    dv.setInt32(pos, this.nonce.length, false);
    pos += 4;
    out.set(this.nonce, pos);
    pos += this.nonce.length;

    dv.setInt32(pos, signerIdBytes.length, false);
    pos += 4;
    out.set(signerIdBytes, pos);
    pos += signerIdBytes.length;

    dv.setInt32(pos, attrBlock.length, false);
    pos += 4;
    out.set(attrBlock, pos);

    return out;
  }

  static parseCanonical(bytes: Uint8Array): SnapshotRecord {
    if (bytes.length < 8) {
      throw new InvalidDataError("Snapshot too short.");
    }
    const magic = bytes.subarray(0, 8);
    if (bytesEqual(magic, MAGIC_V2)) return parseV2(bytes.subarray(8));
    if (bytesEqual(magic, MAGIC_V1)) return parseV1(bytes.subarray(8));
    throw new InvalidDataError("Bad snapshot magic.");
  }
}

function parseV2(s: Uint8Array): SnapshotRecord {
  const { common, rest } = parseCommonPrefix(s);
  if (rest.length < 4) throw new InvalidDataError("V2 missing attrs len.");
  const dv = new DataView(rest.buffer, rest.byteOffset, rest.byteLength);
  const attrLen = dv.getInt32(0, false);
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

function parseV1(s: Uint8Array): SnapshotRecord {
  const { common, rest } = parseCommonPrefix(s);
  if (rest.length !== 0) {
    throw new InvalidDataError("Unexpected trailing bytes in V1 snapshot.");
  }
  return common;
}

function parseCommonPrefix(s: Uint8Array): { common: SnapshotRecord; rest: Uint8Array } {
  if (s.length < 24) {
    throw new InvalidDataError("Snapshot truncated before root header.");
  }

  const dv = new DataView(s.buffer, s.byteOffset, s.byteLength);
  let pos = 0;
  const mmrSize = dv.getBigInt64(pos, false);
  pos += 8;
  const leafCount = dv.getBigInt64(pos, false);
  pos += 8;
  const hashAlgorithmId = dv.getInt32(pos, false);
  pos += 4;
  const rootLen = dv.getInt32(pos, false);
  pos += 4;

  if (rootLen < 0 || rootLen > 256 || rootLen > s.length - pos) {
    throw new InvalidDataError("Bad root length.");
  }
  const root = Uint8Array.from(s.subarray(pos, pos + rootLen));
  pos += rootLen;

  if (s.length - pos < 12) {
    throw new InvalidDataError("Snapshot truncated before timestamp/nonce header.");
  }
  const createdMs = dv.getBigInt64(pos, false);
  pos += 8;
  const nonceLen = dv.getInt32(pos, false);
  pos += 4;

  if (nonceLen < 0 || nonceLen > 256 || nonceLen > s.length - pos) {
    throw new InvalidDataError("Bad nonce length.");
  }
  const nonce = Uint8Array.from(s.subarray(pos, pos + nonceLen));
  pos += nonceLen;

  if (s.length - pos < 4) {
    throw new InvalidDataError("Snapshot truncated before signerId length.");
  }
  const signerIdLen = dv.getInt32(pos, false);
  pos += 4;
  if (signerIdLen < 0 || signerIdLen > 1024 || signerIdLen > s.length - pos) {
    throw new InvalidDataError("Bad signerId length.");
  }
  const signerId = utf8Decode(s.subarray(pos, pos + signerIdLen));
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

function encodeAttributes(attrs: Readonly<Record<string, string>>): Uint8Array {
  const keys = Object.keys(attrs);
  if (keys.length === 0) return new Uint8Array(0);
  if (keys.length > 0xffff) throw new Error("too many attributes");

  keys.sort(compareOrdinal);
  const encoded: Array<{ k: Uint8Array; v: Uint8Array }> = [];
  let total = 2;
  for (const k of keys) {
    const kb = utf8Encode(k);
    const vb = utf8Encode(attrs[k]);
    if (kb.length > 0xffff) throw new Error("attribute key too long");
    total += 2 + kb.length + 4 + vb.length;
    encoded.push({ k: kb, v: vb });
  }

  const out = new Uint8Array(total);
  const dv = new DataView(out.buffer, out.byteOffset, out.byteLength);
  dv.setUint16(0, encoded.length, false);
  let pos = 2;
  for (const { k, v } of encoded) {
    dv.setUint16(pos, k.length, false);
    pos += 2;
    out.set(k, pos);
    pos += k.length;
    dv.setInt32(pos, v.length, false);
    pos += 4;
    out.set(v, pos);
    pos += v.length;
  }
  return out;
}

function decodeAttributes(raw: Uint8Array): Record<string, string> {
  if (raw.length === 0) return {};
  if (raw.length < 2) throw new InvalidDataError("attrs truncated");

  const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const count = dv.getUint16(0, false);
  let pos = 2;
  const dict: Record<string, string> = {};

  for (let i = 0; i < count; i++) {
    if (raw.length - pos < 2) throw new InvalidDataError("attrs truncated");
    const kLen = dv.getUint16(pos, false);
    pos += 2;
    if (raw.length - pos < kLen) throw new InvalidDataError("attrs truncated");
    const k = utf8Decode(raw.subarray(pos, pos + kLen));
    pos += kLen;

    if (raw.length - pos < 4) throw new InvalidDataError("attrs truncated");
    const vLen = dv.getInt32(pos, false);
    pos += 4;
    if (vLen < 0 || raw.length - pos < vLen) throw new InvalidDataError("attrs truncated");
    const v = utf8Decode(raw.subarray(pos, pos + vLen));
    pos += vLen;

    dict[k] = v;
  }

  if (pos !== raw.length) {
    throw new InvalidDataError("Unexpected trailing bytes in attributes.");
  }
  return dict;
}
