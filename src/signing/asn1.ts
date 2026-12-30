import { InvalidDataError } from "../core/store.js";

export interface DerNode {
  readonly tag: number;
  readonly tagClass: number;
  readonly constructed: boolean;
  readonly tagNumber: number;
  readonly raw: Uint8Array;
  readonly content: Uint8Array;
  children(): DerNode[];
}

export const TAG_BOOLEAN = 0x01;
export const TAG_INTEGER = 0x02;
export const TAG_BIT_STRING = 0x03;
export const TAG_OCTET_STRING = 0x04;
export const TAG_NULL = 0x05;
export const TAG_OID = 0x06;
export const TAG_UTF8_STRING = 0x0c;
export const TAG_PRINTABLE_STRING = 0x13;
export const TAG_IA5_STRING = 0x16;
export const TAG_UTC_TIME = 0x17;
export const TAG_GENERALIZED_TIME = 0x18;
export const TAG_SEQUENCE = 0x30;
export const TAG_SET = 0x31;

const textDecoder = new TextDecoder("utf-8");
const textEncoder = new TextEncoder();

export function utf8Encode(s: string): Uint8Array {
  return textEncoder.encode(s);
}

export function utf8Decode(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}

export function asciiDecode(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += String.fromCharCode(bytes[i]);
  return out;
}

export function asciiEncode(s: string): Uint8Array {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 0xff;
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) {
    s += bytes[i].toString(16).padStart(2, "0");
  }
  return s;
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

const B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

export function base64Encode(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
    const trip = (b0 << 16) | (b1 << 8) | b2;
    out += B64_CHARS[(trip >> 18) & 63];
    out += B64_CHARS[(trip >> 12) & 63];
    out += i + 1 < bytes.length ? B64_CHARS[(trip >> 6) & 63] : "=";
    out += i + 2 < bytes.length ? B64_CHARS[trip & 63] : "=";
  }
  return out;
}

export function base64Decode(b64: string): Uint8Array {
  const clean = b64.replace(/\s+/g, "");
  let bin: string;
  try {
    bin = atob(clean);
  } catch (err) {
    throw new InvalidDataError(`Invalid base64 encoding: ${(err as Error).message}`);
  }
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function randomBytes(len: number): Uint8Array {
  const out = new Uint8Array(len);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export const MAX_ASN1_DEPTH = 64;

export function parseDerAt(
  bytes: Uint8Array,
  offset = 0,
  depth = 0,
): { node: DerNode; nextOffset: number } {
  if (depth > MAX_ASN1_DEPTH) {
    throw new InvalidDataError(`ASN.1 DER nesting depth exceeds maximum (${MAX_ASN1_DEPTH}).`);
  }
  if (offset < 0 || offset >= bytes.length) {
    throw new InvalidDataError("ASN.1 DER truncated at tag.");
  }

  const start = offset;
  const firstTag = bytes[offset++];
  const tagClass = (firstTag >> 6) & 0x03;
  const constructed = (firstTag & 0x20) !== 0;
  let tagNumber = firstTag & 0x1f;

  if (tagNumber === 0x1f) {
    tagNumber = 0;
    let count = 0;
    while (true) {
      if (offset >= bytes.length) {
        throw new InvalidDataError("ASN.1 DER truncated in high tag.");
      }
      const b = bytes[offset++];
      if (count === 0 && (b & 0x7f) === 0) {
        throw new InvalidDataError("ASN.1 DER non-minimal high tag number.");
      }
      tagNumber = (tagNumber << 7) | (b & 0x7f);
      if (++count > 4) throw new InvalidDataError("ASN.1 DER tag number too large.");
      if ((b & 0x80) === 0) break;
    }
  }

  if (offset >= bytes.length) {
    throw new InvalidDataError("ASN.1 DER truncated at length.");
  }

  const lenByte = bytes[offset++];
  let length = 0;
  if ((lenByte & 0x80) === 0) {
    length = lenByte;
  } else {
    const numOctets = lenByte & 0x7f;
    if (numOctets === 0) {
      throw new InvalidDataError("ASN.1 indefinite length not allowed in DER.");
    }
    if (numOctets > 4 || offset + numOctets > bytes.length) {
      throw new InvalidDataError("ASN.1 DER invalid or truncated length.");
    }
    for (let i = 0; i < numOctets; i++) {
      length = length * 256 + bytes[offset++];
    }
  }

  if (offset + length > bytes.length) {
    throw new InvalidDataError("ASN.1 DER content exceeds buffer length.");
  }

  const content = bytes.subarray(offset, offset + length);
  const nextOffset = offset + length;
  const raw = bytes.subarray(start, nextOffset);
  const nextDepth = depth + 1;

  const node: DerNode = {
    tag: firstTag,
    tagClass,
    constructed,
    tagNumber,
    raw,
    content,
    children() {
      return parseDerChildren(content, nextDepth);
    },
  };

  return { node, nextOffset };
}

export function parseDer(bytes: Uint8Array, depth = 0): DerNode {
  const { node, nextOffset } = parseDerAt(bytes, 0, depth);
  if (nextOffset !== bytes.length) {
    throw new InvalidDataError(
      `ASN.1 DER unexpected trailing bytes (${bytes.length - nextOffset} bytes).`,
    );
  }
  return node;
}

export function parseDerChildren(bytes: Uint8Array, depth = 0): DerNode[] {
  if (depth > MAX_ASN1_DEPTH) {
    throw new InvalidDataError(`ASN.1 DER nesting depth exceeds maximum (${MAX_ASN1_DEPTH}).`);
  }
  const nodes: DerNode[] = [];
  let offset = 0;
  while (offset < bytes.length) {
    const { node, nextOffset } = parseDerAt(bytes, offset, depth);
    nodes.push(node);
    offset = nextOffset;
  }
  return nodes;
}

// ---------------- Encoding ----------------

export function encodeDerLength(len: number): Uint8Array {
  if (len < 0) throw new RangeError("DER length cannot be negative.");
  if (len < 0x80) return new Uint8Array([len]);
  const bytes: number[] = [];
  let x = len;
  while (x > 0) {
    bytes.unshift(x & 0xff);
    x >>>= 8;
  }
  return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

export function derWrap(tag: number, content: Uint8Array): Uint8Array {
  const lenBytes = encodeDerLength(content.length);
  const out = new Uint8Array(1 + lenBytes.length + content.length);
  out[0] = tag;
  out.set(lenBytes, 1);
  out.set(content, 1 + lenBytes.length);
  return out;
}

export function concatBytes(parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

export function derSequence(elements: Uint8Array[]): Uint8Array {
  return derWrap(TAG_SEQUENCE, concatBytes(elements));
}

export function derSet(elements: Uint8Array[]): Uint8Array {
  const sorted = [...elements].sort(compareBytes);
  return derWrap(TAG_SET, concatBytes(sorted));
}

export function derContextTag(
  tagNumber: number,
  constructed: boolean,
  content: Uint8Array,
): Uint8Array {
  if (tagNumber < 0 || tagNumber > 30) {
    throw new RangeError(`Unsupported short context tag ${tagNumber}`);
  }
  const tag = 0x80 | (constructed ? 0x20 : 0x00) | tagNumber;
  return derWrap(tag, content);
}

export function derOctetString(data: Uint8Array): Uint8Array {
  return derWrap(TAG_OCTET_STRING, data);
}

export function derBitString(data: Uint8Array): Uint8Array {
  const content = new Uint8Array(1 + data.length);
  content[0] = 0x00;
  content.set(data, 1);
  return derWrap(TAG_BIT_STRING, content);
}

export function derNull(): Uint8Array {
  return new Uint8Array([TAG_NULL, 0x00]);
}

export function derBoolean(value: boolean): Uint8Array {
  return new Uint8Array([TAG_BOOLEAN, 0x01, value ? 0xff : 0x00]);
}

export function derInteger(value: bigint | number): Uint8Array {
  let v = typeof value === "bigint" ? value : BigInt(value);
  if (v === 0n) return new Uint8Array([TAG_INTEGER, 0x01, 0x00]);
  if (v < 0n) throw new RangeError("Negative DER integer encoding not supported.");
  const bytes: number[] = [];
  while (v > 0n) {
    bytes.unshift(Number(v & 0xffn));
    v >>= 8n;
  }
  if ((bytes[0] & 0x80) !== 0) {
    bytes.unshift(0x00);
  }
  return derWrap(TAG_INTEGER, new Uint8Array(bytes));
}

export function derIntegerFromUnsignedBytes(bytes: Uint8Array): Uint8Array {
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0) start++;
  const slice = bytes.subarray(start);
  if (slice.length === 0) return new Uint8Array([TAG_INTEGER, 0x01, 0x00]);
  if ((slice[0] & 0x80) !== 0) {
    const padded = new Uint8Array(slice.length + 1);
    padded[0] = 0x00;
    padded.set(slice, 1);
    return derWrap(TAG_INTEGER, padded);
  }
  return derWrap(TAG_INTEGER, slice);
}

function encodeOidSubidentifier(v: bigint, out: number[]): void {
  if (v === 0n) {
    out.push(0);
    return;
  }
  const enc: number[] = [];
  let cur = v;
  while (cur > 0n) {
    enc.unshift(Number(cur & 0x7fn));
    cur >>= 7n;
  }
  for (let j = 0; j < enc.length - 1; j++) {
    out.push(enc[j] | 0x80);
  }
  out.push(enc[enc.length - 1]);
}

export function derOid(oid: string): Uint8Array {
  const parts = oid.split(".").map((s) => {
    if (!/^\d+$/.test(s)) throw new InvalidDataError(`Invalid OID '${oid}'.`);
    return BigInt(s);
  });
  if (parts.length < 2) throw new InvalidDataError(`OID '${oid}' too short.`);
  if (parts[0] > 2n) throw new InvalidDataError(`Invalid first OID arc in '${oid}'.`);
  if (parts[0] < 2n && parts[1] >= 40n) {
    throw new InvalidDataError(`Invalid second OID arc in '${oid}' (must be < 40 for root 0 or 1).`);
  }
  const out: number[] = [];
  encodeOidSubidentifier(parts[0] * 40n + parts[1], out);
  for (let i = 2; i < parts.length; i++) {
    encodeOidSubidentifier(parts[i], out);
  }
  return derWrap(TAG_OID, new Uint8Array(out));
}

export function decodeOid(content: Uint8Array): string {
  if (content.length === 0) throw new InvalidDataError("Empty OID.");
  const subids: bigint[] = [];
  let v = 0n;
  let inArc = false;
  let arcBytes = 0;

  for (let i = 0; i < content.length; i++) {
    const b = content[i];
    if (!inArc && b === 0x80) {
      throw new InvalidDataError("Non-minimal OID subidentifier encoding.");
    }
    v = (v << 7n) | BigInt(b & 0x7f);
    inArc = true;
    arcBytes++;
    if (arcBytes > 16) {
      throw new InvalidDataError("OID subidentifier too large.");
    }
    if ((b & 0x80) === 0) {
      subids.push(v);
      v = 0n;
      inArc = false;
      arcBytes = 0;
    }
  }
  if (inArc || subids.length === 0) throw new InvalidDataError("Truncated OID.");

  const first = subids[0];
  let arc0: bigint;
  let arc1: bigint;
  if (first < 40n) {
    arc0 = 0n;
    arc1 = first;
  } else if (first < 80n) {
    arc0 = 1n;
    arc1 = first - 40n;
  } else {
    arc0 = 2n;
    arc1 = first - 80n;
  }

  const arcs: string[] = [arc0.toString(), arc1.toString()];
  for (let i = 1; i < subids.length; i++) {
    arcs.push(subids[i].toString());
  }
  return arcs.join(".");
}

export function decodeIntegerBigInt(content: Uint8Array): bigint {
  if (content.length === 0) throw new InvalidDataError("Empty INTEGER.");
  let v = (content[0] & 0x80) !== 0 ? -1n : 0n;
  for (const b of content) {
    v = (v << 8n) | BigInt(b);
  }
  return v;
}

export function decodeUnsignedBigInt(content: Uint8Array): bigint {
  let v = 0n;
  for (const b of content) {
    v = (v << 8n) | BigInt(b);
  }
  return v;
}

function buildValidatedUtcDate(
  year: number,
  month: number,
  day: number,
  hour: number,
  minute: number,
  second: number,
  ms: number,
  rawStr: string,
): Date {
  if (
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > 31 ||
    hour < 0 ||
    hour > 23 ||
    minute < 0 ||
    minute > 59 ||
    second < 0 ||
    second > 59
  ) {
    throw new InvalidDataError(`Invalid date/time components in '${rawStr}'.`);
  }
  const d = new Date(Date.UTC(year, month - 1, day, hour, minute, second, ms));
  if (
    Number.isNaN(d.getTime()) ||
    d.getUTCFullYear() !== year ||
    d.getUTCMonth() !== month - 1 ||
    d.getUTCDate() !== day ||
    d.getUTCHours() !== hour ||
    d.getUTCMinutes() !== minute ||
    d.getUTCSeconds() !== second
  ) {
    throw new InvalidDataError(`Invalid calendar date in '${rawStr}'.`);
  }
  return d;
}

export function decodeGeneralizedTime(content: Uint8Array): Date {
  const s = asciiDecode(content);
  const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d+))?Z$/.exec(s);
  if (!m) throw new InvalidDataError(`Invalid GeneralizedTime '${s}'.`);
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  let ms = 0;
  if (m[7]) {
    const frac = m[7].padEnd(3, "0").slice(0, 3);
    ms = Number(frac);
  }
  return buildValidatedUtcDate(year, month, day, hour, minute, second, ms, s);
}

export function decodeAsn1Time(node: DerNode): Date {
  if (node.tag === TAG_GENERALIZED_TIME) {
    return decodeGeneralizedTime(node.content);
  }
  if (node.tag === TAG_UTC_TIME) {
    const s = asciiDecode(node.content);
    const m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s);
    if (!m) throw new InvalidDataError(`Invalid UTCTime '${s}'.`);
    const yy = Number(m[1]);
    const year = yy >= 50 ? 1900 + yy : 2000 + yy;
    return buildValidatedUtcDate(
      year,
      Number(m[2]),
      Number(m[3]),
      Number(m[4]),
      Number(m[5]),
      Number(m[6]),
      0,
      s,
    );
  }
  throw new InvalidDataError(`Unexpected time tag 0x${node.tag.toString(16)}.`);
}

export function derAlgorithmIdentifier(oid: string, includeNull = false): Uint8Array {
  return derSequence(includeNull ? [derOid(oid), derNull()] : [derOid(oid)]);
}

export function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const minLen = Math.min(a.length, b.length);
  for (let i = 0; i < minLen; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

export function parsePemBlocks(pem: string): Array<{ type: string; der: Uint8Array }> {
  const regex = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;
  const blocks: Array<{ type: string; der: Uint8Array }> = [];
  let match: RegExpExecArray | null;
  while ((match = regex.exec(pem)) !== null) {
    const type = match[1].trim();
    blocks.push({ type, der: base64Decode(match[2]) });
  }
  return blocks;
}

export function encodePem(type: string, der: Uint8Array): string {
  const b64 = base64Encode(der);
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  return `-----BEGIN ${type}-----\n${lines.join("\n")}\n-----END ${type}-----\n`;
}
