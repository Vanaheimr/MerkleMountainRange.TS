import { InvalidDataError } from "../core/store.js";
import { asciiDecode, asciiEncode, bytesEqual } from "./asn1.js";
import { SnapshotRecord } from "./snapshotRecord.js";

const SIGNED_MAGIC = asciiEncode("VHRSGN01");

/**
 * Snapshot with local signature and optional RFC 3161 timestamp token.
 * Wire format: Big-Endian, length-prefixed, magic "VHRSGN01".
 */
export class SignedSnapshot {
  readonly record: SnapshotRecord;
  readonly rawRecordBytes: Uint8Array | null;
  readonly rfc3161Token: Uint8Array | null;
  readonly localSignatureAlgorithmOid: string;
  readonly localSignature: Uint8Array;
  readonly signerCertificateDer: Uint8Array | null;

  constructor(params: {
    record: SnapshotRecord;
    rawRecordBytes?: Uint8Array | null;
    rfc3161Token?: Uint8Array | null;
    localSignatureAlgorithmOid: string;
    localSignature: Uint8Array;
    signerCertificateDer?: Uint8Array | null;
  }) {
    this.record = params.record;
    this.rawRecordBytes = params.rawRecordBytes ? Uint8Array.from(params.rawRecordBytes) : null;
    this.rfc3161Token = params.rfc3161Token ? Uint8Array.from(params.rfc3161Token) : null;
    this.localSignatureAlgorithmOid = params.localSignatureAlgorithmOid;
    this.localSignature = Uint8Array.from(params.localSignature);
    this.signerCertificateDer = params.signerCertificateDer
      ? Uint8Array.from(params.signerCertificateDer)
      : null;
  }

  /**
   * Returns the exact canonical record bytes to verify/sign against,
   * preserving original `VHRSNAP1` bytes when parsed from a V1 signed snapshot.
   */
  getRecordBytes(): Uint8Array {
    return this.rawRecordBytes
      ? Uint8Array.from(this.rawRecordBytes)
      : this.record.toCanonicalBytes();
  }

  serialize(): Uint8Array {
    const record = this.rawRecordBytes ?? this.record.toCanonicalBytes();
    const algBytes = asciiEncode(this.localSignatureAlgorithmOid);
    const tsa = this.rfc3161Token ?? new Uint8Array(0);
    const cert = this.signerCertificateDer ?? new Uint8Array(0);

    const len =
      SIGNED_MAGIC.length +
      4 +
      record.length +
      4 +
      tsa.length +
      4 +
      algBytes.length +
      4 +
      this.localSignature.length +
      4 +
      cert.length;

    const out = new Uint8Array(len);
    const dv = new DataView(out.buffer, out.byteOffset, out.byteLength);
    let pos = 0;
    out.set(SIGNED_MAGIC, pos);
    pos += SIGNED_MAGIC.length;

    pos = writeLp(out, dv, pos, record);
    pos = writeLp(out, dv, pos, tsa);
    pos = writeLp(out, dv, pos, algBytes);
    pos = writeLp(out, dv, pos, this.localSignature);
    writeLp(out, dv, pos, cert);

    return out;
  }

  static parse(bytes: Uint8Array): SignedSnapshot {
    if (
      bytes.length < SIGNED_MAGIC.length ||
      !bytesEqual(bytes.subarray(0, SIGNED_MAGIC.length), SIGNED_MAGIC)
    ) {
      throw new InvalidDataError("Bad signed-snapshot magic.");
    }

    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    let pos = SIGNED_MAGIC.length;
    const r1 = readLp(bytes, dv, pos);
    pos = r1.nextPos;
    const r2 = readLp(bytes, dv, pos);
    pos = r2.nextPos;
    const r3 = readLp(bytes, dv, pos);
    pos = r3.nextPos;
    const r4 = readLp(bytes, dv, pos);
    pos = r4.nextPos;
    const r5 = readLp(bytes, dv, pos);
    pos = r5.nextPos;

    if (pos !== bytes.length) {
      throw new InvalidDataError("Unexpected trailing bytes in signed snapshot.");
    }

    return new SignedSnapshot({
      record: SnapshotRecord.parseCanonical(r1.data),
      rawRecordBytes: r1.data,
      rfc3161Token: r2.data.length === 0 ? null : r2.data,
      localSignatureAlgorithmOid: asciiDecode(r3.data),
      localSignature: r4.data,
      signerCertificateDer: r5.data.length === 0 ? null : r5.data,
    });
  }
}

function writeLp(out: Uint8Array, dv: DataView, pos: number, data: Uint8Array): number {
  dv.setInt32(pos, data.length, false);
  out.set(data, pos + 4);
  return pos + 4 + data.length;
}

function readLp(bytes: Uint8Array, dv: DataView, pos: number): { data: Uint8Array; nextPos: number } {
  if (bytes.length - pos < 4) throw new InvalidDataError("Truncated.");
  const len = dv.getInt32(pos, false);
  if (len < 0 || len > bytes.length - pos - 4) {
    throw new InvalidDataError(`Bad length ${len}.`);
  }
  const data = Uint8Array.from(bytes.subarray(pos + 4, pos + 4 + len));
  return { data, nextPos: pos + 4 + len };
}
