import fs from "node:fs";
import { InvalidDataError } from "../core/store.js";
import { SnapshotRecord } from "./snapshotRecord.js";

const SIGNED_MAGIC = Buffer.from("VHRSGN01", "ascii");

/**
 * Snapshot with local signature and optional RFC 3161 timestamp token.
 * Wire format: Big-Endian, length-prefixed, magic "VHRSGN01".
 */
export class SignedSnapshot {
  readonly record: SnapshotRecord;
  readonly rfc3161Token: Uint8Array | null;
  readonly localSignatureAlgorithmOid: string;
  readonly localSignature: Uint8Array;
  readonly signerCertificateDer: Uint8Array | null;

  constructor(params: {
    record: SnapshotRecord;
    rfc3161Token?: Uint8Array | null;
    localSignatureAlgorithmOid: string;
    localSignature: Uint8Array;
    signerCertificateDer?: Uint8Array | null;
  }) {
    this.record = params.record;
    this.rfc3161Token = params.rfc3161Token ? Uint8Array.from(params.rfc3161Token) : null;
    this.localSignatureAlgorithmOid = params.localSignatureAlgorithmOid;
    this.localSignature = Uint8Array.from(params.localSignature);
    this.signerCertificateDer = params.signerCertificateDer
      ? Uint8Array.from(params.signerCertificateDer)
      : null;
  }

  serialize(): Uint8Array {
    const record = this.record.toCanonicalBytes();
    const algBytes = Buffer.from(this.localSignatureAlgorithmOid, "ascii");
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

    const buf = Buffer.allocUnsafe(len);
    let pos = 0;
    SIGNED_MAGIC.copy(buf, pos);
    pos += SIGNED_MAGIC.length;

    pos = writeLp(buf, pos, record);
    pos = writeLp(buf, pos, tsa);
    pos = writeLp(buf, pos, algBytes);
    pos = writeLp(buf, pos, this.localSignature);
    writeLp(buf, pos, cert);

    return new Uint8Array(buf);
  }

  static parse(bytes: Uint8Array): SignedSnapshot {
    const buf = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (buf.length < SIGNED_MAGIC.length || !buf.subarray(0, SIGNED_MAGIC.length).equals(SIGNED_MAGIC)) {
      throw new InvalidDataError("Bad signed-snapshot magic.");
    }

    let pos = SIGNED_MAGIC.length;
    const r1 = readLp(buf, pos);
    pos = r1.nextPos;
    const r2 = readLp(buf, pos);
    pos = r2.nextPos;
    const r3 = readLp(buf, pos);
    pos = r3.nextPos;
    const r4 = readLp(buf, pos);
    pos = r4.nextPos;
    const r5 = readLp(buf, pos);
    pos = r5.nextPos;

    if (pos !== buf.length) {
      throw new InvalidDataError("Unexpected trailing bytes in signed snapshot.");
    }

    return new SignedSnapshot({
      record: SnapshotRecord.parseCanonical(r1.data),
      rfc3161Token: r2.data.length === 0 ? null : r2.data,
      localSignatureAlgorithmOid: Buffer.from(r3.data).toString("ascii"),
      localSignature: r4.data,
      signerCertificateDer: r5.data.length === 0 ? null : r5.data,
    });
  }

  static readFromFile(filePath: string): SignedSnapshot {
    return SignedSnapshot.parse(new Uint8Array(fs.readFileSync(filePath)));
  }

  writeToFile(filePath: string): void {
    fs.writeFileSync(filePath, this.serialize());
  }
}

function writeLp(buf: Buffer, pos: number, data: Uint8Array): number {
  buf.writeInt32BE(data.length, pos);
  buf.set(data, pos + 4);
  return pos + 4 + data.length;
}

function readLp(buf: Buffer, pos: number): { data: Uint8Array; nextPos: number } {
  if (buf.length - pos < 4) throw new InvalidDataError("Truncated.");
  const len = buf.readInt32BE(pos);
  if (len < 0 || len > buf.length - pos - 4) {
    throw new InvalidDataError(`Bad length ${len}.`);
  }
  const data = Uint8Array.from(buf.subarray(pos + 4, pos + 4 + len));
  return { data, nextPos: pos + 4 + len };
}
