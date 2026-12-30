import { describe, expect, it } from "vitest";
import {
  InvalidDataError,
  SignatureAlgorithmInfo,
  SignedSnapshot,
  SnapshotRecord,
} from "../src/index.js";

function makeRecord(attrs?: Record<string, string> | null): SnapshotRecord {
  return new SnapshotRecord({
    mmrSize: 42n,
    leafCount: 7n,
    hashAlgorithmId: SnapshotRecord.HASH_ALG_SHA256,
    root: new Uint8Array(32).fill(0xab),
    createdAt: new Date(3600 * 1000),
    nonce: new Uint8Array([1, 2, 3]),
    signerId: "test-signer",
    attributes: attrs ?? null,
  });
}

function buildV1Bytes(): Uint8Array {
  const signer = Buffer.from("v1-signer", "utf8");
  const root = new Uint8Array(32);
  const nonce = new Uint8Array([9, 9]);
  const total = 8 + 8 + 8 + 4 + 4 + root.length + 8 + 4 + nonce.length + 4 + signer.length;
  const buf = Buffer.alloc(total);
  let pos = 0;
  buf.write("VHRSNAP1", pos, "ascii");
  pos += 8;
  buf.writeBigInt64BE(42n, pos);
  pos += 8;
  buf.writeBigInt64BE(7n, pos);
  pos += 8;
  buf.writeInt32BE(1, pos);
  pos += 4;
  buf.writeInt32BE(root.length, pos);
  pos += 4;
  buf.set(root, pos);
  pos += root.length;
  buf.writeBigInt64BE(0n, pos);
  pos += 8;
  buf.writeInt32BE(nonce.length, pos);
  pos += 4;
  buf.set(nonce, pos);
  pos += nonce.length;
  buf.writeInt32BE(signer.length, pos);
  pos += 4;
  signer.copy(buf, pos);
  return new Uint8Array(buf);
}

describe("SnapshotRecord & SignedSnapshot", () => {
  it("round-trips V2 snapshot without attributes", () => {
    const rec = makeRecord();
    const rt = SnapshotRecord.parseCanonical(rec.toCanonicalBytes());
    expect(rt.mmrSize).toBe(42n);
    expect(rt.leafCount).toBe(7n);
    expect(rt.hashAlgorithmId).toBe(SnapshotRecord.HASH_ALG_SHA256);
    expect(rt.root).toEqual(rec.root);
    expect(rt.createdAt.getTime()).toBe(3600 * 1000);
    expect(rt.nonce).toEqual(new Uint8Array([1, 2, 3]));
    expect(rt.signerId).toBe("test-signer");
    expect(rt.attributes).toEqual({});
  });

  it("round-trips V2 snapshot with attributes", () => {
    const rec = makeRecord({ operator: "alice", host: "cp42", empty: "" });
    const rt = SnapshotRecord.parseCanonical(rec.toCanonicalBytes());
    expect(rt.attributes).toEqual({ empty: "", host: "cp42", operator: "alice" });
  });

  it("serializes attributes in canonical UTF-16 ordinal order regardless of insertion order", () => {
    const b1 = makeRecord({ z: "last", a: "first", B: "upper", empty: "" }).toCanonicalBytes();
    const b2 = makeRecord({ empty: "", B: "upper", a: "first", z: "last" }).toCanonicalBytes();
    expect(b1).toEqual(b2);
  });

  it("parses legacy V1 snapshot", () => {
    const rt = SnapshotRecord.parseCanonical(buildV1Bytes());
    expect(rt.mmrSize).toBe(42n);
    expect(rt.leafCount).toBe(7n);
    expect(rt.signerId).toBe("v1-signer");
    expect(rt.attributes).toBeNull();
  });

  it("throws InvalidDataError for every truncated prefix of a V2 snapshot", () => {
    const full = makeRecord({ k: "v" }).toCanonicalBytes();
    for (let len = 0; len < full.length; len++) {
      expect(() => SnapshotRecord.parseCanonical(full.subarray(0, len))).toThrow(InvalidDataError);
    }
  });

  it("rejects trailing bytes on both V2 and V1 snapshots", () => {
    const full = makeRecord({ k: "v" }).toCanonicalBytes();
    const v2Trail = new Uint8Array(full.length + 1);
    v2Trail.set(full);
    expect(() => SnapshotRecord.parseCanonical(v2Trail)).toThrow(InvalidDataError);

    const v1 = buildV1Bytes();
    const v1Trail = new Uint8Array(v1.length + 1);
    v1Trail.set(v1);
    expect(() => SnapshotRecord.parseCanonical(v1Trail)).toThrow(InvalidDataError);
  });

  it("rejects overflow length and trailing bytes on SignedSnapshot", () => {
    const overflow = Buffer.alloc(12);
    overflow.write("VHRSGN01", 0, "ascii");
    overflow.writeInt32BE(0x7fffffff, 8);
    expect(() => SignedSnapshot.parse(overflow)).toThrow(InvalidDataError);

    const signed = new SignedSnapshot({
      record: makeRecord(),
      localSignatureAlgorithmOid: SignatureAlgorithmInfo.OID_ECDSA_WITH_SHA256,
      localSignature: new Uint8Array([1, 2, 3]),
    });
    const ser = signed.serialize();
    const withTrail = new Uint8Array(ser.length + 1);
    withTrail.set(ser);
    withTrail[ser.length] = 0xff;
    expect(() => SignedSnapshot.parse(withTrail)).toThrow(InvalidDataError);
  });

  it("round-trips SignedSnapshot with optional RFC 3161 token and signer certificate", () => {
    const signed = new SignedSnapshot({
      record: makeRecord({ env: "prod" }),
      rfc3161Token: new Uint8Array([0x30, 0x03, 0x01, 0x01, 0xff]),
      localSignatureAlgorithmOid: SignatureAlgorithmInfo.OID_ED25519,
      localSignature: new Uint8Array(64).fill(0x55),
      signerCertificateDer: new Uint8Array([0x30, 0x02, 0x05, 0x00]),
    });

    const parsed = SignedSnapshot.parse(signed.serialize());
    expect(parsed.localSignatureAlgorithmOid).toBe(SignatureAlgorithmInfo.OID_ED25519);
    expect(parsed.localSignature).toEqual(signed.localSignature);
    expect(parsed.rfc3161Token).toEqual(signed.rfc3161Token);
    expect(parsed.signerCertificateDer).toEqual(signed.signerCertificateDer);
    expect(parsed.record.attributes?.env).toBe("prod");
  });
});
