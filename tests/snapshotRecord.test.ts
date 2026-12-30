import assert from "node:assert/strict";
import { describe, it } from "node:test";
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
    root: new Uint8Array(32),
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
  it("round-trips V2 with and without attributes in canonical order", () => {
    const rec = makeRecord();
    const rt = SnapshotRecord.parseCanonical(rec.toCanonicalBytes());
    assert.equal(rt.mmrSize, 42n);
    assert.equal(rt.leafCount, 7n);
    assert.equal(rt.signerId, "test-signer");
    assert.deepEqual(rt.attributes, {});

    const b1 = makeRecord({ b: "2", a: "1", empty: "" }).toCanonicalBytes();
    const b2 = makeRecord({ empty: "", a: "1", b: "2" }).toCanonicalBytes();
    assert.deepEqual(b1, b2);

    const rtAttrs = SnapshotRecord.parseCanonical(b1);
    assert.equal(rtAttrs.attributes?.a, "1");
    assert.equal(rtAttrs.attributes?.b, "2");
    assert.equal(rtAttrs.attributes?.empty, "");
  });

  it("parses V1 snapshot", () => {
    const rt = SnapshotRecord.parseCanonical(buildV1Bytes());
    assert.equal(rt.mmrSize, 42n);
    assert.equal(rt.signerId, "v1-signer");
    assert.equal(rt.attributes, null);
  });

  it("rejects truncated and trailing bytes", () => {
    const full = makeRecord({ k: "v" }).toCanonicalBytes();
    for (let len = 0; len < full.length; len++) {
      assert.throws(() => SnapshotRecord.parseCanonical(full.subarray(0, len)), InvalidDataError);
    }

    const v2Trail = new Uint8Array(full.length + 1);
    v2Trail.set(full);
    assert.throws(() => SnapshotRecord.parseCanonical(v2Trail), InvalidDataError);

    const v1 = buildV1Bytes();
    const v1Trail = new Uint8Array(v1.length + 1);
    v1Trail.set(v1);
    assert.throws(() => SnapshotRecord.parseCanonical(v1Trail), InvalidDataError);

    // Overflow length right after VHRSGN01
    const overflow = Buffer.alloc(12);
    overflow.write("VHRSGN01", 0, "ascii");
    overflow.writeInt32BE(0x7fffffff, 8);
    assert.throws(() => SignedSnapshot.parse(overflow), InvalidDataError);

    const signed = new SignedSnapshot({
      record: makeRecord(),
      localSignatureAlgorithmOid: SignatureAlgorithmInfo.OID_ECDSA_WITH_SHA256,
      localSignature: new Uint8Array([1, 2, 3]),
    });
    const ser = signed.serialize();
    const withTrail = new Uint8Array(ser.length + 1);
    withTrail.set(ser);
    withTrail[ser.length] = 0xff;
    assert.throws(() => SignedSnapshot.parse(withTrail), InvalidDataError);
  });
});
