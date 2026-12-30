import { describe, expect, it } from "vitest";
import {
  EvidenceRecord,
  InvalidDataError,
  parseX509Certificate,
  Rfc3161TimestampClient,
  SignedSnapshot,
  SnapshotRecord,
} from "../src/index.js";
import { derSequence, parseDer } from "../src/signing/asn1.js";

/** Deterministic mulberry32 PRNG for reproducible fuzzing. */
function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function randomBytesSeeded(rng: () => number, len: number): Uint8Array {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = Math.floor(rng() * 256);
  }
  return out;
}

function mutateBytes(rng: () => number, base: Uint8Array): Uint8Array {
  const mode = Math.floor(rng() * 4);
  if (mode === 0 && base.length > 1) {
    // Truncate
    const cut = Math.floor(rng() * base.length);
    return base.subarray(0, cut);
  }
  if (mode === 1) {
    // Append trailing garbage
    const extra = randomBytesSeeded(rng, 1 + Math.floor(rng() * 8));
    const out = new Uint8Array(base.length + extra.length);
    out.set(base, 0);
    out.set(extra, base.length);
    return out;
  }
  // Flip 1..4 bytes
  const copy = Uint8Array.from(base);
  const flips = 1 + Math.floor(rng() * 4);
  for (let i = 0; i < flips && copy.length > 0; i++) {
    const idx = Math.floor(rng() * copy.length);
    copy[idx] ^= 1 + Math.floor(rng() * 255);
  }
  return copy;
}

describe("Deterministic Seeded Parser Fuzzing", () => {
  it("never throws non-InvalidDataError crashes on random/malformed ASN.1, X.509, ERS, and Snapshot inputs", () => {
    const rng = mulberry32(0x20261230);

    const expectCleanInvalidOrOk = (fn: () => unknown, label: string) => {
      try {
        fn();
      } catch (err) {
        if (!(err instanceof InvalidDataError)) {
          throw new Error(
            `Parser '${label}' threw unexpected ${(err as Error).name}: ${(err as Error).message}`,
            { cause: err },
          );
        }
      }
    };

    // Valid seeds for mutation
    const validSnapRec = new SnapshotRecord({
      mmrSize: 3n,
      leafCount: 2n,
      hashAlgorithmId: 1,
      root: new Uint8Array(32).fill(0xaa),
      createdAt: new Date(1_700_000_000_000),
      nonce: new Uint8Array(16).fill(0xbb),
      signerId: "fuzz-signer",
      attributes: { a: "1", b: "2" },
    }).toCanonicalBytes();

    const validSigned = new SignedSnapshot({
      record: SnapshotRecord.parseCanonical(validSnapRec),
      localSignatureAlgorithmOid: "1.3.101.112",
      localSignature: new Uint8Array(64).fill(0xcc),
    }).serialize();

    const validEr = new EvidenceRecord(
      [{ archiveTimeStamps: [{ timeStampToken: new Uint8Array([0x04, 0x02, 0xca, 0xfe]) }] }],
      [EvidenceRecord.oidForHashAlg("SHA256")],
    ).encode();

    for (let i = 0; i < 200; i++) {
      const len = Math.floor(rng() * 128);
      const rand = randomBytesSeeded(rng, len);

      expectCleanInvalidOrOk(() => parseDer(rand), "parseDer(rand)");
      expectCleanInvalidOrOk(() => parseX509Certificate(rand), "parseX509(rand)");
      expectCleanInvalidOrOk(() => EvidenceRecord.decode(rand), "EvidenceRecord.decode(rand)");
      expectCleanInvalidOrOk(() => SignedSnapshot.parse(rand), "SignedSnapshot.parse(rand)");
      expectCleanInvalidOrOk(() => SnapshotRecord.parseCanonical(rand), "SnapshotRecord(rand)");

      // verifyToken must return { valid: false } without crashing
      const tv = Rfc3161TimestampClient.verifyToken(rand, rand);
      expect(tv.valid).toBe(false);

      // Mutated valid wire inputs
      const mSnap = mutateBytes(rng, validSnapRec);
      expectCleanInvalidOrOk(() => SnapshotRecord.parseCanonical(mSnap), "SnapshotRecord(mut)");

      const mSigned = mutateBytes(rng, validSigned);
      expectCleanInvalidOrOk(() => SignedSnapshot.parse(mSigned), "SignedSnapshot(mut)");

      const mEr = mutateBytes(rng, validEr);
      expectCleanInvalidOrOk(() => EvidenceRecord.decode(mEr), "EvidenceRecord(mut)");
    }
  });

  it("rejects excessively nested ASN.1 DER structures (> 64 levels) with InvalidDataError", () => {
    let nested: Uint8Array = new Uint8Array([0x05, 0x00]); // NULL
    for (let i = 0; i < 70; i++) {
      nested = derSequence([nested]);
    }
    expect(() => {
      let cur = parseDer(nested);
      while (cur.constructed) {
        const ch = cur.children();
        if (ch.length === 0) break;
        cur = ch[0];
      }
    }).toThrow(InvalidDataError);
  });
});
