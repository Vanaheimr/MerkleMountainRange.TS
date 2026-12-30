import assert from "node:assert/strict";
import crypto, { X509Certificate } from "node:crypto";
import { describe, it } from "node:test";
import {
  EvidenceRecord,
  type HashAlgorithmName,
  hashAlgForOid,
  hashData,
  InvalidDataError,
  oidForHashAlg,
  tryMapHashOid,
} from "../src/index.js";
import {
  derAlgorithmIdentifier,
  derContextTag,
  derInteger,
  derOctetString,
  derOid,
  derSequence,
  derSet,
  derWrap,
  parseDer,
  TAG_BIT_STRING,
  TAG_GENERALIZED_TIME,
  TAG_SET,
  TAG_UTF8_STRING,
} from "../src/signing/asn1.js";

// ---- In-process Mock X.509 + RFC 3161 TSA for offline RFC 4998 verification tests ----

function encodeGenTime(d: Date): Uint8Array {
  const pad = (n: number, len = 2) => String(n).padStart(len, "0");
  const s =
    `${pad(d.getUTCFullYear(), 4)}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}` +
    `${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
  return derWrap(TAG_GENERALIZED_TIME, Buffer.from(s, "ascii"));
}

function createSelfSignedEcCert(
  cn: string,
  notBefore: Date,
  notAfter: Date,
): { privateKey: crypto.KeyObject; cert: X509Certificate; issuerDer: Uint8Array; serial: bigint } {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const spki = new Uint8Array(publicKey.export({ type: "spki", format: "der" }));
  const serial = BigInt(crypto.randomBytes(6).readUIntBE(0, 6)) + 1n;

  const rdn = derSet([derSequence([derOid("2.5.4.3"), derWrap(TAG_UTF8_STRING, Buffer.from(cn, "utf8"))])]);
  const name = derSequence([rdn]);
  const sigAlg = derAlgorithmIdentifier("1.2.840.10045.4.3.2", false);
  const validity = derSequence([encodeGenTime(notBefore), encodeGenTime(notAfter)]);
  const tbs = derSequence([
    derContextTag(0, true, derInteger(2)), // v3
    derInteger(serial),
    sigAlg,
    name,
    validity,
    name,
    spki,
  ]);
  const sig = new Uint8Array(crypto.sign("sha256", tbs, { key: privateKey, dsaEncoding: "der" }));
  const bitString = derWrap(TAG_BIT_STRING, Buffer.concat([Buffer.from([0]), sig]));
  const certDer = derSequence([tbs, sigAlg, bitString]);
  return {
    privateKey,
    cert: new X509Certificate(Buffer.from(certDer)),
    issuerDer: name,
    serial,
  };
}

class MockTsa {
  private readonly privateKey: crypto.KeyObject;
  readonly cert: X509Certificate;
  private readonly issuerDer: Uint8Array;
  private readonly certSerial: bigint;
  private serial = 1n;

  constructor(cn: string, notBefore: Date, notAfter: Date) {
    const res = createSelfSignedEcCert(cn, notBefore, notAfter);
    this.privateKey = res.privateKey;
    this.cert = res.cert;
    this.issuerDer = res.issuerDer;
    this.certSerial = res.serial;
  }

  issueTokenForData(data: Uint8Array, hashAlg: HashAlgorithmName, genTime: Date): Uint8Array {
    return this.issueTokenForHash(hashData(data, hashAlg), hashAlg, genTime);
  }

  issueTokenForHash(hash: Uint8Array, hashAlg: HashAlgorithmName, genTime: Date): Uint8Array {
    const hashOid = oidForHashAlg(hashAlg);
    const tstInfoDer = derSequence([
      derInteger(1),
      derOid("1.2.3.4.5.6.7"),
      derSequence([derAlgorithmIdentifier(hashOid, false), derOctetString(hash)]),
      derInteger(this.serial++),
      encodeGenTime(genTime),
    ]);

    const sha256Oid = oidForHashAlg("SHA256");
    const tstDigest = hashData(tstInfoDer, "SHA256");
    const attrContentType = derSequence([
      derOid("1.2.840.113549.1.9.3"),
      derSet([derOid("1.2.840.113549.1.9.16.1.4")]),
    ]);
    const attrMsgDigest = derSequence([
      derOid("1.2.840.113549.1.9.4"),
      derSet([derOctetString(tstDigest)]),
    ]);
    const signedAttrsSet = derSet([attrContentType, attrMsgDigest]);
    const signedAttrsContent = parseDer(signedAttrsSet).content;
    const sig = new Uint8Array(
      crypto.sign("sha256", signedAttrsSet, { key: this.privateKey, dsaEncoding: "der" }),
    );

    const signerInfo = derSequence([
      derInteger(1),
      derSequence([this.issuerDer, derInteger(this.certSerial)]),
      derAlgorithmIdentifier(sha256Oid, false),
      derContextTag(0, true, signedAttrsContent),
      derAlgorithmIdentifier("1.2.840.10045.4.3.2", false),
      derOctetString(sig),
    ]);

    const encapContentInfo = derSequence([
      derOid("1.2.840.113549.1.9.16.1.4"),
      derContextTag(0, true, derOctetString(tstInfoDer)),
    ]);

    const signedData = derSequence([
      derInteger(3),
      derSet([derAlgorithmIdentifier(sha256Oid, false)]),
      encapContentInfo,
      derContextTag(0, true, new Uint8Array(this.cert.raw)),
      derSet([signerInfo]),
    ]);

    return derSequence([
      derOid("1.2.840.113549.1.7.2"),
      derContextTag(0, true, signedData),
    ]);
  }
}

describe("EvidenceRecord (RFC 4998)", () => {
  it("round-trips DER encoding with multiple chains and rejects empty chains", () => {
    const t1 = { timeStampToken: new Uint8Array([0x04, 0x02, 1, 2]), digestAlgorithmOid: oidForHashAlg("SHA256") };
    const t2 = { timeStampToken: new Uint8Array([0x04, 0x02, 3, 4]), digestAlgorithmOid: oidForHashAlg("SHA256") };
    const t3 = {
      timeStampToken: new Uint8Array([0x04, 0x02, 5, 6]),
      digestAlgorithmOid: oidForHashAlg("SHA512"),
      reducedHashtree: [[new Uint8Array([1, 2, 3]), new Uint8Array([4, 5, 6])]],
    };

    const er = new EvidenceRecord(
      [{ archiveTimeStamps: [t1, t2] }, { archiveTimeStamps: [t3] }],
      [oidForHashAlg("SHA256"), oidForHashAlg("SHA512")],
    );

    const rt = EvidenceRecord.decode(er.encode());
    assert.equal(rt.chains.length, 2);
    assert.equal(rt.chains[0].archiveTimeStamps.length, 2);
    assert.equal(rt.chains[1].archiveTimeStamps.length, 1);
    assert.equal(rt.chains[1].archiveTimeStamps[0].reducedHashtree?.[0].length, 2);

    const emptyChainDer = derSequence([
      derInteger(1),
      derSequence([derAlgorithmIdentifier(oidForHashAlg("SHA256"), false)]),
      derSequence([derSequence([])]),
    ]);
    assert.throws(() => EvidenceRecord.decode(emptyChainDer), InvalidDataError);
  });

  it("supports SHA-2 and SHA-3 hash algorithms and OID mapping", () => {
    const cases: Array<[HashAlgorithmName, number]> = [
      ["SHA256", 32],
      ["SHA384", 48],
      ["SHA512", 64],
      ["SHA3-256", 32],
      ["SHA3-384", 48],
      ["SHA3-512", 64],
    ];
    for (const [alg, expectedLen] of cases) {
      const oid = oidForHashAlg(alg);
      assert.equal(hashAlgForOid(oid), alg);
      assert.equal(tryMapHashOid(oid), alg);
      assert.equal(hashData(Buffer.from("vanaheimr-ers"), alg).length, expectedLen);
    }
  });

  it("verifies full RFC 4998 §5.1 time-stamp renewal and §5.2 hash-tree renewal lifecycle", () => {
    const now = Date.now();
    const day = 86_400_000;
    const min = 60_000;
    const tsa1 = new MockTsa("Mock TSA 1", new Date(now - 10 * day), new Date(now + 30 * day));
    const tsa2 = new MockTsa("Mock TSA 2", new Date(now - 5 * day), new Date(now + 60 * day));

    const data = Buffer.from("canonical-snapshot-payload-v2", "utf8");
    const tst0 = tsa1.issueTokenForData(data, "SHA256", new Date(now - 30 * min));
    let er = new EvidenceRecord(
      [{ archiveTimeStamps: [{ timeStampToken: tst0, digestAlgorithmOid: oidForHashAlg("SHA256") }] }],
      [oidForHashAlg("SHA256")],
    );

    // §5.1 time-stamp renewal
    const tst1 = tsa1.issueTokenForData(tst0, "SHA256", new Date(now - 20 * min));
    er = er.appendTimestampRenewal(tst1);

    // §5.2 hash-tree renewal to SHA-512
    const { rootHash: root1, reducedHashtree: tree1 } = er.prepareHashTreeRenewal(data, "SHA512");
    const tst2 = tsa2.issueTokenForHash(root1, "SHA512", new Date(now - 10 * min));
    er = er.appendHashTreeRenewal(tst2, "SHA512", tree1);

    // Second §5.2 hash-tree renewal to SHA-384
    const { rootHash: root2, reducedHashtree: tree2 } = er.prepareHashTreeRenewal(data, "SHA384");
    const tst3 = tsa2.issueTokenForHash(root2, "SHA384", new Date(now - 5 * min));
    er = er.appendHashTreeRenewal(tst3, "SHA384", tree2);

    const decoded = EvidenceRecord.decode(er.encode());
    assert.equal(decoded.chains.length, 3);

    const anchors = [tsa1.cert, tsa2.cert];
    const { valid, details } = decoded.verify(data, { trustAnchors: anchors });
    assert.equal(valid, true, details.flatMap((d) => d.warnings).join("; "));
    assert.equal(details.length, 4);

    // Tampered original data fails
    const badData = Buffer.from(data);
    badData[0] ^= 0xff;
    assert.equal(decoded.verify(badData, { trustAnchors: anchors }).valid, false);

    // Tampering earlier chain breaks h_seq in chain 1
    const altTst1 = tsa1.issueTokenForData(tst0, "SHA256", new Date(now - 19 * min));
    const tamperedEr = new EvidenceRecord(
      [
        {
          archiveTimeStamps: [
            decoded.chains[0].archiveTimeStamps[0],
            { timeStampToken: altTst1, digestAlgorithmOid: oidForHashAlg("SHA256") },
          ],
        },
        decoded.chains[1],
      ],
      [oidForHashAlg("SHA256"), oidForHashAlg("SHA512")],
    );
    const badChain = tamperedEr.verify(data);
    assert.equal(badChain.valid, false);
    assert.equal(badChain.details[badChain.details.length - 1].chainIndex, 1);
  });

  it("rejects non-monotonic timestamps and post-expiry renewals", () => {
    const now = Date.now();
    const day = 86_400_000;
    const min = 60_000;
    const data = Buffer.from("monotonic-test", "utf8");

    // Non-monotonic
    const tsa = new MockTsa("Mock TSA Mono", new Date(now - 10 * day), new Date(now + 30 * day));
    const tst0 = tsa.issueTokenForData(data, "SHA256", new Date(now - 10 * min));
    const tst1 = tsa.issueTokenForData(tst0, "SHA256", new Date(now - 20 * min));
    const erMono = new EvidenceRecord(
      [{ archiveTimeStamps: [{ timeStampToken: tst0, digestAlgorithmOid: oidForHashAlg("SHA256") }] }],
      [oidForHashAlg("SHA256")],
    ).appendTimestampRenewal(tst1);

    const monoRes = erMono.verify(data);
    assert.equal(monoRes.valid, false);
    assert.ok(monoRes.details[monoRes.details.length - 1].warnings.some((w) => w.includes("precedes previous")));

    // Post-expiry
    const expiredTsa = new MockTsa("Expired TSA", new Date(now - 30 * day), new Date(now - 1 * day));
    const freshTsa = new MockTsa("Fresh TSA", new Date(now - 5 * day), new Date(now + 30 * day));
    const e0 = expiredTsa.issueTokenForData(data, "SHA256", new Date(now - 10 * day));
    const e1 = freshTsa.issueTokenForData(e0, "SHA256", new Date(now));
    const erExp = new EvidenceRecord(
      [{ archiveTimeStamps: [{ timeStampToken: e0, digestAlgorithmOid: oidForHashAlg("SHA256") }] }],
      [oidForHashAlg("SHA256")],
    ).appendTimestampRenewal(e1);

    const expRes = erExp.verify(data);
    assert.equal(expRes.valid, false);
    assert.ok(expRes.details[expRes.details.length - 1].warnings.some((w) => w.includes("after expiration")));
  });
});
