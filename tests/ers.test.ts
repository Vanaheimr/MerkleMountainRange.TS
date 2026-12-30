import { describe, expect, it } from "vitest";
import {
  EvidenceRecord,
  type HashAlgorithmName,
  hashAlgForOid,
  hashData,
  InvalidDataError,
  NobleLocalSigner,
  NotSupportedError,
  oidForHashAlg,
  type ParsedX509Certificate,
  parseX509Certificate,
  Rfc3161TimestampClient,
  SignatureAlgorithm,
  tryMapHashOid,
} from "../src/index.js";
import {
  asciiEncode,
  derAlgorithmIdentifier,
  derBitString,
  derBoolean,
  derContextTag,
  derInteger,
  derOctetString,
  derOid,
  derSequence,
  derSet,
  derWrap,
  parseDer,
  randomBytes,
  TAG_GENERALIZED_TIME,
  TAG_UTF8_STRING,
  utf8Encode,
} from "../src/signing/asn1.js";

function encodeGenTime(d: Date): Uint8Array {
  const pad = (n: number, len = 2) => String(n).padStart(len, "0");
  const s =
    `${pad(d.getUTCFullYear(), 4)}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}` +
    `${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
  return derWrap(TAG_GENERALIZED_TIME, asciiEncode(s));
}

function createSelfSignedEcCert(
  cn: string,
  notBefore: Date,
  notAfter: Date,
): { signer: NobleLocalSigner; cert: ParsedX509Certificate; issuerDer: Uint8Array; serial: bigint } {
  const signer = NobleLocalSigner.generate(SignatureAlgorithm.EcdsaP256Sha256);
  const spki = signer.exportPublicKeyDer();
  const serialBytes = randomBytes(6);
  let serial = 0n;
  for (const b of serialBytes) serial = (serial << 8n) | BigInt(b);
  serial += 1n;

  const rdn = derSet([derSequence([derOid("2.5.4.3"), derWrap(TAG_UTF8_STRING, utf8Encode(cn))])]);
  const name = derSequence([rdn]);
  const sigAlg = derAlgorithmIdentifier("1.2.840.10045.4.3.2", false);
  const validity = derSequence([encodeGenTime(notBefore), encodeGenTime(notAfter)]);
  const exts = derSequence([
    derSequence([
      derOid("2.5.29.37"),
      derBoolean(true),
      derOctetString(derSequence([derOid("1.3.6.1.5.5.7.3.8")])),
    ]),
  ]);
  const tbs = derSequence([
    derContextTag(0, true, derInteger(2)),
    derInteger(serial),
    sigAlg,
    name,
    validity,
    name,
    spki,
    derContextTag(3, true, exts),
  ]);
  const sig = signer.sign(tbs);
  const bitString = derBitString(sig);
  const certDer = derSequence([tbs, sigAlg, bitString]);
  return {
    signer,
    cert: parseX509Certificate(certDer),
    issuerDer: name,
    serial,
  };
}

class MockTsa {
  private readonly signer: NobleLocalSigner;
  readonly cert: ParsedX509Certificate;
  private readonly issuerDer: Uint8Array;
  private readonly certSerial: bigint;
  private serial = 1n;

  constructor(cn: string, notBefore: Date, notAfter: Date) {
    const res = createSelfSignedEcCert(cn, notBefore, notAfter);
    this.signer = res.signer;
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
    const sig = this.signer.sign(signedAttrsSet);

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
      derContextTag(0, true, this.cert.raw),
      derSet([signerInfo]),
    ]);

    return derSequence([
      derOid("1.2.840.113549.1.7.2"),
      derContextTag(0, true, signedData),
    ]);
  }
}

describe("EvidenceRecord (RFC 4998) & RFC 3161", () => {
  it("round-trips single-chain EvidenceRecord DER encoding", () => {
    const t1 = {
      timeStampToken: new Uint8Array([0x04, 0x02, 1, 2]),
      digestAlgorithmOid: oidForHashAlg("SHA256"),
    };
    const er = new EvidenceRecord([{ archiveTimeStamps: [t1] }], [oidForHashAlg("SHA256")]);
    const rt = EvidenceRecord.decode(er.encode());
    expect(rt.chains.length).toBe(1);
    expect(rt.chains[0].archiveTimeStamps.length).toBe(1);
    expect(rt.chains[0].archiveTimeStamps[0].timeStampToken).toEqual(t1.timeStampToken);
  });

  it("round-trips multi-chain EvidenceRecord with reducedHashtree", () => {
    const t1 = {
      timeStampToken: new Uint8Array([0x04, 0x02, 1, 2]),
      digestAlgorithmOid: oidForHashAlg("SHA256"),
    };
    const t2 = {
      timeStampToken: new Uint8Array([0x04, 0x02, 3, 4]),
      digestAlgorithmOid: oidForHashAlg("SHA256"),
    };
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
    expect(rt.chains.length).toBe(2);
    expect(rt.chains[0].archiveTimeStamps.length).toBe(2);
    expect(rt.chains[1].archiveTimeStamps.length).toBe(1);
    expect(rt.chains[1].archiveTimeStamps[0].reducedHashtree?.[0].length).toBe(2);
  });

  it("rejects empty ArchiveTimeStampChain on decode", () => {
    const emptyChainDer = derSequence([
      derInteger(1),
      derSequence([derAlgorithmIdentifier(oidForHashAlg("SHA256"), false)]),
      derSequence([derSequence([])]),
    ]);
    expect(() => EvidenceRecord.decode(emptyChainDer)).toThrow(InvalidDataError);
  });

  it.each<[HashAlgorithmName, number]>([
    ["SHA256", 32],
    ["SHA384", 48],
    ["SHA512", 64],
    ["SHA3-256", 32],
    ["SHA3-384", 48],
    ["SHA3-512", 64],
  ])("maps OID and computes digest length for %s (%i bytes)", (alg, expectedLen) => {
    const oid = oidForHashAlg(alg);
    expect(hashAlgForOid(oid)).toBe(alg);
    expect(tryMapHashOid(oid)).toBe(alg);
    expect(hashData(utf8Encode("vanaheimr-ers"), alg).length).toBe(expectedLen);
  });

  it("verifies full RFC 4998 §5.1 time-stamp renewal and §5.2 hash-tree renewal lifecycle", () => {
    const now = Date.now();
    const day = 86_400_000;
    const min = 60_000;
    const tsa1 = new MockTsa("Mock TSA 1", new Date(now - 10 * day), new Date(now + 30 * day));
    const tsa2 = new MockTsa("Mock TSA 2", new Date(now - 5 * day), new Date(now + 60 * day));

    const data = utf8Encode("canonical-snapshot-payload-v2");
    const tst0 = tsa1.issueTokenForData(data, "SHA256", new Date(now - 30 * min));
    let er = new EvidenceRecord(
      [{ archiveTimeStamps: [{ timeStampToken: tst0, digestAlgorithmOid: oidForHashAlg("SHA256") }] }],
      [oidForHashAlg("SHA256")],
    );

    const tst1 = tsa1.issueTokenForData(tst0, "SHA256", new Date(now - 20 * min));
    er = er.appendTimestampRenewal(tst1);

    const { rootHash: root1, reducedHashtree: tree1 } = er.prepareHashTreeRenewal(data, "SHA512");
    const tst2 = tsa2.issueTokenForHash(root1, "SHA512", new Date(now - 10 * min));
    er = er.appendHashTreeRenewal(tst2, "SHA512", tree1);

    const { rootHash: root2, reducedHashtree: tree2 } = er.prepareHashTreeRenewal(data, "SHA384");
    const tst3 = tsa2.issueTokenForHash(root2, "SHA384", new Date(now - 5 * min));
    er = er.appendHashTreeRenewal(tst3, "SHA384", tree2);

    const decoded = EvidenceRecord.decode(er.encode());
    expect(decoded.chains.length).toBe(3);

    const anchors = [tsa1.cert, tsa2.cert];
    const { valid, details } = decoded.verify(data, { trustAnchors: anchors });
    expect(valid).toBe(true);
    expect(details.length).toBe(4);
  });

  it("rejects tampered original data", () => {
    const now = Date.now();
    const day = 86_400_000;
    const min = 60_000;
    const tsa = new MockTsa("Mock TSA Data", new Date(now - 10 * day), new Date(now + 30 * day));
    const data = utf8Encode("original-payload");
    const tst0 = tsa.issueTokenForData(data, "SHA256", new Date(now - 10 * min));
    const er = new EvidenceRecord(
      [{ archiveTimeStamps: [{ timeStampToken: tst0, digestAlgorithmOid: oidForHashAlg("SHA256") }] }],
      [oidForHashAlg("SHA256")],
    );

    const badData = Uint8Array.from(data);
    badData[0] ^= 0xff;
    expect(er.verify(badData, { trustAnchors: [tsa.cert] }).valid).toBe(false);
  });

  it("detects tampering in an earlier chain via §5.2 hash-tree renewal", () => {
    const now = Date.now();
    const day = 86_400_000;
    const min = 60_000;
    const tsa1 = new MockTsa("Mock TSA 1", new Date(now - 10 * day), new Date(now + 30 * day));
    const tsa2 = new MockTsa("Mock TSA 2", new Date(now - 5 * day), new Date(now + 60 * day));

    const data = utf8Encode("earlier-chain-tamper-test");
    const tst0 = tsa1.issueTokenForData(data, "SHA256", new Date(now - 30 * min));
    const tst1 = tsa1.issueTokenForData(tst0, "SHA256", new Date(now - 20 * min));
    let er = new EvidenceRecord(
      [{ archiveTimeStamps: [{ timeStampToken: tst0, digestAlgorithmOid: oidForHashAlg("SHA256") }] }],
      [oidForHashAlg("SHA256")],
    ).appendTimestampRenewal(tst1);

    const { rootHash, reducedHashtree } = er.prepareHashTreeRenewal(data, "SHA512");
    const tst2 = tsa2.issueTokenForHash(rootHash, "SHA512", new Date(now - 10 * min));
    er = er.appendHashTreeRenewal(tst2, "SHA512", reducedHashtree);

    const altTst1 = tsa1.issueTokenForData(tst0, "SHA256", new Date(now - 19 * min));
    const tamperedEr = new EvidenceRecord(
      [
        {
          archiveTimeStamps: [
            er.chains[0].archiveTimeStamps[0],
            { timeStampToken: altTst1, digestAlgorithmOid: oidForHashAlg("SHA256") },
          ],
        },
        er.chains[1],
      ],
      [oidForHashAlg("SHA256"), oidForHashAlg("SHA512")],
    );
    const badChain = tamperedEr.verify(data);
    expect(badChain.valid).toBe(false);
    expect(badChain.details[badChain.details.length - 1].chainIndex).toBe(1);
  });

  it("rejects non-monotonic timestamps in renewal chain", () => {
    const now = Date.now();
    const day = 86_400_000;
    const min = 60_000;
    const data = utf8Encode("monotonic-test");
    const tsa = new MockTsa("Mock TSA Mono", new Date(now - 10 * day), new Date(now + 30 * day));

    const tst0 = tsa.issueTokenForData(data, "SHA256", new Date(now - 10 * min));
    const tst1 = tsa.issueTokenForData(tst0, "SHA256", new Date(now - 20 * min));
    const er = new EvidenceRecord(
      [{ archiveTimeStamps: [{ timeStampToken: tst0, digestAlgorithmOid: oidForHashAlg("SHA256") }] }],
      [oidForHashAlg("SHA256")],
    ).appendTimestampRenewal(tst1);

    const res = er.verify(data);
    expect(res.valid).toBe(false);
    expect(res.details[res.details.length - 1].warnings.some((w) => w.includes("precedes previous"))).toBe(true);
  });

  it("rejects post-expiry renewals", () => {
    const now = Date.now();
    const day = 86_400_000;
    const data = utf8Encode("post-expiry-test");

    const expiredTsa = new MockTsa("Expired TSA", new Date(now - 30 * day), new Date(now - 1 * day));
    const freshTsa = new MockTsa("Fresh TSA", new Date(now - 5 * day), new Date(now + 30 * day));
    const e0 = expiredTsa.issueTokenForData(data, "SHA256", new Date(now - 10 * day));
    const e1 = freshTsa.issueTokenForData(e0, "SHA256", new Date(now));
    const er = new EvidenceRecord(
      [{ archiveTimeStamps: [{ timeStampToken: e0, digestAlgorithmOid: oidForHashAlg("SHA256") }] }],
      [oidForHashAlg("SHA256")],
    ).appendTimestampRenewal(e1);

    const res = er.verify(data);
    expect(res.valid).toBe(false);
    expect(res.details[res.details.length - 1].warnings.some((w) => w.includes("after expiration"))).toBe(true);
  });

  it("decodes deduplicated digestAlgorithms and omitted ATS digestAlgorithm", () => {
    const now = Date.now();
    const day = 86_400_000;
    const tsa = new MockTsa("Mock TSA Dedup", new Date(now - 10 * day), new Date(now + 30 * day));
    const data = utf8Encode("dedup-payload");
    const tst0 = tsa.issueTokenForData(data, "SHA256", new Date(now - 60_000));

    // Build RFC 4998 EvidenceRecord manually with omitted [0] digestAlgorithm on ATS
    const atsWithoutAlg = derSequence([tst0]);
    const erDer = derSequence([
      derInteger(1),
      derSequence([derAlgorithmIdentifier(oidForHashAlg("SHA256"), false)]),
      derSequence([derSequence([atsWithoutAlg])]),
    ]);

    const decoded = EvidenceRecord.decode(erDer);
    expect(decoded.chains.length).toBe(1);
    expect(decoded.chains[0].archiveTimeStamps[0].digestAlgorithmOid).toBeNull();
    const res = decoded.verify(data, { trustAnchors: [tsa.cert] });
    expect(res.valid).toBe(true);
  });

  it("verifies RFC 3161 token directly and rejects wrong data or untrusted TSA anchor", () => {
    const now = Date.now();
    const day = 86_400_000;
    const tsa = new MockTsa("Direct TSA", new Date(now - 5 * day), new Date(now + 30 * day));
    const otherTsa = new MockTsa("Other TSA", new Date(now - 5 * day), new Date(now + 30 * day));
    const payload = utf8Encode("rfc3161-direct-payload");
    const token = tsa.issueTokenForData(payload, "SHA384", new Date(now - 30_000));

    const ok = Rfc3161TimestampClient.verifyToken(token, payload, { trustAnchors: [tsa.cert] });
    expect(ok.valid).toBe(true);
    expect(ok.signerCertificate?.subject).toContain("Direct TSA");

    const wrongData = Rfc3161TimestampClient.verifyToken(token, utf8Encode("tampered"), {
      trustAnchors: [tsa.cert],
    });
    expect(wrongData.valid).toBe(false);

    const wrongAnchor = Rfc3161TimestampClient.verifyToken(token, payload, {
      trustAnchors: [otherTsa.cert],
    });
    expect(wrongAnchor.valid).toBe(false);
  });

  it("supports 1-element PartialHashtree[0] pass-through (RFC 4998 §4.2) and fails closed on checkRevocation", () => {
    const now = Date.now();
    const day = 86_400_000;
    const tsa = new MockTsa("Single Leaf TSA", new Date(now - 5 * day), new Date(now + 30 * day));
    const data = utf8Encode("single-element-partial-hashtree");
    const hData = hashData(data, "SHA256");
    const tst = tsa.issueTokenForHash(hData, "SHA256", new Date(now - 60_000));

    const er = new EvidenceRecord(
      [
        {
          archiveTimeStamps: [
            {
              timeStampToken: tst,
              digestAlgorithmOid: oidForHashAlg("SHA256"),
              reducedHashtree: [[hData]], // 1-element PartialHashtree[0] MUST pass through without re-hashing
            },
          ],
        },
      ],
      [oidForHashAlg("SHA256")],
    );
    expect(er.verify(data, { trustAnchors: [tsa.cert] }).valid).toBe(true);
    expect(() => er.verify(data, { checkRevocation: true })).toThrow(NotSupportedError);
  });

  it("rejects inconsistent digest algorithms within the same ArchiveTimeStampChain", () => {
    expect(
      () =>
        new EvidenceRecord(
          [
            {
              archiveTimeStamps: [
                {
                  timeStampToken: new Uint8Array([0x04, 0x02, 1, 2]),
                  digestAlgorithmOid: oidForHashAlg("SHA256"),
                },
                {
                  timeStampToken: new Uint8Array([0x04, 0x02, 3, 4]),
                  digestAlgorithmOid: oidForHashAlg("SHA512"),
                },
              ],
            },
          ],
          [oidForHashAlg("SHA256")],
        ),
    ).toThrow(InvalidDataError);
  });
});
