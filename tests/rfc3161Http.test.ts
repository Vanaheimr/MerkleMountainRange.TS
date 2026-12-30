import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import {
  hashData,
  InvalidDataError,
  NobleLocalSigner,
  oidForHashAlg,
  parseX509Certificate,
  Rfc3161TimestampClient,
  SignatureAlgorithm,
  tryMapHashOid,
} from "../src/index.js";
import {
  asciiEncode,
  decodeIntegerBigInt,
  decodeOid,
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
  TAG_GENERALIZED_TIME,
  TAG_INTEGER,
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

function createTsaCert(options: { includeEku?: boolean } = {}) {
  const signer = NobleLocalSigner.generate(SignatureAlgorithm.EcdsaP256Sha256);
  const name = derSequence([
    derSet([derSequence([derOid("2.5.4.3"), derWrap(TAG_UTF8_STRING, utf8Encode("HTTP Mock TSA"))])]),
  ]);
  const sigAlg = derAlgorithmIdentifier(signer.algorithmOid, false);
  const now = Date.now();
  const day = 86_400_000;
  const validity = derSequence([encodeGenTime(new Date(now - day)), encodeGenTime(new Date(now + 30 * day))]);
  const exts: Uint8Array[] = [];
  if (options.includeEku ?? true) {
    exts.push(
      derSequence([
        derOid("2.5.29.37"),
        derBoolean(true),
        derOctetString(derSequence([derOid("1.3.6.1.5.5.7.3.8")])),
      ]),
    );
  }
  const tbsFields: Uint8Array[] = [
    derContextTag(0, true, derInteger(2)),
    derInteger(99n),
    sigAlg,
    name,
    validity,
    name,
    signer.exportPublicKeyDer(),
  ];
  if (exts.length > 0) {
    tbsFields.push(derContextTag(3, true, derSequence(exts)));
  }
  const tbs = derSequence(tbsFields);
  const certDer = derSequence([tbs, sigAlg, derBitString(signer.sign(tbs))]);
  return { signer, cert: parseX509Certificate(certDer), issuerDer: name, serial: 99n };
}

function buildToken(
  tsa: ReturnType<typeof createTsaCert>,
  hashOid: string,
  hash: Uint8Array,
  nonce: bigint | null,
  options: {
    omitContentTypeAttr?: boolean;
    wrongSidSerial?: boolean;
  } = {},
): Uint8Array {
  const tstFields: Uint8Array[] = [
    derInteger(1),
    derOid("1.2.3.4.5.6.7"),
    derSequence([derAlgorithmIdentifier(hashOid, false), derOctetString(hash)]),
    derInteger(1001n),
    encodeGenTime(new Date()),
  ];
  if (nonce !== null) {
    tstFields.push(derInteger(nonce));
  }
  const tstInfoDer = derSequence(tstFields);
  const sha256Oid = oidForHashAlg("SHA256");
  const tstDigest = hashData(tstInfoDer, "SHA256");

  const attrs: Uint8Array[] = [
    derSequence([derOid("1.2.840.113549.1.9.4"), derSet([derOctetString(tstDigest)])]),
  ];
  if (!options.omitContentTypeAttr) {
    attrs.push(
      derSequence([
        derOid("1.2.840.113549.1.9.3"),
        derSet([derOid("1.2.840.113549.1.9.16.1.4")]),
      ]),
    );
  }
  const signedAttrsSet = derSet(attrs);
  const signedAttrsContent = parseDer(signedAttrsSet).content;
  const sig = tsa.signer.sign(signedAttrsSet);

  const signerInfo = derSequence([
    derInteger(1),
    derSequence([tsa.issuerDer, derInteger(options.wrongSidSerial ? 7777n : tsa.serial)]),
    derAlgorithmIdentifier(sha256Oid, false),
    derContextTag(0, true, signedAttrsContent),
    derAlgorithmIdentifier("1.2.840.10045.4.3.2", false),
    derOctetString(sig),
  ]);

  const encap = derSequence([
    derOid("1.2.840.113549.1.9.16.1.4"),
    derContextTag(0, true, derOctetString(tstInfoDer)),
  ]);
  const signedData = derSequence([
    derInteger(3),
    derSet([derAlgorithmIdentifier(sha256Oid, false)]),
    encap,
    derContextTag(0, true, tsa.cert.raw),
    derSet([signerInfo]),
  ]);
  return derSequence([derOid("1.2.840.113549.1.7.2"), derContextTag(0, true, signedData)]);
}

describe("Rfc3161TimestampClient HTTP & Strict Verification", () => {
  const servers: http.Server[] = [];

  afterEach(async () => {
    for (const srv of servers.splice(0)) {
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
  });

  async function startMockTsa(
    handler: (reqBody: Uint8Array, res: http.ServerResponse) => void,
  ): Promise<string> {
    const server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => handler(new Uint8Array(Buffer.concat(chunks)), res));
    });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const addr = server.address() as AddressInfo;
    return `http://127.0.0.1:${addr.port}/tsa`;
  }

  function parseRequest(reqBody: Uint8Array) {
    const fields = parseDer(reqBody).children();
    const msgImprint = fields[1].children();
    const hashOid = decodeOid(msgImprint[0].children()[0].content);
    const hash = msgImprint[1].content;
    let nonce: bigint | null = null;
    for (let i = 2; i < fields.length; i++) {
      if (fields[i].tag === TAG_INTEGER) {
        nonce = decodeIntegerBigInt(fields[i].content);
      }
    }
    return { hashOid, hash, nonce };
  }

  it("requests and verifies a valid RFC 3161 token over HTTP", async () => {
    const tsa = createTsaCert();
    const url = await startMockTsa((body, res) => {
      const { hashOid, hash, nonce } = parseRequest(body);
      const token = buildToken(tsa, hashOid, hash, nonce);
      const resp = derSequence([derSequence([derInteger(0)]), token]);
      res.writeHead(200, { "Content-Type": "application/timestamp-reply" });
      res.end(Buffer.from(resp));
    });

    const client = new Rfc3161TimestampClient(url);
    const payload = utf8Encode("http-rfc3161-valid-test");
    const token = await client.requestToken(payload, "SHA256");

    const v = Rfc3161TimestampClient.verifyToken(token, payload, { trustAnchors: [tsa.cert] });
    expect(v.valid).toBe(true);
    expect(v.signerCertificate?.subject).toContain("HTTP Mock TSA");
  });

  it("rejects TSA response that omits the request nonce (RFC 3161 §2.4.1)", async () => {
    const tsa = createTsaCert();
    const url = await startMockTsa((body, res) => {
      const { hashOid, hash } = parseRequest(body);
      const token = buildToken(tsa, hashOid, hash, null); // omitted nonce!
      const resp = derSequence([derSequence([derInteger(0)]), token]);
      res.writeHead(200, { "Content-Type": "application/timestamp-reply" });
      res.end(Buffer.from(resp));
    });

    const client = new Rfc3161TimestampClient(url);
    await expect(client.requestToken(utf8Encode("omitted-nonce"), "SHA256")).rejects.toThrow(
      InvalidDataError,
    );
  });

  it("rejects TSA response with mismatched messageImprint", async () => {
    const tsa = createTsaCert();
    const url = await startMockTsa((body, res) => {
      const { hashOid, hash, nonce } = parseRequest(body);
      const wrongHash = Uint8Array.from(hash);
      wrongHash[0] ^= 0xff;
      const token = buildToken(tsa, hashOid, wrongHash, nonce);
      const resp = derSequence([derSequence([derInteger(0)]), token]);
      res.writeHead(200, { "Content-Type": "application/timestamp-reply" });
      res.end(Buffer.from(resp));
    });

    const client = new Rfc3161TimestampClient(url);
    await expect(client.requestToken(utf8Encode("bad-imprint"), "SHA256")).rejects.toThrow(
      InvalidDataError,
    );
  });

  it("rejects TSA response with rejection PKIStatus", async () => {
    const url = await startMockTsa((_body, res) => {
      const resp = derSequence([derSequence([derInteger(2)])]);
      res.writeHead(200, { "Content-Type": "application/timestamp-reply" });
      res.end(Buffer.from(resp));
    });

    const client = new Rfc3161TimestampClient(url);
    await expect(client.requestToken(utf8Encode("bad-status"), "SHA256")).rejects.toThrow(
      InvalidDataError,
    );
  });

  it("rejects oversized HTTP response exceeding maxResponseBytes", async () => {
    const url = await startMockTsa((_body, res) => {
      res.writeHead(200, { "Content-Type": "application/timestamp-reply" });
      res.end(Buffer.alloc(2048, 0x30));
    });

    const client = new Rfc3161TimestampClient(url, 10_000, 1024);
    await expect(client.requestToken(utf8Encode("oversized"), "SHA256")).rejects.toThrow(
      InvalidDataError,
    );
  });

  it("enforces CMS signedAttrs contentType, exact SignerIdentifier matching, TSA EKU, and caller hashAlgorithm", () => {
    const payload = utf8Encode("strict-cms-checks");
    const hash = hashData(payload, "SHA256");
    const sha256Oid = oidForHashAlg("SHA256");

    // 1) Missing contentType signedAttr -> rejected
    const tsaGood = createTsaCert({ includeEku: true });
    const noCtToken = buildToken(tsaGood, sha256Oid, hash, 1n, { omitContentTypeAttr: true });
    const resNoCt = Rfc3161TimestampClient.verifyToken(noCtToken, payload, {
      trustAnchors: [tsaGood.cert],
    });
    expect(resNoCt.valid).toBe(false);
    expect(resNoCt.warnings.some((w) => w.includes("contentType"))).toBe(true);

    // 2) Non-matching SignerIdentifier -> no blind fallback to certs[0]
    const badSidToken = buildToken(tsaGood, sha256Oid, hash, 2n, { wrongSidSerial: true });
    const resBadSid = Rfc3161TimestampClient.verifyToken(badSidToken, payload, {
      trustAnchors: [tsaGood.cert],
    });
    expect(resBadSid.valid).toBe(false);

    // 3) Missing TSA EKU id-kp-timeStamping -> rejected
    const tsaNoEku = createTsaCert({ includeEku: false });
    const noEkuToken = buildToken(tsaNoEku, sha256Oid, hash, 3n);
    const resNoEku = Rfc3161TimestampClient.verifyToken(noEkuToken, payload, {
      trustAnchors: [tsaNoEku.cert],
    });
    expect(resNoEku.valid).toBe(false);
    expect(resNoEku.warnings.some((w) => w.includes("id-kp-timeStamping"))).toBe(true);

    // 4) Caller-supplied hashAlgorithm mismatch in verifyTokenForHash -> rejected
    const validToken = buildToken(tsaGood, sha256Oid, hash, 4n);
    const resWrongAlg = Rfc3161TimestampClient.verifyTokenForHash(validToken, hash, {
      hashAlgorithm: "SHA384",
      trustAnchors: [tsaGood.cert],
    });
    expect(resWrongAlg.valid).toBe(false);
    expect(tryMapHashOid(sha256Oid)).toBe("SHA256");
  });
});
