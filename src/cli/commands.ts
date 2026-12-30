import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { AsyncSecureLog } from "../async/asyncSecureLog.js";
import { DefaultFrameFormat } from "../core/frameFormat.js";
import { fixedTimeEquals, Sha256MmrHasher } from "../core/hasher.js";
import { MerkleMountainRange } from "../core/mmr.js";
import { MmrPosition } from "../core/mmrPosition.js";
import { SecureLog } from "../core/secureLog.js";
import { InMemoryMmrStore } from "../core/store.js";
import { FileMmrStore } from "../node/fileMmrStore.js";
import {
  buildNodeStandardAttributes,
  loadTrustAnchorsFromPemFile,
  LocalSignerFactory,
  LocalVerifierFactory,
  readEvidenceRecordFile,
  readSignedSnapshotFile,
  writeEvidenceRecordFile,
  writeSignedSnapshotFile,
} from "../node/io.js";
import { EvidenceRecord } from "../signing/ers/evidenceRecord.js";
import { NobleLocalSigner } from "../signing/localSigner.js";
import { Rfc3161TimestampClient } from "../signing/rfc3161.js";
import {
  parseHashName,
  SignatureAlgorithm,
  SignatureAlgorithmInfo,
} from "../signing/signatureAlgorithm.js";
import { SignedSnapshot } from "../signing/signedSnapshot.js";
import { compareOrdinal } from "../signing/snapshotRecord.js";
import { SnapshotSigner } from "../signing/snapshotSigner.js";
import { SnapshotVerifier, type VerificationResult } from "../signing/snapshotVerifier.js";
import {
  CliArgError,
  getOption,
  hasFlag,
  positional,
  requiredOption,
  toHexUpper,
} from "./cliArgs.js";
import {
  type ErsVerifyJsonResult,
  type InfoJsonResult,
  type SnapshotCheckJson,
  type VerifyJsonResult,
  type VerifySnapshotJsonResult,
  writeJson,
} from "./jsonOutput.js";

export interface CliIo {
  stdout: NodeJS.WritableStream;
  stderr: NodeJS.WritableStream;
}

const defaultIo: CliIo = { stdout: process.stdout, stderr: process.stderr };

function logInfo(args: string[], io: CliIo, msg: string): void {
  if (hasFlag(args, "--quiet") || hasFlag(args, "--json")) return;
  io.stderr.write(msg + "\n");
}

function logWarn(args: string[], io: CliIo, msg: string): void {
  if (hasFlag(args, "--json")) return;
  io.stderr.write(`WARN: ${msg}\n`);
}

export function runInfo(args: string[], io: CliIo = defaultIo): number {
  const dir = positional(args, 0);
  if (!dir) {
    io.stderr.write("Usage: vmmr info DIR [--json]\n");
    return 2;
  }
  const json = hasFlag(args, "--json");
  const log = SecureLog.open(dir);
  try {
    const snap = log.currentSnapshot();
    if (json) {
      const res: InfoJsonResult = {
        Command: "info",
        Directory: dir,
        Entries: Number(log.entryCount),
        MmrSize: Number(snap.mmrSize),
        LeafCount: Number(snap.leafCount),
        FrameFormat: log.frameFormat.name,
        Root: toHexUpper(snap.root),
      };
      writeJson(res, io.stdout);
      return 0;
    }

    io.stdout.write(`Directory  : ${dir}\n`);
    io.stdout.write(`Entries    : ${log.entryCount}\n`);
    io.stdout.write(`MMR size   : ${snap.mmrSize}\n`);
    io.stdout.write(`Leaf count : ${snap.leafCount}\n`);
    io.stdout.write(`Root       : ${toHexUpper(snap.root)}\n`);
    return 0;
  } finally {
    log.close();
  }
}

export function runVerify(args: string[], io: CliIo = defaultIo): number {
  const dir = positional(args, 0);
  if (!dir) {
    io.stderr.write(
      "Usage: vmmr verify DIR [--snapshot FILE] [--public-key PEM] [--tsa-trust PEM] [--signer-trust PEM] [--check-revocation] [--json]\n",
    );
    return 2;
  }

  const snapshotPath = getOption(args, "--snapshot");
  const pubKeyPath = getOption(args, "--public-key");
  const tsaTrustPath = getOption(args, "--tsa-trust");
  const signerTrustPath = getOption(args, "--signer-trust");
  SignatureAlgorithmInfo.parsePqcBackend(getOption(args, "--pqc-backend") ?? "auto");
  const checkRev = hasFlag(args, "--check-revocation");
  const json = hasFlag(args, "--json");

  const log = SecureLog.open(dir);
  try {
    logInfo(
      args,
      io,
      `Verifying ${dir} (${log.entryCount} entries, MMR size ${log.mmrSize})`,
    );

    const warnings: string[] = [];
    let bad = 0n;
    let checked = 0n;
    const total = log.entryCount;

    for (let i = 0n; i < total; i++) {
      if (!log.verifyEntry(i)) {
        warnings.push(`leaf ${i}: hash mismatch`);
        bad++;
      }
      checked++;
    }

    const internalOk = log.verifyInternalConsistency();
    if (!internalOk) warnings.push("internal node hash mismatch in mmr.dat");

    const localRoot = log.computeRoot();

    let snapJson: SnapshotCheckJson | undefined;
    let snapOk = true;
    if (snapshotPath) {
      const signed = readSignedSnapshotFile(snapshotPath);
      const rootMatch =
        signed.record.mmrSize === log.mmrSize && fixedTimeEquals(signed.record.root, localRoot);
      if (!rootMatch) {
        warnings.push("snapshot root/size mismatch");
        snapOk = false;
      }

      let v: VerificationResult | undefined;
      if (pubKeyPath) {
        const verifier = LocalVerifierFactory.loadFromPem(
          pubKeyPath,
          signed.localSignatureAlgorithmOid,
        );
        const tsaTrust = tsaTrustPath
          ? loadTrustAnchorsFromPemFile(tsaTrustPath)
          : null;
        const signerTrust = signerTrustPath
          ? loadTrustAnchorsFromPemFile(signerTrustPath)
          : null;
        v = SnapshotVerifier.verify(signed, verifier, {
          tsaTrustAnchors: tsaTrust,
          checkTsaRevocation: checkRev,
          signerTrustAnchors: signerTrust,
          checkSignerRevocation: checkRev,
        });
        warnings.push(...v.warnings);
        snapOk = snapOk && v.overallValid;
      } else {
        warnings.push("no --public-key given; signature not checked");
      }

      snapJson = {
        File: snapshotPath,
        RootMatches: rootMatch,
        LocalSignatureValid: v?.localSignatureValid ?? false,
        LocalSignatureAlgorithmOid: signed.localSignatureAlgorithmOid,
        Rfc3161TokenPresent: v?.rfc3161TokenPresent ?? signed.rfc3161Token !== null,
        Rfc3161TokenValid: v?.rfc3161TokenValid ?? false,
        Rfc3161Timestamp: v?.rfc3161Timestamp?.toISOString(),
        Rfc3161SignerSubject: v?.rfc3161Signer?.subject,
        SignerCertificatePresent: v?.signerCertificatePresent ?? false,
        SignerCertificateValidAtSignTime: v?.signerCertificateValidAtSignTime ?? true,
        SignerCertificateTrusted: v?.signerCertificateTrusted ?? true,
        SignerCertificateNotBefore: v?.signerCertificateNotBefore?.toISOString(),
        SignerCertificateNotAfter: v?.signerCertificateNotAfter?.toISOString(),
      };
    }

    const overallOk = bad === 0n && internalOk && snapOk;
    if (json) {
      const res: VerifyJsonResult = {
        Command: "verify",
        Directory: dir,
        EntriesChecked: Number(checked),
        EntriesFailed: Number(bad),
        InternalConsistency: internalOk,
        RecomputedRoot: toHexUpper(localRoot),
        SnapshotCheck: snapJson,
        Verified: overallOk,
        Warnings: warnings,
      };
      writeJson(res, io.stdout);
    } else {
      logInfo(args, io, `Per-leaf check: ${checked - bad}/${checked} ok`);
      logInfo(args, io, `Internal node check: ${internalOk ? "ok" : "FAIL"}`);
      logInfo(args, io, `Recomputed root: ${toHexUpper(localRoot)}`);
      for (const w of warnings) logWarn(args, io, w);
      logInfo(args, io, overallOk ? "VERIFIED OK" : "VERIFICATION FAILED");
    }

    return overallOk ? 0 : 1;
  } finally {
    log.close();
  }
}

export async function runSign(args: string[], io: CliIo = defaultIo): Promise<number> {
  const dir = positional(args, 0);
  if (!dir) {
    io.stderr.write(
      "Usage: vmmr sign DIR --key PEM [--cert PEM] [--signer-id ID] [--algorithm NAME] [--tsa URL] [--out FILE] [--public-key PEM] [--standard-attrs] [--operator ID] [--build-hash HASH] [--attr KEY=VALUE]*\n",
    );
    return 2;
  }

  const keyPath = requiredOption(args, "--key");
  const certPath = getOption(args, "--cert");
  const signerId = getOption(args, "--signer-id") ?? os.hostname();
  const algName = getOption(args, "--algorithm");
  const tsaUrl = getOption(args, "--tsa");
  const outPath = getOption(args, "--out") ?? path.join(dir, "snapshot.bin");
  const pubKey = getOption(args, "--public-key");
  SignatureAlgorithmInfo.parsePqcBackend(getOption(args, "--pqc-backend") ?? "auto");

  const stdAttrs = hasFlag(args, "--standard-attrs");
  const opId = getOption(args, "--operator");
  const bh = getOption(args, "--build-hash");
  const attrs = buildAttributes(args, stdAttrs, opId, bh);

  const log = SecureLog.open(dir);
  try {
    const snap = log.currentSnapshot();
    logInfo(args, io, `Snapshot: size=${snap.mmrSize} leaves=${snap.leafCount}`);
    logInfo(args, io, `Root    : ${toHexUpper(snap.root)}`);

    const parsedAlg = algName ? SignatureAlgorithmInfo.parseName(algName) : null;
    const signer = LocalSignerFactory.loadFromPem(keyPath, pubKey, certPath, parsedAlg);
    logInfo(args, io, `Signing with OID ${signer.algorithmOid}`);

    const tsa = tsaUrl ? new Rfc3161TimestampClient(tsaUrl) : null;
    const snapshotSigner = new SnapshotSigner(signer, tsa);
    const signed = await snapshotSigner.sign(snap, signerId, { attributes: attrs });
    writeSignedSnapshotFile(signed, outPath);

    logInfo(args, io, `Wrote signed snapshot to ${outPath} (${fs.statSync(outPath).size} bytes)`);
    return 0;
  } finally {
    log.close();
  }
}

function buildAttributes(
  args: string[],
  stdAttrs: boolean,
  opId?: string,
  buildHash?: string,
): Record<string, string> | null {
  const dict: Record<string, string> = {};
  if (stdAttrs) {
    Object.assign(dict, buildNodeStandardAttributes({ operatorId: opId, buildHash }));
  } else {
    if (opId !== undefined) dict.operator = opId;
    if (buildHash !== undefined) dict.build_hash = buildHash;
  }

  for (let i = 0; i < args.length - 1; i++) {
    if (args[i] === "--attr") {
      const spec = args[i + 1];
      const eq = spec.indexOf("=");
      if (eq <= 0) throw new CliArgError(`--attr must be KEY=VALUE, got '${spec}'`);
      dict[spec.slice(0, eq)] = spec.slice(eq + 1);
    }
  }
  return Object.keys(dict).length === 0 ? null : dict;
}

export function runVerifySnapshot(args: string[], io: CliIo = defaultIo): number {
  const filePath = positional(args, 0);
  if (!filePath) {
    io.stderr.write(
      "Usage: vmmr verify-snapshot FILE --public-key PEM [--tsa-trust PEM] [--signer-trust PEM] [--check-revocation] [--json]\n",
    );
    return 2;
  }

  const pubKeyPath = requiredOption(args, "--public-key");
  const tsaTrustPath = getOption(args, "--tsa-trust");
  const signerTrustPath = getOption(args, "--signer-trust");
  SignatureAlgorithmInfo.parsePqcBackend(getOption(args, "--pqc-backend") ?? "auto");
  const checkRev = hasFlag(args, "--check-revocation");
  const json = hasFlag(args, "--json");

  const signed = readSignedSnapshotFile(filePath);
  const verifier = LocalVerifierFactory.loadFromPem(pubKeyPath, signed.localSignatureAlgorithmOid);
  const tsaTrust = tsaTrustPath
    ? loadTrustAnchorsFromPemFile(tsaTrustPath)
    : null;
  const signerTrust = signerTrustPath
    ? loadTrustAnchorsFromPemFile(signerTrustPath)
    : null;

  const v = SnapshotVerifier.verify(signed, verifier, {
    tsaTrustAnchors: tsaTrust,
    checkTsaRevocation: checkRev,
    signerTrustAnchors: signerTrust,
    checkSignerRevocation: checkRev,
  });

  const algName = SignatureAlgorithmInfo.fromOid(signed.localSignatureAlgorithmOid);

  if (json) {
    const res: VerifySnapshotJsonResult = {
      Command: "verify-snapshot",
      File: filePath,
      SignerId: signed.record.signerId,
      CreatedAt: signed.record.createdAt.toISOString(),
      MmrSize: Number(signed.record.mmrSize),
      LeafCount: Number(signed.record.leafCount),
      Root: toHexUpper(signed.record.root),
      LocalSignatureAlgorithmOid: signed.localSignatureAlgorithmOid,
      LocalSignatureAlgorithmName: algName,
      LocalSignatureValid: v.localSignatureValid,
      Rfc3161TokenPresent: v.rfc3161TokenPresent,
      Rfc3161TokenValid: v.rfc3161TokenValid,
      Rfc3161Timestamp: v.rfc3161Timestamp?.toISOString(),
      Rfc3161SignerSubject: v.rfc3161Signer?.subject,
      SignerCertificatePresent: v.signerCertificatePresent,
      SignerCertificateValidAtSignTime: v.signerCertificateValidAtSignTime,
      SignerCertificateTrusted: v.signerCertificateTrusted,
      SignerCertificateNotBefore: v.signerCertificateNotBefore?.toISOString(),
      SignerCertificateNotAfter: v.signerCertificateNotAfter?.toISOString(),
      Attributes: signed.record.attributes ? { ...signed.record.attributes } : undefined,
      Verified: v.overallValid,
      Warnings: v.warnings,
    };
    writeJson(res, io.stdout);
  } else {
    logInfo(args, io, `Snapshot signer  : ${signed.record.signerId}`);
    logInfo(args, io, `Created at       : ${signed.record.createdAt.toISOString()}`);
    logInfo(args, io, `MMR size / leaves: ${signed.record.mmrSize} / ${signed.record.leafCount}`);
    logInfo(args, io, `Root             : ${toHexUpper(signed.record.root)}`);
    logInfo(args, io, `Local sig alg    : ${algName ?? "unknown"} (${signed.localSignatureAlgorithmOid})`);
    logInfo(args, io, `Local signature  : ${v.localSignatureValid ? "OK" : "FAIL"}`);
    if (signed.record.attributes) {
      const keys = Object.keys(signed.record.attributes).sort(compareOrdinal);
      if (keys.length > 0) {
        logInfo(args, io, "Audit attributes:");
        for (const k of keys) logInfo(args, io, `  ${k} = ${signed.record.attributes[k]}`);
      }
    }
    for (const w of v.warnings) logWarn(args, io, w);
    logInfo(args, io, v.overallValid ? "VERIFIED OK" : "VERIFICATION FAILED");
  }

  return v.overallValid ? 0 : 1;
}

export function runKeygen(args: string[], io: CliIo = defaultIo): number {
  const privPath = requiredOption(args, "--out");
  const pubPath = getOption(args, "--pub");
  const algName = getOption(args, "--algorithm") ?? "ecdsa-p256";
  SignatureAlgorithmInfo.parsePqcBackend(getOption(args, "--pqc-backend") ?? "auto");

  const alg = SignatureAlgorithmInfo.parseName(algName);
  const signer = LocalSignerFactory.generate(alg);

  io.stdout.write(`Generating ${alg} keypair (NobleLocalSigner) ...\n`);
  fs.writeFileSync(privPath, signer.exportPrivateKeyPem(), {
    encoding: "utf8",
    mode: process.platform === "win32" ? undefined : 0o600,
  });
  io.stdout.write(`Wrote private key to ${privPath}\n`);
  if (pubPath) {
    fs.writeFileSync(pubPath, signer.exportPublicKeyPem(), "utf8");
    io.stdout.write(`Wrote public  key to ${pubPath}\n`);
  }
  return 0;
}

export async function runErs(args: string[], io: CliIo = defaultIo): Promise<number> {
  if (args.length === 0) {
    io.stdout.write(
      "ers create   SNAPSHOT [--tsa URL] --out ER_FILE [--hash sha256]\n" +
        "ers renew-ts ER_FILE  --tsa URL --out ER_FILE\n" +
        "ers renew-hash ER_FILE --tsa URL --hash sha512 --data SNAPSHOT --out ER_FILE\n" +
        "ers verify   ER_FILE  --data SNAPSHOT [--tsa-trust PEM] [--check-revocation] [--json]\n",
    );
    return 2;
  }

  const sub = args[0];
  const rest = args.slice(1);

  switch (sub) {
    case "create": {
      const snapshotPath = positional(rest, 0);
      if (!snapshotPath) {
        io.stderr.write("ers create SNAPSHOT --out ER_FILE [--tsa URL] [--hash sha256]\n");
        return 2;
      }
      const outPath = requiredOption(rest, "--out");
      const tsaUrl = getOption(rest, "--tsa");
      const hashAlg = parseHashName(getOption(rest, "--hash") ?? "sha256");

      const signed = readSignedSnapshotFile(snapshotPath);
      let er: EvidenceRecord;
      if (signed.rfc3161Token && !tsaUrl) {
        er = EvidenceRecord.fromSignedSnapshot(signed, hashAlg);
      } else {
        if (!tsaUrl) {
          io.stderr.write("Snapshot has no embedded RFC 3161 token; pass --tsa URL.\n");
          return 2;
        }
        const tsa = new Rfc3161TimestampClient(tsaUrl);
        er = await EvidenceRecord.create(signed.record.toCanonicalBytes(), tsa, hashAlg);
      }
      writeEvidenceRecordFile(er, outPath);
      logInfo(rest, io, `Wrote EvidenceRecord to ${outPath} (${fs.statSync(outPath).size} bytes)`);
      return 0;
    }

    case "renew-ts": {
      const erPath = positional(rest, 0);
      if (!erPath) {
        io.stderr.write("ers renew-ts ER_FILE --tsa URL --out ER_FILE\n");
        return 2;
      }
      const tsaUrl = requiredOption(rest, "--tsa");
      const outPath = requiredOption(rest, "--out");
      const er = readEvidenceRecordFile(erPath);
      const tsa = new Rfc3161TimestampClient(tsaUrl);
      const renewed = await er.renewTimestamp(tsa);
      writeEvidenceRecordFile(renewed, outPath);
      return 0;
    }

    case "renew-hash": {
      const erPath = positional(rest, 0);
      if (!erPath) {
        io.stderr.write(
          "ers renew-hash ER_FILE --tsa URL --hash NAME --data SNAPSHOT --out ER_FILE\n",
        );
        return 2;
      }
      const tsaUrl = requiredOption(rest, "--tsa");
      const hashAlg = parseHashName(requiredOption(rest, "--hash"));
      const dataPath = requiredOption(rest, "--data");
      const outPath = requiredOption(rest, "--out");

      const er = readEvidenceRecordFile(erPath);
      const signed = readSignedSnapshotFile(dataPath);
      const tsa = new Rfc3161TimestampClient(tsaUrl);
      const renewed = await er.renewHashAlgorithm(signed.record.toCanonicalBytes(), hashAlg, tsa);
      writeEvidenceRecordFile(renewed, outPath);
      return 0;
    }

    case "verify": {
      const erPath = positional(rest, 0);
      if (!erPath) {
        io.stderr.write(
          "ers verify ER_FILE --data SNAPSHOT [--tsa-trust PEM] [--check-revocation] [--json]\n",
        );
        return 2;
      }
      const dataPath = requiredOption(rest, "--data");
      const tsaTrustPath = getOption(rest, "--tsa-trust");
      const checkRev = hasFlag(rest, "--check-revocation");
      const json = hasFlag(rest, "--json");

      const er = readEvidenceRecordFile(erPath);
      const signed = readSignedSnapshotFile(dataPath);
      const tsaTrust = tsaTrustPath
        ? loadTrustAnchorsFromPemFile(tsaTrustPath)
        : null;

      const { valid, details } = er.verify(signed.record.toCanonicalBytes(), {
        trustAnchors: tsaTrust,
        checkRevocation: checkRev,
      });

      if (json) {
        const res: ErsVerifyJsonResult = {
          Command: "ers verify",
          File: erPath,
          Data: dataPath,
          ChainCount: er.chains.length,
          DigestAlgorithmOids: [...er.digestAlgorithmOids],
          ArchiveTimeStamps: details.map((d) => ({
            ChainIndex: d.chainIndex,
            AtsIndex: d.atsIndex,
            Timestamp: d.timestamp?.toISOString(),
            Valid: d.valid,
            Warnings: d.warnings,
          })),
          Verified: valid,
        };
        writeJson(res, io.stdout);
      } else {
        logInfo(rest, io, valid ? "VERIFIED OK" : "VERIFICATION FAILED");
      }
      return valid ? 0 : 1;
    }

    default:
      io.stderr.write(`Unknown ers subcommand: ${sub}\n`);
      return 2;
  }
}

export async function runSelfTest(io: CliIo = defaultIo): Promise<number> {
  const assert = (cond: boolean, msg: string) => {
    if (!cond) throw new Error(`assertion failed: ${msg}`);
  };
  const tamper = (data: Uint8Array): Uint8Array => {
    const c = Uint8Array.from(data);
    c[0] ^= 0xff;
    return c;
  };
  const tempDir = (tag: string): string => fs.mkdtempSync(path.join(os.tmpdir(), `vmmr-${tag}-`));

  try {
    io.stdout.write("[1] Position math\n");
    const expectedH = [0, 0, 1, 0, 0, 1, 2, 0, 0, 1, 0, 0, 1, 2, 3];
    for (let i = 0; i < expectedH.length; i++) {
      assert(MmrPosition.height(BigInt(i + 1)) === expectedH[i], `height(${i + 1})`);
    }
    const p11 = MmrPosition.peaks(11n);
    assert(p11.length === 3 && p11[0] === 7n && p11[1] === 10n && p11[2] === 11n, "Peaks(11)");

    io.stdout.write("[2] Basic MMR & proofs\n");
    const hasher = new Sha256MmrHasher();
    const store = new InMemoryMmrStore(hasher.hashSize);
    const mmr = new MerkleMountainRange(store, hasher);
    const rootBySize = new Map<bigint, Uint8Array>();
    for (let i = 0; i < 19; i++) {
      const r = mmr.append(Buffer.from(`item-${i}`, "utf8"));
      rootBySize.set(r.newSize, r.root);
    }
    const root = mmr.computeRoot();
    for (let li = 0n; li < 19n; li++) {
      assert(MerkleMountainRange.verifyInclusionProof(hasher, mmr.createInclusionProof(li), root), `proof[${li}]`);
    }
    const sizes = [...rootBySize.keys()];
    for (let i = 0; i < sizes.length; i++) {
      for (let j = i; j < sizes.length; j++) {
        const cp = mmr.createConsistencyProof(sizes[i], sizes[j]);
        assert(
          MerkleMountainRange.verifyConsistencyProof(hasher, cp, rootBySize.get(sizes[i])!, rootBySize.get(sizes[j])!),
          `consistency ${sizes[i]} -> ${sizes[j]}`,
        );
      }
    }
    mmr.close();

    io.stdout.write("[3] File persistence & crash recovery\n");
    const dir1 = tempDir("mmr");
    try {
      const file = path.join(dir1, "mmr.dat");
      let root1: Uint8Array;
      {
        const s = FileMmrStore.open(file, hasher.hashSize);
        const m = new MerkleMountainRange(s, hasher);
        for (let i = 0; i < 11; i++) m.append(Buffer.from(`persist-${i}`));
        root1 = m.computeRoot();
        m.close();
      }
      fs.appendFileSync(file, Buffer.from([0x42]));
      {
        const s = FileMmrStore.open(file, hasher.hashSize);
        const m = new MerkleMountainRange(s, hasher);
        assert(m.leafCount === 11n && fixedTimeEquals(m.computeRoot(), root1), "post-crash recovery");
        m.close();
      }
    } finally {
      fs.rmSync(dir1, { recursive: true, force: true });
    }

    io.stdout.write("[4] SecureLog, AsyncSecureLog & ReplayProtection\n");
    const dir2 = tempDir("slog");
    try {
      const alog = AsyncSecureLog.open(dir2, { channelCapacity: 256, maxBatchSize: 64 });
      const promises = [];
      for (let i = 0; i < 500; i++) {
        promises.push(alog.enqueue(Buffer.from(`async-${i}`)));
      }
      await alog.flush();
      const results = await Promise.all(promises);
      assert(alog.entryCount === 500n, "async entry count");
      const lastRoot = results[results.length - 1].root;
      await alog.close();

      const slog = SecureLog.open(dir2);
      assert(slog.entryCount === 500n && fixedTimeEquals(slog.computeRoot(), lastRoot), "reopen root");
      assert(slog.frameFormat.formatId === DefaultFrameFormat.ID, "default frame format");
      const r1 = slog.append("first", { producerId: "cp42", producerSequence: 100n });
      const r2 = slog.append("retry", { producerId: "cp42", producerSequence: 100n });
      assert(r1.leafIndex === r2.leafIndex && slog.entryCount === 501n, "replay idempotent");
      slog.close();
    } finally {
      fs.rmSync(dir2, { recursive: true, force: true });
    }

    io.stdout.write("[5] Snapshot signing (ECDSA, Ed25519, ML-DSA-65, SLH-DSA-SHA2-128f)\n");
    const snap = { mmrSize: 7n, leafCount: 4n, root: new Uint8Array(32).fill(0xab) };
    for (const alg of [
      SignatureAlgorithm.EcdsaP256Sha256,
      SignatureAlgorithm.Ed25519,
      SignatureAlgorithm.MlDsa65,
      SignatureAlgorithm.SlhDsaSha2_128f,
    ]) {
      const signer = NobleLocalSigner.generate(alg);
      const ss = new SnapshotSigner(signer);
      const signed = await ss.sign(snap, "selftest@vanaheimr", {
        attributes: { operator: "alice", host: "cp42" },
      });
      const parsed = SignedSnapshot.parse(signed.serialize());
      const v = SnapshotVerifier.verify(parsed, signer.toVerifier());
      assert(v.overallValid, `${alg} verify`);
      const bad = new SignedSnapshot({
        record: parsed.record,
        rfc3161Token: parsed.rfc3161Token,
        localSignatureAlgorithmOid: parsed.localSignatureAlgorithmOid,
        localSignature: tamper(parsed.localSignature),
        signerCertificateDer: parsed.signerCertificateDer,
      });
      assert(!SnapshotVerifier.verify(bad, signer.toVerifier()).localSignatureValid, `${alg} tamper`);
    }

    io.stdout.write("[6] ERS encoding roundtrip\n");
    const fakeToken = new Uint8Array([0x04, 0x04, 0xde, 0xad, 0xbe, 0xef]);
    const er = new EvidenceRecord(
      [{ archiveTimeStamps: [{ timeStampToken: fakeToken }] }],
      [EvidenceRecord.oidForHashAlg("SHA256")],
    );
    const rt = EvidenceRecord.decode(er.encode());
    assert(rt.chains.length === 1 && fixedTimeEquals(rt.chains[0].archiveTimeStamps[0].timeStampToken, fakeToken), "ERS roundtrip");

    io.stdout.write("\nAll tests passed.\n");
    return 0;
  } catch (err) {
    io.stderr.write(`\nFAILED: ${(err as Error).message}\n`);
    return 1;
  }
}
