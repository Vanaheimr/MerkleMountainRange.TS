import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { AsyncSecureLog } from "../async/asyncSecureLog.js";
import { DefaultFrameFormat } from "../core/frameFormat.js";
import { fixedTimeEquals, Sha256MmrHasher } from "../core/hasher.js";
import { MerkleMountainRange } from "../core/mmr.js";
import { MmrPosition } from "../core/mmrPosition.js";
import { RotatingSecureLog, SegmentGenesisAnchor } from "../core/rotatingSecureLog.js";
import { SecureLog } from "../core/secureLog.js";
import { InMemoryMmrStore, InvalidDataError, NotSupportedError } from "../core/store.js";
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
import { buildHybridPreImage, NobleLocalSigner } from "../signing/localSigner.js";
import { Rfc3161TimestampClient } from "../signing/rfc3161.js";
import {
  parseHashName,
  SignatureAlgorithm,
  SignatureAlgorithmInfo,
} from "../signing/signatureAlgorithm.js";
import { SignedSnapshot } from "../signing/signedSnapshot.js";
import { compareOrdinal, SnapshotRecord } from "../signing/snapshotRecord.js";
import { SnapshotSigner } from "../signing/snapshotSigner.js";
import { SnapshotVerifier, type VerificationResult } from "../signing/snapshotVerifier.js";
import {
  CliArgError,
  extractCommand,
  getOption,
  hasFlag,
  positional,
  requiredOption,
  toHexUpper,
} from "./cliArgs.js";
import {
  type AppendJsonResult,
  type CheckVectorsJsonResult,
  type ConsistencyProofJson,
  type ErsVerifyJsonResult,
  type InclusionProofJson,
  type InfoJsonResult,
  type SnapshotCheckJson,
  type VerifyChainJsonResult,
  type VerifyConsistencyProofJsonResult,
  type VerifyInclusionProofJsonResult,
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

function parseInt64(raw: string, flagName: string): bigint {
  if (!/^-?\d+$/.test(raw.trim())) {
    throw new CliArgError(`Invalid int64 value for ${flagName}: '${raw}'`);
  }
  const v = BigInt(raw.trim());
  if (v < -(1n << 63n) || v > (1n << 63n) - 1n) {
    throw new CliArgError(`Value for ${flagName} out of signed 64-bit range: '${raw}'`);
  }
  return v;
}

export function runInfo(args: string[], io: CliIo = defaultIo): number {
  const dir = positional(args, 0);
  if (!dir) {
    io.stderr.write("Usage: vmmr info DIR [--json]\n");
    return 2;
  }
  const json = hasFlag(args, "--json");
  const log = SecureLog.openReadOnly(dir);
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

export function runAppend(args: string[], io: CliIo = defaultIo): number {
  const dir = positional(args, 0);
  if (!dir) {
    io.stderr.write(
      "Usage: vmmr append DIR --data UTF8 [--producer ID --seq INT64] [--json]\n",
    );
    return 2;
  }
  const data = requiredOption(args, "--data");
  const producer = getOption(args, "--producer");
  const seqStr = getOption(args, "--seq");
  const json = hasFlag(args, "--json");

  if (seqStr !== undefined && producer === undefined) {
    throw new CliArgError("--seq requires --producer");
  }
  const appendOpts =
    producer !== undefined
      ? {
          producerId: producer,
          producerSequence: seqStr !== undefined ? parseInt64(seqStr, "--seq") : 0n,
        }
      : undefined;

  const log = SecureLog.open(dir);
  try {
    const res = log.append(data, appendOpts);
    const snap = log.currentSnapshot();
    if (json) {
      const payload: AppendJsonResult = {
        Command: "append",
        Directory: dir,
        LeafIndex: Number(res.leafIndex),
        LeafPosition: Number(res.leafPosition),
        MmrSize: Number(snap.mmrSize),
        LeafCount: Number(snap.leafCount),
        Root: toHexUpper(snap.root),
      };
      writeJson(payload, io.stdout);
      return 0;
    }

    io.stdout.write(`LeafIndex    : ${res.leafIndex}\n`);
    io.stdout.write(`LeafPosition : ${res.leafPosition}\n`);
    io.stdout.write(`MMR size     : ${snap.mmrSize}\n`);
    io.stdout.write(`Leaf count   : ${snap.leafCount}\n`);
    io.stdout.write(`Root         : ${toHexUpper(snap.root)}\n`);
    return 0;
  } finally {
    log.close();
  }
}

export function runVerify(args: string[], io: CliIo = defaultIo): number {
  const dir = positional(args, 0);
  if (!dir) {
    io.stderr.write(
      "Usage: vmmr verify DIR [--recover] [--snapshot FILE] [--public-key PEM] [--tsa-trust PEM] [--signer-trust PEM] [--check-revocation] [--json]\n",
    );
    return 2;
  }

  const snapshotPath = getOption(args, "--snapshot");
  const pubKeyPath = getOption(args, "--public-key");
  const tsaTrustPath = getOption(args, "--tsa-trust");
  const signerTrustPath = getOption(args, "--signer-trust");
  SignatureAlgorithmInfo.parsePqcBackend(getOption(args, "--pqc-backend") ?? "auto");
  const checkRev = hasFlag(args, "--check-revocation");
  const recover = hasFlag(args, "--recover");
  const json = hasFlag(args, "--json");

  if (checkRev) {
    throw new NotSupportedError(
      "Certificate revocation checking (CRL/OCSP) is not supported in pure TypeScript.",
    );
  }

  const log = recover ? SecureLog.open(dir) : SecureLog.openReadOnly(dir);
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

function parseHexBytes(raw: string, label: string, fromCliArg: boolean): Uint8Array {
  const cleaned = raw.trim();
  if (cleaned.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(cleaned)) {
    const msg = `Invalid hex string for ${label}: '${raw}'`;
    throw fromCliArg ? new CliArgError(msg) : new InvalidDataError(msg);
  }
  return new Uint8Array(Buffer.from(cleaned, "hex"));
}

function parseProofInt(value: unknown, field: string): bigint {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0) {
    throw new InvalidDataError(`Invalid or missing non-negative integer field '${field}' in proof JSON.`);
  }
  return BigInt(value);
}

function parseProofHexArray(value: unknown, field: string): Uint8Array[] {
  if (!Array.isArray(value)) {
    throw new InvalidDataError(`Invalid or missing array field '${field}' in proof JSON.`);
  }
  return value.map((item, idx) => {
    if (typeof item !== "string") {
      throw new InvalidDataError(`Expected hex string at '${field}[${idx}]' in proof JSON.`);
    }
    return parseHexBytes(item, `${field}[${idx}]`, false);
  });
}

export function runProve(args: string[], io: CliIo = defaultIo): number {
  const dir = positional(args, 0);
  if (!dir) {
    io.stderr.write(
      "Usage:\n" +
        "  vmmr prove DIR --leaf INDEX [--at-size SIZE] [--out FILE] [--json]\n" +
        "  vmmr prove DIR --consistency --from-size OLD_SIZE [--to-size NEW_SIZE] [--out FILE] [--json]\n",
    );
    return 2;
  }

  const isConsistency = hasFlag(args, "--consistency");
  const outPath = getOption(args, "--out");
  const json = hasFlag(args, "--json");

  let leafIndex: bigint | undefined;
  let atSize: bigint | undefined;
  let fromSize: bigint | undefined;
  let toSize: bigint | undefined;

  if (isConsistency) {
    if (getOption(args, "--leaf") !== undefined || getOption(args, "--at-size") !== undefined) {
      throw new CliArgError("--consistency cannot be combined with --leaf or --at-size");
    }
    fromSize = parseInt64(requiredOption(args, "--from-size"), "--from-size");
    if (fromSize < 0n) throw new CliArgError("--from-size must be >= 0");
    const toSizeRaw = getOption(args, "--to-size");
    if (toSizeRaw !== undefined) {
      toSize = parseInt64(toSizeRaw, "--to-size");
      if (toSize < 0n) throw new CliArgError("--to-size must be >= 0");
    }
  } else {
    if (getOption(args, "--from-size") !== undefined || getOption(args, "--to-size") !== undefined) {
      throw new CliArgError("--from-size and --to-size require --consistency");
    }
    leafIndex = parseInt64(requiredOption(args, "--leaf"), "--leaf");
    if (leafIndex < 0n) throw new CliArgError("--leaf must be >= 0");
    const atSizeRaw = getOption(args, "--at-size");
    if (atSizeRaw !== undefined) {
      atSize = parseInt64(atSizeRaw, "--at-size");
      if (atSize < 0n) throw new CliArgError("--at-size must be >= 0");
    }
  }

  const log = SecureLog.openReadOnly(dir);
  try {
    let doc: InclusionProofJson | ConsistencyProofJson;
    if (isConsistency) {
      const targetNewSize = toSize ?? log.mmrSize;
      const proof = log.createConsistencyProof(fromSize!, targetNewSize);
      const oldRoot = log.computeRoot(proof.oldSize);
      const newRoot = log.computeRoot(proof.newSize);
      doc = {
        Format: "VHRPRF01",
        Type: "consistency",
        OldSize: Number(proof.oldSize),
        NewSize: Number(proof.newSize),
        OldRoot: toHexUpper(oldRoot),
        NewRoot: toHexUpper(newRoot),
        OldPeaks: proof.oldPeaks.map(toHexUpper),
        NewPeaks: proof.newPeaks.map(toHexUpper),
        ClimbHashes: proof.climbHashes.map(toHexUpper),
      };
    } else {
      const targetSize = atSize ?? log.mmrSize;
      const proof = log.createInclusionProof(leafIndex!, targetSize);
      const root = log.computeRoot(proof.mmrSize);
      doc = {
        Format: "VHRPRF01",
        Type: "inclusion",
        LeafIndex: Number(proof.leafIndex),
        LeafPosition: Number(proof.leafPosition),
        MmrSize: Number(proof.mmrSize),
        Root: toHexUpper(root),
        LeafHash: toHexUpper(proof.leafHash),
        Path: proof.path.map(toHexUpper),
        Peaks: proof.peaks.map(toHexUpper),
        PeakIndex: proof.peakIndex,
      };
    }

    if (outPath) {
      fs.writeFileSync(outPath, JSON.stringify(doc, null, 2) + "\n", "utf8");
      if (json) {
        writeJson(doc, io.stdout);
      } else {
        logInfo(args, io, `Wrote ${doc.Type} proof to ${outPath}`);
      }
    } else {
      writeJson(doc, io.stdout);
    }

    return 0;
  } finally {
    log.close();
  }
}

export function runVerifyProof(args: string[], io: CliIo = defaultIo): number {
  const proofPath = positional(args, 0);
  if (!proofPath) {
    io.stderr.write(
      "Usage: vmmr verify-proof PROOF.json [--root HEX] [--old-root HEX] [--new-root HEX] [--json]\n",
    );
    return 2;
  }

  const rootArg = getOption(args, "--root");
  const oldRootArg = getOption(args, "--old-root");
  const newRootArg = getOption(args, "--new-root");
  const json = hasFlag(args, "--json");

  const rawText = fs.readFileSync(proofPath, "utf8");
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new InvalidDataError(`Invalid proof JSON: ${(err as Error).message}`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new InvalidDataError("Proof JSON must be an object.");
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.Format !== "VHRPRF01") {
    throw new InvalidDataError(`Unsupported or missing proof Format: '${String(obj.Format)}'`);
  }

  const hasher = new Sha256MmrHasher();

  if (obj.Type === "inclusion") {
    const leafIndex = parseProofInt(obj.LeafIndex, "LeafIndex");
    const leafPosition = parseProofInt(obj.LeafPosition, "LeafPosition");
    const mmrSize = parseProofInt(obj.MmrSize, "MmrSize");
    if (typeof obj.PeakIndex !== "number" || !Number.isInteger(obj.PeakIndex) || obj.PeakIndex < 0) {
      throw new InvalidDataError("Invalid or missing non-negative integer field 'PeakIndex' in proof JSON.");
    }
    if (typeof obj.LeafHash !== "string") {
      throw new InvalidDataError("Missing 'LeafHash' string in inclusion proof JSON.");
    }
    const leafHash = parseHexBytes(obj.LeafHash, "LeafHash", false);
    const pathHashes = parseProofHexArray(obj.Path, "Path");
    const peaks = parseProofHexArray(obj.Peaks, "Peaks");

    let expectedRoot: Uint8Array;
    if (rootArg !== undefined) {
      expectedRoot = parseHexBytes(rootArg, "--root", true);
    } else if (typeof obj.Root === "string") {
      expectedRoot = parseHexBytes(obj.Root, "Root", false);
    } else {
      throw new InvalidDataError("Inclusion proof JSON missing 'Root' and no --root provided.");
    }

    const verified = MerkleMountainRange.verifyInclusionProof(
      hasher,
      {
        leafIndex,
        leafPosition,
        mmrSize,
        leafHash,
        path: pathHashes,
        peaks,
        peakIndex: obj.PeakIndex,
      },
      expectedRoot,
    );

    if (json) {
      const res: VerifyInclusionProofJsonResult = {
        Command: "verify-proof",
        Type: "inclusion",
        Verified: verified,
        LeafIndex: Number(leafIndex),
        LeafPosition: Number(leafPosition),
        MmrSize: Number(mmrSize),
        ExpectedRoot: toHexUpper(expectedRoot),
      };
      writeJson(res, io.stdout);
    } else {
      logInfo(
        args,
        io,
        `Inclusion proof (leaf=${leafIndex}, pos=${leafPosition}, size=${mmrSize}): ${verified ? "VERIFIED OK" : "VERIFICATION FAILED"}`,
      );
    }
    return verified ? 0 : 1;
  }

  if (obj.Type === "consistency") {
    const oldSize = parseProofInt(obj.OldSize, "OldSize");
    const newSize = parseProofInt(obj.NewSize, "NewSize");
    const oldPeaks = parseProofHexArray(obj.OldPeaks, "OldPeaks");
    const newPeaks = parseProofHexArray(obj.NewPeaks, "NewPeaks");
    const climbHashes = parseProofHexArray(obj.ClimbHashes, "ClimbHashes");

    let expectedOldRoot: Uint8Array;
    if (oldRootArg !== undefined) {
      expectedOldRoot = parseHexBytes(oldRootArg, "--old-root", true);
    } else if (typeof obj.OldRoot === "string") {
      expectedOldRoot = parseHexBytes(obj.OldRoot, "OldRoot", false);
    } else {
      throw new InvalidDataError("Consistency proof JSON missing 'OldRoot' and no --old-root provided.");
    }

    let expectedNewRoot: Uint8Array;
    if (newRootArg !== undefined) {
      expectedNewRoot = parseHexBytes(newRootArg, "--new-root", true);
    } else if (typeof obj.NewRoot === "string") {
      expectedNewRoot = parseHexBytes(obj.NewRoot, "NewRoot", false);
    } else {
      throw new InvalidDataError("Consistency proof JSON missing 'NewRoot' and no --new-root provided.");
    }

    const verified = MerkleMountainRange.verifyConsistencyProof(
      hasher,
      {
        oldSize,
        newSize,
        oldPeaks,
        newPeaks,
        climbHashes,
      },
      expectedOldRoot,
      expectedNewRoot,
    );

    if (json) {
      const res: VerifyConsistencyProofJsonResult = {
        Command: "verify-proof",
        Type: "consistency",
        Verified: verified,
        OldSize: Number(oldSize),
        NewSize: Number(newSize),
        OldRoot: toHexUpper(expectedOldRoot),
        NewRoot: toHexUpper(expectedNewRoot),
      };
      writeJson(res, io.stdout);
    } else {
      logInfo(
        args,
        io,
        `Consistency proof (${oldSize} -> ${newSize}): ${verified ? "VERIFIED OK" : "VERIFICATION FAILED"}`,
      );
    }
    return verified ? 0 : 1;
  }

  throw new InvalidDataError(`Unknown proof Type: '${String(obj.Type)}'`);
}

export function runVerifyChain(args: string[], io: CliIo = defaultIo): number {
  const dir = positional(args, 0);
  if (!dir) {
    io.stderr.write("Usage: vmmr verify-chain ROOT_DIR [--json]\n");
    return 2;
  }
  const json = hasFlag(args, "--json");
  const result = RotatingSecureLog.verifyChainReadOnly(dir);

  if (json) {
    const payload: VerifyChainJsonResult = {
      Command: "verify-chain",
      Directory: dir,
      Verified: result.verified,
      SegmentCount: result.segmentCount,
    };
    writeJson(payload, io.stdout);
  } else {
    logInfo(
      args,
      io,
      `Chain ${dir}: ${result.segmentCount} segment(s) — ${result.verified ? "VERIFIED OK" : "VERIFICATION FAILED"}`,
    );
  }
  return result.verified ? 0 : 1;
}

export async function runSign(args: string[], io: CliIo = defaultIo): Promise<number> {
  const dir = positional(args, 0);
  if (!dir) {
    io.stderr.write(
      "Usage: vmmr sign DIR --key PEM [--cert PEM] [--signer-id ID] [--algorithm NAME] [--tsa URL] [--tsa-hash ALG] [--out FILE] [--public-key PEM] [--standard-attrs] [--operator ID] [--build-hash HASH] [--attr KEY=VALUE]*\n",
    );
    return 2;
  }

  const keyPath = requiredOption(args, "--key");
  const certPath = getOption(args, "--cert");
  const signerId = getOption(args, "--signer-id") ?? os.hostname();
  const algName = getOption(args, "--algorithm");
  const tsaUrl = getOption(args, "--tsa");
  const tsaHashName = getOption(args, "--tsa-hash");
  const outPath = getOption(args, "--out") ?? path.join(dir, "snapshot.bin");
  const pubKey = getOption(args, "--public-key");
  SignatureAlgorithmInfo.parsePqcBackend(getOption(args, "--pqc-backend") ?? "auto");

  const tsaHashAlg = tsaHashName ? parseHashName(tsaHashName) : "SHA256";
  const stdAttrs = hasFlag(args, "--standard-attrs");
  const opId = getOption(args, "--operator");
  const bh = getOption(args, "--build-hash");
  const attrs = buildAttributes(args, stdAttrs, opId, bh);

  const log = SecureLog.openReadOnly(dir);
  try {
    const snap = log.currentSnapshot();
    logInfo(args, io, `Snapshot: size=${snap.mmrSize} leaves=${snap.leafCount}`);
    logInfo(args, io, `Root    : ${toHexUpper(snap.root)}`);

    const parsedAlg = algName ? SignatureAlgorithmInfo.parseName(algName) : null;
    const signer = LocalSignerFactory.loadFromPem(keyPath, pubKey, certPath, parsedAlg);
    try {
      logInfo(args, io, `Signing with OID ${signer.algorithmOid}`);

      const tsa = tsaUrl ? new Rfc3161TimestampClient(tsaUrl) : null;
      const snapshotSigner = new SnapshotSigner(signer, tsa, tsaHashAlg);
      const signed = await snapshotSigner.sign(snap, signerId, { attributes: attrs });
      writeSignedSnapshotFile(signed, outPath);

      logInfo(args, io, `Wrote signed snapshot to ${outPath} (${fs.statSync(outPath).size} bytes)`);
      return 0;
    } finally {
      signer.close();
    }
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

  if (checkRev) {
    throw new NotSupportedError(
      "Certificate revocation checking (CRL/OCSP) is not supported in pure TypeScript.",
    );
  }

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
    logInfo(
      args,
      io,
      `Local sig alg    : ${algName ?? "unknown"} (${signed.localSignatureAlgorithmOid})`,
    );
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
  try {
    io.stdout.write(`Generating ${alg} keypair (${signer.constructor.name}) ...\n`);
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
  } finally {
    signer.close();
  }
}

export async function runErs(args: string[], io: CliIo = defaultIo): Promise<number> {
  const { command: sub, subArgs: rest } = extractCommand(args);
  if (!sub) {
    io.stdout.write(
      "ers create   SNAPSHOT [--tsa URL] --out ER_FILE [--hash sha256]\n" +
        "ers renew-ts ER_FILE  --tsa URL --out ER_FILE\n" +
        "ers renew-hash ER_FILE --tsa URL --hash sha512 --data SNAPSHOT --out ER_FILE\n" +
        "ers verify   ER_FILE  --data SNAPSHOT [--tsa-trust PEM] [--check-revocation] [--json]\n",
    );
    return 2;
  }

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
        er = await EvidenceRecord.create(signed.getRecordBytes(), tsa, hashAlg);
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
      const renewed = await er.renewHashAlgorithm(signed.getRecordBytes(), hashAlg, tsa);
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

      if (checkRev) {
        throw new NotSupportedError(
          "Certificate revocation checking (CRL/OCSP) is not supported in pure TypeScript.",
        );
      }

      const er = readEvidenceRecordFile(erPath);
      const signed = readSignedSnapshotFile(dataPath);
      const tsaTrust = tsaTrustPath
        ? loadTrustAnchorsFromPemFile(tsaTrustPath)
        : null;

      const { valid, details } = er.verify(signed.getRecordBytes(), {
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

interface GoldenVectorsFile {
  positionMath?: {
    heights?: Array<{ position: number; height: number }>;
    leafCountToSize?: Array<{ leafCount: number; mmrSize: number; peaks: number[] }>;
    validSizes?: Array<{ size: number; isValid: boolean; largestValidAtOrBelow: number }>;
  };
  hashVectors?: {
    leafPos1Hello?: string;
    internalPos3?: string;
    bagSize11?: string;
    rootEmpty?: string;
    rootSize11?: string;
  };
  mmrRoots?: Array<{
    leafCount: number;
    mmrSize: number;
    leafPosition?: number;
    leafHash?: string;
    root: string;
  }>;
  secureLogVector?: {
    entryCount: number;
    mmrSize: number;
    root: string;
    mmrDatHex: string;
    logDatHex: string;
    logIdxHex: string;
    producersIdxHex?: string;
  };
  wireFormats?: {
    segmentGenesisAnchorHex?: string;
    snapshotRecordV2Hex?: string;
    signedSnapshotHex?: string;
    evidenceRecordDerHex?: string;
  };
  hybridVector?: {
    algorithm?: string;
    hybridOid?: string;
    messageUtf8?: string;
    messageHex?: string;
    preImageHex?: string;
    publicKeyPem?: string;
    privateKeyPem?: string;
    signatureHex?: string;
  };
}

export function runCheckVectors(args: string[], io: CliIo = defaultIo): number {
  const filePath = positional(args, 0);
  if (!filePath) {
    io.stderr.write("Usage: vmmr check-vectors GOLDEN_VECTORS.json [--json]\n");
    return 2;
  }
  const json = hasFlag(args, "--json");
  const raw = fs.readFileSync(filePath, "utf8");
  const vectors = JSON.parse(raw) as GoldenVectorsFile;

  let checksRun = 0;
  const failures: string[] = [];

  const check = (label: string, cond: boolean, detail?: string) => {
    checksRun++;
    if (!cond) {
      failures.push(detail ? `${label}: ${detail}` : label);
    }
  };

  // 1) positionMath
  if (vectors.positionMath) {
    for (const h of vectors.positionMath.heights ?? []) {
      const actual = MmrPosition.height(BigInt(h.position));
      check(
        `positionMath.height(${h.position})`,
        actual === h.height,
        `expected ${h.height}, got ${actual}`,
      );
    }
    for (const lc of vectors.positionMath.leafCountToSize ?? []) {
      const actualSize = Number(MmrPosition.leafCountToSize(BigInt(lc.leafCount)));
      check(
        `positionMath.leafCountToSize(${lc.leafCount})`,
        actualSize === lc.mmrSize,
        `expected ${lc.mmrSize}, got ${actualSize}`,
      );
      const actualPeaks = MmrPosition.peaks(BigInt(lc.mmrSize)).map(Number);
      check(
        `positionMath.peaks(${lc.mmrSize})`,
        JSON.stringify(actualPeaks) === JSON.stringify(lc.peaks),
        `expected ${JSON.stringify(lc.peaks)}, got ${JSON.stringify(actualPeaks)}`,
      );
    }
    for (const vs of vectors.positionMath.validSizes ?? []) {
      const actualValid = MmrPosition.isValidSize(BigInt(vs.size));
      check(
        `positionMath.isValidSize(${vs.size})`,
        actualValid === vs.isValid,
        `expected ${vs.isValid}, got ${actualValid}`,
      );
      const actualLargest = Number(MmrPosition.largestValidSizeAtOrBelow(BigInt(vs.size)));
      check(
        `positionMath.largestValidAtOrBelow(${vs.size})`,
        actualLargest === vs.largestValidAtOrBelow,
        `expected ${vs.largestValidAtOrBelow}, got ${actualLargest}`,
      );
    }
  }

  // 2) hashVectors
  const hasher = new Sha256MmrHasher();
  if (vectors.hashVectors) {
    const hv = vectors.hashVectors;
    const left32 = new Uint8Array(32).fill(0x11);
    const right32 = new Uint8Array(32).fill(0x22);

    if (hv.leafPos1Hello !== undefined) {
      const got = toHexUpper(hasher.hashLeaf(1n, Buffer.from("hello", "utf8")));
      check("hashVectors.leafPos1Hello", got === hv.leafPos1Hello.toUpperCase(), `got ${got}`);
    }
    if (hv.internalPos3 !== undefined) {
      const got = toHexUpper(hasher.hashInternal(3n, left32, right32));
      check("hashVectors.internalPos3", got === hv.internalPos3.toUpperCase(), `got ${got}`);
    }
    if (hv.bagSize11 !== undefined) {
      const got = toHexUpper(hasher.hashBag(11n, left32, right32));
      check("hashVectors.bagSize11", got === hv.bagSize11.toUpperCase(), `got ${got}`);
    }
    if (hv.rootEmpty !== undefined) {
      const got = toHexUpper(hasher.hashRoot(0n, new Uint8Array(0)));
      check("hashVectors.rootEmpty", got === hv.rootEmpty.toUpperCase(), `got ${got}`);
    }
    if (hv.rootSize11 !== undefined) {
      const got = toHexUpper(hasher.hashRoot(11n, left32));
      check("hashVectors.rootSize11", got === hv.rootSize11.toUpperCase(), `got ${got}`);
    }
  }

  // 3) mmrRoots
  if (vectors.mmrRoots && vectors.mmrRoots.length > 0) {
    const store = new InMemoryMmrStore(hasher.hashSize);
    const mmr = new MerkleMountainRange(store, hasher);
    try {
      for (const entry of vectors.mmrRoots) {
        if (entry.leafCount === 0) {
          const gotRoot = toHexUpper(mmr.computeRoot());
          check("mmrRoots[0].mmrSize", Number(mmr.size) === entry.mmrSize);
          check("mmrRoots[0].root", gotRoot === entry.root.toUpperCase(), `got ${gotRoot}`);
        } else {
          const r = mmr.append(Buffer.from(`event-${entry.leafCount - 1}`, "utf8"));
          check(
            `mmrRoots[${entry.leafCount}].mmrSize`,
            Number(r.newSize) === entry.mmrSize,
            `expected ${entry.mmrSize}, got ${r.newSize}`,
          );
          if (entry.leafPosition !== undefined) {
            check(
              `mmrRoots[${entry.leafCount}].leafPosition`,
              Number(r.leafPosition) === entry.leafPosition,
            );
          }
          if (entry.leafHash !== undefined) {
            const gotLeaf = toHexUpper(r.leafHash);
            check(
              `mmrRoots[${entry.leafCount}].leafHash`,
              gotLeaf === entry.leafHash.toUpperCase(),
              `got ${gotLeaf}`,
            );
          }
          const gotRoot = toHexUpper(r.root);
          check(
            `mmrRoots[${entry.leafCount}].root`,
            gotRoot === entry.root.toUpperCase(),
            `got ${gotRoot}`,
          );
        }
      }
    } finally {
      mmr.close();
    }
  }

  // 4) secureLogVector
  if (vectors.secureLogVector) {
    const slv = vectors.secureLogVector;
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "vmmr-vec-check-"));
    try {
      fs.writeFileSync(path.join(tmp, "mmr.dat"), Buffer.from(slv.mmrDatHex, "hex"));
      fs.writeFileSync(path.join(tmp, "log.dat"), Buffer.from(slv.logDatHex, "hex"));
      fs.writeFileSync(path.join(tmp, "log.idx"), Buffer.from(slv.logIdxHex, "hex"));
      if (slv.producersIdxHex) {
        fs.writeFileSync(path.join(tmp, "producers.idx"), Buffer.from(slv.producersIdxHex, "hex"));
      }
      const log = SecureLog.openReadOnly(tmp);
      try {
        check("secureLogVector.entryCount", Number(log.entryCount) === slv.entryCount);
        check("secureLogVector.mmrSize", Number(log.mmrSize) === slv.mmrSize);
        const gotRoot = toHexUpper(log.computeRoot());
        check("secureLogVector.root", gotRoot === slv.root.toUpperCase(), `got ${gotRoot}`);
        check("secureLogVector.internalConsistency", log.verifyInternalConsistency());
        for (let i = 0n; i < log.entryCount; i++) {
          check(`secureLogVector.verifyEntry(${i})`, log.verifyEntry(i));
        }
      } finally {
        log.close();
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }

  // 5) wireFormats
  if (vectors.wireFormats) {
    const wf = vectors.wireFormats;
    if (wf.segmentGenesisAnchorHex) {
      const expected = wf.segmentGenesisAnchorHex.toUpperCase();
      const parsed = SegmentGenesisAnchor.tryParse(new Uint8Array(Buffer.from(expected, "hex")));
      check("wireFormats.segmentGenesisAnchor.parse", parsed !== null);
      if (parsed) {
        const reencoded = toHexUpper(parsed.toBytes());
        check("wireFormats.segmentGenesisAnchor.roundtrip", reencoded === expected);
      }
    }
    if (wf.snapshotRecordV2Hex) {
      const expected = wf.snapshotRecordV2Hex.toUpperCase();
      const parsed = SnapshotRecord.parseCanonical(new Uint8Array(Buffer.from(expected, "hex")));
      const reencoded = toHexUpper(parsed.toCanonicalBytes());
      check("wireFormats.snapshotRecordV2.roundtrip", reencoded === expected);
    }
    if (wf.signedSnapshotHex) {
      const expected = wf.signedSnapshotHex.toUpperCase();
      const parsed = SignedSnapshot.parse(new Uint8Array(Buffer.from(expected, "hex")));
      const reencoded = toHexUpper(parsed.serialize());
      check("wireFormats.signedSnapshot.roundtrip", reencoded === expected);
    }
    if (wf.evidenceRecordDerHex) {
      const expected = wf.evidenceRecordDerHex.toUpperCase();
      const parsed = EvidenceRecord.decode(new Uint8Array(Buffer.from(expected, "hex")));
      const reencoded = toHexUpper(parsed.encode());
      check("wireFormats.evidenceRecordDer.roundtrip", reencoded === expected);
    }
  }

  // 6) Optional hybridVector
  if (vectors.hybridVector) {
    const hv = vectors.hybridVector;
    const hybridOid =
      hv.hybridOid ??
      (hv.algorithm ? SignatureAlgorithmInfo.getOid(SignatureAlgorithmInfo.parseName(hv.algorithm)) : undefined);
    const msgBytes =
      hv.messageHex !== undefined
        ? new Uint8Array(Buffer.from(hv.messageHex, "hex"))
        : hv.messageUtf8 !== undefined
          ? new Uint8Array(Buffer.from(hv.messageUtf8, "utf8"))
          : undefined;

    if (hv.preImageHex && hybridOid && msgBytes) {
      const gotPre = toHexUpper(buildHybridPreImage(hybridOid, msgBytes));
      check("hybridVector.preImage", gotPre === hv.preImageHex.toUpperCase(), `got ${gotPre}`);
    }
    if (hv.publicKeyPem && hv.signatureHex && msgBytes) {
      const verifier = LocalVerifierFactory.fromSpkiPem(hv.publicKeyPem, hybridOid);
      const sigBytes = new Uint8Array(Buffer.from(hv.signatureHex, "hex"));
      check("hybridVector.verify", verifier.verify(msgBytes, sigBytes));
    }
    if (hv.privateKeyPem && msgBytes) {
      const signer = LocalSignerFactory.fromPkcs8Pem(hv.privateKeyPem);
      try {
        const freshSig = signer.sign(msgBytes);
        check("hybridVector.privateKeyRoundtrip", signer.toVerifier().verify(msgBytes, freshSig));
      } finally {
        signer.close();
      }
    }
  }

  const verified = failures.length === 0 && checksRun > 0;
  if (json) {
    const payload: CheckVectorsJsonResult = {
      Command: "check-vectors",
      Verified: verified,
      ChecksRun: checksRun,
      Failures: failures,
    };
    writeJson(payload, io.stdout);
  } else {
    logInfo(
      args,
      io,
      `Golden vectors: ${checksRun - failures.length}/${checksRun} passed — ${verified ? "VERIFIED OK" : "VERIFICATION FAILED"}`,
    );
    for (const f of failures) logWarn(args, io, f);
  }
  return verified ? 0 : 1;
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
      assert(
        MerkleMountainRange.verifyInclusionProof(hasher, mmr.createInclusionProof(li), root),
        `proof[${li}]`,
      );
    }
    const sizes = [...rootBySize.keys()];
    for (let i = 0; i < sizes.length; i++) {
      for (let j = i; j < sizes.length; j++) {
        const cp = mmr.createConsistencyProof(sizes[i], sizes[j]);
        assert(
          MerkleMountainRange.verifyConsistencyProof(
            hasher,
            cp,
            rootBySize.get(sizes[i])!,
            rootBySize.get(sizes[j])!,
          ),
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

    io.stdout.write("[5] Snapshot signing (ECDSA, Ed25519, ML-DSA-65, SLH-DSA-SHA2-128f, Hybrid)\n");
    const snap = { mmrSize: 7n, leafCount: 4n, root: new Uint8Array(32).fill(0xab) };
    for (const alg of [
      SignatureAlgorithm.EcdsaP256Sha256,
      SignatureAlgorithm.Ed25519,
      SignatureAlgorithm.MlDsa65,
      SignatureAlgorithm.SlhDsaSha2_128f,
      SignatureAlgorithm.HybridEd25519MlDsa65,
    ]) {
      const signer = LocalSignerFactory.generate(alg);
      try {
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
      } finally {
        signer.close();
      }
    }

    io.stdout.write("[6] ERS encoding roundtrip\n");
    const fakeToken = new Uint8Array([0x04, 0x04, 0xde, 0xad, 0xbe, 0xef]);
    const er = new EvidenceRecord(
      [{ archiveTimeStamps: [{ timeStampToken: fakeToken }] }],
      [EvidenceRecord.oidForHashAlg("SHA256")],
    );
    const rt = EvidenceRecord.decode(er.encode());
    assert(
      rt.chains.length === 1 &&
        fixedTimeEquals(rt.chains[0].archiveTimeStamps[0].timeStampToken, fakeToken),
      "ERS roundtrip",
    );

    // Keep NobleLocalSigner reference valid if needed
    void NobleLocalSigner;

    io.stdout.write("\nAll tests passed.\n");
    return 0;
  } catch (err) {
    io.stderr.write(`\nFAILED: ${(err as Error).message}\n`);
    return 1;
  }
}
