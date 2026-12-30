#!/usr/bin/env node
import { pathToFileURL } from "node:url";
import { InvalidDataError } from "../core/store.js";
import { CliArgError, extractCommand, hasFlag } from "./cliArgs.js";
import {
  type CliIo,
  runErs,
  runInfo,
  runKeygen,
  runSelfTest,
  runSign,
  runVerify,
  runVerifySnapshot,
} from "./commands.js";

const USAGE = `Vanaheimr.Mmr (TypeScript) — secure log tool

Global flags (passed anywhere):
  --json                   structured JSON output on stdout (info/verify commands)
  --quiet                  warnings and errors only
  --verbose                debug-level logging

Subcommands:
  selftest                 run all built-in self tests

  info DIR [--json]        print MMR size, leaf count, current root

  verify DIR [--snapshot FILE] [--public-key PEM]
             [--tsa-trust PEM] [--signer-trust PEM] [--check-revocation]
             [--pqc-backend auto|native|bouncycastle]
                           verify entire log; optionally cross-check against
                           a signed snapshot, with optional TSA/signer trust anchors

  sign DIR --key PEM [--cert PEM] [--signer-id ID]
           [--algorithm NAME] [--pqc-backend auto|native|bouncycastle]
           [--tsa URL] [--out FILE]
           [--attr KEY=VALUE]*   audit-trail attributes
                           create a signed snapshot of the log root

  verify-snapshot FILE --public-key PEM
                  [--tsa-trust PEM] [--signer-trust PEM] [--check-revocation]
                  [--pqc-backend auto|native|bouncycastle]
                           verify a signed snapshot in isolation

  keygen --algorithm NAME --out PRIV.pem [--pub PUB.pem]
         [--pqc-backend auto|native|bouncycastle]
           NAME: ecdsa-p256 | ecdsa-p384 | ecdsa-p521 |
                 ed25519 | ed448 |
                 ml-dsa-44 | ml-dsa-65 | ml-dsa-87 |
                 slh-dsa-sha2-128s | slh-dsa-sha2-128f |
                 slh-dsa-sha2-192s | slh-dsa-sha2-192f |
                 slh-dsa-sha2-256s | slh-dsa-sha2-256f

  ers create   SNAPSHOT --tsa URL --out ER_FILE [--hash sha256]
  ers renew-ts ER_FILE  --tsa URL --out ER_FILE
  ers renew-hash ER_FILE --tsa URL --hash sha512 --data SNAPSHOT --out ER_FILE
  ers verify   ER_FILE  --data SNAPSHOT [--tsa-trust PEM] [--check-revocation]
                           RFC 4998 Evidence Record long-term validation
`;

export async function runCli(
  args: string[],
  io: CliIo = { stdout: process.stdout, stderr: process.stderr },
): Promise<number> {
  const verbose = hasFlag(args, "--verbose");
  try {
    if (args.length === 0) {
      io.stdout.write(USAGE);
      return 0;
    }

    const { command, subArgs } = extractCommand(args);
    if (!command) {
      io.stdout.write(USAGE);
      return 0;
    }

    switch (command) {
      case "selftest":
        return await runSelfTest(io);
      case "info":
        return runInfo(subArgs, io);
      case "verify":
        return runVerify(subArgs, io);
      case "sign":
        return await runSign(subArgs, io);
      case "verify-snapshot":
        return runVerifySnapshot(subArgs, io);
      case "keygen":
        return runKeygen(subArgs, io);
      case "ers":
        return await runErs(subArgs, io);
      case "help":
      case "--help":
      case "-h":
        io.stdout.write(USAGE);
        return 0;
      default:
        io.stderr.write(`Unknown command: ${command}\n`);
        return 2;
    }
  } catch (err) {
    const e = err as NodeJS.ErrnoException;
    io.stderr.write(`Error: ${e.message}\n`);
    if (verbose && e.stack) io.stderr.write(e.stack + "\n");

    if (e instanceof CliArgError || e instanceof RangeError) return 2;
    if (
      e instanceof InvalidDataError ||
      e.code === "ENOENT" ||
      e.code === "ENOTDIR" ||
      e.code === "EISDIR"
    ) {
      return 1;
    }
    if (
      e.message.startsWith("Unknown ") ||
      e.message.startsWith("Unsupported ") ||
      e.message.startsWith("Missing required")
    ) {
      return 2;
    }
    return 1;
  }
}

const isDirectRun =
  process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isDirectRun) {
  const code = await runCli(process.argv.slice(2));
  process.exit(code);
}
