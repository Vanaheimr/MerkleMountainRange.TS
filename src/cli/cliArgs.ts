const BOOLEAN_FLAGS = new Set([
  "--json",
  "--quiet",
  "--verbose",
  "--recover",
  "--consistency",
  "--check-revocation",
  "--standard-attrs",
  "--help",
  "-h",
]);

export class CliArgError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CliArgError";
  }
}

export function getOption(args: string[], name: string): string | undefined {
  for (let i = 0; i < args.length - 1; i++) {
    if (args[i] === name) return args[i + 1];
  }
  return undefined;
}

export function hasFlag(args: string[], name: string): boolean {
  return args.includes(name);
}

export function requiredOption(args: string[], name: string): string {
  const val = getOption(args, name);
  if (val === undefined) throw new CliArgError(`Missing required ${name}`);
  return val;
}

export function positional(args: string[], index: number): string | undefined {
  let seen = 0;
  for (let i = 0; i < args.length; i++) {
    if (args[i].startsWith("-")) {
      if (!BOOLEAN_FLAGS.has(args[i])) i++;
      continue;
    }
    if (seen++ === index) return args[i];
  }
  return undefined;
}

export function extractCommand(args: string[]): { command: string | null; subArgs: string[] } {
  let cmdIdx = -1;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--json" || args[i] === "--quiet" || args[i] === "--verbose") continue;
    cmdIdx = i;
    break;
  }
  if (cmdIdx < 0) return { command: null, subArgs: [] };
  const command = args[cmdIdx];
  const subArgs = [...args.slice(0, cmdIdx), ...args.slice(cmdIdx + 1)];
  return { command, subArgs };
}

export function toHexUpper(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex").toUpperCase();
}
