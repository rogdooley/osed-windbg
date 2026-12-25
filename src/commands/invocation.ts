// Argument-normalization layer for the WinDbg dx REPL.
//
// The dx evaluator passes positional arguments and cannot build object/array
// literals, so each command has a positional->named mapping here. These are
// pure functions (no debugger state, no corpus) extracted from index.ts so the
// mapping can be unit-tested and index.ts stays focused on command wiring.

export function parseScanLivePositionalArgs(args: unknown[]): Record<string, unknown> {
  const result: Record<string, unknown> = { module: args[0] };
  result.badchars = parseHexByteList(args[1]);
  // Stable DX positional form: module, badchars, append, maxPerPattern,
  // maxInstructionsPerGadget. Retain the legacy numeric third argument.
  if (typeof args[2] === "number") {
    result.maxPerPattern = args[2];
    result.append = args[3];
    result.maxInstructionsPerGadget = args[4];
  } else {
    result.append = args[2];
    result.maxPerPattern = args[3];
    result.maxInstructionsPerGadget = args[4];
  }
  result.maxBackwardGadgets = args[5];
  return result;
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function parseRegisterList(value: unknown): string[] {
  const raw = Array.isArray(value)
    ? value.map((v) => String(v))
    : typeof value === "string"
      ? value.split(/[,\s]+/)
      : [];
  return raw.map((r) => r.trim().toLowerCase()).filter((r) => r.length > 0);
}

export function parseRegisterTargets(value: unknown): Record<string, number> {
  const targets: Record<string, number> = {};
  // Object form (programmatic / SDK use): {edi: 0x10001000, ebx: 0x40}
  if (isPlainObject(value)) {
    for (const [key, raw] of Object.entries(value as Record<string, unknown>)) {
      const n = Number(raw);
      if (Number.isFinite(n)) targets[key.trim().toLowerCase()] = n >>> 0;
    }
    return targets;
  }
  // String form (WinDbg dx-friendly): "edi=0x10001000 ebx=0x40" (= or :, any of space/comma/semicolon)
  if (typeof value === "string") {
    for (const pair of value.split(/[\s,;]+/).filter((p) => p.length > 0)) {
      const match = /^([a-zA-Z]+)\s*[=:]\s*(.+)$/.exec(pair);
      if (!match) continue;
      const reg = match[1].trim().toLowerCase();
      const raw = match[2].trim();
      const n = /^0x[0-9a-fA-F]+$/.test(raw) ? parseInt(raw, 16) : Number(raw);
      if (Number.isFinite(n)) targets[reg] = n >>> 0;
    }
  }
  return targets;
}

export function parseHexByteList(value: unknown): number[] | unknown {
  if (Array.isArray(value)) {
    return value;
  }
  if (typeof value !== "string") {
    return value;
  }
  const tokens = value.split(/[,\s]+/).filter((token) => token.length > 0);
  if (tokens.length === 0) {
    return [];
  }
  const parsed: number[] = [];
  for (const token of tokens) {
    if (/^[0-9a-fA-F]{2}$/.test(token)) {
      parsed.push(parseInt(token, 16));
      continue;
    }

    if (/^[0-9a-fA-F]+$/.test(token) && token.length % 2 === 0) {
      for (let i = 0; i < token.length; i += 2) {
        parsed.push(parseInt(token.slice(i, i + 2), 16));
      }
      continue;
    }

    return value;
  }
  return parsed;
}

export function normalizeInvocation(commandName: string, args: unknown[]): Record<string, unknown> {
  if (args.length === 0 || (args.length === 1 && args[0] === undefined)) {
    return {};
  }

  if (args.length === 1 && isPlainObject(args[0])) {
    return args[0];
  }

  switch (commandName) {
    case "help":
      return { command: args[0], mode: args[1] };
    case "pattern_create":
      return { length: args[0], type: args[1] };
    case "pattern_offset":
      return { value: args[0], type: args[1] };
    case "badchars":
      return { address: args[0], exclude: parseHexByteList(args[1]) };
    case "badchar_array":
      return { exclude: parseHexByteList(args[0]) };
    case "badchar_find":
      return {
        address: args[0],
        exclude: parseHexByteList(args[1]),
        windowBytes: args[2],
        minRun: args[3],
      };
    case "egghunter":
      return { tag: args[0], mode: args[1], wow64: args[2], badchars: parseHexByteList(args[3]) };
    case "exploit":
      return { mode: args[0], tag: args[1], offset: args[2], address: args[3] };
    case "modules":
      return { filter: args[0] };
    case "code_caves":
      return { module: args[0], minSize: args[1], maxResults: args[2], badChars: args[3], capability: args[4] };
    case "math":
      return { value: args[0], bits: args[1] };
    case "str_read":
      return { address: args[0], max: args[1], encoding: args[2] };
    case "str_find":
      return { text: args[0], module: args[1], encoding: args[2], maxResults: args[3] };
    case "str_refs":
      return { target: args[0], module: args[1], encoding: args[2], maxResults: args[3] };
    case "str_bytes":
      return { text: args[0], encoding: args[1], terminator: args[2], exclude: parseHexByteList(args[3]) };
    case "rop":
    case "rop_suggest":
    case "pivots":
    case "retn":
    case "add_esp":
      return commandName === "rop_suggest"
        ? {
            module: args[0],
            maxResults: args[1],
            executableOnly: args[2],
            mode: args[3],
            engine: args[4],
          }
        : {
            module: args[0],
            maxResults: args[1],
            executableOnly: args[2],
            mode: args[3],
          };
    case "nop":
      return { length: args[0], byte: args[1] };
    case "rop_template":
      return { api: args[0], module: args[1] };
    case "fmt_build":
      // Positional single-write form for the dx REPL, which cannot pass object/array literals.
      // Multi-write callers use the object form (handled by the isPlainObject passthrough above).
      return {
        writes: [{ addr: args[0], value: args[1] }],
        argIndex: args[2],
        width: args[3],
        exclude: parseHexByteList(args[4]),
        prefix: args[5],
      };
    case "fmt_offset":
      return { marker: args[0], count: args[1], firstArg: args[2] };
    case "fmt_inspect":
      return { family: args[0], formatArgOffset: args[1], max: args[2] };
    case "encode":
      return {
        shellcode: args[0],
        exclude: parseHexByteList(args[1]),
        key: args[2],
      };
    case "find_bytes":
      return {
        module: args[0],
        bytes: parseHexByteList(args[1]),
        maxResults: args[2],
        executableOnly: args[3],
        mode: args[4],
      };
    case "find_stack_bytes":
      return {
        bytes: parseHexByteList(args[0]),
        maxResults: args[1],
        stackBytes: args[2],
        mode: args[3],
      };
    case "find_mem_bytes":
      return {
        address: args[0],
        length: args[1],
        bytes: parseHexByteList(args[2]),
        maxResults: args[3],
      };
    case "find_ptr":
      return {
        instruction: args[0],
        module: args[1],
        badchars: parseHexByteList(args[2]),
        maxResults: args[3],
        executableOnly: args[4],
      };
    case "reload":
    case "seh":
      return {};
    case "seh_ppr":
      return {
        module: args[0],
        exclude: parseHexByteList(args[1]),
        maxResults: args[2],
        executableOnly: args[3],
        mode: args[4],
      };
    case "stackmap":
      return {
        depth: args[0],
        patternLength: args[1],
      };
    case "triage":
      return {
        patternLength: args[0],
        badchars: parseHexByteList(args[1]),
        module: args[2],
        stackBytes: args[3],
      };
    case "memory":
    case "landing":
      return { address: args[0] };
    case "leak_classify":
      return { value: args[0] };
    case "leak_scan":
      return { address: args[0], length: args[1] };
    case "leak_analyze":
      return { text: args[0] };
    case "leak_base":
      return { pointer: args[0], rva: args[1] };
    default:
      return { value: args[0] };
  }
}
