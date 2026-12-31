export type HelpExample = string | {
  label?: string;
  command: string;
};

export type HelpArgument = {
  name: string;
  description: string;
  required?: boolean;
};

export type HelpEntry = {
  name: string;
  description: string;
  /** Short listing text; description remains the detailed explanation. */
  summary?: string;
  /** Display-only grouping. It never changes command dispatch. */
  category?: string;
  usage: string;
  /** Legacy strings and labelled examples coexist during incremental migration. */
  examples: HelpExample[];
  // Optional, shown only in the detail view (help("name")): a plain-language
  // note on what the command is for and where it fits a workflow.
  details?: string;
  arguments?: HelpArgument[];
  prerequisites?: string[];
  limitations?: string[];
  // Optional related helpers to suggest as likely next steps.
  seeAlso?: string[];
  keywords?: string[];
};

export type NormalizedHelpExample = {
  label?: string;
  command: string;
};

/**
 * Normalize only at the documentation boundary so existing catalog entries can
 * remain simple strings until richer prose is worth authoring.
 */
export function normalizeHelpExamples(examples: HelpExample[]): NormalizedHelpExample[] {
  return examples.map((example) => typeof example === "string" ? { command: example } : example);
}

export const NAMESPACE_HELP_ENTRIES: HelpEntry[] = [
  {
    name: "leak.classify",
    summary: "Classify a pointer value without dereferencing it.",
    description: "Classifies a supplied pointer value against loaded modules and memory regions. It does not inspect a pointer stored at an address and does not establish an information disclosure.",
    usage: "dx @$osed().leak.classify(value)",
    examples: ["dx @$osed().leak.classify(0x76A31240)"],
    limitations: ["Classification is debugger-observed evidence, not proof that an application exposes the value."],
  },
  {
    name: "leak.scan",
    description: "Scans an explicitly bounded range for pointer-sized values and classifies their current targets.",
    usage: "dx @$osed().leak.scan(address, length?)",
    examples: ["dx @$osed().leak.scan(0x0014DD28, 0x400)"],
    limitations: ["Reads debugger memory only; it does not establish that any pointer is externally disclosed."],
  },
  {
    name: "leak.analyze",
    description: "Extracts hexadecimal pointer candidates from supplied output text and correlates them with the current target.",
    usage: "dx @$osed().leak.analyze(text)",
    examples: ['dx @$osed().leak.analyze("Error processing request at 76A31240")'],
    limitations: ["Supplied text is leak-derived evidence, not independent proof of attacker observability."],
  },
  {
    name: "leak.base",
    description: "Calculates a candidate module base from a pointer and RVA, then validates it against the current target mapping.",
    usage: "dx @$osed().leak.base(pointer, rva)",
    examples: ["dx @$osed().leak.base(0x76A31240, 0x1240)"],
    limitations: ["A base is validated only when it matches a currently loaded module; this does not establish exploit usability."],
  },
  {
    name: "pattern.create",
    description: "Generates cyclic pattern text.",
    usage: "dx @$osed().pattern.create(length, type?)",
    examples: ["dx @$osed().pattern.create(300, \"msf\")"],
  },
  {
    name: "pattern.offset",
    description: "Finds an offset in the selected pattern family.",
    usage: "dx @$osed().pattern.offset(value, type?)",
    examples: ["dx @$osed().pattern.offset(0x39654138, \"msf\")"],
  },
  {
    name: "seh.visualize",
    description: "Walks the current thread SEH chain.",
    usage: "dx @$osed().seh.visualize()",
    examples: ["dx @$osed().seh.visualize()"],
  },
  {
    name: "fmt.build",
    description: "Builds a format-string write payload.",
    usage: "dx @$osed().fmt.build(addr, value, argIndex, width?, exclude?)",
    examples: ["dx @$osed().fmt.build(0x00402118, 0x625011AF, 6)"],
  },
  {
    name: "fmt.offset",
    description: "Finds the controlled format-string parameter index.",
    usage: "dx @$osed().fmt.offset(marker?, count?, firstArg?)",
    examples: ["dx @$osed().fmt.offset(0x41414141, 40)"],
  },
  {
    name: "fmt.inspect",
    description: "Inspects a paused x86 cdecl printf-family call, its format-string argument, and its format specifiers.",
    usage: "dx @$osed().fmt.inspect(family?, formatArgOffset?, max?)",
    examples: ['dx @$osed().fmt.inspect("printf")', 'dx @$osed().fmt.inspect("snprintf")'],
    limitations: ["Manual, read-only inspection only. x64 ABI argument decoding is not implemented.", "A dangerous specifier does not establish reachability or attacker control."],
  },
  {
    name: "str.read",
    description: "Reads a null-terminated ASCII or UTF-16LE string from memory.",
    usage: "dx @$osed().str.read(address, max?, encoding?)",
    examples: ["dx @$osed().str.read(0x0019F920)", "dx @$osed().str.read(0x0019F920, 128, \"utf16le\")"],
  },
  {
    name: "str.find",
    description: "Finds ASCII and/or UTF-16LE string bytes in loaded module sections.",
    usage: "dx @$osed().str.find(text, module?, encoding?, maxResults?)",
    examples: ["dx @$osed().str.find(\"VirtualProtect\")", "dx @$osed().str.find(\"cmd.exe\", \"target\", \"ascii\", 25)"],
  },
  {
    name: "str.refs",
    description: "Finds executable absolute-pointer references to a string address or literal.",
    usage: "dx @$osed().str.refs(target, module?, encoding?, maxResults?)",
    examples: ["dx @$osed().str.refs(\"VirtualProtect\")", "dx @$osed().str.refs(0x00403080, \"target\", \"ascii\", 25)"],
  },
  {
    name: "str.bytes",
    description: "Encodes text as payload bytes and reports bad-character hits.",
    usage: "dx @$osed().str.bytes(text, encoding?, terminator?, exclude?)",
    examples: ["dx @$osed().str.bytes(\"cmd.exe\")", "dx @$osed().str.bytes(\"W00T\", \"ascii\", true, \"00 0A 0D\")"],
  },
  {
    name: "rop_find",
    description: "Flat alias for legacy ROP helper/module triage.",
    usage: "dx @$osed().rop_find(module?, maxResults?, executableOnly?, mode?)",
    examples: ["dx @$osed().rop_find(\"essfunc\")"],
  },
  {
    name: "rop.find",
    description: "Runs the legacy ROP helper/module triage from the ROP namespace.",
    usage: "dx @$osed().rop.find(module?, maxResults?, executableOnly?, mode?)",
    examples: ["dx @$osed().rop.find(\"essfunc\")"],
  },
  {
    name: "rop.scan",
    description: "Loads pasted RP++ output into the semantic ROP corpus. Optionally filters gadgets whose addresses contain bad characters.",
    usage: "dx @$osed().rop.scan(text, badchars?)",
    examples: [
      "dx @$osed().rop.scan(\"0x1000: pop eax ; ret ;\")",
      'dx @$osed().rop.scan(rpOutput, "00 0A 0D")',
    ],
    seeAlso: ["rop.scan_live", "rop.capabilities", "rop.corpus.report", "rop.corpus.export"],
  },
  {
    name: "rop.scan_live",
    description: "Discovers live gadgets across one or more modules and replaces or appends to the semantic corpus.",
    usage: "dx @$osed().rop.scan_live(moduleOrModules?, badchars?, append?, maxPerPattern?, maxInstructionsPerGadget?, maxBackwardGadgets?)",
    examples: [
      'dx @$osed().rop.scan_live("compression", "00 0A 0D")',
      'dx @$osed().rop.scan_live("crypto", "00 0A 0D", true)',
      'dx @$osed().rop.scan_live("crypto", "00 0A 0D", true, 5)',
      'dx @$osed().rop.scan_live("libspp.dll", "00 0A 0D", true, 40, 6)',
      'dx @$osed().rop.scan_live("libspp.dll", "00 0A 0D", false, 40, 6, 50000)',
    ],
    seeAlso: ["rop.capabilities", "rop.corpus.export", "rop.generate"],
  },
  {
    name: "rop.corpus.lookup",
    description: "Read-only exact-address lookup in the active ROP corpus. Reports NOT_FOUND without scanning memory.",
    usage: "dx @$osed().rop.corpus.lookup(address)",
    examples: ["dx @$osed().rop.corpus.lookup(0x10154112)"],
    seeAlso: ["rop.scan_live", "rop.query", "rop.corpus.report"],
  },
  {
    name: "rop.api_plan",
    description: "Read-only Phase 1 API-resolution analysis. Finds direct IAT slots and same-image exact-export anchors, validates live pointer/module/export evidence, and reports byte constraints. It never constructs or ranks ROP chains.",
    usage: 'dx @$osed().rop.api_plan("MODULE!Symbol", badchars?)',
    examples: [
      'dx @$osed().rop.api_plan("KERNEL32!WriteProcessMemory", "00 0A 0D")',
      'dx @$osed().rop.api_plan("VirtualProtect")',
    ],
    seeAlso: ["sc.iat", "rop.slot_call", "rop.construct", "rop.prove"],
  },
  {
    name: "rop.api_build",
    description: "Bounded Phase 2 composer for API-address resolution into EAX. Revalidates Phase 1 evidence in the current stopped-debugger snapshot, then supports exact pop, mov-reg-[reg], add, and ret/ret-N gadgets. It requires an explicit continuation and never invokes the API.",
    usage: 'dx @$osed().rop.api_build(target, badchars?, continuation?, preserve?, maxGadgets?, owner?, anchor?)',
    examples: ['dx @$osed().rop.api_build("KERNEL32!WriteProcessMemory", "00 0A 0D", 0x10064A0F, "", 12, "libspp.dll", "QueryDosDeviceA")'],
    seeAlso: ["rop.api_plan", "rop.construct", "rop.verify", "rop.prove"],
  },
  {
    name: "rop.query",
    description: "Filters the loaded semantic ROP corpus.",
    usage: "dx @$osed().rop.query(field, value, executableOnly?, verbose?)",
    examples: ['dx @$osed().rop.query("capability", "LOAD_REGISTER")', 'dx @$osed().rop.query("capability", "MEMORY_WRITE", false, true)'],
    details: "The default table is compact: Address, Sequence, Capability, Stack, Score. Pass true as the fourth positional argument to include module, reads/writes, memory effects, terminator, and all capabilities.",
  },
  {
    name: "rop.capabilities",
    description: "Summarizes capabilities in the loaded semantic ROP corpus.",
    usage: "dx @$osed().rop.capabilities()",
    examples: ["dx @$osed().rop.capabilities()"],
  },
  {
    name: "rop.plan",
    description: "Plans feasible exploit strategies from semantic capabilities without selecting gadget addresses. Strategies: VirtualProtect, VirtualAlloc, WriteProcessMemory, VirtualProtectEx, VirtualAllocEx, WinExec, Stack Pivot.",
    usage: "dx @$osed().rop.plan(strategy, apiResolution?)",
    examples: ['dx @$osed().rop.plan("VirtualAlloc")', 'dx @$osed().rop.plan("VirtualProtect", "iat")', 'dx @$osed().rop.plan("WinExec")'],
  },
  {
    name: "rop.emit",
    description: "Selects and ranks concrete gadgets for a plan strategy. Produces a gadget assignment, not an executable chain.",
    usage: "dx @$osed().rop.emit(planId, strategyId?)",
    examples: ["dx @$osed().rop.emit(1)", "dx @$osed().rop.emit(1, 3)"],
  },
  {
    name: "rop.synthesize",
    description: "Synthesizes a concrete stack layout from a plan and the current exploit state. Uses cached state from triage(); accepts optional overrides. Architecture-aware: on an x86 target it builds a stdcall frame; on an x64 target it builds a Microsoft __fastcall frame — first four integer args in RCX/RDX/R8/R9 (loaded via pop/mov gadgets), a 32-byte shadow (home) space, 16-byte stack alignment at the call, and args 5+ on the stack above the shadow space. Emits 8-byte QWORD slots and <Q-packed Python on x64.",
    usage: "dx @$osed().rop.synthesize(planId)",
    examples: [
      "dx @$osed().rop.synthesize(1)",
    ],
  },
  {
    name: "rop.construct",
    description: "Builds a badchar-safe ROP recipe that loads a value into a register using pop/arithmetic gadgets. Models each gadget's full side effects: emits filler slots for extra pops and `add esp` skips so the chain stays aligned, reports every register the recipe clobbers (including non-pop writes like `mov eax, ...`), and excludes gadgets whose ESP shift cannot be padded (push, sub esp). Pass a preserve list to exclude gadgets that would overwrite registers you need to keep live (e.g. eax already staged for a stdcall frame). Pointer-width aware: on an x64 target it builds 64-bit values (use register names like rax/rcx, values up to 0xFFFFFFFFFFFFFFFF) with width-correct two's-complement/complement/decomposition arithmetic and emits 8-byte <Q words; on x86 it stays 32-bit.",
    usage: "dx @$osed().rop.construct(register, value, badchars?, preserve?)",
    examples: [
      'dx @$osed().rop.construct("ebx", 0x201, "00 0A 0D")',
      'dx @$osed().rop.construct("ebx", 0x201, "00 0A 0D", "eax")',
      'dx @$osed().rop.construct("edx", 0x1000, "00 0A 0D", "eax ecx")',
    ],
  },
  {
    name: "rop.setup",
    description: "Packs a whole set of target registers into a clobber-safe load sequence — the tool for staging a PUSHAD or stdcall frame. Exploits multi-pop gadgets to set several registers per gadget and orders gadgets so none overwrites an already-finalized register; reports honest conflicts when no ordering works. Values must be badchar-free (build tainted values with rop.construct first). Unlike rop.construct, it reasons about all target registers at once. x86 only: multi-register packing uses sub-register parent mapping and PUSHAD/stdcall framing. On an x64 target this command declines — use rop.plan and then rop.synthesize, whose fastcall frame loads RCX/RDX/R8/R9 directly, or rop.construct for a single 64-bit register.",
    usage: 'dx @$osed().rop.setup("reg=value reg=value ...", badchars?)',
    examples: [
      'dx @$osed().rop.setup("edi=0x10001000 ebx=0x40", "00 0A 0D")',
      'dx @$osed().rop.setup("edi=0x10030000 esi=0x10040000 ebp=0x10050000 ebx=0x201 edx=0x40", "00 0A 0D")',
    ],
  },
  {
    name: "rop.frame_write",
    description: "Builds a stdcall call frame WITHOUT pushad: assembles it word-by-word in a writable buffer via a canonical `mov [eax], ecx ; ret` store (eax=pointer, ecx=value), then `xchg eax, esp` pivots ESP onto the frame so the trailing ret dispatches into the API. Null/badchar-heavy words are synthesised in ecx (preserving the eax pointer) instead of placed in the payload. Words are ordered: word0 = API address (ret enters it), word1 = post-call target (must be executable), then the stdcall args. BUF must be a writable, stable, badchar-free address.",
    usage: 'dx @$osed().rop.frame_write(buf, "word0 word1 arg1 arg2 ...", badchars?)',
    examples: [
      'dx @$osed().rop.frame_write("BUF", "VIRTUALALLOC POST_CALL 0x0 0x1000 0x3000 0x40", "00 0A 0D")',
      'dx @$osed().rop.frame_write("0x00420000", "[0x1005D060] 0x10017260 0x0 0x1000 0x3000 0x40", "00 0A 0D")',
    ],
    // A word written as [0xSLOT] dereferences that IAT slot at runtime (mov reg, [slot]) —
    // use it for an ASLR'd imported API (pass its non-ASLR IAT slot, not the resolved address).
  },
  {
    name: "rop.slot_call",
    description: "ASLR-proof stdcall call through a non-ASLR IAT slot, using a deref preamble dispatched by `jmp <reg>`. The deref/dispatch register is chosen from the loaded corpus (any register, or a two-register `mov <val>,[<ptr>]` split), ranked stable-first — not assumed to be eax. Emits, as data in a write-built frame: `pop <ptr>` (=slot), `mov <val>,[<ptr>]` (val = live API address), `jmp <val>` (dispatch), then the fake stdcall frame — arg0 = the API's return target (must be executable, e.g. shellcode / jmp esp), then the stdcall args. The API's real (ASLR'd) address is NEVER placed in the payload; it is read from the fixed IAT slot at runtime. Null/badchar args are synthesised in a register and stored (via the frame_write engine). BUF must be a writable, stable, badchar-free address. Reports honestly when the corpus has no composable deref/dispatch; warns if any preamble gadget is at a non-stable (relocating) address.",
    usage: 'dx @$osed().rop.slot_call(buf, iatSlot, "retaddr arg1 arg2 ...", badchars?, entrySkew?)',
    examples: [
      // VirtualAlloc(lpAddress, dwSize, MEM_COMMIT, PAGE_EXECUTE_READWRITE) via its IAT slot;
      // retaddr = arg1 = the shellcode address (re-commit the page RWX in place, then return into it).
      'dx @$osed().rop.slot_call("0x00420000", "0x1005D060", "SHELLCODE SHELLCODE 0x1000 0x1000 0x40", "00 0A 0D")',
      // entrySkew: if the vulnerable function returns with `ret N` (ESP is N bytes high on entry),
      // pass N so the right filler is inserted after the entry gadget. e.g. `ret 4` -> 4:
      'dx @$osed().rop.slot_call("0x00420000", "0x1005D060", "SHELLCODE SHELLCODE 0x1000 0x1000 0x40", "00 0A 0D", 4)',
    ],
  },
  {
    name: "rop.generate",
    description: "One-command exploit generator. Discovers the IAT slot and writable buffer, builds a slot_call ROP chain for the chosen DEP-bypass API, XOR-encodes shellcode, and emits a complete Python exploit. Use api: \"auto\" to enumerate all candidates and select the best. All discovery is optional — pass iatSlot, buf, retAddr manually to override. Requires a loaded corpus (rop.scan / rop.scan_live).",
    usage: 'dx @$osed().rop.generate(api, shellcode?, badchars?, module?, offset?)',
    examples: [
      'dx @$osed().rop.generate("auto", "", "00 0A 0D", "MSA2Mfilter03", 780)',
      'dx @$osed().rop.generate("VirtualAlloc", "FC E8 82 00 00 00 60", "00 0A 0D")',
      'dx @$osed().rop.generate("VirtualProtect")',
    ],
    seeAlso: ["rop.scan_live", "rop.verify", "rop.prove"],
  },
  {
    name: "rop.verify",
    description: "Chain verifier. Inspects a generated or manually supplied ROP chain for bad characters, unresolved placeholders, stack consumption, and register side effects. Reports static validity separately from a word-by-word runtime trace with stack-pointer movement and register state. Never modifies the chain — read-only analysis. Pointer-width aware: on an x64 target it treats each slot as an 8-byte QWORD, scans all 8 bytes for badchars, does not truncate 64-bit addresses, and traces 64-bit registers (rax..r15); on x86 it stays DWORD-based.",
    usage: 'dx @$osed().rop.verify(chain?, badchars?, api?)',
    examples: [
      'dx @$osed().rop.verify()                                          // verify last rop.generate result',
      'dx @$osed().rop.verify("", "00 0A 0D")                            // verify last result with explicit badchars',
      'dx @$osed().rop.verify("10022D64 1005D060 DEADBEEF", "00 0A 0D")',
    ],
    seeAlso: ["rop.generate", "rop.prove"],
  },
  {
    name: "rop.prove",
    description: "Guided debugger-backed ROP proof. Predicts one checkpoint at a time, optionally owns one one-shot breakpoint, and never resumes execution. Reports gadget execution separately from the DEP objective.",
    usage: 'dx @$osed().rop.prove(modeOrAction?, chain?, api?, checkDep?)',
    examples: [
      'dx @$osed().rop.prove("guided")',
      'dx @$osed().rop.prove("guided", "10022D64 1005D060 10027F59 100371E9", "VirtualProtect", true)',
      'dx @$osed().rop.prove("observe")',
      'dx @$osed().rop.prove()',
      'dx @$osed().rop.prove("status")',
      'dx @$osed().rop.prove("cancel")',
      'dx @$osed().rop.prove("export", "C:\\\\labs\\\\proof.json")',
    ],
    details: 'Without a chain, uses the last rop.generate result. A chain is space-separated hex words. Run rop.scan_live on its module first: the Gadgets column shows how many words were recognized, and an unrecognized gadget is treated as data. checkDep supports VirtualProtect and VirtualAlloc, and needs a chain that ends at the IAT dispatch. Use ("cancel", true) to clear breakpoints left by an earlier session.',
    seeAlso: ["rop.generate", "rop.verify"],
  },
  {
    name: "rop.build",
    description: "One-shot chain assembly with optional file output. Wraps rop.generate and writes the Python exploit to a file when a path is given. Requires a loaded corpus.",
    usage: 'dx @$osed().rop.build(api, module?, badchars?, path?)',
    examples: [
      'dx @$osed().rop.build("VirtualAlloc")',
      'dx @$osed().rop.build({api: "auto", badchars: [0,0xa,0xd], path: "C:\\\\exploit.py"})',
    ],
    seeAlso: ["rop.generate", "rop.scan_live", "rop.equiv"],
  },
  {
    name: "rop.equiv",
    description: "Shows all viable value-construction recipes for loading a value into a register with the current corpus. Sorted by stack cost. Useful for manual chain building or debugging why a value can't be constructed. Pointer-width aware: on an x64 target it builds 64-bit values (rax/rcx/... , values up to 0xFFFFFFFFFFFFFFFF) and defaults the register to rax; on x86 it stays 32-bit and defaults to eax.",
    usage: 'dx @$osed().rop.equiv(register, value, badchars?, preserve?)',
    examples: [
      'dx @$osed().rop.equiv("eax", 0x40, "00 0A 0D")',
      'dx @$osed().rop.equiv({register: "ecx", value: 0x1000, badchars: [0,0xa,0xd], preserve: ["ebx"]})',
    ],
    seeAlso: ["rop.construct", "rop.query", "rop.build"],
  },
  {
    name: "rop.corpus.rescan",
    description: "Re-runs scan_live on the same modules the corpus was built from. Use after relaunching the target to pick up new module bases. Keeps the same badchar set.",
    usage: 'dx @$osed().rop.corpus.rescan(modules?)',
    examples: [
      'dx @$osed().rop.corpus.rescan()',
      'dx @$osed().rop.corpus.rescan("essfunc, MSA2Mfilter03")',
    ],
    seeAlso: ["rop.scan_live", "rop.corpus.validate", "rop.corpus.export"],
  },
  {
    name: "rop.export",
    description: "Exports emitted gadgets (and optionally the synthesized stack layout) as a Python exploit stub. If a file path is given, writes to disk; otherwise prints to console.",
    usage: "dx @$osed().rop.export(planId, path?)",
    examples: [
      "dx @$osed().rop.export(1)",
      'dx @$osed().rop.export(1, "C:\\\\exploit\\\\rop.py")',
    ],
    details: "Turns an emitted plan (from rop.emit) into a ready-to-paste Python exploit stub. Needs a plan id — run rop.plan then rop.emit first. This exports a single chain as Python; to save the whole gadget corpus for reuse, use rop.corpus.export instead.",
    seeAlso: ["rop.plan", "rop.emit", "rop.corpus.export"],
  },
  {
    name: "rop.corpus.export",
    description: "Exports a compact, regenerable ROP corpus and live validation fingerprint as JSON.",
    usage: "dx @$osed().rop.corpus.export(path?)",
    examples: [
      'dx @$osed().rop.corpus.export("C:\\\\notes\\\\rop-corpus.json")  // Saves the current corpus to disk.',
      "dx @$osed().rop.corpus.export()                              // print JSON to the console",
    ],
    details: "Saves the gadgets you scanned this session so you don't have to re-scan next time. Scanning a large target is slow; export once, then rop.corpus.import it in a later session. The JSON also records a fingerprint (module bases + sampled gadget bytes) so a reloaded corpus can be checked against live memory before you trust its addresses. Run this after rop.scan / rop.scan_live has populated the corpus.",
    seeAlso: ["rop.scan_live", "rop.corpus.report", "rop.corpus.import", "rop.corpus.validate"],
  },
  {
    name: "rop.corpus.report",
    summary: "Write or print a human-readable gadget inventory.",
    description: "Formats the current ROP corpus as a deterministic one-line-per-gadget report. It is for visual gadget review; rop.corpus.export remains the lossless JSON archive.",
    usage: "dx @$osed().rop.corpus.report(path?)",
    examples: [
      "dx @$osed().rop.corpus.report()",
      'dx @$osed().rop.corpus.report("C:\\\\notes\\\\rop-gadgets.txt")',
    ],
    prerequisites: ["Run rop.scan(...) or rop.scan_live(...) first. Imported corpora are marked unverified until validation."],
    limitations: ["The report performs no additional gadget scanning. Unknown module metadata and semantic facts are rendered as ?."],
    seeAlso: ["rop.scan_live", "rop.capabilities", "rop.corpus.export"],
  },
  {
    name: "rop.corpus.import",
    description: "Imports a corpus as stale evidence. Run rop.corpus.validate() before querying or planning.",
    usage: "dx @$osed().rop.corpus.import(path)",
    examples: ['dx @$osed().rop.corpus.import("C:\\\\notes\\\\rop-corpus.json")'],
    details: "Loads a corpus you previously saved with rop.corpus.export, avoiding a full re-scan. The imported corpus is INACTIVE until you run rop.corpus.validate() against the live target — gadget addresses are only trustworthy if the modules still map where they did when you exported. Querying or planning is blocked until validation succeeds.",
    seeAlso: ["rop.corpus.validate", "rop.corpus.export"],
  },
  {
    name: "rop.corpus.validate",
    description: "Validates imported module mappings and sampled gadget bytes before enabling the corpus.",
    usage: "dx @$osed().rop.corpus.validate()",
    examples: ["dx @$osed().rop.corpus.validate()"],
    details: "Activates a corpus loaded by rop.corpus.import, but only if it still matches the live target: it re-reads the recorded module bases and sampled gadget bytes and refuses if anything moved or changed (e.g. a relocated DLL). On success the corpus becomes active for query/plan/generate; on failure it reports exactly what drifted so you can re-scan instead.",
    seeAlso: ["rop.corpus.import", "rop.scan_live", "rop.query"],
  },
  {
    name: "rop.pivots",
    description: "Finds, classifies, and ranks stack pivot gadgets from the semantic corpus. Optionally filters by source register or minimum ESP adjustment.",
    usage: "dx @$osed().rop.pivots(register?, minDelta?, verbose?)",
    examples: [
      "dx @$osed().rop.pivots()",
      'dx @$osed().rop.pivots("eax")',
      "dx @$osed().rop.pivots(undefined, 0x100)",
      'dx @$osed().rop.pivots("eax", 0, true)',
    ],
    details: "The default table is compact: Address, Sequence, Type, Stack, Score. Pass true as the third argument for source register, clobbers, and module metadata.",
  },
  {
    name: "rop.chain",
    description: "Builds a register-setup chain from the loaded ROP corpus.",
    usage: "dx @$osed().rop.chain(register, value, register2?, value2?, ...)",
    examples: ['dx @$osed().rop.chain("eax", 0xDEADBEEF, "ebx", 0x1000)'],
  },
  {
    name: "rop.chain_vp",
    description: "Builds a VirtualProtect PUSHAD chain from the loaded ROP corpus.",
    usage: "dx @$osed().rop.chain_vp(virtualProtect?, retGadget?, returnAddress?, lpAddress?, dwSize?, writable?, flNewProtect?, mode?)",
    examples: ["dx @$osed().rop.chain_vp(0x7C801AD0, 0x62501010, 0x625011AF)"],
  },
  {
    name: "rop.chain_wpm",
    description: "Builds a constrained WriteProcessMemory PUSHAD chain from the loaded ROP corpus.",
    usage: "dx @$osed().rop.chain_wpm(writeProcessMemory?, returnAddress?, lpBuffer?, nSize?, writable?)",
    examples: ["dx @$osed().rop.chain_wpm(0x7C802213, 0x625011AF, 0x0012F800, 0x200)"],
  },
  {
    name: "rop.chain_va",
    description: "Builds a constrained VirtualAlloc PUSHAD chain from the loaded ROP corpus.",
    usage: "dx @$osed().rop.chain_va(virtualAlloc?, returnAddress?, lpAddress?, flAllocationType?, flProtect?)",
    examples: ["dx @$osed().rop.chain_va(0x7C809AE1)"],
  },
  {
    name: "rop.frame_vp",
    description: "Builds a flat VirtualProtect stdcall frame without requiring ROP gadgets.",
    usage: "dx @$osed().rop.frame_vp(virtualProtect?, returnAddress?, lpAddress?, dwSize?, flNewProtect?, writable?, badchars?)",
    examples: ['dx @$osed().rop.frame_vp(0x7C801AD0, 0x625011AF, 0x0012F800, 0x201, 0x40, 0x62506000, "00 0A 0D")'],
  },
  {
    name: "rop.frame_wpm",
    description: "Builds a flat WriteProcessMemory stdcall frame without requiring ROP gadgets.",
    usage: "dx @$osed().rop.frame_wpm(writeProcessMemory?, returnAddress?, hProcess?, lpBaseAddress?, lpBuffer?, nSize?, writable?, badchars?)",
    examples: ['dx @$osed().rop.frame_wpm(0x7C802213, 0x625011AF, 0xFFFFFFFF, 0x62502000, 0x0012F800, 0x200, 0x62506000, "00")'],
  },
  {
    name: "rop.frame_va",
    description: "Builds a flat VirtualAlloc stdcall frame without requiring ROP gadgets.",
    usage: "dx @$osed().rop.frame_va(virtualAlloc?, returnAddress?, lpAddress?, dwSize?, flAllocationType?, flProtect?, badchars?)",
    examples: ['dx @$osed().rop.frame_va(0x7C809AE1, 0x625011AF, 0, 0x201, 0x1000, 0x40, "00 0A 0D")'],
  },
  {
    name: "code_caves",
    description: "Finds contiguous null/int3/nop padding regions in PE sections with exploitation classification, ASLR awareness, and bad-character filtering. Detection heuristics inspired by nop-tech/codecaver (https://github.com/nop-tech/codecaver).",
    usage: "dx @$osed().code_caves(module?, minSize?, maxResults?, badChars?, capability?)",
    examples: [
      "dx @$osed().code_caves()",
      'dx @$osed().code_caves("essfunc")',
      'dx @$osed().code_caves("essfunc", 100)',
      'dx @$osed().code_caves("essfunc", 50, 25, "00 0A 0D")',
      'dx @$osed().code_caves("", 50, 25, "", "EXEC")',
    ],
  },
  {
    name: "sc.iat",
    description: "Enumerates imported addresses for a module, optionally filtered by DLL or symbol substring.",
    usage: "dx @$osed().sc.iat(module?, filter?)",
    examples: ["dx @$osed().sc.iat()", "dx @$osed().sc.iat(\"app.exe\", \"Virtual\")"],
  },
  {
    name: "sc.iat_find",
    description: "Searches all loaded modules for matching IAT entries.",
    usage: "dx @$osed().sc.iat_find(symbol)",
    examples: ["dx @$osed().sc.iat_find(\"VirtualAlloc\")"],
  },
  {
    name: "sc.iat_ptr",
    description: "Resolves one imported symbol to its IAT slot and current target pointer.",
    usage: "dx @$osed().sc.iat_ptr(module, symbol)",
    examples: ["dx @$osed().sc.iat_ptr(\"app.exe\", \"VirtualProtect\")"],
  },
  {
    name: "sc.exportdir",
    description: "Shows PE export directory addresses and table metadata.",
    usage: "dx @$osed().sc.exportdir(module)",
    examples: ["dx @$osed().sc.exportdir(\"kernel32\")"],
  },
  {
    name: "sc.export",
    description: "Resolves an export by name and reports ordinal, RVA, VA, and forwarder data.",
    usage: "dx @$osed().sc.export(module, symbol)",
    examples: ["dx @$osed().sc.export(\"kernel32\", \"GetProcAddress\")"],
  },
  {
    name: "sc.exportwalk",
    description: "Walks PE export resolution checkpoints.",
    usage: "dx @$osed().sc.exportwalk(module, symbol?, verbose?)",
    examples: ["dx @$osed().sc.exportwalk(\"kernel32\", \"GetProcAddress\")"],
  },
  {
    name: "sc.exportat",
    description: "Resolves an export by ordinal index.",
    usage: "dx @$osed().sc.exportat(module, ordinalIndex)",
    examples: ["dx @$osed().sc.exportat(\"kernel32\", 842)"],
  },
  {
    name: "sc.hashresolve",
    description: "Resolves an API hash against module exports.",
    usage: "dx @$osed().sc.hashresolve(module, hashValue, algorithm?)",
    examples: ["dx @$osed().sc.hashresolve(\"kernel32\", 0x7c0dfcaa, \"ROR13\")"],
  },
  {
    name: "sc.exports",
    description: "Enumerates exported symbols, optionally filtered by substring.",
    usage: "dx @$osed().sc.exports(module, filter?)",
    examples: ["dx @$osed().sc.exports(\"kernel32\", \"Virtual\")"],
  },
  {
    name: "sc.resolve",
    description: "Resolves one export to an address.",
    usage: "dx @$osed().sc.resolve(module, symbol)",
    examples: ["dx @$osed().sc.resolve(\"kernel32\", \"WinExec\")"],
  },
  {
    name: "sc.hashes",
    description: "Hashes named exports with the selected shellforge-compatible algorithm.",
    usage: "dx @$osed().sc.hashes(module, algorithm?)",
    examples: ["dx @$osed().sc.hashes(\"kernel32\", \"crc32\")"],
  },
  {
    name: "sc.hash",
    description: "Hashes one API name.",
    usage: "dx @$osed().sc.hash(name, algorithm?)",
    examples: ["dx @$osed().sc.hash(\"WinExec\", \"ROR13\")"],
  },
  {
    name: "sc.algorithms",
    description: "Lists supported API hash algorithms.",
    usage: "dx @$osed().sc.algorithms()",
    examples: ["dx @$osed().sc.algorithms()"],
  },
  {
    name: "sc.pe",
    description: "Prints PE header fields for a module.",
    usage: "dx @$osed().sc.pe(module)",
    examples: ["dx @$osed().sc.pe(\"kernel32\")"],
  },
  {
    name: "sc.base",
    description: "Resolves a module base address.",
    usage: "dx @$osed().sc.base(module)",
    examples: ["dx @$osed().sc.base(\"kernel32\")"],
  },
  {
    name: "sc.modules",
    description: "Lists loaded modules.",
    usage: "dx @$osed().sc.modules()",
    examples: ["dx @$osed().sc.modules()"],
  },
  {
    name: "sc.peb",
    description: "Dumps current PEB-oriented module evidence.",
    usage: "dx @$osed().sc.peb()",
    examples: ["dx @$osed().sc.peb()"],
  },
  {
    name: "sc.module_pages",
    description: "Reports module size and estimated page count.",
    usage: "dx @$osed().sc.module_pages(module)",
    examples: ["dx @$osed().sc.module_pages(\"kernel32\")"],
  },
  {
    name: "sc.page_summary",
    description: "Buckets module pages by protection value.",
    usage: "dx @$osed().sc.page_summary(module)",
    examples: ["dx @$osed().sc.page_summary(\"kernel32\")"],
  },
  {
    name: "stackmap",
    description: "Maps the call stack at crash time, separating pattern provenance (PATTERN), explicit control evidence (CONTROLLED_DATA), and repeated-byte inference (LIKELY_CONTROLLED_DATA). Chain entry remains pattern-specific.",
    usage: "dx @$osed().stackmap(depth?, patternLength?)",
    examples: [
      "dx @$osed().stackmap()",
      "dx @$osed().stackmap(128)",
      "dx @$osed().stackmap(64, 20000)",
    ],
  },
  {
    name: "exploit.state",
    description: "Views or updates the cached exploit state used by rop.synthesize(). Populated automatically by triage(); individual fields can be set or overridden manually.",
    usage: "dx @$osed().exploit.state(overrides?)",
    examples: [
      "dx @$osed().exploit.state()",
    ],
  },
  {
    name: "exploit.clear",
    description: "Clears the cached exploit state.",
    usage: "dx @$osed().exploit.clear()",
    examples: ["dx @$osed().exploit.clear()"],
  },
  {
    name: "rop.gadget_info",
    description: "Full semantic breakdown of a single gadget by address, or inspect a chain step by index. Shows instruction sequence, all capabilities, side effects (clobbers, fillers, safety), stack delta, retN, register transforms, memory reads/writes, badchar safety, and all corpus locations. For value/filler steps, shows the slot kind, hex value, role, and badchar safety.",
    usage: "dx @$osed().rop.gadget_info(address | {step: N})",
    examples: [
      "dx @$osed().rop.gadget_info(0x10154112)",
      "dx @$osed().rop.gadget_info(0x625011AF)",
      "dx @$osed().rop.gadget_info({step: 3})",
    ],
    details: "Deep-dives a single gadget from the active corpus. Unlike corpus.lookup (which gives a quick summary), gadget_info exposes every semantic property the pipeline knows about the gadget, including the full side-effect model from value_solver — the same analysis rop.generate uses when deciding whether a gadget is safe to include in a chain. With {step: N}, inspects the Nth step in the last generated chain: for gadget steps it recurses into the full breakdown; for value/filler/placeholder steps it reports the slot kind, hex value, comment, and badchar safety.",
    seeAlso: ["rop.corpus.lookup", "rop.query", "rop.equiv", "rop.memory_plan"],
  },
  {
    name: "rop.chain_edit",
    description: "Swaps a gadget at a specific step index in the last generated or edited chain and re-emits the Python. Supports iterative editing — run chain_edit repeatedly to refine a chain without re-running the full pipeline. Shows a before/after diff, checks badchar safety, and warns about side effects.",
    usage: "dx @$osed().rop.chain_edit(stepIndex, newGadgetAddress)",
    examples: [
      "dx @$osed().rop.chain_edit(0, 0x625011AF)",
      'dx @$osed().rop.chain_edit({step: 2, address: 0x10154112})',
    ],
    details: "Edits the chain in place: replaces the gadget at the given step index with a new address, looks up the new gadget in the corpus for its instruction label, and re-emits the full Python chain. Accepts the result of both rop.generate and previous rop.chain_edit calls, so you can edit iteratively. Shows an OldSequence/NewSequence diff of the replaced step, checks whether the new address is badchar-safe, and warns about clobbers via gadgetEffects. Only gadget steps can be edited — value/filler slots cannot. The step index is zero-based.",
    seeAlso: ["rop.generate", "rop.build", "rop.gadget_info", "rop.memory_plan"],
  },
  {
    name: "sc.iat_scan",
    description: "Bulk IAT dump across all loaded modules. Shows every IAT entry with its slot address and whether that slot address is badchar-safe. Use to find usable IAT slots for DEP bypass chains.",
    usage: 'dx @$osed().sc.iat_scan(badchars?)',
    examples: [
      "dx @$osed().sc.iat_scan()",
      'dx @$osed().sc.iat_scan("00 0a 0d")',
    ],
    details: "Enumerates the Import Address Table of every loaded module and reports each entry's slot address, target, and badchar safety. Without badchars, all slots show as safe. This is the bulk version of sc.iat (single module) and sc.iat_find (symbol search) — it gives you the full picture across the process.",
    seeAlso: ["sc.iat", "sc.iat_find", "sc.iat_ptr"],
  },
  {
    name: "rop.memory_plan",
    description: "Visualizes the full stack layout of the last generated chain. Shows each DWORD with its byte offset, hex value, role (gadget/value/filler/retN pad/placeholder), badchar safety, and semantic comment. Use to debug chains that crash or verify the layout before proving.",
    usage: "dx @$osed().rop.memory_plan(baseOffset?)",
    examples: [
      "dx @$osed().rop.memory_plan()",
      "dx @$osed().rop.memory_plan(0x218)",
    ],
    details: "Reads the chain from the last rop.generate or rop.chain_edit result. The optional base offset shifts all displayed offsets — set it to your EIP-to-chain distance so offsets match your exploit buffer layout. Badchar status is checked against the active corpus badchar set.",
    seeAlso: ["rop.generate", "rop.verify", "rop.chain_edit", "rop.gadget_info"],
  },
];

export function findHelpEntry(name: string): HelpEntry | undefined {
  const normalized = name.trim().toLowerCase();
  return NAMESPACE_HELP_ENTRIES.find((entry) => entry.name.toLowerCase() === normalized);
}

export function helpRows(entry: HelpEntry): Array<Record<string, string>> {
  return [
    {
      Helper: entry.name,
      Usage: entry.usage,
      Description: entry.description,
    },
    ...normalizeHelpExamples(entry.examples).map((example) => ({
      Helper: "example",
      Usage: example.command,
      Description: "",
    })),
    ...(entry.seeAlso && entry.seeAlso.length > 0
      ? [{ Helper: "see also", Usage: entry.seeAlso.join(", "), Description: "" }]
      : []),
  ];
}
