import { describe, expect, test } from "vitest";
import { sequencesFromLiveHits } from "../src/semantics/live-provider";
import { buildCapabilityIndexFromSequences, fixRetImmPadding, formatChainPython, hexWord, packFormat, planRegisterSetup, planRegisterSetupPacking, planVirtualAlloc, planVirtualAllocFrame, planVirtualProtect, planVirtualProtectFrame, planWriteProcessMemory, planWriteProcessMemoryFrame } from "../src/rop";
import type { ChainStep } from "../src/rop/chain";

// Chain construction over an index built from (synthetic) live gadget hits, so it
// exercises the full live -> index -> plan path.
const index = buildCapabilityIndexFromSequences(
  sequencesFromLiveHits([
    { mnemonic: "pop eax ; ret", address: BigInt(0x00401000), module: "vuln" },
    { mnemonic: "pop ebx ; ret", address: BigInt(0x00401010), module: "vuln" },
    { mnemonic: "pop ecx ; pop edx ; ret", address: BigInt(0x00401020), module: "vuln" },
  ]),
);

describe("register-setup chain construction", () => {
  test("emits gadget/value pairs at real addresses for satisfiable registers", () => {
    const plan = planRegisterSetup(index, [
      { register: "eax", value: 0xdeadbeef },
      { register: "ebx", value: 0x00001000 },
    ]);
    expect(plan.satisfied).toEqual(["eax", "ebx"]);
    expect(plan.unsatisfied).toEqual([]);
    expect(plan.stackBytes).toBe(16);
    expect(plan.steps).toEqual([
      { kind: "gadget", address: BigInt(0x00401000), comment: "pop eax ; ret" },
      { kind: "value", value: 0xdeadbeef, comment: "eax = 0xDEADBEEF" },
      { kind: "gadget", address: BigInt(0x00401010), comment: "pop ebx ; ret" },
      { kind: "value", value: 0x00001000, comment: "ebx = 0x00001000" },
    ]);
  });

  test("reports registers with only multi-pop gadgets as unsatisfied, with reason", () => {
    const plan = planRegisterSetup(index, [{ register: "ecx", value: 0x41414141 }]);
    expect(plan.satisfied).toEqual([]);
    expect(plan.unsatisfied).toEqual([
      { register: "ecx", reason: "only multi-pop or address-less load gadgets available" },
    ]);
  });

  test("reports registers with no load gadget at all", () => {
    const plan = planRegisterSetup(index, [{ register: "edi", value: 0 }]);
    expect(plan.unsatisfied).toEqual([{ register: "edi", reason: "no pop gadget found for register" }]);
  });

  test("formatChainPython renders paste-ready pack() lines", () => {
    const plan = planRegisterSetup(index, [{ register: "eax", value: 0xdeadbeef }]);
    expect(formatChainPython(plan)).toEqual([
      "from struct import pack",
      'rop = b""',
      'rop += pack("<I", 0x00401000)  # pop eax ; ret',
      'rop += pack("<I", 0xDEADBEEF)  # eax = 0xDEADBEEF',
    ]);
  });
});

describe("smarter chain construction: multi-pop and zeroing", () => {
  test("co-satisfies two registers with a single multi-pop gadget", () => {
    const multi = buildCapabilityIndexFromSequences(
      sequencesFromLiveHits([
        { mnemonic: "pop eax ; pop ebx ; ret", address: BigInt(0x00402000), module: "vuln" },
        { mnemonic: "pop eax ; ret", address: BigInt(0x00402100), module: "vuln" },
        { mnemonic: "pop ebx ; ret", address: BigInt(0x00402110), module: "vuln" },
      ]),
    );
    const plan = planRegisterSetup(multi, [
      { register: "eax", value: 0x11111111 },
      { register: "ebx", value: 0x22222222 },
    ]);
    expect(plan.satisfied).toEqual(["eax", "ebx"]);
    expect(plan.stackBytes).toBe(12); // one gadget slot + two value slots
    expect(plan.steps).toEqual([
      { kind: "gadget", address: BigInt(0x00402000), comment: "pop eax ; pop ebx ; ret" },
      { kind: "value", value: 0x11111111, comment: "eax = 0x11111111" },
      { kind: "value", value: 0x22222222, comment: "ebx = 0x22222222" },
    ]);
  });

  test("zeroes a value-0 target with xor, preferring it over a pop", () => {
    const both = buildCapabilityIndexFromSequences(
      sequencesFromLiveHits([
        { mnemonic: "xor eax, eax ; ret", address: BigInt(0x00404000), module: "vuln" },
        { mnemonic: "pop eax ; ret", address: BigInt(0x00404010), module: "vuln" },
      ]),
    );
    const plan = planRegisterSetup(both, [{ register: "eax", value: 0 }]);
    expect(plan.satisfied).toEqual(["eax"]);
    expect(plan.stackBytes).toBe(4); // xor gadget only, no value slot
    expect(plan.steps).toEqual([
      { kind: "gadget", address: BigInt(0x00404000), comment: "xor eax, eax ; ret (eax = 0)" },
    ]);
  });

  test("mixes zeroing and pop across targets", () => {
    const mixed = buildCapabilityIndexFromSequences(
      sequencesFromLiveHits([
        { mnemonic: "xor eax, eax ; ret", address: BigInt(0x00405000), module: "vuln" },
        { mnemonic: "pop ebx ; ret", address: BigInt(0x00405010), module: "vuln" },
      ]),
    );
    const plan = planRegisterSetup(mixed, [
      { register: "eax", value: 0 },
      { register: "ebx", value: 0x5 },
    ]);
    expect(plan.satisfied).toEqual(["eax", "ebx"]);
    expect(plan.steps).toEqual([
      { kind: "gadget", address: BigInt(0x00405000), comment: "xor eax, eax ; ret (eax = 0)" },
      { kind: "gadget", address: BigInt(0x00405010), comment: "pop ebx ; ret" },
      { kind: "value", value: 0x5, comment: "ebx = 0x00000005" },
    ]);
  });
});

describe("ret imm compensation", () => {
  test("pop reg ; ret 4 inserts one padding dword after the value", () => {
    const retImmIndex = buildCapabilityIndexFromSequences(
      sequencesFromLiveHits([
        { mnemonic: "pop eax ; ret 4", address: BigInt(0x00406000), module: "vuln" },
      ]),
    );
    const plan = planRegisterSetup(retImmIndex, [{ register: "eax", value: 0xDEAD }]);
    expect(plan.satisfied).toEqual(["eax"]);
    expect(plan.steps).toEqual([
      { kind: "gadget", address: BigInt(0x00406000), comment: "pop eax ; ret 4" },
      { kind: "value", value: 0xDEAD, comment: "eax = 0x0000DEAD" },
      { kind: "value", value: 0x41414141, comment: "padding (ret 4 compensation)" },
    ]);
    expect(plan.stackBytes).toBe(12);
  });

  test("plain ret is preferred over ret imm when both exist", () => {
    const bothIndex = buildCapabilityIndexFromSequences(
      sequencesFromLiveHits([
        { mnemonic: "pop eax ; ret 8", address: BigInt(0x00406000), module: "vuln" },
        { mnemonic: "pop eax ; ret", address: BigInt(0x00406010), module: "vuln" },
      ]),
    );
    const plan = planRegisterSetup(bothIndex, [{ register: "eax", value: 0x42 }]);
    expect(plan.steps).toEqual([
      { kind: "gadget", address: BigInt(0x00406010), comment: "pop eax ; ret" },
      { kind: "value", value: 0x42, comment: "eax = 0x00000042" },
    ]);
  });

  test("xor reg, reg ; ret 4 inserts padding after the zero gadget", () => {
    const zeroRetImm = buildCapabilityIndexFromSequences(
      sequencesFromLiveHits([
        { mnemonic: "xor eax, eax ; ret 4", address: BigInt(0x00406000), module: "vuln" },
      ]),
    );
    const plan = planRegisterSetup(zeroRetImm, [{ register: "eax", value: 0 }]);
    expect(plan.satisfied).toEqual(["eax"]);
    expect(plan.steps).toEqual([
      { kind: "gadget", address: BigInt(0x00406000), comment: "xor eax, eax ; ret 4 (eax = 0)" },
      { kind: "value", value: 0x41414141, comment: "padding (ret 4 compensation)" },
    ]);
  });

  test("PUSHAD chain inserts padding after ret imm pop gadgets", () => {
    const pushadRetImm = buildCapabilityIndexFromSequences(
      sequencesFromLiveHits([
        { mnemonic: "pop edi ; ret 4", address: BigInt(0x00407000), module: "vuln" },
        { mnemonic: "pop esi ; ret", address: BigInt(0x00407010), module: "vuln" },
        { mnemonic: "pop ebp ; ret", address: BigInt(0x00407020), module: "vuln" },
        { mnemonic: "pop ebx ; ret", address: BigInt(0x00407030), module: "vuln" },
        { mnemonic: "pop edx ; ret", address: BigInt(0x00407040), module: "vuln" },
        { mnemonic: "pop ecx ; ret", address: BigInt(0x00407050), module: "vuln" },
        { mnemonic: "pop eax ; ret", address: BigInt(0x00407060), module: "vuln" },
        { mnemonic: "pushad ; ret", address: BigInt(0x00407070), module: "vuln" },
      ]),
    );
    const plan = planVirtualProtect(pushadRetImm, { mode: "direct", virtualProtect: 0x7c801ad0 });
    // EDI's pop has ret 4: after [pop edi][edi value] the ret 4 reads the NEXT
    // gadget as its return address, THEN skips the padding — so the padding sits
    // AFTER the following gadget, not before it.
    const ediGadgetIdx = plan.steps.findIndex((s) => s.comment.includes("pop edi"));
    expect(ediGadgetIdx).toBeGreaterThanOrEqual(0);
    expect(plan.steps[ediGadgetIdx].comment).toContain("ret 4");
    expect(plan.steps[ediGadgetIdx + 2].kind).toBe("gadget"); // the return-address gadget
    expect(plan.steps[ediGadgetIdx + 3]).toEqual({
      kind: "value", value: 0x41414141, comment: "padding (ret 4 compensation)",
    });
    // ESI's pop is plain ret — no padding after its value.
    const esiGadgetIdx = plan.steps.findIndex((s) => s.comment.includes("pop esi"));
    expect(plan.steps[esiGadgetIdx].comment).not.toContain("ret 4");
  });

  test("multi-pop with ret imm inserts padding after all values", () => {
    const multiRetImm = buildCapabilityIndexFromSequences(
      sequencesFromLiveHits([
        { mnemonic: "pop ecx ; pop edx ; ret 8", address: BigInt(0x00408000), module: "vuln" },
      ]),
    );
    const plan = planRegisterSetup(multiRetImm, [
      { register: "ecx", value: 0xA },
      { register: "edx", value: 0xB },
    ]);
    expect(plan.satisfied).toEqual(["ecx", "edx"]);
    expect(plan.steps).toEqual([
      { kind: "gadget", address: BigInt(0x00408000), comment: "pop ecx ; pop edx ; ret 8" },
      { kind: "value", value: 0xA, comment: "ecx = 0x0000000A" },
      { kind: "value", value: 0xB, comment: "edx = 0x0000000B" },
      { kind: "value", value: 0x41414141, comment: "padding (ret 8 compensation)" },
      { kind: "value", value: 0x41414141, comment: "padding (ret 8 compensation)" },
    ]);
  });
});

describe("VirtualProtect goal template (PUSHAD technique)", () => {
  const vpIndex = buildCapabilityIndexFromSequences(
    sequencesFromLiveHits([
      { mnemonic: "pop edi ; ret", address: BigInt(0x00401000), module: "vuln" },
      { mnemonic: "pop esi ; ret", address: BigInt(0x00401010), module: "vuln" },
      { mnemonic: "pop ebp ; ret", address: BigInt(0x00401020), module: "vuln" },
      { mnemonic: "pop ebx ; ret", address: BigInt(0x00401030), module: "vuln" },
      { mnemonic: "pop edx ; ret", address: BigInt(0x00401040), module: "vuln" },
      { mnemonic: "pop ecx ; ret", address: BigInt(0x00401050), module: "vuln" },
      { mnemonic: "pop eax ; ret", address: BigInt(0x00401060), module: "vuln" },
      { mnemonic: "pushad ; ret", address: BigInt(0x00401070), module: "vuln" },
      { mnemonic: "ret", address: BigInt(0x00401080), module: "vuln" },
    ]),
  );

  test("defaults to RET-slide mode and resolves every gadget when addresses are supplied", () => {
    const plan = planVirtualProtect(vpIndex, {
      virtualProtect: 0x7c801ad0,
      returnAddress: 0x080414d3,
      dwSize: 0x201,
      writable: 0x0040a000,
    });
    expect(plan.satisfied).toEqual(["edi", "esi", "ebp", "ebx", "edx", "ecx", "eax"]);
    expect(plan.unsatisfied).toEqual([]);
    expect(plan.placeholders).toEqual([]);
    expect(plan.mode).toBe("ret-slide");
    expect(plan.hasPushad).toBe(true);
    expect(plan.stackBytes).toBe(60); // 7 pops + 7 values + pushad
    expect(plan.constraints).toEqual([
      "RET-slide PUSHAD mode uses saved ESP as lpAddress; verify ESP points into the shellcode/NOP sled when pushad executes.",
    ]);
    expect(plan.steps[1]).toEqual({ kind: "value", value: 0x00401080, comment: "edi = 0x00401080 (RET-slide gadget (first ret pops ESI into EIP))" });
    expect(plan.steps[7]).toEqual({ kind: "value", value: 0x201, comment: "ebx = 0x00000201 (dwSize)" });
    expect(plan.steps[plan.steps.length - 1]).toEqual({
      kind: "gadget",
      address: BigInt(0x00401070),
      comment: "pushad ; ret (builds the VirtualProtect call frame and dispatches)",
    });
  });

  test("emits named placeholders for runtime-dependent values", () => {
    const plan = planVirtualProtect(vpIndex, {});
    expect(plan.placeholders).toEqual(["VIRTUALPROTECT", "RETURN_ADDR", "WRITABLE"]);
    const python = formatChainPython(plan);
    expect(python).toContain('rop += pack("<I", VIRTUALPROTECT)  # esi = VIRTUALPROTECT (VirtualProtect (called by RET-slide))');
    expect(python).toContain('rop += pack("<I", 0x00000040)  # edx = 0x00000040 (flNewProtect = PAGE_EXECUTE_READWRITE)');
  });

  test("keeps direct mode explicit for the older dispatch layout", () => {
    const plan = planVirtualProtect(vpIndex, { mode: "direct", virtualProtect: 0x7c801ad0 });
    expect(plan.mode).toBe("direct");
    expect(plan.steps[1]).toEqual({ kind: "value", value: 0x7c801ad0, comment: "edi = 0x7C801AD0 (VirtualProtect (RET dispatches here))" });
    expect(plan.placeholders).toContain("LP_ADDRESS");
    expect(plan.constraints).toEqual([
      "direct PUSHAD mode uses saved ESP as dwSize; verify the saved stack pointer is an acceptable size argument before using the chain.",
    ]);
  });

  test("reports missing pushad and missing pop gadgets honestly", () => {
    const partial = buildCapabilityIndexFromSequences(
      sequencesFromLiveHits([{ mnemonic: "pop edi ; ret", address: BigInt(0x00401000), module: "vuln" }]),
    );
    const plan = planVirtualProtect(partial, { virtualProtect: 0x7c801ad0 });
    expect(plan.hasPushad).toBe(false);
    expect(plan.unsatisfied.some((entry) => entry.register === "pushad")).toBe(true);
    expect(plan.unsatisfied.some((entry) => entry.register === "edi" && entry.reason.includes("plain ret"))).toBe(true);
    expect(plan.unsatisfied.some((entry) => entry.register === "esi")).toBe(true);
    expect(plan.satisfied).toEqual([]);
  });
});

// Reuse the same full-gadget corpus for WPM and VA tests.
const fullCorpusHits = [
  { mnemonic: "pop edi ; ret", address: BigInt(0x00401000), module: "vuln" },
  { mnemonic: "pop esi ; ret", address: BigInt(0x00401010), module: "vuln" },
  { mnemonic: "pop ebp ; ret", address: BigInt(0x00401020), module: "vuln" },
  { mnemonic: "pop ebx ; ret", address: BigInt(0x00401030), module: "vuln" },
  { mnemonic: "pop edx ; ret", address: BigInt(0x00401040), module: "vuln" },
  { mnemonic: "pop ecx ; ret", address: BigInt(0x00401050), module: "vuln" },
  { mnemonic: "pop eax ; ret", address: BigInt(0x00401060), module: "vuln" },
  { mnemonic: "pushad ; ret", address: BigInt(0x00401070), module: "vuln" },
  { mnemonic: "ret", address: BigInt(0x00401080), module: "vuln" },
];
const fullIndex = buildCapabilityIndexFromSequences(sequencesFromLiveHits(fullCorpusHits));

describe("WriteProcessMemory goal template (PUSHAD technique)", () => {
  test("resolves all gadgets with hProcess = 0xFFFFFFFF hard-coded", () => {
    const plan = planWriteProcessMemory(fullIndex, {
      writeProcessMemory: 0x7c802213,
      returnAddress: 0x080414d3,
      lpBuffer: 0x00110000,
      nSize: 0x200,
      writable: 0x0040a000,
    });
    expect(plan.satisfied).toEqual(["edi", "esi", "ebp", "ebx", "edx", "ecx", "eax"]);
    expect(plan.unsatisfied).toEqual([]);
    expect(plan.hasPushad).toBe(true);
    expect(plan.constraints).toEqual([
      "direct PUSHAD WriteProcessMemory uses saved ESP as lpBaseAddress; this is only a DEP bypass if that saved ESP is already an executable destination.",
    ]);
    // EBP is always 0xFFFFFFFF (GetCurrentProcess pseudo-handle).
    const ebpValue = plan.steps.find((s) => s.comment.includes("hProcess"));
    expect(ebpValue?.value).toBe(0xFFFFFFFF >>> 0);
  });

  test("emits placeholders for runtime-dependent WPM values", () => {
    const plan = planWriteProcessMemory(fullIndex, {});
    expect(plan.placeholders).toContain("WRITEPROCESSMEMORY");
    expect(plan.placeholders).toContain("LP_BUFFER");
    expect(plan.placeholders).toContain("NSIZE");
    expect(plan.placeholders).toContain("WRITABLE");
    // EBP is always concrete (0xFFFFFFFF), so no placeholder for hProcess.
    expect(plan.placeholders).not.toContain("HPROCESS");
    const python = formatChainPython(plan);
    expect(python.some((line) => line.includes("WRITEPROCESSMEMORY"))).toBe(true);
    expect(python.some((line) => line.includes("0xFFFFFFFF"))).toBe(true);
  });

  test("pushad comment names WriteProcessMemory", () => {
    const plan = planWriteProcessMemory(fullIndex, {});
    const last = plan.steps[plan.steps.length - 1];
    expect(last.comment).toContain("WriteProcessMemory");
  });
});

describe("VirtualAlloc goal template (PUSHAD technique)", () => {
  test("resolves all gadgets with default MEM_COMMIT and PAGE_EXECUTE_READWRITE", () => {
    const plan = planVirtualAlloc(fullIndex, {
      virtualAlloc: 0x7c809ae1,
      returnAddress: 0x080414d3,
      lpAddress: 0,
    });
    expect(plan.satisfied).toEqual(["edi", "esi", "ebp", "ebx", "edx", "ecx", "eax"]);
    expect(plan.unsatisfied).toEqual([]);
    expect(plan.hasPushad).toBe(true);
    expect(plan.constraints).toEqual([
      "direct PUSHAD VirtualAlloc uses saved ESP as dwSize; verify this size is acceptable or use a different chain shape.",
    ]);
    // EBX = MEM_COMMIT (0x1000), EDX = PAGE_EXECUTE_READWRITE (0x40).
    const ebxValue = plan.steps.find((s) => s.comment.includes("flAllocationType"));
    expect(ebxValue?.value).toBe(0x1000);
    const edxValue = plan.steps.find((s) => s.comment.includes("flProtect"));
    expect(edxValue?.value).toBe(0x40);
  });

  test("allows overriding flAllocationType and flProtect", () => {
    const plan = planVirtualAlloc(fullIndex, {
      virtualAlloc: 0x7c809ae1,
      flAllocationType: 0x3000,
      flProtect: 0x04,
    });
    const ebxValue = plan.steps.find((s) => s.comment.includes("flAllocationType"));
    expect(ebxValue?.value).toBe(0x3000);
    const edxValue = plan.steps.find((s) => s.comment.includes("flProtect"));
    expect(edxValue?.value).toBe(0x04);
  });

  test("emits placeholders for VirtualAlloc runtime values", () => {
    const plan = planVirtualAlloc(fullIndex, {});
    expect(plan.placeholders).toContain("VIRTUALALLOC");
    expect(plan.placeholders).toContain("RETURN_ADDR");
    expect(plan.placeholders).toContain("LP_ADDRESS");
    // flAllocationType and flProtect have defaults — no placeholders.
    expect(plan.placeholders).not.toContain("FL_ALLOCATION_TYPE");
  });

  test("pushad comment names VirtualAlloc", () => {
    const plan = planVirtualAlloc(fullIndex, {});
    const last = plan.steps[plan.steps.length - 1];
    expect(last.comment).toContain("VirtualAlloc");
  });
});

describe("flat stdcall DEP frames", () => {
  test("builds a VirtualProtect frame without requiring gadgets", () => {
    const plan = planVirtualProtectFrame({
      virtualProtect: 0x62506060,
      returnAddress: 0x625011af,
      lpAddress: 0x0012f900,
      writable: 0x62509090,
    });
    expect(plan.steps).toEqual([
      { kind: "value", value: 0x62506060, comment: "ret target: VirtualProtect" },
      { kind: "value", value: 0x625011af, comment: "return address after VirtualProtect" },
      { kind: "value", value: 0x0012f900, comment: "lpAddress" },
      { kind: "value", value: 0x201, comment: "dwSize" },
      { kind: "value", value: 0x40, comment: "flNewProtect = PAGE_EXECUTE_READWRITE" },
      { kind: "value", value: 0x62509090, comment: "lpflOldProtect (writable dummy)" },
    ]);
    expect(plan.stackBytes).toBe(24);
    expect(plan.placeholders).toEqual([]);
  });

  test("emits placeholders and warns they still require badchar validation", () => {
    const plan = planVirtualProtectFrame({ badchars: [0, 10, 13] });
    expect(plan.placeholders).toEqual(["VIRTUALPROTECT", "RETURN_ADDR", "LP_ADDRESS", "WRITABLE"]);
    expect(plan.warnings).toEqual(expect.arrayContaining([
      "VIRTUALPROTECT: placeholder value must be checked against badchars after resolution.",
      "flNewProtect = PAGE_EXECUTE_READWRITE: 0x00000040 contains badchar byte(s) 0x00 in little-endian form.",
    ]));
    expect(plan.badcharViolations.length).toBeGreaterThan(0);
    expect(formatChainPython(plan)).toContain('rop += pack("<I", VIRTUALPROTECT)  # ret target: VirtualProtect');
  });

  test("builds WriteProcessMemory and VirtualAlloc flat frames with defaults", () => {
    const wpm = planWriteProcessMemoryFrame({ writeProcessMemory: 0x7c802213 });
    expect(wpm.steps[0]).toEqual({ kind: "value", value: 0x7c802213, comment: "ret target: WriteProcessMemory" });
    expect(wpm.steps[2]).toEqual({ kind: "value", value: 0xffffffff, comment: "hProcess = GetCurrentProcess() pseudo-handle" });
    expect(wpm.placeholders).toEqual(["RETURN_ADDR", "LP_BASE_ADDRESS", "LP_BUFFER", "NSIZE", "WRITABLE"]);

    const va = planVirtualAllocFrame({ virtualAlloc: 0x7c809ae1 });
    expect(va.steps[0]).toEqual({ kind: "value", value: 0x7c809ae1, comment: "ret target: VirtualAlloc" });
    expect(va.steps[3]).toEqual({ kind: "value", value: 0x201, comment: "dwSize" });
    expect(va.steps[4]).toEqual({ kind: "value", value: 0x1000, comment: "flAllocationType = MEM_COMMIT" });
    expect(va.steps[5]).toEqual({ kind: "value", value: 0x40, comment: "flProtect = PAGE_EXECUTE_READWRITE" });
  });
});

describe("ret N padding placement", () => {
  test("moves the padding after the following gadget (the return address)", () => {
    const steps = [
      { kind: "gadget" as const, address: BigInt(0x1000), comment: "add edx, ebx ; pop ebx ; ret 0x10" },
      { kind: "value" as const, value: 0x41414141, comment: "junk (ebx side effect)" },
      { kind: "value" as const, value: 0x41414141, comment: "padding (ret 16 compensation)" },
      { kind: "value" as const, value: 0x41414141, comment: "padding (ret 16 compensation)" },
      { kind: "gadget" as const, address: BigInt(0x2000), comment: "mov [eax], edx" },
    ];
    const fixed = fixRetImmPadding(steps);
    // gadget, junk(data), THEN the next gadget (return address), THEN the skipped padding
    expect(fixed.map((s) => s.kind)).toEqual(["gadget", "value", "gadget", "value", "value"]);
    expect(fixed[1].comment).toContain("junk");
    expect(fixed[2].address).toBe(BigInt(0x2000));
    expect(fixed[3].comment).toContain("padding");
    expect(fixed[4].comment).toContain("padding");
  });
});

describe("PUSHAD chain with badchars constructs null-tainted values", () => {
  // Corpus rich enough to construct 0x1000 / 0x40 arithmetically, at badchar-free addresses.
  const richIndex = buildCapabilityIndexFromSequences(
    sequencesFromLiveHits([
      { mnemonic: "pop eax ; ret", address: BigInt(0x11223301), module: "vuln" },
      { mnemonic: "pop ebx ; ret", address: BigInt(0x11223302), module: "vuln" },
      { mnemonic: "pop ecx ; ret", address: BigInt(0x11223303), module: "vuln" },
      { mnemonic: "pop edx ; ret", address: BigInt(0x11223304), module: "vuln" },
      { mnemonic: "pop esi ; ret", address: BigInt(0x11223305), module: "vuln" },
      { mnemonic: "pop edi ; ret", address: BigInt(0x11223306), module: "vuln" },
      { mnemonic: "pop ebp ; ret", address: BigInt(0x11223307), module: "vuln" },
      { mnemonic: "add edx, ebx ; ret", address: BigInt(0x11223308), module: "vuln" },
      { mnemonic: "add ebx, esi ; ret", address: BigInt(0x11223309), module: "vuln" },
      { mnemonic: "pushad ; ret", address: BigInt(0x1122330b), module: "vuln" },
    ]),
  );

  test("emits no null/badchar word for the tainted flAllocationType and flProtect", () => {
    const badchars = [0x00, 0x0a, 0x0d];
    const plan = planVirtualAlloc(richIndex, { badchars }, planRegisterSetupPacking);
    const bc = new Set(badchars);
    const hasBad = (v: number) => [0, 8, 16, 24].some((s) => bc.has((v >>> s) & 0xff));

    // The literal 0x1000 / 0x40 must NOT appear as popped constants — they are constructed.
    const literals = plan.steps.filter((s) => s.kind === "value" && s.value !== undefined).map((s) => s.value!);
    expect(literals).not.toContain(0x00001000);
    expect(literals).not.toContain(0x00000040);
    // No emitted numeric word may contain a badchar.
    for (const v of literals) expect(hasBad(v)).toBe(false);
    // ebx and edx were still satisfied (via construction).
    expect(plan.satisfied).toContain("ebx");
    expect(plan.satisfied).toContain("edx");
  });

  test("PUSHAD selection prefers a pop gadget from a stable module", () => {
    const unstable = 0x03d01000;
    const stable = 0x10001000;
    const idx = buildCapabilityIndexFromSequences(
      sequencesFromLiveHits([
        { mnemonic: "pop edi ; ret", address: BigInt(unstable), module: "reloc" },
        { mnemonic: "pop edi ; ret", address: BigInt(stable), module: "pref" },
        { mnemonic: "pop esi ; ret", address: BigInt(0x10002000), module: "pref" },
        { mnemonic: "pop ebp ; ret", address: BigInt(0x10003000), module: "pref" },
        { mnemonic: "pop ebx ; ret", address: BigInt(0x10004000), module: "pref" },
        { mnemonic: "pop edx ; ret", address: BigInt(0x10005000), module: "pref" },
        { mnemonic: "pop ecx ; ret", address: BigInt(0x10006000), module: "pref" },
        { mnemonic: "pop eax ; ret", address: BigInt(0x10007000), module: "pref" },
        { mnemonic: "pushad ; ret", address: BigInt(0x10008000), module: "pref" },
      ]),
    );
    const preferStable = (a: bigint) => a !== BigInt(unstable);
    const plan = planVirtualAlloc(idx, {}, undefined, preferStable);
    const ediStep = plan.steps.find((s) => s.comment.startsWith("pop edi"));
    expect(ediStep?.address).toBe(BigInt(stable));
  });

  test("without a value solver, tainted registers are reported, not silently popped", () => {
    const plan = planVirtualAlloc(richIndex, { badchars: [0x00, 0x0a, 0x0d] });
    const literals = plan.steps.filter((s) => s.kind === "value" && s.value !== undefined).map((s) => s.value!);
    expect(literals).not.toContain(0x00001000);
    expect(literals).not.toContain(0x00000040);
    expect(plan.unsatisfied.some((u) => u.register === "ebx")).toBe(true);
    expect(plan.unsatisfied.some((u) => u.register === "edx")).toBe(true);
  });
});

describe("arch-aware word emission (Phase 0)", () => {
  test("packFormat selects struct code by pointer size", () => {
    expect(packFormat(4)).toBe("<I");
    expect(packFormat(8)).toBe("<Q");
    expect(packFormat()).toBe("<I"); // default x86
  });

  test("hexWord pads to the pointer width and leaves x86 output unchanged", () => {
    expect(hexWord(0xdeadbeef, 4)).toBe("0xDEADBEEF");
    expect(hexWord(0xdeadbeef)).toBe("0xDEADBEEF"); // default x86
    expect(hexWord(0xdeadbeef, 8)).toBe("0x00000000DEADBEEF");
    expect(hexWord(BigInt("0x7ff612345678"), 8)).toBe("0x00007FF612345678");
  });

  test("formatChainPython emits <Q and 16-hex words for x64", () => {
    const steps: ChainStep[] = [
      { kind: "gadget", address: BigInt("0x140001000"), comment: "pop rax ; ret" },
      { kind: "value", value: 0xdeadbeef, comment: "rax = 0xDEADBEEF" },
    ];
    expect(formatChainPython({ steps }, 8)).toEqual([
      "from struct import pack",
      'rop = b""',
      'rop += pack("<Q", 0x0000000140001000)  # pop rax ; ret',
      'rop += pack("<Q", 0x00000000DEADBEEF)  # rax = 0xDEADBEEF',
    ]);
  });

  test("formatChainPython default stays byte-for-byte x86", () => {
    const steps: ChainStep[] = [
      { kind: "gadget", address: BigInt("0x00401000"), comment: "pop eax ; ret" },
      { kind: "value", value: 0xdeadbeef, comment: "eax = 0xDEADBEEF" },
    ];
    expect(formatChainPython({ steps })).toEqual([
      "from struct import pack",
      'rop = b""',
      'rop += pack("<I", 0x00401000)  # pop eax ; ret',
      'rop += pack("<I", 0xDEADBEEF)  # eax = 0xDEADBEEF',
    ]);
  });
});
