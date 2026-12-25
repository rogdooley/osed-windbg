import { describe, expect, test } from "vitest";
import {
  buildCapabilityIndexFromRpPlusText,
  planExploitStrategy,
  synthesize,
  type ExploitState,
} from "../src/rop";

const provenance = {
  module: "target.dll",
  executable: "EXACT" as const,
  writable: "CONSERVATIVE" as const,
  aslr: "CONSERVATIVE" as const,
  rebaseable: "CONSERVATIVE" as const,
};

// Badchar-free gadget addresses so shape assertions are not masked by the
// null bytes that real x64 addresses carry.
const x64Corpus = [
  "0x11111111: pop rcx ; ret ;",
  "0x22222222: pop rdx ; ret ;",
  "0x33333333: pop r8 ; ret ;",
  "0x44444444: pop r9 ; ret ;",
].join("\n");

function x64State(overrides: Partial<ExploitState> = {}): ExploitState {
  return {
    pointerSize: 8,
    control: { mechanism: "saved-ret", instructionPointerControlled: true },
    stack: {
      controlledBeforeEsp: 0,
      controlledAfterEsp: 4096,
      contiguousControlledBytes: 4096,
      readable: true,
      writable: true,
      executable: false,
    },
    registers: {},
    constraints: { badchars: [], apiResolution: "direct" },
    ...overrides,
  };
}

describe("x64 fastcall synthesis", () => {
  test("routes to FASTCALL_FRAME and loads RCX/RDX/R8/R9 from the corpus", () => {
    const index = buildCapabilityIndexFromRpPlusText(x64Corpus, { provenance }, "x64");
    const plan = planExploitStrategy(index, { strategy: "VirtualAlloc" });
    const result = synthesize(index, plan, x64State());

    expect(result.entryPath).toBe("FASTCALL_FRAME");
    expect(result.shape).toBe("FASTCALL_REGISTER_FRAME");
    expect(result.layoutProduced).toBe(true);

    // Each argument register is loaded by a real corpus gadget.
    for (const [reg, addr] of [["rcx", 0x11111111], ["rdx", 0x22222222], ["r8", 0x33333333], ["r9", 0x44444444]] as const) {
      const slot = result.slots.find((s) => s.role === `setup-pop-${reg}`);
      expect(slot?.step.kind).toBe("gadget");
      expect(slot?.step.address).toBe(BigInt(addr));
    }
  });

  test("frame uses 8-byte slots, 32-byte shadow space, and a post-call return slot", () => {
    const index = buildCapabilityIndexFromRpPlusText(x64Corpus, { provenance }, "x64");
    const plan = planExploitStrategy(index, { strategy: "VirtualAlloc" });
    const result = synthesize(index, plan, x64State());

    expect(result.slots.every((s) => s.size === 8)).toBe(true);
    expect(result.slots.filter((s) => s.role === "shadow-space").length).toBe(4);
    expect(result.slots.some((s) => s.role === "api-address")).toBe(true);
    expect(result.slots.some((s) => s.role === "return-address")).toBe(true);
    // totalBytes is a multiple of 8 and matches the slot count.
    expect(result.totalBytes).toBe(result.slots.length * 8);
  });

  test("missing register loader blocks the chain honestly", () => {
    // Corpus lacks a pop r9 loader.
    const partial = ["0x11111111: pop rcx ; ret ;", "0x22222222: pop rdx ; ret ;", "0x33333333: pop r8 ; ret ;"].join("\n");
    const index = buildCapabilityIndexFromRpPlusText(partial, { provenance }, "x64");
    const plan = planExploitStrategy(index, { strategy: "VirtualAlloc" });
    const result = synthesize(index, plan, x64State());

    expect(result.status).toBe("blocked");
    expect(result.blockers.some((b) => /r9/.test(b.message))).toBe(true);
  });

  test("null-byte arg values are flagged across all 8 bytes", () => {
    const index = buildCapabilityIndexFromRpPlusText(x64Corpus, { provenance }, "x64");
    const plan = planExploitStrategy(index, { strategy: "VirtualAlloc" });
    // null is a badchar: the small constant args (0x1000, 0x40, ...) have null upper bytes.
    const result = synthesize(index, plan, x64State({ constraints: { badchars: [0x00], apiResolution: "direct" } }));

    expect(result.status).toBe("complete-with-violations");
    expect(result.violations.some((v) => /badchar/.test(v.message))).toBe(true);
  });

  test("x86 state still uses the stdcall paths", () => {
    const index = buildCapabilityIndexFromRpPlusText("0x1000: ret ;", { provenance });
    const plan = planExploitStrategy(index, { strategy: "VirtualProtect" });
    const result = synthesize(index, plan, x64State({ pointerSize: 4, constraints: { badchars: [], apiResolution: "direct" } }));
    expect(result.entryPath).not.toBe("FASTCALL_FRAME");
  });
});
