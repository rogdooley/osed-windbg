import { describe, expect, test } from "vitest";
import { buildCapabilityIndexFromRpPlusText } from "../src/rop";
import { verifyChain, parseManualChain } from "../src/rop/chain_verifier";
import type { ChainStep } from "../src/rop/chain";

const provenance = {
  module: "target.dll",
  executable: "EXACT" as const,
  writable: "CONSERVATIVE" as const,
  aslr: "CONSERVATIVE" as const,
  rebaseable: "CONSERVATIVE" as const,
};

describe("x64 chain verifier (8-byte words)", () => {
  test("parseManualChain reads 16-hex qwords into valueBig at pointerSize 8", () => {
    const steps = parseManualChain("1122334455667788 00007FFEDEADBEEF", 8);
    expect(steps[0].valueBig).toBe(0x1122334455667788n);
    expect(steps[1].valueBig).toBe(0x00007ffedeadbeefn);
    expect(steps[0].comment).toContain("QWORD");
  });

  test("x86 parseManualChain is unchanged (DWORD, no valueBig)", () => {
    const steps = parseManualChain("41424344 DEADBEEF");
    expect(steps[0].value).toBe(0x41424344);
    expect(steps[0].valueBig).toBeUndefined();
    expect(steps[0].comment).toContain("DWORD");
  });

  test("static layout uses 8-byte slots and does not truncate 64-bit addresses", () => {
    const steps: ChainStep[] = [
      { kind: "gadget", address: 0x7ffedead0000n, comment: "pop rax ; ret" },
      { kind: "value", value: 0x11223344, valueBig: 0x1122334455667788n, comment: "rax" },
    ];
    const report = verifyChain({ steps, badchars: [], pointerSize: 8 });
    expect(report.static.totalStackBytes).toBe(16); // 2 words * 8 bytes
    // Second word starts at byte offset 8, not 4.
    const report2 = verifyChain({ steps, badchars: [0x88], pointerSize: 8 });
    const hit = report2.static.badcharHits.find((h) => h.byte === 0x88);
    expect(hit?.byteOffset).toBe(8); // low byte of the qword at slot 1
  });

  test("badchar scan covers all 8 bytes of a qword", () => {
    const steps: ChainStep[] = [
      { kind: "value", value: 0, valueBig: 0x00007ffedeadbeefn, comment: "ptr" },
    ];
    const report = verifyChain({ steps, badchars: [0x00], pointerSize: 8 });
    // The two high null bytes (positions 6 and 7) must be detected.
    const positions = report.static.badcharHits.map((h) => h.bytePosition).sort();
    expect(positions).toContain(6);
    expect(positions).toContain(7);
  });

  test("runtime trace simulates 64-bit pop/neg with full-width values", () => {
    const corpus = buildCapabilityIndexFromRpPlusText(
      ["0x7ffe00001000: pop rax ; ret ;", "0x7ffe00002000: neg rax ; ret ;"].join("\n"),
      { provenance }, "x64",
    );
    const steps: ChainStep[] = [
      { kind: "gadget", address: 0x7ffe00001000n, comment: "pop rax" },
      { kind: "value", value: 5, valueBig: 0x5n, comment: "rax = 5" },
      { kind: "gadget", address: 0x7ffe00002000n, comment: "neg rax" },
    ];
    const report = verifyChain({ steps, badchars: [], corpus, pointerSize: 8 });
    expect(report.runtime.available).toBe(true);
    // neg(5) over 64 bits = 0xFFFFFFFFFFFFFFFB, rendered as a 16-hex qword.
    expect(report.runtime.finalRegisters.rax).toBe("0xFFFFFFFFFFFFFFFB");
  });
});
