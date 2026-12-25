import { describe, expect, test } from "vitest";
import {
  buildCapabilityIndexFromRpPlusText,
  formatChainPython,
  solveValue,
  type ValueRecipe,
} from "../src/rop";

const provenance = {
  module: "target.dll",
  executable: "EXACT" as const,
  writable: "CONSERVATIVE" as const,
  aslr: "CONSERVATIVE" as const,
  rebaseable: "CONSERVATIVE" as const,
};

function x64Index(lines: string[]) {
  return buildCapabilityIndexFromRpPlusText(lines.join("\n"), { provenance }, "x64");
}

// The value step a recipe produced (the word a pop consumes).
function firstValueStep(recipe: ValueRecipe) {
  return recipe.steps.find((s) => s.kind === "value");
}

describe("x64 value_solver (64-bit width)", () => {
  test("direct pop carries the full 64-bit value in valueBig", () => {
    const index = x64Index(["0x11111111: pop rax ; ret ;"]);
    const recipe = solveValue(index, "rax", 0x1122334455667788n, [], [], undefined, 8);
    expect(recipe?.recipe).toBe("direct");
    const v = firstValueStep(recipe!);
    expect(v?.valueBig).toBe(0x1122334455667788n);
    // stackBytes counts 8-byte words.
    expect(recipe!.stackBytes % 8).toBe(0);
  });

  test("negate avoids a null badchar using 64-bit two's complement", () => {
    const index = x64Index(["0x11111111: pop rax ; ret ;", "0x22222222: neg rax ; ret ;"]);
    // 0x05 has null upper bytes (bad); its 64-bit negation 0xffff...fffb does not.
    const recipe = solveValue(index, "rax", 0x05n, [0x00], [], undefined, 8);
    expect(recipe?.recipe).toBe("negate");
    const v = firstValueStep(recipe!);
    expect(v?.valueBig).toBe(0xfffffffffffffffbn);
  });

  test("complement uses the 64-bit mask, not the 32-bit one", () => {
    const index = x64Index(["0x11111111: pop rax ; ret ;", "0x22222222: not rax ; ret ;"]);
    // Force complement: direct (0x00 present) and negate unavailable (no neg gadget).
    const recipe = solveValue(index, "rax", 0x05n, [0x00], [], undefined, 8);
    expect(recipe?.recipe).toBe("complement");
    const v = firstValueStep(recipe!);
    expect(v?.valueBig).toBe(0xfffffffffffffffan); // ~0x05 over 64 bits
  });

  test("emitted Python packs the full value as a <Q qword", () => {
    const index = x64Index(["0x11111111: pop rax ; ret ;"]);
    const recipe = solveValue(index, "rax", 0xdeadbeefcafef00dn, [], [], undefined, 8);
    const py = formatChainPython({ steps: recipe!.steps }, 8);
    expect(py.some((l) => l.includes('pack("<Q"'))).toBe(true);
    expect(py.some((l) => l.includes("0xDEADBEEFCAFEF00D"))).toBe(true);
  });

  test("x86 solveValue is unchanged (default width 4)", () => {
    const index = buildCapabilityIndexFromRpPlusText("0x1000: pop eax ; ret ;", { provenance });
    const recipe = solveValue(index, "eax", 0x41424344, [])!;
    expect(recipe.recipe).toBe("direct");
    const v = firstValueStep(recipe);
    expect(v?.value).toBe(0x41424344);
    expect(v?.valueBig).toBeUndefined();
  });
});
