import { describe, expect, test } from "vitest";
import {
  archForPointerSize,
  byteRegisterParent,
  canonicalRegisters,
  registerOperand,
  registersInMemoryExpression,
} from "../src/semantics/registers";
import { parseRpPlusSequences } from "../src/semantics/rpplus-provider";
import { composeSemanticSequence } from "../src/semantics/compose";
import type { RegisterExpr } from "../src/semantics/types";

describe("register model (registers.ts)", () => {
  test("archForPointerSize maps width to architecture", () => {
    expect(archForPointerSize(4)).toBe("x86");
    expect(archForPointerSize(8)).toBe("x64");
  });

  test("canonical sets differ by arch", () => {
    expect(canonicalRegisters("x86")).toContain("eax");
    expect(canonicalRegisters("x86")).not.toContain("rax");
    expect(canonicalRegisters("x64")).toContain("rax");
    expect(canonicalRegisters("x64")).toContain("r15");
    expect(canonicalRegisters("x64")).not.toContain("eax");
  });

  test("registerOperand: x86 recognizes only 32-bit full registers", () => {
    expect(registerOperand("eax", "x86")).toBe("eax");
    expect(registerOperand("al", "x86")).toBeUndefined();
    expect(registerOperand("ax", "x86")).toBeUndefined();
    expect(registerOperand("rax", "x86")).toBeUndefined();
  });

  test("registerOperand: x64 canonicalizes 64- and 32-bit forms to the 64-bit parent", () => {
    expect(registerOperand("rax", "x64")).toBe("rax");
    expect(registerOperand("eax", "x64")).toBe("rax"); // 32-bit write zero-extends
    expect(registerOperand("r8", "x64")).toBe("r8");
    expect(registerOperand("r8d", "x64")).toBe("r8");
    expect(registerOperand("ax", "x64")).toBeUndefined(); // 16-bit is partial, not full
  });

  test("byteRegisterParent resolves 8-bit registers per arch", () => {
    expect(byteRegisterParent("al", "x86")).toBe("eax");
    expect(byteRegisterParent("al", "x64")).toBe("rax");
    expect(byteRegisterParent("r8b", "x64")).toBe("r8");
    expect(byteRegisterParent("r8b", "x86")).toBeUndefined();
  });

  test("registersInMemoryExpression extracts canonical base registers", () => {
    expect(registersInMemoryExpression("dword [eax+0x10]", "x86")).toEqual(["eax"]);
    expect(registersInMemoryExpression("qword [rcx+0x8]", "x64")).toEqual(["rcx"]);
    expect(registersInMemoryExpression("[r14]", "x64")).toEqual(["r14"]);
  });
});

// ─── Engine-level x64 tracking ───────────────────────────────────────────────

function summaryOf(text: string) {
  const [sequence] = parseRpPlusSequences(`0x140001000: ${text} ;  (1 found)\n`);
  return composeSemanticSequence(sequence, "x64").summary;
}

describe("semantic engine tracks x64 gadgets", () => {
  test("pop rax ; ret writes rax", () => {
    const summary = summaryOf("pop rax ; ret");
    expect(summary.writes.values.exact.has("rax")).toBe(true);
  });

  test("mov rcx, rax ; ret models rcx <- rax", () => {
    const summary = summaryOf("mov rcx, rax ; ret");
    const rcx = summary.registerTransforms.rcx as RegisterExpr;
    expect(rcx.kind).toBe("affine");
    if (rcx.kind === "affine") expect(rcx.base).toBe("rax");
  });

  test("mov eax, 0x11223344 ; ret zero-extends into rax (canonical)", () => {
    const summary = summaryOf("mov eax, 0x11223344 ; ret");
    const rax = summary.registerTransforms.rax as RegisterExpr;
    expect(rax.kind).toBe("constant");
    if (rax.kind === "constant") expect(rax.value >>> 0).toBe(0x11223344);
    // The x86 canonical name must not appear as a separate tracked register.
    expect(summary.registerTransforms).not.toHaveProperty("eax");
  });

  test("pop r8 ; ret writes the extended register r8", () => {
    const summary = summaryOf("pop r8 ; ret");
    expect(summary.writes.values.exact.has("r8")).toBe(true);
  });

  test("mov rax, [rcx] ; ret reads rcx and loads rax from memory", () => {
    const summary = summaryOf("mov rax, [rcx] ; ret");
    expect(summary.reads.values.exact.has("rcx")).toBe(true);
    const rax = summary.registerTransforms.rax as RegisterExpr;
    expect(rax.kind).toBe("memory");
  });
});
