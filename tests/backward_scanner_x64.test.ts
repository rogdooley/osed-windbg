import { describe, expect, test } from "vitest";
import { tryDecodeInsn } from "../src/core/backward_scanner";

function dec(bytes: number[], arch: "x86" | "x64" = "x64") {
  return tryDecodeInsn(Uint8Array.from(bytes), 0, arch);
}

describe("x64 REX-aware decoding", () => {
  test("pop of the 64-bit base registers", () => {
    expect(dec([0x58])?.mnemonic).toBe("pop rax");
    expect(dec([0x5c])?.mnemonic).toBe("pop rsp");
    expect(dec([0x5f])?.mnemonic).toBe("pop rdi");
    expect(dec([0x58])?.length).toBe(1);
  });

  test("REX.B extends pop into r8..r15", () => {
    expect(dec([0x41, 0x58])?.mnemonic).toBe("pop r8");
    expect(dec([0x41, 0x5f])?.mnemonic).toBe("pop r15");
    expect(dec([0x41, 0x58])?.length).toBe(2);
  });

  test("push of 64-bit registers", () => {
    expect(dec([0x50])?.mnemonic).toBe("push rax");
    expect(dec([0x54])?.mnemonic).toBe("push rsp");
    expect(dec([0x41, 0x54])?.mnemonic).toBe("push r12");
  });

  test("0x40-0x4f are REX prefixes, not inc/dec", () => {
    // Bare REX (0x40) then pop rax.
    expect(dec([0x40, 0x58])?.mnemonic).toBe("pop rax");
    // A lone REX with no following opcode does not decode.
    expect(dec([0x48])).toBeUndefined();
    // Same bytes on x86 are still inc/dec.
    expect(dec([0x48], "x86")?.mnemonic).toBe("dec eax");
  });

  test("REX.W mov reg, reg (stack pivots)", () => {
    expect(dec([0x48, 0x89, 0xc4])?.mnemonic).toBe("mov rsp, rax");
    expect(dec([0x48, 0x89, 0xec])?.mnemonic).toBe("mov rsp, rbp");
    // REX.R/B reach the extended registers.
    expect(dec([0x4d, 0x89, 0xc1])?.mnemonic).toBe("mov r9, r8");
  });

  test("REX.W xchg with rsp", () => {
    expect(dec([0x48, 0x94])?.mnemonic).toBe("xchg rax, rsp");
    // 0x87 /r keeps the x86 operand ordering (dst=r/m): symmetric for xchg.
    expect(dec([0x48, 0x87, 0xcc])?.mnemonic).toBe("xchg rsp, rcx");
  });

  test("jmp/call through 64-bit registers", () => {
    expect(dec([0xff, 0xe0])?.mnemonic).toBe("jmp rax");
    expect(dec([0xff, 0xe4])?.mnemonic).toBe("jmp rsp");
    expect(dec([0xff, 0xd0])?.mnemonic).toBe("call rax");
    expect(dec([0x41, 0xff, 0xe0])?.mnemonic).toBe("jmp r8");
  });

  test("movabs r64, imm64 and zero-extending 32-bit mov", () => {
    expect(dec([0x48, 0xb8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11])).toEqual({
      length: 10,
      mnemonic: "mov rax, 0x1122334455667788",
    });
    // No REX.W: 32-bit immediate into the zero-extending 32-bit register.
    expect(dec([0xb8, 0x44, 0x33, 0x22, 0x11])?.mnemonic).toBe("mov eax, 0x11223344");
    expect(dec([0x41, 0xb8, 0x44, 0x33, 0x22, 0x11])?.mnemonic).toBe("mov r8d, 0x11223344");
  });

  test("REX.W widens ALU register forms", () => {
    expect(dec([0x48, 0x01, 0xc3])?.mnemonic).toBe("add rbx, rax");
    expect(dec([0x48, 0x31, 0xc0])?.mnemonic).toBe("xor rax, rax");
  });

  test("64-bit memory operands render as qword", () => {
    // mov rax, qword [rcx]  = 48 8b 01
    expect(dec([0x48, 0x8b, 0x01])?.mnemonic).toBe("mov rax, qword [rcx]");
  });

  test("x86 output is unchanged for the same opcodes", () => {
    expect(dec([0x58], "x86")?.mnemonic).toBe("pop eax");
    expect(dec([0x89, 0xc4], "x86")?.mnemonic).toBe("mov esp, eax");
    expect(dec([0xff, 0xe0], "x86")?.mnemonic).toBe("jmp eax");
  });
});
