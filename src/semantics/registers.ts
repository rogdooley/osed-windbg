// Architecture-aware general-purpose register model.
//
// The semantic engine tracks one canonical register per physical register: the
// architecture's full-width name (32-bit on x86, 64-bit on x64). Every operand
// token is normalized to that canonical name so transforms compose correctly.
//
// The key x86-64 rule this encodes: a write to a 32-bit sub-register
// zero-extends into the full 64-bit register, so a 32-bit token is a
// *full-width* operand (it determines the whole canonical value). A 16- or
// 8-bit token is a *partial* write (upper bits preserved) and is NOT treated as
// a value-carrying register operand here — those are handled conservatively by
// dedicated byte rules or left unmodeled (fail-safe).

import type { Register } from "./types";

export type Arch = "x86" | "x64";

export const X86_REGISTERS: Register[] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];

export const X64_REGISTERS: Register[] = [
  "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
  "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
];

export function canonicalRegisters(arch: Arch): Register[] {
  return arch === "x64" ? X64_REGISTERS : X86_REGISTERS;
}

/** Map a debugger pointer width (4/8 bytes) to the register-model architecture. */
export function archForPointerSize(pointerSize: 4 | 8): Arch {
  return pointerSize === 8 ? "x64" : "x86";
}

// ─── Full-width operand tokens (value-carrying) ──────────────────────────────
// x86: the 32-bit registers only. x64: the 64-bit registers plus their 32-bit
// forms (which zero-extend the full register on write).

const X86_FULL: Record<string, Register> = {
  eax: "eax", ecx: "ecx", edx: "edx", ebx: "ebx",
  esp: "esp", ebp: "ebp", esi: "esi", edi: "edi",
};

const X64_FULL: Record<string, Register> = {
  rax: "rax", eax: "rax",
  rcx: "rcx", ecx: "rcx",
  rdx: "rdx", edx: "rdx",
  rbx: "rbx", ebx: "rbx",
  rsp: "rsp", esp: "rsp",
  rbp: "rbp", ebp: "rbp",
  rsi: "rsi", esi: "rsi",
  rdi: "rdi", edi: "rdi",
  r8: "r8", r8d: "r8",
  r9: "r9", r9d: "r9",
  r10: "r10", r10d: "r10",
  r11: "r11", r11d: "r11",
  r12: "r12", r12d: "r12",
  r13: "r13", r13d: "r13",
  r14: "r14", r14d: "r14",
  r15: "r15", r15d: "r15",
};

/**
 * Canonical register for a full-width operand token, or undefined if the token
 * is not a value-carrying register operand on this architecture. This is the
 * recognizer parseOperand/memory-base extraction use, so it preserves the exact
 * x86 behavior (only eax..edi count) while adding the x64 64/32-bit forms.
 */
export function registerOperand(token: string, arch: Arch): Register | undefined {
  const t = token.trim().toLowerCase();
  return (arch === "x64" ? X64_FULL : X86_FULL)[t];
}

// ─── Byte (8-bit) sub-registers → canonical parent ───────────────────────────

const X86_BYTE_PARENTS: Record<string, Register> = {
  al: "eax", ah: "eax", cl: "ecx", ch: "ecx",
  dl: "edx", dh: "edx", bl: "ebx", bh: "ebx",
};

const X64_BYTE_PARENTS: Record<string, Register> = {
  al: "rax", ah: "rax", cl: "rcx", ch: "rcx",
  dl: "rdx", dh: "rdx", bl: "rbx", bh: "rbx",
  spl: "rsp", bpl: "rbp", sil: "rsi", dil: "rdi",
  r8b: "r8", r9b: "r9", r10b: "r10", r11b: "r11",
  r12b: "r12", r13b: "r13", r14b: "r14", r15b: "r15",
};

/** Canonical parent register for an 8-bit register token, else undefined. */
export function byteRegisterParent(token: string, arch: Arch): Register | undefined {
  const t = token.trim().toLowerCase();
  return (arch === "x64" ? X64_BYTE_PARENTS : X86_BYTE_PARENTS)[t];
}

/**
 * Extract the full-width canonical registers referenced inside a memory operand
 * expression (the text between `[` and `]`), in first-seen order. Tokens are
 * split on non-alphanumeric boundaries and resolved with registerOperand, so
 * only value-carrying registers (not immediates or partial sub-registers) are
 * returned.
 */
export function registersInMemoryExpression(text: string, arch: Arch): Register[] {
  const inner = text.toLowerCase().match(/\[([^\]]+)\]/)?.[1];
  if (!inner) return [];
  const result: Register[] = [];
  for (const token of inner.split(/[^a-z0-9]+/)) {
    const reg = registerOperand(token, arch);
    if (reg && !result.includes(reg)) result.push(reg);
  }
  return result;
}
