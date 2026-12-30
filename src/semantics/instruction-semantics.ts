import { canonicalizeInstruction } from "./canonicalize";
import { type Arch, byteRegisterParent, registerOperand, registersInMemoryExpression } from "./registers";
import {
  Confidence,
  FlowEffectKind,
  Instruction,
  InstructionSemantic,
  Register,
  RegisterEffectMap,
  RegisterExpr,
  RegisterOffset,
  SEMANTIC_SCHEMA_VERSION,
  SemanticField,
  SemanticSet,
} from "./types";

type OperandKind = "register" | "immediate" | "memory" | "unknown";

interface ParsedOperand {
  kind: OperandKind;
  text: string;
  register?: Register;
}

interface RuleResult {
  reads?: Register[];
  writes?: Register[];
  stackDelta?: { exact?: number[]; conservative?: number[]; unknown?: boolean };
  flags?: { exact?: string[]; conservative?: string[]; unknown?: boolean };
  memoryReads?: string[];
  memoryWrites?: string[];
  flowEffects?: FlowEffectKind[];
  registerEffects?: RegisterEffectMap;
  evidence?: string[];
}

interface Rule {
  name: string;
  match(instruction: Instruction): boolean;
  evaluate(instruction: Instruction): RuleResult;
}

// Architecture for the sequence currently being analyzed. Set at the top of
// analyzeInstruction before any rule runs; read by the operand/memory parsing
// helpers below. Safe as a module-level value because analysis is synchronous
// and single-threaded. Defaults to x86 so existing callers are unchanged.
let activeArch: Arch = "x86";

// Stack-pointer / base-pointer names and native word width for the active
// architecture. The stack-manipulation rules below are written in terms of
// these so pop/push/ret/leave/call track the right register and slot size
// (4 bytes on x86, 8 on x64). Read at evaluate time, so they reflect the arch
// set at the top of analyzeInstruction.
function stackPointer(): Register {
  return activeArch === "x64" ? "rsp" : "esp";
}
function basePointer(): Register {
  return activeArch === "x64" ? "rbp" : "ebp";
}
function wordSize(): number {
  return activeArch === "x64" ? 8 : 4;
}

function makeSet<T>(exact: T[] = [], conservative: T[] = [], unknown = false): SemanticSet<T> {
  return {
    exact: new Set(exact),
    conservative: new Set(conservative),
    unknown,
  };
}

function confidenceForSet<T>(set: SemanticSet<T>): Confidence {
  if (set.unknown) {
    return "UNKNOWN";
  }
  if (set.conservative.size > 0) {
    return "CONSERVATIVE";
  }
  return "EXACT";
}

function makeField<T>(exact: T[] = [], conservative: T[] = [], unknown = false, evidence: string[] = []): SemanticField<T> {
  const values = makeSet(exact, conservative, unknown);
  return {
    values,
    confidence: confidenceForSet(values),
    evidence,
  };
}

function mergeField<T>(left: SemanticField<T>, right: SemanticField<T>): SemanticField<T> {
  const exact = new Set([...left.values.exact, ...right.values.exact]);
  const conservative = new Set([...left.values.conservative, ...right.values.conservative]);
  return {
    values: {
      exact,
      conservative,
      unknown: left.values.unknown || right.values.unknown,
    },
    confidence: confidenceForSet({
      exact,
      conservative,
      unknown: left.values.unknown || right.values.unknown,
    }),
    evidence: [...left.evidence, ...right.evidence],
  };
}

function emptyField<T>(): SemanticField<T> {
  return makeField<T>();
}

function parseOperand(text: string): ParsedOperand {
  const normalized = text.trim().toLowerCase();
  if (!normalized) {
    return { kind: "unknown", text: normalized };
  }

  const register = registerOperand(normalized, activeArch);
  if (register) {
    return { kind: "register", text: normalized, register };
  }

  if (/^-?(?:0x[0-9a-f]+|\d+)$/.test(normalized)) {
    return { kind: "immediate", text: normalized };
  }

  if (normalized.includes("[") || normalized.includes("]")) {
    return { kind: "memory", text: normalized };
  }

  return { kind: "unknown", text: normalized };
}

function memoryRegisters(text: string): Register[] {
  return registersInMemoryExpression(text, activeArch);
}

function memoryBaseRegister(text: string): Register | undefined {
  return memoryRegisters(text)[0];
}

function isRegisterOperand(operand: ParsedOperand): operand is ParsedOperand & { register: Register } {
  return operand.kind === "register" && operand.register !== undefined;
}

function sameRegisterOperands(instruction: Instruction): Register | undefined {
  if (instruction.operands.length !== 2) {
    return undefined;
  }
  const left = parseOperand(instruction.operands[0]);
  const right = parseOperand(instruction.operands[1]);
  if (!isRegisterOperand(left) || !isRegisterOperand(right)) {
    return undefined;
  }
  if (left.register !== right.register) {
    return undefined;
  }
  return left.register;
}

function immediateOperand(instruction: Instruction): number | undefined {
  if (instruction.operands.length === 0) {
    return undefined;
  }
  const operand = parseOperand(instruction.operands[instruction.operands.length - 1]);
  if (operand.kind !== "immediate") {
    return undefined;
  }
  const raw = operand.text;
  if (raw.startsWith("0x")) {
    return Number.parseInt(raw.slice(2), 16) >>> 0;
  }
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) ? parsed >>> 0 : undefined;
}

function parseImmediateValue(text: string): number | undefined {
  const raw = text.trim().toLowerCase();
  if (/^-?0x[0-9a-f]+$/.test(raw)) {
    const negative = raw.startsWith("-");
    const hex = negative ? raw.slice(3) : raw.slice(2);
    const parsed = Number.parseInt(hex, 16);
    if (!Number.isFinite(parsed)) {
      return undefined;
    }
    const value = negative ? -parsed : parsed;
    return value | 0;
  }
  if (/^-?\d+$/.test(raw)) {
    const parsed = Number.parseInt(raw, 10);
    return Number.isFinite(parsed) ? parsed | 0 : undefined;
  }
  return undefined;
}

function constantOffset(value: number): RegisterOffset {
  return { kind: "constant", value };
}

function selfPlus(value: number): RegisterExpr {
  return { kind: "affine", base: "self", offset: constantOffset(value) };
}

function registerExpr(register: Register, offset = 0): RegisterExpr {
  return { kind: "affine", base: register, offset: constantOffset(offset) };
}

function constantExpr(value: number): RegisterExpr {
  return { kind: "constant", value };
}

function unknownExpr(): RegisterExpr {
  return { kind: "unknown" };
}

function memoryExpr(address: RegisterExpr, width?: 4 | 8): RegisterExpr {
  return { kind: "memory", address, confidence: "EXACT", ...(width === undefined ? {} : { width }) };
}

function isX64DwordRegister(operand: string): boolean {
  return activeArch === "x64" && /^(?:e(?:ax|bx|cx|dx|si|di|bp|sp)|r(?:8|9|1[0-5])d)$/.test(operand.trim().toLowerCase());
}

function memoryAddressExpression(text: string): RegisterExpr | undefined {
  const match = text.toLowerCase().match(/\[\s*([a-z][a-z0-9]{1,3})(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\s*\]/);
  if (!match) {
    return undefined;
  }
  const register = registerOperand(match[1], activeArch);
  if (!register) {
    return undefined;
  }
  const rawOffset = match[3] === undefined ? 0 : parseImmediateValue(match[3]);
  if (rawOffset === undefined) {
    return undefined;
  }
  const offset = match[2] === "-" ? -rawOffset : rawOffset;
  return registerExpr(register, offset);
}

function stackDeltaForRegisterImmediate(register: Register, delta: number | undefined): RuleResult["stackDelta"] {
  return register === stackPointer() && delta !== undefined ? { exact: [delta] } : undefined;
}

function stackReadEvidence(text: string): string {
  return `${text} reads stack`;
}

function fieldFromRegisters(values: Register[], evidence: string, conservative = false): SemanticField<Register> {
  return makeField(values, conservative ? values : [], false, [evidence]);
}

function unsupported(instruction: Instruction): InstructionSemantic {
  const text = canonicalizeInstruction(instruction);
  const unknownField = <T>() => makeField<T>([], [], true, [text]);
  return {
    schemaVersion: SEMANTIC_SCHEMA_VERSION,
    instructionIndex: -1,
    instruction,
    reads: unknownField<Register>(),
    writes: unknownField<Register>(),
    stackDelta: unknownField<number>(),
    flags: unknownField<string>(),
    memoryReads: unknownField<string>(),
    memoryWrites: unknownField<string>(),
    flowEffects: unknownField<FlowEffectKind>(),
    registerEffects: {},
    registerEffectsUnknown: true,
    evidence: [`unsupported instruction: ${text}`],
    supported: false,
  };
}

const RULES: Rule[] = [
  {
    name: "pop-reg",
    match: (instruction) => instruction.mnemonic === "pop" && instruction.operands.length === 1,
    evaluate: (instruction) => {
      const operand = parseOperand(instruction.operands[0]);
      if (!isRegisterOperand(operand)) {
        return {};
      }
      // POP into the stack pointer loads an arbitrary word into it, so the net
      // stack delta is unknown — not +wordSize. Keep stackDelta consistent with
      // the stack-pointer transform.
      const sp = stackPointer();
      const word = wordSize();
      const popsSp = operand.register === sp;
      return {
        reads: [sp],
        writes: [operand.register],
        stackDelta: popsSp ? { unknown: true } : { exact: [word] },
        memoryReads: [`[${sp}]`],
        flowEffects: [],
        registerEffects: popsSp
          ? { [sp]: unknownExpr() }
          : {
              [operand.register]: memoryExpr(registerExpr(sp)),
              [sp]: selfPlus(word),
            },
        evidence: [`POP ${operand.register} reads stack and writes ${operand.register}`],
      };
    },
  },
  {
    name: "push-reg",
    match: (instruction) => instruction.mnemonic === "push" && instruction.operands.length === 1,
    evaluate: (instruction) => {
      const operand = parseOperand(instruction.operands[0]);
      if (!isRegisterOperand(operand)) {
        return {};
      }
      const sp = stackPointer();
      const word = wordSize();
      return {
        reads: [operand.register, sp],
        writes: [sp],
        stackDelta: { exact: [-word] },
        memoryWrites: [`[${sp}]`],
        registerEffects: { [sp]: selfPlus(-word) },
        evidence: [`PUSH ${operand.register} decrements stack pointer`],
      };
    },
  },
  {
    name: "push-imm",
    match: (instruction) => instruction.mnemonic === "push" && instruction.operands.length === 1,
    evaluate: (instruction) => {
      const operand = parseOperand(instruction.operands[0]);
      if (operand.kind !== "immediate") return {};
      const sp = stackPointer();
      const word = wordSize();
      return {
        reads: [sp],
        writes: [sp],
        stackDelta: { exact: [-word] },
        memoryWrites: [`[${sp}]`],
        registerEffects: { [sp]: selfPlus(-word) },
        evidence: [`PUSH ${operand.text} decrements stack pointer`],
      };
    },
  },
  {
    name: "ret",
    match: (instruction) => instruction.mnemonic === "ret",
    evaluate: (instruction) => {
      const sp = stackPointer();
      const word = wordSize();
      const imm = immediateOperand(instruction);
      const delta = imm === undefined ? word : word + imm;
      const evidence = imm === undefined
        ? ["RET pops return address"]
        : [`RET ${imm} adjusts stack by ${delta}`];
      return {
        reads: [sp],
        writes: [sp],
        stackDelta: { exact: [delta] },
        flowEffects: ["RETURN"],
        registerEffects: { [sp]: selfPlus(delta) },
        evidence,
      };
    },
  },
  {
    name: "mov-reg-reg",
    match: (instruction) => instruction.mnemonic === "mov" && instruction.operands.length === 2,
    evaluate: (instruction) => {
      const left = parseOperand(instruction.operands[0]);
      const right = parseOperand(instruction.operands[1]);
      if (!isRegisterOperand(left) || !isRegisterOperand(right)) {
        return {};
      }
      return {
        reads: [right.register],
        writes: [left.register],
        registerEffects: { [left.register]: registerExpr(right.register) },
        evidence: [`MOV ${left.register}, ${right.register}`],
      };
    },
  },
  {
    name: "mov-reg-imm",
    match: (instruction) => instruction.mnemonic === "mov" && instruction.operands.length === 2,
    evaluate: (instruction) => {
      const left = parseOperand(instruction.operands[0]);
      const right = parseOperand(instruction.operands[1]);
      const value = immediateOperand(instruction);
      if (!isRegisterOperand(left) || right.kind !== "immediate" || value === undefined) return {};
      return {
        writes: [left.register],
        registerEffects: { [left.register]: constantExpr(value) },
        evidence: [`MOV ${left.register}, ${right.text}`],
      };
    },
  },
  {
    name: "mov-byte-mem-reg",
    match: (instruction) => instruction.mnemonic === "mov" && instruction.operands.length === 2,
    evaluate: (instruction) => {
      const left = parseOperand(instruction.operands[0]);
      const right = instruction.operands[1].trim().toLowerCase();
      const source = byteRegisterParent(right, activeArch);
      if (left.kind !== "memory" || !/^byte(?: ptr)?\s+\[/.test(left.text) || !source) return {};
      const addressRegisters = memoryRegisters(left.text);
      return {
        reads: [source, ...addressRegisters],
        writes: addressRegisters[0] === stackPointer() ? [stackPointer()] : [],
        memoryWrites: [left.text],
        evidence: [`MOV ${left.text}, ${right}`],
      };
    },
  },
  {
    name: "mov-byte-reg-mem",
    match: (instruction) => instruction.mnemonic === "mov" && instruction.operands.length === 2,
    evaluate: (instruction) => {
      const destination = instruction.operands[0].trim().toLowerCase();
      const parent = byteRegisterParent(destination, activeArch);
      const right = parseOperand(instruction.operands[1]);
      if (!parent || right.kind !== "memory" || !/^byte(?: ptr)?\s+\[/.test(right.text)) return {};
      return {
        reads: [parent, ...memoryRegisters(right.text)],
        writes: [parent],
        memoryReads: [right.text],
        registerEffects: { [parent]: unknownExpr() },
        evidence: [`MOV ${destination}, ${right.text}`],
      };
    },
  },
  {
    name: "mov-reg-mem",
    match: (instruction) => instruction.mnemonic === "mov" && instruction.operands.length === 2,
    evaluate: (instruction) => {
      const left = parseOperand(instruction.operands[0]);
      const right = parseOperand(instruction.operands[1]);
      if (!isRegisterOperand(left) || right.kind !== "memory") {
        return {};
      }
      const addressRegisters = memoryRegisters(right.text);
      const address = memoryAddressExpression(right.text);
      return {
        reads: addressRegisters,
        writes: [left.register],
        memoryReads: [right.text],
        registerEffects: { [left.register]: address ? memoryExpr(address, isX64DwordRegister(instruction.operands[0]) ? 4 : undefined) : unknownExpr() },
        evidence: [`MOV ${left.register}, ${right.text}`],
      };
    },
  },
  {
    name: "mov-mem-reg",
    match: (instruction) => instruction.mnemonic === "mov" && instruction.operands.length === 2,
    evaluate: (instruction) => {
      const left = parseOperand(instruction.operands[0]);
      const right = parseOperand(instruction.operands[1]);
      if (left.kind !== "memory" || !isRegisterOperand(right)) {
        return {};
      }
      const addressRegisters = memoryRegisters(left.text);
      const base = addressRegisters[0];
      return {
        reads: [right.register, ...addressRegisters],
        writes: base === stackPointer() ? [stackPointer()] : [],
        memoryWrites: [left.text],
        evidence: [`MOV ${left.text}, ${right.register}`],
      };
    },
  },
  {
    name: "xor-reg-reg",
    match: (instruction) => instruction.mnemonic === "xor" && instruction.operands.length === 2,
    evaluate: (instruction) => {
      const reg = sameRegisterOperands(instruction);
      if (!reg) {
        return {};
      }
      return {
        reads: [reg],
        writes: [reg],
        registerEffects: { [reg]: constantExpr(0) },
        evidence: [`XOR ${reg}, ${reg} zeros register`],
      };
    },
  },
  {
    name: "add-reg-reg",
    match: (instruction) => instruction.mnemonic === "add" && instruction.operands.length === 2,
    evaluate: (instruction) => {
      const left = parseOperand(instruction.operands[0]);
      const right = parseOperand(instruction.operands[1]);
      if (!isRegisterOperand(left) || !isRegisterOperand(right)) {
        return {};
      }
      return {
        reads: [left.register, right.register],
        writes: [left.register],
        registerEffects: { [left.register]: { kind: "affine", base: "self", offset: { kind: "register", register: right.register } } },
        evidence: [`ADD ${left.register}, ${right.register}`],
      };
    },
  },
  {
    name: "add-reg-imm",
    match: (instruction) => instruction.mnemonic === "add" && instruction.operands.length === 2,
    evaluate: (instruction) => {
      const left = parseOperand(instruction.operands[0]);
      const right = parseOperand(instruction.operands[1]);
      if (!isRegisterOperand(left) || right.kind !== "immediate") {
        return {};
      }
      const imm = parseImmediateValue(right.text);
      return {
        reads: [left.register],
        writes: [left.register],
        stackDelta: stackDeltaForRegisterImmediate(left.register, imm),
        registerEffects: { [left.register]: imm === undefined ? unknownExpr() : selfPlus(imm) },
        evidence: [`ADD ${left.register}, ${right.text}`],
      };
    },
  },
  {
    name: "sub-reg-reg",
    match: (instruction) => instruction.mnemonic === "sub" && instruction.operands.length === 2,
    evaluate: (instruction) => {
      const left = parseOperand(instruction.operands[0]);
      const right = parseOperand(instruction.operands[1]);
      if (!isRegisterOperand(left) || !isRegisterOperand(right)) {
        return {};
      }
      return {
        reads: [left.register, right.register],
        writes: [left.register],
        registerEffects: { [left.register]: unknownExpr() },
        evidence: [`SUB ${left.register}, ${right.register}`],
      };
    },
  },
  {
    name: "sub-reg-imm",
    match: (instruction) => instruction.mnemonic === "sub" && instruction.operands.length === 2,
    evaluate: (instruction) => {
      const left = parseOperand(instruction.operands[0]);
      const right = parseOperand(instruction.operands[1]);
      if (!isRegisterOperand(left) || right.kind !== "immediate") {
        return {};
      }
      const imm = parseImmediateValue(right.text);
      return {
        reads: [left.register],
        writes: [left.register],
        stackDelta: stackDeltaForRegisterImmediate(left.register, imm === undefined ? undefined : -imm),
        registerEffects: { [left.register]: imm === undefined ? unknownExpr() : selfPlus(-imm) },
        evidence: [`SUB ${left.register}, ${right.text}`],
      };
    },
  },
  {
    name: "neg-reg",
    match: (instruction) => instruction.mnemonic === "neg" && instruction.operands.length === 1,
    evaluate: (instruction) => {
      const operand = parseOperand(instruction.operands[0]);
      if (!isRegisterOperand(operand)) {
        return {};
      }
      return {
        reads: [operand.register],
        writes: [operand.register],
        registerEffects: { [operand.register]: unknownExpr() },
        evidence: [`NEG ${operand.register}`],
      };
    },
  },
  {
    name: "not-reg",
    match: (instruction) => instruction.mnemonic === "not" && instruction.operands.length === 1,
    evaluate: (instruction) => {
      const operand = parseOperand(instruction.operands[0]);
      if (!isRegisterOperand(operand)) {
        return {};
      }
      return {
        reads: [operand.register],
        writes: [operand.register],
        registerEffects: { [operand.register]: unknownExpr() },
        evidence: [`NOT ${operand.register}`],
      };
    },
  },
  {
    name: "or-reg-reg",
    match: (instruction) => instruction.mnemonic === "or" && instruction.operands.length === 2,
    evaluate: (instruction) => {
      const left = parseOperand(instruction.operands[0]);
      const right = parseOperand(instruction.operands[1]);
      if (!isRegisterOperand(left) || !isRegisterOperand(right)) {
        return {};
      }
      return {
        reads: [left.register, right.register],
        writes: [left.register],
        registerEffects: { [left.register]: unknownExpr() },
        evidence: [`OR ${left.register}, ${right.register}`],
      };
    },
  },
  {
    name: "or-reg-imm",
    match: (instruction) => instruction.mnemonic === "or" && instruction.operands.length === 2,
    evaluate: (instruction) => {
      const left = parseOperand(instruction.operands[0]);
      const right = parseOperand(instruction.operands[1]);
      if (!isRegisterOperand(left) || right.kind !== "immediate") {
        return {};
      }
      return {
        reads: [left.register],
        writes: [left.register],
        registerEffects: { [left.register]: unknownExpr() },
        evidence: [`OR ${left.register}, ${right.text}`],
      };
    },
  },
  {
    name: "and-reg-reg",
    match: (instruction) => instruction.mnemonic === "and" && instruction.operands.length === 2,
    evaluate: (instruction) => {
      const left = parseOperand(instruction.operands[0]);
      const right = parseOperand(instruction.operands[1]);
      if (!isRegisterOperand(left) || !isRegisterOperand(right)) {
        return {};
      }
      return {
        reads: [left.register, right.register],
        writes: [left.register],
        registerEffects: { [left.register]: unknownExpr() },
        evidence: [`AND ${left.register}, ${right.register}`],
      };
    },
  },
  {
    name: "and-reg-imm",
    match: (instruction) => instruction.mnemonic === "and" && instruction.operands.length === 2,
    evaluate: (instruction) => {
      const left = parseOperand(instruction.operands[0]);
      const right = parseOperand(instruction.operands[1]);
      if (!isRegisterOperand(left) || right.kind !== "immediate") {
        return {};
      }
      return {
        reads: [left.register],
        writes: [left.register],
        registerEffects: { [left.register]: unknownExpr() },
        evidence: [`AND ${left.register}, ${right.text}`],
      };
    },
  },
  {
    name: "adc-reg-reg",
    match: (instruction) => instruction.mnemonic === "adc" && instruction.operands.length === 2,
    evaluate: (instruction) => {
      const left = parseOperand(instruction.operands[0]);
      const right = parseOperand(instruction.operands[1]);
      if (!isRegisterOperand(left) || !isRegisterOperand(right)) {
        return {};
      }
      return {
        reads: [left.register, right.register],
        writes: [left.register],
        registerEffects: { [left.register]: unknownExpr() },
        evidence: [`ADC ${left.register}, ${right.register}`],
      };
    },
  },
  {
    name: "adc-reg-imm",
    match: (instruction) => instruction.mnemonic === "adc" && instruction.operands.length === 2,
    evaluate: (instruction) => {
      const left = parseOperand(instruction.operands[0]);
      const right = parseOperand(instruction.operands[1]);
      if (!isRegisterOperand(left) || right.kind !== "immediate") {
        return {};
      }
      return {
        reads: [left.register],
        writes: [left.register],
        registerEffects: { [left.register]: unknownExpr() },
        evidence: [`ADC ${left.register}, ${right.text}`],
      };
    },
  },
  {
    name: "sbb-reg-reg",
    match: (instruction) => instruction.mnemonic === "sbb" && instruction.operands.length === 2,
    evaluate: (instruction) => {
      const left = parseOperand(instruction.operands[0]);
      const right = parseOperand(instruction.operands[1]);
      if (!isRegisterOperand(left) || !isRegisterOperand(right)) {
        return {};
      }
      return {
        reads: [left.register, right.register],
        writes: [left.register],
        registerEffects: { [left.register]: unknownExpr() },
        evidence: [`SBB ${left.register}, ${right.register}`],
      };
    },
  },
  {
    name: "sbb-reg-imm",
    match: (instruction) => instruction.mnemonic === "sbb" && instruction.operands.length === 2,
    evaluate: (instruction) => {
      const left = parseOperand(instruction.operands[0]);
      const right = parseOperand(instruction.operands[1]);
      if (!isRegisterOperand(left) || right.kind !== "immediate") {
        return {};
      }
      return {
        reads: [left.register],
        writes: [left.register],
        registerEffects: { [left.register]: unknownExpr() },
        evidence: [`SBB ${left.register}, ${right.text}`],
      };
    },
  },
  {
    name: "inc-reg",
    match: (instruction) => instruction.mnemonic === "inc" && instruction.operands.length === 1,
    evaluate: (instruction) => {
      const operand = parseOperand(instruction.operands[0]);
      if (!isRegisterOperand(operand)) {
        return {};
      }
      return {
        reads: [operand.register],
        writes: [operand.register],
        registerEffects: { [operand.register]: selfPlus(1) },
        evidence: [`INC ${operand.register}`],
      };
    },
  },
  {
    name: "dec-reg",
    match: (instruction) => instruction.mnemonic === "dec" && instruction.operands.length === 1,
    evaluate: (instruction) => {
      const operand = parseOperand(instruction.operands[0]);
      if (!isRegisterOperand(operand)) {
        return {};
      }
      return {
        reads: [operand.register],
        writes: [operand.register],
        registerEffects: { [operand.register]: selfPlus(-1) },
        evidence: [`DEC ${operand.register}`],
      };
    },
  },
  {
    name: "xchg-reg-reg",
    match: (instruction) => instruction.mnemonic === "xchg" && instruction.operands.length === 2,
    evaluate: (instruction) => {
      const left = parseOperand(instruction.operands[0]);
      const right = parseOperand(instruction.operands[1]);
      if (!isRegisterOperand(left) || !isRegisterOperand(right)) {
        return {};
      }
      return {
        reads: [left.register, right.register],
        writes: [left.register, right.register],
        registerEffects: {
          [left.register]: registerExpr(right.register),
          [right.register]: registerExpr(left.register),
        },
        evidence: [`XCHG ${left.register}, ${right.register}`],
      };
    },
  },
  {
    name: "xchg-reg-memory",
    match: (instruction) => instruction.mnemonic === "xchg" && instruction.operands.length === 2,
    evaluate: (instruction) => {
      const left = parseOperand(instruction.operands[0]);
      const right = parseOperand(instruction.operands[1]);
      const memory = left.kind === "memory" ? left : right.kind === "memory" ? right : undefined;
      const register = isRegisterOperand(left) ? left : isRegisterOperand(right) ? right : undefined;
      if (!memory || !register) return {};
      const addressRegisters = memoryRegisters(memory.text);
      return {
        reads: [...addressRegisters, register.register],
        writes: [register.register],
        memoryReads: [memory.text],
        memoryWrites: [memory.text],
        registerEffects: { [register.register]: unknownExpr() },
        evidence: [`XCHG ${left.text}, ${right.text}`],
      };
    },
  },
  {
    name: "lea-reg-mem",
    match: (instruction) => instruction.mnemonic === "lea" && instruction.operands.length === 2,
    evaluate: (instruction) => {
      const left = parseOperand(instruction.operands[0]);
      const right = parseOperand(instruction.operands[1]);
      if (!isRegisterOperand(left) || right.kind !== "memory") {
        return {};
      }
      const address = memoryAddressExpression(right.text);
      const addressRegisters = memoryRegisters(right.text);
      return {
        reads: addressRegisters,
        writes: [left.register],
        // The current affine transform domain proves base+constant forms.
        // Indexed/scaled SIB forms retain exact dependencies but deliberately
        // become unknown instead of being misrepresented as a simple affine
        // address.
        registerEffects: { [left.register]: address ?? unknownExpr() },
        evidence: [`LEA ${left.register}, ${right.text}`],
      };
    },
  },
  {
    name: "leave",
    match: (instruction) => instruction.mnemonic === "leave",
    evaluate: () => {
      const sp = stackPointer();
      const bp = basePointer();
      const word = wordSize();
      return {
        reads: [bp, sp],
        writes: [sp, bp],
        stackDelta: { conservative: [word] },
        memoryReads: [`[${bp}]`],
        registerEffects: {
          [sp]: registerExpr(bp, word),
          [bp]: memoryExpr(registerExpr(bp)),
        },
        evidence: ["LEAVE restores frame and pops saved base pointer"],
      };
    },
  },
  {
    name: "call",
    match: (instruction) => instruction.mnemonic === "call" && instruction.operands.length >= 1,
    evaluate: (instruction) => {
      const operand = parseOperand(instruction.operands[0]);
      const addressRegisters = operand.kind === "memory" ? memoryRegisters(operand.text) : [];
      const sp = stackPointer();
      const word = wordSize();
      return {
        reads: operand.kind === "register" ? [operand.register!] : addressRegisters,
        writes: [sp],
        stackDelta: { exact: [-word] },
        memoryReads: operand.kind === "memory" ? [operand.text] : [],
        flowEffects: ["CALL"],
        registerEffects: { [sp]: selfPlus(-word) },
        evidence: [`CALL ${instruction.operands.join(", ")}`],
      };
    },
  },
  {
    name: "jmp",
    match: (instruction) => instruction.mnemonic === "jmp" && instruction.operands.length >= 1,
    evaluate: (instruction) => {
      const operand = parseOperand(instruction.operands[0]);
      const addressRegisters = operand.kind === "memory" ? memoryRegisters(operand.text) : [];
      return {
        reads: operand.kind === "register" ? [operand.register!] : addressRegisters,
        memoryReads: operand.kind === "memory" ? [operand.text] : [],
        flowEffects: ["JUMP"],
        evidence: [`JMP ${instruction.operands.join(", ")}`],
      };
    },
  },
  {
    name: "nop",
    match: (instruction) => instruction.mnemonic === "nop",
    evaluate: () => ({
      evidence: ["NOP has no semantic side effects"],
    }),
  },
];

function buildSemanticField<T>(values?: { exact?: T[]; conservative?: T[]; unknown?: boolean }, evidence: string[] = []): SemanticField<T> {
  return makeField(values?.exact ?? [], values?.conservative ?? [], values?.unknown ?? false, evidence);
}

function mergeOptionalField<T>(current: SemanticField<T>, next?: SemanticField<T>): SemanticField<T> {
  if (!next) {
    return current;
  }
  return mergeField(current, next);
}

function fromRuleResult(instruction: Instruction, index: number, result: RuleResult, supported: boolean): InstructionSemantic {
  const registerEffects = { ...result.registerEffects };
  if (activeArch === "x64") {
    for (const operand of instruction.operands) {
      if (!isX64DwordRegister(operand)) continue;
      const register = registerOperand(operand, activeArch);
      if (!register || !result.writes?.includes(register)) continue;
      const effect = registerEffects[register];
      if (effect?.kind !== "constant" && !(effect?.kind === "memory" && effect.width === 4)) {
        registerEffects[register] = unknownExpr();
      }
    }
  }
  return {
    schemaVersion: SEMANTIC_SCHEMA_VERSION,
    instructionIndex: index,
    instruction,
    reads: buildSemanticField<Register>({ exact: result.reads }, result.evidence),
    writes: buildSemanticField<Register>({ exact: result.writes }, result.evidence),
    stackDelta: buildSemanticField<number>(result.stackDelta, result.evidence),
    flags: buildSemanticField<string>(result.flags, result.evidence),
    memoryReads: buildSemanticField<string>({ exact: result.memoryReads }, result.evidence),
    memoryWrites: buildSemanticField<string>({ exact: result.memoryWrites }, result.evidence),
    flowEffects: buildSemanticField<FlowEffectKind>({ exact: result.flowEffects }, result.evidence),
    registerEffects,
    registerEffectsUnknown: false,
    evidence: result.evidence ?? [],
    supported,
  };
}

export function analyzeInstruction(instruction: Instruction, index: number, arch: Arch = "x86"): InstructionSemantic {
  activeArch = arch;
  for (const rule of RULES) {
    if (!rule.match(instruction)) {
      continue;
    }

    const result = rule.evaluate(instruction);
    const supported = Object.values(result).some((value) => Array.isArray(value) ? value.length > 0 : value !== undefined);
    if (!supported) {
      continue;
    }
    return fromRuleResult(instruction, index, result, true);
  }

  const fallback = unsupported(instruction);
  return {
    ...fallback,
    instructionIndex: index,
  };
}

export function isExactLoadRegister(instruction: InstructionSemantic): Register | undefined {
  if (instruction.instruction.mnemonic === "pop" && instruction.instruction.operands.length === 1) {
    const operand = parseOperand(instruction.instruction.operands[0]);
    if (isRegisterOperand(operand) && instruction.supported) {
      return operand.register;
    }
  }
  if (instruction.instruction.mnemonic === "mov" && instruction.instruction.operands.length === 2) {
    const left = parseOperand(instruction.instruction.operands[0]);
    const right = parseOperand(instruction.instruction.operands[1]);
    if (isRegisterOperand(left) && isRegisterOperand(right) && instruction.supported
      && instruction.registerEffects[left.register]?.kind !== "unknown") {
      return left.register;
    }
  }
  return undefined;
}

export function countKnownStackDelta(semantic: InstructionSemantic): number | undefined {
  if (semantic.stackDelta.values.exact.size === 1 && semantic.stackDelta.values.conservative.size === 0 && !semantic.stackDelta.values.unknown) {
    return [...semantic.stackDelta.values.exact][0];
  }
  return undefined;
}
