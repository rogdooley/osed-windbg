import { describe, expect, test } from "vitest";
import { buildCapabilityIndexFromRpPlusText } from "../src/rop";
import {
  buildProofPlan,
  captureStdcallFrame,
  compareCheckpoint,
  evaluatePostcondition,
  ProofSessionMachine,
  ProofSessionStore,
  serializeProofRecord,
  WinDbgProofAdapter,
} from "../src/rop/proof";
import { ReplayProofAdapter, type ReplayFixture } from "./helpers/replay_proof_adapter";

const first = "0x0000000140001000";
const second = "0x0000000140002000";
const stack = "0x000000000012ff00";
const loaded = "0x0000000187654321";

function fixture(nextRip = second): ReplayFixture {
  const fingerprint = {
    processId: "0x1", threadId: "0x2", architecture: "x64" as const,
    pointerSize: 8 as const, targetPath: "proof64.exe", targetSha256: "hash",
    complete: true, modules: [], gadgets: [], protections: [],
  };
  const common = { breakpoints: [], disassembly: {}, protections: {} };
  return { frames: [
    {
      ...common, fingerprint,
      registers: { rip: first, rsp: stack, rax: "0x0" },
      memory: { [stack]: "21436587010000000000000000000000" },
    },
    {
      ...common, fingerprint,
      registers: { rip: nextRip, rsp: "0x000000000012ff10", rax: loaded },
      memory: { [stack]: "21436587010000000000000000000000" },
    },
  ] };
}

function plan(adapter: ReplayProofAdapter) {
  const corpus = buildCapabilityIndexFromRpPlusText(
    `${first}: pop rax ; ret ;\n${second}: ret ;`,
    { provenance: { module: "proof64.exe", executable: "EXACT" } },
    "x64",
  );
  return buildProofPlan({
    chain: `${first} ${loaded} ${second}`,
    corpus,
  }, adapter);
}

describe("x64 ROP proof", () => {
  test("reads full-width WinDbg register values", () => {
    const globals = globalThis as unknown as { host?: unknown };
    const previousHost = globals.host;
    globals.host = {
      currentProcess: { Is64Bit: true },
      currentThread: { Registers: { User: {
        rip: "00000001`40001000", rsp: "00000000`0012ff00",
        rax: "00000001`87654321", r8: "00000000`00000040",
      } } },
    };
    try {
      const registers = new WinDbgProofAdapter().readRegisters();
      expect(registers).toMatchObject({ pointerSize: 8, eip: BigInt(first), esp: BigInt(stack) });
      expect(registers.registers.rax).toBe(BigInt(loaded));
      expect(registers.registers.r8).toBe(0x40n);
    } finally {
      globals.host = previousHost;
    }
  });

  test("normalizes QWORD chain words and predicts RSP/RAX transitions", () => {
    const adapter = new ReplayProofAdapter(fixture());
    const result = plan(adapter);
    expect(result.pointerSize).toBe(8);
    expect(result.steps.map((step) => step.kind)).toEqual(["gadget", "value", "gadget"]);
    expect(result.steps[1].valueBig).toBe(BigInt(loaded));
    expect(result.checkpoints[1].assertions).toEqual(expect.arrayContaining([
      expect.objectContaining({ subject: "RSP", expected: { kind: "register-offset", register: "rsp", checkpoint: "before", offset: 16 } }),
      expect.objectContaining({ subject: "RAX", expected: { kind: "memory-dword", address: { kind: "register", register: "rsp", checkpoint: "before" } } }),
    ]));
  });

  test("rejects a proof plan with a pointer width unlike the target", () => {
    const adapter = new ReplayProofAdapter(fixture());
    expect(() => buildProofPlan({ chain: `${first} ${second}`, pointerSize: 4 }, adapter))
      .toThrow(/pointer size does not match/i);
  });

  test("completes guided proof and preserves 64-bit values in export", () => {
    const adapter = new ReplayProofAdapter(fixture());
    const machine = new ProofSessionMachine(adapter, new ProofSessionStore());
    const started = machine.start({ mode: "guided", plan: plan(adapter) });
    expect(started.ownedBreakpoint?.address).toBe(BigInt(second));
    adapter.advanceStop();
    const completed = machine.observeAndAdvance();
    expect(completed.executionStatus).toBe("VERIFIED");
    expect(completed.observations[1].assertions).toEqual(expect.arrayContaining([
      expect.objectContaining({ subject: "RAX", observedValue: BigInt(loaded), status: "VERIFIED" }),
    ]));
    expect(serializeProofRecord(completed).observations[1].assertions).toEqual(expect.arrayContaining([
      expect.objectContaining({ subject: "RAX", observedValue: loaded }),
    ]));
  });

  test("rejects a stop whose RIP differs only in its high half", () => {
    const adapter = new ReplayProofAdapter(fixture("0x0000000240002000"));
    const proof = plan(adapter);
    const previous = adapter.readRegisters();
    adapter.advanceStop();
    const observation = compareCheckpoint({ checkpoint: proof.checkpoints[1], previous }, adapter);
    expect(observation.outcome).toBe("UNEXPECTED_STOP");
    expect(observation.assertions[0]).toMatchObject({ subject: "RIP", expectedValue: BigInt(second), observedValue: BigInt("0x0000000240002000") });
  });

  test("resolves a 64-bit pivot target from a QWORD at the source register", () => {
    const replay = fixture();
    replay.frames[0].registers.rax = "0x0000000180000000";
    replay.frames[0].memory["0x0000000180000000"] = "0020004002000000";
    const adapter = new ReplayProofAdapter(replay);
    const corpus = buildCapabilityIndexFromRpPlusText(
      `${first}: xchg rax, rsp ; ret ;`,
      { provenance: { module: "proof64.exe", executable: "EXACT" } }, "x64",
    );
    const proof = buildProofPlan({ chain: [{ kind: "gadget", address: BigInt(first), comment: "pivot" }], corpus }, adapter);
    expect(proof.checkpoints[1].target).toEqual({
      kind: "memory-dword", address: { kind: "register", register: "rax", checkpoint: "before" },
    });
    const session = new ProofSessionMachine(adapter, new ProofSessionStore()).start({ mode: "guided", plan: proof });
    expect(session.ownedBreakpoint?.address).toBe(BigInt("0x0000000240002000"));
  });

  test("reads only a DWORD for mov eax from memory", () => {
    const replay = fixture();
    replay.frames[0].registers.rcx = "0x0000000180000000";
    replay.frames[0].memory["0x0000000180000000"] = "78563412efbeadde";
    replay.frames[1].memory["0x0000000180000000"] = replay.frames[0].memory["0x0000000180000000"];
    replay.frames[1].registers.rcx = replay.frames[0].registers.rcx;
    replay.frames[1].registers.rax = "0x12345678";
    replay.frames[1].registers.rsp = "0x000000000012ff08";
    const adapter = new ReplayProofAdapter(replay);
    const corpus = buildCapabilityIndexFromRpPlusText(
      `${first}: mov eax, [rcx] ; ret ;\n${second}: ret ;`,
      { provenance: { module: "proof64.exe", executable: "EXACT" } }, "x64",
    );
    const proof = buildProofPlan({ chain: [{ kind: "gadget", address: BigInt(first) }, { kind: "gadget", address: BigInt(second) }], corpus }, adapter);
    expect(proof.checkpoints[1].assertions).toContainEqual(expect.objectContaining({
      subject: "RAX",
      expected: { kind: "memory-dword", width: 4, address: { kind: "register", register: "rcx", checkpoint: "before" } },
    }));
    const previous = adapter.readRegisters();
    adapter.advanceStop();
    const observation = compareCheckpoint({ checkpoint: proof.checkpoints[1], previous }, adapter);
    expect(observation.outcome).toBe("VERIFIED");
  });

  test("leaves a 32-bit register copy unverified when high bits matter", () => {
    const adapter = new ReplayProofAdapter(fixture());
    const corpus = buildCapabilityIndexFromRpPlusText(
      `${first}: mov eax, ecx ; ret ;\n${second}: ret ;`,
      { provenance: { module: "proof64.exe", executable: "EXACT" } }, "x64",
    );
    const proof = buildProofPlan({ chain: [{ kind: "gadget", address: BigInt(first) }, { kind: "gadget", address: BigInt(second) }], corpus }, adapter);
    expect(proof.checkpoints[1].assertions).toContainEqual(expect.objectContaining({
      subject: "RAX", expected: { kind: "unknown", reason: "unknown rax transform" }, confidence: "UNKNOWN",
    }));
  });

  test("captures x64 API registers and evaluates a 64-bit return range", () => {
    const replay = fixture();
    replay.frames[0].registers = {
      ...replay.frames[0].registers,
      rcx: "0x0000000180000000", rdx: "0x1000", r8: "0x40", r9: "0x0000000000200000",
    };
    replay.frames[0].memory[stack] = "0020004001000000" + "00".repeat(32);
    replay.frames[1].registers.rax = "0x1";
    replay.frames[1].registers.rip = "0x0000000140002000";
    replay.frames[1].protections = {
      protected: { base: "0x0000000180000000", size: "0x1000", protect: 0x40, name: "PAGE_EXECUTE_READWRITE", executable: true, writable: true },
    };
    const apiAdapter = new ReplayProofAdapter(replay);
    const frame = captureStdcallFrame("VirtualProtect", BigInt(stack), apiAdapter);
    expect(frame).toMatchObject({ status: "VERIFIED", returnAddress: BigInt(second), arguments: [BigInt("0x0000000180000000"), 0x1000n, 0x40n, 0x200000n] });
    apiAdapter.advanceStop();
    expect(evaluatePostcondition({ api: "VirtualProtect" }, frame, apiAdapter.readRegisters(), apiAdapter)).toMatchObject({ status: "VERIFIED", rangeBase: BigInt("0x0000000180000000") });
  });
});
