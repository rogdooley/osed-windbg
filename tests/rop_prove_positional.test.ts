import { describe, expect, test } from "vitest";
import { createRopProveCommand } from "../src/commands/rop_prove";
import { toDxResult } from "../src/core/dx_result";
import type { CommandResult } from "../src/core/registry";
import { buildCapabilityIndexFromRpPlusText } from "../src/rop";
import { ProofSessionStore, type ProofPlanInput } from "../src/rop/proof";
import dispatchFixture from "./fixtures/proof/slot-call-virtualprotect.json";
import { ReplayProofAdapter, type ReplayFixture } from "./helpers/replay_proof_adapter";

// dx passes plain arguments only, so nothing here may use an options object.
const provenance = { module: "proof.dll", executable: "EXACT", writable: "CONSERVATIVE", aslr: "CONSERVATIVE", rebaseable: "CONSERVATIVE" } as const;
const x86Corpus = buildCapabilityIndexFromRpPlusText(
  "0x10006000: mov eax, dword [eax] ; ret ;\n0x10007000: jmp eax ;\n0x10008000: pop ebx ; ret ;", { provenance });
const x64Corpus = buildCapabilityIndexFromRpPlusText(
  "0x7ff612346000: mov rax, qword [rax] ; ret ;\n0x7ff612347000: jmp rax ;", { provenance }, "x64");

/** The IAT slot stays readable after the dispatch, as it does in a live process. */
function x86Fixture(): ReplayFixture {
  const replay = structuredClone(dispatchFixture) as unknown as ReplayFixture;
  Object.assign(replay.frames[1].memory, replay.frames[0].memory);
  return replay;
}

function x64Fixture(): ReplayFixture {
  const replay = structuredClone(dispatchFixture) as unknown as ReplayFixture;
  for (const frame of replay.frames) Object.assign(frame.fingerprint, { architecture: "x64", pointerSize: 8 });
  const args = { rcx: "0x41414000", rdx: "0x1000", r8: "0x40", r9: "0x30000000" };
  replay.frames[0].registers = { rip: "0x7ff612346000", rsp: "0x12ff00", rax: "0x7ff612352000", ...args };
  replay.frames[0].memory = { "0x7ff612352000": "78563412ff7f0000" };
  replay.frames[1].registers = { rip: "0x7fff12345678", rsp: "0x12ff08", rax: "0x7fff12345678", ...args };
  replay.frames[1].memory = { ...replay.frames[0].memory, "0x12ff08": `00903412f67f0000${"00".repeat(32)}` };
  replay.frames[2].registers = { rip: "0x7ff612349000", rsp: "0x12ff10", rax: "0x1" };
  return replay;
}

function setup(replay: ReplayFixture = x86Fixture(), corpus = x86Corpus, inherited?: ProofPlanInput) {
  const adapter = new ReplayProofAdapter(replay);
  const store = new ProofSessionStore();
  const results: CommandResult[] = [];
  const written: string[] = [];
  const prove = createRopProveCommand({
    adapter,
    store,
    getDefaultInput: () => inherited,
    getCorpus: () => corpus,
    writeText: (path) => { written.push(path); },
    renderRows: () => undefined,
    setResult: (result) => { results.push(result); },
    help: () => toDxResult("Help", []),
  });
  return { adapter, store, results, written, prove };
}

describe("rop.prove positional arguments", () => {
  test.each([
    ["x86", undefined, x86Corpus, "10006000 0x10007000"],
    ["x64", x64Fixture(), x64Corpus, "00007ff6`12346000 0x7ff612347000"],
  ] as const)("runs a supplied %s chain through the DEP check without rop.generate", (_arch, replay, corpus, chain) => {
    const { adapter, store, prove } = setup(replay, corpus);
    expect(prove("guided", chain, "kernel32!virtualprotect", true).rows[0]).toMatchObject({ State: "ARMED", Gadgets: "2 of 2 words" });
    adapter.advanceStop();
    expect(prove().rows[0]).toMatchObject({ State: "POSTCONDITION_ARMED", Execution: "VERIFIED", Objective: "UNVERIFIED" });
    adapter.advanceStop();
    expect(prove().rows[0]).toMatchObject({ Execution: "VERIFIED", Objective: "VERIFIED" });
    expect(store.latest()?.objectiveObservation).toMatchObject({ rangeBase: 0x41414000n, rangeSize: 0x1000n });
  });

  test("leaves the DEP check off unless asked", () => {
    const { adapter, prove } = setup();
    prove("guided", "10006000 10007000", "VirtualProtect");
    adapter.advanceStop();
    expect(prove().rows[0]).toMatchObject({ State: "EXECUTION_COMPLETE", Objective: "UNVERIFIED" });
  });

  test("counts words that were not recognized as gadgets", () => {
    const { prove } = setup();
    expect(prove("guided", "10006000 10007000 10009999 41414141").rows[0]).toMatchObject({ Gadgets: "2 of 4 words" });
  });

  test("does not carry the generated API over to a supplied chain", () => {
    const { store, prove } = setup(undefined, x86Corpus, { chain: "10008000", api: "VirtualAlloc" });
    prove("guided", "10006000 10007000");
    expect(store.latest()?.plan.api).toBeUndefined();
  });

  test.each([
    [["guided", "10006000 1000700Z"], /1000700Z.*not a hex value/],
    [["guided", "20000000 41414141"], /scan_live/],
    [["guided", "10006000 10007000", "", true], /unspecified API/],
    [["guided", "10006000 10007000", "WriteProcessMemory", true], /not WriteProcessMemory/],
    [["guided", "10006000 10007000 10008000", "VirtualProtect", true], /ends at the IAT dispatch/],
    [["guided", "10006000 10007000", "VirtualProtect", "maybe"], /true or false/],
    [["gided"], /Unknown mode or action "gided"/],
  ])("rejects %j without starting a session", (args, message) => {
    const { adapter, store, results, prove } = setup();
    expect(prove(...args).rows[0].Error).toMatch(message);
    expect(results[0].success).toBe(false);
    expect(store.latest()).toBeUndefined();
    expect(adapter.actions).toEqual([]);
  });

  test("exports to a path given second, or third as before", () => {
    const { written, prove } = setup();
    prove("guided", "10006000 10007000");
    prove("export", "C:\\labs\\a.json");
    prove("export", false, "C:\\labs\\b.json");
    expect(written).toEqual(["C:\\labs\\a.json", "C:\\labs\\b.json"]);
  });

  test("cancels and cleans up orphans", () => {
    const { results, prove } = setup();
    prove("guided", "10006000 10007000");
    prove("cancel", true);
    expect(results[1].findings[0]).toMatchObject({ session: { state: "CANCELLED" }, orphanResults: [] });
  });

  test("a breakpoint that cannot be armed is reported in the Reason column", () => {
    const { adapter, prove } = setup();
    adapter.setOneShot = () => ({ ok: false, error: { code: "breakpoint-unconfirmed", message: "not recognized in bl output" } });
    const row = prove("guided", "10006000 10007000").rows[0];
    expect(row).toMatchObject({ State: "UNVERIFIED", Next: "none" });
    expect(row.Reason).toContain("do not continue with g: not recognized in bl output");
  });
});
