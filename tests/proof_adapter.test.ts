import { afterEach, describe, expect, test, vi } from "vitest";
import fixture from "./fixtures/proof/linear-good.json";
import { ReplayProofAdapter, type ReplayFixture } from "./helpers/replay_proof_adapter";
import { parseBreakpointList, WinDbgProofAdapter } from "../src/rop/proof/windbg_adapter";
import { PROOF_RECORD_SCHEMA_VERSION, type ProofDebuggerAdapter } from "../src/rop/proof";

function useAdapter(adapter: ProofDebuggerAdapter): ProofDebuggerAdapter {
  return adapter;
}

describe("ProofDebuggerAdapter replay contract", () => {
  test("reads exact registers and memory from the active stop", () => {
    const adapter = useAdapter(new ReplayProofAdapter(fixture as ReplayFixture));

    expect(PROOF_RECORD_SCHEMA_VERSION).toBe("v1");
    expect(adapter.readRegisters().eip).toBe(0x10001000n);
    expect(adapter.readRegisters().esp).toBe(0x0012ff00n);
    expect(adapter.readMemory(0x20002000n, 4)).toEqual({
      ok: true,
      value: Uint8Array.from([0x78, 0x56, 0x34, 0x12]),
    });
    expect(adapter.readMemory(0x20002000n, 5)).toMatchObject({
      ok: false,
      error: { code: "memory-unreadable" },
    });
  });

  test("advances only when the replay harness requests the next stop", () => {
    const adapter = new ReplayProofAdapter(fixture as ReplayFixture);

    expect(adapter.readRegisters().eip).toBe(0x10001000n);
    expect("resume" in adapter).toBe(false);
    expect("continue" in adapter).toBe(false);

    adapter.advanceStop();

    expect(adapter.readRegisters().eip).toBe(0x10002000n);
  });

  test("deletes only an exact owned breakpoint tuple", () => {
    const adapter = new ReplayProofAdapter(fixture as ReplayFixture);
    const created = adapter.setOneShot(0x10002000n, "osed.prove:v1:session:nonce:1");
    expect(created.ok).toBe(true);
    if (!created.ok) return;

    expect(adapter.deleteOwned(created.value).status).toBe("deleted");
    expect(adapter.actions.map((action) => action.kind)).toEqual(["set", "delete"]);
  });

  test("refuses deletion after breakpoint ID reuse", () => {
    const adapter = new ReplayProofAdapter(fixture as ReplayFixture);
    const created = adapter.setOneShot(0x10002000n, "osed.prove:v1:session:nonce:1");
    expect(created.ok).toBe(true);
    if (!created.ok) return;

    adapter.replaceManagedBreakpoint(created.value.id, {
      id: created.value.id,
      address: 0x77777777n,
      enabled: true,
      oneShot: true,
      marker: "unrelated",
      command: "unrelated",
    });

    expect(adapter.deleteOwned(created.value)).toMatchObject({ status: "identity-mismatch" });
    expect(adapter.actions.map((action) => action.kind)).toEqual(["set"]);
  });
});

describe("WinDbg bl parsing", () => {
  const marker = "osed-proof:v1:proof-mybrduzu-1:mybrduzu-1:1";
  const user = "     0 e Disable Clear  676713c4     0001 (0001)  0:**** ledgercodec!ledgercodec_completion_status+0x254";

  afterEach(() => vi.unstubAllGlobals());

  test.each([
    ["link text", [user, `     1 e Disable Clear  67671230     0001 (0001)  0:**** ledgercodec!x+0xc0 ".echo ${marker}"`]],
    ["classic", [` 1 e 67671230     0001 (0001)  0:**** ledgercodec!x+0xc0 ".echo ${marker}"`]],
    ["one-shot flag", [` 1 e /1 67671230     0001 (0001)  0:**** ledgercodec!x+0xc0 ".echo ${marker}"`]],
    ["command on its own line", [user, "     1 e Disable Clear  67671230     0001 (0001)  0:**** ledgercodec!x+0xc0", `          ".echo ${marker}"`]],
  ])("finds the proof breakpoint: %s", (_name, lines) => {
    expect(parseBreakpointList(lines)).toMatchObject([{ id: 1, address: 0x67671230n, enabled: true, oneShot: true, marker }]);
  });

  test("reads x64 addresses and disabled state", () => {
    expect(parseBreakpointList([`     2 d Enable Clear  00007ff6\`12341230     0001 (0001)  0:**** a!b ".echo ${marker}"`]))
      .toMatchObject([{ id: 2, address: 0x7ff612341230n, enabled: false }]);
  });

  function stubDebugger(bl: string[]): string[] {
    const commands: string[] = [];
    vi.stubGlobal("host", { namespace: { Debugger: { Utility: { Control: {
      ExecuteCommand: (text: string) => { commands.push(text); return text === "bl" ? bl : []; },
    } } } } });
    return commands;
  }

  test("arms and deletes through link-text bl output", () => {
    const commands = stubDebugger([user, `     1 e Disable Clear  67671230     0001 (0001)  0:**** x!y ".echo ${marker}"`]);
    const adapter = new WinDbgProofAdapter();
    const armed = adapter.setOneShot(0x67671230n, marker);
    expect(armed).toMatchObject({ ok: true, value: { id: 1 } });
    if (armed.ok) expect(adapter.deleteOwned(armed.value).status).toBe("deleted");
    expect(commands).toContain("bc 1");
    expect(commands).not.toContain("bc 0");
  });

  test("an unrecognized list is quoted in the failure", () => {
    stubDebugger(["something new"]);
    expect(new WinDbgProofAdapter().setOneShot(0x67671230n, marker)).toMatchObject({
      ok: false, error: { code: "breakpoint-unconfirmed", message: expect.stringContaining("something new") },
    });
  });
});

describe("WinDbg target identity", () => {
  afterEach(() => vi.unstubAllGlobals());

  // As seen live: the module object has a full path in Name and no Path, and the file cannot be opened.
  function identity(readable: boolean) {
    vi.stubGlobal("host", {
      currentProcess: { Id: 4, Modules: [{ Name: "C:\\labs\\wpm06_service.exe", BaseAddress: 0x400000 }] },
      currentThread: { Id: 8 },
      namespace: { Debugger: { Utility: { FileSystem: { OpenFile: () => { throw new Error("Unable to create file"); } } } } },
      memory: { readMemoryValues: (_address: unknown, length: number) => {
        if (!readable) throw new Error("unreadable");
        return Array.from({ length }, (_unused, index) => [0x4d, 0x5a][index] ?? 0);
      } },
    });
    return new WinDbgProofAdapter().getFingerprint({ moduleNames: [], gadgetAddresses: [], protectionAddresses: [] });
  }

  test("uses the loaded headers without claiming a file hash", () => {
    expect(identity(true)).toMatchObject({ ok: true, value: {
      complete: true, targetSha256: undefined, targetHeaderSha256: expect.stringMatching(/^[0-9a-f]{64}$/),
    } });
  });

  test("stays incomplete when neither source is readable", () => {
    expect(identity(false)).toMatchObject({ ok: true, value: { complete: false } });
  });
});
