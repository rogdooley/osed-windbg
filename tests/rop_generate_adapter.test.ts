import { expect, test } from "vitest";
import { createRopGenerateCommand } from "../src/commands/rop_generate";
import type { CommandResult } from "../src/core/registry";
import type { CapabilityIndex } from "../src/rop";

test("rop.generate stores the pure formatter output in its public result", () => {
  (globalThis as unknown as Record<string, unknown>).host = {
    diagnostics: { debugLog: () => {} },
    currentProcess: { Is64Bit: false, Modules: [] },
  };
  let lastResult: CommandResult | undefined;
  const command = createRopGenerateCommand({
    help: () => { throw new Error("unexpected help"); },
    getCorpus: () => ({ query: () => [] }) as unknown as CapabilityIndex,
    noCorpusMessage: "no corpus",
    staleCorpusGuard: () => undefined,
    findIat: () => undefined,
    parseBadcharsOption: () => [],
    executeCommand: () => { throw new Error("unexpected registry call"); },
    buildStableAddressPredicate: () => () => true,
    getEipOffset: () => 624,
    renderRows: () => {},
    setResult: (result) => { lastResult = result; },
    saveProofInput: () => { throw new Error("unexpected proof input"); },
    emitNextSteps: () => {},
  });

  const rows = command({ api: "VirtualProtect", buf: "BUF", retAddr: "RETADDR" }).rows;
  const python = (lastResult?.findings[0] as { python: string[] }).python;
  expect(rows[0].Chain).toBe("incomplete");
  expect(python).toContain("offset = 624                  # EIP offset auto-captured from last triage() pattern match — verify");
  expect(python).toContain('rop = b""');
  expect(python).toContain('eip = pack("<I", 0x41414141)  # TODO: first gadget address');
});

test("rop.generate auto-picks a stable IAT slot in the target module over row 0", () => {
  (globalThis as unknown as Record<string, unknown>).host = {
    diagnostics: { debugLog: () => {} },
    currentProcess: { Is64Bit: false, Modules: [] },
  };

  // iat_find lists the same API in several modules. Row 0 is in a module that
  // relocates; a later row is the target module at its preferred (stable) base.
  const iatRows = [
    { Owner: "MSA2Mfilter01.dll", Slot: "0x03EFD108", Target: "0x76DF5680" },
    { Owner: "MSA2Mfilter03.dll", Slot: "0x1005D060", Target: "0x76DF5680" },
    { Owner: "OLE32.dll", Slot: "0x76D9D144", Target: "0x76DF5680" },
  ];
  // Everything in the 0x0000_0000–0x0FFF_FFFF range is treated as relocated.
  const isStable = (address: bigint): boolean => address >= BigInt(0x10000000);

  let lastResult: CommandResult | undefined;
  const command = createRopGenerateCommand({
    help: () => { throw new Error("unexpected help"); },
    getCorpus: () => ({ query: () => [], gadgets: [] }) as unknown as CapabilityIndex,
    noCorpusMessage: "no corpus",
    staleCorpusGuard: () => undefined,
    findIat: () => ({ rows: iatRows }),
    parseBadcharsOption: () => [],
    executeCommand: () => { throw new Error("unexpected registry call"); },
    buildStableAddressPredicate: () => isStable,
    getEipOffset: () => 624,
    renderRows: () => {},
    setResult: (result) => { lastResult = result; },
    saveProofInput: () => { throw new Error("unexpected proof input"); },
    emitNextSteps: () => {},
  });

  const rows = command({ api: "VirtualAlloc", module: "MSA2Mfilter03", buf: "BUF", retAddr: "RETADDR" }).rows;
  expect(rows[0]["IAT Slot"]).toBe("0x1005D060");
  // The stable, in-module slot was chosen, so no relocation warning is raised.
  expect((lastResult?.warnings ?? []).some((w) => w.includes("relocates under ASLR"))).toBe(false);
});

test("rop.generate warns when the only IAT slot found relocates under ASLR", () => {
  (globalThis as unknown as Record<string, unknown>).host = {
    diagnostics: { debugLog: () => {} },
    currentProcess: { Is64Bit: false, Modules: [] },
  };

  const iatRows = [{ Owner: "MSA2Mfilter01.dll", Slot: "0x03EFD108", Target: "0x76DF5680" }];
  const isStable = (address: bigint): boolean => address >= BigInt(0x10000000);

  let lastResult: CommandResult | undefined;
  const command = createRopGenerateCommand({
    help: () => { throw new Error("unexpected help"); },
    getCorpus: () => ({ query: () => [], gadgets: [] }) as unknown as CapabilityIndex,
    noCorpusMessage: "no corpus",
    staleCorpusGuard: () => undefined,
    findIat: () => ({ rows: iatRows }),
    parseBadcharsOption: () => [],
    executeCommand: () => { throw new Error("unexpected registry call"); },
    buildStableAddressPredicate: () => isStable,
    getEipOffset: () => 624,
    renderRows: () => {},
    setResult: (result) => { lastResult = result; },
    saveProofInput: () => { throw new Error("unexpected proof input"); },
    emitNextSteps: () => {},
  });

  const rows = command({ api: "VirtualAlloc", module: "MSA2Mfilter03", buf: "BUF", retAddr: "RETADDR" }).rows;
  expect(rows[0]["IAT Slot"]).toBe("0x03EFD108");
  expect((lastResult?.warnings ?? []).some((w) => w.includes("relocates under ASLR"))).toBe(true);
});
