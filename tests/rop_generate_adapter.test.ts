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
