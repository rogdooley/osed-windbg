import { describe, expect, test } from "vitest";
import { formatExploitPython, type ExploitPythonInput } from "../src/rop/generate_python";

const baseInput: ExploitPythonInput = {
  strategyName: "VirtualProtect",
  bufAddr: "BUF",
  frameSpec: "RETADDR BUF 0x00000201 0x00000040 WRITABLE",
  badchars: [0, 10, 13],
  shellcodeHex: "",
  pointerSize: 4,
};

describe("formatExploitPython", () => {
  test("renders unresolved chain and empty shellcode with the existing TODOs", () => {
    const lines = formatExploitPython(baseInput);
    expect(lines).toContain("offset = 0                     # TODO: set EIP offset from triage/pattern_offset");
    expect(lines).toContain('# TODO: Build chain manually with rop.slot_call("BUF", "IAT_SLOT", "RETADDR BUF 0x00000201 0x00000040 WRITABLE", "00 0a 0d")');
    expect(lines).toContain('shellcode = b""  # TODO: paste msfvenom output or use encode()');
    expect(lines).toContain('eip = pack("<I", 0x41414141)  # TODO: first gadget address');
    expect(lines.at(-1)).toBe('print(f"[*] Sent {len(payload)} bytes to {target_host}:{target_port}")');
    expect(formatExploitPython(baseInput)).toEqual(lines);
  });

  test("renders a planned chain and prefers an explicit offset", () => {
    const lines = formatExploitPython({
      ...baseInput,
      explicitOffset: 780,
      triageOffset: 640,
      chainPlan: {
        success: true,
        steps: [
          { kind: "gadget", address: 0x100115aan, comment: "pop eax ; ret" },
          { kind: "value", placeholder: "BUF", comment: "buffer address" },
        ],
      },
    });
    expect(lines).toContain("offset = 780                  # EIP offset from triage/pattern_offset");
    expect(lines).toContain('rop += pack("<I", 0x100115AA)  # pop eax ; ret');
    expect(lines).toContain('rop += pack("<I", BUF)  # buffer address');
    expect(lines).toContain('eip = pack("<I", 0x100115AA)  # pop eax ; ret');
    expect(lines).toContain("chain_body = rop[4:]");
  });

  test("renders triage offset and chunks encoded shellcode", () => {
    const combined = Array.from({ length: 61 }, (_, i) => i);
    const lines = formatExploitPython({
      ...baseInput,
      triageOffset: 624,
      shellcodeHex: "90",
      encodedShellcode: { combined, keyHex: "AA", stubSize: 12, encodedSize: 49 },
    });
    expect(lines).toContain("offset = 624                  # EIP offset auto-captured from last triage() pattern match — verify");
    expect(lines).toContain("# XOR key: AA, stub: 12 bytes, payload: 49 bytes");
    expect(lines.filter((line) => line.startsWith('shellcode += b"'))).toHaveLength(2);
    expect(combined).toHaveLength(61);
  });

  test("shows an encoding failure placeholder when shellcode has no encoded result", () => {
    const lines = formatExploitPython({ ...baseInput, shellcodeHex: "9090" });
    expect(lines).toContain('shellcode = b""  # TODO: encode manually with encode("9090...", badchars)');
  });
});
