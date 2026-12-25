import { afterEach, describe, expect, test } from "vitest";
import { createRopCommands } from "../src/commands/rop";
import type { RopGadget } from "../src/rop/types";

function writeUint16LE(bytes: Uint8Array, offset: number, value: number): void {
  bytes[offset] = value & 0xff;
  bytes[offset + 1] = (value >>> 8) & 0xff;
}

function writeUint32LE(bytes: Uint8Array, offset: number, value: number): void {
  bytes[offset] = value & 0xff;
  bytes[offset + 1] = (value >>> 8) & 0xff;
  bytes[offset + 2] = (value >>> 16) & 0xff;
  bytes[offset + 3] = (value >>> 24) & 0xff;
}

// A minimal PE with one executable .text section (RVA 0x1000, size 0x2000),
// placed at an arbitrary base. Used with a base above 2^32 to exercise x64.
function makeImage(base: bigint): { image: Uint8Array; base: bigint; textStart: bigint } {
  const image = new Uint8Array(0x5000);
  const peOffset = 0x80;
  const sectionTable = peOffset + 0x18 + 0xe0;
  writeUint16LE(image, 0x0, 0x5a4d);
  writeUint32LE(image, 0x3c, peOffset);
  writeUint32LE(image, peOffset, 0x4550);
  writeUint16LE(image, peOffset + 0x6, 1);
  writeUint16LE(image, peOffset + 0x14, 0xe0);
  image.set(Array.from(".text").map((c) => c.charCodeAt(0)), sectionTable);
  writeUint32LE(image, sectionTable + 0x8, 0x2000);    // VirtualSize
  writeUint32LE(image, sectionTable + 0xc, 0x1000);    // VirtualAddress (RVA)
  writeUint32LE(image, sectionTable + 0x24, 0x20000000); // IMAGE_SCN_MEM_EXECUTE
  return { image, base, textStart: base + BigInt(0x1000) };
}

function installX64Host(image: Uint8Array, base: bigint): void {
  (globalThis as unknown as { host: unknown }).host = {
    diagnostics: { debugLog: () => undefined },
    currentProcess: {
      Is64Bit: true,
      Modules: [
        { Name: "target.dll", Path: "C:\\labs\\target.dll", BaseAddress: base, EndAddress: base + BigInt(image.length) },
      ],
    },
    memory: {
      readMemoryValues(address: bigint | number, length: number) {
        const current = typeof address === "bigint" ? address : BigInt(address);
        const offset = Number(current - base);
        if (offset < 0 || offset + length > image.length) throw new Error("out of range");
        return Array.from(image.slice(offset, offset + length));
      },
    },
  };
}

afterEach(() => {
  delete (globalThis as unknown as { host?: unknown }).host;
});

// Base above 4 GiB: full VA differs from its low 32 bits, so any 32-bit
// truncation is observable.
const BASE = BigInt("0x180000000");

describe("rop_suggest semantic on x64 (address width)", () => {
  test("reports the full 64-bit gadget address, not the low 32 bits", () => {
    const { image, base, textStart } = makeImage(BASE);
    const gadgetAddr = textStart + BigInt(0x100); // 0x180001100
    image.set([0x58, 0xc3], Number(gadgetAddr - base)); // pop rax ; ret
    installX64Host(image, base);

    const ropSuggest = createRopCommands().find((c) => c.name === "rop_suggest");
    const result = ropSuggest?.execute({ module: "target.dll", engine: "semantic" });

    expect(result?.success).toBe(true);
    const gadgets = result?.findings as RopGadget[];
    // Every reported gadget sits in the module (> 2^32) — none truncated to low 32.
    expect(gadgets.length).toBeGreaterThan(0);
    for (const g of gadgets) {
      expect(g.locations[0]?.virtualAddress).toBeGreaterThanOrEqual(Number(base));
    }
    // The pop rax ; ret gadget keeps its exact full address.
    const popRax = gadgets.find((g) => g.instructions.some((i) => i.mnemonic === "pop"));
    expect(popRax?.locations[0]?.virtualAddress).toBe(Number(gadgetAddr));
  });

  test("badchar filter inspects all 8 address bytes (high dword included)", () => {
    const { image, base, textStart } = makeImage(BASE);
    image.set([0x58, 0xc3], Number(textStart + BigInt(0x100) - base));
    installX64Host(image, base);

    const ropSuggest = createRopCommands().find((c) => c.name === "rop_suggest");
    // 0x180001100 → bytes 00 11 00 80 01 00 00 00; 0x01 lives in the HIGH dword
    // (position 4). A 4-byte check would miss it and keep the gadget.
    const result = ropSuggest?.execute({ module: "target.dll", engine: "semantic", badchars: [0x01] });

    expect(result?.success).toBe(true);
    const gadgets = result?.findings as RopGadget[];
    expect(gadgets.length).toBe(0);
  });
});
