import { describe, expect, it } from "vitest";
import {
  isPlainObject,
  normalizeInvocation,
  parseHexByteList,
  parseRegisterList,
  parseRegisterTargets,
  parseScanLivePositionalArgs,
} from "../src/commands/invocation";

describe("parseHexByteList", () => {
  it("parses space/comma-separated two-hex-digit tokens", () => {
    expect(parseHexByteList("00 0a 0d")).toEqual([0x00, 0x0a, 0x0d]);
    expect(parseHexByteList("00,0A,0D")).toEqual([0x00, 0x0a, 0x0d]);
  });
  it("splits a contiguous even-length hex string into bytes", () => {
    expect(parseHexByteList("000a0d")).toEqual([0x00, 0x0a, 0x0d]);
  });
  it("passes arrays and non-strings through unchanged", () => {
    const arr = [1, 2, 3];
    expect(parseHexByteList(arr)).toBe(arr);
    expect(parseHexByteList(42)).toBe(42);
  });
  it("returns the original string when a token is not clean hex", () => {
    expect(parseHexByteList("00 zz")).toBe("00 zz");
  });
  it("returns [] for an empty string", () => {
    expect(parseHexByteList("")).toEqual([]);
  });
});

describe("parseRegisterList / parseRegisterTargets", () => {
  it("normalizes a register list from string or array", () => {
    expect(parseRegisterList("EAX, ebx ecx")).toEqual(["eax", "ebx", "ecx"]);
    expect(parseRegisterList(["EDI", "ESI"])).toEqual(["edi", "esi"]);
  });
  it("parses register=value targets from a dx-friendly string", () => {
    expect(parseRegisterTargets("edi=0x10001000 ebx=0x40")).toEqual({ edi: 0x10001000, ebx: 0x40 });
  });
  it("parses register targets from an object form", () => {
    expect(parseRegisterTargets({ EDI: 0x10001000, ebx: 64 })).toEqual({ edi: 0x10001000, ebx: 64 });
  });
});

describe("parseScanLivePositionalArgs", () => {
  it("treats a boolean third arg as append", () => {
    const r = parseScanLivePositionalArgs(["crypto", "00 0A 0D", true]);
    expect(r.module).toBe("crypto");
    expect(r.badchars).toEqual([0, 0x0a, 0x0d]);
    expect(r.append).toBe(true);
    expect(r.maxPerPattern).toBeUndefined();
  });
  it("treats a numeric third arg as maxPerPattern with append following", () => {
    const r = parseScanLivePositionalArgs(["crypto", "00 0A 0D", 10, true]);
    expect(r.maxPerPattern).toBe(10);
    expect(r.append).toBe(true);
  });
});

describe("normalizeInvocation", () => {
  it("returns {} for no args", () => {
    expect(normalizeInvocation("triage", [])).toEqual({});
    expect(normalizeInvocation("triage", [undefined])).toEqual({});
  });
  it("passes a single object argument through untouched", () => {
    const obj = { patternLength: 2048, module: "essfunc" };
    expect(normalizeInvocation("triage", [obj])).toBe(obj);
  });
  it("maps triage positionals and parses its badchars", () => {
    expect(normalizeInvocation("triage", [2048, "00 0A 0D", "essfunc", 512])).toEqual({
      patternLength: 2048,
      badchars: [0, 0x0a, 0x0d],
      module: "essfunc",
      stackBytes: 512,
    });
  });
  it("distinguishes rop_suggest (has engine) from other rop aliases", () => {
    const suggest = normalizeInvocation("rop_suggest", ["m", 50, true, "mode", "rpp"]);
    expect(suggest).toHaveProperty("engine", "rpp");
    const retn = normalizeInvocation("retn", ["m", 50, true, "mode", "rpp"]);
    expect(retn).not.toHaveProperty("engine");
  });
  it("falls back to {value} for unknown commands", () => {
    expect(normalizeInvocation("mystery", [0x41])).toEqual({ value: 0x41 });
  });
});

describe("isPlainObject", () => {
  it("accepts objects but rejects arrays and null", () => {
    expect(isPlainObject({})).toBe(true);
    expect(isPlainObject([])).toBe(false);
    expect(isPlainObject(null)).toBe(false);
  });
});
