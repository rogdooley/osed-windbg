import { describe, expect, it } from "vitest";
import {
  DEP_BYPASS_API_ARG_COUNTS,
  rankApiCandidates,
  scoreApiCandidate,
  type ApiSlotResolution,
} from "../src/rop/api_select";

describe("scoreApiCandidate", () => {
  it("rewards a found, badchar-free IAT slot the most", () => {
    const clean = scoreApiCandidate("VirtualAlloc", 0x62501010, true, 4);
    const tainted = scoreApiCandidate("VirtualAlloc", 0x62500a10, false, 4);
    const missing = scoreApiCandidate("VirtualAlloc", undefined, false, 4);

    expect(clean.score).toBeGreaterThan(tainted.score);
    expect(tainted.score).toBeGreaterThan(missing.score);
    expect(clean.reasons).toContain("slot address badchar-free");
    expect(tainted.reasons).toContain("slot address contains badchar(s)");
    expect(missing.reasons).toContain("IAT slot NOT found");
    expect(missing.slotFound).toBe(false);
  });

  it("prefers a compact frame and penalizes Ex variants", () => {
    const vp = scoreApiCandidate("VirtualProtect", 0x1000, true, 4);
    const wpm = scoreApiCandidate("WriteProcessMemory", 0x1000, true, 5);
    const vpEx = scoreApiCandidate("VirtualProtectEx", 0x1000, true, 5);

    // Fewer args scores higher for the same slot state.
    expect(vp.score).toBeGreaterThan(wpm.score);
    // Ex variant loses 5 relative to its non-Ex arg-count peer.
    expect(vpEx.score).toBe(wpm.score - 5);
    expect(vpEx.reasons).toContain("Ex variant (less common)");
  });

  it("gives VirtualAlloc the OSED default nudge over VirtualProtect at equal slot state", () => {
    const va = scoreApiCandidate("VirtualAlloc", 0x1000, true, 4);
    const vp = scoreApiCandidate("VirtualProtect", 0x1000, true, 4);
    expect(va.score).toBe(vp.score + 5);
    expect(va.reasons).toContain("preferred default");
  });
});

describe("rankApiCandidates", () => {
  const resolve =
    (slots: Record<string, ApiSlotResolution>) =>
    (api: string): ApiSlotResolution =>
      slots[api] ?? { slot: undefined, slotClean: false };

  it("sorts candidates best-first", () => {
    const ranked = rankApiCandidates(
      ["WriteProcessMemory", "VirtualProtect", "VirtualAlloc"],
      resolve({
        VirtualAlloc: { slot: 0x62501010, slotClean: true },
        VirtualProtect: { slot: 0x62501014, slotClean: true },
        WriteProcessMemory: { slot: undefined, slotClean: false },
      }),
    );

    expect(ranked.map((c) => c.api)).toEqual([
      "VirtualAlloc",
      "VirtualProtect",
      "WriteProcessMemory",
    ]);
    expect(ranked[0].score).toBeGreaterThanOrEqual(ranked[1].score);
  });

  it("defaults argument counts from DEP_BYPASS_API_ARG_COUNTS", () => {
    const ranked = rankApiCandidates(["WinExec"], resolve({ WinExec: { slot: 0x1000, slotClean: true } }));
    expect(ranked[0].argCount).toBe(DEP_BYPASS_API_ARG_COUNTS.WinExec);
    expect(ranked[0].argCount).toBe(2);
  });

  it("treats an unknown API as zero args rather than throwing", () => {
    const ranked = rankApiCandidates(["MysteryApi"], resolve({ MysteryApi: { slot: 0x1000, slotClean: true } }));
    expect(ranked[0].argCount).toBe(0);
  });
});
