// Pure DEP-bypass API auto-selection scoring.
//
// Extracted from rop.generate so the ranking heuristic is independently
// unit-testable. The live/impure part (resolving an IAT slot from the
// debugger, badchar-checking the slot address) is injected via `resolve`;
// everything here is a pure function of (api, slot presence, slot cleanliness,
// argument count).

/** stdcall argument counts for the APIs rop.generate can auto-select. */
export const DEP_BYPASS_API_ARG_COUNTS: Record<string, number> = {
  VirtualProtect: 4,
  VirtualAlloc: 4,
  WriteProcessMemory: 5,
  VirtualProtectEx: 5,
  VirtualAllocEx: 5,
  WinExec: 2,
};

export interface ApiCandidateScore {
  api: string;
  iatSlot?: number;
  slotFound: boolean;
  slotClean: boolean;
  argCount: number;
  score: number;
  /** Human-readable rationale fragments, in the order they were applied. */
  reasons: string[];
}

export interface ApiSlotResolution {
  /** Resolved IAT slot address, or undefined when the API is not imported. */
  slot?: number;
  /** Whether the slot address itself is free of bad characters. */
  slotClean: boolean;
}

/**
 * Score a single API candidate. Higher is better. Weights, in order:
 *  +50 IAT slot found, then +20 clean / -10 badchar-tainted slot address;
 *  + up to 10 for a compact (few-argument) frame;
 *  +5 VirtualAlloc (OSED default); -5 Ex variants (less common in imports).
 */
export function scoreApiCandidate(
  api: string,
  iatSlot: number | undefined,
  slotClean: boolean,
  argCount: number,
): ApiCandidateScore {
  let score = 0;
  const reasons: string[] = [];

  if (iatSlot !== undefined) {
    score += 50;
    reasons.push("IAT slot found");
    if (slotClean) {
      score += 20;
      reasons.push("slot address badchar-free");
    } else {
      score -= 10;
      reasons.push("slot address contains badchar(s)");
    }
  } else {
    reasons.push("IAT slot NOT found");
  }

  // Prefer simpler APIs (fewer args = shorter chain = less room for error).
  score += Math.max(0, 10 - argCount * 2);
  reasons.push(argCount <= 4 ? `${argCount} args (compact frame)` : `${argCount} args`);

  // VirtualAlloc is the most commonly taught/used API in OSED.
  if (api === "VirtualAlloc") {
    score += 5;
    reasons.push("preferred default");
  }

  // Ex variants are less common in imports.
  if (api.endsWith("Ex")) {
    score -= 5;
    reasons.push("Ex variant (less common)");
  }

  return { api, iatSlot, slotFound: iatSlot !== undefined, slotClean, argCount, score, reasons };
}

/**
 * Score every candidate API and return them sorted best-first. Ties keep the
 * input order (stable sort), so the caller's API list order breaks equal scores.
 */
export function rankApiCandidates(
  apis: readonly string[],
  resolve: (api: string) => ApiSlotResolution,
  argCounts: Record<string, number> = DEP_BYPASS_API_ARG_COUNTS,
): ApiCandidateScore[] {
  return apis
    .map((api) => {
      const { slot, slotClean } = resolve(api);
      return scoreApiCandidate(api, slot, slotClean, argCounts[api] ?? 0);
    })
    .sort((a, b) => b.score - a.score);
}
