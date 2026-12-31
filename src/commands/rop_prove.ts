import { isPlainObject } from "./invocation";
import type { CommandResult } from "../core/registry";
import { toDxResult, type DxResult } from "../core/dx_result";
import type { ProofSession } from "../rop/proof/types";
import { ProofController, type ProofCommandOptions, type ProofCommandOutcome, type ProofControllerDependencies } from "../rop/proof/controller";

export interface RopProveCommandDependencies extends ProofControllerDependencies {
  help(name: string): DxResult;
  renderRows(title: string, rows: Array<Record<string, string>>): void;
  setResult(result: CommandResult): void;
}

const USAGE = 'rop.prove("guided"|"observe", chain?, api?, checkDep?)';

function optionalString(value: unknown, name: string): string | undefined {
  if (value === undefined || value === null || value === "") return undefined;
  if (typeof value !== "string") throw new Error(`${name} must be a string. Usage: ${USAGE}`);
  return value.trim() || undefined;
}

function optionalFlag(value: unknown, name: string): boolean {
  if (value === undefined || value === null || value === "") return false;
  const text = String(value).toLowerCase();
  if (text === "true" || text === "1") return true;
  if (text === "false" || text === "0") return false;
  throw new Error(`${name} must be true or false.`);
}

/** Manual words must all be numeric: a mistyped gadget would otherwise be skipped as data. */
function chainWords(value: unknown): string | undefined {
  const text = optionalString(value, "chain");
  if (text === undefined) return undefined;
  const words = text.split(/\s+/).map((word) => word.replace(/`/g, ""));
  const invalid = words.find((word) => !/^(0x)?[0-9a-f]{1,16}$/i.test(word));
  if (invalid !== undefined) throw new Error(`Chain word "${invalid}" is not a hex value. Separate words with spaces.`);
  return words.join(" ");
}

/** WinDbg dx cannot pass object literals, so every option has a positional form. */
function commandOptions(args: unknown[]): ProofCommandOptions | undefined {
  if (args.length === 0) return undefined;
  if (isPlainObject(args[0])) return args[0] as ProofCommandOptions;
  const first = typeof args[0] === "string" ? args[0].trim().toLowerCase() : undefined;
  switch (first) {
    case "status":
    case "history":
      return { action: first };
    case "cancel":
      return { action: first, orphans: optionalFlag(args[1], "orphans") };
    case "export":
      // The path was originally the third argument; keep accepting it there.
      return { action: first, path: optionalString(typeof args[1] === "string" && args[1] ? args[1] : args[2], "path") };
    case "guided":
    case "observe":
      return {
        mode: first,
        chain: chainWords(args[1]),
        api: optionalString(args[2], "api"),
        postcondition: optionalFlag(args[3], "checkDep"),
      };
    default:
      throw new Error(`Unknown mode or action "${String(args[0])}". Usage: ${USAGE}`);
  }
}

/** Why execution stopped short of VERIFIED, so a dead session is not mistaken for a running one. */
export function executionProblem(session: ProofSession): string | undefined {
  if (session.state === "UNVERIFIED" || session.state === "STALE_TARGET") {
    const detail = session.events[session.events.length - 1]?.detail;
    const reason = detail?.reason ?? (Array.isArray(detail?.reasons) ? detail.reasons.join("; ") : detail?.status);
    return `Proof stopped, do not continue with g: ${String(reason ?? "unknown reason")}`;
  }
  const last = session.observations[session.observations.length - 1];
  if (session.state === "FAILED" || last?.outcome === "UNEXPECTED_STOP") return last?.reason;
  if (session.state === "EXECUTION_COMPLETE" && session.executionStatus === "UNVERIFIED") {
    const reasons = [
      ...session.baselineFingerprint.incompleteReasons,
      ...session.plan.incompleteReasons,
      ...session.observations.flatMap((entry) => entry.assertions
        .filter((assertion) => assertion.status === "UNVERIFIED")
        .map((assertion) => `${assertion.subject} at checkpoint ${entry.checkpointId}: ${assertion.reason}`)),
    ];
    return reasons.length > 0 ? reasons.join("; ") : undefined;
  }
  return undefined;
}

/** One command instance per API binding keeps checkpoint snapshots across calls. */
export function createRopProveCommand(dependencies: RopProveCommandDependencies): (...args: unknown[]) => DxResult {
  const controller = new ProofController(dependencies);

  return (...args: unknown[]): DxResult => {
    if (args.length === 1 && args[0] === "help") return dependencies.help("rop.prove");
    let options: ProofCommandOptions | undefined;
    let outcome: ProofCommandOutcome;
    try {
      options = commandOptions(args);
      outcome = controller.execute(options);
    } catch (error) {
      outcome = { success: false, error: error instanceof Error ? error.message : String(error) };
    }
    const rows: Array<Record<string, string>> = [];
    if (outcome.error) {
      rows.push({ Error: outcome.error });
    } else if (outcome.history) {
      for (const session of outcome.history) {
        rows.push({
          Session: session.id,
          State: session.state,
          Execution: session.executionStatus,
          Objective: session.objectiveStatus,
          Checkpoint: `${session.checkpointIndex}/${session.plan.checkpoints.length}`,
        });
      }
      if (rows.length === 0) rows.push({ Session: "none", State: "IDLE", Execution: "UNVERIFIED", Objective: "UNVERIFIED", Checkpoint: "0/0" });
    } else if (outcome.session) {
      const session = outcome.session;
      rows.push({
        Session: session.id,
        State: session.state,
        Execution: session.executionStatus,
        Objective: session.objectiveStatus,
        Checkpoint: `${session.checkpointIndex}/${session.plan.checkpoints.length}`,
        Gadgets: `${session.plan.steps.filter((step) => step.kind === "gadget").length} of ${session.plan.steps.length} words`,
        Next: session.ownedBreakpoint ? `0x${session.ownedBreakpoint.address.toString(16).toUpperCase().padStart(8, "0")}` : "none",
        Reason: executionProblem(session) ?? session.objectiveReason,
      });
    } else if (outcome.orphanResults) {
      for (const result of outcome.orphanResults) rows.push({ Session: "orphan", State: result.status, Execution: "UNVERIFIED", Objective: "UNVERIFIED", Checkpoint: "n/a" });
    }
    dependencies.renderRows("ROP Proof", rows);
    const errors = outcome.error ? [outcome.error] : [];
    dependencies.setResult({
      command: "rop.prove",
      args: { ...options },
      success: outcome.success,
      findings: [outcome],
      warnings: outcome.session?.executionStatus === "UNVERIFIED"
        ? ["Execution remains UNVERIFIED.", ...outcome.session.plan.incompleteReasons]
        : [],
      errors,
    });
    return toDxResult("ROP Proof", rows);
  };
}
