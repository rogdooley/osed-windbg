import { isPlainObject } from "./invocation";
import type { CommandResult } from "../core/registry";
import { toDxResult, type DxResult } from "../core/dx_result";
import { ProofController, type ProofCommandOptions, type ProofControllerDependencies } from "../rop/proof/controller";

export interface RopProveCommandDependencies extends ProofControllerDependencies {
  help(name: string): DxResult;
  renderRows(title: string, rows: Array<Record<string, string>>): void;
  setResult(result: CommandResult): void;
}

function commandOptions(args: unknown[]): ProofCommandOptions | undefined {
  if (args.length === 0) return undefined;
  if (isPlainObject(args[0])) return args[0] as ProofCommandOptions;
  if (typeof args[0] === "string") {
    return {
      [/^(status|cancel|history|export)$/i.test(args[0]) ? "action" : "mode"]: args[0],
      orphans: args[1],
      path: args[2],
    } as ProofCommandOptions;
  }
  return {};
}

/** One command instance per API binding keeps checkpoint snapshots across calls. */
export function createRopProveCommand(dependencies: RopProveCommandDependencies): (...args: unknown[]) => DxResult {
  const controller = new ProofController(dependencies);

  return (...args: unknown[]): DxResult => {
    if (args.length === 1 && args[0] === "help") return dependencies.help("rop.prove");
    const options = commandOptions(args);
    const outcome = controller.execute(options);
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
        Next: session.ownedBreakpoint ? `0x${session.ownedBreakpoint.address.toString(16).toUpperCase().padStart(8, "0")}` : "none",
        Reason: session.objectiveReason,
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
      warnings: outcome.session?.executionStatus === "UNVERIFIED" ? ["Execution remains UNVERIFIED."] : [],
      errors,
    });
    return toDxResult("ROP Proof", rows);
  };
}
