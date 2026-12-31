import type { CapabilityIndex } from "../capabilities";
import type { ChainStep } from "../chain";
import type { ProofDebuggerAdapter } from "./adapter";
import { buildProofPlan } from "./predictor";
import { canonicalApi, supportsPostcondition } from "./postcondition";
import { ProofSessionMachine } from "./session";
import { ProofSessionStore, renderProofMarkdown, serializeProofRecord } from "./store";
import type { OrphanCleanupResult, ProofMode, ProofPlanInput, ProofSession } from "./types";

export interface ProofControllerDependencies {
  adapter: ProofDebuggerAdapter;
  store: ProofSessionStore;
  getDefaultInput(): ProofPlanInput | undefined;
  getCorpus?(): CapabilityIndex | undefined;
  writeText?(path: string, content: string): void;
}

export interface ProofCommandOptions {
  action?: "status" | "cancel" | "history" | "export";
  mode?: ProofMode;
  chain?: string | ChainStep[];
  api?: string;
  postcondition?: boolean;
  orphans?: boolean;
  path?: string;
  format?: "json" | "markdown";
}

export interface ProofCommandOutcome {
  success: boolean;
  session?: ProofSession;
  history?: readonly ProofSession[];
  orphanResults?: OrphanCleanupResult[];
  error?: string;
  exportedPath?: string;
  content?: string;
}

export class ProofController {
  private readonly machine: ProofSessionMachine;

  constructor(private readonly dependencies: ProofControllerDependencies) {
    this.machine = new ProofSessionMachine(dependencies.adapter, dependencies.store);
  }

  execute(options?: ProofCommandOptions): ProofCommandOutcome {
    try {
      if (options === undefined) {
        if (!this.dependencies.store.active()) {
          return { success: false, error: "No active proof session. Start one with rop.prove(\"guided\")." };
        }
        return this.outcome(this.machine.observeAndAdvance());
      }

      if (options.action === "status") {
        const session = this.machine.status();
        return session ? this.outcome(session) : { success: false, error: "No proof session has been recorded." };
      }
      if (options.action === "history") {
        return { success: true, history: this.dependencies.store.history() };
      }
      if (options.action === "cancel") {
        const session = this.machine.cancel();
        const orphanResults = options.orphans ? this.machine.cancelOrphans() : undefined;
        return { success: false, session, orphanResults };
      }
      if (options.action === "export") {
        const session = this.dependencies.store.latest();
        if (!session) return { success: false, error: "No proof session has been recorded." };
        if (!options.path) return { success: false, error: "Proof export requires an explicit path." };
        const record = serializeProofRecord(session);
        const markdown = options.format === "markdown" || /\.md$/i.test(options.path);
        const content = markdown ? renderProofMarkdown(record) : `${JSON.stringify(record, null, 2)}\n`;
        if (!this.dependencies.writeText) return { success: false, error: "Proof export is unavailable in this host." };
        this.dependencies.writeText(options.path, content);
        return {
          success: session.executionStatus === "VERIFIED" && session.objectiveStatus === "VERIFIED",
          session,
          exportedPath: options.path,
          content,
        };
      }
      if (this.dependencies.store.active()) {
        return { success: false, error: "A ROP proof session is already active; inspect status or cancel it first." };
      }

      const inherited = this.dependencies.getDefaultInput();
      const chain = options.chain ?? inherited?.chain;
      if (chain === undefined) {
        return { success: false, error: "No chain to prove. Run rop.generate first or pass one: rop.prove(\"guided\", \"<chain>\")." };
      }
      const input: ProofPlanInput = {
        chain,
        corpus: this.dependencies.getCorpus?.() ?? inherited?.corpus,
        // A supplied chain is unrelated to the API of the last generated one.
        api: canonicalApi(options.api ?? (options.chain === undefined ? inherited?.api : undefined)),
      };
      const plan = buildProofPlan(input, this.dependencies.adapter);
      if (plan.checkpoints.length === 0) {
        return { success: false, error: "No chain word matches a known gadget. Run rop.scan_live on the gadget module first." };
      }
      if (options.postcondition === true) {
        if (!supportsPostcondition(input.api)) {
          return { success: false, error: `The DEP check supports VirtualProtect and VirtualAlloc, not ${input.api ?? "an unspecified API"}.` };
        }
        // The runtime frame is read at the last checkpoint, so that must be the API entry.
        if (!plan.checkpoints[plan.checkpoints.length - 1].apiEntry) {
          return { success: false, error: "The DEP check needs a chain that ends at the IAT dispatch (a load through the slot, then jmp to that register). Leave out the words after the dispatch gadget." };
        }
      }
      const session = this.machine.start({
        mode: options.mode ?? "guided",
        plan,
        postcondition: options.postcondition === true,
      });
      return this.outcome(session);
    } catch (error) {
      return { success: false, error: error instanceof Error ? error.message : String(error) };
    }
  }

  private outcome(session: ProofSession): ProofCommandOutcome {
    return {
      success: session.executionStatus === "VERIFIED" && session.objectiveStatus === "VERIFIED",
      session,
    };
  }
}
