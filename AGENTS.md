# osed-windbg agent instructions

This repository builds a TypeScript WinDbg data-model script. Read [README.md](README.md) for its current command surface and platform scope. Local tests and a successful build do not establish behavior in a live debugger.

## Before changing code

- Inspect the affected implementation, tests, documentation, and current working tree. Preserve unrelated changes.
- Follow [the development guide](Documentation/DEVELOPMENT.md) for commands and the analysis layer. For changes under `src/analysis/` or to its consumers, follow [the analysis contract](Documentation/ANALYSIS_ARCHITECTURE.md), including the distinction between unknown and confirmed false.
- For ROP changes, read the relevant design and workflow documents linked from [the documentation index](Documentation/README.md). Keep predictions, replay evidence, and live debugger observations distinct.
- Put project documentation in `Documentation/`. Update command documentation when the public command surface changes.

## Verification

- Focused tests: `npm test -- <relevant test file>`.
- Host checks: `npm run typecheck`, `npm run typecheck:semantics`, `npm run typecheck:semantic-rop`, and `npm test`; run the applicable typecheck projects for the changed surface.
- Build the deliverable with `npm run build` when the bundle is affected. Inspect the resulting `dist/osed.js` diff, since the bundle is tracked.
- For live WinDbg behavior, follow the relevant manual validation guide. For `rop.prove()`, use [the Windows validation gates](Documentation/ROP_PROVE_WINDOWS_VALIDATION.md). Report live checks as unavailable when a suitable target and debugger were not used; replay tests do not substitute for them.

For a change, state the intended behavior and the evidence that would demonstrate it. Before finishing, inspect the diff and report checks actually run, results, and material gaps.
