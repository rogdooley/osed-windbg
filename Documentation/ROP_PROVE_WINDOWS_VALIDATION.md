# `rop.prove()` Windows validation

Automated replay tests validate prediction, comparison, ownership, fingerprint, and postcondition state transitions. They do not prove that the WinDbg host adapter works against a real process. Run both gates below against the final `dist/osed.js` before treating the feature as exam-ready.

## Build and preflight

From a VS 2022 Developer Command Prompt:

```text
cmake -S tests\manual\rop_prove_target -B build\rop-prove -A Win32
cmake --build build\rop-prove --config Release
dumpbin /headers build\rop-prove\Release\rop_prove_target.exe
```

Confirm `machine (x86)` and a PE32 optional header. The CMake pointer-size guard intentionally rejects x64 builds. Start the target, attach WinDbg Preview, and load the final bundle:

```text
.scriptload C:\path\to\osed-windbg\dist\osed.js
dx @$osed().version()
dx @$osed().rop.scan_live("rop_prove_target")
dx @$osed().sc.iat_find("VirtualProtect")
```

Record the executable SHA-256, module base, gadget addresses, IAT slot, and `!vprot` output with the transcript.

## Gate A: guided gadget and IAT proof

1. Generate or supply a chain containing the exported dereference and dispatch sequence.
2. Start through `dx @$osed().rop.prove("guided", "<pop> <slot> <deref> <jmp>")`, or `dx @$osed().rop.prove("guided")` for the last `rop.generate` result. Confirm the Gadgets column counts every gadget in the chain (3 of 4 words here).
3. Confirm State is `ARMED` and Next shows an address, and that exactly one proof-marked one-shot breakpoint appears in `bl`. If State is `UNVERIFIED`, do not continue; the Reason column says why.
4. Issue `g` yourself. After each stop run bare `dx @$osed().rop.prove()`.
5. At the dereference boundary, record EAX as the slot address, `dd eax L1` as the little-endian API target, and the next proof breakpoint. It must be at the slot contents, not the slot address or adjacent `jmp eax` gadget.
6. Confirm each checkpoint lists the EIP and absolute ESP assertions it evaluated. Introduce a controlled wrong stack transition once and confirm the first divergence halts without arming another checkpoint.
7. Cancel with `dx @$osed().rop.prove("cancel")`; verify unrelated breakpoints remain.

Gate A passes only when real stop states match, the dynamic target came from `[EAX]`, and no extension command resumed execution.

## Gate B: runtime DEP postcondition

1. Start a supported `VirtualProtect` or `VirtualAlloc` proof with the DEP check on: `dx @$osed().rop.prove("guided", "<pop> <slot> <deref> <jmp>", "VirtualProtect", true)`. End the chain at the dispatch gadget; the return address and arguments belong on the stack, not in this argument.
2. At API entry, record the actual stack DWORDs. `VirtualProtect` uses runtime `lpAddress` and `dwSize`; `VirtualAlloc` uses returned EAX as the checked base.
3. Confirm `executionStatus` can be `VERIFIED` while `objectiveStatus` remains `UNVERIFIED` in `POSTCONDITION_ARMED`.
4. Issue `g` yourself, then call bare `rop.prove()` at the captured return address.
5. Compare the reported regions with `!vprot` across the complete runtime range.
6. Export the record with `dx @$osed().rop.prove("export", "C:\\exam-notes\\proof.json")`. A path ending in `.md` writes Markdown instead.

Gate B passes only when API success and executable protection are observed after return. Reaching the API is not a verified DEP bypass.

## Failure and reload cleanup

- Unexpected stops do not consume a checkpoint.
- `STALE_TARGET` requires a new session; do not reuse old observations after a target or module change.
- After script reload, inspect `bl`, then use `dx @$osed().rop.prove("cancel", true)`. Full marker and breakpoint identity are revalidated before deletion.
- An unreadable on-disk image intentionally caps execution at `UNVERIFIED` because target identity is incomplete.

## x64 validation gate

Build the separate PE32+ target from a VS 2022 Developer Command Prompt:

```text
cmake -S tests\manual\rop_prove_target_x64 -B build\rop-prove-x64 -A x64
cmake --build build\rop-prove-x64 --config Release
dumpbin /headers build\rop-prove-x64\Release\rop_prove_target_x64.exe
```

Confirm `machine (x64)` and a PE32+ optional header. Start the target, attach WinDbg Preview while it waits for input, and load the final bundle. Record the printed gadget and writable page addresses, the target SHA-256, and the `VirtualProtect` IAT slot from `dx @$osed().sc.iat_find("VirtualProtect")`. Confirm the slot contains a full QWORD target with `dq <slot> L1`. Run `dx @$osed().rop.scan_live("rop_prove_target_x64")` and confirm the four printed gadgets resolve to the expected instructions.

For a controlled proof, use the printed writable page as a synthetic stack. Place QWORDs at successive offsets: IAT slot, `proof_deref_rax`, `proof_jmp_rax`, `proof_pop_rax_ret` as the API return address, and four QWORDs of shadow space. Set `RIP` to `proof_pop_rax_ret`, `RSP` to the page base, `RCX` to the page base, `RDX` to `0x1000`, `R8` to `0x40`, and `R9` to a writable DWORD in that page away from the frame. The resulting API-entry `RSP` must be 8 modulo 16. Confirm the stack and registers with `dq` and `r` before starting proof.

Start `rop.prove` with `dx @$osed().rop.prove("guided", "<pop> <slot> <deref> <jmp>", "VirtualProtect", true)`, replacing the bracketed values with the full QWORD addresses. At each stop, issue `g` manually and then call bare `dx @$osed().rop.prove()`. Record:

1. The `RIP`, `RSP`, and `RAX` assertions after the pop gadget, including the full 64-bit IAT slot address.
2. The dynamic breakpoint at the QWORD read from the IAT slot, rather than at the slot or the adjacent dispatch gadget.
3. The API-entry `RCX/RDX/R8/R9`, return QWORD, and `RSP` alignment; `executionStatus` may be `VERIFIED` while `objectiveStatus` remains `UNVERIFIED`.
4. The captured API return stop, nonzero `RAX`, and executable protection across the requested range. Compare the reported regions with `!vprot`.
5. A controlled wrong `RSP` or high-half `RIP` stop that fails or remains unexpected without advancing the checkpoint. Cancel and verify unrelated breakpoints remain.

Save the transcript and exported JSON. This gate is pending until run in a live x64 WinDbg session; replay tests and a host build do not establish it.
