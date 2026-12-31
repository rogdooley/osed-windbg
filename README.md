# osed-windbg

A WinDbg extension for Windows exploit development. It loads as one JavaScript
file and needs no Python, PyKD, or other plugins.

It handles the repetitive parts of the work from inside the debugger: crash
triage, cyclic patterns, bad characters, module mitigations, import lookups, and
ROP gadget searches. I built it while studying for the OSED exam.

![triage example](Images/triage.gif)

## Install

You need the current WinDbg (formerly WinDbg Preview). Clone or download this
repository, then load the included bundle:

```text
.scriptload C:\path\to\osed-windbg\dist\osed.js
```

Check that it loaded:

```text
dx @$osed().version()
dx @$osed().help()
```

If the version shows `dev` or `unknown`, you are not loading a properly built
`dist/osed.js`.

## Quick start

With the target stopped at a crash, replace `essfunc` with your module and
`00 0A 0D` with your bad characters:

```text
; What do I control?
dx @$osed().triage(8000, "00 0A 0D", "essfunc", 2048)

; Which modules have ASLR, DEP, or SafeSEH disabled?
dx @$osed().modules()

; Where is VirtualProtect imported?
dx @$osed().sc.iat_find("VirtualProtect")
```

### Find gadgets and search them anywhere

Scan a module, drop every gadget with a bad character in its address, and write
the rest to a text file:

```text
dx @$osed().rop.scan_live("essfunc", "00 0A 0D")
dx @$osed().rop.corpus.report("C:\\labs\\gadgets.txt")
```

The report has one gadget per line, so `grep` works on it:

```text
0x67671230  +001230  mov eax, dword [eax] ; pop ecx ; ret    LOAD(ECX)    +8
```

The columns are address, module offset, instructions, a short label, and the
change to the stack pointer. The label is a summary and can leave out effects,
so search the instructions as well.

## Commands

| Task | Start with |
| --- | --- |
| Triage a crash | `triage`, `findmsp`, `stackmap`, `landing` |
| Find an offset | `pattern_create`, `pattern_offset` |
| Find bad characters | `badchar_array`, `badchar_find`, `badchars` |
| Check modules and memory | `modules`, `memory`, `code_caves` |
| Search for bytes or pointers | `find_ptr`, `find_bytes`, `find_stack_bytes`, `find_mem_bytes` |
| Work with SEH | `seh.visualize`, `seh_ppr` |
| Find ROP gadgets | `rop.scan_live`, `rop.query`, `rop.corpus.report`, `rop.pivots` |
| Build and check ROP chains | `rop.construct`, `rop.slot_call`, `rop.memory_plan`, `rop.verify` |
| Inspect imports and exports | `sc.iat_find`, `sc.iat_scan`, `sc.exports`, `sc.hashresolve` |
| Work with format strings | `fmt.offset`, `fmt.build`, `fmt.inspect` |
| Classify leaked pointers | `leak.classify`, `leak.scan`, `leak.base` |
| Prepare payload bytes | `encode`, `egghunter`, `nop`, `str.bytes` |

Run `dx @$osed().help("<command>")` for usage and examples, or
`dx @$osed().help("workflow")` for a step-by-step guide. The
[command reference](Documentation/COMMANDS.md) covers everything.

After most commands, `dx @$osed().last_result()` returns the full structured
output.

## Status

This is a personal tool, and some of it is still rough.

- **Most used:** x86 gadget scanning, bad-character filtering, and the text
  report.
- **Experimental:** automatic chain building, including `rop.generate`,
  `rop.build`, and `rop.synthesize`. Treat the output as a draft and check every
  address, placeholder, and value in the debugger.
- **x64:** gadget discovery, value construction, call-frame synthesis, and
  chain verification are implemented. `rop.prove` on x64 has passed replay tests
  but not its [live WinDbg checks](Documentation/ROP_PROVE_WINDOWS_VALIDATION.md).
- **x86 only:** SEH tools, format-string helpers, PUSHAD chains, `rop.generate`,
  `rop.build`, `rop.setup`, `rop.frame_write`, and `rop.slot_call`.

A gadget missing from the results may still exist in the module. If you can't
find what you need, check with another gadget finder.

## Documentation

- [Command reference](Documentation/COMMANDS.md)
- [Finding ROP gadgets](Documentation/GADGET_DISCOVERY.md)
- [ROP workflow, from crash to chain](Documentation/ROP_WORKFLOW.md)
- [Choosing a chain builder](Documentation/CHAIN_COMMANDS.md)
- [API prototypes and register layouts](Documentation/ROP_API_REFERENCE.md)
- [Setup and troubleshooting](Documentation/README.md)
- [Development guide](Documentation/DEVELOPMENT.md)
- [Changelog](CHANGELOG.md)

## Build from source

You only need this if you want to change the code. It requires Node.js 20 or
later.

```bash
npm install
npm test
npm run build
```

The build writes a single file to `dist/osed.js` with no runtime dependencies.

## License

[MIT](LICENSE). Use it only on systems you own or have permission to test.
