#!/usr/bin/env python3
"""Generate native WinDbg scripts from emitrion shellcode metadata.

Build-machine workflow:
    python emitrion_debug.py --symbols asm/symbols.json \
        --layout asm/stack_layout.json --out wds/

Copy the generated files to the Windows lab VM.  Set @$t0 to the shellcode
base before loading them.  For the generated allocation-size assertion, set
@$t1 to the byte count allocated by the runner before loading the script.
For example: r @$t0 = 01234000; r @$t1 = 1000

The scripts use only built-in WinDbg commands.  They do not require Python,
JavaScript, or debugger extensions on the VM.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable


SUPPORTED_ARCHITECTURES = {"x86", "x64"}
SLOT_CATEGORIES = {"module_base", "api", "variable", "structure", "string"}


class MetadataError(ValueError):
    """Raised when emitrion metadata cannot safely produce debugger scripts."""


@dataclass(frozen=True)
class Symbol:
    name: str
    offset: int


@dataclass(frozen=True)
class Slot:
    name: str
    offset: int
    size: int
    category: str


@dataclass(frozen=True)
class Metadata:
    architecture: str
    binary_size: int
    binary_sha256: str
    frame_size: int
    symbols: tuple[Symbol, ...]
    slots: tuple[Slot, ...]


def fail(message: str) -> MetadataError:
    return MetadataError(f"Invalid emitrion metadata: {message}")


def read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except OSError as error:
        raise MetadataError(f"Could not read {path}: {error}") from error
    except json.JSONDecodeError as error:
        raise MetadataError(f"Could not parse JSON in {path}: {error}") from error
    if not isinstance(value, dict):
        raise fail(f"{path} must contain a JSON object")
    return value


def require_string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise fail(f"{field} must be a non-empty string")
    if "\n" in value or "\r" in value:
        raise fail(f"{field} must not contain a line break")
    if not value.isascii():
        raise fail(f"{field} must contain only ASCII characters")
    return value


def require_nonnegative_int(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise fail(f"{field} must be a non-negative integer")
    return value


def load_metadata(symbols_path: Path, layout_path: Path) -> Metadata:
    symbols_data = read_json(symbols_path)
    layout_data = read_json(layout_path)

    if symbols_data.get("schema_version") != 1:
        raise fail("symbols.schema_version must be 1")
    architecture = require_string(symbols_data.get("architecture"), "symbols.architecture")
    layout_architecture = require_string(layout_data.get("arch"), "stack_layout.arch")
    if architecture not in SUPPORTED_ARCHITECTURES:
        raise fail(f"unsupported architecture {architecture!r}")
    if architecture != layout_architecture:
        raise fail(
            "symbols.architecture and stack_layout.arch must match "
            f"({architecture!r} != {layout_architecture!r})"
        )

    binary_size = require_nonnegative_int(symbols_data.get("binary_size"), "symbols.binary_size")
    if binary_size == 0:
        raise fail("symbols.binary_size must be greater than zero")
    binary_sha256 = require_string(symbols_data.get("binary_sha256"), "symbols.binary_sha256")
    frame_size = require_nonnegative_int(layout_data.get("frame_size"), "stack_layout.frame_size")

    raw_symbols = symbols_data.get("symbols")
    if not isinstance(raw_symbols, list) or not raw_symbols:
        raise fail("symbols.symbols must be a non-empty array")
    symbols: list[Symbol] = []
    for index, raw_symbol in enumerate(raw_symbols):
        if not isinstance(raw_symbol, dict):
            raise fail(f"symbols.symbols[{index}] must be an object")
        name = require_string(raw_symbol.get("name"), f"symbols.symbols[{index}].name")
        offset = require_nonnegative_int(raw_symbol.get("offset"), f"symbols.symbols[{index}].offset")
        if offset >= binary_size:
            raise fail(f"symbols.symbols[{index}].offset is outside binary_size")
        symbols.append(Symbol(name, offset))

    raw_slots = layout_data.get("slots")
    if not isinstance(raw_slots, list):
        raise fail("stack_layout.slots must be an array")
    slots: list[Slot] = []
    for index, raw_slot in enumerate(raw_slots):
        if not isinstance(raw_slot, dict):
            raise fail(f"stack_layout.slots[{index}] must be an object")
        name = require_string(raw_slot.get("name"), f"stack_layout.slots[{index}].name")
        offset = require_nonnegative_int(raw_slot.get("offset"), f"stack_layout.slots[{index}].offset")
        size = require_nonnegative_int(raw_slot.get("size"), f"stack_layout.slots[{index}].size")
        if size == 0:
            raise fail(f"stack_layout.slots[{index}].size must be greater than zero")
        category = require_string(raw_slot.get("category"), f"stack_layout.slots[{index}].category")
        if category not in SLOT_CATEGORIES:
            raise fail(f"stack_layout.slots[{index}].category has unknown value {category!r}")
        if offset + size > frame_size:
            raise fail(f"stack_layout.slots[{index}] exceeds stack_layout.frame_size")
        slots.append(Slot(name, offset, size, category))

    return Metadata(
        architecture=architecture,
        binary_size=binary_size,
        binary_sha256=binary_sha256,
        frame_size=frame_size,
        symbols=tuple(sorted(symbols, key=lambda symbol: (symbol.offset, symbol.name))),
        slots=tuple(sorted(slots, key=lambda slot: (slot.category, slot.offset, slot.name))),
    )


def quote_echo(text: str) -> str:
    """Return text safe for an ASCII WinDbg .echo command."""
    return text.replace('"', "'").replace("\r", " ").replace("\n", " ")


def header(metadata: Metadata, title: str) -> list[str]:
    return [
        "$$ Generated by emitrion_debug.py. Do not edit generated offsets.",
        f"$$ {title}",
        f"$$ architecture: {metadata.architecture}",
        f"$$ binary_size: {metadata.binary_size} (0x{metadata.binary_size:x})",
        f"$$ binary_sha256: {metadata.binary_sha256}",
        "$$ @$t0 is the shellcode base. @$t1 is the allocation size in bytes.",
        "",
    ]


def stage_for(symbol: Symbol) -> str | None:
    name = symbol.name.lower()
    if name == "_start" or name.startswith("find_kernel32"):
        return "PEB walk"
    if name.startswith("resolve_"):
        return "Export resolution"
    if name.startswith("load_"):
        return "DLL loading"
    if name.startswith("str_"):
        return "String construction"
    if name.startswith(("struct_", "init_")) or "startupinfo" in name:
        return "Struct init"
    if name.startswith("wf_"):
        return "Payload entry"
    return None


def is_diagnostic_int3(symbol: Symbol) -> bool:
    name = symbol.name.lower()
    return "int3" in name or ("diagnostic" in name and "diag" in name)


def trace_register(metadata: Metadata) -> str:
    return "rax" if metadata.architecture == "x64" else "eax"


def generate_stages(metadata: Metadata) -> str:
    lines = header(metadata, "Trace run")
    emitted = False
    for symbol in metadata.symbols:
        stage = stage_for(symbol)
        if stage is None and not is_diagnostic_int3(symbol):
            continue
        if stage is None:
            stage = "Diagnostic INT3"
        command = f".echo '{quote_echo(stage)}: {quote_echo(symbol.name)}'; r {trace_register(metadata)}"
        if symbol.name.lower() != "wf_entry" and not is_diagnostic_int3(symbol):
            command += "; g"
        lines.append(f'bp /1 @$t0+0x{symbol.offset:x} "{command}"')
        emitted = True
    if not emitted:
        lines.append("$$ No recognized pipeline-stage labels were present in symbols.json.")
    return "\n".join(lines) + "\n"


def slot_address(metadata: Metadata, slot: Slot) -> str:
    if metadata.architecture == "x64":
        return f"@rsp+0x{slot.offset:x}"
    return f"@ebp-0x{slot.offset:x}"


def pointer_dump(metadata: Metadata) -> str:
    return "dq" if metadata.architecture == "x64" else "dd"


def register_dump(metadata: Metadata) -> str:
    return "r"


def dump_slot(metadata: Metadata, slot: Slot) -> list[str]:
    address = slot_address(metadata, slot)
    dump = pointer_dump(metadata)
    label = quote_echo(f"{slot.category}: {slot.name} ({address})")
    lines = [f'.echo "{label}"']
    if slot.category in {"module_base", "api"}:
        lines.extend([f"{dump} {address} L1", f"ln poi({address})"])
    elif slot.category == "variable":
        lines.append(f"{dump} {address} L1")
    elif slot.category == "structure":
        unit = 8 if metadata.architecture == "x64" else 4
        count = (slot.size + unit - 1) // unit
        lines.append(f"{dump} {address} L{count}")
    else:  # string
        lines.append(f"da {address}")
    return lines


def symbols_matching(metadata: Metadata, predicate: Any) -> list[Symbol]:
    return [symbol for symbol in metadata.symbols if predicate(symbol)]


def first_symbol(metadata: Metadata, predicate: Any) -> Symbol | None:
    return next(iter(symbols_matching(metadata, predicate)), None)


def checkpoint_header(metadata: Metadata, identifier: str, title: str, symbol: Symbol) -> list[str]:
    ip = "rip" if metadata.architecture == "x64" else "eip"
    return [
        ".echo \"==================================================\"",
        f'.echo "{identifier}: {quote_echo(title)}"',
        ".echo \"==================================================\"",
        f'.echo "Architecture: {metadata.architecture}"',
        f".printf \"Relative offset: 0x%x\\n\", @{ip}-@$t0",
        f'.echo "Label: {quote_echo(symbol.name)}"',
    ]


def size_check(metadata: Metadata) -> list[str]:
    return [
        f'.echo "Expected binary size: 0x{metadata.binary_size:x}"',
        ".if (@$t1 == 0) { .echo \"Allocation size unavailable: set @$t1 before loading this script\"; }",
        f'.if (@$t1 >= 0x{metadata.binary_size:x}) {{ .echo "Allocation size check: PASS"; }} .else {{ .echo "Allocation size check: FAIL"; }}',
    ]


def checkpoint_command(commands: Iterable[str]) -> str:
    # A breakpoint command itself is double quoted.  Escape the double quoted
    # arguments used by .echo and .printf so WinDbg keeps them inside it.
    return "; ".join(commands).replace('"', '\\"')


def generate_checkpoints(metadata: Metadata) -> str:
    lines = header(metadata, "Exam evidence collection")
    start = first_symbol(metadata, lambda symbol: symbol.name == "_start")
    frame = first_symbol(metadata, lambda symbol: symbol.name.startswith("find_kernel32"))
    after_peb = first_symbol(metadata, lambda symbol: symbol.name.startswith("resolve_"))
    after_api = first_symbol(metadata, lambda symbol: symbol.name.startswith("str_"))
    after_strings = first_symbol(
        metadata,
        lambda symbol: stage_for(symbol) == "Struct init",
    )
    payload = first_symbol(metadata, lambda symbol: symbol.name == "wf_entry")

    checkpoints: list[tuple[str, str, Symbol | None, list[str]]] = [
        (
            "SC-01",
            "Shellcode Allocation",
            start,
            [
                "!address @$t0",
                "!vprot @$t0",
                *( ["r @$t2 = @rsp"] if metadata.architecture == "x64" else [] ),
                *size_check(metadata),
                register_dump(metadata),
            ],
        ),
        (
            "SC-02",
            "Stack Frame Allocation",
            frame,
            [
                f'.echo "Expected frame size: 0x{metadata.frame_size:x}"',
                "? @ebp-@esp" if metadata.architecture == "x86" else "? @$t2-@rsp",
                register_dump(metadata),
            ],
        ),
        (
            "SC-03",
            "PEB and Kernel32 Resolution",
            after_peb,
            [*sum((dump_slot(metadata, slot) for slot in metadata.slots if slot.category == "module_base"), []), register_dump(metadata)],
        ),
        (
            "SC-04",
            "API Resolution",
            after_api,
            [*sum((dump_slot(metadata, slot) for slot in metadata.slots if slot.category == "api"), []), register_dump(metadata)],
        ),
        (
            "SC-05",
            "String Construction",
            after_strings,
            [*sum((dump_slot(metadata, slot) for slot in metadata.slots if slot.category == "string"), []), register_dump(metadata)],
        ),
        (
            "SC-06",
            "Payload Entry",
            payload,
            [*sum((dump_slot(metadata, slot) for slot in metadata.slots), []), register_dump(metadata)],
        ),
    ]

    for identifier, title, symbol, commands in checkpoints:
        if symbol is None:
            lines.append(f"$$ {identifier} unavailable: matching symbol was not present in symbols.json.")
            continue
        action = checkpoint_command([*checkpoint_header(metadata, identifier, title, symbol), *commands])
        lines.append(f'bp /1 @$t0+0x{symbol.offset:x} "{action}"')
    return "\n".join(lines) + "\n"


def generate_locals(metadata: Metadata) -> str:
    lines = header(metadata, "Typed stack-local dump")
    for category in ("module_base", "api", "variable", "structure", "string"):
        lines.append(f'.echo "================ {category} ================"')
        category_slots = [slot for slot in metadata.slots if slot.category == category]
        if not category_slots:
            lines.append('.echo "(none)"')
            continue
        for slot in category_slots:
            lines.extend(dump_slot(metadata, slot))
    return "\n".join(lines) + "\n"


def write_scripts(metadata: Metadata, output_directory: Path) -> None:
    output_directory.mkdir(parents=True, exist_ok=True)
    outputs = {
        "bp_stages.wds": generate_stages(metadata),
        "bp_checkpoints.wds": generate_checkpoints(metadata),
        "locals.wds": generate_locals(metadata),
    }
    for filename, content in outputs.items():
        (output_directory / filename).write_text(content, encoding="ascii", newline="\n")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate native WinDbg scripts from emitrion JSON metadata.")
    parser.add_argument("--symbols", required=True, type=Path, help="emitrion symbols.json")
    parser.add_argument("--layout", required=True, type=Path, help="emitrion stack_layout.json")
    parser.add_argument("--out", required=True, type=Path, help="output directory for .wds files")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(sys.argv[1:] if argv is None else argv)
        write_scripts(load_metadata(args.symbols, args.layout), args.out)
    except MetadataError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except OSError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
