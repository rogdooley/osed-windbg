#!/usr/bin/env python3
"""Generate native WinDbg scripts from emitrion shellcode metadata.

Build-machine workflow:
    python emitrion_debug.py --symbols asm/symbols.json \
        --layout asm/stack_layout.json --checkpoints asm/checkpoints.json --out wds/

Copy the generated files to the Windows lab VM.  Set @$t0 to the shellcode
base before loading them.  For the generated allocation-size assertion, set
@$t1 to the byte count allocated by the runner before loading the script.
For example: r @$t0 = 01234000; r @$t1 = 1000

The scripts use only built-in WinDbg commands.  They do not require Python,
JavaScript, or debugger extensions on the VM.  Checkpoint semantics are read
only from checkpoints.json; labels and offsets are read only from symbols.json.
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
class Observation:
    kind: str
    values: dict[str, Any]


@dataclass(frozen=True)
class Checkpoint:
    identifier: str
    stage: str
    symbol: str
    title: str
    description: str
    screenshot_caption: str
    evidence: str
    limitations: str
    frame_valid: bool
    priority: str
    observations: tuple[Observation, ...]


@dataclass(frozen=True)
class DiagnosticTrap:
    symbol: str
    description: str
    observations: tuple[Observation, ...]


@dataclass(frozen=True)
class Metadata:
    architecture: str
    binary_size: int
    binary_sha256: str
    frame_size: int
    symbols: tuple[Symbol, ...]
    slots: tuple[Slot, ...]
    checkpoints: tuple[Checkpoint, ...]
    diagnostic_traps: tuple[DiagnosticTrap, ...]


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


OBSERVATION_TYPES = {
    "allocation_info",
    "disassemble",
    "registers",
    "stack_displacement",
    "slot_inspect",
    "pe_export_context",
    "slot_category",
    "relative_offset",
    "stack_top",
}


def parse_observations(value: Any, field: str) -> tuple[Observation, ...]:
    if not isinstance(value, list):
        raise fail(f"{field} must be an array")
    observations: list[Observation] = []
    for index, raw in enumerate(value):
        if not isinstance(raw, dict):
            raise fail(f"{field}[{index}] must be an object")
        kind = require_string(raw.get("type"), f"{field}[{index}].type")
        if kind not in OBSERVATION_TYPES:
            raise fail(f"{field}[{index}].type has unsupported value {kind!r}")
        if kind in {"disassemble", "stack_top"}:
            count = require_nonnegative_int(raw.get("count"), f"{field}[{index}].count")
            if count == 0:
                raise fail(f"{field}[{index}].count must be greater than zero")
        if kind == "stack_displacement":
            if "expected" in raw:
                expected = require_nonnegative_int(raw["expected"], f"{field}[{index}].expected")
                if expected == 0:
                    raise fail(f"{field}[{index}].expected must be greater than zero")
        if kind == "slot_inspect":
            slots = raw.get("slots")
            if not isinstance(slots, list) or not slots:
                raise fail(f"{field}[{index}].slots must be a non-empty array")
            for slot_index, name in enumerate(slots):
                require_string(name, f"{field}[{index}].slots[{slot_index}]")
        if kind == "slot_category":
            category = require_string(raw.get("category"), f"{field}[{index}].category")
            if category not in SLOT_CATEGORIES:
                raise fail(f"{field}[{index}].category has unknown value {category!r}")
        observations.append(Observation(kind, dict(raw)))
    return tuple(observations)


def load_metadata(symbols_path: Path, layout_path: Path, checkpoints_path: Path) -> Metadata:
    symbols_data = read_json(symbols_path)
    layout_data = read_json(layout_path)
    checkpoints_data = read_json(checkpoints_path)

    if symbols_data.get("schema_version") != 1:
        raise fail("symbols.schema_version must be 1")
    if checkpoints_data.get("schema_version") != 1:
        raise fail("checkpoints.schema_version must be 1")
    architecture = require_string(symbols_data.get("architecture"), "symbols.architecture")
    layout_architecture = require_string(layout_data.get("arch"), "stack_layout.arch")
    checkpoints_architecture = require_string(checkpoints_data.get("arch"), "checkpoints.arch")
    if architecture not in SUPPORTED_ARCHITECTURES:
        raise fail(f"unsupported architecture {architecture!r}")
    if architecture != layout_architecture:
        raise fail(
            "symbols.architecture and stack_layout.arch must match "
            f"({architecture!r} != {layout_architecture!r})"
        )
    if architecture != checkpoints_architecture:
        raise fail(
            "symbols.architecture and checkpoints.arch must match "
            f"({architecture!r} != {checkpoints_architecture!r})"
        )

    binary_size = require_nonnegative_int(symbols_data.get("binary_size"), "symbols.binary_size")
    if binary_size == 0:
        raise fail("symbols.binary_size must be greater than zero")
    binary_sha256 = require_string(symbols_data.get("binary_sha256"), "symbols.binary_sha256")
    frame_size = require_nonnegative_int(layout_data.get("frame_size"), "stack_layout.frame_size")
    checkpoints_size = require_nonnegative_int(checkpoints_data.get("binary_size"), "checkpoints.binary_size")
    checkpoints_sha256 = require_string(checkpoints_data.get("binary_sha256"), "checkpoints.binary_sha256")
    checkpoints_frame_size = require_nonnegative_int(checkpoints_data.get("frame_size"), "checkpoints.frame_size")
    if binary_size != checkpoints_size:
        raise fail("symbols.binary_size and checkpoints.binary_size must match")
    if binary_sha256 != checkpoints_sha256:
        raise fail("symbols.binary_sha256 and checkpoints.binary_sha256 must match")
    if frame_size != checkpoints_frame_size:
        raise fail("stack_layout.frame_size and checkpoints.frame_size must match")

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
        if offset > frame_size:
            raise fail(f"stack_layout.slots[{index}] starts below the stack frame")
        if size > offset:
            raise fail(f"stack_layout.slots[{index}] extends above ebp")
        slots.append(Slot(name, offset, size, category))

    symbol_names = {symbol.name for symbol in symbols}
    slot_names = {slot.name for slot in slots}
    raw_checkpoints = checkpoints_data.get("checkpoints")
    if not isinstance(raw_checkpoints, list) or not raw_checkpoints:
        raise fail("checkpoints.checkpoints must be a non-empty array")
    checkpoints: list[Checkpoint] = []
    checkpoint_ids: set[str] = set()
    checkpoint_symbols: set[str] = set()
    for index, raw_checkpoint in enumerate(raw_checkpoints):
        if not isinstance(raw_checkpoint, dict):
            raise fail(f"checkpoints.checkpoints[{index}] must be an object")
        field = f"checkpoints.checkpoints[{index}]"
        identifier = require_string(raw_checkpoint.get("id"), f"{field}.id")
        symbol = require_string(raw_checkpoint.get("symbol"), f"{field}.symbol")
        if identifier in checkpoint_ids:
            raise fail(f"duplicate checkpoint id {identifier!r}")
        if symbol in checkpoint_symbols:
            raise fail(f"duplicate checkpoint symbol {symbol!r}")
        if symbol not in symbol_names:
            raise fail(f"{field}.symbol {symbol!r} is not in symbols.json")
        frame_valid = raw_checkpoint.get("frame_valid")
        if not isinstance(frame_valid, bool):
            raise fail(f"{field}.frame_valid must be a boolean")
        observations = parse_observations(raw_checkpoint.get("observations"), f"{field}.observations")
        for observation in observations:
            if observation.kind == "slot_inspect":
                for slot_name in observation.values["slots"]:
                    if slot_name not in slot_names:
                        raise fail(f"{field} references unknown slot {slot_name!r}")
        checkpoints.append(
            Checkpoint(
                identifier=identifier,
                stage=require_string(raw_checkpoint.get("stage"), f"{field}.stage"),
                symbol=symbol,
                title=require_string(raw_checkpoint.get("title"), f"{field}.title"),
                description=require_string(raw_checkpoint.get("description"), f"{field}.description"),
                screenshot_caption=require_string(raw_checkpoint.get("screenshot_caption"), f"{field}.screenshot_caption"),
                evidence=require_string(raw_checkpoint.get("evidence"), f"{field}.evidence"),
                limitations=require_string(raw_checkpoint.get("limitations"), f"{field}.limitations"),
                frame_valid=frame_valid,
                priority=require_string(raw_checkpoint.get("priority"), f"{field}.priority"),
                observations=observations,
            )
        )
        checkpoint_ids.add(identifier)
        checkpoint_symbols.add(symbol)

    raw_traps = checkpoints_data.get("diagnostic_traps", [])
    if not isinstance(raw_traps, list):
        raise fail("checkpoints.diagnostic_traps must be an array")
    diagnostic_traps: list[DiagnosticTrap] = []
    trap_symbols: set[str] = set()
    for index, raw_trap in enumerate(raw_traps):
        if not isinstance(raw_trap, dict):
            raise fail(f"checkpoints.diagnostic_traps[{index}] must be an object")
        field = f"checkpoints.diagnostic_traps[{index}]"
        symbol = require_string(raw_trap.get("symbol"), f"{field}.symbol")
        if symbol in trap_symbols:
            raise fail(f"duplicate diagnostic trap symbol {symbol!r}")
        if symbol not in symbol_names:
            raise fail(f"{field}.symbol {symbol!r} is not in symbols.json")
        diagnostic_traps.append(
            DiagnosticTrap(
                symbol=symbol,
                description=require_string(raw_trap.get("description"), f"{field}.description"),
                observations=parse_observations(raw_trap.get("observations"), f"{field}.observations"),
            )
        )
        trap_symbols.add(symbol)

    return Metadata(
        architecture=architecture,
        binary_size=binary_size,
        binary_sha256=binary_sha256,
        frame_size=frame_size,
        symbols=tuple(sorted(symbols, key=lambda symbol: (symbol.offset, symbol.name))),
        slots=tuple(sorted(slots, key=lambda slot: (slot.category, slot.offset, slot.name))),
        checkpoints=tuple(checkpoints),
        diagnostic_traps=tuple(diagnostic_traps),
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


def trace_register(metadata: Metadata) -> str:
    return "rax" if metadata.architecture == "x64" else "eax"


def symbol_by_name(metadata: Metadata, name: str) -> Symbol:
    for symbol in metadata.symbols:
        if symbol.name == name:
            return symbol
    raise AssertionError(f"validated symbol {name!r} was not found")


def generate_stages(metadata: Metadata) -> str:
    lines = header(metadata, "Trace run")
    for checkpoint in metadata.checkpoints:
        symbol = symbol_by_name(metadata, checkpoint.symbol)
        command = f".echo '{quote_echo(checkpoint.stage)}: {quote_echo(checkpoint.symbol)}'; r {trace_register(metadata)}"
        if checkpoint.stage != "payload_entry":
            command += "; g"
        lines.append(f'bp /1 @$t0+0x{symbol.offset:x} "{command}"')
    for trap in metadata.diagnostic_traps:
        symbol = symbol_by_name(metadata, trap.symbol)
        command = f".echo 'Diagnostic trap: {quote_echo(trap.symbol)}'; .echo '{quote_echo(trap.description)}'; r"
        lines.append(f'bp /1 @$t0+0x{symbol.offset:x} "{command}"')
    return "\n".join(lines) + "\n"


def slot_address(metadata: Metadata, slot: Slot) -> str:
    if metadata.architecture == "x64":
        return f"@rsp+0x{slot.offset:x}"
    return f"@ebp-0x{slot.offset:x}"


def pointer_dump(metadata: Metadata) -> str:
    return "dq" if metadata.architecture == "x64" else "dd"


def register_dump(metadata: Metadata) -> str:
    return "r"


def dump_slot(metadata: Metadata, slot: Slot, *, include_label: bool = True) -> list[str]:
    address = slot_address(metadata, slot)
    dump = pointer_dump(metadata)
    label = quote_echo(f"{slot.category}: {slot.name} ({address})")
    lines = [f'.echo "{label}"'] if include_label else []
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


def checkpoint_header(metadata: Metadata, checkpoint: Checkpoint, symbol: Symbol) -> list[str]:
    ip = "rip" if metadata.architecture == "x64" else "eip"
    return [
        f'.echo "==== {checkpoint.identifier}: {quote_echo(checkpoint.title)} ===="',
        f'.echo "Architecture: {metadata.architecture}; expected: {quote_echo(checkpoint.evidence)}"',
        f".printf \"Relative offset: 0x%x\\n\", @{ip}-@$t0",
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


def slots_by_category(metadata: Metadata, category: str) -> list[Slot]:
    return [slot for slot in metadata.slots if slot.category == category]


def render_observation(metadata: Metadata, observation: Observation, symbol: Symbol) -> list[str]:
    kind = observation.kind
    values = observation.values
    if kind == "allocation_info":
        return ["!address @$t0", "!vprot @$t0", *size_check(metadata)]
    if kind == "disassemble":
        return [f"u @$t0+0x{symbol.offset:x} L{values['count']}"]
    if kind == "registers":
        return [register_dump(metadata)]
    if kind == "stack_displacement":
        expected = values.get("expected", metadata.frame_size)
        return [
            f'.echo "Expected frame size: 0x{expected:x}"',
            "? @ebp-@esp" if metadata.architecture == "x86" else "? @$t2-@rsp",
        ]
    if kind == "slot_inspect":
        by_name = {slot.name: slot for slot in metadata.slots}
        return [command for name in values["slots"] for command in dump_slot(metadata, by_name[name], include_label=False)]
    if kind == "slot_category":
        return [
            command
            for slot in slots_by_category(metadata, values["category"])
            for command in dump_slot(metadata, slot, include_label=False)
        ]
    if kind == "pe_export_context":
        commands = ['.echo "PE export context from declared module-base slots"']
        for slot in slots_by_category(metadata, "module_base"):
            commands.extend(dump_slot(metadata, slot, include_label=False))
            commands.append(f"!dh poi({slot_address(metadata, slot)}) -f")
        return commands
    if kind == "relative_offset":
        ip = "rip" if metadata.architecture == "x64" else "eip"
        return [f".printf \"Relative offset: 0x%x\\n\", @{ip}-@$t0"]
    if kind == "stack_top":
        stack = "@rsp" if metadata.architecture == "x64" else "@esp"
        dump = "dqs" if metadata.architecture == "x64" else "dds"
        return [f"{dump} {stack} L{values['count']}"]
    raise AssertionError(f"validated observation {kind!r} was not rendered")


def generate_checkpoints(metadata: Metadata) -> str:
    lines = header(metadata, "Exam evidence collection")
    for checkpoint in metadata.checkpoints:
        symbol = symbol_by_name(metadata, checkpoint.symbol)
        commands = [*checkpoint_header(metadata, checkpoint, symbol)]
        if not checkpoint.frame_valid and metadata.architecture == "x64":
            commands.append("r @$t2 = @rsp")
        for observation in checkpoint.observations:
            commands.extend(render_observation(metadata, observation, symbol))
        action = checkpoint_command(commands)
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


def generate_evidence_template(metadata: Metadata) -> str:
    lines = [
        "# Emitrion Debug Evidence",
        "",
        f"- Architecture: `{metadata.architecture}`",
        f"- Binary size: `{metadata.binary_size}` (`0x{metadata.binary_size:x}`)",
        f"- Binary SHA-256: `{metadata.binary_sha256}`",
        "",
        "Record the debugger output and screenshot for each checkpoint. Observed values are session-specific.",
        "",
    ]
    for checkpoint in metadata.checkpoints:
        lines.extend([
            f"## {checkpoint.identifier}: {checkpoint.title}",
            "",
            f"Declared symbol: `{checkpoint.symbol}`",
            "",
            f"Screenshot: {checkpoint.screenshot_caption}",
            "",
            f"Expected evidence: {checkpoint.evidence}",
            "",
            f"Limitation: {checkpoint.limitations}",
            "",
            "Observed result:",
            "",
            "Screenshot or transcript reference:",
            "",
        ])
    return "\n".join(lines)


def generate_validation_report(metadata: Metadata) -> str:
    lines = [
        "Emitrion metadata validation report",
        "status: PASS",
        f"architecture: {metadata.architecture}",
        f"binary_size: {metadata.binary_size}",
        f"binary_sha256: {metadata.binary_sha256}",
        f"frame_size: {metadata.frame_size}",
        f"symbols: {len(metadata.symbols)}",
        f"slots: {len(metadata.slots)}",
        f"checkpoints: {len(metadata.checkpoints)}",
        f"diagnostic_traps: {len(metadata.diagnostic_traps)}",
        "validation: schemas, architecture, build identity, slot references, and checkpoint symbols agree.",
        "",
    ]
    return "\n".join(lines)


def write_scripts(metadata: Metadata, output_directory: Path) -> None:
    output_directory.mkdir(parents=True, exist_ok=True)
    outputs = {
        "bp_stages.wds": generate_stages(metadata),
        "bp_checkpoints.wds": generate_checkpoints(metadata),
        "locals.wds": generate_locals(metadata),
        "evidence_template.md": generate_evidence_template(metadata),
        "validation_report.txt": generate_validation_report(metadata),
    }
    for filename, content in outputs.items():
        (output_directory / filename).write_text(content, encoding="ascii", newline="\n")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate native WinDbg scripts from emitrion JSON metadata.")
    parser.add_argument("--symbols", required=True, type=Path, help="emitrion symbols.json")
    parser.add_argument("--layout", required=True, type=Path, help="emitrion stack_layout.json")
    parser.add_argument("--checkpoints", required=True, type=Path, help="emitrion checkpoints.json")
    parser.add_argument("--out", required=True, type=Path, help="output directory for .wds files")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(sys.argv[1:] if argv is None else argv)
        write_scripts(load_metadata(args.symbols, args.layout, args.checkpoints), args.out)
    except MetadataError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except OSError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
