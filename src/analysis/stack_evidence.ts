export type StackEvidenceSource = "find_stack_bytes";

export type ControlledStackRange = {
  start: bigint;
  end: bigint;
  source: StackEvidenceSource;
  detail: string;
};

let controlledRanges: ControlledStackRange[] = [];

/**
 * Stores operator-requested stack ranges for the current debugger session.
 * A new stack-byte run search replaces the previous ranges so stale evidence
 * cannot be applied after the operator changes inputs or crash state.
 */
export function setControlledStackRanges(ranges: ControlledStackRange[]): void {
  controlledRanges = ranges.map((range) => ({ ...range }));
}

export function getControlledStackRanges(): ControlledStackRange[] {
  return controlledRanges.map((range) => ({ ...range }));
}

export function controlledRangeForSlot(
  address: bigint,
  pointerSize: 4 | 8,
  ranges = controlledRanges,
): ControlledStackRange | undefined {
  const end = address + BigInt(pointerSize);
  return ranges.find((range) => address >= range.start && end <= range.end);
}
