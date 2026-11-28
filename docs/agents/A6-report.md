# A6 report — static disassembly, function discovery and coverage

**Agent:** A6  
**Repository:** `/home/budgeg/build/mesen-mcp`  
**Owned files:**

- `src/mesen_re/analysis/disassembly.py`
- `src/mesen_re/analysis/functions.py`
- `src/mesen_re/analysis/coverage.py`
- `src/mesen_re/analysis/__init__.py`
- `tests/unit/test_disassembly.py`
- `docs/agents/A6-report.md`

Shared contract, error, CPU-base and documentation files were read but not
modified. `graphs.py`, `xrefs.py` and other agents' tests were not touched.

## 1. Interfaces

All public functions return **plain data payloads**, not `ToolResult` wrappers.
The MCP layer should call `contracts.tool_result(data=payload, partial=payload["partial"], limitations=payload["limitations"])`.

### `disassemble(rom_bytes, *, cart=None, start, end, cpu="snes", state=None, cdl=None, trace=None, entry_points=None, symbols=None, bounded_linear_sweep=False, max_instructions=10000, end_exclusive=False) -> dict`

Returns a `Disassembly` payload with:

- `instructions`: contract `Instruction` records for the chosen interpretation.
- `interpretations`: all valid width variants for ambiguous instructions. Each
  entry carries the full instruction records and the reason for the split.
- `regions`: inclusive `ClassifiedRegion` records with evidence records, sources
  and one of `observed_code`, `inferred_code`, `observed_data`,
  `inferred_data`, `mixed`, `conflicting`, `unknown`.
- `unresolved_ranges`, `decode_failures`, `evidence`, `address_mapping`,
  `decoder`, `processor_state`, `options`, `counts`, `truncated`, `partial`,
  `limitations`.

`start`/`end` are **inclusive** by default; `end_exclusive=True` adopts a
Python-style half-open input. With a cartridge mapping, the inputs are ROM file
offsets and output addresses are logical CPU addresses; without one, offsets are
used verbatim and the limitation is reported. `entry_points` and symbols are
`user_supplied`; trace instruction addresses are `observed_runtime`; CDL flags
are `cdl_metadata` and only ever support an inference.

`disassemble_function(rom_bytes, *, entry=None, function=None, end=None, ...)` accepts a contract `Function` record with inclusive `ranges`, or an explicit `entry` plus `end`, and always seeds the real entry. `disassemble_aram(aram_bytes, *, start, end, ...)` uses `cpu="spc"` with identity ARAM addressing and is always marked partial because no S-RAM banking is applied.

### `discover_functions(instructions, *, cdl=None, trace=None, entry_points=None, cpu="snes", symbols=None, cart=None) -> dict`

Returns a `FunctionDiscovery` payload containing contract `Function` records in
both `functions` and `candidates`, attributed `entries`, `unresolved_targets`,
`shared_blocks`, counts and limitations. Extras beyond the fixed signature
(`symbols`, `cart`) are optional and preserve the required call shape.

Calls, interrupts and tail calls produce callee candidates; branch and jump
targets produce reachability edges; convergent blocks remain shared and are
reported with overlapping ranges. A tail call is treated as a callee only when
its target has runtime, CDL or caller-supplied entry evidence; a purely static
jump target stays inside the caller's non-contiguous range. Only entries with
observed or user/CDL evidence get `observed_entry`/`metadata_entry` flags;
static-only entries are flagged `heuristic_boundary`. No boundary is labelled
confirmed.

### `function_summary(function, instructions, xrefs=None, *, cart=None, hardware_regions=None) -> dict`

Returns a `FunctionSummary` payload with register reads/writes and their source,
static stack delta plus push/pop byte counts, memory dependencies, hardware
interactions, execution frequency and instruction/byte coverage with explicit
denominators. `xrefs` accepts contract `CrossReference` records from A7; when
`hardware_regions` is absent, known SNES/SPC register ranges are used as
`heuristic` evidence and disclosed.

### `coverage_report(...) -> dict`

Accepts a `Disassembly` payload or explicit instructions, regions, unresolved
ranges and an inclusive `start`/`end`, plus `cart`, `cdl`, `trace`, `cpu` and
`input_hash`. Returns a `CoverageReport` with separate observed/inferred
instruction counts, per-classification byte counts, unresolved bytes, evidence
kind counts, ratios, `ratio_denominators` and limitations. Unknown instruction
evidence is counted separately and never promoted to observed. CDL flags are
never counted as executed instructions.

### `analysis_snapshot_inputs(...) -> dict`

Returns a sorted, JSON-serialisable `AnalysisInputs` payload suitable for
`contracts.snapshot(inputs=...)`. ROM content is represented by SHA-256 and
size, never embedded. CDL entries and symbols are normalised and sorted; trace
sequence order is retained because it is semantically meaningful.

## 2. Evidence decisions

| Rank | Kinds | Classification effect |
| --- | --- | --- |
| 4 | `observed_runtime` | `observed_code` / `observed_data` |
| 3 | `user_supplied` | inference, above metadata |
| 2 | `emulator_metadata`, `cdl_metadata` | inference only; CDL never observed |
| 1 | `static_deduction` | inference from vectors, control flow, mapping |
| 0 | `heuristic` | bounded linear sweep candidates |

For a byte with both code and data evidence, the higher rank wins. Equal-rank
evidence from one source and kind becomes `mixed`; equal-rank evidence from
different sources or kinds becomes `conflicting`. Both are marked
`needs_review` and included in `unresolved_ranges`. Declared CDL ranges are
expanded byte-by-byte, and CDL `code` flags seed decoding but remain
`cdl_metadata`.

When SNES M/X state is missing, all valid 8/16-bit combinations are decoded and
kept under `interpretations`; ambiguity is never resolved by preference for a
shorter or longer instruction, and no variant is promoted to observed. When
emulation mode is set, M/X are forced to 8-bit and no artificial ambiguity is
created.

## 3. Decoder and mapping integration

Decoders are imported lazily from `mesen_re.arch.snes` / `.decoder` and
`mesen_re.arch.spc` / `.decoder`. `SnesDecoder` and `SpcDecoder` are
instantiated with no arguments and called through `DecodeContext`. A missing
decoder is a disclosed partial result: evidence and regions are returned, but no
instructions are invented. There is deliberately no fallback opcode table.

Cartridge mapping accepts explicit `regions`/`mappings`, `prg_rom`, or top-level
offset/address/size, plus derived LoROM and HiROM bank segments. Other layouts
and absent mapping are reported as identity with a limitation. Cart
`vectors`/`interrupt_vectors` are consumed as `static_deduction` seeds.

## 4. Tests

`tests/unit/test_disassembly.py` uses a deterministic fake 65C816 decoder and
hand-built byte fixtures; no ROM, emulator or network access is used. Tests
cover:

- recursive descent through calls, returns and CDL-seeded code;
- observed trace bytes staying observed while CDL bytes stay inferred;
- M/X ambiguity with multiple preserved interpretations;
- conflicting CDL code/data, same-source mixed flags and metadata-not-observed;
- bounded heuristic sweep, instruction budget and missing-decoder behaviour;
- cart mapping and cart vector seeding;
- calls, branches, tail calls, interrupts, non-contiguous and shared blocks;
- `function_summary` register, stack, memory, hardware, frequency and coverage;
- contract cross-reference input;
- coverage denominators, unknown evidence and CDL non-promotion;
- deterministic snapshot inputs and ROM hash-only encoding;
- unsupported CPU and out-of-range input fail-closed paths.

A separate ad-hoc check confirmed that the real `mesen_re.arch.snes.SnesDecoder`
is imported and produces contract instructions through this pipeline.

## 5. Validation

Executed in the shared tree:

- `PYTHONPATH=src:. .venv/bin/python -m unittest tests.unit.test_disassembly -v` — **17 tests OK**.
- `.venv/bin/ruff check src/mesen_re/analysis tests/unit/test_disassembly.py` — **clean**.
- `.venv/bin/ruff check --select E4,E7,E9,F src/mesen_re/analysis tests/unit/test_disassembly.py` — **clean**.

Project-wide `make lint` and whole-directory unittest discovery were also run.
At the time of the run they reported findings/failures in files owned by other
agents (for example `src/mesen_re/ir/lift.py`, `src/mesen_re/ir/semantics.py`,
`src/mesen_re/trace/manager.py`, `tests/unit/test_persistence.py` and
`tests/unit/test_graphs_xrefs.py`). None of those findings are in A6-owned
files; they are left to their owners.

## 6. Limitations and handoffs

- **A0/A10:** wrap payloads with `contracts.tool_result` and propagate
  `payload["partial"]`; no contract changes were needed. Snapshot hashing should
  use `analysis_snapshot_inputs` rather than raw ROM bytes.
- **A3:** richer `effects`, `memory_access` and `targets` in decoder output
  directly improve `function_summary`; unresolved targets are preserved as
  structured records. The real SNES decoder import path was verified.
- **A7:** no graph/xref module is imported by A6. Pass contract
  `CrossReference` records to `function_summary`; the discovery payload's
  `shared_blocks` and overlapping ranges can seed CFG construction.
- Function boundaries, hardware regions, stack balance and execution frequency
  are explicit candidates or evidence-derived counts, not ground truth.
  Coverage percentages are only over the supplied range or intervals; they are
  never ROM-wide coverage.
- SPC/ARAM addressing is identity-mapped; no SPC bank or hardware register
  aliasing is inferred. Unsupported cartridge layouts are not guessed.
