# A2 Report — Deterministic WDC 65C816 (SNES CPU) Decoder

**Agent:** A2 (SNES/65C816 decoder and static semantics)
**Repository:** `/home/budgeg/build/mesen-mcp`
**Date:** 2026-11-28
**Owned implementation:** `src/mesen_re/arch/snes/**`
**Owned tests:** `tests/unit/test_snes_decoder.py`
**Report:** this file
**Shared package marker:** `tests/unit/__init__.py` (one-line docstring; required by other agents' `python -m unittest tests.unit....` commands)

## 1. Summary

Implemented a deterministic, stateless decoder for all 256 WDC 65C816 opcodes.
The decoder consumes only bytes supplied in a `DecodeContext`; it never reads a
ROM, emulator state, or hidden caches. Variable-length instructions require
explicit processor state (`e` plus `m`/`x` or `p`); missing or inconsistent state
raises `DecodeFailure` with `code="ambiguous_processor_state"`.

The package also provides semantic effects, canonical disassembly, native and
emulation interrupt-vector helpers, and a bounded linear `decode_stream`.
No file outside the A2 scope was edited. No commit or push was performed.

## 2. Findings

- Bruce Clark's opcode table supplies all 256 opcode/mnemonic/mode/length/flag
  rows. The rows were transcribed verbatim into `_ROW_TEXT` in `opcodes.py` and
  checked programmatically: 256 unique opcodes, 256 unique `semantic_id`s.
- Length columns `3-m` and `3-x` resolve to 3 bytes when the relevant flag is 0
  and 2 bytes when it is 1; emulation mode is always 8-bit. Fixed-length rows
  are used unchanged. BRK is length 1 in the authoritative table despite its
  signature byte; COP and WDM are 2-byte immediate instructions.
- `e`, `m`, and `x` must be internally consistent. Emulation forces `m=x=1`.
  P bit 5 is `m` and P bit 4 is `x` only in native mode.
- Branches wrap at the **16-bit program-counter offset** inside the current PB.
  A relative target must be masked to 16 bits before PB is reapplied.
- Direct-page addressing is confined to bank 0. In emulation mode, only "old"
  instructions wrap a page when DL is `$00`; new addressing modes such as
  `stack,S` do not.
- `absolute,X` crossing past `$FFFF` stays in the selected bank after offset
  truncation; `long,X` wraps in the 24-bit space.
- `(absolute,X)` pointer addresses use PB plus the 16-bit `operand+X` offset.
  Long indirect pointers occupy three bank-0 bytes; other indirect pointers
  occupy two.
- Vector addresses are 16-bit bank-0 pointers. Native mode has no RESET vector;
  emulation BRK and IRQ share `$00FFFE`.
- Self-review found and fixed: bit-vs-byte stack width confusion, an `or 1`
  default bug that turned `m=0`/`x=0` into 1, missing `m/x` forcing after XCE
  entered emulation, a double-applied bank nibble in relative targets,
  non-padded custom address fields, and incorrect A writes for TRB/TSB.

## 3. Decisions

- `OPCODES` is deterministic pure data plus derivation; no emulator or ROM
  lookup participates in table construction.
- State keys are `e`, `m`, `x`, `p`, `pb`, `db`, `direct` (alias `dp`), `sp`,
  `index_x`, `index_y`, `c`, and `d`. Any value needed to resolve a width or an
  effective address is either explicit or reported unresolved; nothing is
  guessed.
- Pointer bytes, stack-derived PLP/RTI state, interrupt handler addresses, and
  return addresses are opaque by design. `state_after` uses `None` where the
  next state is genuinely unknown.
- Decoder-produced address fields use a local `_addr()` helper calling
  `contracts.hex_addr(value, width=6)`, giving canonical strings such as
  `0x001234`. Top-level `Instruction.address` remains the shared contract's
  own encoding and was not changed.
- `decode_stream` is a bounded linear sweep, not a control-flow walker. It
  evolves state after each instruction and stops with explicit metadata for
  `count_reached`, `truncated_operand`, `ambiguous_state_after`,
  `ambiguous_state`, or `address_space_end`.
- Register widths in `semantic_effects` come from `m`/`x` state, not from an
  instruction's operand width; this is required for register-only instructions
  such as PHA/PLA and for transfers.

## 4. Modified files

| File | Purpose |
| --- | --- |
| `src/mesen_re/arch/snes/__init__.py` | Public package exports. |
| `src/mesen_re/arch/snes/opcodes.py` | 256 opcode rows, derived metadata, `OPCODES`, `opcode_table()`. |
| `src/mesen_re/arch/snes/decoder.py` | `SnesDecoder`, `decode_stream`, state normalisation, addressing, targets, stream metadata. |
| `src/mesen_re/arch/snes/semantics.py` | `semantic_effects` for all 256 opcodes. |
| `src/mesen_re/arch/snes/vectors.py` | Native/emulation vector tables and helpers. |
| `src/mesen_re/arch/snes/disassembly.py` | `format_instruction` and `format_operand`. |
| `tests/unit/test_snes_decoder.py` | 22 exhaustive and focused unit tests. |
| `tests/unit/__init__.py` | One-line shared test-package marker. |
| `docs/agents/A2-report.md` | This report. |

## 5. Interfaces

```python
from mesen_re.arch.snes import (
    OPCODES,
    SnesDecoder,
    decode_stream,
    format_instruction,
    interrupt_vector,
    opcode_table,
    semantic_effects,
    vector_table,
)
```

- `SnesDecoder.cpu == "snes"`.
  - `decode(context: DecodeContext) -> dict` decodes exactly one instruction.
  - `decode_bytes(data, address, state)` is inherited from `CpuDecoder`.
  - `decode_stream(data, address, state, count)` is also available at module
    level with the same signature.
  - `opcode_table()` returns a detached copy of `OPCODES`.
- `OPCODES[n]` contains opcode, mnemonic, address mode, source mode, native and
  emulation lengths, width dependency, flag effects, register effects, control
  flow, and a stable `semantic_id`.
- `semantic_effects(instruction)` returns reads, writes, flag categories,
  stack traffic, control flow, arithmetic metadata, opaque reasons, memory
  access, and `state_after`.
- `interrupt_vector(name, e)` and `vector_table(e=None, memory=None)` return
  evidence-tagged vector records. `memory` may be 32 bytes covering
  `$FFE0..$FFFF` or a sparse address-to-byte mapping.
- `format_instruction(record)` returns one canonical line and appends explicit
  `; ...` annotations for unresolved pointers, targets, or ambiguity.
  `format_operand(operand)` is available from `disassembly.py`.

## 6. Dependencies

- Read-only repository contracts: `mesen_re.contracts` (`instruction`,
  `evidence`, `hex_addr`, `SCHEMA_VERSION`, `CONTROL_FLOW_KINDS`,
  `EVIDENCE_KINDS`) and `mesen_re.arch.base` (`CpuDecoder`, `DecodeContext`,
  `DecodeFailure`).
- Read-only errors: `mesen_re.errors.AnalysisError`.
- Python standard library only: `collections.abc`, `copy`, `typing`.
- No Mesen process, emulator capability, ROM, save state, or network access.

## 7. Test results

Command required by the task:

```text
PYTHONPATH=src:. python -m unittest discover -s tests/unit -p 'test_snes_decoder.py' -v
Ran 22 tests in 0.070s

OK
```

Lint command required by the task:

```text
ruff check --select E4,E7,E9,F src/mesen_re/arch/snes tests/unit/test_snes_decoder.py
All checks passed!
```

Additional observation, not part of the required gate: a full
`PYTHONPATH=src:. python -m unittest discover -s tests/unit -v` run executed 191
tests and reported 19 failures plus 1 error in `tests/unit/test_mapping.py`,
which is outside A2 scope and was not modified. A2's 22 tests remain green.

## 8. Known limitations

- Static decoding cannot resolve indirect pointer values, stack bytes, vector
  handler bytes, or return addresses from instruction bytes alone. These are
  reported as `unresolved`/`opaque`, not inferred.
- `decode_stream` does not follow branches or interrupts and does not skip
  signature bytes specially; it is a contiguous linear sweep.
- `semantic_effects` describes architectural reads, writes, flags, stack
  traffic, and arithmetic categories. It does not execute the instruction,
  compute result values, or model cycle timing.
- `PLP`, `RTI`, and an XCE with unknown carry intentionally leave dependent
  state as `None`; a stream stops before decoding further width-dependent bytes.
- Decimal mode is metadata only when `d` is supplied; with unknown `d`, ADC/SBC
  include `decimal_mode_flag_unknown`.
- WAI/STP hardware effects and ABORT pin availability are explicitly opaque;
  no console-specific wiring is asserted.
- MVN/MVP register-driven transfer length and repeated loop behavior are opaque.
- No real-emulator or ROM-backed validation was performed. The implementation
  is source-table driven and unit-tested only.

## 9. Handoff requirements

- Callers must supply `e` plus `m`/`x` or `p` before decoding width-dependent
  instructions. Supply `pb`, `db`, `direct`, `sp`, `index_x`, and `index_y` when
  effective addresses need to be resolved; missing registers are reported as
  unresolved.
- Supply `c` for deterministic XCE state transitions and `d` for decimal-mode
  metadata.
- Do not replace `None` in `state_after`, empty `targets.unresolved`, or
  `opaque` entries with guessed values. Preserve annotations and evidence
  records in MCP/tool output.
- Integrators may use `mesen_re.arch.snes` as the single import surface. Do not
  import private helpers from `decoder.py` except through its public classes and
  functions.
- Any future emulator-backed validation should compare frame, CPU state, and
  captured bytes rather than host timing; this A2 module itself has no session
  dependency.

## 10. Authoritative URLs

- Bruce Clark, "65C816 Opcodes" —
  `http://www.6502.org/tutorials/65c816opcodes.html`
  (fetched 2026-11-28). Used for all 256 opcode rows, addressing formulas,
  boundary-wrap rules, flag columns, and section 6.3.1 vector addresses.
- WDC, "W65C816S Datasheet" —
  `https://www.westerndesigncenter.com/wdc/documentation/w65c816s.pdf`
  (listed as a secondary reference; PDF content was not fetched or parsed in
  this session, so no row was sourced from it).

## 11. Explicit uncertainty

- No independent hardware/emulator cross-check was performed; the authoritative
  HTML table is the single verified source for opcode rows and vectors.
- Cycle counts, bus timing, SNES-specific core variants, and real interrupt
  pin behavior were not modeled or verified.
- The full-repository unit discovery has unrelated failures in
  `tests/unit/test_mapping.py`; A2 did not diagnose or modify them.
- `tests/unit/__init__.py` was created as a package marker. It is required by
  other agents' documented `tests.unit...` invocation form; if another agent
  owns that file in the final integration, preserve its package semantics.
- All changes are uncommitted. No push was made.
