# A3 report — SPC700 decoder and audio-memory interpretation

## Scope

Implemented a deterministic, read-only SPC700 decoding layer for the Mesen MCP
reverse-engineering package.  No ROMs, emulator binaries, saves, or extracted
game assets were added, and nothing was committed or pushed.  The shared
read-only files (`src/server.py`, `src/bridge.lua`,
`src/mesen_re/contracts.py`, `src/mesen_re/errors.py`,
`src/mesen_re/arch/base.py`, `docs/CONTRACTS.md`) were not modified.

## Files created

| Path | Purpose |
| --- | --- |
| `src/mesen_re/arch/spc/__init__.py` | Public re-exports for the SPC700 package. |
| `src/mesen_re/arch/spc/opcodes.py` | Exhaustive 256-entry opcode table, effects, addressing modes and stable semantic IDs. |
| `src/mesen_re/arch/spc/decoder.py` | `SpcDecoder`, ARAM wrapping, IPL overlay handling, memory hints and state transitions. |
| `src/mesen_re/arch/spc/semantics.py` | `semantic_effects(instruction)` with uniform reads/writes/flags/stack/control/opaque hardware effects. |
| `src/mesen_re/arch/spc/spc_file.py` | Strict SPC v0.30 parser, immutable `SpcSnapshot`, `decode_aram()`. |
| `src/mesen_re/arch/spc/classify.py` | Evidence-based `classify_region()` and `classify_spc()`. |
| `tests/unit/test_spc_decoder.py` | 24 focused unit tests for all of the above. |
| `docs/agents/A3-report.md` | This report. |

## Public API

```python
from mesen_re.arch.spc import (
    SpcDecoder,
    opcode_table,
    semantic_effects,
    parse_spc_file,
    SpcSnapshot,
    decode_aram,
    classify_region,
    classify_spc,
)
```

- `SpcDecoder.decode(context: DecodeContext) -> dict` returns the shared
  `Instruction` contract (`cpu="spc"`).  `opcode_table()` returns 256 plain
  dictionaries.
- `semantic_effects(instruction: dict) -> dict` returns the
  `SpcSemanticEffects` record.  Every opcode yields the same keys; hardware and
  opaque lists are present even when empty.
- `parse_spc_file(data)` returns a frozen `SpcSnapshot` with `sha256`,
  registers, 64 KiB ARAM, 128 DSP registers, optional IPL image and extension
  bytes.  `decode_aram(snapshot_or_bytes, start, count, state=None)` decodes
  instructions with wrapping at `0xFFFF`.
- `classify_region(data, address=..., evidence_records=..., decoded_instructions=..., declared_purpose=...)`
  returns a bounded-confidence classification.  `classify_spc(...)` walks ARAM
  windows and can optionally decode them first.

## Authoritative references

- Super Famicom Development Wiki, SPC700 reference and opcode chart —
  <https://wiki.superfamicom.org/spc700-reference>
- Mesen2, `Core/SNES/Debugger/SpcDisUtils.cpp` (mnemonics, sizes, branch and
  call classification, disassembly operand roles) —
  <https://github.com/SourMesen/Mesen2/blob/master/Core/SNES/Debugger/SpcDisUtils.cpp>
- Mesen2, `Core/SNES/Spc.Instructions.cpp` (addressing and instruction
  implementation details) —
  <https://github.com/SourMesen/Mesen2/blob/master/Core/SNES/Spc.Instructions.cpp>
- Mesen2, `Core/SNES/Spc.h` (IPL ROM contents and emulator state) —
  <https://github.com/SourMesen/Mesen2/blob/master/Core/SNES/Spc.h>
- Game Music Emu, `gme/Snes_Spc.h` and `gme/Spc_Emu.h` (SPC file layout,
  register map, minimum/full file sizes) —
  <https://github.com/libgme/game-music-emu/blob/master/gme/Snes_Spc.h> and
  <https://github.com/libgme/game-music-emu/blob/master/gme/Spc_Emu.h>
- OC ReMix, SPC Format Specification —
  <https://ocremix.org/info/SPC_Format_Specification>
- Super Famicom Development Wiki, SPC/RSN file format —
  <https://wiki.superfamicom.org/spc-and-rsn-file-format>

## Key decisions

- **Opcode matrix:** all 256 opcodes are generated from a validated table.  Each
  entry has a unique stable `semantic_id` so later IR work is independent of
  mnemonic aliases.  Native mnemonics are canonical; `STOP`, `WAI`, `NOR1`,
  `NAND1`, `LDC` and `STC` are retained as aliases.
- **Absolute-bit operands:** bit number is `operand_high >> 5`, and the
  effective address is the 16-bit operand masked to `0x1FFF`, matching Mesen's
  `Addr_AbsBit`.  Direct-page bit numbers are encoded in the opcode.
- **Direct page:** PSW bit `P` (or an explicit `dp` override) selects page
  `0x0000` or `0x0100`.  Indexed direct-page accesses wrap inside that 256-byte
  page, matching Mesen's `GetDirectAddress`.  `$F0` with `P=1` therefore resolves
  to `0x01F0` and is *not* a hardware register.
- **Hardware identification:** `memory_access[].memory_hint` labels
  `$F0..$FF`, including DSP address/data (`$F2/$F3`), CPU/APU ports (`$F4..$F7`),
  timers and the IPL window.  DSP/timer/control side effects are reported as
  opaque because their consequences are outside the instruction stream.
- **IPL:** any fetch in `$FFC0..$FFFF` requires explicit `ipl_overlay` and
  `ipl_offset`; `ipl_overlay` may be `True` (caller data already mapped) or a
  64-byte image.  The offset anchors `context.address` (or the first IPL fetch)
  and later IPL bytes are derived from it.  Missing/misaligned overlay data is
  a `DecodeFailure`, never a silent default.
- **Failure handling:** truncated input uses `invalid_instruction_boundary`;
  missing P/X/Y state or invalid IPL context uses
  `ambiguous_processor_state`.  Indirect pointers and stack-loaded PCs stay
  unresolved instead of being guessed.
- **SPC files:** strict signature, separator, tag and version checks.  Minimal
  (`0x10180`), full (`0x10200`) and extended files are accepted; bytes after
  `0x10200` are kept as opaque extension data.  Port bytes are read from the
  ARAM image (`$F4..$F7`) and documented as image values, not live ports.
- **Classification:** executable/sequence/sample-directory/BRR/hardware/unknown
  results always carry evidence records.  Static-only confidence is capped at
  `0.8`, heuristic-only at `0.4`, and `certain` requires runtime, emulator, CDL
  or user-supplied evidence.

## Verification

Commands run in the repository root:

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:. .venv/bin/python \
  -m unittest discover -s tests/unit -p 'test_spc_decoder.py' -v
# Ran 24 tests ... OK

.venv/bin/ruff check --select E4,E7,E9,F src/mesen_re/arch/spc tests/unit/test_spc_decoder.py
# All checks passed!

.venv/bin/ruff format src/mesen_re/arch/spc tests/unit/test_spc_decoder.py
# 6 files reformatted, 1 file left unchanged
```

Coverage includes all 256 opcodes, unique semantic IDs, uniform semantics for
all 256, direct-page bit semantics (`P=0` vs `P=1`), absolute-bit extraction,
direct-page wrap, indirect pointer wrap, IPL overlay/missing overlay/offset
mismatch, `0xFFFF -> 0x0000` wrap, strict SPC parse/reject cases, extended and
minimal files, `decode_aram`, opaque hardware effects, halt effects, stack and
branch transitions, and classification uncertainty.

`make unit-test` discovers and passes all A3 tests.  The full repository suite
still reports 18 failures and 1 error in pre-existing `tests/unit/test_mapping.py`
tests (for example `make_rom()` signature and physical address formatting).
Those files are outside A3 ownership and were not changed.

## Limitations and handoffs

- `state_after` gives concrete values for stack pointer, implied register
  increments, transfers, `MOV (X)+`, and flag-bit writes.  ALU results that need
  operand bytes not present in the decode window are explicitly `None`.
- Conditional branches whose condition depends on memory or registers retain
  both fallthrough and target options.  Flag branches are resolved only when
  flags are supplied.
- Indirect pointers are decoded as pointer-address evidence; the final pointer
  value is resolved only when those ARAM bytes are present in the supplied
  context.  This decoder does not build a CFG or lift to IR.
- An instruction that starts outside the IPL window and spans more than one IPL
  byte is intentionally conservative; supply a context anchored at the IPL
  boundary for exact overlay decoding.
- The SPC classifier is advisory.  Sequence and BRR detection are heuristics,
  not proof of a driver's private data format.  Callers with runtime traces,
  CDL metadata or user annotations should pass them as evidence records.
- A0 handoff: no `tests/unit/__init__.py` was created because it is outside A3
  ownership.  The current `make unit-test` target discovers the file correctly;
  no change is required for this package.
