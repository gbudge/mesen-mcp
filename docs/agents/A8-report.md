# A8 report — deterministic neutral IR and function decompilation

Status: implemented and unit-tested. Owner: A8. No commit or push was made.

## Files owned

- `src/mesen_re/ir/__init__.py` — public API exports.
- `src/mesen_re/ir/model.py` — normalized operand forms, op vocabulary, provenance
  and purity helpers.
- `src/mesen_re/ir/semantics.py` — lazy SNES/SPC `semantic_effects` adapter and
  effect normalization/merge.
- `src/mesen_re/ir/lift.py` — `generate_ir`.
- `src/mesen_re/ir/optimize.py` — `optimize_ir`.
- `src/mesen_re/ir/decompile.py` — `decompile_function` and
  `export_decompilation`.
- `tests/unit/test_ir_decompiler.py` — 15 deterministic unit tests.
- `docs/agents/A8-report.md` — this report.

Shared files (`src/server.py`, `src/bridge.lua`, `src/mesen_re/contracts.py`,
`src/mesen_re/errors.py`, `src/mesen_re/arch/base.py`, `docs/CONTRACTS.md`)
were imported only and were not edited.

## Public APIs

```python
from mesen_re.ir import (
    generate_ir,
    optimize_ir,
    decompile_function,
    export_decompilation,
)
```

### `generate_ir(instructions, *, cpu, function_id=None, entry=None, cfg=None) -> dict`

Returns a `contracts.ir_function` record (`schema:
"IntermediateRepresentation"`) with deterministic node ids `n0000`, `n0001`,
… and an `unresolved` id list. Every node is a `contracts.ir_node` with
provenance back to decoded instruction address, sequence and instruction index.

IR operands are normalized dictionaries:

- `{"kind": "ref", "id": "n0004"}` — another node's value.
- `{"kind": "const", "value": 5, "width": 8, "signed": false}` — literal.
- `{"kind": "reg", "name": "A", "width": 8}` — architectural register.
- `{"kind": "flag", "name": "C"}` — architectural flag.
- `{"kind": "addr", "value": "0x002000", "space": "io", "mode": "abs"}` —
  address-space-typed location.
- `{"kind": "cond", "op": "eq", "left": ..., "right": ...}` — branch condition.
- `{"kind": "expr", "text": "(d,x)"}` — unresolved expression, preserved verbatim.

The vocabulary covers explicit widths and signedness, unsigned/signed
arithmetic, BCD adjustment, flag derivation, bitwise and shift/rotate ops,
stack push/pop, branches, jumps, calls/returns, interrupts, memory reads/writes,
hardware side effects, address spaces and opaque/unresolved operations.
Hardware accesses carry `metadata.hardware = true` and `opaque = true`; BCD
correction and derived flag rules are marked inferred rather than expanded into
unverified formulas.

### `optimize_ir(ir) -> dict`

Returns a new IR with `transformations` and deterministic replacement ids
(`c0000`, …). It performs only:

- constant folding of pure operations with explicit widths and known literal
  inputs;
- dead-operation elimination of unused pure nodes.

Signed add/sub, BCD adjustment, comparisons that feed flags, hardware reads and
writes, opaque/unknown nodes, calls, branches, stack operations and all state
writes are never folded or deleted. Each transformation records its `kind`,
source `node`, replacement, width and provenance. Input IR is not mutated.

### `decompile_function(ir, *, language='c', symbols=None) -> dict`

Returns a `Decompilation` record with `code`, structured `statements`,
`structured` metadata (`loops`, `conditionals`, `unstructured_edges`),
`symbols_applied`, `inferred_names`, `labels`, `unresolved`, `opaque`,
`limitations` and the source `ir`.

- `language="c"` emits C-like pseudocode with `/* ... */` comments.
- `language="typescript"` emits TypeScript-oriented pseudocode with `//`
  comments and `const` temporaries.
- `language="ir"` replaces `code` with canonical IR JSON.

Backward branches become `do { } while` / `while (true)` loops when properly
nested; a conservative forward-branch pattern becomes `if/else`. Everything
else keeps explicit labels and `goto`, recorded in `unstructured_edges`.
Architectural names come from the IR; IR temporaries, flag formulas and
pseudocode helpers are listed in `inferred_names`. User symbols are substituted
only when an address or value matches and are listed in `symbols_applied` with
`kind: "user_supplied"`. `limitations` explicitly states that pseudocode is an
IR rendering and that semantic equivalence to source is **not** claimed.

### `export_decompilation(result, fmt) -> str`

Deterministic exporters use `contracts.json_dumps` (sorted keys, compact
separators, ASCII) where JSON is involved:

- `json` — entire decompilation record.
- `ir` — canonical IR only.
- `c` — C-like code.
- `typescript` — TypeScript-oriented code, re-rendered from the stored IR and
  symbols when necessary.

Invalid formats, languages, IR records or symbol types raise structured
`AnalysisError("invalid_arguments", ...)` errors.

## Semantic-provider decisions

SNES and SPC providers are imported lazily from
`mesen_re.arch.<cpu>.semantics`. Their modules may be absent or owned by other
agents; importing this package never requires them.

- `translate_semantic_effects(cpu, instruction, strict=True)` raises
  `SemanticEffectsUnavailable`, an `AnalysisError` with code
  `unsupported_emulator_capability`, when a required provider is missing or
  unusable. It never fabricates CPU semantics.
- `strict=False` returns `None`, allowing `generate_ir` to proceed with decoded
  effects and mnemonic defaults. Node metadata records the truthful
  `semantic_source`: `decoded.effects`, `mnemonic_defaults`, or
  `decoded.effects+semantic_effects`.
- The normalizer accepts both generic instruction `effects` and the nested
  provider schema (`arithmetic`, `flags`, `stack`, `control`,
  `memory_access`, `state_after`, etc.). Unknown provider fields are retained
  under `unknown_keys`/`extra` and force an opaque node instead of being
  silently dropped.
- Provider effects are merged over decoded effects only when present; list
  fields are unioned and provider values otherwise win.

## Validation

- `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:. python3 -m unittest
  tests.unit.test_ir_decompiler -v`: **15 tests, OK**.
- Full discovery `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:. python3 -m
  unittest discover -s tests -p 'test_*.py' -v`: **218 tests run; all 15 A8
  tests OK**. The suite reported 18 failures and 1 error, all confined to
  `unit.test_mapping` (another agent's in-progress address-mapping work); no
  A8-owned file or test failed.
- `ruff check --select E4,E7,E9,F src/mesen_re/ir
  tests/unit/test_ir_decompiler.py`: **All checks passed!**
- A wider Ruff invocation over all of `tests/unit` additionally reports
  pre-existing unused imports in `test_instruction_trace.py` and
  `test_spc_decoder.py`; those files are not A8-owned and were left untouched.

Test fixtures are hand-built decoded instruction records. They cover 8-bit and
16-bit arithmetic, carry input, BCD decimal mode, derived flags and provenance,
branches, calls, stack push/pop and return links, hardware reads/writes and
side effects, unresolved mnemonics, opaque effects, ambiguous instructions,
loop/if-else structuring, unstructured `goto` fallback, symbols, all export
formats, strict missing-provider errors, fake provider normalization, and
optimizer safety/determinism. No ROM, emulator process, network resource or
wall-clock timing is used.

## Limitations

- This is architecture-neutral lifting, not source recovery. Output syntax
  alone is never treated as proof of semantic equivalence.
- Flag formulas, BCD correction, hardware access and pseudocode helper calls
  remain explicit and opaque/inferred; they are not expanded into unverified
  source-level expressions.
- No parameter list, return type or higher-level variable types are inferred.
- Only conservative forward `if/else` and properly nested backward loops are
  structured; other control flow is emitted as labels and `goto`.
- `cfg` is accepted for API compatibility and stored in the IR; CFG-based
  restructuring is not performed here.
- Numeric-range hardware inference (notably SPC `0xF0`–`0xFF`) is heuristic and
  recorded as such; explicit decoded/provider hardware metadata is preferred.
- Cross-function decompilation, type propagation and symbol recovery from raw
  bytes are outside this scope.
