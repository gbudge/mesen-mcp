# A7 report — graph and cross-reference analysis

Owner: A7. Owned files only:

- `src/mesen_re/analysis/graphs.py`
- `src/mesen_re/analysis/xrefs.py`
- `tests/unit/test_graphs_xrefs.py`
- `docs/agents/A7-report.md` (this file)
- `tests/unit/__init__.py` (added as discovery scaffolding: package marker so
  `unittest discover -s tests` recurses into `tests/unit/`)

No shared or A6-owned file was edited. No commit or push was made.

## Public APIs

### `src/mesen_re/analysis/graphs.py`

- `build_cfg(instructions: list[dict], *, functions: list[dict] | None = None,
  cpu: str = 'snes') -> dict`
  - Returns `schema: "ControlFlowGraph"` with contract `BasicBlock` records
    (`basic_blocks`), contract `GraphEdge` records (`edges`), `unresolved_edges`,
    `unresolved_nodes`, `external_targets`, `back_edges`, `loops`,
    `jump_table_candidates`, `warnings`, and `limitations`.
  - Block ids are stable `bb_<cpu>_<HEX>`; blocks use canonical hex addresses
    from `contracts`. Successors/predecessors are sorted id lists.
- `build_call_graph(functions: list[dict], instructions: list[dict], *,
  trace: list[dict] | None = None) -> dict`
  - Returns `schema: "CallGraph"` with `nodes` (contract `Function` records),
    `edges` (contract `GraphEdge` records), plus filtered `call_edges`,
    `return_edges`, `interrupt_edges`, `unresolved_edges`, `recursion`
    (direct and mutually recursive components), `shared_blocks`,
    `multiple_entries`, `warnings`, and `limitations`.
- `export_graph(graph: dict, fmt: str) -> str`
  - `fmt` is `json`, `dot`, or `mermaid` (case-insensitive). JSON uses
    `contracts.json_dumps` (sorted keys, compact separators, ASCII); DOT and
    Mermaid use sorted nodes/edges and stable sanitized identifiers.
  - Invalid formats or non-mapping graphs raise `AnalysisError`.

### `src/mesen_re/analysis/xrefs.py`

- `build_cross_references(instructions: list[dict], *, functions: list[dict] |
  None = None, memory_reads: list[dict] | None = None,
  pointers: list[dict] | None = None, cart: dict | None = None) -> dict`
  - Returns `schema: "CrossReferenceIndex"` with contract `CrossReference`
    records in `references`, `unresolved_references`, `unresolved_inputs`,
    `pointer_tables`, normalized cart `regions`, category `counts`, `warnings`,
    and `limitations`.
  - Each record adds `category` and `scope` extensions: categories cover
    `branch`, `call`, `return`, `interrupt`, `code_to_code`, `code_to_data`,
    `data_to_code`, `pointer`, `pointer_table`, `memory_read`/`memory_write`,
    `wram_variable`, `sram_variable`, `aram_variable`, `hardware_register`,
    `cpu_apu`, and `dma`; scopes are `code_to_code`, `code_to_data`,
    `data_to_code`, `data_to_data`, or `unresolved`.
- `query_cross_references(index: dict, *, address: int | str | None = None,
  direction: str = 'both', cpu: str | None = None, access: str | None = None,
  function_id: str | None = None, evidence_kind: str | None = None,
  snapshot_id: str | None = None, offset: int = 0, limit: int = 100) -> dict`
  - Filters in `forward`, `reverse`, or `both` direction, then returns
    `contracts.paginate(...)` with `direction` and `filters` metadata. Order is
    deterministic: numeric source, numeric target (`-1` when unresolved),
    access, cpu, function id, category, expression, evidence signature.
  - `snapshot_id` matches record-level ids or any evidence record's
    `snapshot_id`. `offset < 0`, `limit` outside 1..1000, invalid direction, or
    invalid address raise `AnalysisError`.

## Evidence and determinism decisions

- Inputs are sorted by `(address, original position)`; duplicate instruction
  addresses are skipped and reported in `warnings`. All emitted addresses use
  `contracts.hex_addr`/`parse_address` (booleans rejected).
- Edge kinds are exactly `static`, `dynamic`, `heuristic`, `unresolved`.
  `observed_runtime` evidence promotes an edge to `dynamic`; `heuristic` or
  `cdl_metadata` to `heuristic`; absent or unknown targets to `unresolved`.
  Edges with no supplied evidence get an explicit default evidence record
  (`static_deduction` for static edges, `unknown` for unresolved edges).
- **Indirect targets are never invented.** Unresolved expressions (for example
  `[$1234]`, `dp:$12+X`) are preserved verbatim in `unresolved_nodes` and
  `unresolved_expression`; computed branches with resolved runtime targets keep
  those targets and still record any separate unresolved expression. Known
  addresses with no block become explicit `external_<HEX>` nodes.
- Blocks end on conditional/unconditional branches, returns, interrupts,
  indirect/computed/unknown control flow, and before call return sites.
  Calls add a callee edge and a `return_site` fallthrough edge. Tail calls
  (unconditional branch into another function entry) are explicit
  `tail_call` edges in the call graph; they do not imply reciprocal returns.
- Loops are natural loops derived from dominators of resolvable edges with a
  virtual multi-entry root. Back edges stop at the loop header, so loop bodies
  do not absorb predecessors outside the loop.
- Jump tables are candidates only. Explicit metadata with `verified: true`
  yields `emulator_metadata` evidence; multiple observed targets or a bare
  indirect control flow yield `heuristic` candidates. No table entries are
  decoded from raw bytes here.
- Call graph functions without explicit `ranges` are treated as extending to
  the next function entry (or the address space end). This assigns call/return
  sites to the right function while overlapping explicit ranges still produce
  `shared_blocks` and `multiple_entries`. Trace-derived calls/returns and
  interrupt vectors become `dynamic`; returns inferred only from a call edge
  are `heuristic` and self-returns are not inferred.
- Cross-reference region precedence is explicit: APU/DMA spaces and regions
  beat hardware regions, which beat broad WRAM/SRAM ranges. Address-only
  classifications (`0x2140`-`0x217F`, `0x4300`-`0x437F`, SNES WRAM/SRAM, SPC
  registers/ARAM) carry `heuristic` evidence stating the mapping is unverified.
  Hardware/vector/DMA inputs from `cart` use `static_deduction` or
  `user_supplied` evidence. Pointer tables are inferred from a supplied table
  name or a constant source stride and never from guessed pointer values.
- Duplicate references are removed by a canonical key that includes evidence;
  output sorting is independent of input order.

## Validation

- `python3 -m unittest tests.unit.test_graphs_xrefs -v`: **20 tests, OK**.
  Fixtures cover conditional/unconditional/indirect/computed branches,
  dynamic and heuristic target evidence, unresolved expressions, loops/back
  edges, jump-table candidates, tail calls, direct/mutual recursion, shared
  blocks, multiple entries, interrupts, pointer tables, WRAM/SRAM/ARAM,
  hardware registers, CPU/APU communication, DMA, all query filters, pagination,
  all three export formats, and structured argument errors.
- `ruff check` (default rule set) on all four owned Python files:
  **All checks passed**. `ruff check --select E4,E7,E9,F` and
  `ruff check --select B` also pass.
- Focused coverage of `mesen_re.analysis.graphs` and `mesen_re.analysis.xrefs`:
  **92.27% total** (graphs 94.55%, xrefs 88.40%).
- Full `unittest discover -s tests` currently runs 155 tests; all 20 A7 tests
  pass. The remaining 4 failures are in `unit.test_snes_decoder` (another
  agent's in-progress work): `test_direct_page_wraps_in_bank_zero`,
  `test_indirect_modes_report_pointer_addresses_not_values`,
  `test_relative_branches_wrap_inside_program_bank`, and
  `test_semantic_stack_effects`. None are in A7 files.

## Limitations

- No backend/emulator access: `dynamic` edges and runtime xrefs depend on
  supplied evidence records or trace events.
- CFG dominators and function ranges are per-CPU; cross-CPU address aliases are
  not resolved. Functions listed without ranges use entry ordering as a
  heuristic membership boundary.
- No data-section decoding or pointer-table value reading: pointer targets and
  jump table entries are only as good as the supplied records.
- A memory read observation without an explicit origin uses its own address as
  the xref source; this is reported in the index `limitations`.
- DOT/Mermaid exporters emit deterministic graph syntax only; no layout or
  rendering is performed.
- Edge/candidate classifications are reported with evidence and confidence by
  `contracts`; callers must still present heuristic results as partial.

## Handoffs

- A8/A10 can wrap these APIs with `contracts.tool_result(...)`, marking results
  `partial` when `unresolved_edges`, `unresolved_references`, or heuristic
  candidates are present and echoing the index/graph `limitations`.
- Suggested tool surface: `cfg_build`, `call_graph_build`, `graph_export`,
  `xref_build`, `xref_query`. Inputs should be contract `Instruction`,
  `Function`, and `TraceEvent` records; optional `cart` should provide
  `regions`, `vectors`, and `dma`; optional `pointers`/`memory_reads` are plain
  mappings with `address`/`source`/`target` or an `unresolved_expression`.
- `query_cross_references` returns a contract `Page` plus `filters` and
  `direction`, so pagination can be surfaced directly in MCP results.
- A6's `analysis/__init__.py` intentionally does not re-export A7 APIs; import
  from `mesen_re.analysis.graphs` and `mesen_re.analysis.xrefs` directly.
