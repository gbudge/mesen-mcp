# Shared reverse-engineering contracts (v1.0.0)

Status: **Phase 1 draft, owned by A0**. All implementation agents must import
these contracts from `src/mesen_re/contracts.py` rather than inventing parallel
encodings. Contract changes require A0 approval and a version bump.

## Encodings

* Addresses in outputs are canonical uppercase hex strings (`0x008000`). Inputs
  accept integers or decimal/`0x` strings; booleans are rejected.
* Binary data is represented twice in instruction and trace records:
  `bytes_b64` (standard base64 string) and `bytes_hex` (lowercase hex).
* State boundaries are explicit: `pre_execution` and `post_execution` are never
  mixed. Generic samples use `boundary: "unknown"`.
* Deterministic JSON uses sorted keys, compact separators, and ASCII escaping.

## Evidence model

Every fact is attributed with a kind:

| Kind | Meaning |
| --- | --- |
| `observed_runtime` | Directly observed in a real emulator run. |
| `emulator_metadata` | Reported by Mesen (CPU state, mapping, CDL table existence). |
| `cdl_metadata` | Mesen CDL flag metadata; not proof of instruction execution. |
| `static_deduction` | Derived deterministically from bytes, vectors or mapping. |
| `heuristic` | Candidate requiring confirmation; never promoted silently. |
| `user_supplied` | Annotation supplied by a client. |
| `unknown` | Explicitly unresolved. |

`confidence` is in `[0, 1]` and defaults by kind. Heuristic results are always
reported as partial or candidates. Evidence records include `source`, optional
`session`, `snapshot_id`, `frame`, `sequence`, and `backend_version`.

## Model factories

`contracts.py` provides factories for `Address`, `CpuState`, `Instruction`,
`TraceEvent`, `Function`, `BasicBlock`, `GraphEdge`, `CrossReference`, `Symbol`,
`MemoryRegion`, `IRNode`, `IntermediateRepresentation`, `AnalysisSnapshot`,
`ArtifactReference`, `StructuredError`, `Page`, and `ToolResult`. Each record
includes `schema` and `schema_version`.

`ToolResult` wraps every new tool's `data` with `status` (`ok` or `partial`),
provenance, limitations and warnings. Partial results must never be represented
as complete.

## Error codes

`invalid_arguments`, `unsupported_cpu`, `unsupported_cartridge_mapping`,
`unsupported_emulator_capability`, `ambiguous_processor_state`,
`unmapped_address`, `unresolved_target`, `invalid_instruction_boundary`,
`stale_snapshot`, `missing_session`, `missing_analysis_project`,
`resource_limit_exceeded`, `trace_overflow`, `timeout`, `cancellation`,
`revision_conflict`, `backend_failure`, `incomplete_analysis`, `internal_error`.

Raise `mesen_re.errors.AnalysisError(code, message, ...)` from backends; the MCP
layer converts it to `StructuredError` plus the existing JSON-RPC error path.

## Ownership

* A0 owns this file and `src/mesen_re/contracts.py`.
* Implementation agents import but do not edit them.
* A10 owns tool JSON schemas, but must reference these model names and codes.
