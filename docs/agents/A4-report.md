# A4 report — genuine instruction-level tracing and bridge hardening

**Agent:** A4, instruction tracing / Lua endpoint owner  
**Date:** 2026-11-28  
**Repository state:** shared working tree; no commit or push was made by this agent.  
**Scope:** owned files only — `src/bridge.lua`, `src/mesen_re/trace/**`, `tests/unit/test_instruction_trace.py`, and this report. `src/server.py`, `src/mesen_re/contracts.py`, `src/mesen_re/errors.py`, `src/mesen_re/arch/base.py`, and `docs/CONTRACTS.md` were treated as read-only.

## 0. Verdict

- **VERIFIED (runtime):** the pinned MesenCE 2.2.1 binary accepts `emu.step(1, emu.stepType.step, cpuType)` from the Lua bridge and reaches a real `codeBreak` boundary. Five consecutive real SNES steps produced pre/post CPU-state snapshots, cycle deltas, frame numbers, raw bytes read at the reported PC, and bounded read/write callback metadata.
- **VERIFIED (runtime):** the exact token handshake works end-to-end: the bridge sends `READY\t<token>` on the private loopback port using the token passed only through its child environment; Python verifies that token before accepting commands and replies `AUTH_OK`. The bridge services commands only after that acknowledgement.
- **VERIFIED (runtime/API):** instruction bytes use `snesMemory` for SNES and `spcMemory`/`spcRam` for SPC. Although the 2.2.1 enum table contains `snesDebug` and `spcDebug`, `emu.getMemorySize()` rejects those debug values at runtime, so they are translated to ordinary CPU-memory regions for byte reads and callbacks.
- **VERIFIED (mock tests plus source inspection):** write capability gates, active-trace cap, savestate count/byte caps, instruction-trace cap, bounded buffers, pagination, truncation, and cooperative cancellation are explicit.
- **UNVERIFIED:** canonical Mesen disassembly, native `TraceRow` output, callstack/CFG/IR/decompiler, and exact instruction attribution of callback accesses. These are absent from the pinned Lua API or beyond this implementation's evidence; see A1 (`docs/baseline/A1-api-report.md`).

## 1. API evidence

The following strings are embedded in the pinned `mesen/Mesen` binary's Lua documentation JSON (line numbers from `grep -a -n mesen/Mesen`):

| Evidence | Observed text / line |
|---|---|
| `emu.step` | `"description": "Breaks the emulation's execution when the step conditions are reached."` with `count`, `stepType`, `cpuType` parameters (lines 59249–59256). |
| `stepType.step` | `"Steps the specified number of instructions"` (line 59533). |
| `addMemoryCallback` | Callback receives `(address, value)`; reads fire after the read, writes before the write; an integer return value replaces the emulated value (lines 58863–58874). Tracing callbacks therefore return nothing. |
| `getCpuState` | Returns a CPU-specific table; names may change between versions (lines 58997–59003). |
| `getCpuCycleCount` | Returns elapsed CPU cycles since power on/reset for the specified CPU (lines 59006–59012). |
| `getMasterClock` | Exposed as an emulation API (line 59013 onward); used with tolerant `pcall`. |
| `callbackType` | `read`, `write`, `exec`; `exec` means the CPU starts executing an instruction (lines 59326–59333). |
| `memType` | `snesMemory`, `spcMemory`, `snesDebug`, `spcDebug`, `spcRam` exist (lines 59416–59452). |
| `stepType` | Includes `step`, `ppuFrame`, and related break conditions (lines 59529–59543). |

A1 independently verified the corresponding upstream source paths and the absence of Lua disassembler/trace-logger bindings. This implementation follows A1's preservation rules: frame stepping, raw capture, CDL semantics, and session-local state are unchanged.

Runtime correction to A1's unexecuted probe expectations: `emu.memType.snesDebug` exists, but `emu.getMemorySize(snesDebug)` returns `invalid memory type` in the pinned binary. The bridge now verifies a memory region with `getMemorySize` before use and falls back to `snesMemory`/`spcMemory`.

## 2. Files changed

| File | Change |
|---|---|
| `src/bridge.lua` | Token authentication, write gate, explicit caps, and `INSTR_TRACE_*` command family. Existing authenticated commands keep their exact payloads and responses. Added `xpcall` around command dispatch so an internal Lua error fails closed as `ERR\tbridge command failed: ...` instead of killing the bridge silently. |
| `src/mesen_re/trace/backend.py` | `TraceBackend` protocol, `LuaBridgeBackend` over a generic callable (no sockets), bridge error mapping, and conversion from raw bridge events to `contracts.trace_event` records with `mnemonic="unknown"` and `address_mode="unknown"`. |
| `src/mesen_re/trace/manager.py` | `TraceManager`: start/stop/list/status/get/export/delete/cancel, bounded recent-event window, incremental JSONL artifact, artifact byte cap, pagination, and cancellation flags. |
| `src/mesen_re/trace/__init__.py` | Package exports. |
| `tests/unit/test_instruction_trace.py` | 13 mock-backed and static-source tests covering exact command payloads, contract boundaries, truncation, cancellation, caps, auth/write-gate evidence, and genuine `emu.step(stepType.step)` usage. |
| `docs/agents/A4-report.md` | This report. |

No generated ROM, capture, or emulator asset was added to the repository. The real-emulator probe ROM was generated outside the repo in `/tmp/opencode/`.

## 3. Bridge protocol

All commands are tab-delimited lines on the existing private bridge. `ERR\t...` is the error envelope; JSON responses are prefixed `JSON\t`.

| Command | Payload | Response |
|---|---|---|
| `INSTR_TRACE_START` | `<id>\t<cpu>\t<memory_name>\t<capacity>\t<max_accesses>\t<max_bytes>` | `JSON\t{schema="InstrTraceStart", trace_id, cpu, memory_type, memory_region_for_bytes, active, capacity, max_accesses, max_bytes, event_count, sequence, dropped_events, dropped_accesses, start_frame, backend, limitations}` |
| `INSTR_TRACE_STEP` | `<id>` | `JSON\t{schema="InstrTraceStep", trace_id, event, event_count, dropped_events, capacity, active, truncated}` |
| `INSTR_TRACE_STOP` | `<id>` | `JSON\t{schema="InstrTraceStop", ... summary, stopped=true}` |
| `INSTR_TRACE_STATUS` | `<id>` or `*` / empty | `JSON\t{schema="InstrTraceStatus", trace?, traces[], ...}` |
| `INSTR_TRACE_READ` | `<id>\t<offset>\t<limit>` | `JSON\t{schema="InstrTraceRead", events[], offset, limit, total, dropped_events, active}` |

`cpu` is `snes` or `spc`. `memory_name` may be empty for the CPU default; debug names are accepted and translated to readable bus regions. `max_bytes` is 1–8.

The raw step event contains `sequence`, `cpu`, `address`, `bytes`, `bytes_truncated`, `before_state`, `after_state`, `before_cycles`, `after_cycles`, `before_frame`, `after_frame`, `before_master_clock`, `after_master_clock`, `frame`, `cycle_before`, `cycle_after`, `master_clock`, `reads`, `writes`, `dropped_accesses`, `step_boundary`, and `limitations`. Access records carry `attribution="unattributed"`, `evidence_kind="emulator_metadata"`, and `window="single_instruction_step"`.

### 3.1 Step boundary and acknowledgement

`INSTR_TRACE_STEP` captures the pre-step snapshot, reads raw bytes at the reported PC, then calls `emu.step(1, emu.stepType.step, ct)`. It **does not** synthesize a result at command return. The `codeBreak` callback owns the single step response, samples the post-step state, and then calls `wait_for_frame_ack()` just like existing frame steps. The client must send `FRAME_ACK` before the next command (including `INSTR_TRACE_STOP` after a step). A step request also releases `MESEN_MCP_HOLD_START`, because an instruction break cannot be reached while the emulator is held at `startFrame`.

### 3.2 Authentication and write gates

- The bridge presents its secret in the first line: `READY\t<token>`, where `<token>` comes only from this child's `MESEN_MCP_TOKEN` environment. Python compares it with the listener's expected token; a bare `READY`, a wrong token, or any other startup line fails closed and never receives the secret. A valid peer receives exactly `AUTH_OK\n`.
- The bridge accepts exactly one auth line: `AUTH_OK`. Any other line before authentication, a replayed token sent after authentication, or a second auth attempt is rejected (the replay is an unknown command; a pre-auth mismatch emits `ERR\tbridge authentication failed\n` and closes the channel).
- `handle_command` rejects unauthenticated dispatch. These checks, together with the server's dot-ID session-root rejection, are server hardening controls; they are not ordinary bridge commands.
- `MEMORY_WRITE` and `CPU_STATE_SET` are rejected with `ERR\twrites are disabled by MESEN_ALLOW_WRITES` unless the server process was started with `MESEN_ALLOW_WRITES=1`. Instruction tracing itself performs no writes; callbacks return no integer value.

## 4. Python package

`LuaBridgeBackend` accepts a callable `(name, payload) -> object`. It records commands for inspection, rejects separator characters in fields, maps `ERR\t` responses to `AnalysisError` codes, and returns `contracts.trace_event` records via `parse_event`. No socket or Mesen-specific import is present, so mock and real transports share the same code path.

`TraceManager` writes one canonical JSON line per step to `<state_dir>/instr-traces/<trace_id>.jsonl`. The temp file is published with `os.replace` on stop/cancel/export. `get()` paginates only a bounded recent-event deque; `export()` returns a `contracts.artifact_ref` with SHA-256 and relative path. Decoding is deliberately deferred: `decoded.mnemonic` and `decoded.address_mode` are `unknown`, while raw bytes and full raw CPU-state scalars are retained.

## 5. Explicit limits

| Boundary | Value | Enforcement |
|---|---|---|
| Active generic frame traces | 8 | `MAX_ACTIVE_TRACES`, ERR on overflow |
| Saved states | 8 | `MAX_SAVESTATES`, ERR on overflow |
| Saved-state bytes | 4 MiB each, 16 MiB total | `SAVESTATE_MAX_BYTES`, `SAVESTATE_TOTAL_BUDGET` |
| Active instruction traces | 8 | `MAX_INSTR_TRACES` in Lua and `max_traces` in manager |
| Instruction buffer capacity | 1–1024 events per trace | START validation; Lua ring drops oldest with `dropped_events` |
| Access callbacks | 0–64 per direction per step | START validation; `dropped_accesses` counter |
| Opcode bytes | 1–8 per step | START validation; `bytes_truncated` flag |
| Steps per manager call | 1–64 | `TraceManager.step` |
| Manager event/artifact caps | 1024 events, 8 MiB artifact, 128 recent events | Manager writes stop with `truncated`/`dropped_events` |
| Bridge read window | 256 events | `INSTR_TRACE_READ` validation |

## 6. Validation

### 6.1 Mock-backed tests

Command run: `PYTHONPATH=src:. python3 -m unittest tests.unit.test_instruction_trace -v` — **13 tests passed**.

Static and quality checks on owned Python files:

- `uv run --locked --group dev ruff check --select E4,E7,E9,F src/mesen_re/trace tests/unit/test_instruction_trace.py` — passed.
- `uv run --locked --group dev ruff check --select B src/mesen_re/trace tests/unit/test_instruction_trace.py` — passed.
- `uv run --locked --group dev mypy --follow-imports=silent --ignore-missing-imports src/mesen_re/trace tests/unit/test_instruction_trace.py` — passed.

The broader shared test suite contains failures/errors from concurrently added other-agent tests; they are not evidence for or against this module and were not modified here.

### 6.2 Real-emulator probe

Environment: `xvfb-run -a mesen/Mesen --testRunner --timeout=30 <bridge.lua> <purpose-built 32 KiB LoROM SNES ROM>` with an isolated `XDG_CONFIG_HOME`, `MESEN_MCP_PORT`, `MESEN_MCP_TOKEN`, `MESEN_STATE_DIR`, and `MESEN_MCP_HOLD_START=1`. The probe used the Python `LuaBridgeBackend` + `TraceManager` over a raw buffered socket client and sent `FRAME_ACK` before each queued bridge command.

Observed:

- The bridge sent `READY\t<token>`; Python verified it against the expected listener token and replied `AUTH_OK` before any command was accepted. `STATUS` then returned frame 1 / `Snes`.
- `INSTR_TRACE_START` reported `memory_type="snesMemory"`, `cpu="snes"`, `capacity=16`, and all backend capability flags true (`instruction_step`, `cpu_state`, `cycle_count`, `master_clock`, `memory_read`, `memory_callback`).
- Five consecutive `INSTR_TRACE_STEP` responses produced contract events with sequences 1–5, `before.boundary="pre_execution"`, `after.boundary="post_execution"`, and `step.boundary="code_break"`.
- Example observed values: addresses `0x8012`, `0x8012`, `0x8012`, `0x8011`, `0x8012`; bytes `80feffffffffffff`, `80feffffffffffff`, `80feffffffffffff`, `ea80feffffffffff`, `80feffffffffffff`; cycle pairs `43340→43341`, `80577→80581`, `123938→123939`, `167299→167304`, `210659→210662`; frames 1–5. PC transitions included `0x8012→0x8010` and `0x8011→0x8010`.
- Read/write callback metadata was non-empty on the step events and remained labelled `emulator_metadata` / `unattributed`.
- `INSTR_TRACE_STOP` succeeded and `TraceManager.export()` yielded `instr-traces/real1.jsonl` (23,153 bytes) with a computed SHA-256.

This is a genuine emulator run, not a mock. It validates SNES stepping only; it does not validate SPC stepping at runtime.

## 7. Limitations

1. No canonical disassembly or Mesen `TraceRow` text exists in the pinned Lua API. The Python contract records raw bytes and sets mnemonic/address mode to `unknown`; external CPU specialists may decode later.
2. Memory callback accesses are observed in the single-step window but are not attributed to the fetched instruction. They are labelled `emulator_metadata` and `unattributed`; do not treat them as proof that a specific instruction caused a read or write.
3. `getCpuState().pc` is documented as possibly containing emulator-internal fields. In the real probe, the reported PC and bytes were self-consistent, but post-step PC values were a break-time view. Do not infer canonical instruction addresses from post-state alone.
4. Debug memory enums are present but not usable with `getMemorySize` in 2.2.1; byte reads use ordinary `snesMemory`/`spcMemory`, which can have side effects according to A1. Reads are still read-only from the MCP perspective.
5. `codeBreak` completion is shared with other execution operations. A concurrent user breakpoint during a pending step was not exhaustively tested; the bridge finishes only one pending step per callback.
6. Auth failure, replay rejection, write-gate rejection, and reaching all eight-slot caps were verified by source/unit inspection, not by a full real-emulator negative test matrix.
7. The real probe used a tiny original test ROM whose program enters a short loop. It validates stepping and record structure, not long-run performance or every SNES opcode.
8. The shared files were not modified, so no MCP tool names for instruction tracing are exposed yet.

## 8. Handoff requirements for server integration

1. Add session-local MCP tools that construct one `TraceManager` per session with a bridge callable backed by that session's `Bridge`. Keep write tools opt-in; instruction tracing needs no `MESEN_ALLOW_WRITES`.
2. For `INSTR_TRACE_STEP`, use the existing acknowledgement path (`Bridge.call_after_frame_ack` or equivalent) so every step response is followed by `FRAME_ACK` before the next command. Do not issue concurrent commands on the same session bridge.
3. Treat `resource_limit_exceeded`, `unsupported_emulator_capability`, `ambiguous_processor_state`, `cancellation`, and `backend_failure` as first-class MCP errors. Preserve `partial` status and `truncated` / `dropped_events` fields.
4. Expose export through the existing artifact mechanism with the manager's `artifact_ref`; never return absolute state-dir paths to clients.
5. Add session shutdown cleanup that calls `manager.cancel()`/`delete()` for every active trace so callbacks are removed and temp files cannot leak.
6. Re-run the held-start, frame-advance, raw-capture, CDL, savestate, and write-gate regression suites after integration. The instruction trace adds read/write callbacks and a `codeBreak` path, so boundary regressions are the main risk.

## 9. Final status

All files listed in section 2 are present in the working tree. No ROM, emulator binary, savestate, capture, or generated game asset was committed. No commit or push was performed.
