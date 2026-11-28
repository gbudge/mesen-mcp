# Architecture decisions

Status: living document. Entries marked **provisional** are implementation
decisions that will be confirmed or revised after independent validation.

## D-001 — Extend the existing stdio MCP server

**Decision:** Keep `src/server.py` as the protocol/transport owner and add a
`src/mesen_re/` package for deterministic analysis components.

**Rationale:** Existing MCP protocol versions, tool schemas, session semantics,
stdout purity and Craft Anything compatibility are covered by tests. Replacing
the server would discard those controls.

**Consequences:** New tools are added to `TOOLS` additively; dispatch delegates
to injected services rather than importing analysis modules into the protocol
loop. No analysis module writes to stdout.

## D-002 — Shared versioned contracts before implementation

**Decision:** `src/mesen_re/contracts.py` (v1.0.0) owns address encodings,
binary encodings, evidence kinds, model records, pagination, tool results and
error codes. All agents import these rather than inventing parallel shapes.

**Rationale:** Cross-references, IR provenance, snapshots and MCP results must
share one vocabulary; heuristic and observed data must remain distinguishable.

**Consequences:** Contract changes require A0 approval and version bump.
`docs/CONTRACTS.md` is the canonical summary.

## D-003 — Python stdlib core, Lua only for emulator transport

**Decision:** Decoders, mapping, disassembly, graphs, IR, decompilation, symbols
and persistence use Python's standard library. Lua remains in `src/bridge.lua`
for emulator API access.

**Rationale:** Offline reproducibility, container friendliness and minimal
dependencies. No native extension is needed merely for instruction stepping:
the installed MesenCE 2.2.1 binary exposes `emu.step(count, stepType.step,
cpuType)`, confirmed from its embedded API documentation.

**Consequences:** Native extensions are permitted only if real-emulator probes
show an unsatisfied mandatory capability; that outcome must be recorded here
with evidence before implementation. A1 verified that pinned MesenCE 2.2.1
exposes neither Mesen's canonical disassembly text nor native `TraceRow` logs,
callstacks or IR/decompiler APIs through Lua. Python analysis therefore produces
**independent** disassembly/decompilation, never Mesen-canonical output. A
separate GPL-compliant native endpoint remains an optional future path.

## D-004 — Genuine instruction trace via single-instruction stepping

**Decision:** New instruction traces use `emu.step(1, emu.stepType.step,
cpuType)` with explicit pre/post state reads. Existing `trace_frames`,
`trace_start`, `trace_stop` and `trace_list` remain frame/clock/cycle tools and
are never presented as instruction traces.

**Rationale:** This is instruction-level execution, not repeated PC sampling or
frame tracing. It works for both `snes` and `spc` CPU selectors if the emulator
supports them.

**Consequences:** Records carry `pre_execution` and `post_execution` state
separately. If memory callbacks cannot be attributed to the stepped
instruction, accesses are reported as unattributed emulator metadata. A1 also
verified that per-instruction `exec` callbacks are available from pinned Lua;
they may be used as an observed event source, but decoded instruction text
still comes from the independent Python decoder.

## D-005 — Fail closed on ambiguity and unsupported capability

**Decision:** Unsupported CPU/mapping/capability, ambiguous processor state,
unmapped addresses and truncated input produce structured errors or explicit
unresolved records. No exact-looking fallback or approximate result is emitted.

**Rationale:** Mission requirement and evidence integrity.

## D-006 — CDL remains metadata

**Decision:** Existing CDL tools keep their semantics. New analysis consumes CDL
flags as `cdl_metadata`, never as proof of executed instructions; `coveredBytes`
remains a covered-byte metric, not coverage percentage.

## D-007 — Persistent state isSQLite, but outside the repository

**Decision (provisional):** Analysis projects, snapshots, symbols, jobs and
artifact references live in a versioned SQLite database under `MESEN_STATE_DIR`, with
versioned schema, WAL, busy timeout and session/analysis scoping. ROMs, captured
assets and savestate blobs are never repository material.

## D-008 — Bridge authentication and capability gate

**Decision:** Each `Bridge` generates a high-entropy token, passes it only to
its owned Mesen child via `MESEN_MCP_TOKEN`, and requires the Lua side to send
it in the startup `READY\t<token>` line. The Python owner verifies that exact
value before sending `AUTH_OK` and accepting any command. Lua also refuses
memory/CPU writes unless `MESEN_ALLOW_WRITES=1`.

**Rationale:** A12-01: the previous first-peer loopback channel could bypass
Python's write gate. The token is never written to the socket by the server; a
racing local peer cannot learn it and the real child cannot be relayed through
an unauthenticated first connection.

**Compatibility:** In-process unit test doubles may omit the auth reply, but a
real bridge must present the environment-supplied token in `READY` and receive
`AUTH_OK` before commands are serviced.

## D-009 — Canonical session state roots

**Decision:** Session IDs reject `.`, `..` and any doubled-dot component, and
the resolved state root must be a strict direct child of `MESEN_STATE_DIR/sessions`.

**Rationale:** A12-02: dot IDs previously resolved into the shared default state
root and broke isolation.

## D-010 — Bounded results and traces

**Decision:** CDL windows cap raw entries at 4096 and summary ranges at
`MAX_CDL_RANGES = 4096`, while counts still cover the whole requested window;
`cdl_get`/`cdl_export` report `summary_ranges_truncated` (the export file uses
`summaryRangesTruncated`), and `cdl_export` writes a bounded document through an
exclusive temp file, `fsync` and `os.replace`. JSON-RPC lines are capped at 1 MiB
and responses at 16 MiB (the latter still after serialization); generic traces
and savestates are capped per session; new instruction traces use bounded
buffers with explicit truncation/drop counts.

**Rationale:** A12-04 (now closed), A12-05/A12-06 and the mission's
resource-limit rules. A 16 MiB synthetic ROM now exercises maximum-length
4 MiB bridge dumps, single exports, and concurrent exports; results are in
`/tmp/opencode/cdl-worst-path.json`.

## D-011 — Asynchronous analysis jobs

**Decision (provisional):** Long-running analysis operations are exposed as
managed jobs with IDs, progress and cooperative cancellation through
`analysis_job_status`/`analysis_job_cancel`. A bounded executor runs 4 daemon
workers against a 64-entry queue submitted with `put_nowait`; overflow marks the
job failed with `resource_limit_exceeded` and raises to the caller. A 1000-entry
retained direct index keeps queued jobs resolvable until dequeue or rejection,
so retention pruning cannot hide a still-queued job. A 30 s deadline raises
`timeout` with a `timed_out` event; cancellation is DB-backed and checked at
work checkpoints. The 30 s deadline starts at submission, reports
`queue_wait_seconds`, and ends in terminal status `timeout`. Checks are
cooperative/checkpoint-based, not preemptive. New analysis tools must not hold a
registry or session lock across database writes or file exports; emulator I/O is
serialized only by the owning session's lock.

**Status:** Job state schema is owned by A9; protocol wiring by A0. Cancellation
and deadline checks remain cooperative/checkpoint-based; flag-based signal
shutdown is retained. A12-04 (CDL materialization) is closed. D-015 records the
request-path isolation change. Managed session teardown now purges trace caches
before ID reuse.

## D-012 — No game-specific logic

**Decision:** Analysis engines operate on bytes, evidence and metadata only.
No decoder, lifter or decompiler contains game-specific tables or heuristics.

## D-013 — Docker deployment

**Decision (provisional):** Container deployment uses read-only ROM mounts and
persistent state/artifact volumes. The MCP server remains stdio-based; no
Traefik route or published host port is required for the core server.

## D-014 — Version identity

**Decision:** The single development identity is `0.2.0` in both
`pyproject.toml` and MCP `serverInfo`. This is development metadata only. The
user deleted publishing and release approval as requirements; no publication,
tag, or release was performed.

## D-015 — Bounded concurrent stdio dispatch

**Decision:** The stdio owner uses a short-lived `_registry_lock` for session
allocation/lookup and an `RLock` on each `Session` for bridge I/O and session
state. `serve()` answers `initialize`, `ping`, `tools/list`, and
`session_status` inline, and dispatches other `tools/call` requests to a bounded
8-worker pool. stdout writes are serialized, but JSON-RPC responses may be
returned out of request order; clients must match replies by `id`. The bundled
dependency-free helper buffers pipelined replies by id via
`begin_request`/`finish_request`. A `session_start` reserves its id before slow
process launch, and `cdl_export` releases its session lock before CDL
summarization, JSON encoding, and atomic file writing. The inline
`session_status` tool uses a cached non-blocking snapshot and never performs
bridge I/O; the Python `MesenPlugin.status()` method remains bridge-backed.
RE instruction-trace commands use the owning session's lock, and no global
plugin lock alias remains.

**Status:** Implemented in `src/server.py` and `src/mesen_re/services.py` and
covered by `test_serve_keeps_metadata_responsive_with_busy_request_workers`,
`test_status_snapshot_is_non_blocking_and_never_calls_the_bridge`,
`test_serve_answers_status_and_ping_while_a_real_session_lock_is_held`,
`test_trace_commands_use_session_lock_without_holding_global_lock`,
`test_cancel_request_is_isolated_to_one_concurrent_job`, and
`tests/unit/test_mesen_client.py`. Independent A12/A11 revalidation is recorded
in `docs/final/`; an eight-session, five-round real-emulator load run is in
`/tmp/opencode/eight-session-load.json`. Publishing and human sign-off are
deleted requirements; no release was performed.
