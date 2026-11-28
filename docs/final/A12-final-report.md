# A12 Final Independent Architecture, Security and Validation Report

**Reviewer:** A12 independent architecture/security/final-validation subagent  
**Date:** 2026-11-28  
**Repository:** `/home/budgeg/build/mesen-mcp` (uncommitted `0.2.0` working tree)  
**Exclusive writable artifact:** `docs/final/A12-final-report.md`  
**Method:** read-only review of current source, tests and documentation; read-only in-memory experiments; local quality-gate execution. No source/config/test/doc edit other than this report; no commit, push, tag, release or PR.

## 1. Final verdict

**BLOCKED — release approval is withheld.**

**Score: 74/100**, which is the A12 baseline cap for an unresolved High finding (uncapped evidence score approximately 86/100; baseline minimum approval is 90/100 with no open High).

Rationale in one paragraph: A12-01 and A12-02 are genuinely fixed in the current tree, and A12-05 is bounded in both Python and Lua. A12-04 is **not** fixed: the retained-entry cap and the post-serialization response budget hide, but do not remove, an unbounded per-byte `summary_ranges` materialization. A read-only adversarial experiment reproduced a 4 MiB `cdl_get` producing 4,194,304 range dictionaries and roughly 451 MB of JSON before the budget rejected it, and a 16 MiB `cdl_export` producing 16,777,216 range dictionaries, a roughly 1.85 GB export document and about 14.4 GB peak RSS. A12-03 is also still an open architectural limitation in the legacy server (one global `RLock`, one-line-at-a-time `serve()`, no deadlines or per-session locks), now explicitly documented but not load-tested. There is no Critical finding, stdout purity is preserved, and there is no arbitrary-command path after the corrected handshake, but those strengths do not clear the demonstrated High resource finding.

This is **not** an approval of the new RE subsystem for release. It is a final validation report for the uncommitted development handoff: the tree is test-green and usable as a local development artefact, but the A12 baseline §10/§11 release gate is not satisfied.

## 2. Evidence classes used in this report

### 2.1 Verified source/test evidence

Statements in this class were read directly from the current working tree or produced by commands run during this review. Line numbers refer to the files as reviewed.

- Current `src/server.py` and `src/bridge.lua`.
- Current `src/mesen_re/**`, `src/test_server.py`, `tests/unit/**`.
- `make unit-test`, `make coverage`, `make quality`, `make sca`, `make sast`, `uv lock --check` executed in this review (section 6).
- Read-only `tools/list` introspection: 82 unique tools, produced by `re_mcp.merge_tools`, with the 39 legacy definitions authoritative.
- Read-only adversarial in-memory CDL summary/serialization experiment (section 3, A12-04).

### 2.2 Verified supplied evidence, not re-executed here

- `/tmp/opencode/smoke-final.json` was read: `status: pass`, 45 checks, no failed checks, using a synthetic SNES ROM under `xvfb-run`. This review did **not** re-run a real emulator, so the smoke is accepted as supplied evidence, not independently reproduced.

### 2.3 Stale or inferred baseline/interim claims

- `docs/reviews/A12-hardening-verification.md` states that the server "sends the token to the first peer" and that A12-01 is pending on that basis. That is stale. Current `src/server.py:177-214` verifies `READY\t<token>` from the peer and sends only `AUTH_OK`; the token comes from the child environment (`src/server.py:792`, `src/bridge.lua:16-21`).
- `docs/DECISIONS.md` D-008 still says Python tolerates an `AUTH_OK`-less test double. That compatibility allowance is no longer present in `Bridge.accept_ready`; every accepted peer must complete the handshake.
- `docs/CHANGELOG.md:70` and `docs/REQUIREMENTS_TRACEABILITY.md:36-45` still describe A12-01 as pending/not resolved and the High findings as uncleared. Those documents predate the corrected handshake and are not used as closure evidence here.
- Baseline recommendations about "a future native instruction-tracer" are evaluated against the current tree: there is no native extension and no native library path accepted from tool arguments; tracing is Python/Lua with `emu.step(...)`.

### 2.4 Not run / unverified negative and load tests

Explicitly not exercised in this review: real-emulator auth race with an early or second connector; real-emulator direct `MEMORY_WRITE` without the Lua capability; replayed `READY` against a live child; 10,000 `trace_start` and 10,000 savestate leak tests under a memory cap; 8 concurrent busy sessions with `ping`/`session_status` responsiveness checks; job cancellation isolation under load; real-emulator writes with `MESEN_ALLOW_WRITES=1`; SPC real-emulator tracing; parser fuzzing for ROM/ZIP/CUE/SPC/symbols; interrupted SQLite transaction recovery; network-filesystem SQLite behaviour.

## 3. Finding-by-finding disposition

Severity labels are the baseline labels. "Disposition" describes the current tree, not the original commit.

| ID | Baseline severity | Final disposition | Verified current evidence | Residual / decision |
| --- | --- | --- | --- | --- |
| A12-01 — unauthenticated loopback bridge | High | **Resolved in source; negative runtime matrix incomplete** | `Bridge` generates a 32-byte token (`src/server.py:175`), passes it only in the child environment (`src/server.py:792`, `src/server.py:802-808`), and `accept_ready` requires the exact `READY\t<token>` line before sending `AUTH_OK` and closing the listener (`src/server.py:177-214`). Lua sends its environment token in `READY`, requires exact `AUTH_OK`, rejects a second/unexpected authentication reply, and refuses any command before authentication (`src/bridge.lua:12-24`, `147-170`, `1454-1476`). `MEMORY_WRITE` and `CPU_STATE_SET` are independently refused unless `MESEN_ALLOW_WRITES=1` (`src/bridge.lua:1349-1405`); Python keeps its own `_require_writes()` gate (`src/server.py:571-575`). Unit tests cover correct token, wrong/empty token, invalid startup and child-exit/timeout paths (`src/test_server.py:1349-1423`); Lua static assertions cover the handshake strings (`tests/unit/test_instruction_trace.py:255-259`). | A local peer that races the child cannot obtain the token; a wrong-token first peer causes startup failure, i.e. a session-local denial of service, not impersonation. Same-UID `/proc/<pid>/environ` access and loopback reachability remain deployment-boundary assumptions. Accepted as mitigated; live race/second-connector/direct-write negatives remain unrun. |
| A12-02 — session ID `"."`/`".."` escape | High | **Primary defect resolved** | `_allocate_session_id` uses `re.fullmatch`, rejects `"."`, `".."` and any doubled-dot ID (`src/server.py:556-569`). Named state roots are resolved under `MESEN_STATE_DIR/sessions`, must have that directory as their strict parent, and the final component must not be a symlink (`src/server.py:764-770`). Existing session-isolation tests pass. | The `sessions` parent itself is still trusted as operator-controlled; its symlink/ownership is not verified, and there is no "newly owned by server" assertion. Accepted residual for handoff; full isolation proof still needs parent/symlink and cross-session negative tests. |
| A12-03 — global lock / synchronous stdio loop | High | **Not cleared; documented architectural residual** | The legacy plugin still owns one `threading.RLock` (`src/server.py:515`) and `serve()` still processes one stdin line at a time (`src/server.py:2266-2317`). Signal handling now sets `shutdown_requested`, but still calls `plugin.shutdown()` immediately and raises `SystemExit` (`src/server.py:2355-2364`). The RE layer does add real job IDs, status/progress and cooperative cancellation via daemon worker threads (`src/mesen_re/services.py:480-519`, `863-876`) and `ProjectStore.request_cancel` (`src/mesen_re/storage/store.py:1293-1298`). `docs/DECISIONS.md` D-011 explicitly records that deadlines and a server-level job runner are not implemented. | Long RE jobs no longer hold the global lock across their work, but a slow legacy bridge RPC still stalls `ping`, `session_status` and other sessions. `_JOB_DEADLINE_SECONDS` is reported in job payload but not enforced (`src/mesen_re/services.py:52`, `497`). No 8-session load/cancellation test was run. Blocking for full baseline release; accepted only as a documented development-handoff limitation, not claimed as concurrency proof. |
| A12-04 — CDL materialization / unbounded response | High | **BLOCKING — still open** | Fixes exist: `MAX_CDL_ENTRIES = 4096` (`src/server.py:58`), entry cap and `entries_truncated` (`src/server.py:1579-1585`), 16 MiB JSON-RPC response budget (`src/server.py:2243-2252`), and export-mode summary with `retain_entries=0` (`src/server.py:1617-1618`). However `_cdl_summary` appends one `ranges` dict for every byte (`src/server.py:1472-1532`), and `cdl_get` returns the full `summary_ranges` list (`src/server.py:1585`). `cdl_export` still retains all 4 MiB chunks, joins a 16 MiB raw region, and builds a full summary before writing (`src/server.py:1590-1635`). Read-only adversarial experiment with alternating CDL flag bytes: 4 MiB window produced 4,194,304 range dicts and 451,181,050 bytes of JSON in 13.5 s before the 16 MiB budget rejected it; 16 MiB export produced 16,777,216 range dicts and a 1,845,641,354-byte JSON document in 53 s with ~14.4 GB peak RSS. | The response budget is checked only after full serialization, and the export path has no response budget at all. The High finding is therefore demonstrated, not merely inferred. Minimum work: bound/coalesce `summary_ranges`, stream export through temp+fsync+atomic rename, pre-check response size before serialization, and add maximum-length/concurrent-export/memory-cap tests. |
| A12-05 — trace/savestate/native trace bounds | High | **Resolved by code-level caps; leak tests unrun** | Python rejects a 9th generic trace and a 9th savestate before bridge I/O (`src/server.py:61-62`, `1442-1443`, `1765-1766`). Lua caps active traces, instruction traces and savestates at 8 each, caps a savestate at 4 MiB and total savestate bytes at 16 MiB (`src/bridge.lua:25-30`, `675-716`, `1102-1107`, `1147-1213`), bounds `INSTR_TRACE_READ` windows at 256 (`src/bridge.lua:1287-1306`), and exposes `dropped_events`/`dropped_accesses`. `TraceManager` caps traces at 8, capacity at 1024, events at 1024, artifact at 8 MiB and steps per call at 64, with `dropped_events`, fsync and `os.replace` publication (`src/mesen_re/trace/manager.py:79-107`, `131-176`, `178-236`, `238-250`). No native library is loaded and no native path is accepted from tool arguments. | 10,000-call leak tests and a real-emulator long-trace memory cap test were not run; caps are structural, not load-proven. Schema/description mismatch: `instruction_trace_start` advertises `max_events` up to 100000 and `drop_policy: count_only` (`src/mesen_re/mcp/tools.py:490-494`), but only `fail_closed` is implemented and the effective event cap is lower; this is documented in `AGENTS.md` but should be corrected in the schema. Accepted as mitigated with verification gap. |

### Important Medium findings from the baseline

| ID | Disposition | Basis / residual |
| --- | --- | --- |
| A12-06 — unbounded JSON-RPC lines | **Resolved** | `MAX_JSONRPC_LINE_BYTES = 1 MiB` and `MAX_JSONRPC_RESPONSE_BYTES = 16 MiB` (`src/server.py:64-65`, `2268-2272`, `2243-2252`). Residual: response budget is post-serialization, which is the blocking part of A12-04. |
| A12-07 — signal/shutdown interleaving | **Partially addressed** | `shutdown_requested` exists (`src/server.py:516`, `2268`), but the signal handler still performs immediate `shutdown()` and `SystemExit` (`src/server.py:2355-2364`); `docs/DECISIONS.md` D-011 documents this. Accepted residual. |
| A12-08 — provenance manifest / version identity | **Version identity fixed; manifest absent** | `pyproject.toml:3` and `src/server.py:2294` both say `0.2.0`. Per-artifact hashes and `ToolResult` provenance exist, but A12's canonical evidence manifest tying ROM/binary/bridge/settings/session/frame/arguments into one signed-or-hashed record is not implemented. Accepted residual; do not call artifacts fully reproducible as a set. |
| A12-09 — persistence policy | **Largely designed; some residuals** | SQLite uses WAL, `busy_timeout`, `foreign_keys`, versioned schema/migrations and `BEGIN IMMEDIATE` transactions (`src/mesen_re/storage/_sqlite.py:110-136`, `139-247`); artifacts use safe names, `O_EXCL`, fsync and DB rows only after file success (`src/mesen_re/storage/store.py:1035-1084`). No session column; startup still deletes files in `Saves` (`src/server.py:784-788`); network filesystems and hostile-directory TOCTOU remain out of scope. Accepted residual. |
| A12-10 — non-SNES guardrails | **Partial** | RE capability registry explicitly reports unsupported CPUs/mappings (`src/mesen_re/mcp/capabilities.py:221-264`), and SNES/SPC are the only advertised analysis CPUs. The legacy `_memory_types()` still falls back to SNES for unknown consoles (`src/server.py:577-584`). No new SNES-shaped RE rows were shown for NES/PCE/GBA, but no real non-SNES RE test was run. Accepted residual. |
| A12-11 — native/supply-chain | **Mitigated by scope** | No native extension is present; analysis is Python stdlib, and emulator binary remains operator-controlled through `MESEN_BIN`. Installer provenance limitations remain as previously disclosed. Accepted residual; would need reopening if native tracing is added. |
| A12-12 — validator `re.search` | **Still true; new patterns anchored** | `src/validation.py:89` still uses `re.search`; current path-sensitive/new tool patterns are anchored (`src/mesen_re/mcp/tools.py:69`, `430`, `483`). Accepted residual; change to `fullmatch` needs compatibility review. |
| A12-13 — client-visible error strings | **Open, Low** | Errors still return `str(exc)` (`src/server.py:2305-2306`) and some exceptions include resolved paths. Accepted hygiene residual. |
| A12-14 — global cross-session budget | **Open** | Per-call caps exist; no global retained-byte/job budget or admission control. Explicitly listed as absent in `docs/CHANGELOG.md:72` and `docs/REQUIREMENTS_TRACEABILITY.md:38`. Accepted for development handoff; blocks full release resource proof. |

## 4. Residual risk register

| Risk | State | Decision |
| --- | --- | --- |
| CDL worst-case summary/export materialization (A12-04) | Demonstrated by read-only experiment (451 MB rejected response; ~14.4 GB peak export RSS) | **Blocking** |
| Legacy global lock and synchronous stdio responsiveness (A12-03) | Unchanged in `server.py`; RE jobs are threaded and cancellable; no load proof | **Blocking for full release; documented handoff limitation** |
| Bridge startup race | Wrong token fails startup rather than granting commands; real-race test unrun | **Mitigated / accepted** |
| Same-UID access to child environment token | Deployment boundary, equivalent to other local process privileges | **Accepted** |
| Session `sessions` parent symlink/ownership | Final component checked; parent trusted | **Mitigated / accepted** |
| Absent global cross-session byte/job budget | Documented as absent | **Accepted for handoff; blocks full release** |
| Missing negative/load evidence (auth race, 10k leaks, 8 sessions, real writes) | Not run | **Accepted for handoff; required before release approval** |
| Evidence manifest absent | Hashes and provenance exist, no canonical set-level manifest | **Accepted residual** |
| Signal shutdown can still interleave | Flag added but immediate shutdown retained | **Accepted residual** |
| Schema over-advertises trace `max_events`/`count_only` | Implementation intentionally narrower and documented in `AGENTS.md` | **Accepted residual; schema correction recommended** |

## 5. Evidence of preserved compatibility invariants

| Invariant | Current evidence |
| --- | --- |
| stdout purity | Only `_respond`/`_respond_error` write fd 1 (`src/server.py:2243-2263`); emulator child stdout/stderr are `DEVNULL` (`src/server.py:802-808`); analysis modules contain no `print`/`sys.stdout` writes (source grep in this review); protocol-failure details go to stderr (`src/server.py:2309-2316`). |
| No shell / no caller-supplied Lua | Fixed `BRIDGE = HERE / "bridge.lua"` (`src/server.py:31-32`), argv-list `Popen` with no `shell=True` (`src/server.py:795-808`), no tool accepts a script path. |
| ROM allowlist | Absolute path, `resolve(strict=True)`, extension allowlist, `MESEN_ROM_ROOTS` containment, CUE track containment, bounded single-member ZIP extraction (`src/server.py:667-739`). |
| Read-only defaults | `MESEN_ALLOW_WRITES` gates Python methods and independently gates Lua `MEMORY_WRITE`/`CPU_STATE_SET`; smoke run did not enable writes. |
| Session isolation | 8-session cap, opaque/validated IDs, strict named roots under `sessions`, session-local watches/breakpoints/traces/CDL/savestates and per-session trace managers (`src/server.py:60`, `556-569`, `764-770`; `src/mesen_re/services.py:1193-1203`). Parent-symlink residual remains. |
| Bounded output | 1 MiB request line, 16 MiB response line, 8 MiB frame/PNG/dump caps, 4096 CDL entries, 8 traces/savestates, bounded trace artifacts and managed exports ≤1 MiB (`src/server.py:47-65`; `src/mesen_re/services.py:184-204`; `src/mesen_re/trace/manager.py:79-107`). CDL range materialization is the exception and is blocking. |
| Evidence semantics | `EVIDENCE_KINDS` and confidence defaults separate observed, emulator, CDL, static, heuristic, user-supplied and unknown evidence (`src/mesen_re/contracts.py:22-40`); missing provenance is explicitly labelled unknown/0.0 (`src/mesen_re/mcp/result.py:9-67`); capabilities are backend-advertised (`src/mesen_re/mcp/capabilities.py:221-264`); CDL caveat is returned in `cdl_get` (`src/server.py:1587`) and documented in `AGENTS.md`/`docs/VALIDATION_REPORT.md`. |
| Protocol compatibility | Three protocol versions retained; 82 unique tools via `re_mcp.merge_tools` with legacy definitions authoritative (`src/server.py:2144-2148`); image/content and `isError` formats retained (`src/server.py:2150-2168`, `2300-2306`). |
| Determinism | Frame counts and hold/resume semantics unchanged; fail-closed capture checks and session discard on unsafe steps remain (`src/server.py:845-856`, `1320-1433`); smoke reports exact frame/hash metadata. |

## 6. Tests and commands executed

| Command | Result |
| --- | --- |
| `make unit-test` | PASS: `Ran 145 tests` (`src/`) and `Ran 228 tests` (`tests/`), both `OK`. |
| `make coverage` | PASS: `TOTAL 11334 statements, 1380 missed, 87.82%`; `fail_under = 80`. |
| `make quality` | PASS: Ruff lint, mypy across 50 source files, Ruff `B` static checks. |
| `make sca` | PASS: `No known vulnerabilities found`; locked dev requirements audited. |
| `make sast` | PASS: no medium/high Bandit findings; seven warning lines for five reviewed `nosec B608` suppressions in `src/mesen_re/storage/store.py`. |
| `uv lock --check` | PASS: lockfile current. |
| Read-only `tools/list` introspection | 82 unique tools; `re_mcp.TOOLS` complete registry; merge path used as required by `AGENTS.md`. |
| Read-only CDL adversarial experiment | Reproduced A12-04 worst case with synthetic alternating flags: 4 MiB `cdl_get` → 4,194,304 ranges, 451,181,050 JSON bytes, 13.5 s; 16 MiB export → 16,777,216 ranges, 1,845,641,354 JSON bytes, ~14.4 GB peak RSS. |
| Read of `/tmp/opencode/smoke-final.json` | Supplied smoke record: `status: pass`, 45 checks, 0 failures; not re-executed here. |

All local gates are green, but green unit/coverage/quality/security gates do not clear A12-04: the adversarial input was synthetic in-memory CDL data and no maximum-length CDL unit test exists.

## 7. Minimum remaining work to convert BLOCKED to APPROVED

1. **Close A12-04 (mandatory).** Cap or coalesce `_cdl_summary` `summary_ranges` so a 4 MiB window cannot produce millions of dictionaries; stream `cdl_export` to a temporary file with fsync and atomic rename without retaining the whole region plus full summary; enforce the response budget before full serialization (or via incremental serialization); add tests for maximum legal `cdl_get` length, maximum-size export, pathological alternating flags, concurrent exports in multiple sessions, and a memory ceiling.
2. **Close or obtain controller acceptance for A12-03 (mandatory for full A12 approval).** Either introduce per-session locks/non-blocking dispatch with job deadlines and admission control, or record explicit controller acceptance of the documented legacy synchronous path; add an 8-busy-session load test proving `ping` and `session_status` stay responsive and that cancelling one job does not affect others.
3. **Complete negative evidence required by baseline §10:** real-emulator wrong/early/second connector and direct Lua write denial; replayed `READY`; 10,000 `trace_start`/savestate leak tests under a memory cap; real-emulator write paths if `MESEN_ALLOW_WRITES=1` is to be claimed; parser fuzz and interrupted-transaction recovery if persistence and untrusted-input proof are required.
4. **Align stale documentation before release claims:** update `docs/reviews/A12-hardening-verification.md`, `docs/CHANGELOG.md`, `docs/REQUIREMENTS_TRACEABILITY.md` and `docs/DECISIONS.md` D-008 after A12-04/A12-03 closure, and correct the `instruction_trace_start` schema so advertised `max_events`/`drop_policy` match implementation.

## 8. Final rationale

The current tree is materially stronger than the baseline: the bridge is authenticated with a secret that is never sent to an unproven peer; Lua independently enforces the write opt-in; dot-ID state escape is rejected; CDL entry counts, JSON-RPC lines/responses, generic traces and savestates have explicit caps; instruction traces are bounded in both layers with explicit drop/truncation metadata; persistence uses WAL, transactions, versioned migrations and confined artifacts; evidence kinds and `ToolResult` provenance are contract-backed; and all local quality gates pass.

Nevertheless, A12's own evidence bar requires independently reproducible maximum-case behaviour and no open High finding. The adversarial CDL result in section 3 is a concrete High regression still present in current source. A12-03 remains an explicitly documented but unproven architectural limitation, and the requested negative/load tests were not run. Therefore the final independent status is **BLOCKED**, score **74/100**, with A12-04 as the primary minimum remaining work. No commit, release, tag, push or PR is authorised by this report.
