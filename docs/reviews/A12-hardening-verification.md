# A12 Hardening Verification — `src/server.py`

**Reviewer:** independent verification subagent  
**Date:** 2026-11-28  
**Scope:** uncommitted working-tree `src/server.py` changes against High findings A12-01–A12-05 in `docs/baseline/A12-baseline-review.md` (baseline commit `dde0871`). Lua-side controls are treated as **A4-owned and pending**, not as closure evidence for this review.  
**Method:** read-only source review, in-memory mock checks, and read-only unit-test runs. No ROM, emulator, network service, commit, push, or source/config/test edit was performed; this report is the only new file written. Line numbers refer to the working tree at review time.

> **Superseded by:** `docs/final/A12-final-report.md` (historical BLOCKED 74/100 while A12-04 was open) and `docs/final/A12-revalidation.md` (historical post-fix BLOCKED 74/100; current addendum **A12-03 CLOSED at 93/100**). The finding statuses and test counts below are **historical review-time observations**, not current dispositions. Current state: A12-04 (CDL materialization) is **CLOSED** with `MAX_CDL_RANGES = 4096`, `summary_ranges_truncated` on `cdl_get`/`cdl_export`, and atomic bounded export; A12-01, A12-02 and A12-05 are closed in source with targeted tests but runtime negative/leak matrices remain unrun; A12-03 is **CLOSED** by short registry locks, per-session locks, bounded 8-worker dispatch, non-blocking cached `session_status` and session-locked RE trace commands, with no open High. Final gates are 149 `src/` tests, 241 `tests/` tests, `TOTAL 11812 statements, 1655 missed, 85.99%`, plus passing `make quality`/`sca`/`sast` and `uv lock --check`; the final smoke is `/tmp/opencode/smoke-final2.json` at 45/45 checks. The queued-job pruning Medium issue found in the later revalidation has since been fixed. Human/external sign-off and publishing were deleted as requirements, not deferred; the eight-session load proof, CDL worst-path evidence and RE performance baseline were subsequently recorded in `/tmp/opencode/`. No commit, push, tag, PR, release, or publication was performed.

## Verdict summary

| Finding | Status | Short basis |
| --- | --- | --- |
| A12-01 | **Pending / not resolved** | Token handshake added, but the server still accepts the first peer after `READY` and sends it the token; Lua capability/auth controls are A4-side. |
| A12-02 | **Resolved on server side** | Dot IDs and non-child resolved roots are rejected; final-component symlink refused. Residual: parent `sessions` symlink/ownership is not verified. |
| A12-03 | **Open** | One global `RLock` and one-line-at-a-time `serve()` remain; no job IDs, cancellation, deadlines, or per-session locks in `server.py`. |
| A12-04 | **Open (partially mitigated)** | Entry cap and response budget are verified, but full-window materialization, chunk retention, and non-streaming export remain. |
| A12-05 | **Pending (Python caps verified; A4 Lua side pending)** | Python caps reject 9th generic trace/savestate before bridge I/O; Lua byte caps/capability controls remain A4 work. |

## A12-01 — Unauthenticated loopback bridge

**Status: pending / not resolved.**

**Verified source evidence**

- `src/server.py:172` generates a 32-byte token; `src/server.py:787` passes it to the child as `MESEN_MCP_TOKEN`.
- `src/server.py:185-189` still accepts the **first** peer and requires only `READY`; `src/server.py:194` sends the token to that peer; `src/server.py:195-205` accepts `AUTH_OK`, rejects token failure/unexpected replies, but **tolerates an absent reply** (`b""`) for test doubles; `src/server.py:206` then closes the listener.
- No peer credential check or Unix-socket restriction exists (`src/server.py:159-164` still uses `AF_INET`/`127.0.0.1`).

**Verified tests run**

- In-memory fake-peer checks: `AUTH_OK` accepted after token send; `ERR\tbridge authentication failed` and unexpected reply rejected; missing auth reply accepted. This confirms the handshake logic exactly as written.
- `src/test_server.py` 91 tests OK, including `test_startup_ready_and_failure_modes` (`src/test_server.py:1348-1375`), which still exercises only `READY` and does not test wrong-token, early-connector, second-connector, or replayed-`READY` cases.
- Lua static assertions in `tests/unit/test_instruction_trace.py:251-268` pass; they check A4-owned `src/bridge.lua:16-19,136-151,573,1309-1339` strings but do not execute Lua.

**Inferred / not exercised**

- A local process that wins the accept race can send `READY`, receive the token, and impersonate the bridge; the real child would then be unable to connect. This follows from `src/server.py:185-206`; no live race test was run because external/network services were out of scope.
- Lua-side authentication and `MESEN_ALLOW_WRITES` enforcement are present in source (`src/bridge.lua:136-151,573,1309-1339`) but remain **A4-owned and pending** as runtime evidence.

**Residual risk:** read-only default and command-endpoint integrity still depend on winning a loopback race and on unexecuted Lua checks. A12 approval criterion 3 (no unauthenticated peer can issue writes/state-set/reset/quit; both layers gated) is not yet demonstrated.

## A12-02 — Session ID `"."`/`".."` state-root escape

**Status: resolved on server side.**

**Verified source evidence**

- `src/server.py:556-561` uses `re.fullmatch` and rejects `"."`, `".."`, and any ID containing `".."`.
- `src/server.py:759-765` resolves named roots under `MESEN_STATE_DIR/sessions`, requires the resolved parent to equal that sessions root, and rejects a symlinked final state-root component. Default sessions still use `MESEN_STATE_DIR` (`src/server.py:760`).

**Verified tests run**

- In-memory `_allocate_session_id` checks: `"."`, `".."`, `"a..b"`, `"a/b"`, and 65-char IDs rejected; `"a.b"` and `"ses1"` accepted; omitted session allocates `ses1`.
- Read-only `Path.resolve()` checks: `"."` and `".."` would resolve outside `sessions`, while `"ses1"`/`"a.b"` resolve as strict direct children.
- `src/test_server.py:1045` (`test_named_sessions_are_isolated_and_default_remains_implicit`) passes in the 91-test run.

**Inferred / residual risk:** if an attacker can replace `MESEN_STATE_DIR/sessions` itself with a symlink, `sessions_root.resolve()` (`src/server.py:759`) follows it and the parent check still passes; only the final component is symlink-checked (`src/server.py:763`). There is also no "newly owned by server" check. This is outside the original dot-ID escape but relevant to the full isolation criterion.

## A12-03 — Global lock / synchronous stdio loop

**Status: open.**

**Verified source evidence**

- `src/server.py:510` still creates one `threading.RLock`; whole-method `with self.lock` remains, for example `status` at `src/server.py:873`, `frame_advance` at `src/server.py:1321`, `cdl_export` at `src/server.py:1589`, and `shutdown` at `src/server.py:1882`.
- `src/server.py:2235-2286` still processes stdin one line at a time; the only added coordination is `shutdown_requested` (`src/server.py:511,2237,2328`), which is flag-based cooperative shutdown, not a job manager.
- `src/server.py:1975-2137` (`TOOLS`) and `src/server.py:2165-2206` (`_dispatch`) expose no job/cancel tools; the new job abstraction lives outside this server in `src/mesen_re` and was not verified here.

**Verified tests run**

- Introspection: `MesenPlugin.lock` is `RLock`; no `job`/`cancel` tool names exist in `server.TOOLS`.
- `src/test_server.py:1514-1576` serve tests pass; they verify protocol handling, not responsiveness under a blocked session.

**Inferred / residual risk:** a slow or breakpoint-blocked legacy tool call still stalls `ping`, `session_status`, and all other sessions. No load/cancellation test with 8 busy sessions was run; A12 approval criteria 1, 5, and 6 remain unsatisfied for `server.py`.

## A12-04 — CDL materialization and response size

**Status: open (partially mitigated).**

**Verified source evidence**

- `src/server.py:55` adds `MAX_CDL_ENTRIES = 4096`; `_cdl_summary` caps retained entries at `src/server.py:1512` while still counting all bytes; `cdl_get` passes the cap at `src/server.py:1574` and reports `entries_truncated` at `src/server.py:1579`; `cdl_export` retains no entries via `retain_entries=0` at `src/server.py:1613`.
- `_respond` enforces a 16 MiB response budget at `src/server.py:2212-2221`; request-line capping at `src/server.py:2239-2241` is A12-06, not this finding.
- `src/server.py:1600-1612` still collects every 4 MiB CDL chunk into `chunks` and joins a 16 MiB `raw`; `src/server.py:1622-1623` serializes and directly writes the export (no temp+fsync+atomic rename).

**Verified tests run**

- In-memory 4 MiB `_cdl_summary`: exactly 4096 entries retained, `coveredBytes=4194304`, `entries_truncated=4190208` (4,190,208), one summary range; export-mode summary retained 0 entries and covered all 4,194,304 bytes.
- Oversized `_respond` check: result larger than `MAX_JSONRPC_RESPONSE_BYTES` produced a 153-byte JSON-RPC error with code `-32000` instead of a huge line.
- `src/test_server.py:1195-1263` CDL tests pass in the 91-test run.

**Inferred / residual risk:** the response budget is checked only **after** full `json.dumps`/`_content` serialization (`src/server.py:2139-2157,2213`), so peak allocation is still unbounded by the budget. `cdl_get` still accepts a 4 MiB window and iterates every byte; `cdl_export` still holds the whole region plus summary in memory. No maximum-case memory test, concurrent 8-session export test, or atomic-write test was run.

## A12-05 — Trace / savestate resource growth

**Status: pending (Python-side caps verified; Lua-side controls remain with A4).**

**Verified source evidence**

- `src/server.py:58-59` adds `MAX_GENERIC_TRACES = 8` and `MAX_SAVESTATES = 8`.
- `src/server.py:1758-1762` rejects a 9th generic trace before any bridge call; `src/server.py:1432-1439` rejects a 9th savestate before any bridge call. Reset clears retained savestate IDs (`src/server.py:958-967`, `src/server.py:1338-1344`).
- No savestate delete/eviction tool exists in `src/server.py:1975-2137`; retained states live until reset/shutdown.

**Verified tests run**

- In-memory fake session at the caps: `trace_start` and `savestate_create` both raised the explicit cap error before `_call_while_running` could be reached.
- `src/test_server.py:1184` (`test_generic_traces_are_session_local`) and savestate tests at `src/test_server.py:464/691/1265` pass in the 91-test run.
- `tests/unit/test_instruction_trace.py:239-268` passes; it includes static Lua source assertions for trace/savestate caps and explicit `dropped_*` fields, not real-emulator leak evidence.

**Inferred / pending:** Lua-side caps and byte budgets (`src/bridge.lua:20-24,643-657,1068,1121`, plus instruction-trace buffers) are A4-owned. This review did not execute Lua or run the requested 10,000-call leak tests under a memory cap. Native-instruction-trace isolation/ABI and global cross-session budgets are not established by these server changes.

## Test transcript summary

- `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:. python3 -B -m unittest discover -s src -p 'test_server.py' -v` — **91 tests, OK**.
- `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:. python3 -B -m unittest -v tests.unit.test_instruction_trace tests.unit.test_mcp_tools` — **36 tests, OK** (includes A4 Lua *source* checks; not runtime Lua proof).
- In-memory mock checks summarized above (handshake, session IDs, lock/tool introspection, CDL cap/response budget, trace/savestate caps) — all behaved as recorded.
- `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:. python3 -B -m unittest discover -s tests -p 'test_*.py' -q` — **98 tests, 6 failures, 8 errors**. Failures are in the new RE/storage test modules (for example `src/mesen_re/analysis/graphs.py:416` syntax error and `src/mesen_re/storage/store.py:202,221,646` key/row handling), not in the `src/server.py` hardening paths; they do not close or invalidate any A12 item.
- No real-ROM/emulator smoke test was run. No load, race, or memory-cap test was run.

## Bottom line

Server-side hardening is real and useful for A12-02 and for the entry/response symptoms of A12-04/A12-05, but A12-01 remains architecturally exposed, A12-03 is unchanged, A12-04 still permits large in-memory materialization, and Lua-side controls for A12-01/A12-05 remain A4 pending. On the A12 evidence bar, these High findings are **not yet cleared** for release approval.

*Historical bottom line, preserved for provenance. See the `Superseded by` note at the top of this file for the current disposition and final gate figures.*
