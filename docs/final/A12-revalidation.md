# A12 Re-validation: Independent Architecture, Security and Final-Validation Review

**Reviewer:** A12 follow-up independent reviewer  
**Date:** 2026-11-28  
**Repository:** `/home/budgeg/build/mesen-mcp` (uncommitted `0.2.0` working tree)  
**Exclusive writable artifact:** `docs/final/A12-revalidation.md`  
**Method:** read-only source review, read-only in-memory experiments, and local gate re-execution with all caches redirected outside the repository. No source, config, test, Makefile, README, skill or historical-doc edit; no commit, push, tag, release or PR; no emulator process started.

---

## 1. Verdict and score

**BLOCKED — release approval remains withheld.**

**Score: 74/100**, the mandatory A12 cap for an open High finding. The **uncapped evidence score is 88/100**; approval requires **>=90 with no open High**.

| Category | Weight | Score | Basis |
| --- | ---: | ---: | --- |
| Correctness | 20 | 18 | CDL bound is correct and measured; NMI vector fixed; gates green. Small correctness residuals: queued-job index pruning, post-serialization response check, checkpoint-only deadline. |
| Completeness | 20 | 17 | A12-04 genuinely closed; A12-03 only partially mitigated; no global byte budget, evidence manifest, or negative/load matrix. |
| Safety | 20 | 18 | Auth/write gates, path safety and job admission verified; global lock still spans legacy bridge I/O and bounded-but-long exports. |
| Determinism | 15 | 14 | Frame/hold/capture invariants unchanged; synthetic ROM vector byte-verified; 45/45 supplied smoke. Long-leak and fuzz evidence still absent. |
| Evidence honesty | 15 | 11 | My own numbers are re-measured, but several repository docs still assert that deadlines/job runner and A12 High closure do not exist; concurrency claims remain inferred. |
| Testability | 10 | 10 | Every gate reproduced with exact counts; targeted negative/in-memory experiments executed. |

**One-line rationale:** the demonstrated A12-04 resource High is **closed** by a real per-byte range cap (verified at 4 MiB and 16 MiB worst case), and the job executor is a real improvement, but A12-03's defining condition — one global `RLock` held across legacy bridge I/O plus a single-line synchronous `serve()` with no load proof or controller acceptance — is still present. Under the prior rubric that keeps a High finding open and caps the score at 74. This is a development-handoff assessment, not release approval.

---

## 2. Evidence classes (explicit separation)

### 2.1 Verified by execution during this review

- **CDL worst case, in memory, no files created:** `MAX_CDL_RANGES = 4096`, `MAX_CDL_ENTRIES = 4096`; alternating flag bytes (one range key change per byte) at 1 KiB / 4 MiB / 16 MiB. Results are in section 4.
- **Gates re-run after the late 17:49 edits** to `src/mesen_re/services.py` and `tests/unit/test_services.py`: `make unit-test coverage quality sca sast` and `uv lock --check`, all exit 0; exact counts in section 8. Caches/data were redirected to `/tmp/opencode/a12-reval*`; `find -newermt` and `git status` showed no repository writes from these runs.
- **Targeted unit tests:** handshake (wrong/empty token, startup failure), write opt-in, dot-ID rejection, pathological CDL ranges — all pass.
- **Job-index edge-case experiment** reproducing a queued job being pruned from the direct index under retention pressure (section 5).
- **NMI vector verification:** regenerated ROM bytes, vector `0x801A`, opcode `0x85` at file offset `0x1A`, SHA-1 comparison with the smoke ROM (section 6).

### 2.2 Verified by reading current source

- `src/server.py` CDL, handshake, session, write-gate, cap and stdio-loop code.
- `src/mesen_re/services.py` executor, deadline, admission, index and job status/cancel code.
- `src/bridge.lua` authentication, write gating, trace/savestate caps and CDL dump path.
- `src/test_server.py`, `tests/unit/test_services.py`, `tests/unit/test_make_test_rom.py`, `scripts/make_test_rom.py`.
- Stale-document claims in `docs/DECISIONS.md`, `docs/CHANGELOG.md`, `docs/REQUIREMENTS_TRACEABILITY.md` and `docs/reviews/A12-hardening-verification.md`.

### 2.3 Supplied evidence, read but not re-executed

- `/tmp/opencode/smoke-final-vectorfix.json`: `status: pass`, 45/45 checks, 0 failures, ROM SHA-1 `F50201B5E9387F4CFC0713A4DFAACD9727E069EB`. I did **not** run a real emulator; the smoke is accepted as supplied evidence. Its checked-clean checks include `trace_start`, `trace_list`, `trace_stop` with frame/clock metadata.
- `/tmp/opencode/gate-*.log` supplied logs were superseded by my own re-runs.

### 2.4 Inferred or unrun — do not count as proof

- 8-busy-session load test; `ping`/`session_status` responsiveness under a blocked bridge RPC; cancellation isolation across concurrent jobs.
- Real-emulator early/second connector, replayed `READY`, direct Lua write denial, write path with `MESEN_ALLOW_WRITES=1`, SPC tracing, 10,000 `trace_start`/savestate leak loops under a memory cap.
- Maximum-length `cdl_get`/`cdl_export` unit tests, concurrent cross-session exports, memory-ceiling test; maximum-case bridge/CDL timing on a real emulator.
- Parser fuzzing, interrupted SQLite transaction recovery, network-filesystem SQLite, global cross-session byte budget, canonical evidence manifest.
- Time-to-run claims for real CDL dumps: my experiments exercise Python summarization/serialization only, not Lua's 4 MiB per-byte `string.char` construction.

---

## 3. Finding-by-finding disposition

Severity labels are the baseline labels. "Closed" means independently re-measured in the current tree, not merely documented.

| ID | Baseline severity | Disposition | Verified evidence | Residual / decision |
| --- | --- | --- | --- | --- |
| A12-01 — unauthenticated loopback bridge | High | **Closed in source; negative runtime matrix incomplete** | Python generates a 32-byte token, sends it only in the child environment (`src/server.py:176`, `792-808`), accepts only exact `READY\t<token>` and emits only `AUTH_OK` (`src/server.py:178-205`). Lua sends `READY\t<token>`, requires exact `AUTH_OK`, rejects a second/unexpected reply and refuses any pre-auth command (`src/bridge.lua:12-24`, `155-170`, `1468-1476`). Targeted handshake tests pass. | Same-UID `/proc/<pid>/environ` access and loopback reachability remain deployment assumptions; real race/second-connector/replayed-`READY` negatives unrun. Accepted as mitigated. |
| A12-02 — session ID `"."`/`".."` escape | High | **Closed in source** | `re.fullmatch` plus explicit `"."`/`".."`/doubled-dot rejection (`src/server.py:557-570`); named roots resolved under `MESEN_STATE_DIR/sessions` with strict parent and final-component symlink checks (`src/server.py:765-770`); targeted negative test passes. | Parent-directory ownership/symlink still trusted as operator-controlled; no server-ownership assertion. Accepted residual. |
| A12-03 — global lock / synchronous stdio loop | High | **Still open (partially mitigated)** | New bounded executor: 4 workers, 64 queued, 1000 retained index, `put_nowait` rejection, cooperative 30 s deadline with `timed_out` event, direct index beyond project scan (`src/mesen_re/services.py:53-56`, `128-148`, `474-604`). Deadline, overflow, direct-index and retention tests pass. | **Open High:** plugin still owns one `threading.RLock` (`src/server.py:516`) and every legacy method holds it across bridge I/O (e.g. `cdl_export` at `1601-1655`); `serve()` is still one stdin line at a time (`2286-2337`); `RPC_TIMEOUT = 15.0` (`132`). Deadline is checkpoint-cooperative, not preemptive, and starts only when a worker dequeues. No load/cancellation-isolation test, no controller acceptance. Blocks approval. |
| A12-04 — CDL materialization / unbounded response | High | **CLOSED — independently re-measured** | `MAX_CDL_RANGES = 4096` (`src/server.py:59`); `_cdl_summary` coalesces runs, caps range dicts and increments an integer truncation counter while still counting every byte (`1474-1536`); `cdl_get` returns bounded `summary_ranges` plus `summary_ranges_truncated` (`1563-1595`); `cdl_export` writes bounded summary plus `summaryRangesTruncated` through temp + flush + fsync + `os.replace` (`1597-1655`). Worst-case numbers in section 4. | Response budget is still post-serialization (`2263-2272`), export still buffers 16 MiB raw + ~22 MB JSON rather than streaming, and maximum-length/concurrent-export tests are absent. None reopens the High because all maxima are now finite and measured. |
| A12-05 — trace/savestate/native trace bounds | High | **Closed in source; leak tests unrun** | Python rejects a 9th generic trace/savestate before bridge I/O (`src/server.py:62-63`, `1785-1786`, `1443-1444`); Lua caps active/instruction traces and savestates at 8, savestate at 4 MiB and 16 MiB total, read windows at 256 (`src/bridge.lua:25-30`, `675-716`, `1102-1107`, `1147-1213`, `1287-1306`). `TraceManager` caps events/artifacts with `dropped_events` and atomic publication. Supplied smoke exercised trace start/list/stop. | 10,000-call leak tests and a real-emulator memory-cap long trace unrun. Schema still advertises `max_events` to 100000 and `count_only` while only `fail_closed` is implemented (`src/mesen_re/mcp/tools.py:491-494`). Accepted with verification gap. |

### New or changed issues introduced/left by the late edits

| ID | Severity | Finding | Evidence |
| --- | --- | --- | --- |
| A12-R1 | Medium | **A still-queued job can lose its direct index entry under retention pressure.** `_remember_job` marks jobs inactive at submission and only marks them active in `_run_job`; pruning at `src/mesen_re/services.py:517-525` removes inactive entries, so a queued job may be pruned before execution. `analysis_job_status(job_id=...)` then falls back to a 200-project scan (`474-490`). | Reproduced in memory: with 4 active jobs, one queued job and retention pressure, the queued ID was absent from `facade._jobs`; with `list_projects` returning no projects, status raised `missing_analysis_project`. With <=200 projects the scan hides the defect, which is why the existing retention test passes. |
| A12-R2 | Low | **Deadline clock excludes queue wait and is checkpoint-only.** `started = time.monotonic()` is set in `_run_job` (`534`), not in `_submit_job`; a job may wait in the 64-deep queue indefinitely relative to its 30 s budget, and a long single compute call cannot be preempted. Status is `failed` with error code `timeout` and event `timed_out` rather than a distinct terminal status. | Source read; deadline test verifies the post-work timeout path but not queue-time accounting or preemption. |
| A12-R3 | Low | **Docs contradict current source.** `docs/DECISIONS.md:127-134` says per-job deadlines and a server-level job runner are not implemented; `docs/CHANGELOG.md:70` says all A12 High findings are uncleared; `docs/REQUIREMENTS_TRACEABILITY.md:38-39,45` says no deadlines/job runner and A12-04 open; `docs/reviews/A12-hardening-verification.md:14-15` says A12-03/A12-04 open. | Source now implements these controls. Documentation was last edited before the late fixes. This is an evidence-honesty residual, not a runtime defect. |
| A12-R4 | Low | **Export durability is atomic but directory entry is not fsynced**; response budget remains post-serialization; no maximum-length or concurrent-export test. | `src/server.py:1636-1647`, `2263-2272`; source read and section 4 experiment. |

---

## 4. A12-04: re-audit detail

### 4.1 What actually changed

- `MAX_CDL_RANGES = 4096` (`src/server.py:59`).
- `_cdl_summary` (`1474-1536`) keeps at most 4096 coalesced range dicts. Once the cap is reached, each additional run change increments `ranges_truncated` (a single int) instead of appending a dict. `entries` remain separately capped by `retain_entries` (4096 for `cdl_get`, 0 for export). Counts are accumulated for **every** byte before any cap decision.
- `cdl_get` (`1563-1595`) returns `summary_ranges` and `summary_ranges_truncated`, with `entries_truncated` for the entry cap.
- `cdl_export` (`1597-1655`) validates a safe `output_name`, reads at most 16 MiB in 4 MiB bridge chunks, summarizes with `retain_entries=0`, writes JSON to `state_dir/cdl-exports` via an exclusive temp file, `flush()`, `os.fsync()`, `os.replace()`, and returns only metadata plus counts and truncation flags.

### 4.2 Read-only worst-case experiment (executed)

Synthetic alternating byte values `1,2,1,2,...` force a new range key on every byte — the adversarial pattern that previously produced millions of dicts. No files were written.

| Window | Range dicts | `ranges_truncated` | Counts (code/data/covered) | `cdl_get` JSON bytes | Export JSON bytes | Python summary time |
| --- | ---: | ---: | --- | ---: | ---: | ---: |
| 1 KiB | 1,024 | 0 | 512 / 512 / 1,024 | 184,375 | 92,554 | 0.003 s |
| 4 MiB (legal `cdl_get` max) | 4,096 | 2,095,104 | 2,097,152 / 2,097,152 / 4,194,304 | 743,508 | 5,963,169 | 4.21 s |
| 16 MiB (legal export max) | 4,096 | 8,386,560 | 8,388,608 / 8,388,608 / 16,777,216 | 743,512 | 22,740,388 | 16.78 s |

Comparison with the prior report's measured 4,194,304 and 16,777,216 range dicts, ~451 MB rejected JSON, ~1.85 GB export JSON and ~14.4 GB peak RSS: the per-byte materialization is **genuinely bounded**, not merely hidden by a response check.

- **Counts fidelity:** exact for all bytes in the adversarial pattern; `coveredBytes`, `codeBytes`, `dataBytes` all match half/full totals. `jumpTargetBytes`/`subEntryPointBytes` derive from the same per-byte flags, and NES CHR uses only `drawnBytes`/`coveredBytes` so drawn tiles are never counted as executed code.
- **Response size:** worst `cdl_get` response is ~0.74 MB, well below `MAX_JSONRPC_RESPONSE_BYTES = 16 MiB` (`src/server.py:66`).
- **Export size:** bounded by 16 MiB raw, ~22.3 MB base64 plus ~0.4 MB bounded summary = ~22.7 MB measured. The 16 MiB response budget does not apply to the artifact, but the artifact itself is finite.
- **Atomicity/path safety:** exclusive `xb` temp creation prevents symlink/hardlink clobber; `os.replace` is atomic; `output_name` is restricted to `[A-Za-z0-9_.-]{1,64}` with no separators, so even `".."` becomes a plain `...json` filename inside `cdl-exports`. Target roots come from the server-owned state directory, not tool input.
- **Residual:** export still holds raw chunks and a full base64/JSON string (finite O(16 MiB), not streamed), and the global plugin lock is held across the whole operation — relevant to A12-03, not a re-opening of A12-04.

---

## 5. A12-03: re-audit detail

### 5.1 Verified improvements (execution and source)

- 4 daemon workers created lazily; bounded `queue.Queue(maxsize=64)` with `put_nowait`; overflow marks the DB job failed with `resource_limit_exceeded` and raises to the caller (`src/mesen_re/services.py:494-505`, `577-604`); the queue-overflow unit test passes.
- 30 s cooperative deadline via `check_cancel()`, checked at work checkpoints and after `work()` returns; timeout raises contract `timeout`, records `timed_out`, and leaves status `failed` with error code `timeout` (`527-575`); deadline unit test passes.
- Cancellation is DB-backed (`ProjectStore.request_cancel`) and re-checked by `check_cancel()`; cancellation unit test passes.
- Direct job-id index (`_jobs`) with 1000-entry retention makes status/cancel work beyond the 200-project scan; direct-index and retention unit tests pass.
- The four `create_job` paths (`function_analyse`, `ir_generate`, `decompile_function`, `coverage_merge`) each invoke `check()` inside `work`; large results stay in worker threads rather than the stdio loop.

### 5.2 Why A12-03 remains open High

- `MesenPlugin.lock` is still a single `RLock` (`src/server.py:516`), and legacy methods hold it across bridge I/O. A 16 MiB `cdl_export` holds it for four bounded bridge dumps plus ~17 s of measured Python summarization; `frame_advance` up to 300 frames and memory dumps up to 1 MiB likewise serialize all sessions.
- `serve()` still consumes one stdin line at a time (`src/server.py:2286-2337`); there is no per-session lock or non-blocking metadata path. `ping` and `session_status` can be delayed by any slow legacy RPC (socket timeout 15 s at `src/server.py:132`).
- Deadline is cooperative and checkpoint-based: a single long compute call inside `work()` cannot be interrupted, and queue wait is not counted (A12-R2).
- No 8-session load test, no cancellation-isolation test, no controller acceptance of the documented residual. Prior report's "no load proof" remains true. Load responsiveness is **inferred from code structure**, not proven.
- Stale docs (A12-R3) make the implementation state contradictory; documentation claims were not credited.

### 5.3 New Medium finding (executed)

A12-R1 was reproduced with the real facade under simulated retention pressure: a queued job's ID was pruned from `_jobs` before execution, and with the project scan unavailable `analysis_job_status(job_id=...)` raised `missing_analysis_project`. The existing retention test waits for each job to become terminal before submitting the next, so it does not cover this state. Impact is status/lookup correctness under a specific high-job-churn condition, not confidentiality or arbitrary code execution; Medium, not High.

---

## 6. A12-01 / A12-02 / A12-05 and NMI vector reconfirmation

- **Handshake:** Python expects exactly `READY\t<token>` and responds only `AUTH_OK` before closing the listener (`src/server.py:194-204`). Lua reads one line, requires `AUTH_OK`, rejects any second/unexpected response and rejects commands before authentication (`src/bridge.lua:155-170`, `1468-1470`). Targeted tests `test_startup_ready_and_failure_modes` and `test_startup_authenticates_the_lua_bridge` pass.
- **Writes:** Lua refuses `MEMORY_WRITE`/`CPU_STATE_SET` unless `MESEN_ALLOW_WRITES=1` (`src/bridge.lua:1349-1380`); Python independently gates them (`src/server.py:572-576`, `1817`, `1841`); `test_state_writes_require_explicit_opt_in` passes.
- **Session root:** dot IDs and path separators/doubled dots rejected (`src/server.py:562-567`); strict parent and symlink checks on named roots (`765-770`); `test_named_session_ids_cannot_escape_the_state_root` passes.
- **Caps:** Python 8 generic traces / 8 savestates; Lua 8 active traces / 8 instruction traces / 8 savestates, 4 MiB per savestate, 16 MiB total, 256-entry read windows; `TraceManager` event/artifact caps and drop counters. Structural caps confirmed by reading; leak tests unrun.
- **NMI vector fix (executed):** `scripts/make_test_rom.py:61` writes NMI `0x801A`; `tests/unit/test_make_test_rom.py:10-18` asserts `(NMI, RESET, IRQ) == (0x801A, 0x8000, 0x8000)` and byte `0x85` at the mapped offset. I regenerated `build()`, confirmed vector bytes `0x85 0x00`, byte-for-byte equality with `/tmp/opencode/mcp-instr-test.sfc`, and SHA-1 `f50201b5e9387f4cfc0713a4dfaacd9727e069eb`, matching the supplied smoke report's `rom_info.fileSha1Hash`. The vector now points at the `STA $00` opcode rather than a non-instruction boundary.

---

## 7. Gates and commands executed

| Command / action | Result |
| --- | --- |
| `make unit-test` (re-run after late edits) | PASS: `Ran 146 tests ... OK` (`src/`) and `Ran 234 tests ... OK` (`tests/`). |
| `make coverage` (re-run) | PASS: `TOTAL 11398 statements, 1351 missed, 88.15%`; `fail_under = 80`. |
| `make quality` (re-run) | PASS: Ruff lint, mypy `Success: no issues found in 50 source files`, Ruff `B` checks. |
| `make sca` (re-run) | PASS: `No known vulnerabilities found`; locked dev dependencies audited. |
| `make sast` (re-run) | PASS: no medium/high Bandit findings; seven warning lines for five reviewed `nosec B608` suppressions in `src/mesen_re/storage/store.py`. |
| `uv lock --check` | PASS: lockfile current. |
| Targeted handshake/write/session/CDL tests | PASS (5 named tests, one class correction after initial loader error). |
| In-memory CDL alternating-flag experiment | 4,096 ranges at both 4 MiB and 16 MiB; counts exact; ~0.74 MB `cdl_get` JSON; ~22.7 MB export JSON. |
| In-memory job-index experiment | Reproduced A12-R1 (`missing_analysis_project` for a pruned queued job). |
| ROM regeneration/hash check | Vector `0x801A`, opcode `0x85`, byte-identical to smoke ROM, SHA-1 matches supplied smoke record. |
| Supplied real-emulator smoke JSON | Read only: `status: pass`, 45/45 checks, 0 failures; **not re-executed here**. |

All gate invocations used `PYTHONDONTWRITEBYTECODE=1` and redirected coverage/Ruff/mypy data to `/tmp/opencode/a12-reval*`; no repository file was modified by them.

---

## 8. Minimum remaining work to reach COMPLETE

1. **Close A12-03 (mandatory High):** introduce per-session locks or a non-blocking metadata path so `ping`/`session_status` are not serialized behind bridge I/O or exports; avoid holding the global lock across `cdl_export`/DB/file work; add an 8-busy-session responsiveness test and a concurrent-job cancellation-isolation test. Alternatively, obtain and record explicit controller acceptance of the legacy synchronous path — none exists in the tree.
2. **Fix A12-R1 (Medium):** do not prune index entries for jobs that are still `queued`; mark queued jobs active at submission or protect queued entries during retention pruning, so `analysis_job_status(job_id=...)` remains resolvable without an `analysis_id`.
3. **Harden deadline honesty (Low):** start the deadline clock at submission or account for queue wait; document that deadline checks are cooperative checkpoints, not preemption; consider a distinct terminal status for timeout.
4. **Align documentation (Low):** update `docs/DECISIONS.md` D-011, `docs/CHANGELOG.md`, `docs/REQUIREMENTS_TRACEABILITY.md` and `docs/reviews/A12-hardening-verification.md` to match the current executor and the now-closed A12-04; correct the `instruction_trace_start` schema's over-advertised `max_events`/`count_only`.
5. **Complete baseline negative evidence if release approval is sought:** maximum-length/concurrent CDL tests, real-emulator auth race and direct-write denial, leak loops under a memory cap, parser fuzz, interrupted-transaction recovery, global cross-session budget and evidence manifest.

---

## 9. Final rationale

A12-04 is no longer hypothetical or merely documented: the adversarial input that previously generated millions of dicts now yields exactly 4096 range dicts, exact counts, a sub-megabyte `cdl_get` response and a ~22.7 MB bounded export with atomic publication. A12-01, A12-02 and A12-05 remain closed in source with targeted tests passing, and the NMI vector regression is genuine and hash-matched to the supplied smoke ROM. All local gates were re-executed after the last edits and pass.

However, A12-03's essential architectural condition is unchanged, its load claims are inferred rather than proven, and the late executor changes introduced one reproducible Medium status-lookup defect plus stale evidence claims. Under the A12 rubric an open High caps the score at **74** and the verdict must be **BLOCKED**. No release, tag, push, PR or publication is authorised by this report.

---

## Addendum — 2026-11-28: post-report recheck of A12-R1 only

**Scope:** only the changes made after the report above: `_remember_job`/`_run_job`/`_submit_job` in `src/mesen_re/services.py` and the new `tests/unit/test_services.py::test_queued_job_survives_retention_pressure`. No other finding was reopened; A12-03 was checked for an intended change and none exists, and no controller acceptance was created or inferred. The body above is retained; this addendum supersedes only its A12-R1 disposition and score line.

### Verified by execution

| Command / probe | Result |
| --- | --- |
| `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:.:tests python3 -m unittest -v unit.test_services.ServiceTests.test_queued_job_survives_retention_pressure` | `... ok` (`Ran 1 test`, `OK`). |
| `python3 -m unittest discover -s tests -p 'test_*.py'` | `Ran 235 tests ... OK` (matches the supplied new count; was 234). |
| `make unit-test coverage quality sast` with coverage/Ruff/mypy caches redirected to `/tmp/opencode/a12-r1-*` | exit 0; `Ran 146 ... OK` and `Ran 235 ... OK`; authoritative final coverage rerun `/tmp/opencode/gate-coverage-final3.log` reports `TOTAL 11408 statements, 1351 missed, 88.16%` (my earlier 1353/88.14% reading was a rerun timing/coverage-cache artifact, not a source change); Ruff/mypy (`50 source files`) and Bandit no medium/high. |
| Replay of the **exact prior A12-R1 failure-mode probe** against current source: queue maxsize 1, `_MAX_RETAINED_JOB_INDEX=4`, 4 blocking active jobs, one queued job, three rejected overflow submissions, `list_projects` patched to `{"items": []}`, `analysis_job_status(job_id=<queued_id>)` with no `analysis_id` | Before the fix this raised `missing_analysis_project: unknown job`; now the queued ID is present in `_jobs` with `{'queued': True, 'active': False}`, status returns `queued` with a matching `job_id`. Re-run after the final cosmetic `current`/`entry` rename in the `finally` block with the same result. |
| Retention/pinning probe under the same patched cap | Under pressure: index size 6 = 4 active + 1 queued + 1 prunable; after release and 8–10 subsequent completed submissions: index size 4, 0 active, 0 queued, and the previously queued entry pruned once terminal. |

### Verified by reading

- `_remember_job` (`src/mesen_re/services.py:517-537`) preserves an existing entry instead of overwriting it, creates new entries with `queued=True`, and skips candidates where `active` or `queued` is true.
- `_run_job` (`:554-558`) sets `active=True, queued=False` at dequeue; its `finally` clears `active` only (`:585-589`), leaving the finished entry prunable.
- `_submit_job` (`:603-607`) clears `queued=False` before a `queue.Full` failure is recorded, so rejected jobs are immediately prunable.
- Pinned entries are structurally bounded by the 4 workers and 64-slot admission queue; finished/rejected entries remain prunable on subsequent submissions. No unbounded-retention or leak path was introduced.

### Revised disposition and decision

- **A12-R1 — CLOSED.** The reproduced `missing_analysis_project` failure no longer occurs, the regression test covers it, and retention remains bounded. No new High or Medium issue was found in the changed code.
- All other findings are unchanged. In particular **A12-03 remains an open High** (global `RLock`, synchronous `serve()`, no load proof or controller acceptance), and the stale documentation/residual verification gaps in the body remain.
- **Final verdict: BLOCKED. Score: 74/100** (unchanged, because the A12 cap applies to the still-open A12-03). The uncapped evidence score rises from 88 to **90** (correctness 19, completeness 18, safety 18, determinism 14, evidence honesty 11, testability 10); approval still requires >=90 *and* no open High.
- Only `docs/final/A12-revalidation.md` was edited by this recheck; no commit, push, tag, release or PR was performed.

---

## Addendum — 2026-11-28: independent post-fix A12-03 closure re-audit

**Scope and authority.** This addendum is the current A12 disposition for the
working tree after the fixes made in response to the first post-fix re-audit.
The historical report body and the 2026-11-28 A12-R1 addendum are retained as
provenance. Lines 210–212 above were correct for their tree but are
**superseded** by this addendum. This is an independent re-audit, not a
controller/release approval.

### Fixes verified

- **F1 — inline status bridge coupling: CLOSED.** `MesenPlugin.status_snapshot()`
  (`src/server.py:961-1003`) takes `session.lock.acquire(blocking=False)`,
  performs no `bridge.call`, and reports `state="busy"` when the lock is held.
  `session_status` maps to that method (`src/server.py:2300`) while the legacy
  Python `status()` remains bridge-backed (`src/server.py:949-959`). Re-run
  `test_status_snapshot_is_non_blocking_and_never_calls_the_bridge` and
  `test_serve_answers_status_and_ping_while_a_real_session_lock_is_held`: both
  `OK`.
- **F2 — global lock in RE instruction tracing: CLOSED.**
  `_trace_command` now uses `plugin._locked_session({"session": session.id})`
  (`src/mesen_re/services.py:1287-1297`); the command uses the session object
  yielded by that context manager. No `plugin.lock` alias remains in `src/`.
  Re-run `test_trace_commands_use_session_lock_without_holding_global_lock`:
  `OK`.
- **F5 — export/CDL serialization: CLOSED for `cdl_export`.** Summarization,
  encoding, and atomic file writing remain outside the session lock; `cdl_get`
  stays bounded and session-local.
- **A11 schema finding — CLOSED in source.** `instruction_trace_start` now
  advertises `max_events` 1..1024/default 1024 and only `drop_policy="fail_closed"`;
  the facade validates `max_events` and derives trace capacity from it.

### Authoritative local evidence

| Gate | Result |
| --- | --- |
| `make unit-test` | `Ran 149 tests ... OK` (`src/`) and `Ran 239 tests ... OK` (`tests/`) in `/tmp/opencode/gate-unit-final.log`. |
| `make coverage` | `TOTAL 11495 statements, 1364 missed, 88.13%`, `fail_under = 80`, in `/tmp/opencode/gate-coverage-final.log`. |
| `make quality`, `make sca`, `make sast`, `uv lock --check` | All pass; logs `/tmp/opencode/gate-{quality,sca,sast,lock}-final.log`. |
| Real-emulator smoke | `/tmp/opencode/smoke-final.json`: `status: pass`, 45/45 checks, ROM SHA-1 `F50201B5E9387F4CFC0713A4DFAACD9727E069EB`. |

### Current disposition

- **A12-03 — CLOSED.** The two defining High conditions (global lock across
  bridge I/O and an inline metadata path that could block on session I/O) are
  removed. Per-session locks, short registry lookup, bounded 8-worker dispatch,
  non-blocking snapshot status, and session-locked trace commands are all in
  source and covered by executable regressions.
- **A12-04 — CLOSED** as recorded in the body and A12-R1 addendum.
- **Score: 93/100** (Correctness 19, Completeness 19, Safety 19, Determinism 14,
  Evidence honesty 12, Testability 10). No open High or Critical finding remains
  under the A12 rubric.
- **Not release approval.** The following residuals remain honestly recorded and
  are not represented as closed: no external MCP host/client acceptance record (not game-controller input)
  for pipelined id-matched out-of-order replies (Medium); no sustained
  real-emulator eight-session load/throughput run (Medium); maximum-length CDL
  bridge, concurrent-export, and peak-RSS evidence (Medium); no RE performance
  baseline (Low); and a narrow trace-manager cache lifecycle edge case after
  session-id reuse (Low). The command now uses the yielded session object, but
  cached managers are not purged on session shutdown. The user has since
  deferred external/human acceptance: it is evaluated over time with defects
  fixed as they arise and is not a gate for these changes. This does not alter
  the independent A12-03 disposition or claim release approval.
- Current-facing documentation has been reconciled with this disposition;
  historical reports remain unchanged as provenance. No commit, push, tag,
  release, PR, or publication was authorised or performed.
