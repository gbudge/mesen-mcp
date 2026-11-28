# A11 post-fix revalidation (independent acceptance review)

**Date:** 2026-11-28  
**Reviewer:** independent A11 follow-up subagent  
**Repository:** `/home/budgeg/build/mesen-mcp`  
**Baseline:** HEAD `dde087188eb314a2dd6f78a60600d29f51d871c2` (`main`, no tags, no ahead/behind). Working tree is uncommitted and contains pre-existing modifications/untracked deliverables.  
**Exclusive writable artifact:** this file only. No source, config, test, Makefile, README, historical report, git state, or release/publish operation was changed by this review.

## 1. Verdict and score

**Verdict: INCOMPLETE — 88/100.**

| Category | Weight | Score | Independent rationale |
| --- | ---: | ---: | --- |
| Correctness | 20 | 19 | Current gates pass with the new tests (146 `src/` + 234 `tests/`), 82 unique tools and facade bindings verified, ROM vector regression and smoke-ROM hash verified, CDL bound algorithm verified at maximum pathological input. Residuals: cooperative/coarse job deadline, trace schema over-advertisement, no max-size bridge integration proof. |
| Completeness | 20 | 17 | All 43 RE tools, 82-tool inventory, A12 final report and post-fix CDL/job executor are present. Still incomplete: REQ-029 release/architecture approval, A12-03 global/per-session isolation and load evidence, global cross-session budget, SPC runtime proof, non-SNES RE decoders and external symbol adapters. |
| Safety | 20 | 18 | A12-04's unbounded CDL materialization is materially fixed in source (4096-entry/4096-range caps and atomic export), and the job queue/workers/index are bounded. Still open: legacy global `RLock`, one-line synchronous `serve()`, cooperative-only deadline, post-serialization response cap, unrun load/negative tests, and a 17 s worst-case CDL summary under the global lock. |
| Determinism | 15 | 14 | Frame-based stepping, canonical JSON/encodings, fail-closed capture checks and exact frame/hash smoke metadata remain intact. Stale ROM-vector documentation is an evidence problem, not an observed behavioural regression. |
| Evidence honesty | 15 | 10 | Core claims are reproducible, but current docs still carry stale test/coverage counts, stale NMI vector `0x801B`, stale smoke details, stale "A12 report pending / High findings uncleared / A12-01 pending / A12-04 open" claims, and the A12 report predates the fixes it judges. No universal-determinism or release claim was found. |
| Testability | 10 | 10 | Every named local gate was re-run successfully with exact observed counts; logs are retained outside the repo. Deterministic unit regressions cover the new CDL, job and ROM fixes. |
| **Total** | **100** | **88** | Materially stronger than the 88-point A11 revalidation baseline, but stale evidence and an unapproved A12-03 residual keep acceptance incomplete. |

This is **INCOMPLETE**, not **BLOCKED**: validation was fully feasible and was performed. The remaining work is internal implementation/revalidation/documentation, not an external impossibility. This verdict does **not** grant release approval.

## 2. Disposition of A11 M3 and the A12 findings

M3 was "absent/uncured A12 evidence". The evidence gap is now partly filled but **not cured to the COMPLETE bar**:

| Item | Current disposition | Basis |
| --- | --- | --- |
| A12 final report exists | **Present but historical** | `docs/final/A12-final-report.md` exists and says `BLOCKED — release approval is withheld`, 74/100. Its mtime is 17:41; subsequent source/test fixes are at 17:42–17:49. It is evidence of the pre-fix state, not post-fix approval. |
| A12-04 CDL materialization / unbounded response | **Source-level High finding materially fixed; independent re-approval absent** | `src/server.py:59,1474-1536,1583-1595,1625-1654` adds `MAX_CDL_RANGES = 4096`, bounded `entries`, `summary_ranges_truncated`, `entries_truncated`, and temp+fsync+atomic-rename export. My maximum-path in-memory experiment produced 4096 ranges, 743,414 JSON bytes for a 4 MiB `cdl_get`-shaped result and a 22,740,388-byte 16 MiB export document, versus the prior 451 MB / ~1.85 GB / ~14.4 GB RSS result. No concurrent/max-size bridge test was executed, and the generic response cap is still post-serialization. |
| A12-03 global lock / synchronous loop / job deadline | **Partially mitigated, still residual** | `src/mesen_re/services.py:53-56,142-147,494-604` adds 4 daemon workers, queue 64, retained index 1000, direct job lookup and a cooperative 30 s `timeout` check. However `src/server.py:515` still has one `RLock`, `serve()` still processes one stdin line at a time (`src/server.py:2286-2337`), there are no per-session locks or non-blocking dispatch, no 8-busy-session load proof, and job work functions call `check()` only at coarse points (e.g. `services.py:1673-1704`). My 16 MiB worst-case CDL summary took ~17 s while holding the plugin lock. |
| A12-05 trace/savestate bounds | **Code-level caps remain; evidence gaps remain** | Python/Lua caps unchanged; schema still advertises `max_events` up to 100000 and `drop_policy: count_only` (`src/mesen_re/mcp/tools.py:491-494`) while `services.py:1300-1316` implements only `fail_closed` with a lower effective cap. 10,000-call leak and real long-trace memory-cap tests remain unrun. |
| A12-01/A12-02 | **Mitigated in source, not release-approved** | Token handshake and dot-ID/session-root checks remain present as described in the A12 report; live race/second-connector, replay, direct-write and parent-symlink negatives were not executed in this review. |
| Other residuals | **Accepted only for development handoff** | Global cross-session byte/job budget absent, evidence manifest absent, signal shutdown still immediate, `str(exc)` client errors, no session column in the analysis store. |

**Conclusion:** A12-04 is no longer a demonstrated multi-hundred-MB/GB materialization defect in the current code, but A12-03 and the missing post-fix independent approval still force **INCOMPLETE**. The A12 report's own verdict must not be represented as cleared; it must be superseded by a new revalidation or explicitly accepted by the controller.

## 3. Evidence classes

### 3.1 Verified by execution in this review

Logs are under `/tmp/opencode/a11post-*.log`; coverage data was redirected to `/tmp/opencode/a11post.coverage` so the repository was not modified by coverage.

| # | Command / procedure | Observed result |
| --- | --- | --- |
| E01 | `uv lock --check` | Exit `0`: `Resolved 40 packages in 0.62ms`. |
| E02 | `make unit-test` | Exit `0`; `Ran 146 tests` (`src/`) `OK`; `Ran 234 tests` (`tests/`) `OK`. These are two separate suite totals. |
| E03 | `COVERAGE_FILE=/tmp/opencode/a11post.coverage make coverage` | Exit `0`; `TOTAL 11398 statements, 1351 missed, 88.15%`; `16 files skipped due to complete coverage`; gate `fail_under = 80`. |
| E04 | `make quality` | Exit `0`; Ruff `E4,E7,E9,F` passed; mypy `Success: no issues found in 50 source files`; Ruff `B` passed. |
| E05 | `make sca` | Exit `0`; `No known vulnerabilities found`; `PASS: locked development dependencies audited`. |
| E06 | `make sast` | Exit `0`; no medium/high Bandit findings; seven `nosec B608` warnings on four `store.py` lines. |
| E07 | Python introspection with `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:.` | `server.TOOLS` 82 names/82 unique; `RE_TOOLS` 43; `re_mcp.TOOLS` 82; facade missing bindings `[]`; all RE names present in server registry. |
| E08 | In-process stdio probe (`initialize`, notification, `ping`, `tools/list`, unknown `tools/call`) | Four JSON lines for five requests; ids `[1,2,3,4]`; `serverInfo {"name":"craft-anything-mesen","version":"0.2.0"}`; 82 unique tools; unknown call returned `isError: true`; no non-JSON stdout. |
| E09 | `scripts.make_test_rom.build()` compared with `/tmp/opencode/mcp-instr-test.sfc` | Both SHA-256 `2cf84d56ece7ab388de5ee1cbfaa246695450db7425dcce06954fb252634f90b`; 32,768 bytes; regression test asserts NMI `0x801A` and `STA $00` opcode. |
| E10 | Read-only in-memory `_cdl_summary` experiment using alternating flag bytes | 4 MiB: 4096 ranges, 2,095,104 truncated, 4096-entry `cdl_get` shape 743,414 JSON bytes (<16 MiB), ~4.2 s. 16 MiB export shape: 4096 ranges, 8,386,560 truncated, 22,740,388 JSON bytes, ~17 s. |
| E11 | `docker compose -f docker-compose.yml config --quiet` | Exit `0`. No image build or container start was performed. |
| E12 | `git status --short`, `git rev-parse HEAD`, `git tag --list`, `git branch -vv` | Uncommitted modified/untracked tree preserved; HEAD `dde0871`; no tags; `main` not ahead/behind. |

### 3.2 Verified by reading source, tests and supplied artifacts

- `src/server.py:1473-1655`: bounded CDL summary/export, truncation counters, export confinement, fsync and `os.replace`. No arbitrary host path is accepted (`output_name` regex).
- `src/mesen_re/services.py:48-56,142-147,474-604`: bounded executor, direct job index lookup, queue-overflow `resource_limit_exceeded`, cooperative `timeout`, retained-index eviction.
- `src/test_server.py:1273-1282` and `tests/unit/test_services.py:486-609`: new regressions for pathological CDL ranges, cancellation, direct lookup, deadline, queue overflow and retention bound.
- `scripts/make_test_rom.py:61` and `tests/unit/test_make_test_rom.py:10-24`: valid NMI vector `0x801A`, `STA $00`, reset/IRQ `0x8000`, NMI enable and idle loop.
- `docs/final/A11-final-report.md`, `docs/final/A11-revalidation.md`, `docs/final/A12-final-report.md`: prior scores, historical verdicts and residuals.
- `docs/CONTRACTS.md`, `docs/ARCHITECTURE.md`, `docs/CAPABILITIES.md`, `docs/MCP_TOOLS.md`, `docs/REQUIREMENTS_TRACEABILITY.md`, `docs/VALIDATION_REPORT.md`, `docs/TESTING.md`, `README.md`, `AGENTS.md`, `docs/CHANGELOG.md`, `docs/engineering-report.md`, `docs/agents/A0-report.md`: deliverable set present; currency assessed in §5–6.
- Supplied `/tmp/opencode/smoke-final-vectorfix.json`: `status: pass`, 45/45 checks. Representative observed results include watch events 62 with `dropped_events: 0` at PC `0x801C` (the fixed NMI handler), breakpoint hit at frame 58, savestate restore to frame 145, P6 export at frame 146, held-frame stability before release, and both sessions shut down. **This artifact was read, not re-executed by me.** It contains no `instruction_trace_*` check; the five genuine SNES instruction steps remain evidence from the earlier A4 probe, not from this latest smoke artifact.

### 3.3 Inferred or explicitly unrun

- No real Mesen emulator process was launched by me; the passing smoke is supplied evidence only.
- No 8-busy-session load test, job-cancellation-under-load test, 10,000 trace/savestate leak test, memory-ceiling test, auth race/second-connector/replayed-`READY` test, direct Lua write-denial test, or `MESEN_ALLOW_WRITES=1` real write test.
- No SPC real-emulator instruction tracing; no arbitrary commercial-ROM, NES/PC Engine/GBA RE runtime, long-run performance, parser fuzz, interrupted SQLite transaction or network-filesystem SQLite validation.
- No maximum-length `cdl_get`/`cdl_export` through a live bridge, and no concurrent multi-session export test; E10 exercises the bounded algorithm only.
- No Docker image build, release, commit, push, tag, PR or publication.
- No measured RE decoder/analysis throughput baseline. `docs/baseline/A11-baseline-report.md:409-444` provides a repeated-measure protocol and a Phase 0 single-run gate table only.

## 4. Requirement coverage (independent grouping of REQ-001 … REQ-031)

| Requirements | Independent status | Evidence / residual |
| --- | --- | --- |
| REQ-001, REQ-002, REQ-003, REQ-004, REQ-005, REQ-006, REQ-008 | Implemented and locally verified | E01–E08; 39 legacy definitions kept authoritative, `merge_tools` appends 43 RE tools once; contracts/evidence kinds/capability advertisement present. Compatibility is local-harness only, not every MCP client version. |
| REQ-017, REQ-018, REQ-019, REQ-026, REQ-027 | Implemented and locally verified with scope limits | E02–E06, E09, E11 and supplied smoke artifact. Exact frames, watch callbacks, synthetic ROM, gates and stdio deployment present. Real smoke covers one synthetic SNES ROM; SPC/cross-console/universal determinism are not proved. |
| REQ-007, REQ-020, REQ-021 | Implemented with documented residuals | Session-local state roots, token auth and write opt-in are present in source; stdout purity verified by E08. Parent-`sessions` symlink/ownership and live auth race negatives remain unrun. |
| REQ-009, REQ-023 | Partial, improved | 43 jobs/tools and cancellable executor verified; bounded queue/deadline/index tests pass. Global `RLock`, synchronous `serve()`, no per-session locks, no load proof and coarse cooperative checks remain. |
| REQ-010–REQ-016 | Partial by documented design | SNES/SPC decoders, mapping, graphs/xrefs, symbols, IR and coverage exist and are tested; no Mesen-canonical disassembly, external symbol adapters, non-SNES RE decoders, source recovery or semantic-equivalence proof. |
| REQ-022, REQ-025 | Partial, materially improved | CDL range/entry caps and atomic export verified; post-serialization response cap, global cross-session budget and max-size integration proof remain. |
| REQ-024 | Partial | Versioned SQLite, WAL, confined artifacts and revisioning exist; no `session` column, no hostile-owner TOCTOU proof, no network-filesystem proof. |
| REQ-028 | Complete as historical independent evidence | A11 final (77/100), A11 revalidation (88/100), A12 final (74/100) and this revalidation exist. None grants release approval. |
| REQ-029 | **Blocked / not approved** | A12 final withheld approval; it predates the post-fix source and A12-03 remains unresolved. No controller acceptance record exists. |
| REQ-030, REQ-031 | Present, partially stale | A0 report and documentation set exist, but several final docs were last edited before the post-fix source/test changes and contain stale statuses and numbers (§6). |

## 5. Final deliverables check

| Expected deliverable | Present | Honest/current assessment |
| --- | --- | --- |
| Capability statement | Yes | `docs/CAPABILITIES.md` and `capabilities_get`; explicit unsupported sets and limitations. Counts are stale (below). |
| Repo changes | Yes | `git status` shows uncommitted modifications/untracked files; no commit/push/tag/PR/release. |
| 82-tool inventory | Yes | `docs/MCP_TOOLS.md`, `docs/CAPABILITIES.md`; E07/E08 confirm 82 unique names and 43 RE bindings. |
| Architecture | Yes | `docs/ARCHITECTURE.md`, `AGENTS.md`; layer/ownership model matches source, but job section and validation counts are stale. |
| Install/execution | Yes | `README.md`, `docs/TESTING.md`, `Makefile`, `Dockerfile`, `docker-compose.yml`; `docker compose config` verified. No full image build or setup rerun. |
| Validation/performance | Partial | `docs/VALIDATION_REPORT.md`, A11/A12 reports and E01–E11 give strong local validation; performance contains only a protocol and single-run Phase 0 gate table, no RE throughput baseline. Recorded counts are stale. |
| Independent score | Yes | Prior scores 77/100, 88/100 and A12 74/100 exist; this report supplies the post-fix score. A12 has not been re-approved after the fixes. |
| Requirements traceability | Yes, stale | `docs/REQUIREMENTS_TRACEABILITY.md` was last edited at 17:39, before the 17:42–17:49 fixes; it still marks A12 evidence absent and High findings uncleared. |
| Limitations | Yes | `docs/CAPABILITIES.md`, `docs/VALIDATION_REPORT.md`, `AGENTS.md`, A12 report are explicit about SPC, CDL, save-state, canonical-API and release limits. |
| Blockers | Yes, stale | Final reports and CHANGELOG list blockers; current status differs (§6). |
| Explicit COMPLETE/INCOMPLETE/BLOCKED | Yes | A11: `INCOMPLETE`; A11 revalidation: `INCOMPLETE`; A12: `BLOCKED`; this report: `INCOMPLETE`. |

## 6. Findings

### F1 (MAJOR) — stale numeric and ROM evidence in the "final" documentation

The current tree passes **146 `src/` + 234 `tests/`** tests and **88.15%** coverage (`11398` statements, `1351` missed). The following still claim the earlier **145 + 228** and **87.82%** (`11334`/`1380`): `AGENTS.md:90`, `README.md:428-429`, `docs/VALIDATION_REPORT.md:18-21,28-29,100`, `docs/TESTING.md:41-42,63`, `docs/ARCHITECTURE.md:158-160`, `docs/CAPABILITIES.md:150-152`, `docs/CHANGELOG.md:39,59-60`, `docs/engineering-report.md:31-32,47`, `docs/REQUIREMENTS_TRACEABILITY.md` (multiple rows), `docs/agents/A0-report.md:71-73`, and `docs/final/A12-final-report.md:105-106`.

`docs/REQUIREMENTS_TRACEABILITY.md:35`, `docs/VALIDATION_REPORT.md:36` and `docs/TESTING.md:102` still say NMI vector `0x801B`; the current generator and regression use `0x801A`. `docs/VALIDATION_REPORT.md:41-62` describes older smoke values (248 watch events, frames 159/160) while the latest supplied vector-fix artifact shows 62 events, restore frame 145 and export frame 146. `docs/MCP_SCHEMAS.md:342-343` omits the new `summary_ranges_truncated` field. These are evidence-honesty defects even though the underlying executable gates pass.

### F2 (MAJOR) — A12 status claims are stale and no post-fix approval exists

`docs/REQUIREMENTS_TRACEABILITY.md:45` says no A12 final report exists; `docs/CHANGELOG.md:69-70` says it is pending and all A12 High findings are uncleared, including A12-01 pending and A12-04 open; `REQ-022` still calls A12-04 open. The A12 report itself exists but predates the CDL/job fixes and remains `BLOCKED`. There is no new independent sign-off after those fixes and no controller acceptance of A12-03. A reader cannot treat any of these as a current approval statement.

### F3 (MAJOR) — A12-03 remains a documented, unproven availability/isolation residual

The new executor bounds RE jobs, but the legacy plugin still serializes all tools under one `RLock` and `serve()` handles one line at a time. The 30 s deadline is cooperative and effective only where work calls `check()`; long monolithic calls are not interrupted. My worst-case CDL summary took ~17 s for 16 MiB, still inside the plugin lock. No 8-session load test or cancellation-isolation test was run. This is not a newly introduced High defect, but it prevents full release acceptance and any responsiveness claim.

### F4 (MINOR) — CDL fix is algorithmic/unit-verified, not maximum-path integration-verified

The unit test `test_cdl_summary_bounds_pathological_ranges_without_losing_counts` verifies the cap on 4104 bytes, and E10 verifies the algorithm at legal maximum sizes. No test drives `cdl_get(length=4194304)` or a 16 MiB `cdl_export` through the bridge, checks peak RSS, or exercises concurrent exports in two sessions. The generic 16 MiB JSON-RPC budget is still checked after serialization.

### F5 (MINOR) — trace schema over-advertises implementation

`instruction_trace_start` advertises `max_events` up to 100000 and `drop_policy: count_only` (`src/mesen_re/mcp/tools.py:491-494`), but `src/mesen_re/services.py:1300-1316` permits only `fail_closed` and uses a lower effective `DEFAULT_MAX_EVENTS`. This can cause a client to request supported-looking behaviour that fails closed.

### F6 (INFO) — overclaiming check

No universal emulator determinism, canonical Mesen disassembly, native `TraceRow`, SPC runtime proof, source-recovery equivalence, release approval, tag, push or PR claim was found in current docs. `docs/VALIDATION_REPORT.md` correctly labels its PASS as local gates only. The problem is stale *under*-statement of fixed findings and stale counts, not a claim that release approval was granted.

## 7. Minimum path to COMPLETE

1. Re-run the A12 review against the current tree and issue an explicit post-fix disposition, or record controller acceptance of the remaining A12-03/global-budget residuals. Do not reuse the 17:41 `BLOCKED` report as current approval.
2. Regenerate all final deliverables from one verified run: 146/234 tests, 11398/1351/88.15%, NMI `0x801A`, latest smoke values, new CDL truncation fields, corrected A12-01/03/04 dispositions, and existence of `docs/agents/A0-report.md`.
3. Close A12-03 with per-session locks/non-blocking dispatch plus an 8-busy-session responsiveness test, or make the deadline a hard bound and prove cancellation isolation. Bound worst-case CDL work so it cannot occupy the global lock for ~17 s.
4. Add maximum-length CDL, pathological-flag, concurrent-export and memory-ceiling integration tests, and fix the `instruction_trace_start` schema mismatch.
5. Establish the RE decoder/analysis performance baseline using the protocol in `docs/baseline/A11-baseline-report.md:409-429`; no invented throughput figures.

## 8. Evidence-based closure statement

The post-fix tree is a substantially stronger development artefact: all local gates pass with expanded regressions, the tool registry and protocol behaviour are reproducible, the synthetic ROM defect is genuinely fixed, and the demonstrated A12-04 memory blow-up is bounded and made atomic. However, M3 is not cured to the acceptance bar: A12 approval does not exist for the current tree, A12-03 remains an unproven global/per-session availability residual, and the final documentation set still contains material stale numbers and status claims. Therefore the phase cannot be declared COMPLETE. It is also not BLOCKED, because the validation and the remaining corrections are within the project's own scope and were not prevented by an external dependency.

**Final verdict: INCOMPLETE — 88/100. Development handoff only; no release approval.**

## 9. Review modification statement

I created only `docs/final/A11-post-fix-revalidation.md`. Gate logs, coverage data, introspection state and temporary facade/probe directories were written outside the repository under `/tmp/opencode/`. I did not edit source, config, tests, Makefile, README, AGENTS, skills, historical reports, git state, or any other repository file. No commit, push, tag, PR, release or publication was performed.

---

## Addendum — 2026-11-28: independent post-fix A11 recheck

**Scope and authority.** This addendum supersedes only the current-tree status
conclusions of the report above. The historical 88/100 review and its evidence
are retained as provenance. The independent recheck was run against the tree
that introduced the A12 F1/F2 fixes and the trace-schema correction.

### Resolved findings

- **Prior status bridge coupling — CLOSED.** `session_status` uses
  `status_snapshot()` (`src/server.py:961-1003`), a non-blocking cached snapshot
  with no bridge I/O; busy sessions report `state="busy"`. New tests cover no
  bridge call and inline status/ping responsiveness under a held real session
  lock.
- **Prior trace schema mismatch — CLOSED.** `src/mesen_re/mcp/tools.py` now
  advertises `max_events` 1..1024/default 1024 and only `fail_closed`; the facade
  validates `max_events` and derives capacity from it; docs and usage examples
  are aligned.
- **Numeric gate evidence — CURRENT.** `make unit-test`: 149 `src/` and 239
  `tests/` tests `OK`; `make coverage`: `TOTAL 11495 statements, 1364 missed,
  88.13%`; quality/SCA/SAST/lock all pass; real smoke is `status: pass`, 45/45.

### Independent verdict

**INCOMPLETE — 95/100.** Development artefact only; no release approval. This
is not BLOCKED because the remaining work is in-scope and no external dependency
prevents it.

The remaining blockers to a COMPLETE verdict are: (1) maximum-length CDL bridge,
16 MiB `cdl_export`, concurrent-export, and peak-RSS evidence; (2) an RE
decoder/analysis performance baseline with repeated measurements under the
protocol in `docs/baseline/A11-baseline-report.md:409-429`; and (3) final
confirmation after the current A12 addendum and active-document reconciliation.
The current A12 addendum records **A12-03 CLOSED at 93/100** with no open High,
while preserving the out-of-order host-acceptance and real-load residuals.

User decision after this addendum: human/external acceptance, including final
confirmation and host acceptance, is deferred and is not a gate for these
changes; defects will be evaluated and fixed over time. The independent
INCOMPLETE 95/100 disposition is unchanged and is not release approval.

No commit, push, tag, PR, release, or publication was authorised or performed.
