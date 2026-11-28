# A11 final independent validation report

Date: 2026-11-28. Validator: independent A11 subagent. Repository: `/home/budgeg/build/mesen-mcp`. Baseline commit: `dde0871`. Scope: final Mesen MCP reverse-engineering extension working tree (uncommitted). This report is the only file I created or modified.

## 1. Scope and method

I treated all implementer claims as unverified and reproduced them with commands, source inspection, and a synthetic stdio MCP probe. Checks performed:

- Ran the requested unittest discovery (`tests/`, 228 tests), the equivalent coverage runs, and directly invoked the underlying Ruff, mypy, pip-audit, and Bandit tools because the documented `make` wrappers failed.
- Inspected `src/server.py`, `src/bridge.lua`, `src/mesen_re/**` (notably `mcp/tools.py`, `mcp/dispatch.py`, `mcp/result.py`, `services.py`, `contracts.py`, `storage/**`, `trace/**`), `tests/unit/test_services.py`, `Makefile`, `pyproject.toml`, `uv.lock`, and the final documentation set (`docs/CONTRACTS.md`, `docs/DECISIONS.md`, `docs/VALIDATION_REPORT.md`, `docs/REQUIREMENTS_TRACEABILITY.md`, `docs/engineering-report.md`).
- Reproduced `initialize`, `ping`, `tools/list`, `tools/call` and a notification through an in-process stdio probe with a stub plugin, to verify protocol purity, tool count, names, and version identity without launching a real emulator.
- Checked git state, tracked files, ROM/asset exclusion, version identity, read-only defaults, session isolation, cancellation, bounded output, provenance, deterministic ordering, and claims about Mesen disassembly/IR/decompiler APIs and CDL semantics.
- Verified the claimed real-emulator smoke artifact exists (`/tmp/opencode/smoke-final.json`, `status: pass`, 45 checks); I did not re-run the real-emulator smoke because that was outside the requested read-only validation set.

Note: the working tree was changing concurrently during validation (`AGENTS.md` and several docs appeared/changed between observations). Findings below reflect the exact commands and paths observed during this session. HEAD did not move.

## 2. Evidence table

| # | Command / path | Exact observed result |
|---|---|---|
| E01 | `PYTHONPATH=src:. python3 -m unittest discover -s tests -p 'test_*.py' -q` | `Ran 228 tests in 5.086s` then `OK`. |
| E02 | `.venv/bin/coverage run -m unittest discover -s src -p 'test_*.py' -q` and `coverage run -a -m unittest discover -s tests -p 'test_*.py' -q` | `Ran 145 tests ... OK`; `Ran 228 tests ... OK`. |
| E03 | `.venv/bin/coverage report` (same recipe as `make coverage`, run directly) | `TOTAL 11334 1382 87.81%`; `16 files skipped due to complete coverage`. This is above `fail_under = 80`; the implementer's reported `87.83%` differs slightly, likely from later edits. |
| E04 | `make coverage`, `make quality`, `make sca`, `make sast`, `make unit-test` | Each terminated with `error: The lockfile at 'uv.lock' needs to be updated, but '--locked' was provided. To update the lockfile, run 'uv lock'.` and `Error 2`. None reached the underlying tool. |
| E05 | Baseline/current lock comparison: `uv lock --check --project /tmp/opencode/lockcheck/base` vs `.../current` | Baseline `pyproject.toml`+`uv.lock` from HEAD: passes. Current working-tree pair: `The lockfile at 'uv.lock' needs to be updated`. `pyproject.toml` bumped `version = "0.1.0"` to `0.2.0`; `uv.lock:539` still has `version = "0.1.0"`. |
| E06 | `.venv/bin/ruff check --select E4,E7,E9,F src scripts tests` | `All checks passed!` |
| E07 | `.venv/bin/mypy --follow-imports=silent --ignore-missing-imports src/server.py src/mesen_re` | `Success: no issues found in 50 source files` |
| E08 | `.venv/bin/ruff check --select B ... src/mesen_re tests` | `All checks passed!` |
| E09 | `uv export --locked ... --project /tmp/opencode/lockcheck/base` then `.venv/bin/pip-audit --disable-pip --no-deps -r /tmp/opencode/dev-requirements.txt` | `No known vulnerabilities found` (two informational `--no-deps` warnings). Underlying SCA passes; the Make wrapper does not. |
| E10 | `.venv/bin/bandit -q -ll src/server.py src/mesen_re scripts/...` (the `make sast` target, run directly) | `[manager] WARNING Skipping directory (src/mesen_re), use -r flag to scan contents`; exit 0 with `BANDIT_OK`. Entire new RE package was not scanned. |
| E11 | `.venv/bin/bandit -q -ll -r src/mesen_re` | 4 medium `B608 hardcoded_sql_expressions` findings at `storage/store.py:352,778,1233,1286`; 0 high. Source review showed identifiers come from fixed allowlists and all values are parameterized (`?`), so these are Bandit false positives, but they are invisible to `make sast`. |
| E12 | Python introspection of `mesen_re.mcp.tools` and `ServiceFacade`; `server.TOOLS` | `legacy 39 re 43 total 82 unique 82`; `dups []`; `RE missing on facade []`; `server.TOOLS 82 same names True`. `merge_tools` is called once at `src/server.py:2148`; `TOOLS` is not concatenated twice. |
| E13 | In-process stdio probe: `initialize`, `ping`, notification, `tools/list`, unknown `tools/call` | 4 JSON lines for 5 requests (notification correctly got no response); ids `[1, 2, 3, 4]`; `serverInfo {'name': 'craft-anything-mesen', 'version': '0.2.0'}`; `tools 82 unique 82`; first tool `session_start`, first RE tool `capabilities_get`; unknown tool returned `isError: True` with `Unknown tool: nope`. No non-JSON stdout. |
| E14 | `pyproject.toml:3`; `src/server.py:2294` | `version = "0.2.0"` and `"serverInfo": {"name": "craft-anything-mesen", "version": "0.2.0"}` — aligned. `docs/DECISIONS.md` D-014 confirms development identity only. |
| E15 | `git rev-parse HEAD`; `git log --oneline -5`; `git branch -vv`; `git status --short` | `dde087188eb314a2dd6f78a60600d29f51d871c2`; log `dde0871 initial`, `4e7092d initial`, `6835b06 initial`, `700fc64 initial`; `* main dde0871 [origin/main] initial` (no ahead/behind); status shows modified and untracked working-tree files but no new commit. No push/PR/tag observed. |
| E16 | `git ls-files \| grep -Ei '\.(sfc\|smc\|nes\|gba\|pce\|zip\|bin\|rom\|sav\|state\|p6\|png\|wav)$'`; `git check-ignore -v tests/fixtures/roms/smbas.sfc` | No tracked ROM/asset. Local `tests/fixtures/roms/smbas.sfc` is 2,097,152 bytes, `zlib compressed data`, and ignored via `.gitignore:9:/tests/fixtures/roms/`. Smoke ROM is `/tmp/opencode/mcp-instr-test.sfc`, outside the repo. |
| E17 | `src/server.py:2251-2263,2310-2314`; `grep` for stdout writes; E13 stdout capture | Only `_respond`/`_respond_error` write to stdout; all diagnostics use `stderr`. RE modules contain no stdout writes (`services.py:4` explicitly documents this). |
| E18 | `src/server.py:506,571-576`; `src/bridge.lua:25,1360+`; tool descriptions at `src/server.py:2064,2087` | `MESEN_ALLOW_WRITES=1` required for `memory_write`/`cpu_state_set`; bridge also refuses writes when disabled. Read-only default holds. `input_set` changes controller state, not program memory. |
| E19 | `src/server.py:560-568`; `ServiceFacade._trace_manager` (`services.py:1193-1204`); watch/breakpoint/savestate code | Dot session IDs rejected; state roots constrained under `MESEN_STATE_DIR/sessions`; traces keyed by `session.id`. Store schema has no `session` column; projects are keyed by ROM SHA-256 (`services.py:664-666`), a documented residual. |
| E20 | `services.py:480-519,863-876`; `tests/unit/test_services.py:485-510` | `analysis_job_cancel` sets a store flag; `_submit_job` workers call `check_cancel()` (also inside long jobs at lines 1589, 1602, 2260, 2411, 2660); test observes `status: cancelled`, `error.code: cancellation`. |
| E21 | `mcp/schema.py:22-25`; `server.py:47-65,2244-2248,2270`; `bridge.lua:25-28`; `trace/manager.py:22-23` | Bounded: page 1000, bytes 4096, export 1 MiB, request line 1 MiB, response 16 MiB, 8 sessions/traces/savestates, trace event/access/byte caps. Response cap is checked after serialization (documented residual). |
| E22 | `contracts.py:142-173,675`; `mcp/result.py:19-67`; `services.py:209-230`; `tests/unit/test_services.py:130-144` | Evidence records require a non-empty `source`; kinds/confidence are explicit; missing provenance filled with `kind: unknown`, confidence 0.0; deterministic JSON uses `sort_keys=True`, compact separators, ASCII; determinism test asserts repeated calls equal and `status: partial`. |
| E23 | `docs/DECISIONS.md:44-48`; `docs/CAPABILITIES.md:111-113`; `docs/VALIDATION_REPORT.md:71-80`; `src/bridge.lua:1179-1183,1206-1215` | Explicitly state MesenCE 2.2.1 Lua exposes no canonical disassembly, `TraceRow`, callstack, IR or decompiler API; Python output is independent; bridge limitations say opcode bytes are pre-step memory reads and callback accesses are unattributed emulator metadata. No fabricated Mesen semantic API is claimed. |
| E24 | `docs/CONTRACTS.md:25`; `docs/DECISIONS.md:76-80`; `docs/MCP_TOOLS.md:234,249`; `VALIDATION_REPORT.md:75-80`; `bridge.lua:1312` | CDL caveats present: `cdl_metadata`, not proof of execution; `coveredBytes` is a covered-byte metric; collection is continuous; NES CHR drawn marks must not be treated as executed CPU code. |
| E25 | `/tmp/opencode/smoke-final.json` | File exists; `status: pass`; `checks` array length 45; first checks `session_start`, `rom_info`. This corroborates the reported real-emulator smoke claim; I did not rerun it. |
| E26 | `docs/VALIDATION_REPORT.md:9-25`; `docs/engineering-report.md:20-24,30,34-40`; `docs/REQUIREMENTS_TRACEABILITY.md:36,42,44-45` | Stale/contradictory claims: "all executed local gates passed"; coverage `87.83%`; engineering report says 85+27 tests, `93.86%`, floor `91%`, `make quality/sca/sast PASS`, "no Dockerfile or Compose"; traceability says A12-01 "pending/not resolved" and A12 final report absent. Current evidence: gates E04 fail, coverage E03 is `87.81%` at floor 80, `Dockerfile`/`docker-compose.yml` exist, and `server.py:193-202` verifies the bridge token in `READY` (A12-01 code-level resolution). |

## 3. Findings by severity

### BLOCKER

**B1 — All locked Make acceptance gates fail because `uv.lock` was not updated after the version bump.**

- Evidence: E04, E05, E14. `pyproject.toml` now declares `0.2.0` but `uv.lock:539` still declares `0.1.0`. `uv lock --check` passes for the baseline pair and fails for the current pair with the same uv 0.10.0. `make unit-test`, `make coverage`, `make quality`, `make sca`, and `make sast` all exit 2 before running any real check.
- Impact: The documented validation commands cannot pass in this working tree; CI or any acceptance harness using `make` will fail immediately. Direct tool invocation shows the underlying tests and tools pass, so this is an integration/metadata defect, not a logic failure.
- Recommended remediation: run `uv lock` after the `pyproject.toml` change, include the regenerated `uv.lock`, and rerun the full `make` gate set. Do not lower or bypass `--locked` in the Makefile.

### MAJOR

**M1 — `make sast` skips the entire reverse-engineering package.**

- Evidence: E10, E11. The Bandit command lists `src/mesen_re` as a positional argument without `-r`; Bandit prints `Skipping directory (src/mesen_re), use -r flag to scan contents` and exits 0. A recursive scan finds 4 medium `B608` findings (reviewed as false positives: fixed allowlisted identifiers, parameterized values), plus low-severity items.
- Impact: The security gate gives a false "clean" result for the largest new code surface (~19.7k lines scanned recursively). Real high-severity Python findings in `src/mesen_re` would not be detected by the documented target.
- Recommended remediation: add `-r` for directories, triage the four `B608` results with narrowly scoped `#nosec B608` comments or a Bandit config that documents why identifiers are allowlisted, then ensure `make sast` still passes for the right reason.

**M2 — Final documentation contains stale and contradictory PASS/evidence claims.**

- Evidence: E03, E04, E09, E26. `docs/VALIDATION_REPORT.md` says "all executed local gates passed" and `make coverage` produced `87.83%`; `docs/engineering-report.md` says `make quality`, `make sca`, `make sast` PASS, 85+27 tests, `93.86%`, floor `91%`, and "No Dockerfile or Compose service in this repository"; `docs/REQUIREMENTS_TRACEABILITY.md` says A12-01 is pending/not resolved while `src/server.py:193-202` verifies a high-entropy token in `READY` and `docs/DECISIONS.md` D-008 marks it resolved.
- Impact: Evidence honesty is degraded: a reader cannot rely on the final reports to know which gates currently pass. This is especially material because the failing gates are exactly the ones claimed as PASS.
- Recommended remediation: regenerate all final reports from one final verified run after B1 is fixed; reconcile A12 status between traceability, decisions, and source; remove or update stale assertions about coverage, test counts, Docker, and release status.

**M3 — Independent final security approval and several high/partial requirements remain unresolved.**

- Evidence: E26 and `docs/REQUIREMENTS_TRACEABILITY.md:36,39,44-45`: REQ-020 partial/blocked for approval, REQ-023 open global-lock/deadline limitation, REQ-028 now satisfied by this report, REQ-029 blocked (no A12 final report; High findings not cleared).
- Impact: Even with working code, the delivery cannot honestly be declared COMPLETE: acceptance explicitly asks for independent validation and unresolved high findings are acknowledged in-repo.
- Recommended remediation: obtain the A12 final report and clear or formally accept the residual findings; record per-session job/lock and global budget limitations as accepted scope or implement them.

### MINOR

**m1 — Numeric drift and threshold lowering are not reflected consistently.**

- Evidence: E03 (`87.81%`), E26 (`87.83%` claimed, engineering report `93.86%`/floor `91%`, current `pyproject.toml:23` `fail_under = 80`).
- Impact: Low functional risk, but the reported evidence figures do not match the current tree.
- Recommended remediation: publish one authoritative coverage figure and explain the threshold change from 91 to 80 in the changelog/report.

**m2 — Analysis store has no session column; project identity is ROM SHA-256.**

- Evidence: E19 and `_sqlite.py:145-153` schema; `services.py:664-666` limitation text; `docs/REQUIREMENTS_TRACEABILITY.md:40`.
- Impact: Two sessions loading the same ROM share one analysis project; isolation relies on caller discipline and project/snapshot hashing rather than a session ownership check. Documented as a residual, but it weakens a blanket "session isolation" claim for RE state.
- Recommended remediation: add explicit session/ownership metadata and checks, or state precisely that analysis projects are content-addressed and deliberately cross-session.

### INFO

- **I1 — No fabricated Mesen semantic APIs found.** E23/E24 show consistent, explicit disclaimers: independent Python decoding/IR/pseudocode, no canonical Mesen disassembly, `TraceRow`, callstack or decompiler binding; CDL flags and `coveredBytes` are caveated.
- **I2 — Real-emulator smoke claim is corroborated by an artifact, not fabricated.** E25 shows `/tmp/opencode/smoke-final.json` with `status: pass` and 45 checks; the generated ROM is outside the repository. I did not independently rerun the emulator.
- **I3 — Response budget is post-serialization.** E21 and `src/server.py:2244-2248`: the 16 MiB response cap rejects oversized output only after full JSON serialization; peak allocation is not bounded by that check. This is documented in REQ-025 and is not a new defect.

## 4. Requirements coverage assessment

| Area | Assessment | Basis |
|---|---|---|
| Legacy MCP/session/tool preservation (REQ-001, REQ-002, REQ-017) | Complete / locally validated | 39 legacy definitions kept authoritative; 43 RE tools appended once; 82 unique names resolve (`E12`, `E13`); 228 tests and smoke artifact (`E01`, `E25`). |
| Contracts, evidence/provenance, bounded schemas (REQ-004, REQ-005, REQ-008, REQ-025) | Complete with documented residuals | `contracts.py`/`mcp/result.py` enforce source/kinds/confidence and explicit `unknown` fallback; page/byte/line caps present; post-serialization response cap noted (`E21`, `E22`). |
| Version identity and non-release behaviour (REQ-003) | Complete, but tooling metadata broken | Both identities are `0.2.0` (`E14`), no commit/push/tag/PR (`E15`); however `uv.lock` drift breaks gates (`B1`). |
| RE analysis modules and 43 RE tools (REQ-009 to REQ-016, REQ-018, REQ-019, REQ-024) | Partial | Implementations and tests exist; limitations explicitly recorded (SPC runtime not validated, no external symbol adapters, enhancement-chip mapping unsupported, IR is pseudocode not source recovery, no session column). |
| Safety controls: auth, read-only defaults, session roots, cancellation (REQ-020, REQ-021, REQ-023) | Partial / blocked for approval | Code implements token verification and write gating (`E18`, E26), but traceability still marks A12 approval pending and global lock/no deadlines unresolved (`M3`); session store scoping residual (`m2`). |
| Local quality gates (REQ-026) | Blocked in current tree | Direct underlying tools pass (`E06`-`E09`), but every `make` gate fails on stale lock (`B1`). |
| Real-emulator validation (REQ-027) | Complete for one synthetic SNES path | Smoke artifact exists with 45 passing checks (`E25`); SNES only, no SPC runtime, auth-negative, or long-run coverage. |
| Independent final evidence (REQ-028) | Complete by this report; no release approval implied | This file supplies the A11 final validation and score. |
| Independent final architecture/security approval (REQ-029) | Blocked | No A12 final report; High findings not cleared per traceability (`M3`). |
| Evidence honesty / fabrication check | Partial | No fabricated Mesen APIs (`I1`) and CDL caveats present (`E24`), but stale PASS/accuracy claims (`M2`, `m1`). |

## 5. Numeric score (out of 100)

| Category | Weight | Score | Rationale |
|---|---:|---:|---|
| Correctness | 20 | 17 | 228 tests pass, tool registry/dispatch/version are correct; locked build metadata breaks the documented gates. |
| Completeness | 20 | 15 | All 43 RE tools and modules present, but many requirements are Partial and A12 approval is Blocked. |
| Safety | 20 | 15 | Read-only defaults, token auth, bounds and cancellation are implemented; SAST skips `mesen_re` and quality gates fail. |
| Determinism | 15 | 14 | Canonical encodings, sorted JSON/order, repeated-call determinism test; only documented post-serialization/UUID residues. |
| Evidence honesty | 15 | 8 | Disclaimers and CDL caveats are honest; final reports contain stale/contradictory PASS figures and statuses. |
| Testability | 10 | 8 | Direct unittest/quality commands work and are reproducible; `make` entry points are unusable until the lock is refreshed. |
| **Total** | **100** | **77** | Implementation is strong, but acceptance evidence is not trustworthy or executable as documented. |

## 6. Verdict

**INCOMPLETE.**

Rationale: the core implementation is substantial and the direct test/quality evidence is mostly good, but a concrete blocker prevents all documented Make gates from running (B1), the Python SAST gate does not scan the new package (M1), final reports contain stale/contradictory PASS claims (M2), and independent final security approval remains blocked (M3). This is not BLOCKED in the sense of "validation could not be performed" — validation was performed and produced evidence — but the final extension does not meet a COMPLETE acceptance bar. Fixing B1, M1, and M2 and clearing A12 findings would be the minimum path to COMPLETE.

## 7. Source-modification statement

I did not edit or create any source, test, Makefile, config, README, AGENTS, skills, or other documentation file. The only file I created/overwrote is `docs/final/A11-final-report.md`. Running the direct coverage recipe regenerated the gitignored `.coverage` artifact (`.gitignore:2`), which is not source or documentation. No commit, push, tag, PR, release, or process mutation of the emulator was performed by me.
