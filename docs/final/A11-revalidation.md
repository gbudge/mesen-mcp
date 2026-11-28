# A11 final revalidation report (independent)

Date: 2026-11-28. Validator: independent A11 subagent. Repository: `/home/budgeg/build/mesen-mcp`. Baseline commit observed: `dde087188eb314a2dd6f78a60600d29f51d871c2` (`dde0871 initial`, branch `main`, no tags, no ahead/behind). Scope: revalidation of the uncommitted Mesen MCP 0.2.0 working tree after the implementer's fixes to B1/M1/M2/M3. This file is the only new file I created in the repository. No commit, push, tag, release, PR, source/config/test edit, or real-emulator run was performed by me.

## 1. Methodology

- Treated every implementer claim as unverified. Re-ran `uv lock --check` and all five named `make` gates myself, recording stdout/stderr and explicit exit codes (logs kept outside the repo at `/tmp/opencode/a11-reval-*.log`).
- Re-ran Bandit separately with JSON output to verify *what* was scanned, the exact line/issue counts, and that `src/mesen_re` is genuinely included.
- Inspected `Makefile`, `pyproject.toml`, `uv.lock`, `src/server.py`, `src/bridge.lua`, `src/mesen_re/storage/store.py`, and the requested final documentation set, plus `docs/DECISIONS.md`, `docs/reviews/A12-hardening-verification.md`, `docs/engineering-report.md`, and `docs/TESTING.md`.
- Corroborated the real-emulator smoke claim by inspecting `/tmp/opencode/smoke-final.json` only. I did **not** run a real emulator; a synthetic ROM run on one Linux host is not universal emulator proof.
- Re-checked the registry/version identity with in-process Python introspection (no emulator launch).
- Timing caveat: the tree was edited concurrently during this revalidation (observed file mtimes 17:36–17:37 for `AGENTS.md`, `README.md`, `VALIDATION_REPORT.md`, `CHANGELOG.md`, `REQUIREMENTS_TRACEABILITY.md`, `ARCHITECTURE.md`, `CAPABILITIES.md`, `MCP_SCHEMAS.md`; a live instruction update changed `AGENTS.md` from 87.83% to 87.82% while I was working). All figures quoted below are from my final reads of the current files. Source/config/test files were stable during the gate runs (`src/server.py` 16:50, `src/bridge.lua` 17:24, `Makefile` 17:33, `pyproject.toml` 17:26, `uv.lock` 17:33, `store.py` 17:34).

## 2. Exact commands and observed outputs

| # | Command / path | Exact observed result |
|---|---|---|
| E01 | `uv lock --check` | `Resolved 40 packages in 0.60ms`; exit `0`. `uv.lock:539` now reads `version = "0.2.0"` (matches `pyproject.toml` and `serverInfo`). |
| E02 | `make unit-test` (log `/tmp/opencode/a11-reval-unit-test.log`) | Exit `0`. `Ran 145 tests in 0.313s` → `OK`; `Ran 228 tests in 2.918s` → `OK`. These are two separate suite totals, not 373 or 228+228. |
| E03 | `make coverage` | Exit `0`. Final lines `TOTAL 11334 1380 87.82%`, `16 files skipped due to complete coverage`. Gate is `fail_under = 80` (`pyproject.toml:23`), so it passes with margin. |
| E04 | `make quality` | Exit `0`. Ruff `E4,E7,E9,F`: `All checks passed!`; mypy: `Success: no issues found in 50 source files`; Ruff `B`: `All checks passed!`. |
| E05 | `make sca` | Exit `0`. `Resolved 40 packages`, two informational `--no-deps` warnings, `No known vulnerabilities found`, `PASS: locked development dependencies audited`. |
| E06 | `make sast` (log `/tmp/opencode/a11-reval-sast.log`) | Exit `0`. Seven `nosec encountered (B608)` tester warnings on four distinct lines in `src/mesen_re/storage/store.py` (356, 782, 1237, 1290), then `PASS: Bandit found no medium/high Python findings`. |
| E07 | `uv run --locked --group dev bandit -q -ll -r -f json src/server.py src/mesen_re scripts/install_mesen.py scripts/make_test_rom.py` | `_totals`: `SEVERITY.HIGH 0`, `SEVERITY.MEDIUM 0`, `SEVERITY.LOW 7`, `loc 22113`, `skipped_tests 5`, `nosec 0`; `results: []`, `errors: []`. `store.py` metrics: `loc 1220`, `skipped_tests 4`. This confirms recursive scanning of the RE package and independently matches the implementer's 22,113-line figure. |
| E08 | `Makefile:83` | `@$(DEV_RUN) bandit -q -ll -r src/server.py src/mesen_re scripts/install_mesen.py scripts/make_test_rom.py` — the missing `-r` is present. |
| E09 | `src/mesen_re/storage/store.py:8-10,356,782,1237,1290` | Module docstring: "Dynamic SQL fragments are assembled only from fixed local allowlists; every caller-supplied value uses a ``?`` parameter. The resulting ``nosec B608`` annotations are limited to those reviewed statements." Four inline `# nosec B608` markers. `scripts/install_mesen.py:68` has a separate `# nosec B310`. |
| E10 | `PYTHONPATH=src:. python3 -c "... merge_tools ..."` | `server.TOOLS` at import: 82 tools; `merge_tools(...)`: 82 tools, 82 unique, `dups []`; `RE_TOOLS`: 43. `src/server.py:2294` reports `serverInfo {"name": "craft-anything-mesen", "version": "0.2.0"}`. (Facade instantiation needs a plugin argument, so facade binding was not re-probed here; it is unchanged since the historical A11 probe.) |
| E11 | `/tmp/opencode/smoke-final.json` | `status: pass`; `checks` length 45; 45 of 45 entries `status: pass`; `rom: /tmp/opencode/mcp-instr-test.sfc`. Artifact corroborates the smoke claim; not re-executed by me. |
| E12 | `git status --short`, `git rev-parse HEAD`, `git tag --list`, `git branch -vv` | Status shows modified tracked files and untracked deliverables; HEAD `dde0871`, no tags, `* main dde0871 [origin/main] initial` (no ahead/behind). No new commit/push/tag/PR. |
| E13 | `docs/VALIDATION_REPORT.md:21,100`, `docs/CHANGELOG.md:39,60`, `README.md:428-429`, `docs/ARCHITECTURE.md:158-160`, `docs/CAPABILITIES.md:150-152`, `docs/TESTING.md:63`, `AGENTS.md:90` | All now report `TOTAL 11334 statements, 1380 missed, 87.82%` / `fail_under = 80` / 145 + 228 tests, matching E02/E03. Docker/Compose claims now match the files present. |
| E14 | `docs/REQUIREMENTS_TRACEABILITY.md:36,44,52`; `docs/CHANGELOG.md:69,73`; `docs/engineering-report.md:30,39,40`; `docs/reviews/A12-hardening-verification.md:12,20,25` | Residual contradictions: REQ-020 still says A12-01 "**pending / not resolved**: the Python owner still accepts the first peer after `READY` and sends it the token"; REQ-028/CHANGELOG say no `docs/final/A11-final-report.md` exists; CHANGELOG says `README.md` and `engineering-report.md` were not changed; engineering-report still says "No Dockerfile", 93.86%, floor 91%. See §4. |
| E15 | `docs/DECISIONS.md:89-103`, `src/server.py:193-202`, `src/bridge.lua:12-20,156-164` | D-008 and current source state A12-01 differently from E14: `expected = b"READY\t" + token`, bare `READY` is rejected, token is never sent on the socket, `AUTH_OK` is only sent after verification. Lua sends the env token in `READY` and refuses pre-`AUTH_OK` command payloads. |

## 3. Disposition of the historical A11 findings

**B1 (BLOCKER) — stale `uv.lock` broke all Make gates: RESOLVED.** E01 (`uv lock --check` exit 0), E13/uv.lock version 0.2.0, and E02–E06 (all five gates exit 0) directly refute the historical finding. The `--locked` discipline was preserved; no Makefile bypass was introduced (E08 concerns `sast`, not `--locked`). No regression observed.

**M1 (MAJOR) — `make sast` skipped `src/mesen_re`: RESOLVED.** E08 shows `-r`; E06/E07 prove the package is scanned (`store.py` 1,220 loc, 22,113 loc overall), that the previous four medium B608 candidates are now explicitly annotated with a reviewed explanation (E09), and that zero medium/high findings remain. The suppression is narrowly limited to `store.py` and its identifiers are allowlist-derived with parameterized values, consistent with the earlier false-positive analysis. E07's 7 low-severity findings are filtered by `-ll` and were not treated as medium/high.

**M2 (MAJOR) — stale/contradictory final docs: PARTIALLY RESOLVED, still open at reduced severity.** The material gate evidence is now correct and reproducible: E13 confirms 87.82%, 11334/1380, 145 + 228, 80% floor, and Docker/Compose statements now match the tree; the historical "all gates failed while claimed PASS" contradiction is gone. However E14 shows four residual inconsistencies (detailed in §4). Downgraded MAJOR → MINOR because the executable acceptance evidence is now trustworthy, but evidence honesty is not yet clean.

**M3 (MAJOR) — independent security approval / unresolved high requirements: NOT RESOLVED (out of A11 remediation scope).** There is still no `docs/final/A12-final-report.md` and `docs/reviews/A12-hardening-verification.md` still records A12-01 pending, A12-03 open, A12-04 open/partially mitigated, A12-05 pending; `REQ-023` (global `RLock`, no deadlines/per-session jobs) and `REQ-024` (no session column) remain documented partials. This cannot be fixed by A11; it requires the A12 reviewer/approver. It also prevents a truthful COMPLETE acceptance verdict for the delivery, although it does not block validation itself.

## 4. New findings (current tree)

- **N1 (MINOR) — residual stale A12/A11 status claims in final docs.** `docs/REQUIREMENTS_TRACEABILITY.md:36` still asserts the obsolete A12-01 mechanism ("accepts the first peer after `READY` and sends it the token"), contradicted by `docs/DECISIONS.md` D-008 and by source E15. `:44,52` and `docs/CHANGELOG.md:69` state no A11 final report exists, but `docs/final/A11-final-report.md` does exist. `docs/CHANGELOG.md:73` says `README.md` and `docs/engineering-report.md` were not changed, although both are modified relative to HEAD. `docs/engineering-report.md:30,39,40` still says "No Dockerfile or Compose service", 93.86% coverage and a 91% floor. `docs/reviews/A12-hardening-verification.md` remains a historical snapshot of the pre-fix handshake. None of these are newly *introduced* by the 17:36–17:37 edits — they are leftovers of M2 that the cleanup did not reach — and no *new* contradiction was found in the figures that were updated (E13).
- **N2 (INFO) — suppressions count imprecision.** The implementer's "five reviewed `nosec B608` suppressions" does not match the tree: there are **four** inline `# nosec B608` annotations in `store.py` (producing 7 Bandit tester warnings because some lines contain multiple B608 expressions). Bandit's `skipped_tests: 5` (E07) comprises those four lines plus one unrelated `# nosec B310` in `scripts/install_mesen.py:68`. The security outcome is unaffected (E06/E07), but the stated count should not be repeated as exact evidence.
- **N3 (INFO) — concurrent documentation edits.** Figures changed while I validated (87.83% → 87.82%); my conclusions use the final reads (E13). This is a process caveat, not a defect. The gitignored `.coverage` artifact was regenerated by `make coverage`; no source, config, or test file was edited by me.

## 5. Requirements/acceptance assessment (post-fix)

| Area | Assessment | Basis |
|---|---|---|
| Version identity and locked gates (REQ-003, REQ-026) | Complete / locally validated | E01, E02–E06 all exit 0; aligned 0.2.0 identity (E10, E13). |
| Tool surface, dispatch, contracts, bounded output (REQ-001/002/004/005/008/025) | Complete with documented residuals | E10: 82 unique tools, no duplicates; historical stdio probe and residuals unchanged; post-serialization response cap still documented. |
| RE analysis modules (REQ-009–REQ-016, REQ-018/019/024) | Partial by documented design | 145+228 tests pass (E02), but SPC runtime, external symbol adapters, non-SNES RE decoders, session column, and global budget remain partial/absent as the docs state. |
| Safety controls and SAST (REQ-020–REQ-023) | Partial | E08/E09/E07 close the SAST gap; D-008/source close the A12-01 handshake at code level, but A12-03/04/05, no final A12 report, global lock and deadlines remain (M3). |
| Real-emulator validation (REQ-027) | Complete for one synthetic SNES path | E11 artifact: 45/45 checks, not re-executed; no cross-console or universal proof. |
| Independent final evidence (REQ-028) | Complete by A11 reports; doc status claim stale | `docs/final/A11-final-report.md` (historical) plus this revalidation; `REQUIREMENTS_TRACEABILITY.md`/CHANGELOG still say absent (N1). |
| Independent security/architecture release approval (REQ-029) | Blocked / pending | No A12 final report; High findings not cleared (M3). No release approval implied. |
| Evidence honesty | Partial / improved | Gate and coverage numbers now match (E13); residual contradictions N1/N2 remain. |

## 6. Updated independent score (out of 100)

| Category | Weight | Score | Rationale |
|---|---:|---:|---|
| Correctness | 20 | 19 | All five gates now pass; registry/version identity correct; documented functional limitations remain. (was 17) |
| Completeness | 20 | 16 | 43 RE tools and modules present; final A12 approval and several scoped capabilities still absent. (was 15) |
| Safety | 20 | 17 | Recursive SAST with reviewed suppressions; A12 High findings/deadlines/per-session isolation still unresolved. (was 15) |
| Determinism | 15 | 14 | Canonical encodings and determinism tests unchanged; post-serialization and content-addressed residues unchanged. (was 14) |
| Evidence honesty | 15 | 12 | Gate/coverage numbers now match my rerun; stale A12/A11-report claims, engineering-report figures and suppression count remain. (was 8) |
| Testability | 10 | 10 | Every named gate reproduced with exact exit 0 and matching counts. (was 8) |
| **Total** | **100** | **88** | B1 and M1 are genuinely fixed; M2 is mostly fixed but not clean; M3 remains outside A11 scope. |

## 7. Verdict

**INCOMPLETE — 88/100.**

Rationale: the blocker and the SAST coverage gap are resolved and I independently reproduced all five passing gates with the exact claimed counts (145 + 228 tests, 11334/1380/87.82%, 50 mypy files, 22,113 Bandit lines, no medium/high). This is **not BLOCKED**: validation was fully performed. It is not COMPLETE because residual evidence-honesty contradictions remain in the final doc set (N1), the suppression count is misstated (N2), and independent architecture/security approval with cleared High findings still does not exist (M3). A truthful handoff should say "all local gates pass; development artefact only"; it must not claim release approval, universal emulator determinism, or cross-console proof. The minimum path to COMPLETE is to reconcile N1/N2 and obtain the A12 final report with High findings cleared or formally accepted.

## 8. Source-modification statement

I created only `docs/final/A11-revalidation.md`. I did not edit source, config, tests, Makefile, README, AGENTS, skills, or historical reports (including `docs/final/A11-final-report.md`, which remains as-is by instruction). Running `make coverage` regenerated the gitignored `.coverage` artifact; gate logs were written under `/tmp/opencode/` outside the repository. No commit, push, tag, release, PR, publication, or emulator process was started by me.
