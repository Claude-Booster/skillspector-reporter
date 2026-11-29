# SkillSpector Reporter Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship `skillspector-reporter`, a built-in skill that predicts NVIDIA SkillSpector findings (static, text-rule and language-model-style) for a skill folder without SkillSpector installed, keeps a sourced do/don't list current, and learns new rules safely.

**Architecture:** Rules are data (`rules/rules.json`, `rules/learned.json`, `rules/meta.json`). A pure shared module (`rules_core.py`) loads, validates and scores. A read-only checker (`reporter.py`) applies rules to a target folder; a separate writer (`learn_rules.py`) is the only code that writes rules. Claude performs the semantic review from `references/semantic-rubric.md` and the session-start refresh from `references/official-sources.md`.

**Tech Stack:** Python 3.10–3.14 standard library only; unittest; SVG; GitHub Actions; ruff; Semgrep.

**Spec:** `docs/superpowers/specs/2026-11-29-skillspector-reporter-design.md` (draft copy: local staging folder). Executors read both. Rule catalog source: the local recon notes (rules catalog and official reference) in the local staging folder.

## Global Constraints

- Repo `skillspector-reporter` in the ACME GitHub org, created from the standard project scaffold; local folder `%USERPROFILE%\.claude\skills\skillspector-reporter\`; all artifacts and docs inside it.
- Docs, README, SVGs and fixtures use the placeholder org name ACME.
- Python standard library only; 3.10–3.14; Windows and Linux; LF endings (`.gitattributes` `* text=auto eol=lf`); no absolute paths in code (env vars or relative).
- Engine code (`rules_core.py`, `reporter.py`) imports no subprocess/socket/urllib/http and makes no network calls; only `learn_rules.py` writes files, and only under `rules/`.
- Shipped files cite only `docs.nvidia.com`, `github.com`, `raw.githubusercontent.com`; no `api.`, `data.`, `telemetry.` hosts.
- Shipped prose and data contain no literal trigger strings (credential-file names, install one-liners, config-file names, destructive git commands, "never refuse"-style negations); triggers exist only as regex source (escaped/split if needed); no overclaims ("will pass"; say "no predicted findings").
- Submission set (must give 0 findings with no baseline, static and language-model stage): `SKILL.md`, `README.md`, `scripts/reporter.py`, `scripts/learn_rules.py`, `scripts/rules_core.py`, `rules/rules.json`, `rules/meta.json`, `rules/learned.json`, `references/*.md`, `assets/*.svg`. Outside it (baseline allowed): `tests/`, `tests/fixtures/`, `docs/`, `LICENSE`, `.githooks/`, `.github/`, `.gitattributes`.
- MIT license, reflected everywhere: a `LICENSE` file with the standard MIT text and the line `Copyright (c) 2026 ACME` (placeholder holder; it may be replaced), `license: MIT` in the SKILL.md frontmatter, and a short License section in the README that points to the LICENSE file (no external badge). Never bypass hooks; branch + PR + CI + Opus approval before squash merge.
- Calibration gates: zero predicted findings on the five scan-clean submission sets (hard); at least 90% of historical text/frontmatter findings predicted (hard); semantic predictions reported only.
- Scoring: CRITICAL 50, HIGH 25, MEDIUM 10, LOW 5 times confidence; first three hits per rule weighted 1, 0.5, 0.25; bands 0–20 SAFE, 21–50 CAUTION, 51+ DO_NOT_INSTALL; floor 51 when an executable is excluded or partly analysed.

## File Structure

`SKILL.md`, `README.md`, `LICENSE`; `assets/{banner,flow,sample-report}.svg`; `rules/{rules,learned,meta}.json`; `references/{semantic-rubric,official-sources,authoring-guide}.md`; `scripts/rules_core.py` (pure: model, load, validate, regex safety, scoring, version parse/compare); `scripts/reporter.py` (CLI: `check`, `status`, `compare`, `guide`); `scripts/learn_rules.py` (CLI: `add`, `list`, `revert`, `disable`, `export`); `tests/` (one test module per script plus `test_calibration.py`, `test_dogfood.py`); `tests/fixtures/<mock-skill>/`; `docs/superpowers/{specs,plans}/`.

## Review Focus

1. Target folder with no SKILL.md, empty, or unreadable → clear error, exit 2, never "no findings".
2. Huge, binary, mis-encoded or very long-line files → bounded read, skipped files listed in the report, never a crash or a silent clean result.
3. Symlink or junction inside the target pointing outside it → never followed, reported.
4. Hand-corrupted `rules.json`/`learned.json` → fail closed (error, exit 2), never silently run with fewer rules.
5. Two learner processes at once, or an interrupted write → no partial or lost rule file.

---

### Task 0: Scaffold, throwaway experiments, feasibility

**Files:** Create repo folder via the scaffold command; `docs/superpowers/specs/` and `plans/` (copy approved spec and this plan); scratch experiments outside the repo.

**Interfaces:** Produces: repo `skillspector-reporter` with scaffold (hooks, CI callers, `.gitattributes` LF), default branch protected.

- [ ] **Step 1:** Run the project scaffold command for `skillspector-reporter`; confirm scaffold, branch protection, `.gitattributes` has `* text=auto eol=lf`.
- [ ] **Step 2:** Commit spec and plan under `docs/superpowers/`; open the first PR from a `feat/` branch.
- [ ] **Step 3 (experiment, throwaway):** scan a draft `rules.json` with trigger-dense regex text through the local scanner helper (static) to learn whether regex source text is flagged; record which escaping form (plain / split / escaped) scans clean. Write the answer in `docs/decisions.md`.
- [ ] **Step 4 (experiment, throwaway):** confirm from the fetch tool which of: releases feed page, tags page, raw project file are readable and what the version string looks like; record in `references/official-sources.md` draft notes.
- [ ] **Step 5 (experiment, throwaway):** scan a tiny skill with a script that writes a JSON file under its own folder, declared via the informational `permissions` line, to see whether self-modification is flagged; record the answer (decides learned.json location, per spec 5.7).

- [ ] **Step 6:** Create `tests/fixtures/HISTORY.md`: the briefing of every finding from this project's scan history (rule ID, file kind, trigger shape, never real skill text), supplied from the scan reports; Task 3 and Task 7 depend on it.

### Task 1: `rules_core.py` — model, validation, scoring, versions

**Files:** Create `scripts/rules_core.py`; Test `tests/test_rules_core.py`.

**Interfaces:** Produces (exact):
- frozen dataclass `Rule: id: str; category: str; severity: str; evidence: str; applies_to: tuple[str, ...]; exempt_when_negated: bool; detector: dict; why: str; fix: str; source: str; confidence: float`
- frozen dataclass `Finding: rule_id: str; severity: str; file: str; line: int; evidence: str; message: str; fix: str; confidence: float`
- `load_rules(rules_dir: Path, include_learned: bool = True) -> list[Rule]` (raises `RulesError` on any malformed file)
- `validate_rule(data: dict) -> list[str]` (empty list = valid)
- `is_safe_regex(pattern: str) -> bool` (compiles, length ≤ 300, no nested unbounded repetition, passes a 50 ms bounded probe)
- `score(findings: list[Finding], excluded_executable: bool = False) -> tuple[int, str]`
- `compare_versions(a: str, b: str) -> int`; `parse_latest_version(text: str) -> str | None` (regex on release tag links; no XML parser)

- [ ] **Step 1:** Write failing tests: severity weights and the 1/0.5/0.25 rule-hit weighting give the exact score for a 4-hit HIGH rule (`25*(1+.5+.25)=43.75` → 43 → CAUTION); band edges at 20/21/50/51; floor 51 when `excluded_executable`; `is_safe_regex` rejects `(a+)+`, over-long and non-compiling patterns and accepts `foo\s*bar`; `validate_rule` rejects bad enum, long text (>400 chars), disallowed hosts (`api.` prefix), control characters, imperative model-directed text; `compare_versions("2.13.7","2.13.10") == -1`; `parse_latest_version` handles empty, garbage, multiple tags (returns highest), pre-release suffixes (ignored); `load_rules` raises `RulesError` on invalid JSON, duplicate ids, missing file.
- [ ] **Step 2:** Run `python -I -m unittest tests.test_rules_core -v`; expect failures (module missing).
- [ ] **Step 3:** Implement the interfaces above; one function per behaviour; bounded probe via timed `re` run on a 10 KB adversarial string in a thread-free loop with an iteration cap.
- [ ] **Step 4:** Run tests; expect all pass.
- [ ] **Step 5:** Commit `feat: rules core`.

### Task 2: `reporter.py` — static checker

**Files:** Create `scripts/reporter.py`; Test `tests/test_reporter.py`; Fixtures under `tests/fixtures/`.

**Interfaces:** Consumes: Task 1. Produces: `check(target: Path, rules: list[Rule]) -> CheckResult` where `CheckResult(findings: list[Finding], skipped: list[tuple[str, str]], score: int, band: str, rules_total: int)`; CLI `python scripts/reporter.py check <dir> [--json] [--no-learned]` exit 0 none / 1 findings / 2 error, runnable both as `python scripts/reporter.py` and as `python -I scripts/reporter.py` (isolated mode does not put the script folder on the import path, so sibling modules must be located from `__file__`; same for `learn_rules.py`); `status` prints rules count by evidence level, learned count, built-against version.

Detector behaviour to implement and test: `regex` (line based, per `applies_to` file kinds, honours `exempt_when_negated` by skipping lines that carry a prohibition phrase), `frontmatter` (no tool scope declared; description length/vagueness thresholds from rule parameters; permissions vs capability mismatch), `capability` (AST imports/calls in `.py` that imply spawn, network, file-write, env; rule fires only when a manifest and an executable component exist), `ledger` (paths in SKILL.md that do not resolve → caveat entry, never a finding), `svg` (embedded script/external refs).

- [ ] **Step 1:** Failing tests per detector with positive, negative and edge cases (empty file, 5 MB file → skipped with reason, binary, CRLF, unicode, 10k-char line, nested folders, symlink to outside → reported, never read, missing SKILL.md → exit 2, negated prose exempt only where `exempt_when_negated`).
- [ ] **Step 2:** Run; expect failures.
- [ ] **Step 3:** Implement `check` and the CLI; read files with a 2 MiB cap, `lstat` regular-file check, no following of links; no subprocess/network imports (guarded by an AST test in `tests/test_reporter.py`).
- [ ] **Step 4:** Run; expect pass. **Step 5:** Commit.

### Task 3: Rules content (parallel by family)

**Files:** Modify `rules/rules.json` (one family per PR-sized commit, merged in order), `rules/meta.json`; Test `tests/test_rules_data.py`.

**Interfaces:** Consumes: Task 1 schema and Task 2 detector types. Produces: rules JSON covering the first-release minimum (spec 5.7): every rule that fired in project history (the briefing in `tests/fixtures/HISTORY.md`), all text-triggered rules from catalog sections read in full, tool-scope/least-privilege families, scoring model. Each rule has `evidence`, `source`, `fix`.

Families (separate subagents, disjoint id ranges): A prompt/exfiltration/privilege/supply-chain text rules; B tool-misuse/anti-refusal/output/memory/rogue/SSRF/deserialization; C frontmatter/capability/least-privilege/tool-poisoning/rug-pull; D YARA-equivalent text rules; E LLM-stage policies recorded in `references/semantic-rubric.md` (not engine rules).

- [ ] **Step 1:** Failing data test: every rule validates, ids unique, every rule has a positive and a negative fixture line in `tests/fixtures/rule_cases.json`, the whole file scans clean under the checker itself.
- [ ] **Step 2–4:** Write family rules with their cases; run `python -I -m unittest tests.test_rules_data -v` until pass.
- [ ] **Step 5:** Commit per family.

### Task 4: `learn_rules.py` — the only writer

**Files:** Create `scripts/learn_rules.py`; Test `tests/test_learn_rules.py`.

**Interfaces:** Consumes: `validate_rule`, `is_safe_regex`, `load_rules`. Produces: `add(candidate: dict, rules_dir: Path, max_new: int = 5) -> AddResult(accepted: bool, id: str | None, errors: list[str])`; CLI `add --file <json>`, `list`, `revert <id>`, `disable <id>`, `export`. Writes only `rules/learned.json` via temp file + atomic replace under a lock file; ids `LRN-<n>`; provenance `{source, date}`; total cap 200.

- [ ] **Step 1:** Failing tests: valid add; duplicate of shipped/learned rule rejected; oversize text; malformed regex; `(a+)+` rejected; instruction-style text rejected; disallowed host; id path traversal attempt; two concurrent `add` processes both land or one cleanly fails, file always valid JSON; interrupted write (simulate by killing before replace) leaves old file intact; corrupt `learned.json` → refuse to write, exit 2; revert and disable; cap reached; `export` output validates and contains no non-learned rules; refuses any path outside `rules/`.
- [ ] **Step 2–4:** Run (fail), implement, run (pass). **Step 5:** Commit.

### Task 5: Compare mode and freshness line

**Files:** Modify `scripts/reporter.py`; Test `tests/test_compare.py`, `tests/test_freshness.py`; Fixtures: sample scanner JSON reports from local runs on mock skills.

**Interfaces:** Produces: `compare(predicted: list[Finding], report: dict) -> CompareResult(missed: list[dict], false_alarms: list[Finding], matched: int)`; CLI `compare <dir> <report.json>`; `freshness_line(meta: dict, latest: str | None) -> str` (pure; "current", "N behind", or "latest version unknown").

- [ ] **Step 1:** Failing tests: matched/missed/false-alarm counts on a fixture report; malformed or non-dict report → error exit 2; missing optional fields tolerated; `freshness_line` for equal, older, newer, unknown, and garbage versions.
- [ ] **Step 2–4:** implement; **Step 5:** commit.

### Task 6: SKILL.md, references, guide generation

**Files:** Create `SKILL.md`, `references/{semantic-rubric,official-sources,authoring-guide}.md`; add `guide` command to `reporter.py`; Test `tests/test_docs.py`.

**Interfaces:** `reporter.py guide` regenerates `references/authoring-guide.md` from rules (grouped by category, each do/don't with fix and evidence level); frontmatter declares minimal `allowed-tools` (Read, Grep, Glob, web fetch for the listed hosts, Bash limited to the three script commands and the author's own `skillspector scan` for comparison) and the informational `permissions` line; SKILL.md includes purpose, when to use, when NOT to use, usage (3 commands), the session-start refresh instruction, the semantic-review instruction, the learning instruction (always via `learn_rules.py add`, never by editing files), one worked example, limits and the not-affiliated statement.

- [ ] **Step 1:** Failing tests: authoring guide in the repo equals freshly generated output (no drift); every path mentioned in SKILL.md resolves; SKILL.md has the required sections and the example; description ≤ 300 chars; no literal trigger strings or disallowed hosts in any shipped markdown (scan with the checker).
- [ ] **Step 2–4:** Write docs, implement `guide`, run tests. **Step 5:** Commit.

### Task 7: Fixtures and calibration

**Files:** Create `tests/fixtures/<mock-skill>/` (ACME-named mocks reproducing each historical finding shape; known-good mocks), `tests/fixtures/HISTORY.md` (briefing), `tests/test_calibration.py`, `tests/calibrate_local.py` (reads local skill paths from env var `CALIBRATION_SKILLS_DIR`; skipped when unset; prints recall and precision).

**Interfaces:** Consumes Tasks 2–3. Produces: `docs/calibration.md` with measured recall (≥ 90% text/frontmatter findings) and precision (0 predicted findings on the five clean sets), semantic predictions listed separately.

- [ ] **Step 1:** Failing test: every mock bad skill yields exactly its expected rule IDs at expected lines; every good mock yields none.
- [ ] **Step 2–4:** Build mocks, tune rules, run local calibration against the real pre-fix commits (checked out into temp folders, never into the repo); iterate until both gates pass.
- [ ] **Step 5:** Commit mocks and numbers only (no real skill content).

### Task 8: README, graphics, discoverability

**Files:** Create `README.md`, `assets/{banner,flow,sample-report}.svg`, set repo topics and description.

**Prerequisite:** load the frontend-design and frontend-aesthetics skills in the session that writes the SVGs.

- [ ] **Step 1:** Failing test (`tests/test_docs.py`): README has title, one-line value statement, quick start, example, limits, not-affiliated line, links resolve, SVGs well-formed with no scripts or external references, animated banner honours reduced motion, accuracy numbers match `docs/calibration.md`.
- [ ] **Step 2–4:** Write README; hand-write SVGs (animated banner, flow graphic of refresh → check → semantic pass → report → learn, sample report generated from real output); run tests.
- [ ] **Step 5:** Commit; set GitHub topics (agent-skills, skillspector, nvidia, security, claude-code, linting) and repo description.

### Task 9: Dogfood and real scans

**Files:** Modify any submission file flagged; create `.skillspector-baseline.yaml` for outside-set files only.

- [ ] **Step 1:** Run `reporter.py check` on this repo: expect no predicted findings.
- [ ] **Step 2:** Run the local scanner helper, static, no baseline, on exactly the submission set: expect 0 findings.
- [ ] **Step 3:** Run one language-model-stage scan (local login, one job at a time, generous time limit) on the submission set: expect 0 findings; fix and rescan until stable.
- [ ] **Step 4:** Whole repo with baseline: expect 0 findings. **Step 5:** Commit.

### Task 10: Full verification, review, release

- [ ] **Step 1:** Full suite on Python 3.10, 3.12, 3.13, 3.14 (Windows) plus CI on Linux; ruff; Semgrep; config-guard scan.
- [ ] **Step 2:** Opus reviews all code, docs and artifacts (security review of `learn_rules.py` and the regex safety check; independent scan reproduction; docs truth check). Fix and re-review until approved.
- [ ] **Step 3:** Confirm CI green and branch up to date with the default branch; squash-merge; delete branch.
- [ ] **Step 4:** Fresh clone: re-run static scan and tests; report the exact submission file list.
