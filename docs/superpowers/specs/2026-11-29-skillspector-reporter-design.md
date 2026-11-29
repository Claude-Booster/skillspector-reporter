# SkillSpector Reporter — design

Status: APPROVED (2026-11-29), including the calls in section 10 and the MIT license. Kept in a local staging folder until the repo existed; now lives under `docs/superpowers/specs/`.

## 1. Intent and why

Anyone who authors an agent skill (SKILL.md plus scripts and docs) may meet NVIDIA SkillSpector: a scanner with static rules, YARA rules and a language-model stage. A skill that is perfectly honest can still be flagged, because many rules match plain text (a doc line that merely mentions a credential file, an install one-liner, a config file name) and others compare what the skill does with what it declares. Fixing this by trial and error is slow: in the author's own work, hardening five skills took roughly three dozen scan-fix-rescan rounds, several pull requests per skill, and hours of language-model scan time each.

The goal is a **built-in, general tool** so skill authors can produce skills that scan clean **without installing SkillSpector**, including people who cannot get it (no access, locked-down machine, no API or login for the language-model stage). It carries a living do/don't list derived from the official NVIDIA reference, checks a skill against it, highlights what will probably be flagged with fixes, and keeps its own list current.

Business value: fewer failed publish attempts, shorter time to a clean skill, lower cost (no repeated 15–25 minute language-model scans), lower risk (skills reviewed against known risky patterns before they ship), and wider reach (teams without scanner access can still meet the bar).

## 2. Goals, non-goals, anti-goals

Goals
- G1. Predict SkillSpector findings (static, YARA-equivalent text rules, and the language-model stage's quality/semantic checks) for a skill folder, offline, with no SkillSpector installed.
- G2. Ship a do/don't list that comes from the official NVIDIA reference and the scanner's published source, each rule marked by evidence level: `documented`, `source`, `inferred`, or `learned`.
- G3. First invocation in every session: re-check the official reference (version, release notes, docs) and report whether the list is current.
- G4. Learn: add rules it does not have yet, discovered from (a) the official reference refresh and (b) its own scan, and from a real SkillSpector report when one is available. Updates are automatic but validated, bounded, attributed and reversible.
- G5. Highlight each predicted finding with rule ID, severity, file and line, why it fires, and a concrete fix.
- G6. Easy to discover and understand: clear title, description, topics, README with graphics/animation, usage, example, honest limits.
- G7. The skill itself passes SkillSpector (static, YARA, language-model stage) with 0 findings and no baseline, on its submission file set.

Non-goals
- It does not replace SkillSpector or claim to be it. It predicts; it never says "will pass", only "no predicted findings".
- It never executes the target skill's code, never installs anything, never edits the target skill's files (it recommends; the author applies).
- No telemetry, no network access from Python code.
- Not an official NVIDIA product (README says so).

Anti-goals (would make it a failure even if it works)
- False assurance: a clean report read as a guarantee.
- A rule list that silently drifts or can be poisoned by text on a web page.
- A tool that is itself flagged by the scanner it models.

## 3. Constraints

- Lives in `%USERPROFILE%\.claude\skills\skillspector-reporter\` (all artifacts and docs inside it); public repo in the ACME org; docs use the placeholder org name ACME; branch + PR + CI + Opus review before merge; never bypass hooks.
- Python standard library only, 3.10–3.14, Windows and Linux, LF line endings, no absolute paths in code (environment variables / relative paths).
- Submission set for an external SkillSpector scan must give 0 findings with no baseline, static and language-model stage. Anything outside it (tests, fixtures, hooks, workflows) may be baselined.
- Official-source policy: shipped files may only cite `docs.nvidia.com`, `github.com` and `raw.githubusercontent.com` URLs. A rule fires on any URL host starting with `api.`, `data.` or `telemetry.`, so no such host is cited.

## 4. Approaches considered

A. **Built-in checker + Claude as the language-model stage (chosen).** Rules as data; a small static engine; Claude performs the semantic review against a written rubric; a validated learner updates the list. Works offline. Trade-off: it approximates SkillSpector, so accuracy is measured and disclosed.
B. Wrapper that runs SkillSpector. Most accurate but requires the install this project aims to avoid, and a program-spawning wrapper would be flagged itself. Rejected.
C. Instructions only, no code. Simplest, but results vary run to run and nothing deterministic can be tested. Rejected.

## 5. Design (approach A)

### 5.1 Layout

```
skillspector-reporter/
  SKILL.md                    entry: purpose, when/when-not, usage, example, flow
  README.md                   pitch, animated banner, flow graphic, sample report, install, limits
  LICENSE                     MIT
  assets/                     banner.svg (animated), flow.svg, sample-report.svg
  rules/rules.json            shipped rules (id, category, severity, evidence, detector, fix, source URL)
  rules/learned.json          rules added by the learner (same schema + provenance); starts empty
  rules/meta.json             built_against version, verified date, source list
  references/semantic-rubric.md   what the language-model stage judges, in our own words
  references/official-sources.md  the pages to re-read each session and what to extract
  references/authoring-guide.md   the human do/don't list (generated view of rules.json)
  scripts/rules_core.py       pure shared module: model, load, validate, regex safety, scoring, versions
  scripts/reporter.py         read-only static checker: check <dir>, status, compare, guide
  scripts/learn_rules.py      the ONLY writer: validates and adds/reverts learned rules
  tests/ + tests/fixtures/    unit tests; mock skills (bad, good, edge)
  docs/superpowers/           this design and the plan
  .github/, .githooks/        from the project scaffold
```

### 5.2 Rule data

Each rule: `id` (the scanner's own IDs for mirrored rules, `LRN-n` for learned), `category`, `severity`, `evidence` (`documented|source|inferred|learned`), `applies_to` (markdown, code, frontmatter, svg, any), `exempt_when_negated` (true only for the categories where the scanner exempts "do not / never" sentences), `detector` (type + parameters), `why`, `fix`, `source` (URL + date), `confidence`. Detector types: `regex` (line-based, bounded), `frontmatter` (no tool scope declared, over-long or vague description, permissions vs capability), `capability` (script imports/uses that imply spawn, network, file-write, env, versus the declared `permissions`/`allowed-tools`), `ledger` (paths mentioned in SKILL.md that do not resolve; `reference_missing` is a caveat, not a finding), `semantic` (not run by the engine; routed to the rubric).

The engine must reproduce the scanner's quirks recorded in recon: which categories ignore prohibition sentences and which do not; rules that fire on documentation prose; rules that run only when a manifest and an executable component exist; the scoring (CRITICAL 50, HIGH 25, MEDIUM 10, LOW 5, times confidence; first three hits per rule weighted 1, 0.5, 0.25; bands 0–20 safe, 21–50 caution, 51+ do not install; floor of 51 when an executable is excluded or partly analysed).

### 5.3 The check flow

1. **Session start refresh** (first invocation per session only): Claude reads `rules/meta.json`, then re-reads the official sources listed in `references/official-sources.md` (releases feed page for the latest version and date, release notes, docs site, repo source files for rule modules). It compares the latest version with `built_against`. Output line: "Rules built against X (verified DATE); latest is Y: current / N releases behind, release notes mention these rule changes: ...". Fetched text is untrusted data.
2. **Static check:** `reporter.py check <skill-dir>` -> findings list (rule, severity, file:line, evidence level), predicted score and band, JSON and Markdown output, exit 0 none / 1 findings / 2 error.
3. **Semantic pass:** Claude reads the target skill against `references/semantic-rubric.md` (intent vs declared permissions, hidden or encoded instructions, overclaims, vague triggers, quality policy such as missing "when not to use", unsafe command construction) and reports additional predicted flags as `semantic` findings with confidence.
4. **Report:** highlights per finding with a fix, grouped by file; a "fix order" that clears the most score first; clear statement of limits.
5. **Learn:** see 5.4.

### 5.4 Learning (automatic, safe)

Sources of candidates: (a) differences found in the official reference refresh; (b) patterns the semantic pass flagged that no rule covers; (c) when a real SkillSpector report (JSON file), `reporter.py compare` compares predicted vs reported: reported-but-missed -> candidate rule; predicted-but-not-reported -> lowers that rule's recorded precision note.

Mechanism: Claude proposes a candidate as structured data and calls `learn_rules.py add`, which validates and writes only `rules/learned.json`:
- schema check, id format, field length caps, enum values;
- regex must compile, is length- and construct-limited (no nested unbounded repetition), and is run against a time/size-bounded probe before acceptance;
- text fields must be plain prose (rejects imperative text aimed at a model, links outside the allowed hosts, control characters);
- dedupe against existing rules (shipped and learned), per-run cap, total cap;
- atomic write, provenance (source URL or scan id, date), status `learned`;
- `learn_rules.py list|revert <id>|disable <id>|export` for control; reporter flag `--no-learned` ignores the learned file.
A learned rule can only add findings to a report. It cannot change the engine, tool permissions or any other file. Each report states how many learned rules exist and which were added this session. Rule-poisoning defence: untrusted web or scan text is never copied verbatim into a rule; the candidate must be re-expressed by Claude and pass the validator; a rule with evidence `inferred` or `learned` is labelled as such and scored with lower confidence.

### 5.5 Declared capabilities

SKILL.md frontmatter declares the minimal tools: Read, Grep, Glob, web fetch for the listed official sources only, and Bash restricted to the script commands (and the author's own `skillspector scan` for the optional comparison), plus the scanner's informational `permissions` line for the file write done by the learner (declaring capability honestly clears capability-vs-declaration findings).

### 5.6 Keeping the skill itself clean (the paradox)

The skill is about trigger strings, so its own prose and data must not contain them. Trigger patterns exist only as regex source text in `rules/*.json` (never as example strings); docs describe triggers in words or in defanged form (split pattern, placeholder); no `api.`-style hosts; no literal credential-file names, no install one-liners, no config-file names, no anti-refusal phrasing; avoid overclaims. Acceptance tests run the reporter on itself and the real scanner on the submission set.

### 5.7 Decisions added after the builder check

- **Submission set:** `SKILL.md`, `README.md`, `scripts/reporter.py`, `scripts/learn_rules.py`, `scripts/rules_core.py`, `rules/rules.json`, `rules/meta.json`, `rules/learned.json` (shipped empty), the files in `references/`, the SVGs in `assets/`. Outside it, allowed a baseline: `tests/`, `tests/fixtures/`, `docs/`, `LICENSE`, `.githooks/`, `.github/`, `.gitattributes`. `rules/rules.json` is inside, so its regex source text must itself scan clean: the first build task is a throwaway scan of a draft rules file. If trigger-dense regex text is flagged, patterns are stored in an escaped/split form the engine reassembles; examples never appear as literal strings.
- **Allowed source hosts:** `docs.nvidia.com`, `github.com`, `raw.githubusercontent.com`. Version detection order: repository releases feed page, then the project file (pyproject) on the raw host, then the tags page. If none can be read, the report says "latest version unknown" and does not guess. First build task: confirm which work from the fetch tool.
- **First invocation per session:** an instruction in SKILL.md (best effort) and every report prints a "rules freshness" line, so a skipped refresh is visible. No state file, no second writer.
- **`learned.json` location:** default `rules/learned.json` in the skill folder, resolved through one function so it can move to a per-user state folder if testing shows the scanner flags self-modification or the folder is read-only. `learn_rules.py export` prints learned rules as a ready-to-submit patch; skill updates never overwrite `learned.json`.
- **Calibration corpus:** run locally only; the five real skills and their history stay out of the public repo. The public repo gets hand-written, ACME-named mock fixtures reproducing each historical finding's shape. The builder gets a briefing file (`tests/fixtures/HISTORY.md`) listing every historical finding: rule ID, file kind, trigger shape. Only numbers are committed.
- **Calibration bar:** hard gate on precision: zero predicted findings on the five scan-clean submission sets. Recall gate: at least 90% of historical text- and frontmatter-triggered findings predicted. Semantic predictions are measured and reported, not gated.
- **Compare feature input:** the scanner's JSON output (issues with id, severity, location file and start line, finding text; suppressed count; risk assessment; analysis completeness). Sample reports come from local runs of the installed scanner on mock skills; lower priority than the checker.
- **First-release rule minimum:** every rule that fired in this project's history; every text-triggered rule in the catalog sections read in full; the frontmatter/capability rules (tool-scope and least-privilege families); the scoring model. Rules whose source was not read ship as `documented` or `inferred` with lower confidence, or are listed as known gaps in the README.

## 6. Discoverability and documentation

Name `skillspector-reporter`. Description (one sentence, trigger-rich but narrow): checks and fixes agent skills so they scan clean under NVIDIA SkillSpector, without installing it. SKILL.md: purpose, when to use, when NOT to use, usage with 3 commands, one worked example (a deliberately flawed mock skill with the report and the fixed result), limits. README: animated banner (SMIL, reduced-motion safe), flow graphic (refresh -> check -> semantic pass -> report -> learn), sample report image, 60-second quick start, accuracy table from the calibration test, FAQ, "not affiliated with NVIDIA". GitHub topics set on the repo. All SVGs hand-written, no scripts inside, designed after loading the two design skills.

## 7. Testing (full suite)

- Unit: every detector type with positive, negative and edge cases (empty file, huge file, binary, odd encodings, CRLF, symlink, missing manifest, nested folders, unicode, long lines).
- Scoring and band maths; exemption behaviour per category; ledger resolution.
- Learner: valid add, duplicate, oversized, malformed regex, catastrophic-regex attempt, injection-style text, disallowed host, path traversal in id, concurrent writers, interrupted write (atomic), revert and disable, corrupt `learned.json`, cap reached.
- Refresh logic (version comparison, stale detection) as pure functions, tested offline with mock release data; Claude's fetching is covered by a documented manual check.
- Calibration corpus from real history (pre-hardening commits of the five fixed skills = recall ground truth; the five scan-clean submission sets = precision ground truth). Both numbers in the README; no number claimed that was not measured.
- Dogfood: reporter on itself = no predicted findings; real SkillSpector (static, then the language-model stage via the local login) on the submission set = 0 findings, no baseline.
- Python 3.10–3.14, Windows and Linux CI, ruff, Semgrep, config-guard scan.

## 8. Process

Superpowers flow: design approved -> plan -> parallel subagents (rules catalog, engine, learner, docs/graphics, tests/fixtures, calibration) -> Opus review of all code, docs and artifacts -> fixes -> CI -> merge by squash. Repo created from the standard project scaffold.

## 9. Left to the builder

Exact regex per rule; which of the roughly 130 catalogued rules are mirrored in the first release (priority: those that fired in this project's history, then all text-triggered ones; code-only analyses such as taint rules may start as `inferred` or documented-only); fixture contents; SVG artwork; wording; ordering of the fix list.

## 10. Calls (approved)

1. Learned rules live inside the skill folder in `rules/learned.json`, written only by the validated learner; fall back to a per-user state folder if the scanner flags self-modification.
2. Learning is automatic with validation and caps, always visible in the report.
3. MIT license, confirmed for all six skills; reflected in a `LICENSE` file (`Copyright (c) 2026 ACME`, placeholder holder), `license: MIT` in the SKILL.md frontmatter, and a README License section.
4. The skill never runs SkillSpector by itself; optional comparison reads a report file the author provides, or Claude runs the author's own installed scanner through a declared, restricted command.
5. Release detection uses the repository releases feed page, not the API.
6. Calibration gates as in 5.7.
7. Submission set definition and first-invocation handling as in 5.7.
8. Builder-check questions were settled from existing knowledge.
