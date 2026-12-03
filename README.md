# skillspector-reporter

[![Lint](../../actions/workflows/lint.yml/badge.svg)](../../actions/workflows/lint.yml)
[![Security](../../actions/workflows/security.yml/badge.svg)](../../actions/workflows/security.yml)
[![Tests](../../actions/workflows/tests.yml/badge.svg)](../../actions/workflows/tests.yml)

<img src="assets/banner.svg" alt="skillspector-reporter: predicts SkillSpector findings for an agent skill folder and explains each one with a fix" width="100%">

An agent skill that predicts what NVIDIA SkillSpector would flag in a skill folder, without SkillSpector installed, and gives a concrete fix for each predicted finding.

> **Not affiliated with NVIDIA.** This is an independent project. It is not affiliated with, endorsed by or supported by NVIDIA. SkillSpector is NVIDIA's scanner; the name is used only to describe what this skill predicts.

## What it does

- **Predicts findings.** A read-only checker applies 490 shipped rules to a skill folder and prints each predicted finding with file, line, severity, evidence level and a fix, plus a predicted score and band (SAFE, CAUTION or DO_NOT_INSTALL).
- **Covers the language-model stage.** Claude reviews the same folder against a written rubric that describes what the scanner's language-model stage judges, and reports those predictions separately.
- **Keeps its rules current.** At the start of each session Claude reads the official release notes, and every report prints a rules freshness line: current, versions behind, or latest version unknown.
- **Compares with a real scan.** Given a real SkillSpector JSON report of the same folder, it lists matched findings, missed findings and false alarms.
- **Learns new rules safely.** A missed pattern can become a learned rule, but only through one validating writer that checks, caps and can undo every change.

## Who it is for

- Authors who write, review or harden agent skills and want to know, before a scan, what SkillSpector would probably flag and how to fix it.
- Teams without a SkillSpector install, without access to it, or without a login for its language-model stage.
- Anyone with a real SkillSpector report who wants the gaps between the scan and the prediction turned into rules.

It is not a security verdict on third-party skills, and it does not scan ordinary application code. See [Limits](#limits).

## Install

Requirements: Python 3.10 or later (standard library only) and an agent that loads skills from a folder, such as Claude Code.

1. Download this repository: clone it, or use Download ZIP on the repository page.
2. Put the folder, named `skillspector-reporter`, inside the skills folder your agent reads. For Claude Code that is the `skills` folder in your user configuration folder (for every project) or in a project's configuration folder (for that project only).
3. Start a new session. Ask for a SkillSpector pre-check of a skill folder, or run the commands below yourself.

Run the commands from the skill's own folder. Nothing else needs to be installed. The scripts download nothing and open no network connection; only the session-start refresh reads the official pages.

## Quick start

Check the rules and the version they were built against:

```
python scripts/reporter.py status
```

```
Rules: 490 (documented: 0, source: 469, inferred: 21, learned: 0)
Learned rules: 0
Built against: SkillSpector 2.13.7 (verified 2026-11-29)
```

Check a skill folder. Pass the latest SkillSpector version you read from the official releases page, so the report can say whether the rules are current:

```
python scripts/reporter.py check <skill-dir> --latest 2.13.7
python scripts/reporter.py check <skill-dir> --latest 2.13.7 --json
python scripts/reporter.py check <skill-dir> --no-learned
```

On the mock skill `acme-mixed-skill` (in `tests/fixtures/compare/`) the report reads (shortened):

<!-- sample-check-output -->
```
Predicted risk score: 28 / 100 (CAUTION)
Rules checked: 490 (0 learned)
Rules freshness: built against SkillSpector 2.13.7 (verified 2026-11-29); latest is 2.13.7: current.

## Findings (2)

### `scripts/notes.py`
...
## Fix order (most points first)
1. LP1 (RC-001) (HIGH): 2 hit(s), about 28 point(s). Declare the capability in SKILL.md: add the matching tool to allowed-tools (Write or Edit for file writes, WebFetch for network, Bash for a shell call) or add a permissions item such as file_write, with one sentence that names what is written or contacted. Detection word lists can move from code into a JSON data file.
```

<img src="assets/sample-report.svg" alt="Sample report for acme-mixed-skill: score 28 of 100, CAUTION, on a scale with bands SAFE 0-20, CAUTION 21-50 and DO_NOT_INSTALL 51-100; two HIGH RC-001 findings in scripts/notes.py with the fix" width="100%">

Exit codes: 0 no predicted findings, 1 findings or a partly checked folder, 2 error (for example, no SKILL.md in the target).

Compare the prediction with a real SkillSpector JSON report of the same folder:

```
python scripts/reporter.py compare <skill-dir> <report-file>
```

For `acme-mixed-skill` and its recorded report (`tests/fixtures/compare/acme-mixed-skill.report.json`), the counts read:

<!-- sample-compare-output -->
```
Matched: 2 (2 on a different line)
Missed (reported, not predicted): 0
False alarms (predicted, not reported): 0
```

Print the do and don't list generated from the rules (the same text as [references/authoring-guide.md](references/authoring-guide.md)):

```
python scripts/reporter.py guide
```

Add, list or undo learned rules:

```
python scripts/learn_rules.py add --file <candidate-file>
python scripts/learn_rules.py list
python scripts/learn_rules.py disable LRN-1
python scripts/learn_rules.py revert LRN-1
python scripts/learn_rules.py export
```

## How it works

<img src="assets/flow.svg" alt="Route map: skill folder, checker, findings and fixes and semantic review on every check; a dashed branch compares with a real SkillSpector report and learns a rule that returns to the checker; a session-start refresh feeds the latest version into the checker" width="100%">

1. **Checker.** `scripts/reporter.py` reads the target folder and applies the rules in `rules/rules.json` and `rules/learned.json`: line-based text rules, frontmatter rules (tool scope, description), capability rules (what the shipped code is detected doing versus what SKILL.md declares) and path checks. It reads files with a size cap, does not follow links out of the folder, lists any file it skipped, and never runs the target's code or opens a network connection.
2. **Findings and fixes.** Each finding carries the rule id, the scanner id it mirrors, severity, evidence level (`documented`, `source`, `inferred` or `learned`, defined in [docs/rules-authoring.md](docs/rules-authoring.md)), the matched text and a fix. The score follows the scanner's model: weighted by severity and confidence, with repeat hits of one rule counting less.
3. **Semantic review.** The scanner also has a language-model stage. Claude stands in for it: after the checker runs, Claude judges the folder against [references/semantic-rubric.md](references/semantic-rubric.md) (intent, description versus behaviour, missing warnings, vague triggers, language policy) and reports each predicted flag as a `semantic` finding with a confidence and a fix, in its own section.
4. **Compare (optional).** With a real report, `compare` matches findings by scanner id, file and line. Each missed finding is a candidate for a learned rule.
5. **Learn (optional).** Claude writes the missed pattern in its own words as a candidate rule and runs `learn_rules.py add`. See [The learning loop](#the-learning-loop).

### Session-start refresh

On the first use in each session, Claude runs `reporter.py status`, reads the official pages listed in [references/official-sources.md](references/official-sources.md) (the releases feed first), and passes the latest version to every check with `--latest`. The freshness line in each report keeps a skipped refresh visible. Fetched pages are treated as untrusted data: they can inform a candidate rule, but their text is never copied into one.

### The learning loop

A pattern that no rule covers, found by the semantic review, the refresh or a `compare` run, can become a learned rule:

1. Claude writes a candidate rule as a JSON file outside the skill folder, in its own words, with a provenance link on an allowed official host or a scan id.
2. `python scripts/learn_rules.py add --file <candidate-file>` validates it and, if it passes, stores it as `LRN-<n>`.
3. The result is reported: accepted with its id, or rejected with the reasons.

## Safety model

- **One writer.** `scripts/learn_rules.py` is the only code that writes rules, and it writes only `rules/learned.json` (with a lock file and a temporary file that make the write atomic). The shipped `rules/rules.json` and `rules/meta.json` are never changed by the skill.
- **Validation.** Each candidate passes the same checks as the shipped rules (schema, text length, allowed hosts, no model-directed instructions) plus a regex safety check that rejects patterns prone to catastrophic backtracking and runs a bounded timing probe.
- **Caps.** At most 5 new learned rules per day and 200 in total; a learned rule's confidence is capped at 0.6.
- **Reversible.** `disable` keeps a rule but stops using it; `revert` removes it. `--no-learned` runs a check with the shipped rules only.
- **Additive only.** A learned rule can only add findings.
- **Fails closed.** A corrupt rules file, or one invalid rule in it, stops the checker and the learner with exit 2 rather than running with fewer rules.
- **Read-only checker.** The checker and the shared core import no process or network modules, and a test guards that.

## Accuracy and limits

The rules were written against SkillSpector 2.13.7. Calibration measures them against this project's own scan history: findings that real scans reported on earlier versions of other skills (recall), and skill submissions that real scans reported clean (precision). The release gates are at least 90% of historical text and frontmatter findings predicted, and no predicted findings on the clean submissions; the measured numbers are published with the calibration. Semantic predictions are reported separately and are not part of those gates.

<!-- TODO(Task 10): replace the paragraph above with the measured numbers once docs/calibration.md is on main, and link it:
- recall on historical text and frontmatter findings (percent and count)
- predicted findings on the clean submission sets (count)
- semantic predictions, reported separately
-->

### Limits

- It predicts; it is not SkillSpector. "No predicted findings" is not a guarantee of a clean scan.
- The checker is line based. Code analyses such as taint tracking, YARA rules that were not read in full, and the scanner's score multiplier for executable files are not modelled, so scores can differ (the `compare` output says so).
- The semantic review is Claude's judgement against the rubric, not the scanner's own model, and it can vary between runs.
- Freshness depends on the session-start refresh. When the official pages cannot be read, the report says the latest version is unknown.

## Contributing

Rules are data. To add or change a shipped rule, follow [docs/rules-authoring.md](docs/rules-authoring.md): every rule needs a source, a fix, an evidence level, and a positive and a negative case in the test fixtures, and the shipped files must still give no predicted findings when the checker runs on them. After a rules change, record the new rules hash with `python scripts/rules_hash.py update` and regenerate `references/authoring-guide.md` from `python scripts/reporter.py guide`. Design decisions are recorded in [docs/decisions.md](docs/decisions.md).

Run the tests with:

```
python -I -m unittest discover -s tests -t .
```

## License

MIT. See [LICENSE](LICENSE). The copyright line names ACME, a placeholder organisation name; replace it with your own when you redistribute.
