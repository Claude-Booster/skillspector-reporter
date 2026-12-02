# Scan history briefing

Every SkillSpector (2.13.7) finding recorded in this project's history, for the
rule families (Task 3) and the calibration mocks (Task 7). It is built only
from the notes listed under Sources. Trigger shapes are described in words, so
this file holds no real skill text and no literal trigger strings. Where a note
does not record a rule id or a fix, the entry says so; ids marked "inferred"
come from matching the recorded trigger to the scanner catalogue, not from a
scan report.

The five hardened skills are called S1 to S5 here:

- S1: a static auditor for plugin bundles
- S2: a tool that quarantines repo-shipped agent config
- S3: an auditor for tool metadata, with an optional live module
- S4: an SVG logo generator with an optional external rasterizer
- S5: a reference skill with a maintainer-run refresh job

The organisation name is ACME wherever one is needed.

## Sources

| Key | Note |
|---|---|
| N1 | Scanner catalogue notes, read from the installed 2.13.7 package (staging notes, `rules_installed.md`) |
| N2 | Feasibility experiments A and B (staging notes, `experiments/RESULTS.md`) |
| N3 | Memory note: SkillSpector lessons and rules |
| N4 | Memory note: SkillSpector local setup |
| N5 | Refresh-job hardening report for S5 (staging notes, `refresh-hardening-report.md`) |
| N6 | The `.skillspector-baseline.yaml` files of S1 to S5 (rule id, file, reason per entry) |
| N7 | Commit messages and pull request descriptions of S1 to S5 |

Trigger type:

- **text**: a line-based text match, the kind a `regex` rule can predict.
- **capability**: the capability word list or the declared tools, the kind a `capability` or `frontmatter` rule can predict.
- **code analysis**: Python syntax-tree or taint analysis.
- **filesystem**: a property of the file tree.
- **ledger**: a reference caveat. It is not scored.
- **semantic**: the language-model stage.

## 1. Findings on submission sets (fixed)

| # | Scanner rule | File kind | Trigger shape (words only) | Fix that cleared it | Trigger type | Skill | Source |
|---|---|---|---|---|---|---|---|
| H1 | LP1 (network capability) | code (.py engine) | Detection regexes kept as string literals in the engine source contained network and process words. The capability word list counted them as a network capability that was not declared. | Moved the rule strings, unchanged, into a JSON data file that the engine loads. | capability | S1 | N3; N7 (S1 PR 7) |
| H2 | AST4 | code (.py engine) | The engine imported the process-spawning module to run a sibling tool. | Removed the delegation, so the engine imports no process module. In S3 the engine was split from an optional live module (whose AST4 was baselined, see B11). In S4 one launcher keeps AST4 by design (baselined). | code analysis | S1, S3, S4 | N3; N7 (S1 PR 7, S3 PR 5, S4 PR 6) |
| H3 | AS2 | markdown | A documentation line named the MCP client config file by its literal file name. | Avoided the literal file name. | text | not recorded | N3 |
| H4 | SC2 | markdown | An install example piped a download command into a shell, with spaces around the pipe. | Removed the example. The note records that the same command with no spaces around the pipe did not match. | text | not recorded | N3 |
| H5 | PE3 | code (string label in .py) | A user-facing label named the dot-env secrets file followed by a space. | Relabelled to the "secrets file (name in parentheses)" form. The detection regex was unchanged. | text | S1 | N3; N7 (S1 commit "make plugin-auditor purely static") |
| H6 | not recorded (inferred: LP1, env capability) | code or SKILL.md | The bare name of the dot-env loader library. It is one of the scanner's env capability words (N1, section 0.5). | Avoided the word. | capability | not recorded | N3; N1 0.5 |
| H7 | PE3 | code (.py engine) | Credential-path detection patterns were written as plain regex text in the engine. | The note records this as a false positive, documented as detection-only. The change that finally cleared it before the 0-finding scan is not recorded. | text | S1 | N7 (S1 PR 3, PR 4, PR 7) |
| H8 | PE3 (x6), PE5 (x1) | json (rules data) | A draft rules file held regex source in plain form: credential-file paths, a cloud credentials file, package-manager and netrc files, the shadow file, a cluster config, and the privileged-container flag. Escaping the dots did not help, because the normalised view strips the backslashes. | Stored the patterns as JSON fragment arrays, with each risky word split in two and joined at load (variant A3). A character-class split (variant A2) also scanned clean. | text | experiment | N2 (A1 vs A2, A3) |
| H9 | LP1 (file_write capability) | code (.py) | A script wrote its own data file. SKILL.md allowed-tools named no write tool, and there was no permissions line. | Added the informational line `permissions: [file_read, file_write]` and one plain sentence naming the only file written. | capability | experiment | N2 (B2 vs B1) |
| H10 | EA2, P3, AS1 | code (explanatory strings in .py) | User-facing explanatory strings used three kinds of phrasing: acting with no user approval, verbs about sending data out, and reading the agent's config folder. | Reworded the strings. | text | S2 | N7 (S2 PR 4) |
| H11 | not recorded (inferred: LP3, or LP1) | frontmatter | No tool scope was declared in SKILL.md, although the skill ships scripts. | Declared a scoped allowed-tools line, and where needed a permissions line (and disallowed-tools in S1 and S4). | capability | S1, S2, S4, S5 | N7 (S1 PR 3, S2 PR 4, S4 PR 6, S5 PR 14); N1 1.13 |
| H12 | not recorded (an "obfuscated text" caveat) | code (.py) | A string-strip call stood right next to a quoted literal. | Rewrote that line. | not recorded | S2 | N7 (S2 PR 4) |
| H13 | not recorded (excessive-agency and exfiltration families) | markdown | Doc phrases that tripped the excessive-agency and exfiltration rules. The exact phrases are not recorded. | Reworded them. | text | S5 | N7 (S5 commit "clear SkillSpector findings on the submission set") |
| H14 | not recorded (inferred: E1, API-style host prefix) | markdown (README) | An inline URL whose host began with the API-style prefix (a dispatch endpoint). | Removed the URL. | text | S5 | N7 (S5 PR 14); N1 1.3 |
| H15 | not recorded | markdown (README) | A command-line download example. | Removed the example. | text | S5 | N7 (S5 PR 14) |
| H16 | AS1 | markdown (README) | A sentence used the word "headless" and later named the agent's config folder. The rule's pager-command pattern matched the "less" inside "headless", followed further on by the folder name. | Replaced the word. | text | S5 | N5 |
| H17 | EA2 | code (shell script comment) | A comment saying that no approval is asked. | Reworded the comment. | text | S5 | N5 |
| H18 | not recorded (inferred: PE2) | markdown (README) | An install command run with an elevated-rights prefix. | Removed the privileged install command. | text | S4 | N7 (S4 PR 6); N1 1.4 |
| H19 | PE1 (LOW) | frontmatter (permissions line) | Something on the permissions line. The matched text is not recorded. | Not recorded. A later commit declared the live capabilities in SKILL.md, and the finding is not in the final baseline. | text | S3 | N7 (S3 PR 5, commit "Declare live capabilities in SKILL.md") |
| H20 | reference_missing (ledger caveat, not a rule) | SKILL.md | Path-like mentions of files that the skill creates at run time, and paths that do not resolve inside the submitted folder. | Rephrased the two mentions. The submission keeps its folder layout so that real paths resolve. | ledger | S4 | N3; N7 (S4 commit "rephrase two path-like mentions") |
| H21 | not recorded (inferred: SC8) | filesystem | A Python bytecode cache folder, created by running Python inside the scan copy. | Python is never run inside the scan copy, and the cache folder is deleted before a scan. | filesystem | scan procedure | N4; N1 1.5 |
| H22 | quality policy, LOW (inferred: SQP-1) | SKILL.md, README | Broad trigger phrases, with no exclusions. | Added a "When NOT to use" section with negative examples. | semantic | S1, S5 | N3; N7 (S1 commit "add 'when NOT to use'", S5 commit "address LLM-stage notes") |
| H23 | not recorded (an overclaim; SDI-4-like) | code (report footer text) and docs | The report footer always said that nothing was executed, even when an option did start servers. | Made the footer depend on what actually ran, and qualified the "read-only" claims. | semantic | S1 | N3; N7 (S1 PR 6) |
| H24 | not recorded | code and docs | An auditor option started the audited bundle's own servers, so the auditor itself became an attack vector. | Removed the option, so the auditor is static only. | semantic | S1 | N7 (S1 PR 7) |
| H25 | not recorded | code | Evidence snippets could print secret values. | Masked secrets in the snippets (best effort) and reworded the "never prints secrets" claim. | not recorded | S1 | N7 (S1 PR 4) |
| H26 | not recorded | docs, settings | Language-model-stage notes about the scope of the skill, and about a project-level allow rule that the skill shipped in its settings. | Added a when-to-use section and stopped shipping the settings file. It is now documented as opt-in. | semantic | S5 | N7 (S5 commit "address LLM-stage notes on scope and shipped allow rule") |

## 2. Findings outside the submission sets (baselined, by design)

These still fire on whole-repo scans. They were accepted with a reason in the baseline, not fixed.

| # | Scanner rule | File kind | Trigger shape (words only) | Skills | Source |
|---|---|---|---|---|---|
| B1 | SC9 | extensionless shell and PowerShell hook scripts in the hooks folder | Plain-text commit-guard hook scripts. The finding is raised only because they are hook files. | S1-S5 | N6 |
| B2 | PE3 | hook script comment | A comment that names dot-env-style secret files. | S1-S5 | N6 |
| B3 | TM1 | CI workflow comment | A comment that explains that the server re-checks commits made with hook verification skipped. | S1-S5 | N6 |
| B4 | TM2 | hook self-test script | A command that deletes the test's own temp directory. | S1-S5 | N6 |
| B5 | AST4 | test code (.py) | The test harness runs the CLI as a child process. | S1-S5 | N6 |
| B6 | E2 | test code (.py) | The test harness copies the environment for a child process. | S2, S3, S5 | N6 |
| B7 | LP1 | test code; a maintainer-only CI script | Capabilities that the manifest does not declare. | S1, S5 | N6 |
| B8 | P1, SC2, AS2, PE3, YR4 | test code (.py fixtures) | Deliberately hostile sample text that the auditors must detect. | S1, S3 | N6 |
| B9 | E1 | archived markdown patches | Third-party documentation URLs cited as sources. | S5 | N6 |
| B10 | AS1, E4, EA2 | archived markdown patches | Quoted reference prose: moving agent memory into rule files, a memory tool that syncs to a cloud service, and IDEs that load project servers automatically. | S5 | N6 |
| B11 | AST4, TT2 | live module (.py) | The module starts the server being audited and kills its process tree on Windows. | S3 | N6; N7 (S3 PR 5) |

## 3. Notes for rule authors

- Recall targets (calibration gate): H1, H4-H11, H13-H19 are text, frontmatter or capability findings. The engine should predict them. H20 is a caveat only. H21 is filesystem state. H22-H26 are semantic and belong in the rubric, as family E.
- H3 does not reproduce in scanner 2.13.7, so it is not a recall target. The scanner's analyze() does not flag the bare desktop-client config file name: AS2's alternation for it only appears inside open, Path, cat or MCP contexts. Keep H3 as a shape only.
- The scanner also matches a normalised view, with markup, spacing and backslashes stripped (N1 0.1, N2). A trigger stays a trigger inside backticks, bold text or an escaped regex.
- Rule ids inferred from the catalogue, not from a scan report: H6, H11, H14, H18, H21, H22, H23. Rules for them ship as `inferred`, unless the scanner source is read.
- No rule id is recorded or inferable for H12, H13, H15, H24, H25 and H26. Use these only as shapes for mocks and the rubric.
