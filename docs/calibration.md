# Calibration

Measured 2026-12-03 with the SkillSpector static stage only (no language-model stage), running one scan at a time. The rules are built against SkillSpector 2.13.7 (`rules/meta.json` `built_against`). Every set was scanned with 2.13.7 and again with 2.13.8.

## What was measured

### Real skills

There are 12 sets in all, from five hardened skills:

- **7 pre-fix snapshots:**
  - plugin-auditor: two commits
  - claude-code-ecosystem: two commits
  - logo-forge, config-guard, mcp-auditor: one commit each
- **5 clean (final) snapshots:** one per skill.

Each snapshot was exported to a temporary folder outside the repo and reduced to the submission set. No real skill text is committed, only the numbers below and the ACME mocks.

### ACME mocks

The mocks are in `tests/fixtures/calibration/`:

- 23 bad mocks. They reproduce every recall target in `tests/fixtures/HISTORY.md`, the Task 6 follow-ups and the review repros.
- 3 good mocks.

For each mock, `expected.json` records the reporter findings, the real 2.13.8 scanner findings and both scores. `tests/test_calibration.py` checks them.

### What counts toward recall

Only text, frontmatter and capability findings count. Scanner ids from stages the reporter does not model are excluded: AST*, TT*, AE*, BH*, SC8 and SC9.

On 2.13.7 that excludes 15 of the 57 issues: AST4 11, TT2 3, AE1 1, and no BH, SC8 or SC9. On 2.13.8 it excludes 15 of 56, with the same split.

Matching is by scanner id, file and line. LP1 is matched on file only, because the scanner reports it at line 1 (see `docs/decisions.md` item 8).

## Results

| Scanner | Recall, text findings (all 12 sets) | Recall, all scanner ids | Precision (predicted findings the scanner also reported) | Predicted findings on clean sets not in the scan |
|---|---|---|---|---|
| 2.13.7 | 41 / 42 = 97.6% | 52 / 57 = 91.2% | 52 / 52 = 100% | 0 |
| 2.13.8 | 40 / 41 = 97.6% | 51 / 56 = 91.1% | 51 / 52 = 98.1% | 0 |

**The clean-set gate was reinterpreted.** The plan asked for zero predicted findings on the clean sets. The 5 clean snapshots in fact carry 5 predicted findings:

- 1 LP1 on claude-code-ecosystem.
- 1 AST4 on logo-forge.
- 3 on mcp-auditor (AST4 x2 and PE1).

The scanner also reports all 5. Each sits in a file that the skill keeps on purpose and records in its scan baseline. So the gate used here is "no predicted finding on a clean set that the scanner does not report", and that count is 0. config-guard and plugin-auditor predict 0 findings, and the scanner reports 0 for both.

The ACME mocks agree with 2.13.8 on every finding (scanner id, file and line). They also agree on the score, except for three mocks, which are listed below.

To reproduce the table:
1. Make a folder that holds `<name>/` (a skill) and `<name>.report.json` (its scan) for each set.
2. End the names of the clean sets in `-clean`.
3. Set `CALIBRATION_SKILLS_DIR` to that folder and run `python tests/calibrate_local.py`.

## Scanner installs

The scanner lives in its own virtual environment beside the skill tools, created with uv. That venv has no lock file, so the versions below are the installed versions, not a pin.

- **2.13.7:** the version installed at the start of Task 7.
- **2.13.8:** installed on 2026-12-03 with `uv pip install --python <venv>/Scripts/python.exe "skillspector==2.13.8"`. This replaced only the skillspector package; the other 75 packages were unchanged.

## Known misses and differences

### Misses and false alarms

- **E1, multi-line upload.** A curl upload whose data flag sits on a continuation line is missed. The scanner's pattern spans lines, while the checker is line based. This is the only text miss on either version.
- **E4 under 2.13.8.** 2.13.8 narrowed E4 pattern #1, so "session" alone no longer matches; it now needs "history", "context" or "log" after it. RA-092 still mirrors the 2.13.7 pattern. It fires on "send session memory", which is one false alarm on 2.13.8 and a match on 2.13.7.
- **H15 (command-line download) does not reproduce.** Neither version reports the README download example. Both also stay silent on the curl -LO, curl -o, wget -O, Invoke-WebRequest -OutFile, pip download and git clone variants. The checker predicts nothing for any of them either.
- **TM1 on `docker run --rm`.** 2.13.7 reported a LOW TM1 hit (confidence 0.15) on this line. 2.13.8 does not, and the checker matches 2.13.8.

### Score differences

- **Lower confidence on inferred rules.** These use a lower confidence than the scanner. For example, the AST2-like and AST4-like rules use 0.6, against the scanner's 0.85 and 0.7. So acme-dup-lines predicts 99 against 100, and the compare fixture predicts 14 against 16.
- **Decay order within one scanner id.** For hits of equal severity, the scanner takes them in its own pattern order, while the checker takes them in file and line order. So acme-h08 predicts 66 against 65, and acme-p6-code-strings predicts 46 against 47.

### P6 in code files

These approximations are listed in `docs/decisions.md` item 10. They were verified against 2.13.8 with an ACME probe (16 scanner issues). Every P6 and PE1 finding matched except one:

- **Python `return prompts` in a function that does not bind the name.** The scanner reports it; the checker treats every Python `return <noun>` as a local return and misses it.

Other approximations, not seen in the probe:
- **Identifier lookahead after a qualified target.** The checker applies the lookahead even after a qualified target such as "your rules_list", which errs low.
- **All code extensions.** The checker applies the identifier exemption to every code extension, which errs high.

### Executable files and the multiplier

- **SVG files.** For the multiplier, an SVG counts as executable only when one of the SVG active-content checks matches. The scanner's full passive-SVG parser is not ported.
- **TypeScript declarations.** The scanner does not count a `.d.ts`, `.d.cts` or `.d.mts` file as executable when its content is an inert declaration. The checker counts it as executable, which errs high on the score.

### Not modelled

The code-structure findings are not modelled: AST beyond the regex approximations, taint tracking (TT2) and AE1.

## Semantic predictions (listed separately)

HISTORY H22 to H26 come from the language-model stage:

- broad triggers with no exclusions
- an overclaiming footer
- an auditor option that ran the audited code
- secrets in evidence snippets
- scope notes

Only the semantic review predicts these, using `references/semantic-rubric.md`. They are not part of the recall above, because this calibration ran the static stage only. Calibrating the language-model stage is Task 9.

## Scanner version delta (2.13.7 to 2.13.8)

The rules stay `built_against` 2.13.7, because they were not re-verified one by one against 2.13.8. The 2.13.8 source changes 13 files. These are the ones that touch findings:
- `static_patterns_data_exfiltration.py`: E4 pattern #1 is narrowed, and E1 gains Go and Ruby HTTP upload patterns.
- `static_patterns_tool_misuse.py`: changes to TM patterns, including the `rm -v` TM1 change above.
- `static_patterns_supply_chain.py`: handling of byte-order marks in manifests.
- `nested_artifacts.py`: the executable-file test.
- `static_runner.py`: new source types for .rst, .bat and .cmd.

The P6 module (`static_patterns_system_prompt_leakage.py`) is byte-identical in both versions.

Re-verifying the rules against 2.13.8 and moving `built_against` is a follow-up.
