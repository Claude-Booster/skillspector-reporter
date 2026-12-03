# Calibration

Measured 2026-12-03 with the SkillSpector static stage only (no language-model stage), one scan at a time. The rules are built against SkillSpector 2.13.7 (`rules/meta.json` `built_against`). Each set below was scanned with 2.13.7 and again with 2.13.8.

## What was measured

- **Real skills.** These are the pre-fix and final commits of five hardened skills: plugin-auditor (two pre-fix commits), claude-code-ecosystem (two), logo-forge, config-guard and mcp-auditor. That gives 9 pre-fix snapshots and 5 clean (final) snapshots. Each one was exported into a temporary folder outside the repo and reduced to the submission set. No real skill text is committed: only the numbers below and the ACME mocks.
- **ACME mocks** in `tests/fixtures/calibration/`. There are 21 bad mocks, which reproduce every recall target in `tests/fixtures/HISTORY.md` and the Task 6 follow-ups, and 3 good mocks. `expected.json` records the reporter findings, the real scanner findings and both scores for each mock. `tests/test_calibration.py` checks them.
- **What counts toward recall.** Only text, frontmatter and capability findings count. Scanner ids from stages the reporter does not model are left out: AST*, TT*, AE*, BH*, SC8 and SC9. Matching is by scanner id, file and line. LP1 is matched on file only, because the scanner reports it at line 1 (see `docs/decisions.md` item 8).

## Results

| Scanner | Recall (text findings, pre-fix and clean sets) | Precision (predicted findings the scanner also reported) | Predicted findings on clean sets not in the scan |
|---|---|---|---|
| 2.13.7 | 41 / 42 = 97.6% | 52 / 52 = 100% | 0 |
| 2.13.8 | 40 / 41 = 97.6% | 51 / 52 = 98.1% | 0 |

Notes on the clean sets:
- The 5 clean snapshots carry 5 predicted findings. All 5 are also reported by the scanner, on files that the skills baseline by design: one LP1, and AST4 hits that the reporter's AST4-like rule also predicts.
- config-guard and plugin-auditor predict 0 findings, and the scanner also reports 0.

The ACME mocks agree with 2.13.8 on every finding (scanner id, file and line), and on the score for all but two mocks (see below).

To reproduce the table, set `CALIBRATION_SKILLS_DIR` to a folder that holds `<name>/` (a skill) and `<name>.report.json` (its scan). End clean set names in `-clean`. Then run `python tests/calibrate_local.py`.

## Known misses and differences

- **E1, multi-line upload.** A curl upload whose data flag sits on a continuation line is missed. The scanner's pattern spans lines; the checker is line based. This is the only text miss on both versions.
- **E4 under 2.13.8.** One false alarm on 2.13.8: 2.13.8 narrowed E4 pattern #1, so "session" alone no longer matches and needs "history", "context" or "log" after it. RA-092 still mirrors the 2.13.7 pattern, so it fires on "send session memory". On 2.13.7 the same finding is a match.
- **Scores.** Inferred rules use a lower confidence than the scanner, for example the AST2-like and AST4-like rules (0.6 against 0.85 and 0.7). As a result, acme-dup-lines predicts 99 against 100, and the compare fixture predicts 14 against 16.
- **Decay order within one scanner id.** Within a scanner id, hits of equal severity are taken in the scanner's own pattern order. The checker uses its own rule order, so acme-h08 predicts 66 against 65.
- **H15 (command-line download) does not reproduce.** Neither version reports the README download example. It also stays silent on the curl -LO, curl -o, wget -O, Invoke-WebRequest -OutFile, pip download and git clone variants. The checker predicts nothing for it either.
- **TM1 on `docker run --rm`.** 2.13.7 also reported a LOW TM1 hit (confidence 0.15) on this line, and 2.13.8 no longer does. The checker matches 2.13.8.
- **SVG files.** For the multiplier, an SVG counts as executable only when one of the SVG active-content checks matches. The scanner's full passive-SVG parser is not ported.
- **Not modelled.** Code-structure findings are not modelled: AST beyond the regex approximations, taint tracking (TT2) and AE1.

## Semantic predictions (listed separately)

HISTORY H22 to H26 come from the language-model stage. These are broad triggers without exclusions, an overclaiming footer, an auditor option that ran the audited code, secrets in evidence snippets, and scope notes. Only the semantic review predicts them, using `references/semantic-rubric.md`. They are not part of the recall above, because this calibration ran the static stage only. Calibrating the language-model stage is Task 9.

## Scanner version delta (2.13.7 to 2.13.8)

2.13.8 is installed in the local scanner environment and was used for the second row. The rules stay `built_against` 2.13.7, because 2.13.8 was not re-verified rule by rule. The 2.13.8 source changes 13 files. These are the ones that touch findings:
- `static_patterns_data_exfiltration.py`: E4 pattern #1 narrowed; Go and Ruby HTTP upload patterns added to E1.
- `static_patterns_tool_misuse.py`: TM patterns, including the case behind the `rm -v` TM1 change above.
- `static_patterns_supply_chain.py`: manifest BOM handling.
- `nested_artifacts.py`: the executable-file test.
- `static_runner.py`: source types for .rst, .bat and .cmd.

Re-verifying the rules against 2.13.8 and moving `built_against` is a follow-up.
