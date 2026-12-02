# Decisions from the feasibility experiments

Experiments were run against SkillSpector 2.13.7 with no baseline, static stage and language-model stage, on small throwaway skills. Findings below are factual results; the decisions follow from them.

## Experiment A: how to store pattern text in the rules file

The submission set was a SKILL.md plus a rules file with 41 rules in 14 families.

| Storage form | Static result |
|---|---|
| Plain regex source | 7 findings, risk 58 (do not install). Six came from the credential-file rule (patterns naming key, cloud-credential, package-registry, network-login, shadow and cluster-config files) and one from the privileged-container rule (the pattern for the privileged flag). |
| Character-class split (each letter of a risky word in its own class) | 0 findings, safe, complete. Compact but hard to read. |
| Fragments as JSON arrays, risky words split in two, joined at load time | 0 findings, safe, complete. The language-model stage also gave 0 findings, safe, complete. |

- Escaping dots in the plain form does not help, because the scanner normalizes text and strips the backslashes.
- The other plain patterns (pipe-to-shell, hook bypass, destructive version-control commands, anti-refusal phrasing, hosts, encoded-payload execution) did not fire, but a single finding already blocks a clean scan, so the plain form is unusable.
- The fragment form keeps whole regex pieces and splits only the risky words, so it is the easiest to review and edit.

## Experiment B: a skill that writes its own data file

The submission set was SKILL.md, README.md, one script and an empty learned-rules file. The script uses only the standard library, resolves the rules folder from its own location, refuses any target outside that folder, and writes atomically through a temporary file and an atomic replace.

| Variant | Static result |
|---|---|
| With the informational permissions line declaring file read and file write, plus an honest sentence in the body | 0 findings, safe, complete. Language-model stage: 0 findings. |
| Without the permissions line | 1 high finding (least-privilege family) on the script: the file-write capability was not covered by the declared tools. Risk 24 (caution). |

- Writing a sibling data file resolved from the script location was not treated as self-modification, persistence or file-write abuse by either stage.
- The wording that scanned clean: a frontmatter with a restricted shell tool scope for the one script plus the permissions line, and a body sentence saying that the script checks the candidate fields, appends it to the learned-rules file inside the skill folder, and that this is the only file it writes.

## Decisions

1. **Pattern storage.** Patterns are stored as token arrays. Literal fragments are re-escaped and joined at load time; a token starting with `re:` is a raw regex piece and is used as written. Risky words are split in two across tokens. The character-class form is the fallback.
2. **Learner location.** The learner may write `rules/learned.json` inside the skill folder. It scanned clean in both stages, so a per-user folder is not required for scanner reasons. A per-user folder stays available if installs turn out to be read-only or updates must not overwrite learned data.
3. **Permissions line.** SKILL.md must carry the informational permissions line declaring file read and file write. Without it the least-privilege finding fires.
4. **Allowed source hosts.** Shipped files may cite only `docs.nvidia.com`, `github.com` and `raw.githubusercontent.com`. Hosts whose names start with `api.`, `data.` or `telemetry.` are never cited.
5. **Wording rules.** Docs and data describe risky patterns in words only. Risky example strings (credential-file names, install one-liners, config-file names, destructive version-control commands) never appear in prose, because the repository's own scans read the docs.
6. **Load time and the recorded rules hash.** The regex timing probe costs about 40 ms per rule, so probing every shipped rule on every run would take about 20 s for the full rule set. The probe is timed by CPU time (`time.thread_time`), best of three tries, so a paused or busy machine does not make a benign pattern look slow. `rules/meta.json` records `rules_sha256` (SHA-256 of the exact bytes of `rules/rules.json`, which is stored in canonical form) and `probe_version` (`rules_core.PROBE_VERSION`). The CLI skips only the timing probe, and only for the skill's own `rules/rules.json` when its bytes match both values. Schema validation, the text checks, the regex language and shape limits, and compiling still run on every rule. `rules/learned.json` is always fully probed, and a hash mismatch, a different probe version, or a missing, malformed or linked `meta.json` means the full probe.
   - The hash is a speed-up, not a trust boundary. Anyone who can edit `rules.json` can also edit `meta.json`. It is safe only because the rules folder is the skill's own shipped content and the structural checks, not the probe, are the main defence.
   - After any edit to `rules/rules.json`, or after a change to the safe-regex checks (bump `PROBE_VERSION`), run `python scripts/rules_hash.py update`. It runs the full probe on the shipped rules and only then records the hash, writing `meta.json` atomically in canonical form. `python scripts/rules_hash.py check` reports whether the recorded hash still matches. `tests/test_rules_hash.py` fails when the hash is stale and runs the full probe on every shipped rule, so a rules edit without an update fails the tests.
7. **Score decay per scanner id.** The scanner (`nodes/report.py`) decays repeat hits per scanner rule id, at weights 1, 0.5 and 0.25, highest severity first, and skips hits with confidence 0 or less. Our rules split one scanner id across many reporter rules, so decaying per reporter rule id inflated scores (the official threat-model skill scored 100 instead of about 35). `rules_core.score` takes a `decay_key` map from reporter rule id to the scanner id cited at the start of its `source`, and the fix order groups the same way. A rule whose source cites no scanner id decays on its own id. The executable-file multiplier of the scanner is not modelled.
8. **Compare mode and the freshness line.** `reporter.py compare <dir> <report.json>` runs the check and matches its findings with the active `issues` of a SkillSpector JSON report; suppressed issues are not compared. A finding's scanner id is the one its rule's `source` cites (the decay groups of item 7), so several reporter rules that share a scanner id can match one issue only once. The first pass matches scanner id, file and start line (the issue location or any occurrence); the second pass matches scanner id and file and counts the match as "on a different line", because the scanner reports some ids at a fixed line (LP1 at line 1 of the file, the checker at the first use). Optional fields may be missing or have odd types; a report that is not a JSON object with an `issues` list of objects, or that is too large or unreadable, is an error (exit 2). Exit 0 means no missed issues and no false alarms, 1 means differences. The two fixture reports in `tests/fixtures/compare/` are real static-stage reports of 2.13.7 on the mock skills beside them, with the local scan path replaced. The compare output prints both scores and notes the executable multiplier of item 7 (the scanner multiplies points of findings in executable files by 1.3): the mixed fixture scores 36 reported against 28 predicted for the same two findings. `check` prints a "Rules freshness" line in Markdown and a `freshness` key in JSON (design 5.7: every report shows it, so a skipped refresh is visible); `status` and `compare` do not. Python never fetches anything, so the latest version comes from `--latest VERSION`, which Claude passes after reading the releases page; without it, or with an unreadable `meta.json` or a value that is not a plain version number, the line says the version is unknown and never guesses. A latest version older than `built_against` also reads as unknown.
