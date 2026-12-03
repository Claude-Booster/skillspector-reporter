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
9. **Learner (`scripts/learn_rules.py`).** It is the only writer of `rules/learned.json` and never touches `rules.json` or `meta.json`, so `rules_sha256` stays valid.
   - File shape: `schema` and `rules` (the active learned rules, the only ones loaded), plus `disabled` (rules kept but not loaded) and `provenance` (`LRN-n` -> `{source, date}`). The last two are written only when non-empty, so reverting every rule gives back the shipped bytes. `rules_core.parse_learned` checks the shape for the loader; `rules.json` keeps its strict two keys.
   - A candidate is a rule object without `id`, plus `provenance.source` (an https URL on an allowed host, or a scan id). The learner assigns `LRN-<max+1>` and today's date. It runs `validate_rule` with the full timing probe, like the shipped rules, and also requires: evidence `learned`, the `regex` detector only, confidence at most 0.6, the shipped `source` convention (scanner id, allowed https URL, real date), a negation exemption only for the scanner ids that have one, no pattern equal to a shipped, learned or disabled rule, and that the new entry's own JSON text (raw and normalised) fires no regex rule and holds no capability word, as in the data test's self-scan.
   - Duplicates: a pattern equal to a known one after folding letter case (escapes keep their case), whatever its `ignore_case`, is a duplicate.
   - Caps: 200 learned rules in total (active plus disabled); `max_new` (default 5) new rules per day, which stands in for one run of the skill.
   - Writing: an OS lock on `rules/.learned.lock` (released by the OS if the process dies; a second writer waits up to 60 s, then exits 2), a full re-read and validation of `learned.json` under the lock, including the learner-only limits above (an invalid file is never rewritten: exit 2), a temporary file in `rules/`, fsync, then one `os.replace`. Temporary files left by a killed writer are removed by the next writer. The folder must be named `rules` and be a real folder, `learned.json` a regular file and the lock file not a link. The file keeps its mode. The lock file stays in `rules/` after a run.
   - A learned rule can only add findings: its id cannot collide with a shipped id (the `LRN-` namespace is enforced by the loader), and `rules_core.score` decays learned hits in their own group, so a low-confidence learned hit can never take a decay slot from a shipped hit with the same scanner id. This departs from the scanner only when learned rules are present.
