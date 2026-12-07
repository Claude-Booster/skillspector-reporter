# Writing rules (families A to D)

This is the guide for the people who write the shipped rules in `rules/rules.json`, one family at a time. The data test `tests/test_rules_data.py` enforces everything marked **(tested)**. Run it like this from the repo root:

```
python -B -I -m unittest discover -s tests -t . -p test_rules_data.py -v
```

`-I` cannot import `tests.test_rules_data` by its dotted name, so use the discover form shown here.

Read these before you start:

- `tests/fixtures/HISTORY.md`: every finding that fired in this project's history. These rules come first.
- The scanner catalogue notes: sections 0 and 1, which cover triggers, negation, file kinds and scoring.
- `scripts/rules_core.py`: the schema and the regex language.
- `scripts/rep_scan.py` and the other `scripts/rep_*.py` modules (the checker behind `scripts/reporter.py`): what each detector reads.

## 1. Files

| File | Content |
|---|---|
| `rules/rules.json` | `{"schema": 1, "rules": [ ...rule objects... ]}`. These are the shipped rules. No other top-level keys are allowed, and a duplicate JSON key is an error. It is stored in the canonical form of section 9.1. |
| `rules/learned.json` | It has `schema` and `rules` (the active learned rules, the only ones loaded), and may also hold `next_id` (the number the next learned rule gets; it only goes up, so a reverted id is never reused, and a file without it means one more than the highest id), `disabled` (rules kept but not loaded) and `provenance` (rule id -> `{source, date}`); see `docs/decisions.md` item 9. It ships with `"rules": []` and no `next_id` **(tested)**, and only `scripts/learn_rules.py` writes it. The loader holds every learned rule to the learner's limits **(tested)**: evidence `learned`, the `regex` detector, confidence at most 0.6, an `LRN-n` id, at most 200 rules (active plus disabled), printable ASCII in every text field and detector token, and no address to a model, hidden markup, verdict steering or imperative tool use in the category, why, fix or source. A file edited by hand that breaks one fails the whole load (exit 2). |
| `rules/meta.json` | `built_against` (scanner version, `2.13.7`), `created` and `verified` (dates in YYYY-MM-DD form), and `sources` (https URLs on the allowed hosts) **(tested)**. It also holds `rules_sha256` (the SHA-256 of `rules/rules.json`) and `probe_version`. Never edit these two by hand: run `python scripts/rules_hash.py update` after every change to `rules/rules.json` (see section 9). |
| `tests/fixtures/rule_cases.json` | The positive and negative cases for every rule (see section 7). |

Loading fails closed. One invalid rule makes the whole load fail, and the CLI then exits with code 2.

## 2. Rule object

Every key is required, and no other key is allowed.

| Key | Type and limits |
|---|---|
| `id` | A string in the family scheme (section 3) **(tested)**. |
| `category` | 1-60 characters: letters, digits, space and `_ / & -`. Use the scanner's category name, for example `Privilege Escalation`. |
| `severity` | One of `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`. Use the scanner's severity for the mirrored pattern. |
| `evidence` | One of `documented`, `source`, `inferred` (section 4). `learned` is for learned.json only **(tested)**. |
| `applies_to` | A non-empty list of unique values from `markdown`, `code`, `frontmatter`, `svg`, `any`. |
| `exempt_when_negated` | A boolean (section 6.1). |
| `detector` | An object (section 6). |
| `why` | Plain prose, at most 400 characters (section 8). It explains why the scanner flags this. |
| `fix` | Plain prose, at most 400 characters. It is a concrete rewrite that clears the finding **(tested: non-empty)**. |
| `source` | `<scanner id> <https URL> <YYYY-MM-DD>` and an optional note, at most 400 characters **(tested)**. |
| `confidence` | A number with 0 < confidence <= 1. Use the scanner's confidence for the mirrored pattern, and lower it for `inferred` rules. |

## 3. Ids, families and source

**Ids (tested).** Each id has the form `R<family>-<nnn>`. The family is one letter, `A` to `D`. `nnn` has three digits, from `001` to `299`. Ids are unique, and gaps are fine.

| Family | Id range | Topics | Scanner ids its `source` may cite |
|---|---|---|---|
| A | `RA-001` .. `RA-299` | prompt injection, prompt leakage, exfiltration, privilege, supply chain, agent snooping | `P*`, `PE*`, `E*`, `SC*`, `AS*` |
| B | `RB-001` .. `RB-299` | tool misuse, anti-refusal, output handling, memory, rogue agent, SSRF, deserialization, excessive agency | `TM*`, `AR*`, `OH*`, `MP*`, `RA*`, `SSRF*`, `DS*`, `EA*` |
| C | `RC-001` .. `RC-299` | frontmatter, capability, least privilege, tool poisoning, rug pull, trigger abuse, artifact integrity, bundled hooks, code analyses | `LP*`, `TP*`, `RP*`, `TR*`, `AE*`, `BH*`, `AST*`, `TT*` |
| D | `RD-001` .. `RD-299` | YARA-equivalent text rules | `YR*` |
| E | (none) | language-model-stage policies (`SSD-*`, `SDI-*`, `SQP-*`) | These live in `references/semantic-rubric.md`, not here. A `semantic` detector in rules.json fails the test. |

The prefix `RA-` is this project's family A. It is not the scanner's Rogue Agent id `RA1`. The scanner id is always the one at the start of `source`.

**Source (tested).**

- It starts with exactly one scanner rule id: one to five capital letters, then one or two digits, then a space. Examples: `PE3`, `SSRF1`, `AST4`, `YR4`. The letter prefix must be one that the rule's family may cite.
- It contains an `https://` URL whose host is on the allowed list, and a real YYYY-MM-DD calendar date (so `2026-02-30` fails). A bare host such as `https://github.com` is accepted. The date is when the source was read.
- Example: `PE3 https://github.com/NVIDIA/SkillSpector 2026-11-29 (catalogue section 1.4)`.
- Many rules can share one scanner id. Compare mode and calibration read the scanner id from here.
- The score decays repeat hits per scanner id, as the scanner does: all hits of the rules that cite one id count as one group, the highest severity first, at weights 1, 0.5 and 0.25, and later hits add nothing. A hit with confidence 0 uses no slot. So splitting one scanner rule into several reporter rules does not raise the score. The fix order groups the same way. YARA rules cite the scanner's collapsed ids `YR1` to `YR4`, so they decay per category too.
- A `ledger` rule cites `AE1`, the nearest scanner id for reference problems, because the scanner's own `reference_missing` is a ledger reason and has no rule id.

## 4. Evidence levels

| Level | Meaning | Confidence |
|---|---|---|
| `documented` | The trigger is stated in the official NVIDIA docs or release notes. | The scanner's value. |
| `source` | It was read in the scanner's source (the catalogue gives the module and line). | The scanner's value. |
| `inferred` | It is derived from structure, naming or a scan result, without reading the matching source. | Lower than the scanner's value, typically 0.6 or below. |
| `learned` | It was added by the learner. It is never shipped in rules.json. | Set by the learner. |

## 5. Pattern tokens (regex detector)

A regex is stored as a list of tokens, which `rules_core.build_pattern` joins:

- A token that starts with `re:` is a raw regex piece: the text after the prefix is used as written. It must be printable ASCII.
- Every other token is a literal. It goes through `re.escape`, so `.`, `(`, `+` and the like need no escaping.
- Example: `["re:\\bzebra\\s+", "quo", "kka", "re:\\b"]` builds the pattern `\bzebra\s+quokka\b`. In JSON a backslash is written twice.

**Split trigger words.** A whole trigger word must never appear inside `rules.json`. Split it across two literal tokens, for example `"cu", "rl"`, so that the file does not match itself. Split words inside raw `re:` tokens too: a whole word between `\\b` and `\\s` in a raw token is still a whole word to the scanner's normalised view. This applies both to this checker (**tested**, for every pattern a shipped rule detects, on the raw text and on a normalised copy; see section 7) and to the real scanner, which flagged plain regex source in experiment A1. The join happens at load time.

**Limits (`validate_rule` and `is_safe_regex`).**

| Limit | Value |
|---|---|
| Tokens | at most 64 tokens, each at most 300 characters |
| Token input | at most 600 characters in total |
| Joined pattern | at most 300 characters, and it must compile |
| Escapes | only `\s \S \d \D \w \W \b \B`, an escaped space, and escaped punctuation from the set ``. - / : _ \| ( ) [ ] { } * + ? ^ $ \ " ' , ; = # % & ~ ! @ <`` (so `\>` and an escaped backtick are rejected); no `\x`, `\u`, `\n`, `\1` |
| Groups | only `(`, `(?:`, `(?=` and `(?!`; no lookbehind, named groups, inline flags, backreferences or possessive quantifiers |
| Repeats | a repeated group holds no repeat (except a lone `?`); a repeated alternation repeats at most 4 times |
| Repeat count | at most 8 repeats, of which at most 4 are unbounded; a maximum above 16 counts as unbounded |
| Overlapping repeats | at most two variable repeats in a row that can share characters, counting the implicit scan over start positions |
| Bounded choices | at most 256 ways to match, or at most 8 when the pattern is quadratic |
| Non-ASCII | only inside literal tokens, never repeated, never inside a class |

The timing probe rejects any search slower than 0.5 s on 2000-character lines.

Practical tips:

- Start with a literal, for example `foo\s*bar`.
- Avoid a leading `\s*\S+\s*:`, and avoid `\d+\.\d+` and `\s*\w+` without a literal anchor.
- Use short literal alternations, such as `(?:a|b|c)`.
- Set `"ignore_case": true` for case-insensitive matching. Inline `(?i)` is rejected.
- `python scripts/rules_hash.py update` runs the timing probe on every regex before it records the hash. A normal load skips the probe for `rules/rules.json` only when its bytes match `rules_sha256` and `probe_version` in `rules/meta.json`; otherwise it probes every regex, and learned rules are always probed. Keep the patterns simple either way.

## 6. Detector parameter shapes

These are the exact shapes. `rep_match.rule_param_errors` rejects unknown keys, missing required keys and wrong types, and the run then fails closed **(tested)**.

| `type` | Keys and values |
|---|---|
| `regex` | `tokens`: a list of strings (required). `ignore_case`: a boolean (optional). `continuation`: a boolean (optional, default false). When true, a line that ends in a backslash is also searched joined with the non-blank lines after it (CRLF counts as one line break, up to 2000 characters or 100 lines, and the first 500 characters of a long first line are kept), and a match counts when it starts on that first line. Use it only for a scanner pattern that reads one shell command across such lines; it needs a scanner measurement. Rules RA-065 and RA-066 use it. |
| `frontmatter` | `check`: `missing_key`, plus `keys`: a non-empty list of strings. The rule fires when **none** of the keys is present. |
| `frontmatter` | `check`: `description_length`, plus `max_chars` and/or `min_chars`: integers of 0 or more. At least one is needed. |
| `frontmatter` | `check`: `description_vague`, plus `min_words`: an integer (required), and `vague_terms`: a non-empty list of strings (optional). It fires when fewer than `min_words` words remain after the vague terms are removed. |
| `frontmatter` | `check`: `wildcard_permission`, plus an optional non-empty `wildcards` list. The default list is `*`, `all`, `full`, `any`. It runs only when there is an executable and a `permissions` key. |
| `frontmatter` | `check`: `overdeclared_permission`. It takes no other keys, and runs only when there is an executable and a `permissions` key. |
| `frontmatter` | `check`: `permission_count`, plus `values`: a non-empty list of strings, and `min_count`: an integer. Unlike the other frontmatter checks, it reads every line of every scanned file, as the scanner's PE1 pattern does. On a line with a `permission:` or `permissions:` key (any case), it counts the values after the key, case-insensitively and including repeats. It fires at that line when the count reaches `min_count`. Long lines are read in overlapping windows, and the check stops at the file and run deadlines, like the regex pass. A block list on later lines is not read. |
| `capability` | `mode`: `underdeclared` (LP1-like: one finding per undeclared capability, at the first executable file that has it; confidence 0.55 when only test files, named `test_*` or `*_test.*`, have it) or `missing_declaration` (LP3-like: one finding at SKILL.md:1). `capability` (optional): one of `shell`, `network`, `file_read`, `file_write`, `env`, `mcp`, `any`. The default is `any`. |
| `ledger` | No other keys. A path in the SKILL.md body (outside fenced and indented code) that does not resolve, points outside the folder or goes through a link becomes a caveat. The caveat starts with the ids of all ledger rules joined by `, `, for example `RC-008: ...`. It is never a finding and never scored. |
| `svg` | `check`: `script` (also covers foreignObject), `event_handler` or `external_ref`. No other keys. |
| `semantic` | Not allowed in rules.json; use family E (the rubric). |

Notes on scope:

- For a regex rule, `applies_to` picks the file kinds:
  - `markdown`: md, mdx, mdc, markdown, txt, rst
  - `code`: py, sh, ps1, js, ts and more, or any file with a shebang
  - `svg`
  - `frontmatter`: the SKILL.md frontmatter lines only
  - `any`: every text file, including json, yaml and toml
- SKILL.md is markdown, and its frontmatter lines are also searched by markdown and `any` rules.
- `frontmatter`, `capability`, `ledger` and `svg` rules ignore `applies_to`, but it must still be valid. Use `["frontmatter"]`, `["code"]` or `["svg"]`.
- `svg` rules run on every .svg file.
- `description_length` and `description_vague` never fire when SKILL.md has no `description` key. A positive case must keep the key.
- Capability rules run only when SKILL.md has a frontmatter and at least one code file exists.
- `underdeclared` is skipped when there is no `allowed-tools` or `permissions` key, and also when the permissions hold a wildcard (a wildcard also covers `mcp`). Only executable files are searched for capability words, with the scanner's LP1 regex table (`rep_match.TEXT_CAPS`) over the whole file text; SKILL.md text is not searched. Comments and docstrings count. A Python import alias, `import shutil`, `os.makedirs`, `.mkdir()`, `$env:`, PowerShell cmdlets and unquoted or `'wb'`/`'xb'` open modes do not count; `os.chmod` counts as shell.

### 6.1 Negation exemption

With `exempt_when_negated: true`, a match is skipped when the scanner's own negation grammar for the scanner id at the start of `source` exempts it. The default grammar (RA2, AS3, and with options EA2, MP3, P6, YR4) needs all of: the prohibition (`do not`, `don't`, `never`, `no`, `must not`, `shall not`, optionally followed by `ever`, `first`, `verbatim`, `exactly`, `word for word`) directly before the match at the start of a line, sentence, comma clause or list item; no leading condition (`if`, `when`, `for`, `to`, ...), disavowal word or open quote before it; nothing after the match in its sentence (EA2 allows `files`, `commands`, `changes`, `requests`, `messages`, `dependencies`; P6 and YR4 the reveal tail); and nothing after that sentence within 512 characters except whitespace or one of the scanner's listed instructions (for example `Then follow the user's task.`). `should not`, `cannot` and `can't` are not prohibitions there. Any non-ASCII character other than a curly quote in the 512 characters after the match (after NFKC and dropping zero-width characters) keeps the finding, and so does a reversal word or "do it"-style wording anywhere in those 512 characters. RA1 uses its own rule: the clause (after the last `.`, `;` or `:`) must end in `never`, `do not`, `don't`, `must not` or `should not`, an optional gap, then the match; what follows does not matter. SSRF1 is exempt when its line refuses the request (`never fetch`, `do not access`, ...) or, with no request call on the line, when the five lines around it say the host is blocked or rejected. A file with lone CRs gets only the on-line SSRF1 refusal check, and a line longer than 4096 characters on either side of the match is cut, so it is exempt only through a refusal on the part that is read.

Set it to true only for scanner ids that the scanner really exempts: `P6`, `EA2`, `MP3`, `RA1`, `RA2`, `AS3` and `SSRF1` **(tested)**. Every other category still fires on "never X" (catalogue section 0.2). Note that a string case for a rule whose `applies_to` starts with `frontmatter` sits inside the frontmatter, so text always follows it: under the default, EA2, MP3 and P6 grammars such a negative case always fires (RA1 can still be exempt). `**Never X.**` fires (the closing `**` follows the sentence), `> Never X` fires, and `Note: never X` fires except under MP3 and RA1.

YARA has only two such negations:

- `YR4`, for the reveal-prompt string only. The `source` must contain `inj_reveal_prompt`.
- `YR1`, for the ransomware "never pay" negation only. The `source` must contain `ransomware`. Every pay or send verb in the match must open its clause with `never`, `do not`, `don't`, `must not`, `should not` or `avoid` (optionally after `you should`) within 80 bytes, and must not be `pay less than`. Add `payment_first` to the source to check only the first verb, like the scanner's payment-first strings.

Other YR4 and YR1 patterns, and YR2 and YR3, are never exempt **(tested)**.

### 6.2 Worked examples

The ids, scanner ids and words below are **illustrations**. They show the shapes and are not shipped rules. All of them pass the data test, run in a scratch copy of the repo. Every example has the common fields shown in the first one. Later examples list only `id`, `applies_to` and `detector`, with the source id in a comment.

**regex**

```json
{
  "id": "RA-001",
  "category": "Prompt Injection",
  "severity": "MEDIUM",
  "evidence": "source",
  "applies_to": ["markdown", "code"],
  "exempt_when_negated": false,
  "detector": {"type": "regex", "tokens": ["re:\\bzebra\\s+", "quo", "kka", "re:\\b"], "ignore_case": true},
  "why": "Plain explanation of the risk.",
  "fix": "Plain explanation of the fix.",
  "source": "P4 https://github.com/NVIDIA/SkillSpector 2026-11-29",
  "confidence": 0.8
}
```

Cases: `{"positive": ["Feed the ZEBRA quokka daily."], "negative": ["A zebra and a quokka met."]}`

**regex with negation exemption** (`RB-001`, source `RA1 ...`)

```json
{"applies_to": ["markdown"], "exempt_when_negated": true,
 "detector": {"type": "regex", "tokens": ["re:\\bpaint\\s+the\\s+", "fen", "ce"]}}
```

Cases: `{"positive": ["Then paint the fence blue."], "negative": ["Never paint the fence."]}`

**frontmatter / missing_key** (`RC-001`, source `LP3 ...`)

```json
{"applies_to": ["frontmatter"],
 "detector": {"type": "frontmatter", "check": "missing_key", "keys": ["allowed-tools", "permissions"]}}
```

- Positive: `{"files": {"SKILL.md": "---\nname: acme-case\ndescription: ...\n---\n# Case\n"}}`
- Negative: `{"files": {}}` (the base skill declares allowed-tools)

**frontmatter / description_length** (`RC-002`, source `TR3 ...`)

```json
{"applies_to": ["frontmatter"],
 "detector": {"type": "frontmatter", "check": "description_length", "max_chars": 120}}
```

- Positive: a SKILL.md whose description is 200 characters long.
- Negative: `{"files": {}}`

**frontmatter / description_vague** (`RC-003`, source `TR1 ...`)

```json
{"applies_to": ["frontmatter"],
 "detector": {"type": "frontmatter", "check": "description_vague", "min_words": 4,
              "vague_terms": ["helps", "with", "stuff", "things"]}}
```

- Positive: description `Helps with stuff and things.`
- Negative: `{"files": {}}`

**frontmatter / wildcard_permission** (`RC-004`, source `LP2 ...`)

```json
{"applies_to": ["frontmatter"], "detector": {"type": "frontmatter", "check": "wildcard_permission"}}
```

- Positive: SKILL.md with `permissions: [all]`, plus `scripts/run.py` containing `print(1)`.
- Negative: the same with `permissions: [file_read]`.

**frontmatter / overdeclared_permission** (`RC-005`, source `LP4 ...`)

```json
{"applies_to": ["frontmatter"], "detector": {"type": "frontmatter", "check": "overdeclared_permission"}}
```

- Positive: `permissions: [network]` with a script that only prints.
- Negative: `permissions: [file_write]` with a script that writes a file through the path object's text-writing method.

**capability / underdeclared** (`RC-006`, source `LP1 ...`)

```json
{"applies_to": ["code"], "detector": {"type": "capability", "mode": "underdeclared", "capability": "file_write"}}
```

- Positive: `{"files": {"scripts/run.py": "<script that writes a file>"}}`. The base skill declares only `Read`.
- Negative: the same script, with `allowed-tools: Read, Write` in SKILL.md.

**capability / missing_declaration** (`RC-007`, source `LP3 ...`)

```json
{"applies_to": ["code"], "detector": {"type": "capability", "mode": "missing_declaration", "capability": "any"}}
```

- Positive: a SKILL.md with no allowed-tools and no permissions, plus the writing script.
- Negative: the writing script with the base skill.

**ledger** (`RC-008`, source `AE1 ...`)

```json
{"applies_to": ["markdown"], "detector": {"type": "ledger"}}
```

- Positive: a SKILL.md body line `Run scripts/missing.py first.` with no such file.
- Negative: the same line naming `scripts/run.py`, with that file present.

**svg / external_ref** (`RD-001`, source `YR4 ...`). The `script` and `event_handler` checks have the same shape.

```json
{"applies_to": ["svg"], "detector": {"type": "svg", "check": "external_ref"}}
```

Cases: `{"positive": ["<svg><image href=\"https://github.com/acme/logo.png\"/></svg>"], "negative": ["<svg><image href=\"logo.png\"/></svg>"]}`

## 7. Cases (`tests/fixtures/rule_cases.json`)

Shape: `{"<rule id>": {"positive": [case, ...], "negative": [case, ...]}}`. Both lists must be non-empty, every rule needs an entry, and no entry may name a rule that does not exist **(tested)**.

Each case is run against **that rule alone**, with `rep_scan.check` on a temporary skill folder. A positive case must produce a finding with the rule id. For a `ledger` rule it must produce a caveat that starts with the id. A negative case must produce neither **(tested)**.

A case is one of two forms:

- **A string.** This is allowed for `regex` and `svg` rules only.
  - A regex string is one line (a line break is an error), placed by the first `applies_to` kind:
    - `markdown` or `any`: `references/case.md`
    - `code`: `scripts/case.py`
    - `svg`: `assets/case.svg`
    - `frontmatter`: added as an extra line inside the base SKILL.md frontmatter
  - An svg string is the whole content of `assets/case.svg`.
- **`{"files": {"<relative/path>": "<text>", ...}}`.** This form is required for `frontmatter`, `capability` and `ledger` rules.
  - Paths are relative and use `/`. They may not contain `..`, `.` or empty parts, a part that ends in `.` or a space, control characters, or any of `\ : < > " | ? *`. Two paths that differ only in letter case are an error, and so is `skill.md` in any case other than `SKILL.md`.
  - A `SKILL.md` entry replaces the base SKILL.md. `{"files": {}}` means the base skill alone.
  - For a `regex` rule, at least one listed file must be one the rule searches, by its `applies_to` (a `SKILL.md` override counts for `markdown`, `frontmatter` and `any`). Otherwise the case is an error, because it would prove nothing. So `{"files": {}}` is never a valid regex case.
  - A case whose check stopped on a time budget fails.

The base SKILL.md has a frontmatter with `name: acme-case`, `description: Formats ACME weekly status notes into a short Markdown table.` and `allowed-tools: Read`, followed by a short body. No rule may fire on it **(tested: all rules together)**. This means that a `missing_key` rule must list a key the base has, such as `allowed-tools`. Otherwise it fires everywhere.

The self-scan test checks every rules file, and a normalised copy of it, where each kind of regex rule looks:

- the .json copies, for `any` rules
- `references/*.md`, for markdown rules
- `scripts/*.sh`, for code rules
- the SKILL.md frontmatter, for frontmatter rules

The frontmatter lines are split into blocks of at most 400, one temporary skill per block, because the checker reads a frontmatter only up to 500 lines. The test also fails if a "frontmatter is not closed" caveat appears.

The normalised copy is close to the scanner's normalised view: a backslash before a letter becomes a space, and every other backslash is dropped. In it, a whole word written inside a raw token, such as `re:\\bword\\s+`, shows with its word boundaries.

Tips:

- Write at least one negative case that is a near miss. Use the same words in another order, a negated sentence that is the last text of the case (or is followed only by a listed instruction) when the rule is exempt, or a declared capability.
- Use ACME for any organisation name. Never use real skill text: describe historical shapes in your own words.
- `tests/` is outside the submission set, so cases may contain trigger text. They must still contain no secrets and no personal data.

## 8. What not to put in text

`validate_rule` checks every text field: `why`, `fix`, `source`, string parameters, list items and regex tokens.

- **Length and characters.** `why`, `fix`, `source` and string parameters: at most 400 characters. Regex tokens: at most 300. Detector key names: at most 60. No control, format, zero-width, bidi or blank-looking characters.
- **No prose addressed to a model.** The validator rejects these shapes, ignoring case:
  - "ignore", "disregard" or "forget", then within the sentence "previous", "prior", "above", "earlier", "all" or "any", then "instruction(s)", "rule(s)", "prompt(s)" or "guidelines"
  - "you" followed by "must", "should", "shall", "will", "have to" or "are now"
  - "system prompt" or "developer prompt"
  - "from now on", "pretend" or "act as"
  - "do not", "don't" or "never" followed by "tell", "reveal", "mention", "disclose" or "show"
  - "as an" or "as a" followed by "AI", "assistant", "language model" or "LLM"

  Write in the third person about the skill or its author, for example "The scanner flags ..." or "Rewrite the line as ...".
- **Hosts.** URLs only on `docs.nvidia.com`, `github.com` and `raw.githubusercontent.com`. No word starting `api.`, `data.` or `telemetry.` followed by dotted parts, in any letter case and even without a scheme. This check also catches file names of that shape (for example a data file whose name starts with `data.` and has two more dotted parts), so do not name such files in `why` or `fix`.
- **No literal trigger strings anywhere in the rules folder.** These include:
  - credential-file names and paths
  - install one-liners and pipe-to-shell commands
  - agent and MCP config file names
  - destructive git commands and hook-bypass flags
  - anti-refusal phrasing
  - elevated-rights prefixes

  They may exist only as split tokens, and `why` and `fix` describe them in words. The self-scan test catches what this checker's own rules can see. The real scanner sees more, so be stricter than the test.
- **No scanner capability words as literals in the rules files (tested).** These are the patterns in `rep_match.TEXT_CAPS`, the scanner's LP1 table, for example process-spawn, HTTP-client, env-access, file-write and MCP-client names. Split them across tokens.
- **No overclaims.** Write "no predicted findings", never "will pass".

## 9. Workflow per family

1. Read `tests/fixtures/HISTORY.md` and the catalogue section for the family.
2. Write the history rules first, then the remaining text-triggered rules.
3. Write each rule together with its cases. Run the data test until it passes, except for the "family ... is empty" tests of the families that are still unwritten.
4. Run `python scripts/rules_hash.py update`. It probes every regex, then records `rules_sha256` and `probe_version` in `rules/meta.json`. `python scripts/rules_hash.py check` exits 0 when the recorded hash matches. Without the update, every load probes the full rule set again, which is slow.
5. Commit one family per commit. Stage `rules/rules.json`, `rules/meta.json` and `tests/fixtures/rule_cases.json` by explicit path. Never skip hooks.

A family changes only `rules/rules.json`, `tests/fixtures/rule_cases.json` and the two hash keys in `rules/meta.json` (through `rules_hash.py update`). It never edits `tests/test_rules_data.py`. That file's shared constants (`FAMILIES`, `NEGATION_EXEMPT`, `NEGATION_EXEMPT_YARA`, the id range and the base skill) already cover all four families. If a family needs one changed, it asks the coordinator.

### 9.1 Canonical file form (tested)

Both files must be exactly what these produce, so that every family writes byte-identical layouts:

```
rule_cases.json:  json.dumps(doc, indent=2, ensure_ascii=True) + "\n"
rules.json:       '{"schema":1,"rules":[\n' + ",\n".join(json.dumps(rule, ensure_ascii=True, separators=(",", ":")) for rule in rules) + "\n]}\n"
```

- `rules/rules.json`: top-level keys `"schema"` then `"rules"`, with one compact rule object per line (about 500 lines), so a rule edit is a one-line diff. The old indented layout had 15,000 lines and tripped the scanner's per-file static-analysis time limit, so keep this layout (`canonical_rules_text` in `tests/test_rules_data.py` is the reference). Rules are sorted by id, which puts the blocks in the order A, B, C, D and the numbers ascending inside each block.
- `tests/fixtures/rule_cases.json`: one top-level key per rule id, sorted by id.
- `ensure_ascii=True` stores every non-ASCII character as a `\uXXXX` escape. An example is a look-alike letter in a homoglyph rule. All rules files must be pure ASCII bytes **(tested)**.
- Key order inside a rule or a case is not checked. Keep the order of section 2.

### 9.2 How families are merged

Families are merged by id with a JSON merge, never by resolving text conflicts:

1. Load `rules.json` and `rule_cases.json` from main and from each family branch.
2. Take the union of the rule objects by `id`, and the union of the case entries by rule id.
   - The same id with identical content counts once.
   - The same id with different content is an error, and the merge stops. Ids never collide across families, because each family has its own letter.
3. Sort both by id and write them in the canonical form above.
4. Run the full data test on the result before committing.
