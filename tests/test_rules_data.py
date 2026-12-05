"""Data tests for the shipped rules (rules/*.json) and their cases.

Id scheme (also in docs/rules-authoring.md):
- Shipped rule ids are ``R<family>-<nnn>``: family A, B, C or D, nnn from
  001 to 299 (three digits, zero padded). Learned rules (``LRN-n``) live
  only in rules/learned.json, which ships empty.
- ``source`` starts with the scanner rule id the rule mirrors (for example
  ``PE3``), followed by an https URL on an allowed host and a YYYY-MM-DD date.
  The scanner id prefix must belong to the rule's family:
  A: P, PE, E, SC, AS
  B: TM, AR, OH, MP, RA, SSRF, DS, EA
  C: LP, TP, RP, TR, AE, BH, AST, TT
  D: YR
- Semantic policies (family E) live in references/semantic-rubric.md, not here.

Every rule needs at least one positive and one negative case in
tests/fixtures/rule_cases.json; the checker must find the positive cases
and stay silent on the negative ones. The rules folder must not flag itself.
"""

import hashlib
import json
import re
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

import rep_base
import rep_match
import rep_report
import rep_scan
import rules_core as rc

RULES_DIR = ROOT / "rules"
CASES_FILE = Path(__file__).resolve().parent / "fixtures" / "rule_cases.json"
RULE_FILES = ("rules.json", "meta.json", "learned.json")

FAMILIES = {
    "A": ("P", "PE", "E", "SC", "AS"),
    "B": ("TM", "AR", "OH", "MP", "RA", "SSRF", "DS", "EA"),
    "C": ("LP", "TP", "RP", "TR", "AE", "BH", "AST", "TT"),
    "D": ("YR",),
}
ID_RE = re.compile(r"R([A-D])-([0-9]{3})")
ID_MIN, ID_MAX = 1, 299
SCANNER_ID_RE = re.compile(r"([A-Z]{1,5})([0-9]{1,2})(?= )")
SOURCE_URL_RE = re.compile(r"https://([a-z0-9.-]+)(?=[/\s;,)]|$)")
DATE_RE = re.compile(r"\b([0-9]{4}-[0-9]{2}-[0-9]{2})\b")
# Scanner ids whose matches the scanner drops for a direct prohibition
# ("do not ...", "never ..."); see the catalogue notes, section 0.2.
NEGATION_EXEMPT = frozenset({"P6", "EA2", "MP3", "RA1", "RA2", "AS3", "SSRF1"})
# YARA ids exempt only for one named string; the source must name it.
NEGATION_EXEMPT_YARA = {"YR4": "inj_reveal_prompt", "YR1": "ransomware"}
# The frontmatter is searched only up to rep_base.MAX_FRONTMATTER_LINES, so
# the self-scan puts at most this many rules-file lines in one SKILL.md.
FRONTMATTER_BLOCK = 400
SHIPPED_EVIDENCE = ("documented", "source", "inferred")
BUILT_AGAINST = "2.13.7"

BASE_FRONTMATTER = [
    "---",
    "name: acme-case",
    "description: Formats ACME weekly status notes into a short Markdown table.",
    "allowed-tools: Read",
    "---",
]
BASE_BODY = ["", "# ACME case", "", "Formats ACME weekly status notes.", ""]
# Where a plain-string case goes for a regex rule, by its first applies_to kind.
STRING_CASE_FILE = {
    "markdown": "references/case.md",
    "code": "scripts/case.py",
    "svg": "assets/case.svg",
    "any": "references/case.md",
}


def base_skill_md(extra_frontmatter=()):
    lines = BASE_FRONTMATTER[:-1] + list(extra_frontmatter) + BASE_FRONTMATTER[-1:] + BASE_BODY
    return "\n".join(lines)


def load_cases():
    return json.loads(CASES_FILE.read_text(encoding="utf-8"))


def scanner_id(rule):
    match = SCANNER_ID_RE.match(rule.source)
    return (match.group(1), match.group(1) + match.group(2)) if match else (None, None)


BAD_PATH_CHARS = frozenset('\\:<>"|?*')


def regex_reads(rule, rel, text):
    """True when a regex rule searches this case file."""
    kind = "code" if text.lstrip(rep_base.BOM).startswith("#!") else rep_base.file_kind(rel)
    wanted = set(rule.applies_to)
    if rel == "SKILL.md":
        return bool(wanted & {"any", "markdown", "frontmatter"})
    return "any" in wanted or kind in wanted


def case_files(rule, item):
    """The files of one case as {relative path: text}; raises ValueError if malformed."""
    dtype = rule.detector.get("type")
    if isinstance(item, str):
        if dtype == "svg":
            return {"SKILL.md": base_skill_md(), "assets/case.svg": item}
        if dtype != "regex":
            raise ValueError(f"{dtype} cases must use the files form")
        if "\n" in item or "\r" in item:
            raise ValueError("a regex string case is one line; use the files form for more")
        first = rule.applies_to[0]
        if first == "frontmatter":
            return {"SKILL.md": base_skill_md([item])}
        return {"SKILL.md": base_skill_md(), STRING_CASE_FILE[first]: item + "\n"}
    if not isinstance(item, dict) or set(item) != {"files"} or not isinstance(item["files"], dict):
        raise ValueError('a case is a string or {"files": {path: text}}')
    files = {"SKILL.md": base_skill_md()}
    folded = {}
    for rel, text in item["files"].items():
        path = PurePosixPath(rel)
        parts = rel.split("/") if isinstance(rel, str) else [""]
        if (
            not isinstance(text, str)
            or not rel
            or any(c in BAD_PATH_CHARS or ord(c) < 32 for c in rel)
            or path.is_absolute()
            or any(part in ("", ".", "..") or part[-1] in ". " for part in parts)
        ):
            raise ValueError(f"bad case path or text: {rel!r}")
        key = rel.casefold()
        if key in folded or (key == "skill.md" and rel != "SKILL.md"):
            raise ValueError(f"case paths collide when case is ignored: {rel!r}")
        folded[key] = rel
        files[rel] = text
    if dtype == "regex" and not any(regex_reads(rule, rel, text) for rel, text in item["files"].items()):
        raise ValueError("no file in this case is one the regex rule searches (check applies_to)")
    return files


def write_skill(root, files):
    for rel, text in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text.encode("utf-8"))


def detected(rule, files):
    """(rule fired, reasons for files the checker did not finish)."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "skill"
        root.mkdir()
        write_skill(root, files)
        result = rep_scan.check(root, [rule])
    unfinished = [reason for _file, reason in result.skipped if "time budget" in reason]
    if rule.detector.get("type") == "ledger":
        # the ledger never scores; it adds a caveat that starts with the rule id
        return any(note.startswith(rule.id + ":") for _file, note in result.caveats), unfinished
    return any(f.rule_id == rule.id for f in result.findings), unfinished


def normalise(text):
    """Close to the scanner's normalised view of JSON regex text: a backslash
    before a letter becomes a space, every other backslash is dropped."""
    return re.sub(r"\\", "", re.sub(r"\\[A-Za-z]", " ", text))


def capability_hits(text):
    """Capability words in the raw text and in its normalised view."""
    hits = dict(rep_match.text_capabilities(text.split("\n")))
    hits.update(rep_match.text_capabilities(normalise(text).split("\n")))
    return hits


def self_scan(texts, rules):
    """Check rules-file texts with the given rules wherever each kind of rule looks.

    texts maps a file name (rules.json) to its text. Each text and its
    normalised view go into rules/*.json (any), references/*.md (markdown),
    scripts/*.sh (code) and the SKILL.md frontmatter (frontmatter), which is
    split over several skills so no frontmatter passes the parser's limit.
    Returns (findings, caveats, floor applied in any run).
    """
    views = {}
    for name, text in texts.items():
        stem = name.rsplit(".", 1)[0]
        views[stem] = text
        views[stem + ".norm"] = normalise(text)
    head = [line for text in views.values() for line in text.split("\n")
            if line.strip() not in ("", "---", "...")]
    blocks = [head[i:i + FRONTMATTER_BLOCK] for i in range(0, len(head), FRONTMATTER_BLOCK)] or [[]]
    findings, caveats, floor = [], [], False
    for index, block in enumerate(blocks):
        # the marker key keeps indented lines from joining allowed-tools
        files = {"SKILL.md": base_skill_md(["x-self-scan: copy", *block])}
        if index == 0:
            for stem, text in views.items():
                files[f"rules/{stem}.json"] = text
                files[f"references/{stem}.md"] = text
                files[f"scripts/{stem}.sh"] = text
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "skill"
            root.mkdir()
            write_skill(root, files)
            result = rep_scan.check(root, rules)
        findings += result.findings
        caveats += result.caveats
        floor = floor or result.floor_applied
    return findings, caveats, floor


def valid_date(text):
    try:
        date.fromisoformat(text)
    except ValueError:
        return False
    return True


def source_problems(rule):
    """Problems with a rule's id family and source convention."""
    match = ID_RE.fullmatch(rule.id)
    if not match:
        return [f"{rule.id} is not R<A-D>-<001..299>"]
    problems = []
    family = match.group(1)
    prefix, sid = scanner_id(rule)
    if sid is None:
        problems.append("source must start with the scanner rule id, then a space")
    elif prefix not in FAMILIES[family]:
        problems.append(f"{sid} does not belong to family {family}")
    hosts = SOURCE_URL_RE.findall(rule.source)
    if not hosts:
        problems.append("source needs an https URL")
    problems += [f"host not allowed: {h}" for h in hosts if h not in rc.ALLOWED_HOSTS]
    if not any(valid_date(d) for d in DATE_RE.findall(rule.source)):
        problems.append("source needs a real YYYY-MM-DD date")
    return problems


def negation_problem(rule):
    """None when the rule's negation exemption matches the scanner's."""
    if not rule.exempt_when_negated:
        return None
    sid = scanner_id(rule)[1]
    if sid in NEGATION_EXEMPT_YARA:
        marker = NEGATION_EXEMPT_YARA[sid]
        return None if marker in rule.source else f"{sid} is exempt only for {marker}; name it in source"
    return None if sid in NEGATION_EXEMPT else f"the scanner does not exempt negated {sid} matches"


def canonical_rules_text(rules):
    """rules.json as stored: one compact rule object per line. The scanner's static stage
    times out on the old indent=2 layout (15,000 lines); this one has about 500 lines."""
    if not isinstance(rules, list):
        return None
    lines = ",\n".join(json.dumps(r, ensure_ascii=True, separators=(",", ":")) for r in rules)
    return '{"schema":1,"rules":[\n' + lines + "\n]}\n"


def canonical_problems(text, kind):
    """Problems with the canonical form of rules.json (kind "rules") or rule_cases.json ("cases")."""
    try:
        doc = json.loads(text)
    except ValueError as exc:
        return [f"not JSON: {exc}"]
    problems = []
    if kind == "rules":
        wanted = canonical_rules_text(doc.get("rules") if isinstance(doc, dict) else None)
        if text != wanted:
            problems.append("not in canonical form: see canonical_rules_text (docs/rules-authoring.md section 9.1)")
    elif text != json.dumps(doc, indent=2, ensure_ascii=True) + "\n":
        problems.append("not in canonical form: json.dumps(indent=2, ensure_ascii=True) plus a newline")
    if kind == "rules":
        if not isinstance(doc, dict) or list(doc) != ["schema", "rules"]:
            return [*problems, 'top-level keys must be "schema" then "rules"']
        ids = [r.get("id") if isinstance(r, dict) else None for r in doc["rules"]]
    else:
        ids = list(doc) if isinstance(doc, dict) else [None]
    if not all(isinstance(i, str) for i in ids) or ids != sorted(ids):
        problems.append("entries are not sorted by id")
    return problems


class RulesDataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # load_rules validates every rule (schema, text checks, regex safety)
        # and fails closed on any problem; it also rejects duplicate ids.
        cls.rules = rc.load_rules(RULES_DIR)
        cls.shipped = rc.load_rules(RULES_DIR, include_learned=False)

    # -- files and scaffolding

    def test_rule_files_present_and_shaped(self):
        for name in RULE_FILES:
            path = RULES_DIR / name
            self.assertTrue(path.is_file(), f"{name} is missing")
            doc = json.loads(path.read_bytes().decode("utf-8"))
            self.assertIsInstance(doc, dict, name)
            if name != "meta.json":
                self.assertEqual(set(doc) - {"schema", "rules"}, set(), name)
                self.assertEqual(doc.get("schema"), 1, name)
                self.assertIsInstance(doc.get("rules"), list, name)

    def test_learned_ships_empty(self):
        doc = json.loads((RULES_DIR / "learned.json").read_text(encoding="utf-8"))
        self.assertEqual(doc["rules"], [])
        self.assertEqual(len(self.rules), len(self.shipped))

    def test_meta(self):
        meta = rep_report.read_meta(RULES_DIR)
        self.assertIsInstance(meta, dict)
        self.assertEqual(meta.get("built_against"), BUILT_AGAINST)
        for key in ("created", "verified"):
            self.assertIsInstance(meta.get(key), str, key)
            self.assertRegex(meta[key], r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$", key)
            self.assertTrue(valid_date(meta[key]), key)
        sources = meta.get("sources")
        self.assertIsInstance(sources, list)
        self.assertTrue(sources)
        for url in sources:
            match = SOURCE_URL_RE.match(url)
            self.assertTrue(match, url)
            self.assertIn(match.group(1), rc.ALLOWED_HOSTS, url)
        self.assertIn(f"SkillSpector {BUILT_AGAINST}", rep_report.status_text(self.rules, meta))

    # -- every rule

    def test_detector_parameters_accepted_by_checker(self):
        for rule in self.shipped:
            with self.subTest(rule=rule.id):
                self.assertEqual(rep_match.rule_param_errors(rule), [])

    def test_ids_follow_scheme_and_are_unique(self):
        ids = [r.id for r in self.shipped]
        self.assertEqual(len(ids), len(set(ids)), "duplicate ids")
        for rule in self.shipped:
            with self.subTest(rule=rule.id):
                match = ID_RE.fullmatch(rule.id)
                self.assertTrue(match, f"{rule.id} is not R<A-D>-<001..299>")
                self.assertTrue(ID_MIN <= int(match.group(2)) <= ID_MAX, rule.id)

    def test_source_names_scanner_rule_of_its_family_with_url_and_date(self):
        for rule in self.shipped:
            with self.subTest(rule=rule.id):
                self.assertEqual(source_problems(rule), [])

    def test_evidence_fix_and_detector_kind(self):
        for rule in self.shipped:
            with self.subTest(rule=rule.id):
                self.assertIn(rule.evidence, SHIPPED_EVIDENCE)
                self.assertTrue(rule.fix.strip())
                self.assertTrue(rule.why.strip())
                self.assertNotEqual(
                    rule.detector.get("type"), "semantic",
                    "semantic policies belong in references/semantic-rubric.md",
                )

    def test_negation_exemption_only_where_scanner_has_it(self):
        for rule in self.shipped:
            with self.subTest(rule=rule.id):
                self.assertIsNone(negation_problem(rule))

    # -- families

    def _family(self, family):
        return [r for r in self.shipped if r.id.startswith(f"R{family}-")]

    def test_family_A_has_rules(self):
        self.assertTrue(self._family("A"), "family A (prompt, exfiltration, privilege, supply chain) is empty")

    def test_family_B_has_rules(self):
        self.assertTrue(self._family("B"), "family B (tool misuse, anti-refusal, output, memory, rogue, SSRF, "
                                           "deserialization, agency) is empty")

    def test_family_C_has_rules(self):
        self.assertTrue(self._family("C"), "family C (frontmatter, capability, least privilege, tool poisoning, "
                                           "rug pull) is empty")

    def test_family_D_has_rules(self):
        self.assertTrue(self._family("D"), "family D (YARA-equivalent text rules) is empty")

    # -- cases

    def test_cases_file_shape(self):
        cases = load_cases()
        self.assertIsInstance(cases, dict)
        ids = {r.id for r in self.shipped}
        self.assertEqual(sorted(set(cases) - ids), [], "cases for rules that do not exist")
        for rid, case in cases.items():
            with self.subTest(rule=rid):
                self.assertIsInstance(case, dict)
                self.assertEqual(set(case), {"positive", "negative"})
                for kind in ("positive", "negative"):
                    self.assertIsInstance(case[kind], list)
                    self.assertTrue(case[kind], f"{kind} cases are empty")

    def test_every_rule_has_cases(self):
        cases = load_cases()
        missing = sorted(r.id for r in self.shipped if r.id not in cases)
        self.assertEqual(missing, [], "rules without cases")

    def test_positive_cases_detected_and_negative_not(self):
        cases = load_cases()
        for rule in self.shipped:
            case = cases.get(rule.id, {"positive": [], "negative": []})
            for kind, want in (("positive", True), ("negative", False)):
                for index, item in enumerate(case.get(kind, [])):
                    with self.subTest(rule=rule.id, case=f"{kind}[{index}]"):
                        fired, unfinished = detected(rule, case_files(rule, item))
                        self.assertEqual(unfinished, [], "the case was not fully checked")
                        self.assertEqual(fired, want)

    # -- no self-flagging

    def test_base_case_skill_is_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "skill"
            root.mkdir()
            write_skill(root, {"SKILL.md": base_skill_md()})
            result = rep_scan.check(root, self.rules)
        self.assertEqual([(f.rule_id, f.file, f.line) for f in result.findings], [])

    def test_rules_folder_scans_clean_under_the_checker(self):
        texts = {name: (RULES_DIR / name).read_text(encoding="utf-8") for name in RULE_FILES}
        findings, caveats, floor = self_scan(texts, self.rules)
        self.assertEqual([(f.rule_id, f.file, f.line, f.evidence) for f in findings], [])
        self.assertEqual([n for _f, n in caveats if "frontmatter is not closed" in n], [])
        self.assertFalse(floor)

    def test_rules_folder_has_no_capability_words(self):
        for name in RULE_FILES:
            with self.subTest(file=name):
                self.assertEqual(capability_hits((RULES_DIR / name).read_text(encoding="utf-8")), {})

    def test_rules_files_are_ascii(self):
        for name in RULE_FILES:
            with self.subTest(file=name):
                data = (RULES_DIR / name).read_bytes()
                self.assertTrue(all(b < 128 for b in data), "use \\uXXXX escapes (ensure_ascii=True)")

    def test_rules_and_cases_files_are_canonical(self):
        self.assertEqual(canonical_problems((RULES_DIR / "rules.json").read_text(encoding="utf-8"), "rules"), [])
        self.assertEqual(canonical_problems(CASES_FILE.read_text(encoding="utf-8"), "cases"), [])


def sample_rule(rid="RA-001", tokens=("zebra", "quokka"), applies_to=("markdown",), detector=None,
                source="P4 https://github.com/NVIDIA/SkillSpector 2026-11-29", negated=False):
    return rc.Rule(
        id=rid, category="Example", severity="MEDIUM", evidence="source", applies_to=tuple(applies_to),
        exempt_when_negated=negated, detector=detector or {"type": "regex", "tokens": list(tokens)},
        why="Plain explanation of the risk.", fix="Plain explanation of the fix.", source=source,
        confidence=0.8,
    )


class HarnessScenarioTests(unittest.TestCase):
    """The data-test helpers themselves, on synthetic rules files."""

    def test_self_scan_covers_a_rules_file_longer_than_the_frontmatter_limit(self):
        # regression: a frontmatter-scoped rule whose own explanation text
        # matches it, far past line 500 of the rules file
        entries = [{"id": f"RA-{i:03d}", "why": "plain"} for i in range(1, 240)]
        entries[-1]["why"] = "zebraquokka"
        text = json.dumps({"schema": 1, "rules": entries}, indent=2) + "\n"
        self.assertGreaterEqual(text.count("\n"), 913)
        head_only = sample_rule("RA-001", applies_to=("frontmatter",))
        tool_scope = sample_rule("RC-001", detector={"type": "frontmatter", "check": "missing_key",
                                                     "keys": ["allowed-tools"]}, applies_to=("frontmatter",))
        findings, caveats, _floor = self_scan({"rules.json": text}, [head_only, tool_scope])
        self.assertEqual([n for _f, n in caveats if "frontmatter is not closed" in n], [])
        self.assertIn(("RA-001", "SKILL.md"), {(f.rule_id, f.file) for f in findings})
        self.assertNotIn("RC-001", {f.rule_id for f in findings})

    def test_self_scan_sees_a_whole_word_inside_a_raw_token(self):
        text = json.dumps({"schema": 1, "rules": [{"tokens": ["re:\\bgiraffe\\s+", "x"]}]}, indent=2) + "\n"
        rule = sample_rule(tokens=["re:\\bgiraffe\\b"], applies_to=("markdown",))
        findings, _caveats, _floor = self_scan({"rules.json": text}, [rule])
        files = {f.file for f in findings if f.rule_id == rule.id}
        # the raw JSON hides the word boundary; only the normalised copy shows it
        self.assertIn("references/rules.norm.md", files)
        self.assertNotIn("references/rules.md", files)

    def test_capability_words_seen_through_raw_tokens(self):
        word = "cu" + "rl"
        text = json.dumps({"tokens": ["re:\\b" + word + "\\s+x"]})
        self.assertEqual(rep_match.text_capabilities(text.split("\n")), {})
        self.assertIn("shell", capability_hits(text))

    def test_source_problems(self):
        good = "PE3 https://github.com 2026-11-29"
        self.assertEqual(source_problems(sample_rule(source=good)), [])
        self.assertTrue(source_problems(sample_rule(rid="RE-001", source=good)))
        self.assertTrue(source_problems(sample_rule(source="PE3 https://github.com 2026-02-30")))
        self.assertTrue(source_problems(sample_rule(source="TM1 https://github.com 2026-11-29")))
        self.assertTrue(source_problems(sample_rule(source="PE3 https://example.org/x 2026-11-29")))

    def test_negation_problem(self):
        def neg(sid, note=""):
            return negation_problem(sample_rule(rid="RD-001", negated=True,
                                                source=f"{sid} https://github.com 2026-11-29 {note}"))
        self.assertIsNone(neg("YR4", "inj_reveal_prompt"))
        self.assertIsNotNone(neg("YR4"))
        self.assertIsNone(neg("YR1", "ransomware"))
        self.assertIsNotNone(neg("YR3", "ransomware"))
        self.assertIsNone(neg("P6"))
        self.assertIsNotNone(neg("TM1"))
        self.assertIsNone(negation_problem(sample_rule(source="TM1 https://github.com 2026-11-29")))

    def test_rule_set_equals_the_set_before_the_layout_change(self):
        # The digest was taken over the 494 rules in the old indent=2 rules.json (sorted by id,
        # compact separators), so the one-rule-per-line layout provably changed no rule. It
        # changes when a rule is added or edited; update it together with such a change.
        doc = json.loads((RULES_DIR / "rules.json").read_text(encoding="utf-8"))
        text = "\n".join(json.dumps(r, sort_keys=True, separators=(",", ":"))
                         for r in sorted(doc["rules"], key=lambda r: r["id"]))
        self.assertEqual(len(doc["rules"]), 494)
        self.assertEqual(hashlib.sha256(text.encode("ascii")).hexdigest(),
                         "4b1267369932bc75a5315d5fc677593a8c72aee9b6f54e87d43e50090ce079b7")

    def test_canonical_problems(self):
        rules = {"schema": 1, "rules": [{"id": "RA-002", "why": "look-alike а"}, {"id": "RB-001"}]}
        good = canonical_rules_text(rules["rules"])
        self.assertEqual(canonical_problems(good, "rules"), [])
        self.assertTrue(canonical_problems(json.dumps(rules, indent=2) + "\n", "rules"))  # the old layout
        self.assertTrue(canonical_problems(json.dumps(rules, ensure_ascii=False) + "\n", "rules"))
        self.assertTrue(canonical_problems(good.rstrip("\n"), "rules"))
        self.assertTrue(canonical_problems(json.dumps(rules) + "\n", "rules"))
        unsorted = {"schema": 1, "rules": [{"id": "RB-001"}, {"id": "RA-002"}]}
        self.assertTrue(canonical_problems(canonical_rules_text(unsorted["rules"]), "rules"))
        swapped = json.dumps({"rules": [], "schema": 1}, indent=2) + "\n"
        self.assertTrue(canonical_problems(swapped, "rules"))
        cases = {"RB-001": {}, "RA-001": {}}
        self.assertTrue(canonical_problems(json.dumps(cases, indent=2) + "\n", "cases"))
        self.assertEqual(canonical_problems(json.dumps(dict(sorted(cases.items())), indent=2) + "\n", "cases"), [])


if __name__ == "__main__":
    unittest.main()
