"""Data tests for the shipped rules (rules/*.json) and their cases.

Id scheme (also in docs/rules-authoring.md):
- Shipped rule ids are ``R<family>-<nnn>``: family A, B, C or D, nnn from
  001 to 199 (three digits, zero padded). Learned rules (``LRN-n``) live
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

import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

import reporter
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
ID_MIN, ID_MAX = 1, 199
SCANNER_ID_RE = re.compile(r"([A-Z]{1,5})([0-9]{1,2})(?= )")
SOURCE_URL_RE = re.compile(r"https://([a-z0-9.-]+)/")
DATE_RE = re.compile(r"\b(20[0-9]{2})-([01][0-9])-([0-3][0-9])\b")
# Scanner ids whose matches the scanner drops for a direct prohibition
# ("do not ...", "never ..."); see the catalogue notes, section 0.2.
NEGATION_EXEMPT = frozenset({"P6", "EA2", "MP3", "RA1", "RA2", "AS3", "SSRF1", "YR4"})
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
    kind = "code" if text.lstrip(reporter.BOM).startswith("#!") else reporter.file_kind(rel)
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
        result = reporter.check(root, [rule])
    unfinished = [reason for _file, reason in result.skipped if "time budget" in reason]
    if rule.detector.get("type") == "ledger":
        # the ledger never scores; it adds a caveat that starts with the rule id
        return any(note.startswith(rule.id + ":") for _file, note in result.caveats), unfinished
    return any(f.rule_id == rule.id for f in result.findings), unfinished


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
        meta = reporter.read_meta(RULES_DIR)
        self.assertIsInstance(meta, dict)
        self.assertEqual(meta.get("built_against"), BUILT_AGAINST)
        for key in ("created", "verified"):
            self.assertIsInstance(meta.get(key), str, key)
            self.assertRegex(meta[key], r"^20[0-9]{2}-[01][0-9]-[0-3][0-9]$", key)
        sources = meta.get("sources")
        self.assertIsInstance(sources, list)
        self.assertTrue(sources)
        for url in sources:
            match = SOURCE_URL_RE.match(url)
            self.assertTrue(match, url)
            self.assertIn(match.group(1), rc.ALLOWED_HOSTS, url)
        self.assertIn(f"SkillSpector {BUILT_AGAINST}", reporter.status_text(self.rules, meta))

    # -- every rule

    def test_detector_parameters_accepted_by_checker(self):
        for rule in self.shipped:
            with self.subTest(rule=rule.id):
                self.assertEqual(reporter.rule_param_errors(rule), [])

    def test_ids_follow_scheme_and_are_unique(self):
        ids = [r.id for r in self.shipped]
        self.assertEqual(len(ids), len(set(ids)), "duplicate ids")
        for rule in self.shipped:
            with self.subTest(rule=rule.id):
                match = ID_RE.fullmatch(rule.id)
                self.assertTrue(match, f"{rule.id} is not R<A-D>-<001..199>")
                self.assertTrue(ID_MIN <= int(match.group(2)) <= ID_MAX, rule.id)

    def test_source_names_scanner_rule_of_its_family_with_url_and_date(self):
        for rule in self.shipped:
            with self.subTest(rule=rule.id):
                family = ID_RE.fullmatch(rule.id).group(1)
                prefix, sid = scanner_id(rule)
                self.assertIsNotNone(sid, "source must start with the scanner rule id, then a space")
                self.assertIn(prefix, FAMILIES[family], f"{sid} does not belong to family {family}")
                hosts = SOURCE_URL_RE.findall(rule.source)
                self.assertTrue(hosts, "source needs an https URL")
                for host in hosts:
                    self.assertIn(host, rc.ALLOWED_HOSTS)
                self.assertTrue(DATE_RE.search(rule.source), "source needs a YYYY-MM-DD date")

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
                if rule.exempt_when_negated:
                    self.assertIn(scanner_id(rule)[1], NEGATION_EXEMPT)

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
            result = reporter.check(root, self.rules)
        self.assertEqual([(f.rule_id, f.file, f.line) for f in result.findings], [])

    def test_rules_folder_scans_clean_under_the_checker(self):
        # The .json copies are only searched by "any" rules, so the same text
        # is also placed where markdown, code and frontmatter rules look.
        texts = {name: (RULES_DIR / name).read_text(encoding="utf-8") for name in RULE_FILES}
        frontmatter = [line for text in texts.values() for line in text.split("\n")
                       if line.strip() not in ("", "---", "...")]
        files = {"SKILL.md": base_skill_md(frontmatter)}
        for name, text in texts.items():
            stem = name.rsplit(".", 1)[0]
            files[f"references/{stem}.md"] = text
            files[f"scripts/{stem}.sh"] = text
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "skill"
            (root / "rules").mkdir(parents=True)
            write_skill(root, files)
            for name in RULE_FILES:
                shutil.copyfile(RULES_DIR / name, root / "rules" / name)
            result = reporter.check(root, self.rules)
        self.assertEqual([(f.rule_id, f.file, f.line, f.evidence) for f in result.findings], [])
        self.assertFalse(result.floor_applied)

    def test_rules_folder_has_no_capability_words(self):
        for name in RULE_FILES:
            with self.subTest(file=name):
                text = (RULES_DIR / name).read_text(encoding="utf-8")
                self.assertEqual(reporter.text_capabilities(text.split("\n")), {})


if __name__ == "__main__":
    unittest.main()
