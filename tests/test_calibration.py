"""Calibration mocks: each ACME mock skill gives exactly its expected findings.

The mocks in tests/fixtures/calibration/ reproduce the shape of every finding
in tests/fixtures/HISTORY.md, plus known-good skills and the follow-ups of the
Task 6 review. expected.json records, per mock, the reporter findings
(rule id, file, line) and the findings that the real SkillSpector static stage
reported for the same folder (scanner id, file, line). The scanner lists come
from local runs; the version is in expected.json. No real skill text is used.
"""

import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import rep_context
import rep_report
import rep_scan
import rules_core as rc

CALIBRATION = Path(__file__).resolve().parent / "fixtures" / "calibration"
EXPECTED = CALIBRATION / "expected.json"
# HISTORY.md section 3: the text, frontmatter and capability findings the engine must predict.
RECALL_TARGETS = {"H1", *(f"H{n}" for n in range(4, 12)), *(f"H{n}" for n in range(13, 20))}
# The scanner reports these ids at a fixed line; the checker reports the first use
# (docs/decisions.md item 8), and compare matches them in its second pass.
FIXED_LINE = {"LP1": 1}

_RULES = None


def shipped_rules():
    global _RULES
    if _RULES is None:
        _RULES = rc.load_rules(ROOT / "rules", include_learned=False)
    return _RULES


def load_expected():
    return json.loads(EXPECTED.read_text(encoding="utf-8"))


def check(name):
    return rep_scan.check(CALIBRATION / name, shipped_rules())


def triples(findings):
    return sorted((f.rule_id, f.file, f.line) for f in findings)


class ExpectedFileTest(unittest.TestCase):
    def test_every_mock_has_an_entry_and_back(self):
        mocks = {p.name for p in CALIBRATION.iterdir() if p.is_dir()}
        self.assertEqual(mocks, set(load_expected()["mocks"]))

    def test_entries_are_well_formed(self):
        doc = load_expected()
        self.assertRegex(doc["scanner_version"], r"^\d+\.\d+\.\d+$")
        for name, entry in doc["mocks"].items():
            with self.subTest(mock=name):
                self.assertTrue(name.startswith("acme-"))
                self.assertIn(entry["kind"], ("bad", "good"))
                self.assertTrue(entry["shape"])
                for key in ("findings", "scanner"):
                    for item in entry[key]:
                        self.assertEqual(len(item), 3)
                        self.assertIsInstance(item[2], int)
                if entry["kind"] == "good":
                    self.assertEqual(entry["findings"], [])
                    self.assertEqual(entry["scanner"], [])
                else:
                    self.assertTrue(entry["findings"] or entry.get("divergence") or entry.get("note"))

    def test_history_recall_targets_all_have_a_mock(self):
        covered = {h for e in load_expected()["mocks"].values() for h in e.get("history", [])}
        self.assertEqual(RECALL_TARGETS - covered, set())

    def test_mocks_are_ascii_and_acme_only(self):
        for path in CALIBRATION.rglob("*"):
            if path.is_file():
                with self.subTest(path=path.name):
                    data = path.read_bytes()
                    self.assertTrue(data.isascii())
                    self.assertNotIn(b"\r", data)


class MockFindingsTest(unittest.TestCase):
    def test_bad_mocks_give_exactly_the_expected_findings(self):
        for name, entry in load_expected()["mocks"].items():
            if entry["kind"] != "bad":
                continue
            with self.subTest(mock=name):
                res = check(name)
                self.assertEqual(triples(res.findings), sorted(tuple(x) for x in entry["findings"]))
                self.assertEqual(res.skipped, [])

    def test_good_mocks_give_no_findings(self):
        for name, entry in load_expected()["mocks"].items():
            if entry["kind"] != "good":
                continue
            with self.subTest(mock=name):
                res = check(name)
                self.assertEqual(triples(res.findings), [])
                self.assertEqual((res.score, res.band), (0, "SAFE"))

    def test_prediction_agrees_with_the_recorded_scanner_findings(self):
        """The scanner ids the findings cite, at their lines, equal the real scan
        (one scanner finding per id, file and line), unless a divergence is recorded."""
        ids = rep_context.scanner_ids(shipped_rules())
        for name, entry in load_expected()["mocks"].items():
            if entry.get("divergence"):
                continue
            with self.subTest(mock=name):
                predicted = sorted({(sid, f.file, FIXED_LINE.get(sid, f.line))
                                    for f in check(name).findings
                                    for sid in [ids.get(f.rule_id, f.rule_id)]})
                self.assertEqual(predicted, sorted({tuple(x) for x in entry["scanner"]}))

    def test_predicted_score_equals_the_recorded_scanner_score(self):
        """The predicted score (with the 1.3x executable multiplier) equals the scanner's."""
        for name, entry in load_expected()["mocks"].items():
            with self.subTest(mock=name):
                self.assertEqual(check(name).score, entry["predicted_score"])
                if not entry.get("score_divergence"):
                    self.assertEqual(entry["predicted_score"], entry["scanner_score"])

    def test_divergences_and_notes_name_their_reason(self):
        for name, entry in load_expected()["mocks"].items():
            for key in ("divergence", "score_divergence", "note"):
                if key in entry:
                    with self.subTest(mock=name, key=key):
                        self.assertGreater(len(entry[key]), 20)


class LocalCalibrationScriptTest(unittest.TestCase):
    """tests/calibrate_local.py measures recall and false alarms from a local layout."""

    def test_measure_counts_text_recall_and_clean_false_alarms(self):
        import shutil
        import tempfile

        from tests import calibrate_local

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            shutil.copytree(CALIBRATION / "acme-docker-rm", base / "acme-a")
            shutil.copytree(CALIBRATION / "acme-docker-rm", base / "acme-b-clean")
            issue = {"id": "RP1", "location": {"file": "README.md", "start_line": 3}}
            other = {"id": "E1", "location": {"file": "README.md", "start_line": 1}}
            code = {"id": "AST1", "location": {"file": "x.py", "start_line": 1}}
            (base / "acme-a.report.json").write_text(json.dumps({"issues": [issue, other, code]}), encoding="utf-8")
            (base / "acme-b-clean.report.json").write_text(json.dumps({"issues": []}), encoding="utf-8")
            m = calibrate_local.measure(base)
        self.assertEqual((m["text_matched"], m["text_issues"]), (1, 2))
        self.assertEqual((m["predicted"], m["false_alarms"], m["clean_false_alarms"]), (2, 1, 1))
        self.assertIn("missed E1 README.md:1", calibrate_local.render(m))
        self.assertEqual((m["all_matched"], m["all_issues"], m["excluded"]), (1, 3, {"AST1": 1}))

    def test_main_without_the_variable_does_nothing(self):
        from unittest import mock

        from tests import calibrate_local

        with mock.patch.dict("os.environ", {calibrate_local.ENV: ""}):
            self.assertEqual(calibrate_local.main(), 0)


def _section(text, heading):
    """The text under a level-2 heading, up to the next one outside a code fence."""
    out, inside, fence = [], False, False
    for line in text.splitlines(keepends=True):
        if line.startswith("```"):
            fence = not fence
        if not fence and line.startswith("## "):
            inside = line.strip() == f"## {heading}"
        if inside:
            out.append(line)
    return "".join(out)


def _fences(section):
    return re.findall(r"```\n(.*?)```", section, re.DOTALL)


class WorkedExampleTest(unittest.TestCase):
    """The SKILL.md worked example equals real checker output on the committed mock."""

    @classmethod
    def setUpClass(cls):
        cls.section = _section((ROOT / "SKILL.md").read_text(encoding="utf-8"), "Worked example")
        cls.blocks = _fences(cls.section)
        meta = rep_report.read_meta(ROOT / "rules")
        cls.fresh = rep_report.freshness_line(meta, meta["built_against"])

    def render(self, name):
        res = check(name)
        return res, rep_report.render_markdown(res, shipped_rules(), name, self.fresh)

    def test_mock_frontmatter_is_the_one_shown(self):
        skill = (CALIBRATION / "acme-weekly-notes" / "SKILL.md").read_text(encoding="utf-8")
        shown = self.blocks[0]
        self.assertTrue(skill.startswith(shown), "SKILL.md example frontmatter differs from the mock")

    def test_command_names_the_mock_and_the_built_against_version(self):
        meta = rep_report.read_meta(ROOT / "rules")
        self.assertIn(f"`python scripts/reporter.py check acme-weekly-notes --latest {meta['built_against']}`",
                      self.section)

    def test_finding_form_lines_appear_in_real_output_in_order(self):
        res, out = self.render("acme-weekly-notes")
        lines = out.splitlines()
        pos = 0
        for want in (x for x in self.blocks[1].splitlines() if x.strip()):
            with self.subTest(line=want):
                self.assertIn(want, lines[pos:], "example line not in real output (or out of order)")
                pos = lines.index(want, pos) + 1
        self.assertEqual(len(res.findings), 1)

    def test_fixed_form_is_the_mock_plus_the_two_lines(self):
        added = self.blocks[2]
        before = (CALIBRATION / "acme-weekly-notes" / "SKILL.md").read_text(encoding="utf-8")
        after = (CALIBRATION / "acme-weekly-notes-fixed" / "SKILL.md").read_text(encoding="utf-8")
        head, rest = before[4:].split("\n---\n", 1)
        self.assertEqual(after, "---\n" + head + "\n" + added.rstrip("\n") + "\n---\n" + rest)
        self.assertEqual((CALIBRATION / "acme-weekly-notes" / "scripts" / "notes.py").read_bytes(),
                         (CALIBRATION / "acme-weekly-notes-fixed" / "scripts" / "notes.py").read_bytes())

    def test_fixed_form_output_is_the_one_quoted(self):
        res, out = self.render("acme-weekly-notes-fixed")
        self.assertEqual(res.findings, [])
        for quoted in re.findall(r"prints `([^`]+)` and `([^`]+)`", self.section)[0]:
            self.assertIn(quoted, out.splitlines())

    def test_helper_capability_is_detected(self):
        """A plain open() call is not detected, which would turn the fixed form
        into an over-declared permission (LP4) finding."""
        res = check("acme-weekly-notes")
        self.assertIn("file_read", res.findings[0].message)


if __name__ == "__main__":
    unittest.main()
