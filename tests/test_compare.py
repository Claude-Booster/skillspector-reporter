"""Tests for rep_compare.compare and the `compare` command.

The fixture reports in tests/fixtures/compare/ are real SkillSpector 2.13.7
static-stage JSON reports from local runs on the mock skills next to them
(local scan paths replaced with a placeholder).
"""

import contextlib
import copy
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

import rep_compare
import reporter
import rules_core as rc

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "compare"
COMPARE_SKILL = FIXTURES / "acme-compare-skill"
COMPARE_REPORT = FIXTURES / "acme-compare-skill.report.json"
MIXED_SKILL = FIXTURES / "acme-mixed-skill"
MIXED_REPORT = FIXTURES / "acme-mixed-skill.report.json"

# Reporter rule id -> scanner id, as rep_context.scanner_ids would give it.
IDS = {"RC-002": "LP3", "RC-053": "AST4", "RC-001": "LP1", "RB-900": "TM1"}


def finding(rule_id, file, line, severity="MEDIUM"):
    return rc.Finding(rule_id=rule_id, severity=severity, file=file, line=line, evidence="",
                      message="m", fix="f", confidence=0.7)


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


LP3 = finding("RC-002", "SKILL.md", 1)
AST4 = finding("RC-053", "scripts/fetch_status.py", 10)


class CompareTest(unittest.TestCase):
    def setUp(self):
        self.report = load(COMPARE_REPORT)

    def test_all_matched(self):
        res = rep_compare.compare([LP3, AST4], self.report, IDS)
        self.assertEqual((res.matched, len(res.missed), len(res.false_alarms)), (2, 0, 0))
        self.assertEqual(res.line_differs, 0)

    def test_missed_and_false_alarm_counts(self):
        extra = finding("RB-900", "SKILL.md", 8)
        res = rep_compare.compare([LP3, extra], self.report, IDS)
        self.assertEqual(res.matched, 1)
        self.assertEqual([m["id"] for m in res.missed], ["AST4"])
        self.assertEqual(res.missed[0]["file"], "scripts/fetch_status.py")
        self.assertEqual(res.missed[0]["line"], 10)
        self.assertEqual(res.false_alarms, [extra])

    def test_nothing_predicted(self):
        res = rep_compare.compare([], self.report, IDS)
        self.assertEqual((res.matched, len(res.missed), len(res.false_alarms)), (0, 2, 0))

    def test_wrong_file_does_not_match(self):
        res = rep_compare.compare([finding("RC-053", "scripts/other.py", 10)], self.report, IDS)
        self.assertEqual((res.matched, len(res.missed), len(res.false_alarms)), (0, 2, 1))

    def test_same_scanner_id_groups_reporter_rules(self):
        # Two reporter rules citing one scanner id: one issue matches only one of them.
        ids = dict(IDS, **{"RC-054": "AST4"})
        twin = finding("RC-054", "scripts/fetch_status.py", 10)
        res = rep_compare.compare([AST4, twin], self.report, ids)
        self.assertEqual(res.matched, 1)
        self.assertEqual(len(res.false_alarms), 1)
        self.assertEqual([m["id"] for m in res.missed], ["LP3"])

    def test_rule_id_is_scanner_id_without_map(self):
        res = rep_compare.compare([finding("LP3", "SKILL.md", 1)], self.report)
        self.assertEqual(res.matched, 1)

    def test_line_differs_still_matches_on_scanner_id_and_file(self):
        # The scanner reports LP1 at line 1 of the file; the checker at the first use.
        report = load(MIXED_REPORT)
        env = finding("RC-001", "scripts/notes.py", 8, "HIGH")
        write = finding("RC-001", "scripts/notes.py", 12, "HIGH")
        res = rep_compare.compare([env, write], report, IDS)
        self.assertEqual((res.matched, len(res.missed), len(res.false_alarms)), (2, 0, 0))
        self.assertEqual(res.line_differs, 2)

    def test_exact_line_preferred_over_relaxed(self):
        report = {"issues": [
            {"id": "LP1", "location": {"file": "a.py", "start_line": 5}},
            {"id": "LP1", "location": {"file": "a.py", "start_line": 9}},
        ]}
        res = rep_compare.compare([finding("RC-001", "a.py", 9), finding("RC-001", "a.py", 30)], report, IDS)
        self.assertEqual(res.matched, 2)
        self.assertEqual(res.line_differs, 1)

    def test_primary_locations_matched_before_occurrences(self):
        report = {"issues": [
            {"id": "LP1", "location": {"file": "a.py", "start_line": 9},
             "occurrences": [{"file": "a.py", "start_line": 5}]},
            {"id": "LP1", "location": {"file": "a.py", "start_line": 5}},
        ]}
        res = rep_compare.compare([finding("RC-001", "a.py", 5), finding("RC-001", "a.py", 9)], report, IDS)
        self.assertEqual((res.matched, res.line_differs), (2, 0))

    def test_windows_separators_and_dot_prefix(self):
        report = {"issues": [{"id": "AST4", "location": {"file": ".\\scripts\\fetch_status.py", "start_line": 10}}]}
        res = rep_compare.compare([AST4], report, IDS)
        self.assertEqual(res.matched, 1)
        self.assertEqual(res.line_differs, 0)

    def test_occurrence_location_matches(self):
        report = {"issues": [{"id": "AST4", "location": {"file": "x.py", "start_line": 1},
                              "occurrences": [{"file": "scripts/fetch_status.py", "start_line": 10}]}]}
        res = rep_compare.compare([AST4], report, IDS)
        self.assertEqual((res.matched, res.line_differs), (1, 0))

    def test_suppressed_issues_are_not_compared(self):
        report = copy.deepcopy(self.report)
        report["suppressed"] = report["issues"][1:]
        report["issues"] = report["issues"][:1]
        res = rep_compare.compare([LP3], report, IDS)
        self.assertEqual((res.matched, len(res.missed), len(res.false_alarms)), (1, 0, 0))


class MissingFieldsTest(unittest.TestCase):
    def test_minimal_issue_only_id(self):
        res = rep_compare.compare([LP3], {"issues": [{"id": "LP3"}]}, IDS)
        self.assertEqual((res.matched, len(res.missed), len(res.false_alarms)), (1, 0, 0))
        self.assertEqual(res.line_differs, 1)

    def test_missing_location_and_line(self):
        report = {"issues": [
            {"id": "LP3", "location": {"file": "SKILL.md"}},
            {"id": "AST4", "location": None},
            {"id": "LP1", "location": {"file": "a.py", "start_line": "7"}},
            {"id": "LP1", "location": {"file": "a.py", "start_line": True}},
        ]}
        res = rep_compare.compare([LP3, AST4], report, IDS)
        self.assertEqual(res.matched, 2)
        self.assertEqual(len(res.missed), 2)
        for m in res.missed:
            self.assertIsNone(m["line"])

    def test_fallback_prefers_issue_with_file(self):
        report = {"issues": [{"id": "P4"}, {"id": "P4", "location": {"file": "a.md", "start_line": 9}}]}
        res = rep_compare.compare([finding("P4", "a.md", 3)], report)
        self.assertEqual(res.matched, 1)
        self.assertEqual(len(res.missed), 1)
        self.assertIsNone(res.missed[0]["file"])

    def test_issue_without_id_is_missed(self):
        res = rep_compare.compare([LP3], {"issues": [{"severity": "HIGH"}]}, IDS)
        self.assertEqual(res.matched, 0)
        self.assertEqual(res.missed[0]["id"], "")
        self.assertEqual(res.false_alarms, [LP3])

    def test_odd_types_tolerated(self):
        report = {"issues": [{"id": 5, "severity": None, "finding": ["x"], "location": "SKILL.md"}],
                  "suppressed_count": "many", "risk_assessment": [], "analysis_completeness": 3}
        res = rep_compare.compare([], report, IDS)
        self.assertEqual(len(res.missed), 1)

    def test_empty_issues(self):
        res = rep_compare.compare([LP3], {"issues": []}, IDS)
        self.assertEqual((res.matched, len(res.missed), len(res.false_alarms)), (0, 0, 1))


class MalformedReportTest(unittest.TestCase):
    def test_compare_rejects_non_dict(self):
        for bad in ([], "x", None, 3):
            with self.subTest(bad=bad), self.assertRaises(rep_compare.CompareError):
                rep_compare.compare([], bad)

    def test_compare_rejects_bad_issues(self):
        for bad in ({}, {"issues": {}}, {"issues": "x"}, {"issues": [1]}, {"issues": [None]}):
            with self.subTest(bad=bad), self.assertRaises(rep_compare.CompareError):
                rep_compare.compare([], bad)


class CompareCliTest(unittest.TestCase):
    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = reporter.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def write(self, content):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "report.json"
        path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
        return path

    def test_fixture_all_match_exit_0(self):
        code, out, err = self.run_main("compare", str(COMPARE_SKILL), str(COMPARE_REPORT))
        self.assertEqual(code, 0, out + err)
        self.assertIn("Matched: 2", out)
        self.assertIn("Missed (reported, not predicted): 0", out)
        self.assertIn("False alarms (predicted, not reported): 0", out)
        self.assertIn("Reported score: 16", out)
        self.assertTrue(out.isascii())

    def test_fixture_line_differs_and_multiplier_note(self):
        code, out, err = self.run_main("compare", str(MIXED_SKILL), str(MIXED_REPORT))
        self.assertEqual(code, 0, out + err)
        self.assertIn("Matched: 2 (2 on a different line)", out)
        self.assertIn("1.3", out)

    def test_differences_exit_1_and_json(self):
        report = load(COMPARE_REPORT)
        report["issues"].append({"id": "YR4", "severity": "HIGH", "finding": "made-up \u00e9 issue",
                                 "location": {"file": "SKILL.md", "start_line": 3}})
        path = self.write(json.dumps(report))
        code, out, err = self.run_main("compare", str(COMPARE_SKILL), str(path), "--json")
        self.assertEqual(code, 1, err)
        data = json.loads(out)
        self.assertEqual(data["matched"], 2)
        self.assertEqual([m["id"] for m in data["missed"]], ["YR4"])
        self.assertEqual(data["false_alarms"], [])
        self.assertTrue(out.isascii())

    def test_malformed_reports_exit_2_without_traceback(self):
        cases = [b"{not json", b"[1, 2]", b'"text"', b"null", b'{"issues": 3}', b"\xff\xfe\x00",
                 b"[" * 100000, b"", b'{"issues": [1]}']
        for content in cases:
            with self.subTest(content=content[:20]):
                code, out, err = self.run_main("compare", str(COMPARE_SKILL), str(self.write(content)))
                self.assertEqual(code, 2, out)
                self.assertTrue(err.startswith("error: "), err)
                self.assertNotIn("Traceback", err)

    def test_missing_report_file_exit_2(self):
        code, _, err = self.run_main("compare", str(COMPARE_SKILL), str(FIXTURES / "no-such.json"))
        self.assertEqual(code, 2)
        self.assertTrue(err.startswith("error: "))

    def test_oversize_report_exit_2(self):
        path = self.write(b" " * (rep_compare.MAX_REPORT_BYTES + 1) + b"{}")
        code, _, err = self.run_main("compare", str(COMPARE_SKILL), str(path))
        self.assertEqual(code, 2)
        self.assertIn("too large", err)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX only")
    def test_fifo_report_does_not_hang(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        fifo = Path(tmp.name) / "report.json"
        os.mkfifo(fifo)
        proc = subprocess.run([sys.executable, "-B", "-I", str(SCRIPTS / "reporter.py"), "compare",
                               str(COMPARE_SKILL), str(fifo)], capture_output=True, timeout=60, check=False)
        self.assertEqual(proc.returncode, 2)
        self.assertIn(b"not a regular file", proc.stderr)

    def test_load_report_opens_non_blocking(self):
        seen = []
        real_open = os.open

        def spy(path, flags, *rest):
            seen.append(flags)
            return real_open(path, flags, *rest)

        with mock.patch.object(reporter.os, "open", spy):
            rep_compare.load_report(COMPARE_REPORT)
        nonblock = getattr(os, "O_NONBLOCK", 0)  # 0 on Windows, where the check is trivial
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0] & nonblock, nonblock)

    def test_bad_skill_dir_exit_2(self):
        code, _, err = self.run_main("compare", str(FIXTURES / "no-such-skill"), str(COMPARE_REPORT))
        self.assertEqual(code, 2)
        self.assertTrue(err.startswith("error: "))

    def test_subprocess_malformed_no_traceback(self):
        path = self.write(b"[]")
        proc = subprocess.run([sys.executable, "-B", "-I", str(SCRIPTS / "reporter.py"), "compare",
                               str(COMPARE_SKILL), str(path)], capture_output=True, timeout=120, check=False)
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn(b"Traceback", proc.stderr)


if __name__ == "__main__":
    unittest.main()
