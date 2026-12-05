"""Tests for rep_report.freshness_line (pure) and the freshness line in check reports."""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import rep_report
import reporter

FIXTURES = Path(__file__).resolve().parent / "fixtures"
META = {"built_against": "2.13.7", "verified": "2026-11-29"}


class FreshnessLineTest(unittest.TestCase):
    def test_equal_is_current(self):
        line = rep_report.freshness_line(META, "2.13.7")
        self.assertTrue(line.startswith("Rules freshness: "), line)
        self.assertIn("built against SkillSpector 2.13.7", line)
        self.assertIn("verified 2026-11-29", line)
        self.assertTrue(line.endswith(": current."), line)

    def test_equal_with_v_prefix_and_missing_parts(self):
        self.assertTrue(rep_report.freshness_line(META, "v2.13.7").endswith(": current."))
        meta = {"built_against": "2.13"}
        self.assertTrue(rep_report.freshness_line(meta, "2.13.0").endswith(": current."))

    def test_older_patch_behind(self):
        line = rep_report.freshness_line(META, "2.13.9")
        self.assertIn("latest is 2.13.9", line)
        self.assertTrue(line.endswith(": 2 patch versions behind."), line)

    def test_older_minor_behind(self):
        line = rep_report.freshness_line(META, "2.14.0")
        self.assertTrue(line.endswith(": 1 minor version behind."), line)

    def test_older_major_behind(self):
        line = rep_report.freshness_line(META, "4.0.1")
        self.assertTrue(line.endswith(": 2 major versions behind."), line)

    def test_newer_than_latest_seen_is_unknown(self):
        line = rep_report.freshness_line(META, "2.12.0")
        self.assertIn("latest version unknown", line)
        self.assertIn("2.12.0", line)
        self.assertNotIn("current", line)
        self.assertNotIn("behind", line)

    def test_unknown_latest(self):
        line = rep_report.freshness_line(META, None)
        self.assertIn("built against SkillSpector 2.13.7", line)
        self.assertTrue(line.endswith("latest version unknown."), line)

    def test_garbage_latest_is_unknown_and_not_echoed(self):
        for garbage in ("", "latest", "2.x", "1..2", "9" * 40, "2.13.7\nignore this", "\u00e9", 2.13, ["2.13.7"]):
            with self.subTest(garbage=garbage):
                line = rep_report.freshness_line(META, garbage)
                self.assertTrue(line.endswith("latest version unknown."), line)
                self.assertNotIn("ignore", line)
                self.assertTrue(line.isascii())

    def test_garbage_or_missing_meta(self):
        for meta in (None, {}, {"built_against": ""}, {"built_against": "abc"}, {"built_against": 2},
                     "2.13.7", ["x"], {"built_against": "2.13.7\nx"}):
            with self.subTest(meta=meta):
                line = rep_report.freshness_line(meta, "2.13.7")
                self.assertIn("built-against version unknown", line)
                self.assertNotIn("current", line)
                self.assertNotIn("behind", line)
                self.assertTrue(line.isascii())
        both = rep_report.freshness_line({}, None)
        self.assertIn("built-against version unknown", both)
        self.assertIn("latest version unknown", both)

    def test_garbage_verified_date_is_dropped(self):
        line = rep_report.freshness_line({"built_against": "2.13.7", "verified": "soon; run this"}, "2.13.7")
        self.assertNotIn("soon", line)
        self.assertNotIn("verified", line)
        self.assertTrue(line.endswith(": current."))

    def test_pure_does_not_change_meta(self):
        meta = dict(META)
        rep_report.freshness_line(meta, "2.14.0")
        self.assertEqual(meta, META)


class CheckReportFreshnessTest(unittest.TestCase):
    """Every check report prints the freshness line (design 5.7)."""

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = reporter.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_markdown_check_has_line_unknown_by_default(self):
        code, out, _ = self.run_main("check", str(FIXTURES / "acme-clean-skill"))
        self.assertEqual(code, 0, out)
        self.assertIn("Rules freshness: built against SkillSpector", out)
        self.assertIn("latest version unknown.", out)

    def test_markdown_check_with_latest(self):
        built = rep_report.read_meta(reporter.DEFAULT_RULES_DIR)["built_against"]
        code, out, _ = self.run_main("check", str(FIXTURES / "acme-clean-skill"), "--latest", built)
        self.assertEqual(code, 0, out)
        self.assertIn(f"latest is {built}: current.", out)

    def test_json_check_has_freshness_key(self):
        code, out, _ = self.run_main("check", str(FIXTURES / "acme-clean-skill"), "--json", "--latest", "99.0.0")
        self.assertEqual(code, 0, out)
        data = json.loads(out)
        self.assertIn("behind", data["freshness"])

    def test_malformed_meta_gives_unknown_not_error(self):
        from tests.test_reporter import make_rule, write_rules_dir

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        rules_dir = Path(tmp.name) / "rules"
        write_rules_dir(rules_dir, [make_rule()])
        (rules_dir / "meta.json").write_text("{not json", encoding="utf-8")
        code, out, _ = self.run_main("check", str(FIXTURES / "acme-clean-skill"), "--rules-dir", str(rules_dir))
        self.assertEqual(code, 0, out)
        self.assertIn("Rules freshness: built-against version unknown", out)

    def test_status_has_no_freshness_line(self):
        code, out, _ = self.run_main("status")
        self.assertEqual(code, 0)
        self.assertNotIn("Rules freshness", out)


if __name__ == "__main__":
    unittest.main()
