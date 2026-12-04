"""The shipped submission set scans clean in the real scanner and in the checker.

Runs the SkillSpector static stage (no language-model stage) on a copy of the
submission set. Skipped when no scanner is installed: set SKILLSPECTOR_BIN to
the skillspector executable, or put it on PATH. CI has no scanner, so this
guards local runs; the checker half also runs in tests/test_docs.py.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import rep_scan
import rules_core as rc

from tests.test_docs import submission_copy

SCAN_TIMEOUT = 900


def scanner():
    return os.environ.get("SKILLSPECTOR_BIN") or shutil.which("skillspector")


@unittest.skipUnless(scanner(), "SkillSpector is not installed (set SKILLSPECTOR_BIN)")
class SubmissionScanTest(unittest.TestCase):
    def test_real_scanner_and_checker_find_nothing(self):
        rules = rc.load_rules(ROOT / "rules", trust_shipped=True)
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "skillspector-reporter"
            copy.mkdir()
            submission_copy(copy)
            out = subprocess.run([scanner(), "scan", str(copy), "-f", "json", "--no-llm"],
                                 capture_output=True, timeout=SCAN_TIMEOUT, check=False)
            report = json.loads(out.stdout.decode("utf-8"))
            result = rep_scan.check(copy, rules)
        issues = [(i.get("id"), i.get("location", {}).get("file"), i.get("location", {}).get("start_line"))
                  for i in report.get("issues", [])]
        completeness = report.get("analysis_completeness")
        if isinstance(completeness, dict):  # 2.13.8 reports an object with a status field
            completeness = completeness.get("status")
        self.assertEqual(completeness, "complete", "the real scan of the submission set was not complete")
        self.assertEqual(issues, [], "the real scanner reports findings on the submission set")
        self.assertEqual(result.findings, [], "the checker predicts findings on the submission set")


if __name__ == "__main__":
    unittest.main()
