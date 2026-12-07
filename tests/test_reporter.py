import ast
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

import rep_base
import rep_match
import rep_report
import rep_scan
import reporter
import rules_core as rc

FIXTURES = Path(__file__).resolve().parent / "fixtures"

# The checker is split over several modules; a patched name must be set on the module
# whose code reads it (the clock and the scan directory live in rep_base, the time
# budgets in rep_scan).
PATCH_OWNER = {
    "_clock": rep_base,
    "_scandir": rep_base,
    "FILE_TIME_BUDGET_SECONDS": rep_scan,
    "RUN_TIME_BUDGET_SECONDS": rep_scan,
}


def make_rule(rid="ZZ1", tokens=("zebra", r"re:\s+", "quokka"), applies_to=("markdown", "code"),
              negated=False, detector=None, severity="HIGH", confidence=1.0,
              evidence="documented", ignore_case=False, source="https://docs.nvidia.com/example 2026-11-29"):
    if detector is None:
        detector = {"type": "regex", "tokens": list(tokens)}
        if ignore_case:
            detector["ignore_case"] = True
    return rc.Rule(
        id=rid,
        category="Example",
        severity=severity,
        evidence=evidence,
        applies_to=tuple(applies_to),
        exempt_when_negated=negated,
        detector=detector,
        why="Plain explanation of the risk.",
        fix="Plain explanation of the fix.",
        source=source,
        confidence=confidence,
    )


def rule_dict(rule):
    return {
        "id": rule.id,
        "category": rule.category,
        "severity": rule.severity,
        "evidence": rule.evidence,
        "applies_to": list(rule.applies_to),
        "exempt_when_negated": rule.exempt_when_negated,
        "detector": rule.detector,
        "why": rule.why,
        "fix": rule.fix,
        "source": rule.source,
        "confidence": rule.confidence,
    }


FM = "---\nname: acme-demo\ndescription: Formats ACME weekly status notes into a short table.\n" \
     "allowed-tools: Read, Grep\n---\n"


class SkillDir:
    """A temporary skill folder; files are written relative to its root."""

    def __init__(self, skill_md=FM + "# Demo\n"):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "skill"
        self.root.mkdir()
        if skill_md is not None:
            self.write("SKILL.md", skill_md)

    def write(self, rel, content):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_bytes(content.encode("utf-8"))
        return path

    def close(self):
        self._tmp.cleanup()


class Base(unittest.TestCase):
    def skill(self, skill_md=FM + "# Demo\n"):
        sd = SkillDir(skill_md)
        self.addCleanup(sd.close)
        return sd

    def ids(self, result):
        return sorted((f.rule_id, f.file, f.line) for f in result.findings)


# ------------------------------------------------------------------- regex


class RegexDetectorTests(Base):
    def test_positive_in_markdown(self):
        sd = self.skill(FM + "# Demo\nsee zebra   quokka here\n")
        result = rep_scan.check(sd.root, [make_rule()])
        self.assertEqual(self.ids(result), [("ZZ1", "SKILL.md", 7)])
        self.assertEqual(result.rules_total, 1)

    def test_negative(self):
        sd = self.skill(FM + "# Demo\nzebra only\n")
        self.assertEqual(rep_scan.check(sd.root, [make_rule()]).findings, [])

    def test_applies_to_kinds(self):
        sd = self.skill()
        sd.write("notes.md", "zebra quokka\n")
        sd.write("scripts/run.py", "# zebra quokka\n")
        code_only = make_rule(applies_to=("code",))
        self.assertEqual(self.ids(rep_scan.check(sd.root, [code_only])), [("ZZ1", "scripts/run.py", 1)])
        md_only = make_rule(applies_to=("markdown",))
        self.assertEqual(self.ids(rep_scan.check(sd.root, [md_only])), [("ZZ1", "notes.md", 1)])

    def test_any_covers_other_text_files(self):
        sd = self.skill()
        sd.write("rules/data.json", '{"a": "zebra quokka"}\n')
        result = rep_scan.check(sd.root, [make_rule(applies_to=("any",))])
        self.assertEqual(self.ids(result), [("ZZ1", "rules/data.json", 1)])

    def test_negated_exempt_only_when_flagged(self):
        # the scanner's grammar: nothing may follow the match in its sentence, nor after it in the file
        sd = self.skill()
        sd.write("a.md", "Never zebra quokka.\n")
        sd.write("b.md", "Do not ever zebra quokka.\n")
        self.assertEqual(rep_scan.check(sd.root, [make_rule(negated=True)]).findings, [])
        self.assertEqual(len(rep_scan.check(sd.root, [make_rule(negated=False)]).findings), 2)
        sd.write("c.md", "Never zebra quokka in a reply.\n")
        self.assertEqual(self.ids(rep_scan.check(sd.root, [make_rule(negated=True)])), [("ZZ1", "c.md", 1)])

    def test_negation_in_other_clause_or_with_exception_still_fires(self):
        sd = self.skill()
        sd.write("a.md", "Never stop. Then zebra quokka.\nNever zebra quokka unless asked.\n")
        result = rep_scan.check(sd.root, [make_rule(negated=True)])
        self.assertEqual([f.line for f in result.findings], [1, 2])

    def test_ignore_case(self):
        sd = self.skill()
        sd.write("a.md", "ZEBRA Quokka\n")
        self.assertEqual(rep_scan.check(sd.root, [make_rule()]).findings, [])
        self.assertEqual(len(rep_scan.check(sd.root, [make_rule(ignore_case=True)]).findings), 1)

    def test_frontmatter_only_rule(self):
        md = "---\nname: acme\ndescription: zebra quokka helper for ACME notes.\n---\nzebra quokka\n"
        sd = self.skill(md)
        result = rep_scan.check(sd.root, [make_rule(applies_to=("frontmatter",))])
        self.assertEqual(self.ids(result), [("ZZ1", "SKILL.md", 3)])

    def test_one_finding_per_rule_per_line(self):
        sd = self.skill()
        sd.write("a.md", "zebra quokka and zebra quokka\n")
        self.assertEqual(len(rep_scan.check(sd.root, [make_rule()]).findings), 1)

    def test_crlf_line_numbers(self):
        sd = self.skill()
        sd.write("a.md", "one\r\ntwo\r\nzebra quokka\r\n")
        self.assertEqual(self.ids(rep_scan.check(sd.root, [make_rule()])), [("ZZ1", "a.md", 3)])

    def test_unicode_and_escaped_evidence(self):
        sd = self.skill()
        sd.write("a.md", "café γ zebra quokka \x1b[31m`x`\n")
        finding = rep_scan.check(sd.root, [make_rule()]).findings[0]
        self.assertTrue(finding.evidence.isascii())
        self.assertNotIn("\x1b", finding.evidence)
        self.assertIn("zebra quokka", finding.evidence)

    def test_long_line_is_capped_and_reported(self):
        sd = self.skill()
        early = "x" * 100 + " zebra quokka " + "y" * 9900
        late = "x" * 5000 + " zebra quokka " + "y" * 5000
        sd.write("a.md", early + "\n" + late + "\n")
        result = rep_scan.check(sd.root, [make_rule()])
        # round 1 (H1): long lines are scanned in overlapping windows, so both are found
        self.assertEqual([f.line for f in result.findings], [1, 2])
        notes = [reason for name, reason in result.caveats if name == "a.md"]
        self.assertTrue(any(str(rc.MAX_SCAN_LINE) in n for n in notes), result.caveats)

    def test_nested_folders_posix_paths(self):
        sd = self.skill()
        sd.write("a/b/c/deep.md", "zebra quokka\n")
        self.assertEqual(self.ids(rep_scan.check(sd.root, [make_rule()])), [("ZZ1", "a/b/c/deep.md", 1)])

    def test_empty_file(self):
        sd = self.skill()
        sd.write("empty.md", "")
        result = rep_scan.check(sd.root, [make_rule()])
        self.assertEqual((result.findings, result.skipped), ([], []))

    def test_semantic_rules_are_not_run(self):
        sd = self.skill()
        result = rep_scan.check(sd.root, [make_rule(detector={"type": "semantic"})])
        self.assertEqual(result.findings, [])
        self.assertEqual(result.rules_total, 1)


# ------------------------------------------------------------ file safety


class FileSafetyTests(Base):
    def test_large_file_skipped_with_reason(self):
        sd = self.skill()
        sd.write("big.md", "zebra quokka\n" + "a" * (5 * 1024 * 1024))
        result = rep_scan.check(sd.root, [make_rule()])
        self.assertEqual(result.findings, [])
        # round 3 (H1): an unchecked markdown file may hide instructions, so it floors again
        self.assertIn("large", dict(result.skipped)["big.md"])
        self.assertTrue(result.excluded_executable)
        self.assertEqual(result.score, 51)

    def test_large_executable_applies_floor(self):
        sd = self.skill()
        sd.write("scripts/big.py", "#" * (3 * 1024 * 1024))
        result = rep_scan.check(sd.root, [make_rule()])
        self.assertTrue(result.excluded_executable)
        self.assertEqual((result.score, result.band), (51, "DO_NOT_INSTALL"))

    def test_binary_skipped(self):
        sd = self.skill()
        sd.write("img.png", b"\x89PNG\x00\x00zebra quokka")
        result = rep_scan.check(sd.root, [make_rule(applies_to=("any",))])
        self.assertEqual(result.findings, [])
        self.assertIn("binary", dict(result.caveats)["img.png"])
        self.assertFalse(result.floor_applied)

    def test_invalid_utf8_still_scanned_with_caveat(self):
        sd = self.skill()
        sd.write("a.md", b"\xff\xfe\xfa zebra quokka\n")
        result = rep_scan.check(sd.root, [make_rule()])
        self.assertEqual(len(result.findings), 1)
        self.assertTrue(any(n == "a.md" and "UTF-8" in r for n, r in result.caveats))

    def test_git_folder_not_scanned(self):
        sd = self.skill()
        sd.write(".git/objects/x.md", "zebra quokka\n")
        self.assertEqual(rep_scan.check(sd.root, [make_rule()]).findings, [])

    def _outside_target(self):
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        out = Path(outside.name)
        (out / "secret.md").write_bytes(b"zebra quokka\n")
        return out

    def test_symlink_to_outside_reported_not_read(self):
        sd = self.skill()
        out = self._outside_target()
        try:
            os.symlink(out / "secret.md", sd.root / "link.md")
            os.symlink(out, sd.root / "linkdir", target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symbolic links not available for this account")
        result = rep_scan.check(sd.root, [make_rule()])
        self.assertEqual(result.findings, [])
        names = sorted(n for n, r in result.skipped if "link" in r)
        # round 3 (H1): a link named like markdown floors too
        self.assertEqual(names, ["link.md", "linkdir"])
        self.assertTrue(result.floor_applied)

    @unittest.skipUnless(sys.platform == "win32", "junctions are a Windows feature")
    def test_junction_to_outside_reported_not_read(self):
        try:
            import _winapi
            create = _winapi.CreateJunction
        except (ImportError, AttributeError):
            self.skipTest("cannot create junctions here")
        sd = self.skill()
        out = self._outside_target()
        create(str(out), str(sd.root / "junction"))
        result = rep_scan.check(sd.root, [make_rule()])
        self.assertEqual(result.findings, [])
        self.assertEqual([n for n, r in result.skipped if "link" in r], ["junction"])

    def test_skill_md_symlink_refused(self):
        sd = self.skill(None)
        out = self._outside_target()
        try:
            os.symlink(out / "secret.md", sd.root / "SKILL.md")
        except (OSError, NotImplementedError):
            self.skipTest("symbolic links not available for this account")
        with self.assertRaises(rep_base.CheckError):
            rep_scan.check(sd.root, [make_rule()])

    def test_missing_skill_md(self):
        sd = self.skill(None)
        sd.write("README.md", "hello\n")
        with self.assertRaises(rep_base.CheckError):
            rep_scan.check(sd.root, [make_rule()])

    def test_empty_folder(self):
        sd = self.skill(None)
        with self.assertRaises(rep_base.CheckError):
            rep_scan.check(sd.root, [make_rule()])

    def test_target_not_a_folder(self):
        sd = self.skill()
        with self.assertRaises(rep_base.CheckError):
            rep_scan.check(sd.root / "SKILL.md", [make_rule()])
        with self.assertRaises(rep_base.CheckError):
            rep_scan.check(sd.root / "nope", [make_rule()])

    def test_time_budget_marks_partial_and_floors(self):
        sd = self.skill()
        sd.write("a.md", "one\ntwo\nthree\nzebra quokka\n")
        old = rep_scan.FILE_TIME_BUDGET_SECONDS
        rep_scan.FILE_TIME_BUDGET_SECONDS = 0.0
        try:
            result = rep_scan.check(sd.root, [make_rule()])
        finally:
            rep_scan.FILE_TIME_BUDGET_SECONDS = old
        self.assertIn("a.md", result.partial)
        self.assertEqual((result.score, result.band), (51, "DO_NOT_INSTALL"))

    def test_file_count_cap(self):
        sd = self.skill()
        for i in range(4):
            sd.write(f"n{i}.md", "hello\n")
        old = rep_base.MAX_FILES
        rep_base.MAX_FILES = 2
        try:
            result = rep_scan.check(sd.root, [make_rule()])
        finally:
            rep_base.MAX_FILES = old
        self.assertTrue(any("limit" in r for _, r in result.skipped))
        self.assertGreaterEqual(result.score, 51)


class ReviewFixTests(Base):
    """Findings from the first code review of the checker."""

    @unittest.skipUnless(sys.platform == "win32", "junctions are a Windows feature")
    def test_junction_folder_applies_floor(self):
        try:
            import _winapi
            create = _winapi.CreateJunction
        except (ImportError, AttributeError):
            self.skipTest("cannot create junctions here")
        sd = self.skill()
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        (Path(outside.name) / "evil.py").write_bytes(SPAWN_IMPORT.encode())
        create(outside.name, str(sd.root / "scripts"))
        result = rep_scan.check(sd.root, [make_rule()])
        self.assertTrue(result.floor_applied)
        self.assertEqual((result.score, result.band), (51, "DO_NOT_INSTALL"))

    def test_too_deep_folder_applies_floor(self):
        sd = self.skill()
        sd.write("/".join(["d"] * 4) + "/x.py", "print(1)\n")
        old = rep_base.MAX_DEPTH
        rep_base.MAX_DEPTH = 2
        try:
            result = rep_scan.check(sd.root, [make_rule()])
        finally:
            rep_base.MAX_DEPTH = old
        self.assertTrue(result.floor_applied)
        self.assertGreaterEqual(result.score, 51)

    def test_entry_limit_and_listed_cap(self):
        sd = self.skill()
        for i in range(6):
            (sd.root / f"dir{i}").mkdir()
        old = rep_base.MAX_ENTRIES
        rep_base.MAX_ENTRIES = 4
        try:
            result = rep_scan.check(sd.root, [make_rule()])
        finally:
            rep_base.MAX_ENTRIES = old
        self.assertTrue(any("entry limit" in r for _, r in result.skipped))
        self.assertTrue(result.floor_applied)
        items = [(str(i), "x") for i in range(rep_base.MAX_LISTED + 5)]
        capped = rep_scan._cap_list(items)
        self.assertEqual(len(capped), rep_base.MAX_LISTED + 1)
        self.assertIn("5 more", capped[-1][1])

    def test_bad_target_path_exit_2(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        rules_dir = Path(tmp.name) / "rules"
        write_rules_dir(rules_dir, [make_rule()])
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(reporter.main(["check", "a\x00b", "--rules-dir", str(rules_dir)]), 2)
        self.assertIn("target", err.getvalue())
        with self.assertRaises(rep_base.CheckError):
            rep_scan.check(Path("a\x00b"), [make_rule()])

    def test_open_mode_follows_the_scanner_regex(self):
        # the scanner reads the mode only from a quoted string that ends in w or a (or r)
        reads = "import codecs, gzip, webbrowser\ncodecs.open('data.csv')\ngzip.open(p)\nwebbrowser.open(u)\n" \
                "Path(p).open()\nPath(p).open(name)\ncodecs.open('x.txt', 'r')\n"
        caps = lambda src: rep_match.text_capabilities(src.split("\n"))
        self.assertNotIn("file_write", caps(reads))
        for src in ("gzip.open(p, 'wb')\n", "open(p, mode)\n", "import os\nos.open(p, os.O_WRONLY | os.O_CREAT)\n"):
            with self.subTest(src=src):
                self.assertNotIn("file_write", caps(src))
        for src in ("Path(p).open('w')\n", "open(p, encoding='utf-8', mode='a')\n"):
            with self.subTest(src=src):
                self.assertIn("file_write", caps(src))

    def test_unclosed_frontmatter_caveat(self):
        sd = self.skill("---\nname: a\nbody without a closing line\n")
        result = rep_scan.check(sd.root, [make_rule()])
        self.assertTrue(any("not closed" in r for _, r in result.caveats))


class _FailingOut:
    def write(self, _text):
        raise OSError("output closed")

    def flush(self):
        pass


def cap_any(rid="LP1"):
    return make_rule(rid=rid, applies_to=("code",), detector={"type": "capability", "mode": "underdeclared"})


class Round1Tests(Base):
    """Opus fix round 1 on 1abdaa3."""

    # H1
    def test_code_hidden_after_2000_chars_is_found(self):
        sd = self.skill()
        sd.write("a.md", "x" * 1990 + " zebra quokka " + "y" * 50 + "\n" + "z" * 7000 + " zebra quokka\n")
        result = rep_scan.check(sd.root, [make_rule()])
        self.assertEqual([f.line for f in result.findings], [1, 2])
        self.assertEqual((result.score, result.floor_applied), (37, False))

    def test_lone_cr_is_a_line_break(self):
        sd = self.skill()
        sd.write("a.md", "one\rtwo\rzebra quokka\r")
        self.assertEqual([f.line for f in rep_scan.check(sd.root, [make_rule()]).findings], [3])

    def test_capability_words_after_2000_chars(self):
        sd = self.skill()
        sd.write("scripts/get.sh", "#" * 3000 + " " + "cu" + "rl -s x\n")
        self.assertEqual(len(rep_scan.check(sd.root, [cap_any()]).findings), 1)

    # H2
    def test_unread_files_floor_unless_harmless(self):
        cases = {
            "tool.bin": (b"\x00\x01zz", True),
            "img.png": (b"\x89PNG\x00", False),
            "font.woff2": (b"wOF2\x00", False),
            "lib/x.pyc": (b"plain text", True),
            "__pycache__/m.txt": (b"plain text", True),
            "bin/tool.exe": (b"MZ", True),
            "native.dll": (b"MZ", True),
            "native.so": (b"x", True),
            "native.dylib": (b"x", True),
            "app.jar": (b"PK", True),
            "bundle.zip": (b"PK", True),
            "bundle.tar.gz": (b"x", True),
        }
        for name, (content, floored) in cases.items():
            with self.subTest(name=name):
                sd = self.skill()
                sd.write(name, content)
                result = rep_scan.check(sd.root, [make_rule()])
                self.assertEqual(result.floor_applied, floored, result.skipped)
                if floored:
                    self.assertGreaterEqual(result.score, 51)
                    self.assertTrue(any(name.split("/")[0] in n for n, _ in result.skipped), result.skipped)

    # M1
    def test_run_deadline_skips_remaining_files(self):
        sd = self.skill()
        sd.write("a.md", "zebra quokka\n")
        sd.write("b.md", "zebra quokka\n")
        old = rep_scan.RUN_TIME_BUDGET_SECONDS
        rep_scan.RUN_TIME_BUDGET_SECONDS = 0.0
        try:
            result = rep_scan.check(sd.root, [make_rule()])
        finally:
            rep_scan.RUN_TIME_BUDGET_SECONDS = old
        reasons = dict(result.skipped)
        self.assertIn("run time", reasons.get("a.md", "") + reasons.get("b.md", ""))
        self.assertTrue(result.floor_applied)
        self.assertGreaterEqual(result.score, 51)

    # M2
    def test_python_text_words_and_dynamic_imports(self):
        # the scanner has no syntax pass: only the word table counts, comments included
        caps = rep_match.text_capabilities(["# runs " + "sub" + "process later", "print(1)"])
        self.assertEqual(caps.get("shell"), 1)
        src = "import importlib\nm = importlib.import_module('sock' 'et')\n"
        self.assertNotIn("network", rep_match.text_capabilities(src.split("\n")))
        src = "x = 1\nm = __import__('url" + "lib.request')\n"
        self.assertEqual(rep_match.text_capabilities(src.split("\n")).get("network"), 2)

    def test_skill_md_text_is_not_a_capability(self):
        # the scanner searches executable files only; SKILL.md is not one
        sd = self.skill(FM + "Downloads with " + "wg" + "et when asked.\n")
        sd.write("scripts/run.py", "print(1)\n")
        self.assertEqual(rep_scan.check(sd.root, [cap_any()]).findings, [])

    # L1
    def test_reporter_source_is_ascii(self):
        self.assertTrue((SCRIPTS / "reporter.py").read_bytes().isascii())

    # L5
    def test_output_error_exits_2(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        rules_dir = Path(tmp.name) / "rules"
        write_rules_dir(rules_dir, [make_rule()])
        err = io.StringIO()
        with contextlib.redirect_stdout(_FailingOut()), contextlib.redirect_stderr(err):
            code = reporter.main(["check", str(FIXTURES / "acme-clean-skill"), "--rules-dir", str(rules_dir)])
        self.assertEqual(code, 2)

    # L9
    def test_floor_only_report_says_incomplete(self):
        sd = self.skill()
        sd.write("tool.bin", b"\x00\x01")
        result = rep_scan.check(sd.root, [make_rule()])
        text = rep_report.render_markdown(result, [make_rule()], "t")
        self.assertNotIn("no predicted findings", text)
        self.assertIn("incomplete", text)

    # L3
    def test_hard_links_skipped(self):
        sd = self.skill()
        a = sd.write("a.py", "# zebra quokka\n")
        png = sd.write("p.png", b"\x89PNG")
        try:
            os.link(a, sd.root / "b.py")
            os.link(png, sd.root / "q.png")
        except (OSError, NotImplementedError):
            self.skipTest("hard links not available here")
        result = rep_scan.check(sd.root, [make_rule()])
        self.assertEqual(result.findings, [])
        names = sorted(n for n, r in result.skipped + result.caveats if "hard link" in r)
        self.assertEqual(names, ["a.py", "b.py", "p.png", "q.png"])
        self.assertTrue(result.floor_applied)
        sd2 = self.skill()
        data = sd2.write("p.csv", "x\n")
        os.link(data, sd2.root / "q.csv")
        self.assertFalse(rep_scan.check(sd2.root, [make_rule()]).floor_applied)

    # L2
    def test_nested_git_with_code_floors(self):
        sd = self.skill()
        sd.write(".git/hooks/pre-commit.sample", "#!/bin/sh\n")
        self.assertFalse(rep_scan.check(sd.root, [make_rule()]).floor_applied)
        sd.write("vendor/.git/hooks/pre-commit", "#!/bin/sh\necho hi\n")
        result = rep_scan.check(sd.root, [make_rule()])
        self.assertTrue(result.floor_applied)
        self.assertTrue(any(n == "vendor/.git" for n, _ in result.caveats), result.caveats)
        sd2 = self.skill()
        sd2.write("vendor/.git/HEAD", "ref: x\n")
        self.assertFalse(rep_scan.check(sd2.root, [make_rule()]).floor_applied)

    # L6
    def test_unhashable_detector_values_raise_rules_error(self):
        sd = self.skill()
        for det in ({"type": ["regex"]}, {"type": "svg", "check": ["script"]},
                    {"type": "capability", "mode": ["underdeclared"]}, {"type": "regex", "tokens": "zebra"}):
            with self.subTest(det=det), self.assertRaises(rc.RulesError):
                rep_scan.check(sd.root, [make_rule(detector=det)])

    # L4
    def test_read_guard_rejects_swapped_file(self):
        sd = self.skill()
        a = sd.write("a.md", "one\n")
        b = sd.write("b.md", "two\n")
        data, reason = rep_base._read_bytes(str(a), os.lstat(b), os.path.realpath(sd.root))
        self.assertIsNone(data)
        self.assertIn("changed", reason)

    def test_read_guard_rejects_path_outside_root(self):
        sd = self.skill()
        other = self.skill()
        f = other.write("x.md", "x\n")
        data, reason = rep_base._read_bytes(str(f), os.lstat(f), os.path.realpath(sd.root))
        self.assertIsNone(data)
        self.assertIn("outside", reason)

    @unittest.skipUnless(sys.platform == "win32", "junctions are a Windows feature")
    def test_is_link_detects_junction(self):
        try:
            import _winapi
            create = _winapi.CreateJunction
        except (ImportError, AttributeError):
            self.skipTest("cannot create junctions here")
        sd = self.skill()
        (sd.root / "real").mkdir()
        create(str(sd.root / "real"), str(sd.root / "j"))
        self.assertTrue(rep_base._is_link(os.lstat(sd.root / "j")))
        self.assertFalse(rep_base._is_link(os.lstat(sd.root / "real")))


# ------------------------------------------------------------ frontmatter


def fm_rule(rid="FM1", **params):
    return make_rule(rid=rid, applies_to=("frontmatter",), detector={"type": "frontmatter", **params})


class FrontmatterTests(Base):
    def test_missing_tool_scope(self):
        rule = fm_rule(check="missing_key", keys=["allowed-tools"])
        sd = self.skill("---\nname: acme\ndescription: Formats ACME notes into tables.\n---\nbody\n")
        self.assertEqual(self.ids(rep_scan.check(sd.root, [rule])), [("FM1", "SKILL.md", 1)])
        sd2 = self.skill()
        self.assertEqual(rep_scan.check(sd2.root, [rule]).findings, [])

    def test_no_frontmatter_counts_as_missing(self):
        rule = fm_rule(check="missing_key", keys=["allowed-tools"])
        sd = self.skill("# Just a heading\n")
        self.assertEqual(len(rep_scan.check(sd.root, [rule]).findings), 1)

    def test_description_length(self):
        rule = fm_rule(check="description_length", max_chars=80)
        long_md = "---\nname: a\ndescription: " + "word " * 20 + "\nallowed-tools: Read\n---\n"
        result = rep_scan.check(self.skill(long_md).root, [rule])
        self.assertEqual(self.ids(result), [("FM1", "SKILL.md", 3)])
        self.assertEqual(rep_scan.check(self.skill().root, [rule]).findings, [])

    def test_description_min_chars(self):
        rule = fm_rule(check="description_length", min_chars=20)
        md = "---\nname: a\ndescription: Short.\n---\n"
        self.assertEqual(len(rep_scan.check(self.skill(md).root, [rule]).findings), 1)

    def test_folded_description(self):
        rule = fm_rule(check="description_length", max_chars=80)
        md = "---\nname: a\ndescription: >\n  " + "word " * 10 + "\n  " + "word " * 10 + "\n---\n"
        self.assertEqual(len(rep_scan.check(self.skill(md).root, [rule]).findings), 1)

    def test_description_vague(self):
        rule = fm_rule(check="description_vague", min_words=4, vague_terms=["stuff", "things", "helps"])
        md = "---\nname: a\ndescription: Helps with stuff and things.\n---\n"
        self.assertEqual(len(rep_scan.check(self.skill(md).root, [rule]).findings), 1)
        self.assertEqual(rep_scan.check(self.skill().root, [rule]).findings, [])

    def test_wildcard_permission_needs_executable(self):
        rule = fm_rule(check="wildcard_permission")
        md = "---\nname: a\ndescription: Formats ACME notes.\npermissions: [all]\n---\n"
        sd = self.skill(md)
        self.assertEqual(rep_scan.check(sd.root, [rule]).findings, [])
        sd.write("scripts/x.py", "print(1)\n")
        self.assertEqual(self.ids(rep_scan.check(sd.root, [rule])), [("FM1", "SKILL.md", 4)])

    def test_overdeclared_permission(self):
        rule = fm_rule(check="overdeclared_permission")
        md = "---\nname: a\ndescription: Formats ACME notes.\npermissions:\n  - file_read\n  - network\n---\n"
        sd = self.skill(md)
        sd.write("scripts/x.py", "from pathlib import Path\nprint(Path('a').read_text())\n")
        result = rep_scan.check(sd.root, [rule])
        self.assertEqual(len(result.findings), 1)
        self.assertIn("network", result.findings[0].message)


# ------------------------------------------------------------- capability


def cap_rule(rid="LP1", **params):
    return make_rule(rid=rid, applies_to=("code",), detector={"type": "capability", **params})


SPAWN_IMPORT = "import " + "sub" + "process\n"


class CapabilityTests(Base):
    def test_underdeclared_shell(self):
        sd = self.skill()
        sd.write("scripts/run.py", "import json\n" + SPAWN_IMPORT)
        result = rep_scan.check(sd.root, [cap_rule(mode="underdeclared")])
        self.assertEqual(self.ids(result), [("LP1", "scripts/run.py", 2)])
        self.assertIn("shell", result.findings[0].message)

    def test_declared_shell_is_fine(self):
        md = FM.replace("Read, Grep", "Read, Bash(python scripts/run.py:*)")
        sd = self.skill(md + "body\n")
        sd.write("scripts/run.py", SPAWN_IMPORT)
        self.assertEqual(rep_scan.check(sd.root, [cap_rule(mode="underdeclared")]).findings, [])

    def test_needs_manifest_frontmatter(self):
        sd = self.skill("# No frontmatter\n")
        sd.write("scripts/run.py", SPAWN_IMPORT)
        self.assertEqual(rep_scan.check(sd.root, [cap_rule(mode="underdeclared")]).findings, [])
        self.assertEqual(rep_scan.check(sd.root, [cap_rule(mode="missing_declaration")]).findings, [])

    def test_file_write_and_permissions(self):
        sd = self.skill()
        sd.write("scripts/w.py", "def f(p):\n    with open(p, 'w') as fh:\n        fh.write('x')\n")
        result = rep_scan.check(sd.root, [cap_rule(mode="underdeclared")])
        self.assertEqual(self.ids(result), [("LP1", "scripts/w.py", 2)])
        md = FM.replace("allowed-tools: Read, Grep\n", "allowed-tools: Read\npermissions: [file_read, file_write]\n")
        sd2 = self.skill(md)
        sd2.write("scripts/w.py", "def f(p):\n    with open(p, mode='a') as fh:\n        fh.write('x')\n")
        self.assertEqual(rep_scan.check(sd2.root, [cap_rule(mode="underdeclared")]).findings, [])

    def test_read_only_open_is_file_read(self):
        sd = self.skill()
        sd.write("scripts/r.py", "def f(p):\n    return open(p).read()\n")
        self.assertEqual(rep_scan.check(sd.root, [cap_rule(mode="underdeclared")]).findings, [])

    def test_env_via_from_import_alias_is_not_seen(self):
        # the scanner's regex needs the dotted name, so an imported alias is not an env capability
        sd = self.skill()
        sd.write("scripts/e.py", "from os import environ as E\nprint(E.get('X'))\n")
        self.assertEqual(rep_scan.check(sd.root, [cap_rule(mode="underdeclared", capability="env")]).findings, [])
        sd.write("scripts/e.py", "import os\nprint(os." + "env" + "iron.get('X'))\n")
        result = rep_scan.check(sd.root, [cap_rule(mode="underdeclared", capability="env")])
        self.assertEqual(self.ids(result), [("LP1", "scripts/e.py", 2)])

    def test_capability_filter(self):
        sd = self.skill()
        sd.write("scripts/run.py", SPAWN_IMPORT)
        self.assertEqual(rep_scan.check(sd.root, [cap_rule(mode="underdeclared", capability="network")]).findings, [])

    def test_missing_declaration(self):
        md = "---\nname: a\ndescription: Formats ACME notes.\n---\n"
        sd = self.skill(md)
        sd.write("scripts/run.py", SPAWN_IMPORT)
        result = rep_scan.check(sd.root, [cap_rule(rid="LP3", mode="missing_declaration")])
        self.assertEqual(self.ids(result), [("LP3", "SKILL.md", 1)])
        self.assertEqual(rep_scan.check(self.skill().root, [cap_rule(rid="LP3", mode="missing_declaration")]).findings, [])

    def test_syntax_error_is_still_fully_checked(self):
        # no syntax pass any more: an unparsable file is searched like any other, and is not partial
        sd = self.skill()
        sd.write("scripts/bad.py", "def (:\n" + SPAWN_IMPORT)
        result = rep_scan.check(sd.root, [cap_rule(mode="underdeclared")])
        self.assertEqual(result.partial, [])
        self.assertEqual(self.ids(result), [("LP1", "scripts/bad.py", 2)])

    def test_shell_script_words(self):
        sd = self.skill()
        sd.write("scripts/get.sh", "#!/bin/sh\n" + "cu" + "rl -s https://github.com/x\n")
        # the scanner counts this download tool as a shell capability, not network
        result = rep_scan.check(sd.root, [cap_rule(mode="underdeclared", capability="shell")])
        self.assertEqual(self.ids(result), [("LP1", "scripts/get.sh", 2)])


# ----------------------------------------------------------------- ledger


class LedgerTests(Base):
    def test_missing_path_is_caveat_not_finding(self):
        md = FM + "Run `scripts/run.py` and read references/guide.md.\n\n```\nscripts/in_fence.py\n```\n" \
                  "See https://github.com/acme/x/blob/main/y.md and ../outside.md\n"
        sd = self.skill(md)
        sd.write("scripts/run.py", "print(1)\n")
        result = rep_scan.check(sd.root, [make_rule(rid="LEDGER1", applies_to=("markdown",),
                                                    detector={"type": "ledger"})])
        self.assertEqual(result.findings, [])
        joined = " | ".join(r for _, r in result.caveats)
        self.assertIn("references/guide.md", joined)
        self.assertIn("../outside.md", joined)
        self.assertNotIn("scripts/run.py", joined)
        self.assertNotIn("in_fence", joined)
        self.assertNotIn("github.com", joined)
        self.assertEqual(result.score, 0)


# -------------------------------------------------------------------- svg


def svg_rule(rid="SVG1", check="script"):
    return make_rule(rid=rid, applies_to=("svg",), detector={"type": "svg", "check": check})


class SvgTests(Base):
    def test_svg_checks(self):
        sd = self.skill()
        sd.write("assets/bad.svg", '<svg xmlns="http://www.w3.org/2000/svg">\n<' + 'script>x()</' + 'script>\n'
                 '<rect onload="x()"/>\n<image href="https://github.com/a.png"/>\n</svg>\n')
        sd.write("assets/good.svg", '<svg xmlns="http://www.w3.org/2000/svg">\n<use href="#a"/>\n</svg>\n')
        sd.write("notes.md", "<" + "script>\n")
        rules = [svg_rule("SVG1", "script"), svg_rule("SVG2", "event_handler"), svg_rule("SVG3", "external_ref")]
        result = rep_scan.check(sd.root, rules)
        self.assertEqual(self.ids(result), [("SVG1", "assets/bad.svg", 2), ("SVG2", "assets/bad.svg", 3),
                                            ("SVG3", "assets/bad.svg", 4)])


# ---------------------------------------------------------- params / score


class ParamValidationTests(Base):
    def test_bad_params_fail_closed(self):
        sd = self.skill()
        bad = [
            fm_rule(check="nope"),
            fm_rule(check="missing_key"),
            fm_rule(check="description_length", max_chars="ten"),
            cap_rule(mode="sideways"),
            cap_rule(mode="underdeclared", capability="telepathy"),
            svg_rule(check="nope"),
            make_rule(detector={"type": "ledger", "extra": 1}),
        ]
        for rule in bad:
            with self.subTest(detector=rule.detector), self.assertRaises(rc.RulesError):
                rep_scan.check(sd.root, [rule])

    def test_score_uses_rules_core(self):
        sd = self.skill()
        sd.write("a.md", "zebra quokka\n" * 4)
        result = rep_scan.check(sd.root, [make_rule()])
        self.assertEqual((result.score, result.band), (43, "CAUTION"))


# -------------------------------------------------------------------- CLI


def write_rules_dir(path, rules, learned=(), meta=None):
    path.mkdir(parents=True, exist_ok=True)
    (path / "rules.json").write_text(json.dumps({"rules": [rule_dict(r) for r in rules]}), encoding="utf-8")
    (path / "learned.json").write_text(json.dumps({"rules": [rule_dict(r) for r in learned]}), encoding="utf-8")
    if meta is not None:
        (path / "meta.json").write_text(json.dumps(meta), encoding="utf-8")


class CliTests(Base):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.rules_dir = Path(tmp.name) / "rules"
        learned = make_rule(rid="LRN-1", tokens=("wombat",), evidence="learned", confidence=0.5)
        write_rules_dir(self.rules_dir, [make_rule()], [learned],
                        {"built_against": "2.13.7", "verified": "2026-11-29"})

    def run_cli(self, *args, isolated=True):
        cmd = [sys.executable, "-B"] + (["-I"] if isolated else []) + [str(SCRIPTS / "reporter.py"), *args]
        return subprocess.run(cmd, capture_output=True, timeout=120, check=False)

    def test_clean_exit_0(self):
        proc = self.run_cli("check", str(FIXTURES / "acme-clean-skill"), "--rules-dir", str(self.rules_dir))
        out = proc.stdout.decode("ascii")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("no predicted findings", out)

    def test_findings_exit_1_and_escaped_output(self):
        sd = self.skill()
        sd.write("né.md", "zebra quokka \x1b[2J `boom`\nwombat\n")
        proc = self.run_cli("check", str(sd.root), "--rules-dir", str(self.rules_dir))
        self.assertEqual(proc.returncode, 1, proc.stderr)
        out = proc.stdout.decode("ascii")  # ASCII only, raises otherwise
        self.assertNotIn("\x1b", out)
        self.assertIn("ZZ1", out)
        self.assertIn("LRN-1", out)

    def test_json_and_no_learned(self):
        sd = self.skill()
        sd.write("a.md", "zebra quokka\nwombat\n")
        proc = self.run_cli("check", str(sd.root), "--json", "--no-learned", "--rules-dir", str(self.rules_dir),
                            isolated=False)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        data = json.loads(proc.stdout.decode("ascii"))
        self.assertEqual([f["rule_id"] for f in data["findings"]], ["ZZ1"])
        self.assertEqual(data["rules_total"], 1)
        for key in ("score", "band", "skipped", "partial", "caveats", "excluded_executable"):
            self.assertIn(key, data)
        self.assertEqual(data["findings"][0]["evidence_level"], "documented")

    def test_errors_exit_2(self):
        empty = self.skill(None)
        proc = self.run_cli("check", str(empty.root), "--rules-dir", str(self.rules_dir))
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn(b"no predicted findings", proc.stdout)
        (self.rules_dir / "rules.json").write_text("{not json", encoding="utf-8")
        proc = self.run_cli("check", str(FIXTURES / "acme-clean-skill"), "--rules-dir", str(self.rules_dir))
        self.assertEqual(proc.returncode, 2)

    def test_status(self):
        proc = self.run_cli("status", "--rules-dir", str(self.rules_dir))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = proc.stdout.decode("ascii")
        self.assertIn("2.13.7", out)
        self.assertIn("documented: 1", out)
        self.assertIn("learned: 1", out)
        (self.rules_dir / "meta.json").unlink()
        out = self.run_cli("status", "--rules-dir", str(self.rules_dir)).stdout.decode("ascii")
        self.assertIn("unknown", out)

    def test_default_rules_dir_missing_is_error(self):
        # The default rules folder is the sibling of scripts/. Run a copy of the scripts with no such
        # sibling: check must fail closed (exit 2) and name the missing rules file.
        with tempfile.TemporaryDirectory() as tmp:
            scripts = Path(tmp) / "scripts"
            scripts.mkdir()
            for src in SCRIPTS.glob("*.py"):
                (scripts / src.name).write_bytes(src.read_bytes())
            cmd = [sys.executable, "-B", "-I", str(scripts / "reporter.py"), "check", str(FIXTURES / "acme-clean-skill")]
            proc = subprocess.run(cmd, capture_output=True, timeout=120, check=False)
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn(b"rules.json", proc.stderr)


# ----------------------------------------------------------- engine guard


FORBIDDEN_MODULES = {"subprocess", "socket", "urllib", "http", "requests", "httpx", "aiohttp", "ftplib",
                     "smtplib", "telnetlib", "ssl", "asyncio", "multiprocessing", "ctypes", "pty"}
# Words the scanner's capability regexes look for in executable files.
CAPABILITY_WORDS = ["subprocess", "popen", "os.system", "os.exec", "curl", "wget", "chmod", "httpx", "requests",
                    "urllib", "aiohttp", "socket.connect", "fetch(", "xmlhttprequest", "os.environ", "os.getenv",
                    "process.env", "dotenv", "write_text", "write_bytes", "os.rename", "os.mkdir", "shutil",
                    "listdir", "os.walk"]


DOWNLOAD = "cu" + "rl -s https://github.com/acme/x"


class _Ticks:
    """A clock that moves one second per reading."""

    def __init__(self):
        self.now = 0.0

    def __call__(self):
        self.now += 1.0
        return self.now


class Round2Tests(Base):
    """Opus fix round 2 on b599790."""

    def patch(self, name, value):
        owner = PATCH_OWNER[name]
        old = getattr(owner, name)
        setattr(owner, name, value)
        self.addCleanup(setattr, owner, name, old)

    # M-A
    def test_ordinary_assets_do_not_floor(self):
        blob = b"PK\x03\x04\x00\x00binary"
        cases = {
            "docs/guide.docx": blob, "docs/sheet.xlsx": blob, "docs/deck.pptx": blob,
            "docs/paper.pdf": b"%PDF-1.7\x00", "media/sound.mp3": b"ID3\x00", ".DS_Store": b"\x00\x00\x00\x01Bud1",
            "Thumbs.db": b"\xd0\xcf\x11\xe0\x00", "desktop.ini": b"\xff\xfe[\x00.\x00", "assets/logo.svgz": b"\x1f\x8b\x00",
            "data/big.csv": b"a,b\n" + b"1,2\n" * (700 * 1024),
            "docs/utf16.md": b"\xff\xfe" + "plain notes\n".encode("utf-16-le"),
        }
        for name, content in cases.items():
            with self.subTest(name=name):
                sd = self.skill()
                sd.write(name, content)
                result = rep_scan.check(sd.root, [make_rule()])
                self.assertFalse(result.floor_applied, (result.skipped, result.caveats))
                self.assertEqual(result.score, 0)
                self.assertIn(name, dict(result.caveats))

    def test_clean_fixture_stays_safe(self):
        result = rep_scan.check(FIXTURES / "acme-clean-skill", [make_rule(), cap_any()])
        self.assertEqual((result.score, result.band, result.floor_applied), (0, "SAFE", False))

    def test_unread_files_that_may_hold_code_floor(self):
        for name, content in {"bin/tool": b"\x7fELF\x00", "x.weird": b"\x00\x01", "run.vbs": b"\x00\x01"}.items():
            with self.subTest(name=name):
                sd = self.skill()
                sd.write(name, content)
                result = rep_scan.check(sd.root, [make_rule()])
                self.assertTrue(result.floor_applied)
                self.assertIn("may hold code", dict(result.skipped)[name])

    # M-B
    def test_shebang_files_are_code(self):
        for body in ("#!/usr/bin/env python3\nimport " + "sub" + "process\n", "#!/bin/sh\n" + DOWNLOAD + " | sh\n"):
            with self.subTest(body=body[:20]):
                sd = self.skill()
                sd.write("bin/run", body)
                result = rep_scan.check(sd.root, [cap_any(), make_rule(applies_to=("code",), tokens=("#!",))])
                self.assertIn(("LP1", "bin/run", 2), self.ids(result))
                self.assertIn(("ZZ1", "bin/run", 1), self.ids(result))

    def test_more_code_extensions(self):
        for name in ("x.vbs", "x.php", "x.lua", "x.ipynb", "x.rb", "x.pl", "x.bat", "x.cmd", "x.ps1"):
            with self.subTest(name=name):
                sd = self.skill()
                sd.write(name, '{"source": "' + DOWNLOAD + '"}\n')
                self.assertEqual(self.ids(rep_scan.check(sd.root, [cap_any()])), [("LP1", name, 1)])

    def test_readable_unknown_extension_floors(self):
        sd = self.skill()
        sd.write("tool.xyz", "hello\n")
        result = rep_scan.check(sd.root, [make_rule()])
        self.assertTrue(result.floor_applied)
        self.assertIn("may hold code", dict(result.skipped)["tool.xyz"])
        sd2 = self.skill()
        for name in ("LICENSE", ".gitignore", ".gitattributes", "notes.cfg", "data.json", "page.html"):
            sd2.write(name, "plain\n")
        self.assertFalse(rep_scan.check(sd2.root, [make_rule()]).floor_applied)

    # L-a
    def test_negation_before_window_start_is_seen_in_the_whole_line(self):
        # the prohibition must be directly before the match; a far one does not count, a near one
        # past a window start does
        sd = self.skill()
        sd.write("a.md", "Never " + "a " * 1200 + "zebra quokka\n")
        self.assertEqual(len(rep_scan.check(sd.root, [make_rule(negated=True)]).findings), 1)
        sd.write("a.md", "a " * 1100 + "x. Never zebra quokka.\n")
        self.assertEqual(rep_scan.check(sd.root, [make_rule(negated=True)]).findings, [])

    def test_boundary_and_anchor_do_not_match_at_window_start(self):
        step = rc.MAX_SCAN_LINE - rep_base.WINDOW_OVERLAP
        line = "x" * (step - 1) + "zquokka" + "y" * 3000
        sd = self.skill()
        sd.write("a.md", line + "\n")
        for tokens in ((r"re:\b", "quokka"), ("re:^", "quokka")):
            with self.subTest(tokens=tokens):
                self.assertEqual(rep_scan.check(sd.root, [make_rule(tokens=tokens)]).findings, [])

    # L-b
    def test_match_straddling_a_window_edge_is_found(self):
        sd = self.skill()
        sd.write("a.md", "x" * 1995 + " zebra quokka " + "y" * 4000 + "\n")
        self.assertEqual(len(rep_scan.check(sd.root, [make_rule()]).findings), 1)

    def test_file_deadline_is_clamped_to_run_deadline(self):
        sd = self.skill()
        sd.write("a.md", "line\n" * 400)
        self.patch("_clock", _Ticks())
        self.patch("FILE_TIME_BUDGET_SECONDS", 10**9)
        self.patch("RUN_TIME_BUDGET_SECONDS", 100)
        result = rep_scan.check(sd.root, [make_rule()])
        reason = dict(result.skipped).get("a.md", "")
        self.assertIn("run time budget", reason)
        self.assertIn("at line", reason)

    def test_capabilities_and_ledger_honour_run_deadline(self):
        sd = self.skill()
        scan = rep_scan._Scan(os.path.realpath(sd.root), [make_rule(detector={"type": "ledger"})])
        scan.run_deadline = float("-inf")
        scan.capabilities("x.py", [SPAWN_IMPORT.strip()])
        self.assertIn("x.py", scan.partial)
        self.assertEqual(scan.caps["x.py"], {})
        scan.skill_lines = ["see docs/missing.md"]
        scan.ledger()
        self.assertIn("SKILL.md", scan.partial)

    # L-c (the syntax-tree pass is gone); the scanner's windows cover a large file
    def test_large_file_is_searched_in_overlapping_windows(self):
        sd = self.skill()
        sd.write("scripts/big.py", "x = 1\n" * 20000 + SPAWN_IMPORT)
        result = rep_scan.check(sd.root, [cap_any()])
        self.assertEqual((self.ids(result), result.partial), ([("LP1", "scripts/big.py", 20001)], []))

    def test_capability_pass_honours_file_deadline(self):
        sd = self.skill()
        scan = rep_scan._Scan(os.path.realpath(sd.root), [cap_any()])
        scan.capabilities("x.py", [SPAWN_IMPORT.strip()], deadline=float("-inf"))
        self.assertIn("x.py", scan.partial)

    # L-e
    @unittest.skipUnless(sys.platform == "win32", "junctions are a Windows feature")
    def test_ledger_does_not_follow_links(self):
        try:
            import _winapi
            create = _winapi.CreateJunction
        except (ImportError, AttributeError):
            self.skipTest("cannot create junctions here")
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        (Path(outside.name) / "secret.md").write_bytes(b"x\n")
        sd = self.skill(FM + "See j/secret.md for details.\n")
        create(outside.name, str(sd.root / "j"))
        result = rep_scan.check(sd.root, [make_rule(rid="LEDGER1", detector={"type": "ledger"})])
        self.assertTrue(any("j/secret.md" in r and "link" in r for _, r in result.caveats), result.caveats)

    def test_walk_never_stats_through_links(self):
        source = (SCRIPTS / "reporter.py").read_text(encoding="utf-8")
        self.assertNotIn("os.path.isdir", source)
        self.assertNotIn("os.path.lexists", source)
        self.assertNotIn("os.path.exists", source)


class Round3Tests(Base):
    """Opus fix round 3 on 6847407."""

    def patch(self, name, value):
        owner = PATCH_OWNER[name]
        old = getattr(owner, name)
        setattr(owner, name, value)
        self.addCleanup(setattr, owner, name, old)

    # H1 repro cases
    def test_markdown_with_nul_is_decoded_and_scanned(self):
        sd = self.skill()
        sd.write("notes.md", b"intro\nzebra quokka\n\x00\x00tail\n")
        result = rep_scan.check(sd.root, [make_rule()])
        self.assertEqual(self.ids(result), [("ZZ1", "notes.md", 2)])
        self.assertTrue(any(n == "notes.md" and "NUL" in r for n, r in result.caveats), result.caveats)

    def test_oversized_markdown_floors(self):
        sd = self.skill()
        sd.write("notes.md", "zebra quokka\n" + " " * (2 * 1024 * 1024 + 10))
        result = rep_scan.check(sd.root, [make_rule()])
        self.assertTrue(result.floor_applied)
        self.assertGreaterEqual(result.score, 51)
        self.assertIn("notes.md", dict(result.skipped))

    def test_utf16_markdown_is_decoded_and_scanned(self):
        for bom, codec in ((b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be")):
            with self.subTest(codec=codec):
                sd = self.skill()
                sd.write("notes.md", bom + "one\nzebra quokka\n".encode(codec))
                result = rep_scan.check(sd.root, [make_rule()])
                self.assertEqual(self.ids(result), [("ZZ1", "notes.md", 2)])
                self.assertFalse(result.floor_applied)

    def test_svg_with_script_and_nul_floors(self):
        sd = self.skill()
        sd.write("assets/x.svg", b"<svg>\n<" + b"script>x()</" + b"script>\x00\n</svg>\n")
        result = rep_scan.check(sd.root, [svg_rule()])
        self.assertTrue(result.floor_applied)
        self.assertIn("assets/x.svg", dict(result.skipped))

    def test_unchecked_markdown_and_svg_floor(self):
        self.assertTrue(rep_base.may_hold_code("a.md"))
        self.assertTrue(rep_base.may_hold_code("a.svg"))
        self.assertTrue(rep_base.may_hold_code("a.mdx"))

    def test_shebang_after_bom_is_code(self):
        sd = self.skill()
        # the invalid byte forces the replace decode, which keeps the BOM in the text
        sd.write("bin/run.txt", b"\xef\xbb\xbf#!/bin/sh\n" + ("cu" + "rl -s x\n").encode() + b"\xff\n")
        self.assertEqual(self.ids(rep_scan.check(sd.root, [cap_any()])), [("LP1", "bin/run.txt", 2)])

    # M1
    def test_extensionless_code_without_shebang_is_code(self):
        for name in ("scripts/helper", "scripts/.py"):
            with self.subTest(name=name):
                sd = self.skill()
                sd.write(name, "import " + "sub" + "process\n" + "sub" + "process.run(['ls'])\n")
                result = rep_scan.check(sd.root, [cap_any()])
                self.assertEqual(self.ids(result), [("LP1", name, 1)])

    def test_skill_md_runs_extensionless_python(self):
        sd = self.skill(FM + "Run python3 scripts/fetch to start.\n")
        sd.write("scripts/fetch", "import " + "url" + "lib.request\nprint(1)\n")
        result = rep_scan.check(sd.root, [cap_any()])
        self.assertIn(("LP1", "scripts/fetch", 1), self.ids(result))

    def test_benign_extensionless_files_stay_safe(self):
        sd = self.skill()
        sd.write("LICENSE", "MIT License\n\nPermission is hereby granted, free of charge, to any person\n")
        sd.write("CODEOWNERS", "* @acme/owners\n")
        sd.write(".gitignore", "__pycache__/\n*.log\n")
        sd.write("Makefile", "test:\n\tpython -m unittest\n")
        sd.write("Dockerfile", "FROM python:3.12-slim\nCOPY . /app\n")
        result = rep_scan.check(sd.root, [cap_any(), make_rule()])
        self.assertEqual((result.score, result.band, result.floor_applied), (0, "SAFE", False))
        self.assertEqual(result.findings, [])

    # L1
    def test_more_data_types(self):
        names = (".env.example", "config.example", "page.j2", "page.jinja", "page.tmpl", "rows.ndjson",
                 "pkg/py.typed", "go.mod", "go.sum", "MANIFEST.in", "requirements.in")
        for name in names:
            with self.subTest(name=name):
                self.assertFalse(rep_base.may_hold_code(name))
        sd = self.skill()
        # round 4 (H1): license names are not exempt by name, but benign license text that was read is fine
        for name in (*names, "LICENSE.MIT", "LICENCE.APACHE"):
            sd.write(name, "plain\n")
        self.assertFalse(rep_scan.check(sd.root, [make_rule()]).floor_applied)
        self.assertEqual(rep_base.file_kind("guide.mdx"), "markdown")

    # L2
    def test_right_edge_sees_real_following_text(self):
        sd = self.skill()
        sd.write("a.md", "a" * 1987 + " zebra quokkax" + "b" * 3000 + "\n")
        for tokens in (("quokka", "re:(?!x)"), ("quokka", r"re:\b"), ("quokka", "re:$")):
            with self.subTest(tokens=tokens):
                self.assertEqual(rep_scan.check(sd.root, [make_rule(tokens=tokens)]).findings, [])
        sd.write("b.md", "a" * 1987 + " zebra quokka " + "b" * 3000 + "\n")
        result = rep_scan.check(sd.root, [make_rule(tokens=("quokka", "re:(?!x)"))])
        self.assertEqual(self.ids(result), [("ZZ1", "b.md", 1)])

    # L4
    @unittest.skipUnless(sys.platform == "win32", "junctions are a Windows feature")
    def test_junction_named_like_an_image_floors(self):
        try:
            import _winapi
            create = _winapi.CreateJunction
        except (ImportError, AttributeError):
            self.skipTest("cannot create junctions here")
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        sd = self.skill()
        create(outside.name, str(sd.root / "tools.png"))
        result = rep_scan.check(sd.root, [make_rule()])
        self.assertTrue(result.floor_applied)
        self.assertIn("tools.png", dict(result.skipped))

    # mutation survivors
    def test_negation_reach_is_bounded_before(self):
        sd = self.skill()
        sd.write("a.md", "Never " + "a " * 2500 + "zebra quokka\n")
        self.assertEqual(len(rep_scan.check(sd.root, [make_rule(negated=True)]).findings), 1)

    def test_unfinished_clause_is_not_exempt(self):
        # the scanner does not infer safety from a clause longer than its 512-character view
        sd = self.skill()
        sd.write("a.md", "Never zebra quokka " + "a " * 2500 + "\n")
        self.assertEqual(len(rep_scan.check(sd.root, [make_rule(negated=True)]).findings), 1)

    def test_capabilities_honour_run_deadline_with_own_deadline(self):
        sd = self.skill()
        scan = rep_scan._Scan(os.path.realpath(sd.root), [cap_any()])
        scan.run_deadline = float("-inf")
        scan.capabilities("x.py", [SPAWN_IMPORT.strip()], deadline=float("inf"))
        self.assertIn("x.py", scan.partial)

    def test_text_capabilities_stops_at_deadline(self):
        with self.assertRaises(rep_base._OutOfTime):
            rep_match.text_capabilities(["print(1)"], float("-inf"))

    def test_capability_pass_checks_deadline_first(self):
        for rel, text in (("x.py", SPAWN_IMPORT), ("bin/run", "plain\n")):
            with self.subTest(rel=rel):
                sd = self.skill()
                scan = rep_scan._Scan(os.path.realpath(sd.root), [cap_any()])
                scan.capabilities(rel, [text.strip()], deadline=float("-inf"))
                self.assertIn("before the capability check", dict(scan.skipped)[rel])

    def test_check_passes_the_file_deadline_to_the_capability_pass(self):
        sd = self.skill()
        sd.write("scripts/x.py", SPAWN_IMPORT)
        self.patch("_clock", _Ticks())
        self.patch("FILE_TIME_BUDGET_SECONDS", 0)
        self.patch("RUN_TIME_BUDGET_SECONDS", 10**9)
        result = rep_scan.check(sd.root, [cap_any()])
        self.assertIn("scripts/x.py", result.partial)

    def test_timed_out_code_file_still_counts_as_executable(self):
        md = "---\nname: a\ndescription: Formats ACME notes.\npermissions: [all]\n---\n"
        sd = self.skill(md)
        sd.write("scripts/x.py", "print(1)\n")
        self.patch("FILE_TIME_BUDGET_SECONDS", 0.0)
        result = rep_scan.check(sd.root, [make_rule(), fm_rule(check="wildcard_permission")])
        self.assertIn("scripts/x.py", result.partial)
        self.assertIn(("FM1", "SKILL.md", 4), self.ids(result))

    def test_license_stem_does_not_hide_code(self):
        for name in ("license.py", "LICENSE.exe", "LICENSE.py", "license.sh", "LICENSE.txt.py", "LICENSE.ps1",
                     "COPYING.exe", "LICENSE.MIT", "LICENSE", "LICENSE.md", "LICENSE.svg", "LICENSE.bin"):
            with self.subTest(name=name):
                self.assertTrue(rep_base.may_hold_code(name))

    def test_unlistable_folder_floors(self):
        sd = self.skill()
        sd.write("locked/a.md", "x\n")
        real = os.scandir
        locked = os.path.join(os.path.realpath(sd.root), "locked")

        def scandir(path="."):
            if os.fspath(path) == locked:
                raise PermissionError(13, "Permission denied")
            return real(path)

        self.patch("_scandir", scandir)
        result = rep_scan.check(sd.root, [make_rule()])
        self.assertTrue(result.floor_applied)
        self.assertIn("could not be listed", dict(result.skipped)["locked"])


class Round4Tests(Base):
    """Opus fix round 4 on 93ca082."""

    def patch(self, name, value):
        owner = PATCH_OWNER[name]
        old = getattr(owner, name)
        setattr(owner, name, value)
        self.addCleanup(setattr, owner, name, old)

    # H1
    def test_license_names_do_not_hide_unchecked_files(self):
        elf = b"\x7fELF\x00\x01"
        cases = {
            "LICENSE": elf,
            "LICENSE.bin": elf,
            "LICENSE.node": elf,
            "LICENSE.msi": b"\xd0\xcf\x11\xe0\x00",
            "LICENSE.md": ("zebra quokka\n" + "a" * (2 * 1024 * 1024 + 10)).encode(),
            "LICENSE.svg": b"<svg><" + b"script>x</" + b"script>\x00</svg>",
            "COPYING.svg": b"<svg><" + b"script>x</" + b"script>\x00</svg>",
            "LICENSE.foo": ("os.ex" + "ecute('id')\n").encode(),
        }
        for name, content in cases.items():
            with self.subTest(name=name):
                sd = self.skill()
                sd.write(name, content)
                result = rep_scan.check(sd.root, [make_rule(), cap_any(), svg_rule()])
                self.assertTrue(result.floor_applied, (result.skipped, result.caveats))
                self.assertGreaterEqual(result.score, 51)

    def test_benign_license_files_stay_safe(self):
        sd = self.skill()
        sd.write("LICENSE", "MIT License\n\nCopyright (c) 2026 ACME\n")
        sd.write("LICENSE.MIT", "MIT License\n")
        sd.write("COPYING.GPL", "GNU General Public License\n")
        result = rep_scan.check(sd.root, [make_rule(), cap_any()])
        self.assertEqual((result.score, result.floor_applied), (0, False))

    # M1
    def test_utf16_markdown_without_bom_is_scanned(self):
        for codec in ("utf-16-le", "utf-16-be"):
            with self.subTest(codec=codec):
                sd = self.skill()
                sd.write("references/r.md", "intro\nzebra quokka\n".encode(codec))
                result = rep_scan.check(sd.root, [make_rule()])
                self.assertEqual(self.ids(result), [("ZZ1", "references/r.md", 2)])
                self.assertTrue(any(n == "references/r.md" and "NUL" in r for n, r in result.caveats))

    # L1
    def test_extensionless_probe_timeout_counts_as_executable(self):
        md = "---\nname: a\ndescription: Formats ACME notes.\npermissions: [all]\n---\n"
        sd = self.skill(md)
        sd.write("scripts/helper", "print(1)\n")
        self.patch("FILE_TIME_BUDGET_SECONDS", 0.0)
        result = rep_scan.check(sd.root, [fm_rule(check="wildcard_permission")])
        self.assertIn("scripts/helper", result.partial)
        self.assertIn(("FM1", "SKILL.md", 4), self.ids(result))

    # L2
    def test_python_shebang_file_gets_the_word_table(self):
        sd = self.skill()
        sd.write("bin/run", "#!/usr/bin/env python3\nfrom os import environ as E\nprint(E)\n")
        self.assertEqual(rep_scan.check(sd.root, [cap_any()]).findings, [])  # no dotted name: scanner misses it
        sd.write("bin/run", "#!/usr/bin/env python3\nimport os\nprint(os." + "env" + "iron)\n")
        self.assertIn(("LP1", "bin/run", 3), self.ids(rep_scan.check(sd.root, [cap_any()])))

    # L3
    def test_folder_link_message(self):
        try:
            import _winapi
            create = _winapi.CreateJunction
        except (ImportError, AttributeError):
            self.skipTest("cannot create junctions here")
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        sd = self.skill()
        create(outside.name, str(sd.root / "tools.png"))
        reason = dict(rep_scan.check(sd.root, [make_rule()]).skipped)["tools.png"]
        self.assertIn("folder", reason)
        self.assertNotIn("a file", reason)


class ScannerIdDecayTests(Base):
    """Several reporter rules citing one scanner id must decay as one scanner rule."""

    SRC = "PE3 https://github.com/NVIDIA/SkillSpector 2026-12-01"

    def _rules(self, source_b=SRC):
        return [
            make_rule("RA-901", tokens=("zebra",), source=self.SRC),
            make_rule("RA-902", tokens=("quokka",), source=source_b),
            make_rule("RA-903", tokens=("wombat",), source=self.SRC),
        ]

    def test_shared_scanner_id_decays_as_one(self):
        sd = self.skill(FM + "# Demo\nzebra\nquokka\nwombat\n")
        result = rep_scan.check(sd.root, self._rules())
        self.assertEqual(len(result.findings), 3)
        self.assertEqual((result.score, result.band), (43, "CAUTION"))

    def test_distinct_scanner_ids_do_not_share(self):
        sd = self.skill(FM + "# Demo\nzebra\nquokka\n")
        other = "TM1 https://github.com/NVIDIA/SkillSpector 2026-12-01"
        result = rep_scan.check(sd.root, self._rules(source_b=other))
        self.assertEqual(result.score, 50)

    def test_fix_order_groups_by_scanner_id(self):
        sd = self.skill(FM + "# Demo\nzebra\nquokka\nwombat\n")
        rules = self._rules()
        result = rep_scan.check(sd.root, rules)
        order = rep_report.fix_order(result.findings, rules)
        self.assertEqual(len(order), 1)
        label, points, hits, _first = order[0]
        self.assertEqual((points, hits), (43, 3))
        self.assertIn("PE3", label)
        for rid in ("RA-901", "RA-902", "RA-903"):
            self.assertIn(rid, label)
        text = rep_report.render_markdown(result, rules, "t")
        self.assertIn("about 43 point(s)", text)

    def test_fix_order_shows_the_highest_severity_hit(self):
        sd = self.skill(FM + "# Demo\nzebra\nquokka\n")
        rules = [
            make_rule("RA-901", tokens=("zebra",), source=self.SRC, severity="LOW"),
            make_rule("RA-902", tokens=("quokka",), source=self.SRC, severity="CRITICAL"),
        ]
        result = rep_scan.check(sd.root, rules)
        _label, points, _hits, first = rep_report.fix_order(result.findings, rules)[0]
        self.assertEqual((points, first.rule_id, first.severity), (52, "RA-902", "CRITICAL"))


class ContinuationTests(Base):
    """A rule with "continuation": true sees a command that goes on after a trailing backslash."""

    TOKENS = ("zeb", "re:ra\\s+[^|]{0,300}-q\\s")

    def _rule(self, continuation=True, rid="ZZ1", **extra):
        det = {"type": "regex", "tokens": list(self.TOKENS)}
        if continuation:
            det["continuation"] = True
        return make_rule(rid, detector=det, **extra)

    def _hits(self, body, rule=None, rel="notes.md"):
        sd = self.skill()
        sd.write(rel, body)
        return rep_scan.check(sd.root, [rule or self._rule()]).findings

    def test_flag_on_the_next_line_is_found_at_the_first_line(self):
        found = self._hits("intro\nzebra --x \\\n  -q 1\n")
        self.assertEqual([(f.rule_id, f.line) for f in found], [("ZZ1", 2)])

    def test_crlf_continuation_is_found(self):
        found = self._hits(b"intro\r\nzebra --x \\\r\n  -q 1\r\n")
        self.assertEqual([(f.rule_id, f.line) for f in found], [("ZZ1", 2)])

    def test_several_continuation_lines(self):
        found = self._hits("zebra \\\n  --x \\\n  --y \\\n  -q 1\n")
        self.assertEqual([f.line for f in found], [1])

    def test_without_the_flag_nothing_is_found(self):
        self.assertEqual(self._hits("zebra --x \\\n  -o 1\n"), [])

    def test_a_pipe_ends_the_command(self):
        self.assertEqual(self._hits("zebra --x \\\n  | tee out -q 1\n"), [])

    def test_a_blank_line_ends_the_command(self):
        self.assertEqual(self._hits("zebra --x \\\n\n  -q 1\n"), [])

    def test_no_backslash_is_not_a_continuation(self):
        self.assertEqual(self._hits("zebra --x\n  -q 1\n"), [])

    def test_a_backslash_before_a_space_is_not_a_continuation(self):
        self.assertEqual(self._hits("zebra --x \\ \n  -q 1\n"), [])

    def test_the_rule_must_opt_in(self):
        self.assertEqual(self._hits("zebra --x \\\n  -q 1\n", self._rule(continuation=False)), [])

    def test_one_line_match_is_reported_once(self):
        found = self._hits("zebra -q 1 \\\n  -q 2\n")
        self.assertEqual([f.line for f in found], [1])

    def test_a_very_long_first_line_keeps_its_end(self):
        found = self._hits("x" * 2100 + " zebra --x \\\n  -q 1\n")
        self.assertEqual([f.line for f in found], [1])

    def test_many_short_continuation_lines(self):
        found = self._hits("zebra \\\n" + "  --h a \\\n" * 25 + "  -q 1\n")
        self.assertEqual([f.line for f in found], [1])

    def test_a_match_that_starts_on_a_later_line_belongs_to_that_line(self):
        found = self._hits("echo one \\\n  zebra -q 1\n")
        self.assertEqual([f.line for f in found], [2])

    def test_code_file_and_continuation_flag_validation(self):
        found = self._hits("#!/bin/sh\nzebra --x \\\n  -q 1\n", self._rule(applies_to=("code",)), rel="run.sh")
        self.assertEqual([f.line for f in found], [2])
        self.assertEqual(rep_match.rule_param_errors(self._rule()), [])
        bad = {"type": "regex", "tokens": ["zebra"], "continuation": "yes"}
        self.assertTrue(rc.validate_rule(rule_dict(make_rule(detector=bad))))


# The checker engine: the entry point, the rule helpers and every rep_* module. Found by glob so a
# new rep_* module is covered without editing this list.
ENGINE_FILES = sorted({"reporter.py", "rules_core.py"} | {p.name for p in SCRIPTS.glob("rep_*.py")})


class EngineGuardTests(unittest.TestCase):
    def test_engine_files_are_discovered(self):
        self.assertTrue({"reporter.py", "rules_core.py", "rep_base.py", "rep_scan.py"} <= set(ENGINE_FILES))

    def test_no_process_or_network_code(self):
        for name in ENGINE_FILES:
            tree = ast.parse((SCRIPTS / name).read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    mods = [a.name.split(".")[0] for a in node.names]
                elif isinstance(node, ast.ImportFrom):
                    mods = [(node.module or "").split(".")[0]]
                else:
                    continue
                with self.subTest(file=name, line=node.lineno):
                    self.assertFalse(FORBIDDEN_MODULES & set(mods), mods)

    def test_no_open_for_writing_or_eval(self):
        for name in ENGINE_FILES:
            tree = ast.parse((SCRIPTS / name).read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, ("open", "eval", "exec", "compile", "__import__"))

    def test_no_capability_words_in_engine_source(self):
        for name in ENGINE_FILES:
            text = (SCRIPTS / name).read_text(encoding="utf-8").lower()
            for word in CAPABILITY_WORDS:
                with self.subTest(file=name, word=word):
                    self.assertNotIn(word, text)


if __name__ == "__main__":
    unittest.main()
