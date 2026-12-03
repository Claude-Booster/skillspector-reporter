"""Tests for README.md, LICENSE and the README graphics in assets/.

The README is a submission file, so tests/test_docs.py already scans it with
the checker (no predicted findings), checks it is ASCII and allows only the
official hosts in it. This module checks what a reader relies on: every
relative link and image resolves, every command shown parses against the
real argument parser (nothing is run), the status output shown is the real
output, and the SVGs are well-formed, accessible and self-contained.
"""

import argparse
import re
import shlex
import subprocess
import sys
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

import learn_rules
import reporter

README = ROOT / "README.md"
LICENSE = ROOT / "LICENSE"
ASSETS = ROOT / "assets"
SVG_NAMES = ("banner.svg", "flow.svg", "sample-report.svg")
SVG_NS = "http://www.w3.org/2000/svg"
MAX_SVG_BYTES = 24 * 1024

# Markdown links and images, and HTML src/href attributes.
MD_LINK = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
HTML_ATTR = re.compile(r"\b(?:src|href|srcset)\s*=\s*\"([^\"]+)\"")
FENCE = re.compile(r"^```[^\n]*\n(.*?)^```", re.MULTILINE | re.DOTALL)
COMMAND = re.compile(r"^\s*(?:\$\s+)?python\s+(?:-I\s+)?scripts/(reporter|learn_rules)\.py\b(.*)$")
# Relative badge links resolve on GitHub from the default branch view to the
# repository root, so ../../actions/workflows/<file> names a workflow file.
BADGE = re.compile(r"\.\./\.\./actions/workflows/([\w.-]+\.yml)(?:/badge\.svg)?(?:\?[\w=&-]*)?$")
LOCAL_PATH = re.compile(r"(?:[A-Za-z]:\\|/Users/|/home/|\\Users\\|%USERPROFILE%|\$env:)")


class _Parsed(Exception):
    """Raised by the patched parse_args so main() stops before doing anything."""

    def __init__(self, namespace):
        super().__init__("parsed")
        self.namespace = namespace


def parse_only(main, argv):
    """Parse argv with the script's own parser, then stop: nothing is executed."""
    original = argparse.ArgumentParser.parse_args

    def capture(self, args=None, namespace=None):
        raise _Parsed(original(self, args, namespace))

    with mock.patch.object(argparse.ArgumentParser, "parse_args", capture):
        try:
            main(argv)
        except _Parsed as done:
            return done.namespace
    raise AssertionError("main() returned without parsing its arguments")


def readme_text():
    return README.read_text(encoding="utf-8")


def readme_targets(text):
    targets = MD_LINK.findall(text) + HTML_ATTR.findall(text)
    return [t for t in targets if not t.startswith(("http://", "https://", "#", "mailto:"))]


def shown_commands(text):
    found = []
    for block in FENCE.findall(text):
        for line in block.splitlines():
            m = COMMAND.match(line)
            if m:
                found.append((m.group(1), shlex.split(m.group(2))))
    return found


def fenced_block_after(text, marker):
    _head, sep, tail = text.partition(marker)
    if not sep:
        raise AssertionError(f"README has no {marker!r}")
    m = FENCE.search(tail)
    if m is None:
        raise AssertionError(f"no fenced block after {marker!r}")
    return m.group(1)


class ReadmeContentTest(unittest.TestCase):
    def setUp(self):
        self.text = readme_text()

    def test_title_and_value_statement(self):
        self.assertTrue(self.text.startswith("# skillspector-reporter\n") or "\n# skillspector-reporter\n" in self.text)
        self.assertIn("without SkillSpector installed", self.text)

    def test_not_affiliated_statement(self):
        low = self.text.lower()
        self.assertIn("not affiliated with", low)
        self.assertIn("endorsed by", low)
        self.assertIn("nvidia", low)

    def test_license_section_points_to_file(self):
        part = self.text.split("\n## License\n", 1)
        self.assertEqual(len(part), 2, "README has no License section")
        section = part[1].split("\n## ", 1)[0]
        self.assertIn("MIT", section)
        self.assertIn("](LICENSE)", section)
        self.assertIn("ACME", section)

    def test_names_every_command(self):
        for cmd in ("reporter.py status", "reporter.py check", "reporter.py compare", "reporter.py guide",
                    "learn_rules.py add"):
            self.assertIn(cmd, self.text, cmd)

    def test_points_to_rubric_and_authoring_docs(self):
        for rel in ("references/semantic-rubric.md", "references/official-sources.md", "docs/rules-authoring.md",
                    "references/authoring-guide.md"):
            self.assertIn(f"]({rel})", self.text, rel)

    def test_shows_all_three_graphics(self):
        for name in SVG_NAMES:
            self.assertIn(f"assets/{name}", self.text, name)

    def test_no_local_paths(self):
        self.assertIsNone(LOCAL_PATH.search(self.text))

    def test_rule_count_matches_rules_file(self):
        total = len(reporter.rc.load_rules(ROOT / "rules", include_learned=False, trust_shipped=True))
        counts = {int(n) for n in re.findall(r"\b(\d+) shipped rules\b", self.text)}
        self.assertTrue(counts, "README states no shipped rule count")
        self.assertEqual(counts, {total})

    def test_accuracy_points_to_calibration_or_todo(self):
        if (ROOT / "docs" / "calibration.md").is_file():
            self.assertIn("](docs/calibration.md)", self.text)
        else:
            self.assertIn("TODO(Task 10)", self.text)


class ReadmeLinksTest(unittest.TestCase):
    def test_every_relative_link_and_image_resolves(self):
        targets = readme_targets(readme_text())
        self.assertTrue(targets)
        for target in targets:
            badge = BADGE.match(target)
            if badge:
                self.assertTrue((ROOT / ".github" / "workflows" / badge.group(1)).is_file(), target)
                continue
            path = target.split("#", 1)[0]
            self.assertFalse(path.startswith(("/", "..")), target)
            self.assertTrue((ROOT / path).exists(), target)

    def test_badges_name_the_ci_workflows(self):
        names = {m.group(1) for t in readme_targets(readme_text()) if (m := BADGE.match(t))}
        self.assertEqual(names, {"lint.yml", "security.yml", "tests.yml"})


class ReadmeCommandsTest(unittest.TestCase):
    def test_every_shown_command_parses(self):
        commands = shown_commands(readme_text())
        self.assertGreaterEqual(len(commands), 6)
        mains = {"reporter": reporter.main, "learn_rules": learn_rules.main}
        for script, argv in commands:
            with self.subTest(script=script, argv=argv):
                self.assertIsInstance(parse_only(mains[script], argv), argparse.Namespace)

    def test_parse_only_rejects_a_bad_flag(self):
        with self.assertRaises(SystemExit), mock.patch("sys.stderr"):
            parse_only(reporter.main, ["check", "x", "--no-such-flag"])

    def test_status_output_shown_is_real(self):
        shown = fenced_block_after(readme_text(), "python scripts/reporter.py status\n```")
        proc = subprocess.run([sys.executable, "-I", str(SCRIPTS / "reporter.py"), "status"],
                              capture_output=True, timeout=300, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        self.assertEqual(shown.strip(), proc.stdout.decode("utf-8").replace("\r\n", "\n").strip())

    def test_check_output_shown_is_real(self):
        shown = fenced_block_after(readme_text(), "<!-- sample-check-output -->")
        proc = subprocess.run([sys.executable, "-I", str(SCRIPTS / "reporter.py"), "check",
                               str(ROOT / "tests" / "fixtures" / "compare" / "acme-mixed-skill"),
                               "--latest", "2.13.7"], capture_output=True, timeout=300, check=False)
        self.assertEqual(proc.returncode, 1, proc.stderr.decode("utf-8", "replace"))
        real = proc.stdout.decode("utf-8").replace("\r\n", "\n").splitlines()
        lines = [ln for ln in shown.splitlines() if ln.strip() and ln.strip() != "..."]
        self.assertGreaterEqual(len(lines), 5)
        for line in lines:
            if line.startswith("Target: "):
                continue
            self.assertIn(line, real, line)


    def test_compare_output_shown_is_real(self):
        shown = fenced_block_after(readme_text(), "<!-- sample-compare-output -->")
        fixtures = ROOT / "tests" / "fixtures" / "compare"
        proc = subprocess.run([sys.executable, "-I", str(SCRIPTS / "reporter.py"), "compare",
                               str(fixtures / "acme-mixed-skill"), str(fixtures / "acme-mixed-skill.report.json")],
                              capture_output=True, timeout=300, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        real = proc.stdout.decode("utf-8").replace("\r\n", "\n").splitlines()
        lines = [ln for ln in shown.splitlines() if ln.strip()]
        self.assertEqual(len(lines), 3)
        for line in lines:
            self.assertIn(line, real, line)


class LicenseTest(unittest.TestCase):
    def test_mit_with_placeholder_holder(self):
        text = LICENSE.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("MIT License\n"))
        self.assertIn("\nCopyright (c) 2026 ACME\n", text)
        self.assertIn("Permission is hereby granted, free of charge", text)
        self.assertTrue(text.isascii())


class SvgTest(unittest.TestCase):
    def load(self, name):
        path = ASSETS / name
        raw = path.read_bytes()
        return path, raw, ET.fromstring(raw)

    def test_well_formed_accessible(self):
        for name in SVG_NAMES:
            with self.subTest(name=name):
                _path, raw, root = self.load(name)
                self.assertEqual(root.tag, f"{{{SVG_NS}}}svg")
                self.assertEqual(root.get("role"), "img")
                self.assertIsNotNone(root.get("viewBox"))
                children = [c.tag for c in root]
                self.assertEqual(children[0], f"{{{SVG_NS}}}title")
                self.assertEqual(children[1], f"{{{SVG_NS}}}desc")
                title, desc = root[0], root[1]
                self.assertTrue((title.text or "").strip())
                self.assertGreater(len((desc.text or "").strip()), 30)
                labelled = (root.get("aria-labelledby") or "").split()
                self.assertEqual(labelled, [title.get("id"), desc.get("id")])
                self.assertTrue(raw.isascii())
                self.assertLessEqual(len(raw), MAX_SVG_BYTES)

    def test_self_contained(self):
        for name in SVG_NAMES:
            with self.subTest(name=name):
                _path, raw, root = self.load(name)
                text = raw.decode("ascii")
                for tag in root.iter():
                    local = tag.tag.rsplit("}", 1)[-1]
                    self.assertNotIn(local.lower(), {"script", "foreignobject", "image", "use", "a", "iframe"})
                    for attr, value in tag.attrib.items():
                        self.assertFalse(attr.lower().rsplit("}", 1)[-1].startswith("on"), attr)
                        if attr.endswith("href"):
                            self.assertTrue(value.startswith("#"), value)
                urls = re.findall(r"https?://[^\s\"'<>)]+", text)
                self.assertEqual(set(urls) - {SVG_NS}, set(), name)
                low = text.lower()
                for bad in ("@import", "@font-face", "url(http", "url(//", "javascript:", "data:"):
                    self.assertNotIn(bad, low, bad)

    def test_light_and_dark_palettes(self):
        for name in SVG_NAMES:
            with self.subTest(name=name):
                text = (ASSETS / name).read_text(encoding="ascii")
                self.assertIn("prefers-color-scheme: dark", text)

    def test_banner_motion_respects_reduced_motion(self):
        text = (ASSETS / "banner.svg").read_text(encoding="ascii")
        self.assertIn("@keyframes", text)
        self.assertIn("prefers-reduced-motion: reduce", text)

    def test_sample_report_shows_all_bands(self):
        text = (ASSETS / "sample-report.svg").read_text(encoding="ascii")
        for band in ("SAFE", "CAUTION", "DO_NOT_INSTALL", "ACME"):
            self.assertIn(band, text, band)

    def test_flow_names_each_stage(self):
        text = (ASSETS / "flow.svg").read_text(encoding="ascii")
        for word in ("Skill folder", "Checker", "Semantic review", "Compare", "Learn"):
            self.assertIn(word, text, word)


if __name__ == "__main__":
    unittest.main()
