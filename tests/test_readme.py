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
# CI badges: absolute links to the public repository's workflow badges.
BADGE = re.compile(r"https://github\.com/Claude-Booster/skillspector-reporter/actions/workflows/([\w.-]+\.yml)(?:/badge\.svg)?$")
CHECK_MARKER = "the report reads (shortened):"
COMPARE_MARKER = "the counts read:"
CSS_URL = re.compile(r"url\(\s*[\"']?\s*([^\"')\s]*)")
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


def all_targets(text):
    return MD_LINK.findall(text) + HTML_ATTR.findall(text)


def readme_targets(text):
    return [t for t in all_targets(text) if not t.startswith(("http://", "https://", "#", "mailto:"))]


def css_block(text, media):
    """Return the body of the first @media block whose query contains media, braces balanced."""
    start = text.find(media)
    if start < 0:
        return None
    i = text.index("{", start) + 1
    depth = 1
    j = i
    while depth:
        depth += {"{": 1, "}": -1}.get(text[j], 0)
        j += 1
    return text[i:j - 1]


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


# Text colour class on background class, per SVG, as drawn.
TEXT_PAIRS = {
    "banner.svg": [("ink", "bg"), ("soft", "bg"), ("ink", "tab"), ("gut", "sheet"), ("tagt", "tag"),
                   ("stampt", "bg"), ("stampt", "sheet")],
    "flow.svg": [("ink", "bg"), ("soft", "bg"), ("num", "stop")],
    "sample-report.svg": [("ink", "sheet"), ("soft", "sheet"), ("caution", "sheet"), ("safe", "sheet"),
                          ("block", "sheet"), ("on", "block")],
}
CSS_RULE = re.compile(r"\.([\w-]+)\{([^}]*)\}")


def _fills(css):
    out = {}
    for name, body in CSS_RULE.findall(css):
        m = re.search(r"(?:^|;)fill:(#[0-9a-fA-F]{6})", body)
        if m:
            out[name] = m.group(1).lower()
    return out


def palettes(text):
    style = text.split("<style>", 1)[1].split("</style>", 1)[0]
    dark_css = css_block(style, "prefers-color-scheme: dark") or ""
    light = _fills(style.replace(dark_css, ""))
    return light, {**light, **_fills(dark_css)}


def contrast(a, b):
    def lum(hexcolor):
        chans = [int(hexcolor[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        lin = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in chans]
        return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]

    hi, lo = sorted((lum(a), lum(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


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

    def test_accuracy_links_calibration_when_present(self):
        if not (ROOT / "docs" / "calibration.md").is_file():
            self.skipTest("docs/calibration.md is not in this tree")
        self.assertIn("](docs/calibration.md)", self.text)
        calibration = (ROOT / "docs" / "calibration.md").read_text(encoding="utf-8")
        shown = re.findall(r"\d+ / \d+ = [\d.]+%", self.text)
        self.assertGreaterEqual(len(shown), 4, "README shows no measured numbers")
        for figure in shown:
            self.assertIn(figure, calibration, figure)

    def test_no_hidden_comments_or_todo(self):
        self.assertFalse("<!--" in self.text, "README has a hidden comment")
        self.assertFalse("TODO" in self.text, "README has a TODO")


class ReadmeLinksTest(unittest.TestCase):
    def test_every_relative_link_and_image_resolves(self):
        targets = readme_targets(readme_text())
        self.assertTrue(targets)
        for target in targets:
            path = target.split("#", 1)[0]
            self.assertFalse(path.startswith(("/", "..")), target)
            self.assertTrue((ROOT / path).exists(), target)

    def test_badges_name_the_ci_workflows(self):
        names = {m.group(1) for t in all_targets(readme_text()) if (m := BADGE.match(t))}
        self.assertEqual(names, {"lint.yml", "security.yml", "tests.yml"})
        workflows = ROOT / ".github" / "workflows"
        if workflows.is_dir():  # left out of a git-archive or Download ZIP copy (export-ignore)
            for name in sorted(names):
                self.assertTrue((workflows / name).is_file(), name)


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
        shown = fenced_block_after(readme_text(), CHECK_MARKER)
        proc = subprocess.run([sys.executable, "-I", str(SCRIPTS / "reporter.py"), "check",
                               str(ROOT / "tests" / "fixtures" / "compare" / "acme-mixed-skill"),
                               "--latest", "2.13.8"], capture_output=True, timeout=300, check=False)
        self.assertEqual(proc.returncode, 1, proc.stderr.decode("utf-8", "replace"))
        real = proc.stdout.decode("utf-8").replace("\r\n", "\n").splitlines()
        lines = [ln for ln in shown.splitlines() if ln.strip() and ln.strip() != "..."]
        self.assertGreaterEqual(len(lines), 5)
        for line in lines:
            if line.startswith("Target: "):
                continue
            self.assertIn(line, real, line)

    def test_compare_output_shown_is_real(self):
        shown = fenced_block_after(readme_text(), COMPARE_MARKER)
        fixtures = ROOT / "tests" / "fixtures" / "compare"
        proc = subprocess.run([sys.executable, "-I", str(SCRIPTS / "reporter.py"), "compare",
                               str(fixtures / "acme-mixed-skill"), str(fixtures / "acme-mixed-skill.report.json")],
                              capture_output=True, timeout=300, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        real = proc.stdout.decode("utf-8").replace("\r\n", "\n").splitlines()
        lines = [ln for ln in shown.splitlines() if ln.strip()]
        self.assertEqual(len(lines), 4)
        for line in lines:
            self.assertIn(line, real, line)


class PythonVersionTest(unittest.TestCase):
    """The stated minimum Python is the lowest version the CI matrix tests."""

    STATED = re.compile(r"Python (3\.\d+) or later")

    def stated(self, path):
        found = set(self.STATED.findall(path.read_text(encoding="utf-8")))
        self.assertEqual(len(found), 1, f"{path.name} states {sorted(found) or 'no'} minimum Python")
        return found.pop()

    def test_readme_and_skill_agree(self):
        self.assertEqual(self.stated(README), self.stated(ROOT / "SKILL.md"))

    def test_minimum_is_lowest_ci_version(self):
        workflow = ROOT / ".github" / "workflows" / "tests.yml"
        if not workflow.is_file():  # left out of a git-archive or Download ZIP copy (export-ignore)
            self.skipTest(".github/ is not in this tree")
        m = re.search(r"^\s*python-version:\s*\[([^\]]+)\]", workflow.read_text(encoding="utf-8"), re.MULTILINE)
        self.assertIsNotNone(m, "tests.yml has no python-version matrix list")
        versions = [v.strip().strip("\"'") for v in m.group(1).split(",")]
        lowest = min(versions, key=lambda v: tuple(int(x) for x in v.split(".")))
        self.assertEqual(self.stated(README), lowest)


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
                for bad in ("@import", "@font-face", "javascript:", "data:"):
                    self.assertNotIn(bad, low, bad)
                for ref in CSS_URL.findall(text):
                    self.assertTrue(ref.startswith("#") and len(ref) > 1, f"url({ref}) is not a local fragment")

    def test_light_and_dark_palettes(self):
        for name in SVG_NAMES:
            with self.subTest(name=name):
                text = (ASSETS / name).read_text(encoding="ascii")
                self.assertIn("prefers-color-scheme: dark", text)

    def test_banner_motion_respects_reduced_motion(self):
        text = (ASSETS / "banner.svg").read_text(encoding="ascii")
        self.assertIn("@keyframes", text)
        animated = set(re.findall(r"\.([\w-]+)\{[^}]*\banimation:\s*[a-z]", text)) - {""}
        self.assertTrue(animated)
        block = css_block(text, "prefers-reduced-motion: reduce")
        self.assertIsNotNone(block, "no prefers-reduced-motion block")
        m = re.search(r"([^{}]+)\{[^}]*\banimation:\s*none\b", block)
        self.assertIsNotNone(m, "the reduced-motion block does not set animation:none")
        stopped = {s.strip().lstrip(".") for s in m.group(1).split(",")}
        self.assertLessEqual(animated, stopped, f"still animated: {animated - stopped}")

    def test_sample_report_score_matches_live_check(self):
        text = (ASSETS / "sample-report.svg").read_text(encoding="ascii")
        m = re.search(r">(\d+)</tspan> / 100</text>\s*<text[^>]*>([A-Z_]+)</text>", text)
        self.assertIsNotNone(m, "sample report has no score and band")
        proc = subprocess.run([sys.executable, "-I", str(SCRIPTS / "reporter.py"), "check",
                               str(ROOT / "tests" / "fixtures" / "compare" / "acme-mixed-skill"),
                               "--latest", "2.13.8"], capture_output=True, timeout=300, check=False)
        live = re.search(r"^Predicted risk score: (\d+) / 100 \(([A-Z_]+)\)", proc.stdout.decode("utf-8"), re.MULTILINE)
        self.assertIsNotNone(live, proc.stderr.decode("utf-8", "replace"))
        self.assertEqual(m.groups(), live.groups())
        self.assertIn(f">{live.group(1)}</text>", text, "scale marker label differs from the score")

    def test_text_contrast_aa_in_both_themes(self):
        for name, pairs in TEXT_PAIRS.items():
            text = (ASSETS / name).read_text(encoding="ascii")
            light, dark = palettes(text)
            for theme, colors in (("light", light), ("dark", dark)):
                for fg, bg in pairs:
                    with self.subTest(name=name, theme=theme, fg=fg, bg=bg):
                        ratio = contrast(colors[fg], colors[bg])
                        self.assertGreaterEqual(ratio, 4.5, f"{colors[fg]} on {colors[bg]}: {ratio:.2f}")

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
