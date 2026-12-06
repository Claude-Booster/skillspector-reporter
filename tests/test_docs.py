"""Tests for SKILL.md, references/ and the generated authoring guide.

The guide test compares the committed references/authoring-guide.md with a
fresh `reporter.py guide` output, so an edit to rules/rules.json without a
regeneration fails here. The self-check test runs the checker on a copy of
the shipped files (the submission set) and expects no predicted findings.
"""

import io
import json
import random
import re
import shutil
import subprocess
import sys
import tarfile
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
import rules_core as rc

SKILL = ROOT / "SKILL.md"
FM_END = chr(10) + "---" + chr(10)
PARA = chr(10) * 2
REFERENCES = ROOT / "references"
GUIDE = REFERENCES / "authoring-guide.md"
RUBRIC = REFERENCES / "semantic-rubric.md"
SOURCES = REFERENCES / "official-sources.md"
ALLOWED_HOSTS = {"docs.nvidia.com", "github.com", "raw.githubusercontent.com"}
SUBMISSION_FILES = [
    "SKILL.md", "README.md", "scripts/reporter.py", "scripts/learn_rules.py", "scripts/rules_core.py",
    "scripts/rules_hash.py", "scripts/rep_base.py", "scripts/rep_match.py", "scripts/rep_context.py",
    "scripts/rep_scan.py", "scripts/rep_report.py", "scripts/rep_compare.py",
    "rules/rules.json", "rules/meta.json", "rules/learned.json",
]
SUBMISSION_GLOBS = ["references/*.md", "assets/*.svg"]
REQUIRED_SECTIONS = [
    "Purpose", "When to use", "When NOT to use", "Usage", "Session-start refresh",
    "Semantic review", "Learning", "Worked example", "Limits", "Not affiliated with NVIDIA",
]
URL = re.compile(r"https?://([A-Za-z0-9.-]+)")
BARE_HOST = re.compile(r"\b(?:api|data|telemetry)\.[a-z0-9-]+\.[a-z]", re.IGNORECASE)
# Repo-relative paths that SKILL.md names: a known top folder, then a path.
SKILL_PATH = re.compile(r"\b((?:scripts|references|rules|assets|tests|docs)/[\w./-]*[\w-])")


def shipped_rules():
    return rc.load_rules(ROOT / "rules", include_learned=False, trust_shipped=True)


def shipped_markdown():
    files = [SKILL, *sorted(REFERENCES.glob("*.md"))]
    readme = ROOT / "README.md"
    if readme.exists():
        files.append(readme)
    return files


def frontmatter():
    lines = rep_base._lines(SKILL.read_text(encoding="utf-8"))
    manifest = rep_match.parse_frontmatter(lines)
    if manifest is None:
        raise AssertionError("SKILL.md has no closed frontmatter")
    return {key: value for key, (value, _line) in manifest.fields.items()}


def headings(text):
    return [m.group(1).strip() for m in re.finditer(r"^#{1,6}[ \t]+(.+)$", text, re.MULTILINE)]


def submission_copy(dest: Path) -> list[str]:
    copied = []
    names = [n for n in SUBMISSION_FILES if (ROOT / n).is_file()]
    for pattern in SUBMISSION_GLOBS:
        names += [p.relative_to(ROOT).as_posix() for p in sorted(ROOT.glob(pattern))]
    for name in names:
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, target)
        copied.append(name)
    return copied


class GuideTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = shipped_rules()
        cls.text = rep_report.render_guide(cls.rules)

    def test_committed_guide_matches_fresh_output(self):
        self.assertTrue(GUIDE.is_file(), "references/authoring-guide.md is missing")
        committed = GUIDE.read_bytes().decode("utf-8")
        self.assertEqual(committed, self.text,
                         "authoring guide is stale: run python scripts/reporter.py guide > references/authoring-guide.md")

    def test_deterministic_and_order_independent(self):
        shuffled = list(self.rules)
        random.Random(3).shuffle(shuffled)
        self.assertEqual(rep_report.render_guide(shuffled), self.text)

    def test_ascii_and_lf_only(self):
        self.assertTrue(self.text.isascii())
        self.assertNotIn("\r", self.text)
        self.assertTrue(self.text.endswith("\n"))
        self.assertFalse(self.text.endswith("\n\n"))

    def test_says_it_is_generated(self):
        self.assertIn("generated", self.text.splitlines()[2].lower())
        self.assertIn("python scripts/reporter.py guide", self.text)

    def test_grouped_by_category_in_sorted_order(self):
        categories = sorted({r.category for r in self.rules})
        found = re.findall(r"^## (.+?) \(\d+ rules?\)$", self.text, re.MULTILINE)
        self.assertEqual(found, categories)

    def test_every_rule_once_with_fix_and_evidence(self):
        for rule in self.rules:
            entries = re.findall(rf"^### {re.escape(rule.id)} .*$", self.text, re.MULTILINE)
            self.assertEqual(len(entries), 1, rule.id)
            self.assertIn(rule.severity, entries[0])
            self.assertIn(f"evidence {rule.evidence}", entries[0])
        self.assertEqual(self.text.count("\n- Do instead: "), len(self.rules))
        self.assertEqual(self.text.count("\n- Why it is flagged: "), len(self.rules))

    def test_rules_inside_a_category_sorted_by_id(self):
        for block in re.split(r"^## ", self.text, flags=re.MULTILINE)[1:]:
            ids = re.findall(r"^### (\S+) ", block, re.MULTILINE)
            self.assertEqual(ids, sorted(ids))

    def test_rule_text_is_escaped(self):
        rule = rc.Rule(id="RA-001", category="Prompt Injection", severity="LOW", evidence="inferred",
                       applies_to=("markdown",), exempt_when_negated=False,
                       detector={"type": "regex", "tokens": ["zz"]}, why="Uses `code` and café.",
                       fix="Plain fix.", source="P4 https://github.com/NVIDIA/SkillSpector 2026-11-29",
                       confidence=0.5)
        text = rep_report.render_guide([rule])
        self.assertTrue(text.isascii())
        self.assertNotIn("`code`", text)
        self.assertIn("scanner id P4", text)

    def test_cli_prints_the_guide_with_lf(self):
        proc = subprocess.run([sys.executable, "-I", str(SCRIPTS / "reporter.py"), "guide"],
                              capture_output=True, timeout=300, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        self.assertEqual(proc.stdout.decode("ascii"), self.text)

    def test_cli_leaves_out_learned_rules(self):
        learned = {"schema": 1, "rules": [{
            "id": "LRN-1", "category": "Prompt Injection", "severity": "LOW", "evidence": "learned",
            "applies_to": ["markdown"], "exempt_when_negated": False,
            "detector": {"type": "regex", "tokens": ["zebra", "quokka"]},
            "why": "Mock learned rule.", "fix": "Mock fix.",
            "source": "P4 https://github.com/NVIDIA/SkillSpector 2026-11-29", "confidence": 0.5,
        }]}
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("rules.json", "meta.json"):
                shutil.copyfile(ROOT / "rules" / name, Path(tmp) / name)
            (Path(tmp) / "learned.json").write_text(json.dumps(learned), encoding="utf-8")
            self.assertEqual(len(rc.load_rules(Path(tmp), trust_shipped=True)), len(self.rules) + 1)
            proc = subprocess.run([sys.executable, "-I", str(SCRIPTS / "reporter.py"), "guide", "--rules-dir", tmp],
                                  capture_output=True, timeout=600, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        self.assertNotIn(b"LRN-", proc.stdout)
        self.assertEqual(proc.stdout.decode("ascii"), self.text)

    def test_cli_bad_rules_dir_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run([sys.executable, "-I", str(SCRIPTS / "reporter.py"), "guide", "--rules-dir", tmp],
                                  capture_output=True, timeout=120, check=False)
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, b"")


class SkillManifestTest(unittest.TestCase):
    def setUp(self):
        self.fm = frontmatter()

    def test_name_and_license(self):
        self.assertEqual(self.fm.get("name"), "skillspector-reporter")
        self.assertEqual(self.fm.get("license"), "MIT")

    def test_description_short_with_triggers(self):
        desc = self.fm.get("description", "")
        self.assertIsInstance(desc, str)
        self.assertLessEqual(len(desc), 300)
        self.assertGreaterEqual(len(desc), 80)
        self.assertIn("Use when", desc)
        self.assertIn("SkillSpector", desc)

    def test_allowed_tools_are_minimal(self):
        tools = rep_match._as_items(self.fm.get("allowed-tools", ""))
        names = {t.split("(")[0] for t in tools}
        self.assertEqual(names, {"Read", "Grep", "Glob", "WebFetch", "Bash"})
        for tool in tools:
            if tool.startswith("WebFetch"):
                m = re.fullmatch(r"WebFetch\(domain:([a-z0-9.-]+)\)", tool)
                self.assertIsNotNone(m, tool)
                self.assertIn(m.group(1), ALLOWED_HOSTS)
            if tool.startswith("Bash"):
                self.assertIn(tool, {
                    "Bash(python scripts/reporter.py:*)",
                    "Bash(python scripts/learn_rules.py:*)",
                    "Bash(skillspector scan:*)",
                })
        self.assertNotIn("Bash", tools, "bare Bash is not allowed")

    def test_no_permissions_key(self):
        # `permissions` is not a Claude Code frontmatter field; capabilities are
        # disclosed in the body instead (docs/decisions.md item 12).
        self.assertNotIn("permissions", self.fm)

    def test_body_discloses_learned_write_and_approval(self):
        body = SKILL.read_text(encoding="utf-8").split(FM_END, 1)[1]
        self.assertIn("rules/learned.json", body)
        disclosure = next(p for p in body.split(PARA) if p.startswith("What this skill can do"))
        for phrase in ("rules/learned.json", "scripts/learn_rules.py", "explicitly approves",
                       "no network calls", "WebFetch"):
            self.assertIn(phrase, disclosure, phrase)


class SkillBodyTest(unittest.TestCase):
    def setUp(self):
        self.text = SKILL.read_text(encoding="utf-8")
        self.heads = headings(self.text)

    def test_required_sections(self):
        for name in REQUIRED_SECTIONS:
            self.assertTrue(any(h.lower().startswith(name.lower()) for h in self.heads), name)

    def test_usage_names_every_command(self):
        for cmd in ("reporter.py status", "reporter.py check", "reporter.py compare", "reporter.py guide",
                    "learn_rules.py add"):
            self.assertIn(cmd, self.text, cmd)

    def test_worked_example_has_report_and_fix(self):
        part = self.text.split("\n## Worked example", 1)[1].split("\n## Limits", 1)[0]
        self.assertIn("ACME", part)
        self.assertIn("reporter.py check", part)
        self.assertIn("Predicted risk score", part)
        self.assertIn("no predicted findings", part.lower())

    def test_instructions_present(self):
        low = self.text.lower()
        self.assertIn("references/semantic-rubric.md", self.text)
        self.assertIn("references/official-sources.md", self.text)
        self.assertIn("--latest", self.text)
        self.assertIn("never by editing", low)
        self.assertIn("not affiliated with nvidia", low)
        self.assertIn("without skillspector installed", low)

    def test_every_named_path_resolves(self):
        paths = set(SKILL_PATH.findall(self.text))
        self.assertTrue(paths)
        for rel in sorted(paths):
            if "<" in rel or "*" in rel:
                continue
            self.assertTrue((ROOT / rel).exists(), rel)

    def test_ascii_only(self):
        for path in shipped_markdown():
            self.assertTrue(path.read_bytes().isascii(), path.name)


class ReferencesTest(unittest.TestCase):
    def test_rubric_covers_family_e(self):
        text = RUBRIC.read_text(encoding="utf-8")
        for rid in ("SSD-1", "SSD-2", "SSD-3", "SSD-4", "SDI-1", "SDI-2", "SDI-3", "SDI-4",
                    "SQP-1", "SQP-2", "SQP-3"):
            self.assertIn(rid, text, rid)
        low = text.lower()
        self.assertIn("how to stay clean", low)
        self.assertIn("confidence", low)

    def test_sources_list_feed_and_refresh(self):
        text = SOURCES.read_text(encoding="utf-8")
        self.assertIn("https://github.com/NVIDIA/SkillSpector/releases.atom", text)
        self.assertIn("--latest", text)
        self.assertIn("untrusted", text.lower())

    def test_only_allowed_hosts_in_shipped_markdown(self):
        for path in shipped_markdown():
            text = path.read_text(encoding="utf-8")
            for host in URL.findall(text):
                self.assertIn(host.lower(), ALLOWED_HOSTS, f"{path.name}: {host}")
            self.assertIsNone(BARE_HOST.search(text), path.name)


class SelfCheckTest(unittest.TestCase):
    """The checker on the shipped files: no predicted findings, SAFE, nothing skipped."""

    def test_submission_set_has_no_predicted_findings(self):
        rules = rc.load_rules(ROOT / "rules", trust_shipped=True)
        with tempfile.TemporaryDirectory() as tmp:
            copied = submission_copy(Path(tmp))
            self.assertIn("SKILL.md", copied)
            self.assertIn("references/authoring-guide.md", copied)
            result = rep_scan.check(Path(tmp), rules)
        detail = json.dumps([f.__dict__ for f in result.findings][:20], indent=1)
        self.assertEqual(result.findings, [], detail)
        self.assertEqual(result.band, "SAFE")
        self.assertEqual(result.score, 0)
        self.assertEqual(result.skipped, [])
        self.assertEqual(result.partial, [])
        self.assertEqual(result.caveats, [])


class ArchiveContentTest(unittest.TestCase):
    def test_git_archive_ships_only_the_submitted_files(self):
        if not (ROOT / ".git").exists():
            self.skipTest("not a git checkout")
        try:
            proc = subprocess.run(["git", "-C", str(ROOT), "archive", "--worktree-attributes", "--format=tar", "HEAD"],
                                  capture_output=True, timeout=120, check=True)
        except (OSError, subprocess.SubprocessError):
            self.skipTest("git archive is not available")
        with tarfile.open(fileobj=io.BytesIO(proc.stdout)) as tar:
            shipped = sorted(m.name for m in tar.getmembers() if m.isfile())
        expected = set(SUBMISSION_FILES) | {"LICENSE"}
        for pattern in SUBMISSION_GLOBS:
            expected |= {p.relative_to(ROOT).as_posix() for p in ROOT.glob(pattern)}
        self.assertEqual(shipped, sorted(expected))


if __name__ == "__main__":
    unittest.main()
