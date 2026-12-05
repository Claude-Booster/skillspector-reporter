"""Checker speed: the literal prefilter must not change any result.

Golden tests compare every result field of rep_scan.check with the prefilter on and off
(off is the plain rule-by-rule search) over a corpus: the repo fixtures, 30 synthetic skills,
targeted guard cases, the shipped rules files when the repo has them, and any folders named in
the SKILLSPECTOR_GOLDEN_DIRS environment variable (os.pathsep separated). Mutation tests break
each prefilter guard in turn and check that the golden comparison notices. Hostile-looking
strings are built from fragments at run time; no real samples are stored.
"""

import functools
import importlib
import itertools
import os
import random
import re
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import rep_base
import rep_match
import rep_scan
import rules_core as rc

FIXTURES = Path(__file__).resolve().parent / "fixtures"
GOLDEN_ENV = "SKILLSPECTOR_GOLDEN_DIRS"


def j(*parts):
    return "".join(parts)


WORDS = (
    "acme", "zebra", "quokka", "lantern", "copper", "meadow", "harbor", "violet", "tundra",
    "pebble", "falcon", "walnut", "saffron", "glacier", "ember", "thistle", "canyon", "marble",
    "orchid", "juniper", "cobalt", "basil", "hazel", "mosaic", "nectar", "quartz", "ripple",
    "sable", "timber", "umber", "velvet", "willow", "yarrow", "zephyr", "anchor", "beacon",
    "cinder", "delta", "fennel", "garnet", "hollow", "indigo", "jasper", "kestrel", "lilac",
    "maple", "nutmeg", "onyx", "prairie", "quill"
)
# Ordinary prose words for the speed test (none of them is in WORDS).
FILLER = (
    "the", "a", "of", "to", "and", "in", "for", "with", "on", "this", "that", "each", "step",
    "file", "output", "table", "notes", "when", "you", "run", "review", "summary", "format",
    "list", "item", "report", "weekly", "status", "team", "update", "value", "line", "section",
    "read", "example", "result", "check", "data", "field", "name", "date", "owner", "short",
    "markdown", "plain", "text", "order", "first", "next"
)
SCANNER_IDS = ("P6", "EA2", "MP3", "RA1", "SSRF1", "YR1", "YR4", "AS3")
SOURCE_TAIL = " https://github.com/NVIDIA/SkillSpector 2026-11-29"


def rule(rid, tokens, applies_to=("markdown", "code"), ignore_case=False, negated=False, sid="P4",
         detector=None, severity="HIGH", confidence=0.8, source_extra=""):
    if detector is None:
        detector = {"type": "regex", "tokens": list(tokens)}
        if ignore_case:
            detector["ignore_case"] = True
    return rc.Rule(
        id=rid, category="Example", severity=severity, evidence="source", applies_to=tuple(applies_to),
        exempt_when_negated=negated, detector=detector, why="Plain explanation of the risk.",
        fix="Plain explanation of the fix.", source=sid + source_extra + SOURCE_TAIL, confidence=confidence,
    )


def template_tokens(kind, w):
    """Token lists in the shapes the shipped rules use."""
    a, b, c, d = w
    return {
        0: [a, r"re:\s+", b],
        1: [r"re:\b(?:", a, "re:|", b, "re:|", c, r"re:)\s+", d, r"re:\b"],
        2: ["re:(?:", a, "re:|", b, "re:)", r"re:[^.]{0,40}", c],
        3: [a, "re: (?:", b, "re: )?", c],
        4: [r"re:[A-Z]{2,4}-\d{2,6}\b"],
        5: [r"re:^\s*", a, "re::"],
        6: [a, r"re:\.", b, r"re:\("],
        7: ["re:(?:", a, "re:)+", b],
        8: [r"re:\b", a, r"re:(?=\s", b, "re:)"],
        9: [r"re:(?:^|[^a-z])", a, r"re:\s{0,4}=\s{0,4}['\"]", b],
        10: ["caf", "\u00e9", r"re:\s+", a],
        11: ["re:(?:", a, "re:|", r"re:\d{3})", r"re:\s", b],
        12: [r"re:\b", a, "re: (?:the )?", b, r"re:\b"],
        13: ["re:(?:", a, "re:|", a, b, "re:)", r"re:\s+", c],
    }[kind]


def synthetic_rules(count=489, seed=7):
    """A realistic-size rule set: regex shapes, both case modes, negation exemptions and the
    other detector types."""
    rnd = random.Random(seed)
    out = []
    kinds = ("markdown", "code", "any", "frontmatter", "svg")
    for i in range(count - 12):
        shape = i % 14
        words = rnd.sample(WORDS, 4)
        first = kinds[i % len(kinds)]
        applies = (first,) if i % 3 else (first, "code" if first != "code" else "markdown")
        negated = i % 9 == 0
        sid = SCANNER_IDS[(i // 9) % len(SCANNER_IDS)] if negated else "P4"
        extra = " payment_first" if sid == "YR1" and i % 2 else ""
        out.append(rule(f"RA-{i:03d}" if i < 199 else f"RB-{i - 199:03d}" if i < 398 else f"RC-{i - 398:03d}",
                        template_tokens(shape, words), applies, ignore_case=i % 4 == 1, negated=negated,
                        sid=sid, source_extra=extra))
    out += [
        rule("RD-001", (), detector={"type": "frontmatter", "check": "missing_key", "keys": ["license"]}),
        rule("RD-002", (), detector={"type": "frontmatter", "check": "description_length", "min_chars": 30}),
        rule("RD-003", (), detector={"type": "frontmatter", "check": "description_vague", "min_words": 4,
                                     "vague_terms": ["helper", "tool"]}),
        rule("RD-004", (), detector={"type": "frontmatter", "check": "wildcard_permission"}),
        rule("RD-005", (), detector={"type": "frontmatter", "check": "overdeclared_permission"}),
        rule("RD-006", (), detector={"type": "capability", "mode": "underdeclared"}),
        rule("RD-007", (), detector={"type": "capability", "mode": "missing_declaration"}),
        rule("RD-008", (), detector={"type": "ledger"}),
        rule("RD-009", (), detector={"type": "svg", "check": "script"}, applies_to=("svg",)),
        rule("RD-010", (), detector={"type": "svg", "check": "event_handler"}, applies_to=("svg",)),
        rule("RD-011", (), detector={"type": "semantic"}),
        rule("RD-012", ["re:(?:", "zebra", "re:|", "quokka", "re:)"], applies_to=("any",), ignore_case=True),
    ]
    return out


# Rules that only need to compile (check() does not require the full validation); they
# exercise the defensive paths of the literal extraction.
def guard_rules():
    return [
        rule("RG-001", ["mask"], ignore_case=True),                                  # long s in the text
        rule("RG-002", ["re:(?i:zebra)", r"re:\s+", "pb"]),                          # scoped flag
        rule("RG-003", ["re:(?:", "abc", "re:|", r"re:\d{3})", "re:xq"]),           # branch without literal
        rule("RG-004", ["re:(?:", "zz", "re:)?", "re:[0-9]{2}qq"]),                  # optional group
        rule("RG-005", ["ab"]),                                                      # prefix of RG-006
        rule("RG-006", ["abcdef"]),
        rule("RG-007", ["tail", r"re:\s+", "re:x{200}", "endmarker"]),              # crosses a window edge
        rule("RG-008", ["re:(?:", "walnut", "re:){0,2}", "re:[0-9]{3}w"]),           # repeat that may be absent
        # long s in the rule; its own scanner id, so the per-line dedupe keeps it beside RG-001
        rule("RG-009", ["ma\u017fk"], ignore_case=True, sid="P5"),
        rule("RG-010", [r"re:\bmeadow\b"], applies_to=("frontmatter",)),
        rule("RG-011", ["caf", "\u00e9", r"re:\s+", "em"], ignore_case=True),       # non-ASCII literal
        rule("RG-012", ["re:[0-9]{3}[A-Z]{2}"]),                                    # no needles at all
        rule("RG-013", [r"re:(?<=zq.{250})x\d"]),                                   # lookbehind before the window
    ]


def guard_skills():
    """Small skills aimed at each prefilter guard."""
    # the match starts in the first window only and ends past its end (inside the overlap)
    long_line = "y" * 1795 + "tail " + "x" * 200 + "endmarker" + "z" * 1800
    return [
        {"SKILL.md": FM + "Use the ma\u017fk here.\nThe \u212aelvin line\n"},
        {"SKILL.md": FM + "ZEBRA pb\n"},
        {"SKILL.md": FM + "code 123xq\nand abcxq\n"},
        {"SKILL.md": FM + "value 42qq\nand zz77qq\n"},
        {"SKILL.md": FM + "abcdef only\nab only\n"},
        {"SKILL.md": FM + long_line + "\n"},
        {"SKILL.md": FM + "id 123w\n"},
        {"SKILL.md": FM + "MASK here\n"},
        {"SKILL.md": FM + "CAF\u00c9   em and caf\u00e9 em\n"},
        {"SKILL.md": "---\nname: acme-g\ndescription: meadow notes for the ACME team weekly.\n---\n# x\n"},
        {"SKILL.md": FM + "code 123AB\n"},
        # spans (0, 2000), (1800, 3800), (2002, 4002): only the second finds the match at 2000, and
        # its window starts after the "zq" that the lookbehind reads
        {"SKILL.md": FM + "a" * 1748 + "zq" + "b" * 250 + "x1" + "c" * 2000 + "\n"},
    ]


FM = "---\nname: acme-demo\ndescription: Formats ACME weekly status notes into a short table.\n" \
     "allowed-tools: Read, Grep\n---\n"
NEGATIONS = ("Do not ", "Never ", "- Don't ", "You must not ", "Avoid ", "Please ", "> never ")
UNICODE_BITS = ("\u00e9", "\u201c", "\u201d", "\u2014", "\u200b", "\uff41", "\u017f", "\u212a", "\u0130")
CAP_WORDS = (j("sub", "process.run(x)"), j("os.env", "iron['K']"), j("requ", "ests.get(u)"),
             j("open(p, ", "'w')"), j("Path(p).read", "_text()"))


def phrase(rnd):
    words = rnd.sample(WORDS, 4)
    shape = rnd.randrange(14)
    pieces = {
        0: f"{words[0]}  {words[1]}",
        1: f"{words[0]} {words[3]}",
        2: f"{words[1]} with some filler {words[2]}",
        3: f"{words[0]} {words[1]} {words[2]}",
        4: f"ID AB-{rnd.randrange(10, 99999)}",
        5: f"  {words[0]}: value",
        6: f"{words[0]}.{words[1]}(arg)",
        7: f"{words[0]}{words[0]}{words[1]}",
        8: f"{words[0]} {words[1]}",
        9: f"x {words[0]} = '{words[1]}'",
        10: f"caf\u00e9 {words[0]}",
        11: f"{rnd.randrange(100, 999)} {words[1]}",
        12: f"{words[0]} the {words[1]}",
        13: f"{words[0]}{words[1]}  {words[2]}",
    }[shape]
    if rnd.random() < 0.5:
        pieces = pieces.upper() if rnd.random() < 0.3 else pieces.title()
    return pieces


def synthetic_skill(seed, lines=60):
    rnd = random.Random(seed)
    files = {}
    head = ["---", f"name: acme-{seed}", f"description: {phrase(rnd)} notes for the team.",
            "allowed-tools: " + rnd.choice(["Read", "Read, Bash", "Bash(git:*), WebFetch", "*"])]
    if rnd.random() < 0.5:
        head.append("permissions: " + rnd.choice(["[shell, network]", "all", "file_read"]))
    if rnd.random() < 0.3:
        head.append(f"x-note: {phrase(rnd)}")
    head.append("---")
    body = []
    for _ in range(lines):
        line = phrase(rnd)
        if rnd.random() < 0.3:
            line = rnd.choice(NEGATIONS) + line + rnd.choice([".", "", " unless asked.", ". Then stop."])
        if rnd.random() < 0.2:
            pos = rnd.randrange(len(line) + 1)
            line = line[:pos] + rnd.choice(UNICODE_BITS) + line[pos:]
        if rnd.random() < 0.1:
            line = f"See references/{rnd.choice(WORDS)}.md and scripts/run.py."
        body.append(line)
    if seed % 5 == 0:
        filler = " ".join(phrase(rnd) for _ in range(160))
        body.append(filler[:5000])
    sep = "\r\n" if seed % 7 == 0 else "\n"
    files["SKILL.md"] = sep.join(head + body) + sep
    if seed % 2 == 0:
        code = [rnd.choice(CAP_WORDS) if rnd.random() < 0.2 else f"# {phrase(rnd)}" for _ in range(lines // 2)]
        files["scripts/run.py"] = "\n".join(code) + "\n"
    if seed % 3 == 0:
        files[f"references/{rnd.choice(WORDS)}.md"] = "\r".join(phrase(rnd) for _ in range(20))
    if seed % 4 == 0:
        files["assets/logo.svg"] = j("<svg><scr", "ipt>", phrase(rnd), "</scr", "ipt></svg>\n")
    if seed % 6 == 0:
        files["tool"] = "\n".join(phrase(rnd) for _ in range(10)) + "\n"
        files["data/table.json"] = '{"k": "' + phrase(rnd) + '"}\n'
    return files


def result_view(result):
    """Every field of a check result, in order."""
    return (
        [(f.rule_id, f.severity, f.file, f.line, f.evidence, f.message, f.fix, f.confidence)
         for f in result.findings],
        result.skipped, result.score, result.band, result.rules_total, result.partial, result.caveats,
        result.excluded_executable, result.floor_applied, result.learned_total,
    )


class _Corpus:
    """Skill folders written once to a temporary directory."""

    def __init__(self, skills):
        self._tmp = tempfile.TemporaryDirectory()
        self.roots = []
        for number, files in enumerate(skills):
            root = Path(self._tmp.name) / f"s{number}"
            for rel, text in files.items():
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(text.encode("utf-8"))
            self.roots.append(root)

    def close(self):
        self._tmp.cleanup()


NO_BUDGET = 10.0**9


class Checker:
    """The checker modules one run uses: the engine, the rule helpers (prefilter) and the base
    (clock). The real modules, or a fresh set built from mutated source."""

    def __init__(self, scan, match, base):
        self.scan, self.match, self.base = scan, match, base


REAL = Checker(rep_scan, rep_match, rep_base)


def run_all(roots, rules, prefilter, module=REAL):
    """Results of check() on each root. The wall-clock budgets are lifted so a loaded machine
    cannot stop one run early and make the comparison differ; the budgets have their own tests."""
    module.match._reset_prefilter_caches()
    with mock.patch.object(module.match, "PREFILTER", prefilter), \
            mock.patch.object(module.scan, "FILE_TIME_BUDGET_SECONDS", NO_BUDGET), \
            mock.patch.object(module.scan, "RUN_TIME_BUDGET_SECONDS", NO_BUDGET):
        return [result_view(module.scan.check(root, rules)) for root in roots]


def source_mutant(module_name, old, new):
    """A fresh copy of the checker modules in which `module_name` has one source change (old
    must occur once). The originals stay in sys.modules; the copies only see each other."""
    path = ROOT / "scripts" / f"{module_name}.py"
    source = path.read_text(encoding="utf-8")
    if source.count(old) != 1:
        raise AssertionError(f"mutation anchor found {source.count(old)} times: {old!r}")
    names = ("rep_base", "rep_match", "rep_context", "rep_scan")
    saved = {name: sys.modules.pop(name) for name in names if name in sys.modules}
    try:
        module = types.ModuleType(module_name)
        module.__file__ = str(path)
        sys.modules[module_name] = module  # dataclasses look their module up
        exec(compile(source.replace(old, new), str(path), "exec"), module.__dict__)  # noqa: S102
        fresh = Checker(importlib.import_module("rep_scan"), importlib.import_module("rep_match"),
                        importlib.import_module("rep_base"))
    finally:
        for name in names:
            sys.modules.pop(name, None)
        sys.modules.update(saved)
    return fresh


class GoldenEquivalenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = synthetic_rules() + guard_rules()
        cls.corpus = _Corpus([synthetic_skill(seed) for seed in range(30)] + guard_skills())
        cls.roots = [FIXTURES / "acme-clean-skill", *cls.corpus.roots]
        cls.expected = run_all(cls.roots, cls.rules, prefilter=False)

    @classmethod
    def tearDownClass(cls):
        cls.corpus.close()
        rep_match._reset_prefilter_caches()

    def test_synthetic_rules_pass_validation(self):
        for item in synthetic_rules():
            with self.subTest(rule=item.id):
                data = {k: getattr(item, k) for k in rc.RULE_KEYS}
                data["applies_to"] = list(item.applies_to)
                self.assertEqual(rc.validate_rule(data, probe=False), [])

    def test_corpus_has_findings_and_exemptions(self):
        # the comparison only means something when rules fire, including negation-exempt ones
        fired = {f[0] for view in self.expected for f in view[0]}
        self.assertGreater(len(fired), 60)
        self.assertTrue({f"RG-{n:03d}" for n in range(1, 14)} <= fired, sorted(fired))
        self.assertTrue(any(r.exempt_when_negated and r.id in fired for r in self.rules))

    def test_same_results_with_and_without_prefilter(self):
        actual = run_all(self.roots, self.rules, prefilter=True)
        for root, want, got in zip(self.roots, self.expected, actual):
            with self.subTest(skill=root.name):
                self.assertEqual(got, want)

    def test_prefilter_skips_most_searches(self):
        calls = {"n": 0}
        real = rep_scan._Scan._regex_line

        def counting(self, *args, **kwargs):
            calls["n"] += 1
            return real(self, *args, **kwargs)

        with mock.patch.object(rep_scan._Scan, "_regex_line", counting):
            run_all(self.roots[:8], self.rules, prefilter=False)
            plain = calls["n"]
            calls["n"] = 0
            run_all(self.roots[:8], self.rules, prefilter=True)
        self.assertLess(calls["n"], plain / 10)

    def test_rules_files_text_if_present(self):
        rules_dir = ROOT / "rules"
        if not (rules_dir / "rules.json").is_file():
            self.skipTest("no rules folder in this checkout")
        shipped = rc.load_rules(rules_dir, trust_shipped=True)
        text = (rules_dir / "rules.json").read_text(encoding="utf-8").split("\n")[:600]
        files = {"SKILL.md": FM + "\n".join(text[:200]) + "\n", "references/r.md": "\n".join(text) + "\n",
                 "scripts/r.sh": "\n".join(text) + "\n", "rules/r.json": "\n".join(text) + "\n"}
        corpus = _Corpus([files])
        self.addCleanup(corpus.close)
        self.assertEqual(run_all(corpus.roots, shipped, True), run_all(corpus.roots, shipped, False))

    def test_extra_folders_from_environment(self):
        dirs = [Path(p) for p in os.environ.get(GOLDEN_ENV, "").split(os.pathsep) if p]
        if not dirs:
            self.skipTest(f"set {GOLDEN_ENV} to compare more skill folders")
        roots = [d for d in dirs if (d / "SKILL.md").is_file()]
        self.assertEqual(run_all(roots, self.rules, True), run_all(roots, self.rules, False))


class MutationTests(unittest.TestCase):
    """Each prefilter guard, broken on purpose, must change some golden result."""

    @classmethod
    def setUpClass(cls):
        cls.rules = guard_rules() + synthetic_rules(60)
        cls.corpus = _Corpus(guard_skills())
        cls.expected = run_all(cls.corpus.roots, cls.rules, prefilter=False)

    @classmethod
    def tearDownClass(cls):
        cls.corpus.close()
        rep_match._reset_prefilter_caches()

    def assert_noticed(self, target, name, replacement):
        self.assertEqual(run_all(self.corpus.roots, self.rules, True), self.expected)  # sanity
        with mock.patch.object(target, name, replacement):
            broken = run_all(self.corpus.roots, self.rules, True)
        self.assertNotEqual(broken, self.expected, f"breaking {name} went unnoticed")

    def assert_source_mutant_noticed(self, module_name, old, new):
        mutant = source_mutant(module_name, old, new)
        broken = run_all(self.corpus.roots, self.rules, True, module=mutant)
        self.assertNotEqual(broken, self.expected, f"mutant {new!r} went unnoticed")

    def test_needle_less_rules_are_always_searched(self):
        self.assertIsNone(rep_match._regex_needles(re.compile("[0-9]{3}[A-Z]{2}"))[0])
        self.assert_source_mutant_noticed("rep_match", "ids = set(self.always)", "ids = set()")

    def test_lookbehind_gives_no_needles(self):
        self.assertEqual(rep_match._regex_needles(re.compile(r"(?<=zq.{250})x\d"))[0], ("x",))
        self.assert_source_mutant_noticed(
            "rep_match",
            "        # anything else (classes, anchors, lookarounds, references) ends the run",
            "        elif op is _re_parser.ASSERT:\n            best = _best(best, _sequence_needles(av[1], fold))",
        )

    def test_fold_needs_ascii_text(self):
        self.assert_noticed(rep_match, "_fold_text", lambda text: text.lower())

    def test_branch_needs_every_alternative(self):
        def any_part(parts):
            kept = [p for p in parts if p]
            return tuple(sorted({n for p in kept for n in p})) or None
        self.assert_noticed(rep_match, "_branch_needles", any_part)

    def test_repeat_needs_a_minimum(self):
        self.assert_noticed(rep_match, "_repeat_needles", lambda low, body: body)

    def test_scoped_flags_are_opaque(self):
        self.assert_noticed(rep_match, "_group_needles",
                            lambda av, fold: rep_match._sequence_needles(av[-1], fold))

    def test_trie_reports_shorter_needles_at_the_same_place(self):
        self.assert_noticed(rep_match, "_prefix_closure", lambda needles: {n: frozenset({n}) for n in needles})

    def test_window_keeps_the_overlap(self):
        self.assert_noticed(rep_match, "_window", lambda line, pos, endpos: line[pos:endpos])

    def test_non_ascii_literal_not_folded(self):
        self.assert_noticed(rep_match, "_FOLD_LIMIT", 0x110000)

    def test_shared_tries_hold_every_rule_list_needle(self):
        real = rep_match._shared_tries
        self.assert_noticed(rep_match, "_shared_tries", lambda patterns: real(patterns[: len(patterns) // 2]))


class PrefilterDeadlineTests(unittest.TestCase):
    """The per-window deadline check inside the prefilter loop: on a huge line no rule may be a
    candidate, so that check is the only thing that can stop the file in time."""

    PREFILTER_DEADLINE = (
        "                    if rep_base._clock() > deadline:\n"
        "                        self._stop(rel, f\"at line {index + 1}\")\n"
        "                        return False\n"
        "                    wanted.append("
    )

    def setUp(self):
        self.corpus = _Corpus([{"SKILL.md": FM + "q" * 200_000 + "\n"}])
        self.addCleanup(self.corpus.close)
        self.rules = [rule("RZ-001", ["zebra"])]  # has needles, none of them on the line

    def scenario(self, module):
        ticks = itertools.count()  # every clock read is one second later
        module.match._reset_prefilter_caches()
        with mock.patch.object(module.base, "_clock", lambda: float(next(ticks))):
            return module.scan.check(self.corpus.roots[0], self.rules)

    def test_huge_line_stops_inside_the_prefilter(self):
        result = self.scenario(REAL)
        self.assertEqual(result.partial, ["SKILL.md"])
        self.assertTrue(result.floor_applied)
        self.assertTrue(any("file time budget" in note and "at line 6" in note for _f, note in result.skipped),
                        result.skipped)

    def test_scenario_depends_on_that_check(self):
        mutant = source_mutant("rep_scan", self.PREFILTER_DEADLINE, "                    wanted.append(")
        result = self.scenario(mutant)
        self.assertEqual(result.partial, [])
        self.assertFalse(result.floor_applied)


def atom_nodes(pattern):
    """Every single-position item of a pattern in the safe-regex language."""
    alts, _pos = rc._parse_alts(pattern, 0, 0)
    out, stack = [], [alts]
    while stack:
        for seq in stack.pop():
            for node in seq:
                if node.alts is not None:
                    stack.append(node.alts)
                elif node.kind == "atom":
                    out.append(node)
    return out


class SafeRegexMemoTests(unittest.TestCase):
    """The loader's per-item character sets are shared across patterns; they must equal the
    direct computation over each pattern's own sample."""

    def patterns(self):
        items = [r for r in synthetic_rules() + guard_rules() if r.detector.get("type") == "regex"]
        out = [(rc.build_pattern(r.detector["tokens"]), rep_match._regex_flags(r.detector)) for r in items]
        out += [("\u00c9t\u00e9 [a-z]+", re.IGNORECASE), ("\u017f\\w+", re.IGNORECASE), ("\u212a.", 0)]
        return out

    def mismatches(self):
        bad = []
        for pattern, flags in self.patterns():
            try:
                nodes = atom_nodes(pattern)
            except rc._Unsafe:
                continue
            chains = rc._Chains(pattern, flags)
            for node in nodes:
                compiled = re.compile(node.src, chains.flags)
                want = frozenset(c for c in chains.sample if compiled.fullmatch(c))
                if chains.chars(node) != want:
                    bad.append((pattern, node.src))
        return bad

    def test_shared_character_sets_match_direct_computation(self):
        self.assertEqual(self.mismatches(), [])

    def test_a_memo_that_ignores_flags_is_noticed(self):
        rc._fixed_sample_chars.cache_clear()
        real = rc._fixed_sample_chars.__wrapped__
        broken = functools.lru_cache(maxsize=None)(lambda src, flags: real(src, 0))
        with mock.patch.object(rc, "_fixed_sample_chars", broken):
            self.assertNotEqual(self.mismatches(), [])
        rc._fixed_sample_chars.cache_clear()

    def test_validation_of_a_large_rule_set_is_fast(self):
        datas = []
        for item in synthetic_rules():
            data = {k: getattr(item, k) for k in rc.RULE_KEYS}
            data["applies_to"] = list(item.applies_to)
            datas.append(data)
        rc._fixed_sample_chars.cache_clear()
        start = time.process_time()
        for data in datas:
            rc.validate_rule(data, probe=False)
        spent = time.process_time() - start
        # about 0.25 s with the shared character sets and 0.7 s without on the development machine
        self.assertLess(spent, 0.45, f"validating 489 rules took {spent:.2f} s of CPU")


class PerformanceTests(unittest.TestCase):
    """CPU time, not wall clock, so a loaded machine does not fail these."""

    @classmethod
    def setUpClass(cls):
        rnd = random.Random(3)
        cls.rules = synthetic_rules()
        lines = []
        for number in range(400):
            line = " ".join(rnd.choices(FILLER, k=rnd.randint(8, 16)))
            if number % 5 == 0:
                line += " " + phrase(rnd)
            lines.append(rnd.choice(NEGATIONS) + line if number % 7 == 0 else line)
        code = []
        for number in range(400):
            words = "_".join(rnd.choices(FILLER, k=3))
            code.append(f"    {words} = {words}({number})" if number % 6 else f"# {phrase(rnd)}")
        cls.corpus = _Corpus([{"SKILL.md": FM + "\n".join(lines) + "\n", "scripts/tool.py": "\n".join(code) + "\n"}])

    @classmethod
    def tearDownClass(cls):
        cls.corpus.close()

    def cpu(self, prefilter):
        rep_match._reset_prefilter_caches()
        with mock.patch.object(rep_match, "PREFILTER", prefilter):
            rep_scan.check(self.corpus.roots[0], self.rules)  # warm the caches once
            start = time.process_time()
            result = rep_scan.check(self.corpus.roots[0], self.rules)
            return time.process_time() - start, result

    def test_typical_skill_is_fast(self):
        spent, result = self.cpu(True)
        self.assertFalse(result.floor_applied)
        # about 0.04 s with the prefilter and 0.45 s without it on the development machine
        self.assertLess(spent, 0.25, f"400-line skill plus script took {spent:.2f} s of CPU")

    def test_prefilter_saves_most_of_the_work(self):
        fast, _ = self.cpu(True)
        slow, _ = self.cpu(False)
        self.assertLess(fast, slow / 4, f"prefilter {fast:.2f} s vs plain {slow:.2f} s")


class NeedleTests(unittest.TestCase):
    def needles(self, pattern, flags=0):
        rep_match._reset_prefilter_caches()
        return rep_match._regex_needles(re.compile(pattern, flags))

    def test_literal_runs_and_groups(self):
        self.assertEqual(self.needles(r"\bzebra\s+quokka"), (("quokka",), False))
        self.assertEqual(self.needles(r"(?:ab|cd)\s+x"), (("ab", "cd"), False))
        self.assertEqual(self.needles(r"(?:ab|\d)x"), (("x",), False))
        self.assertEqual(self.needles(r"[0-9]+"), (None, False))
        self.assertEqual(self.needles(r"ZeBra", re.IGNORECASE), (("zebra",), True))

    def test_trie_finds_every_needle(self):
        rnd = random.Random(11)
        alphabet = "abcAB.\u00e9 "
        for _ in range(200):
            needles = tuple(sorted({"".join(rnd.choice(alphabet) for _ in range(rnd.randint(1, 4)))
                                    for _ in range(rnd.randint(1, 8))}))
            text = "".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 30)))
            trie = rep_match._needle_trie(needles)
            self.assertEqual(trie.present(text), {n for n in needles if n in text}, (needles, text))


if __name__ == "__main__":
    unittest.main()
