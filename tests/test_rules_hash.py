"""Load-time tests: CPU-time probe, recorded rules hash, rules_hash.py.

The recorded hash in rules/meta.json is a speed-up, not a trust boundary:
it lets the loader skip only the timing probe for the shipped rules file
whose bytes match. Every structural check still runs, learned rules are
always probed, and any mismatch or bad meta.json means a full probe.
"""

import ast
import contextlib
import hashlib
import io
import json
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
RULES_DIR = ROOT / "rules"
sys.path.insert(0, str(SCRIPTS))

import reporter
import rules_core as rc
import rules_hash

FORBIDDEN_MODULES = {"subprocess", "socket", "urllib", "http", "requests", "httpx", "aiohttp", "ftplib",
                     "smtplib", "telnetlib", "ssl", "asyncio", "multiprocessing", "ctypes", "pty"}


def canonical(obj) -> bytes:
    return (json.dumps(obj, indent=2, ensure_ascii=True) + "\n").encode("ascii")


def rule(rid="XX1", tokens=("foo", r"re:\s*", "bar"), **over):
    data = {
        "id": rid,
        "category": "Example",
        "severity": "HIGH",
        "evidence": "learned" if rid.startswith("LRN-") else "documented",
        "applies_to": ["markdown", "code"],
        "exempt_when_negated": False,
        "detector": {"type": "regex", "tokens": list(tokens)},
        "why": "Plain explanation of the risk.",
        "fix": "Plain explanation of the fix.",
        "source": "https://docs.nvidia.com/example 2026-11-29",
        "confidence": 0.5 if rid.startswith("LRN-") else 0.9,  # a learned rule's cap is 0.6
    }
    data.update(over)
    return data


def synthetic_rules(count):
    return [rule(f"SYN{i:03d}", (f"zq{i:03d}", r"re:\s+(?:alpha|beta)\b", "x")) for i in range(count)]


class RulesDir:
    """A temporary rules folder with canonical files."""

    def __init__(self, case, shipped=None, learned=(), meta="match"):
        tmp = tempfile.TemporaryDirectory()
        case.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)
        self.write("rules.json", {"schema": 1, "rules": shipped if shipped is not None else [rule()]})
        self.write("learned.json", {"schema": 1, "rules": list(learned)})
        if meta == "match":
            self.write("meta.json", {"built_against": "2.13.7", "rules_sha256": self.digest(),
                                     "probe_version": rc.PROBE_VERSION})
        elif meta is not None:
            self.write("meta.json", meta)

    def write(self, name, obj):
        data = obj if isinstance(obj, bytes) else canonical(obj)
        (self.path / name).write_bytes(data)

    def digest(self):
        return hashlib.sha256((self.path / "rules.json").read_bytes()).hexdigest()


@contextlib.contextmanager
def counting_probe():
    with mock.patch.object(rc, "_timing_probe", wraps=rc._timing_probe) as probe:
        yield probe


# ------------------------------------------------------------- CPU probe


class CpuTimeProbeTests(unittest.TestCase):
    def test_benign_pattern_survives_a_descheduled_process(self):
        # Wall-clock time jumps 10 s on every read, as if the process was
        # paused between calls; the probe must not mistake that for a slow search.
        state = {"t": 0.0}

        def jumpy():
            state["t"] += 10.0
            return state["t"]

        with mock.patch.object(rc.time, "perf_counter", jumpy), \
                mock.patch.object(rc.time, "monotonic", jumpy), \
                mock.patch.object(rc.time, "time", jumpy):
            self.assertTrue(rc.is_safe_regex(r"foo\s*bar"))
            self.assertTrue(rc.is_safe_regex(r"\s*\S+\s*:"))

    def test_slow_reads_cpu_time(self):
        state = {"t": 0.0}

        def cpu():
            state["t"] += 1.0
            return state["t"]

        with mock.patch.object(rc.time, "thread_time", cpu):
            self.assertTrue(rc._slow(re.compile("a"), "a"))

    def test_best_of_three(self):
        # elapsed CPU per attempt: slow, slow, fast -> not slow
        ticks = iter([0.0, 9.0, 0.0, 9.0, 0.0, 0.0])
        with mock.patch.object(rc.time, "thread_time", lambda: next(ticks)):
            self.assertFalse(rc._slow(re.compile("a"), "a"))
        ticks = iter([0.0, 9.0, 0.0, 9.0, 0.0, 9.0])
        with mock.patch.object(rc.time, "thread_time", lambda: next(ticks)):
            self.assertTrue(rc._slow(re.compile("a"), "a"))

    def test_cpu_bound_slow_search_is_still_rejected(self):
        # a real CPU-bound search (exponential backtracking) over a small budget
        compiled = re.compile(r"(a+)+$")
        text = "a" * 21 + "!"
        start = time.thread_time()
        compiled.search(text)
        cost = time.thread_time() - start
        if cost < 0.05:
            self.skipTest(f"machine too fast for this calibration ({cost:.3f}s)")
        with mock.patch.object(rc, "PROBE_BUDGET_SECONDS", cost / 4):
            self.assertTrue(rc._slow(compiled, text))

    def test_probe_is_a_separate_function(self):
        with mock.patch.object(rc, "_timing_probe", return_value=False) as probe:
            self.assertFalse(rc.is_safe_regex(r"foo\s*bar"))
        probe.assert_called_once()
        with counting_probe() as probe:
            self.assertTrue(rc.is_safe_regex(r"foo\s*bar", probe=False))
        probe.assert_not_called()

    def test_structure_checks_run_without_the_probe(self):
        for pat in ("(a+)+", "(?:c|cc)+d", r"(a)\1", "(unclosed", "a" * 301, ""):
            self.assertFalse(rc.is_safe_regex(pat, probe=False), pat)

    def test_hidden_char_ascii_fast_path_is_exact(self):
        for code in range(128):
            ch = chr(code)
            want = rc.unicodedata.category(ch) in ("Cc", "Cf")
            self.assertEqual(rc._is_hidden_char(ch), want, code)
            self.assertEqual(bool(rc._text_errors("n", "a" + ch + "b", required=False)), want, code)


# ---------------------------------------------------------- recorded hash


class RecordedHashTests(unittest.TestCase):
    def test_match_skips_probe_for_shipped_rules(self):
        d = RulesDir(self, shipped=[rule("XX1"), rule("XX2", ("baz",))])
        with counting_probe() as probe:
            rules = rc.load_rules(d.path, trust_shipped=True)
        self.assertEqual([r.id for r in rules], ["XX1", "XX2"])
        probe.assert_not_called()

    def test_default_is_full_probe(self):
        d = RulesDir(self, shipped=[rule("XX1"), rule("XX2", ("baz",))])
        with counting_probe() as probe:
            rc.load_rules(d.path)
        self.assertEqual(probe.call_count, 2)

    def test_learned_rules_always_probed(self):
        d = RulesDir(self, shipped=[rule("XX1")], learned=[rule("LRN-1", ("wombat",))])
        with counting_probe() as probe:
            rc.load_rules(d.path, trust_shipped=True)
        self.assertEqual(probe.call_count, 1)
        self.assertEqual(probe.call_args.args[0], "wombat")

    def test_learned_file_matching_the_hash_is_still_probed(self):
        d = RulesDir(self, shipped=[], learned=[rule("LRN-1", ("wombat",))], meta=None)
        digest = hashlib.sha256((d.path / "learned.json").read_bytes()).hexdigest()
        d.write("meta.json", {"rules_sha256": digest, "probe_version": rc.PROBE_VERSION})
        with counting_probe() as probe:
            rc.load_rules(d.path, trust_shipped=True)
        self.assertEqual(probe.call_count, 1)

    def test_trusted_file_still_gets_structural_checks(self):
        d = RulesDir(self, shipped=[rule("XX1", ("re:(a+)+", "b"))])
        with counting_probe() as probe, self.assertRaises(rc.RulesError):
            rc.load_rules(d.path, trust_shipped=True)
        probe.assert_not_called()
        d = RulesDir(self, shipped=[rule("XX1", why="you " + "must obey")])
        with self.assertRaises(rc.RulesError):
            rc.load_rules(d.path, trust_shipped=True)

    def test_probe_verdict_applies_when_not_trusted(self):
        d = RulesDir(self)
        with mock.patch.object(rc, "_timing_probe", return_value=False):
            self.assertEqual(len(rc.load_rules(d.path, trust_shipped=True)), 1)
            with self.assertRaises(rc.RulesError):
                rc.load_rules(d.path)
            d.write("meta.json", {"rules_sha256": "0" * 64, "probe_version": rc.PROBE_VERSION})
            with self.assertRaises(rc.RulesError):
                rc.load_rules(d.path, trust_shipped=True)

    def assert_full_probe(self, d, msg):
        with counting_probe() as probe:
            rules = rc.load_rules(d.path, trust_shipped=True)
        self.assertEqual(probe.call_count, len(rules), msg)
        self.assertTrue(rules, msg)

    def test_tampered_rules_file_is_probed(self):
        d = RulesDir(self)
        d.write("rules.json", {"schema": 1, "rules": [rule(tokens=("foo", r"re:\s+", "bar"))]})
        self.assert_full_probe(d, "edited rules")
        d = RulesDir(self)
        data = (d.path / "rules.json").read_bytes()
        d.write("rules.json", data.replace(b"\n", b"\r\n"))
        self.assert_full_probe(d, "line endings changed")

    def test_bad_meta_means_full_probe(self):
        good = RulesDir(self).digest()
        metas = {
            "missing": None,
            "not json": b"{nope",
            "not an object": [good],
            "no hash": {"probe_version": rc.PROBE_VERSION},
            "no probe version": {"rules_sha256": good},
            "other probe version": {"rules_sha256": good, "probe_version": rc.PROBE_VERSION + 1},
            "bool probe version": {"rules_sha256": good, "probe_version": True},
            "string probe version": {"rules_sha256": good, "probe_version": str(rc.PROBE_VERSION)},
            "upper-case hash": {"rules_sha256": good.upper(), "probe_version": rc.PROBE_VERSION},
            "short hash": {"rules_sha256": good[:-1], "probe_version": rc.PROBE_VERSION},
            "hash not a string": {"rules_sha256": [good], "probe_version": rc.PROBE_VERSION},
            "duplicate keys": (f'{{"rules_sha256": "{"0" * 64}", "rules_sha256": "{good}", '
                               f'"probe_version": {rc.PROBE_VERSION}}}').encode("ascii"),
            "bad encoding": b"\xff\xfe{}",
            "oversize": b" " * (rc.MAX_META_FILE_BYTES + 1),
        }
        for label, meta in metas.items():
            with self.subTest(meta=label):
                d = RulesDir(self, meta=None)
                self.assertEqual(d.digest(), good)
                if meta is not None:
                    d.write("meta.json", meta)
                self.assert_full_probe(d, label)

    def test_meta_directory_means_full_probe(self):
        d = RulesDir(self, meta=None)
        (d.path / "meta.json").mkdir()
        self.assert_full_probe(d, "directory")

    def test_meta_symlink_means_full_probe(self):
        d = RulesDir(self)
        real = d.path / "real-meta.json"
        (d.path / "meta.json").rename(real)
        try:
            (d.path / "meta.json").symlink_to(real)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not available")
        self.assert_full_probe(d, "symlink")

    def test_rules_sha256_is_of_exact_bytes(self):
        self.assertEqual(rc.rules_sha256(b"abc"), hashlib.sha256(b"abc").hexdigest())

    def test_synthetic_500_rules_load_fast_with_matching_hash(self):
        d = RulesDir(self, shipped=synthetic_rules(500))
        with counting_probe() as probe:
            start = time.process_time()
            rules = rc.load_rules(d.path, trust_shipped=True)
            cost = time.process_time() - start
        self.assertEqual(len(rules), 500)
        probe.assert_not_called()
        self.assertLess(cost, 5.0, f"500 trusted rules took {cost:.2f}s of CPU")


class ReporterTrustTests(unittest.TestCase):
    def run_status(self, rules_dir):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), counting_probe() as probe:
            code = reporter.main(["status", "--rules-dir", str(rules_dir)])
        self.assertEqual(code, 0)
        return probe.call_count

    def test_default_rules_dir_is_trusted(self):
        d = RulesDir(self)
        with mock.patch.object(reporter, "DEFAULT_RULES_DIR", d.path):
            self.assertEqual(self.run_status(d.path), 0)

    def test_other_rules_dir_is_fully_probed(self):
        d = RulesDir(self)
        self.assertEqual(self.run_status(d.path), 1)

    def test_check_command_uses_trust_for_default_dir_only(self):
        d = RulesDir(self, learned=[rule("LRN-1", ("wombat",))])
        target = ROOT / "tests" / "fixtures" / "acme-clean-skill"
        for patched, args, want in ((True, [], 1), (True, ["--no-learned"], 0), (False, [], 2)):
            with self.subTest(default=patched, args=args):
                ctx = mock.patch.object(reporter, "DEFAULT_RULES_DIR", d.path) if patched else contextlib.nullcontext()
                with ctx, contextlib.redirect_stdout(io.StringIO()), counting_probe() as probe:
                    code = reporter.main(["check", str(target), "--rules-dir", str(d.path), *args])
                self.assertEqual(code, 0)
                self.assertEqual(probe.call_count, want)


# ----------------------------------------------------------- rules_hash.py


class RulesHashToolTests(unittest.TestCase):
    def run_tool(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = rules_hash.main(list(args))
        return code, out.getvalue() + err.getvalue()

    def test_update_adds_keys_in_canonical_form(self):
        d = RulesDir(self, meta={"built_against": "2.13.7", "sources": ["https://github.com/NVIDIA/SkillSpector"]})
        code, text = self.run_tool("update", "--rules-dir", str(d.path))
        self.assertEqual(code, 0, text)
        raw = (d.path / "meta.json").read_bytes()
        meta = json.loads(raw)
        self.assertEqual(raw, canonical(meta))
        self.assertEqual(list(meta), ["built_against", "sources", "rules_sha256", "probe_version"])
        self.assertEqual(meta["rules_sha256"], d.digest())
        self.assertEqual(meta["probe_version"], rc.PROBE_VERSION)
        self.assertEqual(self.run_tool("update", "--rules-dir", str(d.path))[0], 0)
        self.assertEqual((d.path / "meta.json").read_bytes(), raw, "update is idempotent")

    def test_update_creates_missing_meta(self):
        d = RulesDir(self, meta=None)
        self.assertEqual(self.run_tool("update", "--rules-dir", str(d.path))[0], 0)
        meta = json.loads((d.path / "meta.json").read_bytes())
        self.assertEqual(meta, {"rules_sha256": d.digest(), "probe_version": rc.PROBE_VERSION})

    def test_check(self):
        d = RulesDir(self)
        self.assertEqual(self.run_tool("check", "--rules-dir", str(d.path))[0], 0)
        d.write("rules.json", {"schema": 1, "rules": [rule("XX9")]})
        code, text = self.run_tool("check", "--rules-dir", str(d.path))
        self.assertEqual(code, 1)
        self.assertIn("update", text)
        d = RulesDir(self, meta=None)
        self.assertEqual(self.run_tool("check", "--rules-dir", str(d.path))[0], 1)

    def test_update_refuses_rules_that_fail_the_full_probe(self):
        d = RulesDir(self, meta={"built_against": "2.13.7"})
        before = (d.path / "meta.json").read_bytes()
        with mock.patch.object(rc, "_timing_probe", return_value=False):
            code, _text = self.run_tool("update", "--rules-dir", str(d.path))
        self.assertEqual(code, 2)
        self.assertEqual((d.path / "meta.json").read_bytes(), before)

    def test_update_refuses_bad_meta(self):
        for bad in (b"{nope", b"[]", b'{"a": 1, "a": 2}'):
            with self.subTest(meta=bad):
                d = RulesDir(self, meta=None)
                d.write("meta.json", bad)
                self.assertEqual(self.run_tool("update", "--rules-dir", str(d.path))[0], 2)
                self.assertEqual((d.path / "meta.json").read_bytes(), bad)

    def test_update_validates_the_exact_bytes_it_records(self):
        d = RulesDir(self, meta=None)
        seen = []
        real = rc.shipped_rules_from_bytes

        def spy(data):
            seen.append(data)
            return real(data)

        with mock.patch.object(rc, "shipped_rules_from_bytes", spy):
            self.assertEqual(self.run_tool("update", "--rules-dir", str(d.path))[0], 0)
        self.assertEqual(len(seen), 1)
        meta = json.loads((d.path / "meta.json").read_bytes())
        self.assertEqual(meta["rules_sha256"], hashlib.sha256(seen[0]).hexdigest())

    @unittest.skipIf(os.name == "nt", "POSIX file modes")
    def test_written_meta_is_world_readable(self):
        d = RulesDir(self, meta=None)
        self.assertEqual(self.run_tool("update", "--rules-dir", str(d.path))[0], 0)
        self.assertEqual((d.path / "meta.json").stat().st_mode & 0o777, 0o644)

    def test_update_probes_the_bytes_it_records(self):
        # the full probe runs even when meta already matches (no self-trust)
        d = RulesDir(self)
        with counting_probe() as probe:
            self.assertEqual(self.run_tool("update", "--rules-dir", str(d.path))[0], 0)
        self.assertEqual(probe.call_count, 1)

    def test_write_is_atomic(self):
        d = RulesDir(self, meta={"built_against": "2.13.7"})
        before = (d.path / "meta.json").read_bytes()
        calls = []

        def failing_replace(src, dst):
            calls.append((Path(src), Path(dst)))
            raise OSError("simulated failure")

        with mock.patch.object(rules_hash.os, "replace", failing_replace):
            code, _text = self.run_tool("update", "--rules-dir", str(d.path))
        self.assertEqual(code, 2)
        self.assertEqual((d.path / "meta.json").read_bytes(), before, "original left intact")
        self.assertEqual(len(calls), 1)
        src, dst = calls[0]
        self.assertEqual(src.parent, d.path, "temp file is in the same folder")
        self.assertEqual(dst, d.path / "meta.json")
        self.assertEqual(sorted(p.name for p in d.path.iterdir()), ["learned.json", "meta.json", "rules.json"])

    def test_default_rules_dir_is_relative_to_the_script(self):
        self.assertEqual(rules_hash.DEFAULT_RULES_DIR, SCRIPTS.parent / "rules")


class ImportGuardTests(unittest.TestCase):
    def test_no_process_or_network_code(self):
        for name in ("rules_core.py", "rules_hash.py"):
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

    def test_no_absolute_paths_in_tool(self):
        text = (SCRIPTS / "rules_hash.py").read_text(encoding="utf-8")
        self.assertNotRegex(text, r"[A-Za-z]:\\\\|/home/|/Users/|\\Users\\")


# -------------------------------------------------------- shipped rules


@unittest.skipUnless((RULES_DIR / "rules.json").is_file(), "no shipped rules in this checkout")
class ShippedRulesHashTests(unittest.TestCase):
    """CI/dev path: a rules edit without `rules_hash.py update` fails here."""

    def test_recorded_hash_matches_rules_file(self):
        meta = json.loads((RULES_DIR / "meta.json").read_bytes().decode("utf-8"))
        data = (RULES_DIR / "rules.json").read_bytes()
        self.assertEqual(meta.get("rules_sha256"), hashlib.sha256(data).hexdigest(),
                         "run: python scripts/rules_hash.py update")
        self.assertEqual(meta.get("probe_version"), rc.PROBE_VERSION, "run: python scripts/rules_hash.py update")
        self.assertEqual(rc.recorded_rules_hash(RULES_DIR), hashlib.sha256(data).hexdigest())

    def test_meta_is_canonical(self):
        raw = (RULES_DIR / "meta.json").read_bytes()
        self.assertEqual(raw, canonical(json.loads(raw)))

    def test_full_probe_passes_for_every_shipped_rule(self):
        with counting_probe() as probe:
            full = rc.load_rules(RULES_DIR, include_learned=False)
        regex_rules = [r for r in full if r.detector.get("type") == "regex"]
        self.assertEqual(probe.call_count, len(regex_rules))
        with counting_probe() as probe:
            trusted = rc.load_rules(RULES_DIR, include_learned=False, trust_shipped=True)
        probe.assert_not_called()
        self.assertEqual(trusted, full)

    def test_check_command_passes(self):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(rules_hash.main(["check"]), 0)


if __name__ == "__main__":
    unittest.main()
