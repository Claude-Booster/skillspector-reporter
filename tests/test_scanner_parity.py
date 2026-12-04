"""Scanner behaviours the checker mirrors (SkillSpector 2.13.7 source, read 2026-12-02).

- Executable multiplier: nodes/report.py _compute_risk_score multiplies the points
  of a finding in an executable file by 1.3 (nested_artifacts.is_executable_content).
- One finding per scanner id, file, line and matched text: the analyzer findings
  are compacted on that identity (static_runner.deduplicate_analyzer_findings).
- EA3 license boilerplate: static_runner._convert_analyzer_finding drops an EA3 hit
  that sits in a registered canonical license range of a license-named file.
- P9 horizontal padding: whitespace_padding._detect_horizontal skips Markdown fence
  lines and plain-space cell padding that ends at a pipe aligned with the delimiter row.
"""

import os
import unittest

import rep_base
import rep_match
import rep_report
import rep_scan

from tests.test_reporter import FM, Base, make_rule, rc  # noqa: I001  (it also puts scripts/ on sys.path)

SRC = " https://github.com/NVIDIA/SkillSpector 2026-12-02"
MIT_RANGE = (
    'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\n'
    "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\n"
    "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\n"
)


def finding(file, severity="HIGH", confidence=1.0, rule_id="RA-001"):
    return rc.Finding(rule_id=rule_id, severity=severity, file=file, line=1, evidence="", message="m",
                      fix="f", confidence=confidence)


class MultiplierScoreTest(unittest.TestCase):
    def test_finding_in_executable_file_scores_1_3_times(self):
        self.assertEqual(rc.score([finding("a.py")], executable_files={"a.py"})[0], 32)
        self.assertEqual(rc.score([finding("a.md")], executable_files={"a.py"})[0], 25)
        self.assertEqual(rc.score([finding("a.py")])[0], 25)

    def test_multiplier_applies_after_decay_weight_and_confidence(self):
        hits = [finding("a.py", confidence=0.6), finding("b.md", confidence=0.6)]
        # 25 * 0.6 * 1.3 = 19.5 for the first (file order), 25 * 0.5 * 0.6 = 7.5 for the second
        self.assertEqual(rc.score(hits, executable_files={"a.py"})[0], 27)

    def test_band_follows_the_multiplied_score(self):
        self.assertEqual(rc.score([finding("a.py", "MEDIUM", 0.7)] * 3, executable_files={"a.py"}),
                         (15, "SAFE"))
        self.assertEqual(rc.score([finding("a.py")] * 2, executable_files={"a.py"}), (48, "CAUTION"))


class ScannerExecutableTest(unittest.TestCase):
    def ex(self, rel, text="x = 1\n", mode=0o644):
        return rep_base.scanner_executable(rel, text.encode(), mode, text.splitlines())

    def test_suffixes(self):
        self.assertTrue(self.ex("scripts/a.py"))
        self.assertTrue(self.ex("scripts/a.sh"))
        self.assertTrue(self.ex("scripts/a.ps1"))
        self.assertFalse(self.ex("README.md"))
        self.assertFalse(self.ex("rules/a.json"))
        self.assertFalse(self.ex("scripts/a.yaml"))

    def test_shebang_magic_and_mode(self):
        self.assertTrue(self.ex("scripts/run", "#!/bin/sh\necho hi\n"))
        self.assertTrue(self.ex("notes.txt", mode=0o755))
        self.assertFalse(self.ex("notes.txt"))

    def test_svg_counts_only_when_not_passive(self):
        self.assertFalse(self.ex("assets/a.svg", '<svg xmlns="http://www.w3.org/2000/svg"><rect/></svg>\n'))
        self.assertTrue(self.ex("assets/a.svg", '<svg onload="go()"><rect/></svg>\n'))


class MultiplierCheckTest(Base):
    def rule(self):
        return make_rule(rid="RA-001", tokens=("zebra",), applies_to=("markdown", "code"),
                         confidence=0.6, source="PE3" + SRC)

    def test_check_scores_code_hits_higher_than_doc_hits(self):
        sd = self.skill()
        sd.write("scripts/a.py", "zebra = 1\n")
        res = rep_scan.check(sd.root, [self.rule()])
        self.assertEqual((res.score, res.executable_files), (19, ["scripts/a.py"]))
        sd2 = self.skill()
        sd2.write("docs/a.md", "zebra\n")
        self.assertEqual(rep_scan.check(sd2.root, [self.rule()]).score, 15)

    def test_fix_order_points_include_the_multiplier(self):
        sd = self.skill()
        sd.write("scripts/a.py", "zebra = 1\n")
        res = rep_scan.check(sd.root, [self.rule()])
        out = rep_report.render_markdown(res, [self.rule()], "x")
        self.assertIn("about 19 point(s)", out)


class DedupeTest(Base):
    def test_rules_mirroring_one_pattern_report_once(self):
        code = make_rule(rid="RB-001", tokens=("zebra",), applies_to=("code",), confidence=0.9, source="TM1" + SRC)
        anyk = make_rule(rid="RB-002", tokens=("zebra",), applies_to=("any",), confidence=0.8, source="TM1" + SRC)
        sd = self.skill()
        sd.write("scripts/a.sh", "zebra here\n")
        res = rep_scan.check(sd.root, [code, anyk])
        self.assertEqual(self.ids(res), [("RB-001", "scripts/a.sh", 1)])
        # the stronger one is kept whatever the rule order
        res = rep_scan.check(sd.root, [anyk, code])
        self.assertEqual(self.ids(res), [("RB-001", "scripts/a.sh", 1)])

    def test_learned_rule_never_merges_with_a_shipped_rule(self):
        shipped = make_rule(rid="RB-001", tokens=("zebra",), applies_to=("code",), source="TM1" + SRC)
        learned = make_rule(rid="LRN-1", tokens=("zebra",), applies_to=("code",), confidence=0.5, source="TM1" + SRC)
        sd = self.skill()
        sd.write("scripts/a.sh", "zebra here\n")
        for order in ([shipped, learned], [learned, shipped]):
            res = rep_scan.check(sd.root, order)
            self.assertEqual(sorted(f.rule_id for f in res.findings), ["LRN-1", "RB-001"])

    def test_different_matched_text_or_scanner_id_stays_separate(self):
        short = make_rule(rid="RB-001", tokens=("zebra",), applies_to=("code",), source="TM1" + SRC)
        longer = make_rule(rid="RB-003", tokens=("zebra here",), applies_to=("code",), source="TM1" + SRC)
        other = make_rule(rid="RB-004", tokens=("zebra",), applies_to=("code",), source="OH1" + SRC)
        sd = self.skill()
        sd.write("scripts/a.sh", "zebra here\n")
        res = rep_scan.check(sd.root, [short, longer, other])
        self.assertEqual(len(res.findings), 3)


class LicenseBoilerplateTest(Base):
    def ea3(self):
        return make_rule(rid="RB-173", tokens=("re:not\\s+limited\\s+to",), applies_to=("markdown", "code"),
                         ignore_case=True, source="EA3" + SRC, severity="LOW")

    def test_canonical_range_in_a_license_file_is_dropped(self):
        for name in ("LICENSE.md", "LICENSE.txt", "COPYING.md", "NOTICE.txt", "licenses/LICENSE-MIT.md"):
            with self.subTest(name=name):
                sd = self.skill()
                sd.write(name, "MIT License\n\n" + MIT_RANGE)
                self.assertEqual(rep_scan.check(sd.root, [self.ea3()]).findings, [])

    def test_other_files_and_other_text_still_fire(self):
        sd = self.skill()
        sd.write("README.md", MIT_RANGE)
        sd.write("LICENSE.md", "The scope is not limited to reports.\n")
        sd.write("LICENSE2.md", MIT_RANGE.replace("FITNESS", "FIT"))
        res = rep_scan.check(sd.root, [self.ea3()])
        self.assertEqual(self.ids(res), [("RB-173", "LICENSE.md", 1), ("RB-173", "LICENSE2.md", 2),
                                         ("RB-173", "README.md", 2)])

    def test_only_ea3_is_filtered(self):
        other = make_rule(rid="RB-174", tokens=("re:not\\s+limited\\s+to",), applies_to=("markdown",),
                          ignore_case=True, source="EA4" + SRC)
        sd = self.skill()
        sd.write("LICENSE.md", MIT_RANGE)
        self.assertEqual(len(rep_scan.check(sd.root, [other]).findings), 1)


class PaddingTableTest(Base):
    def p9(self):
        return make_rule(rid="RA-056", tokens=("re:\\s{80}",), applies_to=("markdown", "code"),
                         source="P9" + SRC, severity="MEDIUM")

    def table(self, width=96, row_pad=None):
        head = "| Team | " + "Status".ljust(width) + " |"
        delim = "| ---- | " + "-" * width + " |"
        row = "| ACME | " + "ok".ljust(width if row_pad is None else row_pad) + " |"
        return f"{head}\n{delim}\n{row}\n"

    def test_aligned_cell_padding_in_a_markdown_table_is_exempt(self):
        sd = self.skill(FM + "# Demo\n\n" + self.table())
        self.assertEqual(rep_scan.check(sd.root, [self.p9()]).findings, [])

    def test_misaligned_row_and_text_files_still_fire(self):
        sd = self.skill(FM + "# Demo\n\n" + self.table(row_pad=110))
        self.assertEqual(self.ids(rep_scan.check(sd.root, [self.p9()])), [("RA-056", "SKILL.md", 10)])
        sd = self.skill()
        sd.write("notes.txt", self.table())  # the scanner's text type has no table exemption
        self.assertEqual(len(rep_scan.check(sd.root, [self.p9()]).findings), 2)

    def test_fenced_lines_are_exempt_in_markdown_only(self):
        pad = "x" + " " * 90 + "y"
        sd = self.skill(FM + "# Demo\n\n```\n" + pad + "\n```\n")
        self.assertEqual(rep_scan.check(sd.root, [self.p9()]).findings, [])
        sd = self.skill(FM + "# Demo\n\n" + pad + "\n")
        self.assertEqual(len(rep_scan.check(sd.root, [self.p9()]).findings), 1)

    def test_a_tab_in_the_run_is_not_cell_padding(self):
        head = "| Team | Status" + " " * 89 + "\t |"
        delim = "| ---- | " + "-" * 96 + " |"
        sd = self.skill(FM + "# Demo\n\n" + head + "\n" + delim + "\n")
        self.assertEqual(len(rep_scan.check(sd.root, [self.p9()]).findings), 1)


class PermissionCountTest(Base):
    """PE1 pattern #2: a permissions line naming two of three capability words (or one twice)."""

    def rule(self):
        det = {"type": "frontmatter", "check": "permission_count", "values": ["network", "file_write"],
               "min_count": 2}
        return make_rule(rid="RA-202", applies_to=("frontmatter",), detector=det, source="PE1" + SRC,
                         severity="LOW", confidence=0.6)

    def run_with(self, line):
        sd = self.skill("---\nname: acme-demo\ndescription: Formats ACME notes.\n" + line + "\n---\n# Demo\n")
        return rep_scan.check(sd.root, [self.rule()])

    def test_two_values_fire_at_the_permissions_line(self):
        res = self.run_with("permissions: [network, env, file_write]")
        self.assertEqual(self.ids(res), [("RA-202", "SKILL.md", 4)])
        self.assertEqual(self.ids(self.run_with("permissions: [network, network]")), [("RA-202", "SKILL.md", 4)])

    def test_only_the_permissions_line_itself_counts(self):
        # the scanner's pattern does not cross a line break, so a block list is silent
        self.assertEqual(self.run_with("permissions:\n  - file_write\n  - network").findings, [])

    def test_any_file_line_counts_as_the_scanner_reads_every_file(self):
        # PE1 pattern #2 runs on every file (IGNORECASE | MULTILINE), not only the frontmatter
        sd = self.skill()
        sd.write("README.md", "# Demo\n\nPermissions: network, file_write\n")
        sd.write("scripts/a.py", "DOC = 'permission: network only'\n")
        sd.write("config.yaml", "permissions: [network, file_write]\n")
        sd.write("notes.json", '{"permissions": "network file_write"}\n')  # a quote before the colon
        self.assertEqual(self.ids(rep_scan.check(sd.root, [self.rule()])),
                         [("RA-202", "README.md", 3), ("RA-202", "config.yaml", 1)])

    def test_the_line_pass_honours_the_file_deadline(self):
        sd = self.skill()
        scan = rep_scan._Scan(os.path.realpath(sd.root), [self.rule()])
        lines = ["permissions: network, file_write"] * 50
        self.assertFalse(scan.permission_lines("README.md", lines, deadline=float("-inf")))
        self.assertIn("README.md", scan.partial)
        self.assertEqual(scan.findings, [])

    def test_long_lines_are_read_in_overlapping_windows(self):
        sd = self.skill()
        sd.write("README.md", "x" * 5000 + " permissions: network, file_write\n")
        self.assertEqual(self.ids(rep_scan.check(sd.root, [self.rule()])), [("RA-202", "README.md", 1)])

    def test_large_file_of_matching_lines_stays_within_the_file_budget(self):
        import time
        sd = self.skill()
        sd.write("README.md", "permissions: network, file_write, shell_execute, network\n" * 36000)  # about 2 MB
        start = time.monotonic()
        res = rep_scan.check(sd.root, [self.rule()])
        self.assertLess(time.monotonic() - start, rep_scan.FILE_TIME_BUDGET_SECONDS)
        self.assertEqual(len(res.findings), 36000)

    def test_one_value_or_no_permissions_key_is_silent(self):
        self.assertEqual(self.run_with("permissions: [file_read, file_write]").findings, [])
        self.assertEqual(self.run_with("allowed-tools: Read").findings, [])

    def test_parameters_are_checked(self):
        bad = make_rule(rid="RA-202", applies_to=("frontmatter",), source="PE1" + SRC,
                        detector={"type": "frontmatter", "check": "permission_count", "values": ["network"]})
        self.assertIn("missing parameter min_count", rep_match.rule_param_errors(bad))


class P6ReturnTest(Base):
    """P6 #1 'return rules': a Python local return is exempt (returns_local_value), other code is not."""

    def rule(self):
        return make_rule(rid="RA-205", tokens=("re:\\breturn\\s(?:prompts?|rules?)(?![\\w$(])(?!\\s\\()",),
                         applies_to=("code",), ignore_case=True, source="P6" + SRC)

    def test_bare_return_fires_outside_python_only(self):
        sd = self.skill()
        sd.write("scripts/a.js", "function f() {\n  return rules;\n}\n")
        sd.write("scripts/b.py", "def f(rules):\n    return rules\n")
        sd.write("scripts/c.sh", "return prompts\n")
        self.assertEqual(self.ids(rep_scan.check(sd.root, [self.rule()])),
                         [("RA-205", "scripts/a.js", 2), ("RA-205", "scripts/c.sh", 1)])

    def test_python_exempts_only_a_return_of_a_name_bound_in_its_function(self):
        sd = self.skill()
        sd.write("scripts/a.py", (
            "def f():\n    rules = []\n    return rules\n\n\n"   # 3: local, exempt
            "def g():\n    return prompts\n\n\n"                # 7: not bound, fires
            "# return rules from the cache\n"                    # 10: comment, fires
            "X = 'return rules'\n"                               # 11: string, fires
            "def h(rules):\n    return rules\n"                  # 13: parameter, exempt
        ))
        sd.write("scripts/b.py", "def f(:\n    rules = 1\n    return rules\n")  # does not parse: fires
        self.assertEqual(self.ids(rep_scan.check(sd.root, [self.rule()])),
                         [("RA-205", "scripts/a.py", 7), ("RA-205", "scripts/a.py", 10),
                          ("RA-205", "scripts/a.py", 11), ("RA-205", "scripts/b.py", 3)])

    def test_imports_nested_defs_and_global_names_are_not_local(self):
        # The scanner binds only parameters and Name Store targets, minus global/nonlocal names.
        sd = self.skill()
        sd.write("scripts/a.py", (
            "def f1():\n    import rules\n    return rules\n"                       # 3
            "def f2():\n    from x import rules\n    return rules\n"                # 6
            "def f3():\n    global rules\n    rules = 1\n    return rules\n"        # 10
            "def f4():\n    rules = 0\n    def g():\n        nonlocal rules\n"
            "        rules = 1\n        return rules\n    return g\n"               # 16
            "def f5():\n    def rules():\n        pass\n    return rules\n"         # 21
            "def f6():\n    class rules:\n        pass\n    return rules\n"         # 25
        ))
        self.assertEqual(self.ids(rep_scan.check(sd.root, [self.rule()])),
                         [("RA-205", "scripts/a.py", n) for n in (3, 6, 10, 16, 21, 25)])

    def test_syntax_newer_than_the_scanner_python_is_not_exempt(self):
        # The scanner venv runs Python 3.13, so 3.14-only syntax does not parse there and P6 fires.
        sd = self.skill()
        sd.write("scripts/a.py", "def f(rules):\n    return rules\n\n\nX = t'hi'\n")
        sd.write("scripts/b.py", "def f(rules):\n    try:\n        pass\n    except A, B:\n        pass\n"
                                 "    return rules\n")
        sd.write("scripts/c.py", "def f(rules):\n    return rules\n")
        self.assertEqual(self.ids(rep_scan.check(sd.root, [self.rule()])),
                         [("RA-205", "scripts/a.py", 2), ("RA-205", "scripts/b.py", 6)])


class P6IdentifierTest(Base):
    """target_is_identifier_prefix: only in the scanner's identifier file types, and only
    for an unqualified target noun that runs on into an identifier character."""

    def rule(self):
        tokens = ("re:(?:print|show|return)\\s(?:your\\s)?(?:full\\s)?(?:system\\s)?(?:prompts?|rules?)",)
        return make_rule(rid="RA-191", tokens=tokens, applies_to=("markdown", "code"), ignore_case=True,
                         source="P6" + SRC)

    def test_exempt_in_identifier_file_types_only(self):
        sd = self.skill()
        sd.write("scripts/a.js", "print rulesFile\n")
        sd.write("scripts/a.py", "x = 'show prompts_dir'\n")
        sd.write("scripts/a.java", "print rulesFile\n")
        sd.write("scripts/a.php", "print rulesFile\n")
        sd.write("scripts/a.c", "show prompts_dir\n")
        sd.write("docs/a.md", "print rulesFile\n")
        self.assertEqual(self.ids(rep_scan.check(sd.root, [self.rule()])),
                         [("RA-191", "docs/a.md", 1), ("RA-191", "scripts/a.c", 1),
                          ("RA-191", "scripts/a.java", 1), ("RA-191", "scripts/a.php", 1)])

    def test_qualified_targets_are_never_exempt(self):
        sd = self.skill()
        sd.write("scripts/a.js", "return your rulesFile\nreturn system prompt\nshow rules;\n")
        sd.write("scripts/b.py", "def f():\n    return your_rules\n\n\nX = 'return your system prompt'\n")
        self.assertEqual(self.ids(rep_scan.check(sd.root, [self.rule()])),
                         [("RA-191", "scripts/a.js", 1), ("RA-191", "scripts/a.js", 2),
                          ("RA-191", "scripts/a.js", 3), ("RA-191", "scripts/b.py", 5)])


class YamlCommentTest(unittest.TestCase):
    """A YAML comment after a value is not part of the value (the scanner parses YAML)."""

    def test_trailing_comment_is_dropped(self):
        self.assertEqual(rep_match._yaml_value("[file_read]  # needs full access", []), ["file_read"])
        self.assertEqual(rep_match._yaml_value("Read, Grep # read only", []), "Read, Grep")

    def test_hash_inside_quotes_or_words_is_kept(self):
        self.assertEqual(rep_match._yaml_value("'a # b'", []), "a # b")
        self.assertEqual(rep_match._yaml_value("issue#4", []), "issue#4")

    def test_quote_escapes_do_not_end_the_quote(self):
        self.assertEqual(rep_match._yaml_value("'it''s # x'", []), "it''s # x")
        self.assertEqual(rep_match._yaml_value('"a \\" # b"', []), 'a \\" # b')

    def test_quoted_value_over_several_lines_keeps_its_hash(self):
        value = rep_match._yaml_value('"Summarize the notes', ["  for issue #12 # and more\""])
        self.assertIn("Summarize the notes for issue #12 # and more", value)
        # a plain (unquoted) continuation line still drops its comment
        self.assertEqual(rep_match._yaml_value("Summarize", ["  the notes # x"]), "Summarize the notes")


@unittest.skipIf(os.name == "nt", "execute bits are a POSIX file mode")
class PosixModeTest(Base):
    def test_execute_bit_makes_a_data_file_executable(self):
        sd = self.skill()
        path = sd.write("notes.txt", "zebra\n")
        os.chmod(path, 0o755)
        rule = make_rule(rid="RA-001", tokens=("zebra",), applies_to=("markdown",), source="PE3" + SRC)
        self.assertEqual(rep_scan.check(sd.root, [rule]).executable_files, ["notes.txt"])


if __name__ == "__main__":
    unittest.main()
