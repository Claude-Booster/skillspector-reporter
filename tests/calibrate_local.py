"""Local calibration against real skills and their real SkillSpector reports.

Not part of the shipped suite: it needs skill folders that are not in this
repo. Set CALIBRATION_SKILLS_DIR to a folder laid out as

    <name>/              a skill folder (a pre-fix or a clean snapshot)
    <name>.report.json   the SkillSpector static JSON report of that folder

A name ending in "-clean" marks a clean snapshot: the gate there is that the
reporter predicts nothing the scanner did not report. Recall counts only text,
frontmatter and capability findings; the scanner ids in NON_TEXT come from
code-structure, filesystem, behaviour or semantic stages the reporter does not
model (see docs/calibration.md).

    python tests/calibrate_local.py          prints recall and precision
    python -m unittest tests.calibrate_local runs the gates (skipped when unset)
"""

import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import rep_compare
import rep_context
import rep_scan
import rules_core as rc

ENV = "CALIBRATION_SKILLS_DIR"
NON_TEXT = ("AST", "TT", "AE", "BH", "SC8", "SC9")
RECALL_GATE = 0.9


def text_issue(sid):
    return isinstance(sid, str) and not sid.startswith(NON_TEXT)


def measure(base: Path) -> dict:
    """Per snapshot and total: text issues, matched, missed, false alarms."""
    rules = rc.load_rules(ROOT / "rules", include_learned=False)
    ids = rep_context.scanner_ids(rules)
    rows = []
    for skill in sorted(p for p in base.iterdir() if p.is_dir()):
        report_path = base / f"{skill.name}.report.json"
        if not report_path.is_file():
            continue
        report = rep_compare.load_report(report_path)
        result = rep_scan.check(skill, rules)
        cmp = rep_compare.compare(result.findings, report, ids)
        issues = [i.get("id") for i in report["issues"]]
        missed_text = [m for m in cmp.missed if text_issue(m.get("id"))]
        text_total = sum(1 for sid in issues if text_issue(sid))
        rows.append({
            "name": skill.name,
            "clean": skill.name.endswith("-clean"),
            "all_issues": len(issues),
            "all_matched": cmp.matched,
            "excluded": [sid for sid in issues if not text_issue(sid)],
            "text_issues": text_total,
            "text_matched": text_total - len(missed_text),
            "missed": [f"{m.get('id')} {m.get('file')}:{m.get('line')}" for m in cmp.missed],
            "false_alarms": [f"{f.rule_id} [{ids.get(f.rule_id)}] {f.file}:{f.line}" for f in cmp.false_alarms],
            "predicted": len(result.findings),
        })
    total = sum(r["text_issues"] for r in rows)
    matched = sum(r["text_matched"] for r in rows)
    predicted = sum(r["predicted"] for r in rows)
    alarms = sum(len(r["false_alarms"]) for r in rows)
    excluded: dict[str, int] = {}
    for r in rows:
        for sid in r["excluded"]:
            excluded[str(sid)] = excluded.get(str(sid), 0) + 1
    return {
        "rows": rows,
        "all_issues": sum(r["all_issues"] for r in rows),
        "all_matched": sum(r["all_matched"] for r in rows),
        "excluded": dict(sorted(excluded.items())),
        "recall": matched / total if total else 1.0,
        "precision": (predicted - alarms) / predicted if predicted else 1.0,
        "clean_false_alarms": sum(len(r["false_alarms"]) for r in rows if r["clean"]),
        "text_issues": total,
        "text_matched": matched,
        "predicted": predicted,
        "false_alarms": alarms,
    }


def render(m: dict) -> str:
    out = []
    for r in m["rows"]:
        tag = "clean" if r["clean"] else "pre-fix"
        out.append(f"{r['name']} ({tag}): text {r['text_matched']}/{r['text_issues']}, "
                   f"predicted {r['predicted']}, false alarms {len(r['false_alarms'])}")
        out += [f"  missed {x}" for x in r["missed"]]
        out += [f"  false alarm {x}" for x in r["false_alarms"]]
    out.append(f"recall (text findings): {m['text_matched']}/{m['text_issues']} = {m['recall']:.1%}")
    out.append(f"precision: {m['predicted'] - m['false_alarms']}/{m['predicted']} = {m['precision']:.1%}")
    out.append(f"false alarms on clean snapshots: {m['clean_false_alarms']}")
    share = m["all_matched"] / m["all_issues"] if m["all_issues"] else 1.0
    out.append(f"recall (all scanner ids): {m['all_matched']}/{m['all_issues']} = {share:.1%}")
    out.append(f"excluded from text recall: {sum(m['excluded'].values())} {m['excluded']}")
    return "\n".join(out)


def _base():
    value = os.environ.get(ENV)
    return Path(value) if value else None


@unittest.skipUnless(_base(), f"{ENV} is not set")
class LocalCalibrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = measure(_base())

    def test_recall_of_text_findings(self):
        self.assertGreaterEqual(self.m["recall"], RECALL_GATE, render(self.m))

    def test_no_false_alarms_on_clean_snapshots(self):
        self.assertEqual(self.m["clean_false_alarms"], 0, render(self.m))


def main() -> int:
    base = _base()
    if base is None:
        print(f"{ENV} is not set; nothing to calibrate")
        return 0
    m = measure(base)
    print(render(m))
    return 0 if m["recall"] >= RECALL_GATE and m["clean_false_alarms"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
