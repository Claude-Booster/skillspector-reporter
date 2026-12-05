"""Read-only static checker: predicts SkillSpector findings for a skill folder.

Standard library only. It reads files inside the target folder and never
writes, runs programs or opens network connections. Links and junctions are
never followed, file sizes, line lengths, file counts and scan time per file
are bounded, and every piece of target text that reaches the output is
escaped to printable ASCII.

Usage:
    python scripts/reporter.py check <skill-dir> [--json] [--no-learned] [--latest VERSION]
    python scripts/reporter.py status
    python scripts/reporter.py compare <skill-dir> <report.json> [--json] [--no-learned]
    python scripts/reporter.py guide
Exit codes: check: 0 no predicted findings, 1 findings (or a partly checked
skill); compare: 0 prediction and report agree, 1 missed issues or false
alarms; all commands: 2 error (including a malformed report). ``guide``
prints the authoring guide to standard output; it writes no file.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import rules_core as rc
from rep_base import CheckError, safe_text
from rep_compare import (
    CompareError,
    compare,
    compare_to_dict,
    load_report,
    render_compare,
)
from rep_context import scanner_ids
from rep_report import (
    _meta_or_none,
    freshness_line,
    read_meta,
    render_guide,
    render_markdown,
    result_to_dict,
    status_text,
)
from rep_scan import check

DEFAULT_RULES_DIR = _HERE.parent / "rules"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="reporter.py", description="Predict SkillSpector findings.")
    sub = parser.add_subparsers(dest="command", required=True)
    chk = sub.add_parser("check", help="check a skill folder")
    chk.add_argument("target", help="skill folder (must contain SKILL.md)")
    chk.add_argument("--json", action="store_true", help="print JSON instead of Markdown")
    chk.add_argument("--no-learned", action="store_true", help="ignore rules/learned.json")
    chk.add_argument("--latest", metavar="VERSION",
                     help="latest SkillSpector version read from the releases page (omitted: unknown)")
    chk.add_argument("--rules-dir", default=str(DEFAULT_RULES_DIR), help=argparse.SUPPRESS)
    st = sub.add_parser("status", help="counts of rules by evidence level, and the version they were built against")
    st.add_argument("--rules-dir", default=str(DEFAULT_RULES_DIR), help=argparse.SUPPRESS)
    cmp = sub.add_parser("compare", help="compare predicted findings with a SkillSpector JSON report")
    cmp.add_argument("target", help="skill folder (must contain SKILL.md)")
    cmp.add_argument("report", help="SkillSpector JSON report of the same folder")
    cmp.add_argument("--json", action="store_true", help="print JSON instead of Markdown")
    cmp.add_argument("--no-learned", action="store_true", help="ignore rules/learned.json")
    cmp.add_argument("--rules-dir", default=str(DEFAULT_RULES_DIR), help=argparse.SUPPRESS)
    gd = sub.add_parser("guide", help="print the authoring guide generated from rules/rules.json")
    gd.add_argument("--rules-dir", default=str(DEFAULT_RULES_DIR), help=argparse.SUPPRESS)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        rules_dir = Path(args.rules_dir)
        # The recorded-hash speed-up applies only to the skill's own rules folder.
        trusted = os.path.realpath(rules_dir) == os.path.realpath(DEFAULT_RULES_DIR)
        if args.command == "status":
            rules = rc.load_rules(rules_dir, trust_shipped=trusted)
            sys.stdout.write(status_text(rules, read_meta(rules_dir)))
            return 0
        if args.command == "guide":
            # Shipped rules only. Written as bytes so Windows does not turn LF into CRLF.
            text = render_guide(rc.load_rules(rules_dir, include_learned=False, trust_shipped=trusted))
            out = getattr(sys.stdout, "buffer", None)
            if out is None:  # a text-only stream, such as one replaced in a test
                sys.stdout.write(text)
            else:
                out.write(text.encode("ascii"))
            sys.stdout.flush()
            return 0
        rules = rc.load_rules(rules_dir, include_learned=not args.no_learned, trust_shipped=trusted)
        if args.command == "compare":
            report = load_report(Path(args.report))  # a bad report fails before the check runs
            result = check(Path(args.target), rules)
            cmp = compare(result.findings, report, scanner_ids(rules))
            if args.json:
                data = compare_to_dict(cmp, result, report, rules, args.target)
                text = json.dumps(data, indent=2, ensure_ascii=True) + "\n"
            else:
                text = render_compare(cmp, result, report, rules, args.target)
            code = 1 if cmp.missed or cmp.false_alarms else 0
        else:
            result = check(Path(args.target), rules)
            freshness = freshness_line(_meta_or_none(rules_dir), args.latest)
            if args.json:
                data = result_to_dict(result, rules, args.target, freshness)
                text = json.dumps(data, indent=2, ensure_ascii=True) + "\n"
            else:
                text = render_markdown(result, rules, args.target, freshness)
            code = 1 if result.findings or result.floor_applied else 0
        sys.stdout.write(text)
        sys.stdout.flush()
    except (rc.RulesError, CheckError, CompareError, OSError) as exc:
        _error(f"error: {safe_text(exc, 1000)}\n")
        return 2
    except Exception as exc:  # noqa: BLE001 - any other failure must not look like exit 1 (findings)
        _error(f"error: unexpected {type(exc).__name__}: {safe_text(exc, 1000)}\n")
        return 2
    return code


def _error(text: str) -> None:
    try:
        sys.stderr.write(text)
    except (OSError, ValueError):
        pass  # nowhere left to report; the exit code still says error


if __name__ == "__main__":
    sys.exit(main())
