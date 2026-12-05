"""Compare mode: match a prediction with a SkillSpector JSON report.

Part of the checker behind scripts/reporter.py. Standard library only."""

from __future__ import annotations

import json
import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))


import rules_core as rc
from rep_base import CheckResult, safe_text
from rep_context import scanner_ids
from rep_report import _dotted, _finding_dict, _version_parts

# ---------------------------------------------------------------- compare
MAX_REPORT_BYTES = 32 * 1024 * 1024
MAX_REPORT_ISSUES = 20000
EXECUTABLE_MULTIPLIER_NOTE = (
    "The scanner multiplies the points of findings in executable files by 1.3; the predicted "
    "score does the same, but counts an SVG as executable only when an SVG check matches it."
)
COMPARE_NOTE = (
    "Each missed issue is a candidate for a learned rule; each false alarm is a "
    "precision note for the rule that fired. Matching uses scanner id, file and line, "
    "then scanner id and file when only the line differs."
)


class CompareError(Exception):
    """The scanner report is not a usable SkillSpector JSON report."""


@dataclass
class CompareResult:
    missed: list[dict]
    false_alarms: list[rc.Finding]
    matched: int
    line_differs: int = 0


def _norm_file(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    path = value.strip().replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return path or None


def _norm_line(value: object) -> int | None:
    return value if type(value) is int and value >= 0 else None


def _issue_locations(issue: dict) -> list[tuple[str | None, int | None]]:
    places = [issue.get("location")]
    occurrences = issue.get("occurrences")
    if isinstance(occurrences, list):
        places += occurrences[:1000]
    locs = [(_norm_file(p.get("file")), _norm_line(p.get("start_line"))) for p in places if isinstance(p, dict)]
    return locs or [(None, None)]


def _text_field(issue: dict, name: str, limit: int) -> str:
    value = issue.get(name)
    return safe_text(value, limit) if isinstance(value, str) else ""


def _issue_summary(issue: dict) -> dict:
    file, line = _issue_locations(issue)[0]
    return {
        "id": _text_field(issue, "id", 40),
        "severity": _text_field(issue, "severity", 20),
        "category": _text_field(issue, "category", 100),
        "file": None if file is None else safe_text(file, 300),
        "line": line,
        "finding": _text_field(issue, "finding", 300),
    }


def _report_issues(report: object) -> list[dict]:
    if not isinstance(report, dict):
        raise CompareError("report: must be a JSON object (a SkillSpector JSON report)")
    issues = report.get("issues")
    if not isinstance(issues, list):
        raise CompareError("report: has no issues list (not a SkillSpector JSON report)")
    if len(issues) > MAX_REPORT_ISSUES:
        raise CompareError(f"report: more than {MAX_REPORT_ISSUES} issues")
    if not all(isinstance(issue, dict) for issue in issues):
        raise CompareError("report: every entry in issues must be an object")
    return issues


def compare(predicted: list[rc.Finding], report: dict, id_map: dict[str, str] | None = None) -> CompareResult:
    """Match predicted findings with the active issues of a scanner report.

    A finding's scanner id is id_map[rule_id] (see scanner_ids), else its own
    rule id; one issue matches at most one finding. First pass: scanner id,
    file and start line (the issue's location or any occurrence). Second
    pass: scanner id and file, for issues whose line differs or is missing
    (an issue without a file matches on scanner id alone); these count in
    line_differs. Suppressed issues are not compared. Missing or odd-typed
    optional fields are tolerated; a report that is not an object with an
    issues list of objects raises CompareError.
    """
    issues = _report_issues(report)
    key = id_map or {}
    by_sid: dict[str, list[int]] = {}
    for i, f in enumerate(predicted):
        by_sid.setdefault(key.get(f.rule_id) or f.rule_id, []).append(i)
    files = [_norm_file(f.file) for f in predicted]
    used = [False] * len(predicted)
    entries = []
    for issue in issues:
        sid = issue.get("id")
        entries.append((sid if isinstance(sid, str) and sid else None, _issue_locations(issue)))

    def take(candidates: list[int], ok) -> bool:
        for i in candidates:
            if not used[i] and ok(i):
                used[i] = True
                return True
        return False

    matched = line_differs = 0
    left = list(range(len(entries)))
    # Exact passes: every issue's primary location first, then any occurrence.
    for first_only in (True, False):
        still = []
        for n in left:
            sid, locs = entries[n]
            spots = {(file, line) for file, line in (locs[:1] if first_only else locs)
                     if file is not None and line is not None}
            if sid and spots and take(by_sid.get(sid, []),
                                      lambda i, spots=spots: (files[i], predicted[i].line) in spots):
                matched += 1
            else:
                still.append(n)
        left = still
    # Fallback pass: issues that name a file go first, so an issue without a
    # file cannot take a finding that a file-specific issue needs.
    known = {n: {file for file, _ in entries[n][1] if file is not None} for n in left}
    unmatched = []
    for n in sorted(left, key=lambda n: not known[n]):
        sid = entries[n][0]
        if sid and take(by_sid.get(sid, []), lambda i, files_ok=known[n]: not files_ok or files[i] in files_ok):
            matched += 1
            line_differs += 1
        else:
            unmatched.append(n)
    missed = [_issue_summary(issues[n]) for n in sorted(unmatched)]
    false_alarms = [f for i, f in enumerate(predicted) if not used[i]]
    return CompareResult(missed=missed, false_alarms=false_alarms, matched=matched, line_differs=line_differs)


def load_report(path: Path) -> dict:
    """A scanner JSON report from a file: bounded read; any problem is a CompareError."""
    # os.open/os.read rather than open(): the engine guard test forbids open() here.
    # O_NONBLOCK (POSIX) lets a FIFO open without waiting for a writer; fstat then rejects it.
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise CompareError("report: not a regular file")
            if info.st_size > MAX_REPORT_BYTES:
                raise CompareError(f"report: too large (limit {MAX_REPORT_BYTES} bytes)")
            chunks, total = [], 0
            while total <= MAX_REPORT_BYTES:
                chunk = os.read(fd, 1 << 16)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            data = b"".join(chunks)
        finally:
            os.close(fd)
    except OSError as exc:
        raise CompareError(f"report: cannot be read ({exc.strerror or exc})") from exc
    if len(data) > MAX_REPORT_BYTES:
        raise CompareError(f"report: too large (limit {MAX_REPORT_BYTES} bytes)")
    try:
        report = json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise CompareError(f"report: not valid JSON ({type(exc).__name__})") from exc
    _report_issues(report)
    return report


def _reported_score(report: dict) -> tuple[str, str]:
    risk = report.get("risk_assessment")
    risk = risk if isinstance(risk, dict) else {}
    value = risk.get("score")
    score = str(value) if type(value) is int else "unknown"
    band = risk.get("recommendation")
    return score, safe_text(band, 40) if isinstance(band, str) and band else "unknown"


def _report_version(report: dict) -> str:
    meta = report.get("metadata")
    version = meta.get("skillspector_version") if isinstance(meta, dict) else None
    parts = _version_parts(version)
    return "unknown" if parts is None else _dotted(parts)


def _suppressed(report: dict) -> int | None:
    value = report.get("suppressed_count")
    return value if type(value) is int and value >= 0 else None


def compare_to_dict(cmp: CompareResult, result: CheckResult, report: dict, rules: list[rc.Rule],
                    target: str) -> dict:
    levels = {r.id: r.evidence for r in rules}
    key = scanner_ids(rules)
    score, band = _reported_score(report)
    alarms = []
    for f in cmp.false_alarms:
        item = _finding_dict(f, levels)
        item["scanner_id"] = key.get(f.rule_id)
        alarms.append(item)
    return {
        "target": target,
        "report_version": _report_version(report),
        "reported_score": score,
        "reported_band": band,
        "predicted_score": result.score,
        "predicted_band": result.band,
        "suppressed_count": _suppressed(report),
        "matched": cmp.matched,
        "line_differs": cmp.line_differs,
        "missed": cmp.missed,
        "false_alarms": alarms,
        "skipped": [{"file": n, "reason": r} for n, r in result.skipped],
        "notes": [EXECUTABLE_MULTIPLIER_NOTE, COMPARE_NOTE],
    }


def _where(file: str | None, line: int | None) -> str:
    place = f"`{safe_text(file, 200)}`" if file else "(no file)"
    return place if line is None else f"{place}:{line}"


def render_compare(cmp: CompareResult, result: CheckResult, report: dict, rules: list[rc.Rule],
                   target: str) -> str:
    key = scanner_ids(rules)
    score, band = _reported_score(report)
    suppressed = _suppressed(report)
    differs = f" ({cmp.line_differs} on a different line)" if cmp.line_differs else ""
    out = [
        "# SkillSpector Reporter compare",
        "",
        f"Target: `{safe_text(target, 200)}`",
        (f"Report: SkillSpector {_report_version(report)}, "
         f"suppressed issues not compared: {'unknown' if suppressed is None else suppressed}"),
        f"Reported score: {score} / 100 ({band}); predicted score: {result.score} / 100 ({result.band})",
        f"Matched: {cmp.matched}{differs}",
        f"Missed (reported, not predicted): {len(cmp.missed)}",
        f"False alarms (predicted, not reported): {len(cmp.false_alarms)}",
    ]
    if cmp.missed:
        out += ["", "## Missed"]
        for m in cmp.missed:
            out.append(f"- {_where(m['file'], m['line'])}, {m['severity'] or 'unknown'}, "
                       f"{m['id'] or '(no id)'}: {m['finding']}")
    if cmp.false_alarms:
        out += ["", "## False alarms"]
        for f in cmp.false_alarms:
            sid = key.get(f.rule_id)
            cites = f" (scanner id {safe_text(sid)})" if sid else ""
            out.append(f"- {_where(f.file, f.line)}, {f.severity}, {safe_text(f.rule_id)}{cites}: "
                       f"{safe_text(f.message, 300)}")
    if result.skipped:
        out += ["", "## Not checked or partly checked"]
        out += [f"- `{safe_text(n, 200)}`: {safe_text(r, 300)}" for n, r in result.skipped]
    out += ["", EXECUTABLE_MULTIPLIER_NOTE, COMPARE_NOTE, ""]
    return "\n".join(out)
