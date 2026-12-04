"""Checker output: Markdown and JSON reports, the freshness line, the guide and status text.

Part of the checker behind scripts/reporter.py. Standard library only."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))


import rules_core as rc
from rep_base import EVIDENCE_CHARS, MAX_META_BYTES, CheckResult, _read_bytes, safe_text
from rep_context import scanner_ids

# ------------------------------------------------------------------ output
DISCLAIMER = (
    "This is a prediction from text rules; SkillSpector was not run. "
    "No predicted findings is not a guarantee of a clean scan."
)


def _finding_dict(f: rc.Finding, levels: dict[str, str]) -> dict:
    return {
        "rule_id": f.rule_id,
        "severity": f.severity,
        "evidence_level": levels.get(f.rule_id, "unknown"),
        "file": f.file,
        "line": f.line,
        "evidence": f.evidence,
        "message": f.message,
        "fix": f.fix,
        "confidence": f.confidence,
    }


def result_to_dict(result: CheckResult, rules: list[rc.Rule], target: str, freshness: str | None = None) -> dict:
    levels = {r.id: r.evidence for r in rules}
    out = {
        "target": target,
        "score": result.score,
        "band": result.band,
        "rules_total": result.rules_total,
        "learned_total": result.learned_total,
        "excluded_executable": result.excluded_executable,
        "floor_applied": result.floor_applied,
        "findings": [_finding_dict(f, levels) for f in result.findings],
        "skipped": [{"file": n, "reason": r} for n, r in result.skipped],
        "partial": list(result.partial),
        "caveats": [{"file": n, "note": r} for n, r in result.caveats],
        "disclaimer": DISCLAIMER,
    }
    if freshness is not None:
        out["freshness"] = freshness
    return out


def fix_order(findings: list[rc.Finding], rules: list[rc.Rule],
              executable_files: frozenset[str] | set[str] | list[str] = ()) -> list[tuple[str, int, int, rc.Finding]]:
    """(label, points, hits, first finding) per scanner id, most points first.

    Hits decay per scanner id, so rules that share one are grouped; the label
    names the scanner id and the rule ids in the group. Points include the
    executable-file multiplier for hits in executable_files.
    """
    key = scanner_ids(rules)
    exe = frozenset(executable_files)
    groups: dict[str, list[rc.Finding]] = {}
    for f in findings:
        groups.setdefault(key.get(f.rule_id) or f.rule_id, []).append(f)
    order = []
    for sid, hits in groups.items():
        rids = sorted({f.rule_id for f in hits})
        label = sid if rids == [sid] else f"{sid} ({', '.join(rids)})"
        top = min(hits, key=lambda f: rc.SEVERITY_RANK[f.severity])  # first hit of the highest severity
        order.append((label, rc.score(hits, decay_key=key, executable_files=exe)[0], len(hits), top))
    return sorted(order, key=lambda item: (-item[1], item[0]))


def render_markdown(result: CheckResult, rules: list[rc.Rule], target: str, freshness: str | None = None) -> str:
    levels = {r.id: r.evidence for r in rules}
    out = [
        "# SkillSpector Reporter check",
        "",
        f"Target: `{safe_text(target, 200)}`",
        f"Predicted risk score: {result.score} / 100 ({result.band})",
        f"Rules checked: {result.rules_total} ({result.learned_total} learned)",
    ]
    if freshness is not None:
        out.append(safe_text(freshness, 400))
    if result.floor_applied:
        out.append("Score floor of 51 applied: an executable file was not checked or a file was only partly checked.")
    if not result.findings and result.floor_applied:
        incomplete = (
            "Result: check incomplete. No findings in the parts that were checked, but some files "
            "were not checked or only partly checked (see below), so the floor score applies."
        )
        out += ["", incomplete]
    elif not result.findings:
        out += ["", "Result: no predicted findings."]
    else:
        out += ["", f"## Findings ({len(result.findings)})"]
        current = None
        for f in result.findings:
            if f.file != current:
                current = f.file
                out += ["", f"### `{safe_text(f.file, 200)}`"]
            level = safe_text(levels.get(f.rule_id, "unknown"))
            out.append(f"- line {f.line}, {f.severity}, {safe_text(f.rule_id)} ({level}, confidence "
                       f"{f.confidence:g}): {safe_text(f.message, 600)}")
            if f.evidence:
                out.append(f"  - matched: `{safe_text(f.evidence, EVIDENCE_CHARS + 3)}`")
            out.append(f"  - fix: {safe_text(f.fix, 600)}")
        out += ["", "## Fix order (most points first)"]
        order = fix_order(result.findings, rules, result.executable_files)
        for number, (rid, points, hits, first) in enumerate(order, 1):
            out.append(f"{number}. {safe_text(rid)} ({first.severity}): {hits} hit(s), about {points} "
                       f"point(s). {safe_text(first.fix, 600)}")
    if result.skipped:
        out += ["", "## Not checked or partly checked"]
        out += [f"- `{safe_text(n, 200)}`: {safe_text(r, 300)}" for n, r in result.skipped]
    if result.caveats:
        out += ["", "## Caveats (not scored)"]
        out += [f"- `{safe_text(n, 200)}`: {safe_text(r, 400)}" for n, r in result.caveats]
    out += ["", DISCLAIMER, ""]
    return "\n".join(out)


# -------------------------------------------------------------- freshness
_FRESH_VERSION = re.compile(r"v?(\d{1,9}(?:\.\d{1,9}){0,9})", re.ASCII)
_FRESH_DATE = re.compile(r"\d{4}-\d{2}-\d{2}", re.ASCII)
_VERSION_LEVELS = ("major", "minor", "patch")


def _version_parts(value: object) -> tuple[int, ...] | None:
    if not isinstance(value, str) or len(value) > 120:
        return None
    m = _FRESH_VERSION.fullmatch(value.strip(" \t"))
    return tuple(int(p) for p in m.group(1).split(".")) if m else None


def _dotted(parts: tuple[int, ...]) -> str:
    return ".".join(str(p) for p in parts)


def freshness_line(meta: dict | None, latest: str | None) -> str:
    """The "Rules freshness" line of a check report. Pure; never guesses.

    meta is rules/meta.json (any value is tolerated); latest is the newest
    SkillSpector version Claude read from the releases page, or None. The
    result ends in "current", "N <major|minor|patch> version(s) behind" or
    "latest version unknown". Only parsed version numbers and a YYYY-MM-DD
    date are echoed, never raw input.
    """
    built = _version_parts(meta.get("built_against")) if isinstance(meta, dict) else None
    seen = _version_parts(latest)
    if built is None:
        head = "Rules freshness: built-against version unknown"
    else:
        verified = meta.get("verified")
        when = f" (verified {verified})" if isinstance(verified, str) and _FRESH_DATE.fullmatch(verified) else ""
        head = f"Rules freshness: built against SkillSpector {_dotted(built)}{when}"
    if seen is None:
        return f"{head}; latest version unknown."
    if built is None:
        return f"{head}; latest is {_dotted(seen)}."
    width = max(len(built), len(seen))
    a = built + (0,) * (width - len(built))
    b = seen + (0,) * (width - len(seen))
    if a == b:
        return f"{head}; latest is {_dotted(seen)}: current."
    if b < a:
        return f"{head}; latest seen is {_dotted(seen)}, older than the rules: latest version unknown."
    i = next(k for k in range(width) if a[k] != b[k])
    n = b[i] - a[i]
    level = _VERSION_LEVELS[i] if i < len(_VERSION_LEVELS) else "build"
    return f"{head}; latest is {_dotted(seen)}: {n} {level} version{'' if n == 1 else 's'} behind."


def _meta_or_none(rules_dir: Path) -> dict | None:
    """meta.json for the freshness line; a bad file reads as unknown, not an error."""
    try:
        return read_meta(rules_dir)
    except rc.RulesError:
        return None


# ------------------------------------------------------------------- guide
_GUIDE_GENERATED = (
    "This file is generated from rules/rules.json by `python scripts/reporter.py guide`. "
    "Edits by hand are lost; change the rules and regenerate it instead."
)
_GUIDE_INTRO = (
    "Each entry gives the rule id, the severity, the evidence level, the confidence and the "
    "scanner id it mirrors, then why the scanner flags the pattern and the rewrite that "
    "clears it. Evidence levels: documented (stated in the official docs), source (read in "
    "the scanner source), inferred (derived from structure or scan results, lower "
    "confidence). The patterns themselves are kept in the rules file only, in split form."
)


def render_guide(rules: list[rc.Rule]) -> str:
    """The authoring guide (references/authoring-guide.md) as Markdown text.

    Pure and deterministic: categories sorted by name, rules by id, printable
    ASCII only (safe_text), LF line breaks, one final newline.
    """
    by_category: dict[str, list[rc.Rule]] = {}
    for rule in rules:
        by_category.setdefault(rule.category, []).append(rule)
    sids = scanner_ids(rules)
    levels: dict[str, int] = {}
    for rule in rules:
        levels[rule.evidence] = levels.get(rule.evidence, 0) + 1
    counts = ", ".join(f"{safe_text(level, 20)} {levels[level]}" for level in sorted(levels))
    out = [
        "# Authoring guide: what SkillSpector flags and what to write instead",
        "",
        _GUIDE_GENERATED,
        "",
        f"Rules: {len(rules)} in {len(by_category)} categories. Evidence levels: {counts}.",
        "",
        _GUIDE_INTRO,
    ]
    for category in sorted(by_category):
        group = sorted(by_category[category], key=lambda r: r.id)
        noun = "rule" if len(group) == 1 else "rules"
        out += ["", f"## {safe_text(category, 80)} ({len(group)} {noun})"]
        for rule in group:
            sid = safe_text(sids.get(rule.id) or "none", 20)
            head = (f"### {safe_text(rule.id, 40)} ({safe_text(rule.severity, 20)}, evidence "
                    f"{safe_text(rule.evidence, 20)}, confidence {rule.confidence:g}, scanner id {sid})")
            out += [
                "",
                head,
                "",
                f"- Why it is flagged: {safe_text(rule.why, 600)}",
                f"- Do instead: {safe_text(rule.fix, 600)}",
            ]
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------- CLI
def read_meta(rules_dir: Path) -> dict | None:
    """rules/meta.json as a dict, None when absent; malformed raises RulesError."""
    path = Path(rules_dir) / "meta.json"
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise rc.RulesError(f"meta.json: cannot be inspected ({exc.strerror})") from exc
    data, reason = _read_bytes(os.fspath(path), info, os.path.realpath(rules_dir))
    if data is None or info.st_size > MAX_META_BYTES:
        raise rc.RulesError(f"meta.json: {reason or 'too large'}")
    try:
        meta = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise rc.RulesError(f"meta.json: not valid JSON ({exc})") from exc
    if not isinstance(meta, dict):
        raise rc.RulesError("meta.json: must be an object")
    return meta


def status_text(rules: list[rc.Rule], meta: dict | None) -> str:
    counts = {level: 0 for level in rc.EVIDENCE_LEVELS}
    for rule in rules:
        counts[rule.evidence] = counts.get(rule.evidence, 0) + 1
    learned = sum(1 for r in rules if r.id.startswith("LRN-"))
    by_level = ", ".join(f"{level}: {n}" for level, n in counts.items())
    built = (meta or {}).get("built_against")
    verified = (meta or {}).get("verified")
    if isinstance(built, str) and built:
        when = f" (verified {safe_text(verified, 40)})" if isinstance(verified, str) and verified else ""
        against = f"SkillSpector {safe_text(built, 40)}{when}"
    else:
        against = "unknown (rules/meta.json missing or has no built_against)"
    return "\n".join([
        f"Rules: {len(rules)} ({by_level})",
        f"Learned rules: {learned}",
        f"Built against: {against}",
        "",
    ])
