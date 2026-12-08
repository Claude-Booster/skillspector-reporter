"""Checker engine: the per-file scan and the check() entry point.

Part of the checker behind scripts/reporter.py. Standard library only."""

from __future__ import annotations

import os
import re
import stat
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))


import rep_base
import rep_context
import rep_match
import rules_core as rc
from rep_base import (
    BOM,
    MAX_FRONTMATTER_LINES,
    MAX_LISTED,
    PATH_EXT,
    SVG_CHECKS,
    WINDOW_OVERLAP,
    CheckError,
    CheckResult,
    _decode,
    _ext,
    _first_match,
    _inside,
    _is_link,
    _lines,
    _matches,
    _OutOfTime,
    _read_bytes,
    _shebang,
    _spans,
    _walk,
    file_kind,
    may_hold_code,
    safe_text,
    scanner_executable,
)
from rep_context import (
    _PERMISSION_KEY,
    _SCANNER_ID_RE,
    _context_exempt,
    _excerpt,
    _FileText,
    _finding,
    _scanner_id,
    scanner_ids,
)
from rep_match import (
    CAPABILITIES,
    TEST_ONLY_CONFIDENCE,
    WILDCARDS,
    Manifest,
    _as_items,
    _declared,
    _is_test_file,
    _license_text,
    _NeedleTrie,
    _rule_pattern,
    _RuleIndex,
    _validate_rules,
    parse_frontmatter,
    text_capabilities,
)

FILE_TIME_BUDGET_SECONDS = 10.0
MAX_CONTINUED_LINES = 100  # most lines joined after trailing backslashes
CONTINUED_HEAD = 500  # characters kept from the end of the first line
RUN_TIME_BUDGET_SECONDS = 120.0


_LONE_CR = re.compile(r"\r(?!\n)")


_PATH_SPLIT = re.compile(r"[\s`'\"()<>\[\]{},;|*]+")
_PATH_TOKEN = re.compile(r"[\w.-]{1,120}(?:/[\w.-]{1,120}){0,20}/?")
_WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9'-]*")


class _Scan:
    """Mutable state for one check run."""

    def __init__(self, root: str, rules: list[rc.Rule]) -> None:
        self.root = root
        self.rules = rules
        self.findings: list[rc.Finding] = []
        self.skipped: list[tuple[str, str]] = []
        self.caveats: list[tuple[str, str]] = []
        self.partial: list[str] = []
        self.excluded_executable = False
        self.executables: list[str] = []
        self.exec_files: list[str] = []  # executable by the scanner's test (score multiplier)
        # (scanner id, file, line, matched text) -> index in findings: the scanner keeps one
        # finding per such key, so rules that mirror one scanner pattern report it once
        self._seen: dict[tuple[str, str, int, str], int] = {}
        self.caps: dict[str, dict[str, int]] = {}
        self.manifest: Manifest | None = None
        self.skill_lines: list[str] = []
        self.run_deadline = rep_base._clock() + RUN_TIME_BUDGET_SECONDS
        self.regex = [(r, _rule_pattern(r.detector)) for r in rules if r.detector.get("type") == "regex"]
        self.svg = [(r, SVG_CHECKS[r.detector["check"]]) for r in rules if r.detector.get("type") == "svg"]
        self._indexes: dict[frozenset[str], _RuleIndex] = {}
        self._tries: tuple[_NeedleTrie, _NeedleTrie] | None = None

    def rule_index(self, kinds: frozenset[str]) -> _RuleIndex:
        """The regex rules that apply to any of ``kinds``, in rule order (built once per kind set)."""
        if kinds not in self._indexes:
            if self._tries is None:
                self._tries = rep_match._shared_tries([p for _r, p in self.regex])
            pairs = [(r, p) for r, p in self.regex if kinds & set(r.applies_to)]
            self._indexes[kinds] = _RuleIndex(pairs, self._tries)
        return self._indexes[kinds]

    def by_type(self, dtype: str) -> list[rc.Rule]:
        return [r for r in self.rules if r.detector.get("type") == dtype]

    # -- per file

    def out_of_time(self) -> bool:
        return rep_base._clock() > self.run_deadline

    def file_deadline(self) -> float:
        """A new per-file deadline, never later than the run deadline."""
        return min(rep_base._clock() + FILE_TIME_BUDGET_SECONDS, self.run_deadline)

    def scan_file(self, rel: str, lines: list[str], kind: str, deadline: float, lone_cr: bool = False) -> bool:
        """Line search for one file; False when a time budget stopped it."""
        base = frozenset({"any", kind})
        if not self.permission_lines(rel, lines, deadline):
            return False
        fm_end = self.manifest.end if rel == "SKILL.md" and self.manifest else -1
        body = self.rule_index(base)
        head = self.rule_index(base | {"frontmatter"})
        svg = self.svg if kind == "svg" else []
        long_lines = []
        # the negation grammars look at the whole file around a match, as the scanner does
        text = _FileText(lines, lone_cr)
        for index, line in enumerate(lines):
            spans = _spans(len(line))
            if len(spans) > 1:
                long_lines.append(index + 1)
            rules = head if index <= fm_end else body
            # wanted[s]: the rules that may match in span s (None: all of them)
            wanted: list[set[int]] | None = None
            order = range(len(rules.pairs))
            if rep_match.PREFILTER:
                wanted = []
                for pos, endpos in spans:
                    if rep_base._clock() > deadline:
                        self._stop(rel, f"at line {index + 1}")
                        return False
                    wanted.append(rules.candidates(rep_match._window(line, pos, endpos)))
                order = sorted(set().union(*wanted))
            for number in order:
                rule, pattern = rules.pairs[number]
                for span, (pos, endpos) in enumerate(spans):
                    if wanted is not None and number not in wanted[span]:
                        continue
                    if rep_base._clock() > deadline:
                        self._stop(rel, f"at line {index + 1}")
                        return False
                    found = self._regex_line(rule, pattern, rel, index, text, pos, endpos, deadline)
                    if found is None:
                        self._stop(rel, f"at line {index + 1}")
                        return False
                    if found:
                        break
            if line.endswith("\\") and index + 1 < len(lines) and lines[index + 1].strip():
                self._continued(rel, index, text, rules, deadline)
            for rule, pattern in svg:
                for pos, endpos in spans:
                    if rep_base._clock() > deadline:
                        self._stop(rel, f"at line {index + 1}")
                        return False
                    match = _first_match(pattern, line, pos, endpos)
                    if match:
                        evidence = _excerpt(line, match.start(), match.end())
                        self.findings.append(_finding(rule, rel, index + 1, evidence))
                        break
        if long_lines:
            note = (
                f"{len(long_lines)} line(s) longer than {rc.MAX_SCAN_LINE} characters were checked in "
                f"overlapping windows of {rc.MAX_SCAN_LINE} characters (first at line {long_lines[0]}); "
                f"a single match longer than {WINDOW_OVERLAP} characters across a window edge can be missed"
            )
            self.caveats.append((rel, note))
        return True

    def _continued(self, rel: str, index: int, text: _FileText, rules: _RuleIndex, deadline: float) -> None:
        """Rules with ``"continuation": true`` on a command that goes on after a trailing backslash.

        The scanner reads a shell command whose line ends in a backslash as one command, so a
        flag on a later line belongs to the command that starts on this one. The following
        non-blank lines are joined (CRLF is already split off) and searched; a match must start
        on this line, and a rule that already fired on this line is not asked again.
        """
        # Column logic below (head is the line's tail, match.start() < len(head)) is only right for rules
        # that match a command start; P6/P9 column rules would be wrong if they opted in to continuation.
        lines = text.lines
        head = lines[index][-CONTINUED_HEAD:]
        parts, size, end = [head], len(head), index + 1
        while end < len(lines) and end - index < MAX_CONTINUED_LINES and size < rc.MAX_SCAN_LINE:
            if not (lines[end - 1].endswith("\\") and lines[end].strip()):
                break
            parts.append(lines[end])
            size += len(lines[end]) + 1
            end += 1
        joined = "\n".join(parts)[: rc.MAX_SCAN_LINE]
        first = len(head)
        for rule, pattern in rules.pairs:
            if rule.detector.get("continuation") is not True or rule.exempt_when_negated:
                continue
            if rep_base._clock() > deadline:
                self._stop(rel, f"at line {index + 1}")
                return
            match = _first_match(pattern, joined, 0, len(joined))
            if not match or match.start() >= first:
                continue
            if any(f.rule_id == rule.id and f.file == rel and f.line == index + 1 for f in self.findings):
                continue
            if not _context_exempt(_scanner_id(rule), rel, text, index, match):
                self._add_once(rule, _scanner_id(rule), rel, index, match)

    def _stop(self, rel: str, where: str) -> None:
        if rel not in self.partial:
            self.partial.append(rel)
        which = "run" if self.out_of_time() else "file"
        budget = RUN_TIME_BUDGET_SECONDS if which == "run" else FILE_TIME_BUDGET_SECONDS
        self.skipped.append((rel, f"{which} time budget of {budget} s reached {where}; partly checked"))

    def _regex_line(
        self,
        rule: rc.Rule,
        pattern: re.Pattern,
        rel: str,
        index: int,
        text: _FileText,
        pos: int,
        endpos: int,
        deadline: float | None = None,
    ) -> bool | None:
        """True when the rule fired on this span, False when not, None when the deadline passed
        between two exemption checks."""
        line = text.lines[index]
        sid = _scanner_id(rule)
        for match in _matches(pattern, line, pos, endpos):
            if rule.exempt_when_negated:
                base = text.offset(index)
                span = (base, base + len(line))
                if rep_context._scanner_negated(sid, text.content, base + match.start(), base + match.end(),
                                    span, rule.source, text.lone_cr):
                    if deadline is not None and rep_base._clock() > deadline:
                        return None
                    continue
            if _context_exempt(sid, rel, text, index, match):
                continue
            self._add_once(rule, sid, rel, index, match)
            return True
        return False

    def _add_once(self, rule: rc.Rule, sid: str, rel: str, index: int, match: re.Match) -> None:
        """Add a regex finding, keeping one per scanner id, file, line and matched text (the
        stronger one: higher severity, then higher confidence), as the scanner compacts them.
        A learned rule, or one whose source cites no scanner id, keys on its own id, so a
        learned hit never replaces or hides a shipped one (as in rules_core.score)."""
        new = _finding(rule, rel, index + 1, _excerpt(match.string, match.start(), match.end()))
        own = rc.is_learned_id(rule.id) or not (sid and _SCANNER_ID_RE.fullmatch(sid))
        key = (rule.id if own else sid, rel, index + 1, match.group(0))
        at = self._seen.get(key)
        if at is None:
            self._seen[key] = len(self.findings)
            self.findings.append(new)
            return
        old = self.findings[at]
        if (rc.SEVERITY_RANK[new.severity], -new.confidence) < (rc.SEVERITY_RANK[old.severity], -old.confidence):
            self.findings[at] = new

    def capabilities(self, rel: str, lines: list[str], deadline: float | None = None) -> None:
        """Capability pass for one executable file, under the per-file and run budgets."""
        deadline = self.run_deadline if deadline is None else min(deadline, self.run_deadline)
        self.executables.append(rel)
        self.caps[rel] = {}
        if rep_base._clock() > deadline:
            self._stop(rel, "before the capability check")
            return
        try:
            self.caps[rel] = text_capabilities(lines, deadline)
        except _OutOfTime:
            self._stop(rel, "during the capability check")

    # -- whole skill

    def manifest_rules(self) -> None:
        declared, present, wildcard = _declared(self.manifest)
        fields = self.manifest.fields if self.manifest else {}
        for rule in self.by_type("frontmatter"):
            det = rule.detector
            check = det["check"]
            if check == "missing_key":
                if not any(k in fields for k in det["keys"]):
                    names = ", ".join(det["keys"])
                    self.findings.append(_finding(rule, "SKILL.md", 1, "", f"{rule.why} (missing: {names})"))
            elif check in ("description_length", "description_vague"):
                self._description(rule, fields)
            elif check == "wildcard_permission" and self.executables and "permissions" in fields:
                marks = {w.lower() for w in det.get("wildcards", WILDCARDS)}
                value, line = fields["permissions"]
                hits = [p for p in _as_items(value) if p.strip().lower() in marks]
                if hits:
                    self.findings.append(_finding(rule, "SKILL.md", line, safe_text(", ".join(hits), 80)))
            elif check == "overdeclared_permission" and self.executables and "permissions" in fields:
                value, line = fields["permissions"]
                used = {c for caps in self.caps.values() for c in caps}
                for perm in _as_items(value):
                    perm = perm.strip().lower()
                    if perm in CAPABILITIES and perm not in used:
                        msg = f"{rule.why} (declared but not used: {perm})"
                        self.findings.append(_finding(rule, "SKILL.md", line, perm, msg))
        if self.manifest is None or not self.executables:
            return  # capability rules need a manifest and an executable component
        for rule in self.by_type("capability"):
            wanted = rule.detector.get("capability", "any")
            if rule.detector["mode"] == "missing_declaration":
                used = {c for caps in self.caps.values() for c in caps if wanted in ("any", c)}
                if not present and used:
                    msg = f"{rule.why} (detected: {', '.join(sorted(used))})"
                    self.findings.append(_finding(rule, "SKILL.md", 1, "", msg))
                continue
            if not present or wildcard:
                continue
            # as the scanner: one finding per capability, at the first file that has it, with
            # a lower confidence when only test files have it
            in_code: set[str] = set()
            in_tests: set[str] = set()
            for rel in self.executables:
                (in_tests if _is_test_file(rel) else in_code).update(self.caps.get(rel, {}))
            for cap in sorted(in_code | in_tests):
                if wanted not in ("any", cap) or cap in declared:
                    continue
                rel = next(r for r in self.executables if cap in self.caps.get(r, {}))
                msg = f"{rule.why} (capability {cap} is not declared)"
                conf = TEST_ONLY_CONFIDENCE if cap not in in_code else None
                self.findings.append(_finding(rule, rel, self.caps[rel][cap], cap, msg, conf))

    def permission_lines(self, rel: str, lines: list[str], deadline: float | None = None) -> bool:
        """permission_count rules: the scanner's one-line PE1 pattern runs on every file, so
        any line with a "permission(s):" key that names the values at least min_count times
        after the key fires (a block list on the lines below is not read). Long lines are read
        in the same overlapping windows as the regex pass. False when a time budget stopped it."""
        deadline = self.run_deadline if deadline is None else min(deadline, self.run_deadline)
        for rule in self.by_type("frontmatter"):
            det = rule.detector
            if det["check"] != "permission_count":
                continue
            words = sorted({v.lower() for v in det["values"] if v}, key=len, reverse=True)
            if not words:
                continue
            wanted = re.compile("|".join(re.escape(w) for w in words), re.IGNORECASE)
            for index, line in enumerate(lines):
                if rep_base._clock() > deadline:
                    self._stop(rel, f"at line {index + 1}")
                    return False
                for pos, endpos in _spans(len(line)):
                    window = rep_match._window(line, pos, endpos)
                    key = _PERMISSION_KEY.search(window)
                    if key and len(wanted.findall(window, key.end())) >= det["min_count"]:
                        self.findings.append(_finding(rule, rel, index + 1, safe_text(window.strip(), 80)))
                        break
        return True

    def _description(self, rule: rc.Rule, fields: dict) -> None:
        if "description" not in fields:
            return
        value, line = fields["description"]
        text = " ".join(_as_items(value)) if isinstance(value, list) else str(value)
        det = rule.detector
        if det["check"] == "description_length":
            too_long = "max_chars" in det and len(text) > det["max_chars"]
            too_short = "min_chars" in det and len(text) < det["min_chars"]
            if too_long or too_short:
                msg = f"{rule.why} (description is {len(text)} characters)"
                self.findings.append(_finding(rule, "SKILL.md", line, safe_text(text, 80), msg))
            return
        vague = {t.lower() for t in det.get("vague_terms", [])}
        words = [w for w in _WORD.findall(text[: rc.MAX_SCAN_LINE]) if w.lower() not in vague]
        if len(words) < det["min_words"]:
            msg = f"{rule.why} ({len(words)} specific words)"
            self.findings.append(_finding(rule, "SKILL.md", line, safe_text(text, 80), msg))

    def ledger(self) -> None:
        rules = self.by_type("ledger")
        if not rules:
            return
        ids = ", ".join(r.id for r in rules)
        start = self.manifest.end + 1 if self.manifest else 0
        in_fence = False
        seen: set[str] = set()
        for number, raw in enumerate(self.skill_lines[start:], start + 1):
            if self.out_of_time():
                self.partial.append("SKILL.md")
                note = f"run time budget of {RUN_TIME_BUDGET_SECONDS} s reached; path check stopped at line {number}"
                self.skipped.append(("SKILL.md", note))
                return
            line = raw[: rc.MAX_SCAN_LINE]
            if line.lstrip().startswith(("```", "~~~")):
                in_fence = not in_fence
                continue
            if in_fence or line.startswith(("    ", "\t")):
                continue
            for token in _PATH_SPLIT.split(line):
                token = token.rstrip(".:!?")
                token = token.removeprefix("./")
                if token in seen or not _looks_like_path(token):
                    continue
                seen.add(token)
                target = os.path.normpath(os.path.join(self.root, token))
                if not _inside(target, self.root):
                    why = "points outside the skill folder"
                else:
                    state = _resolve_without_links(self.root, target)
                    if state == "found":
                        continue
                    why = ("goes through a link or junction (not followed)" if state == "link"
                           else "does not resolve to a file in the skill folder")
                note = f"{ids}: path on line {number} {why}: {safe_text(token, 120)} (caveat, not scored)"
                self.caveats.append(("SKILL.md", note))


def _resolve_without_links(root: str, target: str) -> str:
    """'found', 'missing' or 'link': walks the path one part at a time with lstat only."""
    current = root
    for part in os.path.relpath(target, root).split(os.sep):
        if part in ("", "."):
            continue
        current = os.path.join(current, part)
        try:
            info = os.lstat(current)
        except OSError:
            return "missing"
        if _is_link(info):
            return "link"
    return "found"


def _looks_like_path(token: str) -> bool:
    if not token or "://" in token or token[0] in "/~$#-@" or not _PATH_TOKEN.fullmatch(token):
        return False
    if not any(c.isalpha() for c in token):
        return False
    if token.endswith("/"):
        return "/" in token[:-1] or len(token) > 1
    last = token.rsplit("/", 1)[-1]
    return "." in last and last.rsplit(".", 1)[1].lower() in PATH_EXT


def _cap_list(items: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Keep report lists bounded: the first MAX_LISTED entries plus a count line."""
    if len(items) <= MAX_LISTED:
        return items
    return [*items[:MAX_LISTED], ("(more)", f"{len(items) - MAX_LISTED} more entries not listed")]


def check(target: Path, rules: list[rc.Rule]) -> CheckResult:
    """Apply rules to a skill folder. Reads only.

    The rules must come from rc.load_rules (or otherwise have passed
    rc.validate_rule, including the regex safety check); this function only
    re-checks the detector parameters it reads and raises RulesError for those.
    """
    _validate_rules(rules)
    try:
        root = os.path.realpath(os.fspath(target))
        if not stat.S_ISDIR(os.stat(root).st_mode):
            raise CheckError("target is not a folder")
    except (OSError, ValueError) as exc:
        raise CheckError(f"target folder cannot be opened ({safe_text(exc, 200)})") from exc
    try:
        info = os.lstat(os.path.join(root, "SKILL.md"))
    except (OSError, ValueError) as exc:
        raise CheckError("no SKILL.md in the target folder; nothing was checked") from exc
    data, reason = _read_bytes(os.path.join(root, "SKILL.md"), info, root)
    if data is None:
        raise CheckError(f"SKILL.md cannot be checked: {reason}")
    if _decode(data, "SKILL.md")[0] is None:
        raise CheckError("SKILL.md cannot be checked: binary file")

    scan = _Scan(root, rules)
    files, unchecked = _walk(root)
    if not any(rel == "SKILL.md" for rel, _path, _info in files):
        # a case-insensitive file system may list it as skill.md; always check it first
        files = [f for f in files if f[0].lower() != "skill.md"]
        files.insert(0, ("SKILL.md", os.path.join(root, "SKILL.md"), info))
    for number, (rel, path, info) in enumerate(files):
        if scan.out_of_time():
            note = f"run time budget of {RUN_TIME_BUDGET_SECONDS} s reached; not checked"
            scan.skipped.extend((name, note) for name, _p, _i in files[number:])
            scan.partial.extend(name for name, _p, _i in files[number:])
            break
        data, reason = _read_bytes(path, info, root)
        text, note = _decode(data, rel) if data is not None else (None, reason)
        if text is None:
            unchecked.add(rel, note)
            continue
        if note:
            scan.caveats.append((rel, note))
        lines = _lines(text)
        if scanner_executable(rel, data, info.st_mode, lines):
            scan.exec_files.append(rel)
        deadline = scan.file_deadline()
        kind = "code" if _shebang(text) else file_kind(rel)
        if kind == "other" and not _ext(rel):
            # an extensionless script (or a name like ".py") without a shebang:
            # it is code when the capability word list finds anything in it
            try:
                if text_capabilities(lines, deadline):
                    kind = "code"
            except _OutOfTime:
                scan._stop(rel, "while deciding whether it is code")
                scan.executables.append(rel)
                continue
        if kind == "other" and _ext(rel) and may_hold_code(rel):
            try:
                benign_license = _license_text(rel, lines, deadline)
            except _OutOfTime:
                benign_license = False
            if not benign_license:
                unchecked.add(rel, "unknown file type, text was searched but its capabilities cannot be checked")
        if rel == "SKILL.md":
            scan.manifest = parse_frontmatter(lines)
            scan.skill_lines = lines
            if scan.manifest is None and lines and lines[0].lstrip(BOM).strip() == "---":
                note = f"frontmatter is not closed within {MAX_FRONTMATTER_LINES} lines; treated as missing"
                scan.caveats.append((rel, note))
        finished = scan.scan_file(rel, lines, kind, deadline, _LONE_CR.search(text) is not None)
        if kind == "code":
            # the scanner searches executable files only for capabilities, not SKILL.md
            if finished:
                scan.capabilities(rel, lines, deadline)
            else:
                scan.executables.append(rel)
    scan.manifest_rules()
    scan.ledger()

    scan.skipped = unchecked.skipped + scan.skipped
    scan.caveats = unchecked.caveats + scan.caveats
    scan.excluded_executable = unchecked.floor
    findings = sorted(scan.findings, key=lambda f: (f.file, f.line, f.rule_id))
    floor = scan.excluded_executable or bool(scan.partial)
    value, band = rc.score(findings, excluded_executable=floor, decay_key=scanner_ids(rules),
                           executable_files=frozenset(scan.exec_files))
    return CheckResult(
        findings=findings,
        skipped=_cap_list(scan.skipped),
        score=value,
        band=band,
        rules_total=len(rules),
        partial=scan.partial,
        caveats=_cap_list(scan.caveats),
        excluded_executable=scan.excluded_executable,
        floor_applied=floor,
        learned_total=sum(1 for r in rules if r.id.startswith("LRN-")),
        executable_files=sorted(scan.exec_files),
    )
