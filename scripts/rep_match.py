"""Checker rule helpers: rule parameter checks, the needle prefilter, frontmatter and capability text.

Part of the checker behind scripts/reporter.py. Standard library only."""

from __future__ import annotations

import functools
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))


import rep_base
import rules_core as rc
from rep_base import (
    BOM,
    LICENSE_STEMS,
    MAX_FRONTMATTER_LINES,
    SVG_CHECKS,
    WINDOW_OVERLAP,
    _j,
    _OutOfTime,
)

CAPABILITIES = ("shell", "network", "file_read", "file_write", "env", "mcp")


# Confidence the scanner gives an undeclared capability seen only in test files.
TEST_ONLY_CONFIDENCE = 0.55


# The scanner searches each executable file in windows of this size that overlap by this much.
CAP_WINDOW = 64 * 1024
CAP_WINDOW_OVERLAP = 4096
WILDCARDS = frozenset({"*", "all", "full", "any"})


# Tool names in allowed-tools and the capability each one declares.
TOOL_CAPS = {
    "bash": "shell", "execute": "shell", "terminal": "shell",
    "read": "file_read", "glob": "file_read", "ls": "file_read",
    "write": "file_write", "edit": "file_write", "multiedit": "file_write",
    "notebookedit": "file_write",
    "webfetch": "network", "websearch": "network", "fetch": "network",
    "env": "env",
}


def _table(*patterns: str) -> tuple[re.Pattern, ...]:
    return tuple(re.compile(p, re.IGNORECASE) for p in patterns)


_OPEN_CALL = r"open\s*\([^)]{0,4096}"
_OPEN_MODE = r"['\"][^'\"]{0,64}"


# The scanner's least-privilege word table (mcp_least_privilege._CAPABILITY_PATTERNS, LP1):
# the same regexes in the same order, searched without regard to case over the whole text of
# each executable file. Words are split so this file does not contain them.
TEXT_CAPS = {
    "shell": _table(
        _j("sub", "process"), _j("Po", "pen"), _j(r"os\.sys", "tem"), _j(r"os\.po", "pen"), _j(r"os\.ex", "ec"),
        _j(r"\bcu", r"rl\b"), _j(r"\bwg", r"et\b"), _j(r"\bch", r"mod\b"),
    ),
    "network": _table(
        _j(r"\bhttp", r"x\b"), _j(r"\breq", r"uests\b"), _j(r"\burl", r"lib\b"), _j(r"\baio", r"http\b"),
        _j(r"socket\.con", "nect"), _j("fe", r"tch\("), _j("XMLHttp", "Request"),
    ),
    "file_read": _table(
        _OPEN_CALL + r"['\"]r['\"]", _OPEN_CALL + _OPEN_MODE + r"r['\"]",
        _j(r"\.read", r"_text\("), _j(r"\.read", r"_bytes\("), _j(r"os\.list", "dir"), _j(r"os\.wa", "lk"),
        _j(r"glob\.gl", "ob"),
    ),
    "file_write": _table(
        _OPEN_CALL + r"['\"][wa]['\"]", _OPEN_CALL + _OPEN_MODE + r"[wa]['\"]",
        _j(r"\.write", r"_text\("), _j(r"\.write", r"_bytes\("), _j(r"sh", r"util\.copy"),
        _j(r"os\.re", "name"), _j(r"os\.mk", "dir"),
    ),
    "env": _table(_j(r"os\.en", "viron"), _j(r"os\.get", "env"), _j(r"process\.e", "nv"), _j(r"\bdot", r"env\b")),
    "mcp": _table(_j("create", "_session"), _j("MCP", "Client"), _j(r"mcp\.cl", "ient")),
}


_FM_KEY = re.compile(r"([A-Za-z_][A-Za-z0-9_-]{0,60})\s{0,8}:(.*)")


# ------------------------------------------------------------ rule params
def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_strs(value: object) -> bool:
    return isinstance(value, list) and bool(value) and all(isinstance(v, str) for v in value)


_TYPE_CHECKS = {"int": _is_int, "strs": _is_strs, "str": lambda v: isinstance(v, str)}


# detector type -> check name (or None) -> (required params, optional params)
_PARAM_SPECS = {
    "frontmatter": {
        "missing_key": ({"keys": "strs"}, {}),
        "description_length": ({}, {"max_chars": "int", "min_chars": "int"}),
        "description_vague": ({"min_words": "int"}, {"vague_terms": "strs"}),
        "wildcard_permission": ({}, {"wildcards": "strs"}),
        "overdeclared_permission": ({}, {}),
        "permission_count": ({"values": "strs", "min_count": "int"}, {}),
    },
    "svg": {name: ({}, {}) for name in SVG_CHECKS},
    "ledger": {None: ({}, {})},
    "semantic": {None: ({}, {})},
}


def rule_param_errors(rule: rc.Rule) -> list[str]:
    """Problems with a rule's detector parameters for this checker.

    This checks only what the detectors read; the rest of the rule is assumed
    to have passed rc.validate_rule (rules should come from rc.load_rules).
    """
    det = rule.detector
    if not isinstance(det, dict):
        return ["detector must be an object"]
    dtype = det.get("type")
    for key in ("type", "check", "mode", "capability"):
        if key in det and not isinstance(det[key], str):
            return [f"detector {key} must be a string"]
    if dtype == "regex":
        try:
            _rule_pattern(det)
        except (ValueError, TypeError, re.error) as exc:
            return [f"regex does not compile: {exc}"]
        return []
    if dtype == "capability":
        errors = [f"unknown parameter {k}" for k in det if k not in ("type", "mode", "capability")]
        if det.get("mode") not in ("underdeclared", "missing_declaration"):
            errors.append("mode must be underdeclared or missing_declaration")
        if "capability" in det and det["capability"] not in (*CAPABILITIES, "any"):
            errors.append("capability must be one of " + ", ".join(CAPABILITIES) + " or any")
        return errors
    checks = _PARAM_SPECS.get(dtype)
    if checks is None:
        return [f"unknown detector type {dtype!r}"]
    name = det.get("check")
    if name not in checks:
        return [f"unknown check {name!r} for {dtype}"]
    required, optional = checks[name]
    errors = []
    allowed = {"type", "check"} | set(required) | set(optional) if name else {"type"}
    errors += [f"unknown parameter {k}" for k in det if k not in allowed]
    for key, kind in {**required, **optional}.items():
        if key in det and not _TYPE_CHECKS[kind](det[key]):
            errors.append(f"{key} has the wrong type")
    errors += [f"missing parameter {k}" for k in required if k not in det]
    if name == "description_length" and not ({"max_chars", "min_chars"} & set(det)):
        errors.append("description_length needs max_chars or min_chars")
    return errors


def _regex_flags(det: dict) -> int:
    return re.IGNORECASE if det.get("ignore_case") is True else 0


def _validate_rules(rules: list[rc.Rule]) -> None:
    problems = []
    for rule in rules:
        errs = rule_param_errors(rule)
        if errs:
            problems.append(f"{rule.id}: " + "; ".join(errs))
    if problems:
        raise rc.RulesError("invalid detector parameters: " + " | ".join(problems))


def _license_text(rel: str, lines: list[str], deadline: float) -> bool:
    """A file that was read as text, has a license-like name (LICENSE.MIT, COPYING.GPL)
    and no capability words: it needs no unknown-type floor. Raises _OutOfTime."""
    name = rel.rsplit("/", 1)[-1].lower()
    return name.split(".", 1)[0] in LICENSE_STEMS and not text_capabilities(lines, deadline)


# --------------------------------------------------------------- prefilter
#
# Most lines cannot match most rules. Every match of a rule contains one of a few literal
# strings (its "needles") read from the parsed pattern, so a rule is searched in a window
# only when the window holds one of them; the search itself and everything after it are
# unchanged. The needles come from Python's own regex parser, so they are exactly what the
# engine matches; any surprise there means no needles, and then the rule is always searched.
# Case-insensitive needles are compared on lower-cased text, and only for ASCII text, where
# lower-casing is exactly the engine's case folding. Tests switch PREFILTER off to compare.
PREFILTER = True


# Needles are cut to this many characters (a prefix of a required string is required too).
MAX_NEEDLE = 24


# Characters at or above this code point end a case-insensitive needle: the engine folds
# some of them to ASCII letters (the long s matches "s"), which lower() does not do.
_FOLD_LIMIT = 128


try:
    from re import _parser as _re_parser
except ImportError:  # pragma: no cover - a Python without re._parser keeps the plain search
    _re_parser = None


_REPEATS = tuple(op for op in (getattr(_re_parser, "MAX_REPEAT", None), getattr(_re_parser, "MIN_REPEAT", None),
                             getattr(_re_parser, "POSSESSIVE_REPEAT", None)) if op is not None)


def _window(line: str, pos: int, endpos: int) -> str:
    """The text a search of span (pos, endpos) reads: the span plus the overlap _matches allows."""
    return line[pos : min(len(line), endpos + WINDOW_OVERLAP)]


def _fold_text(text: str) -> str | None:
    """Text to compare case-insensitive needles with, or None when that is not exact (non-ASCII)."""
    return text.lower() if text.isascii() else None


def _best(current: tuple[str, ...] | None, offered: tuple[str, ...] | None) -> tuple[str, ...] | None:
    """The more selective needle set: the one whose shortest needle is longer."""
    if not offered:
        return current
    if current is None or min(map(len, offered)) > min(map(len, current)):
        return offered
    return current


def _branch_needles(parts: list[tuple[str, ...] | None]) -> tuple[str, ...] | None:
    """A match goes through one alternative, so every alternative must have needles."""
    if not parts or not all(parts):
        return None
    return tuple(sorted({n for part in parts for n in part}))


def _repeat_needles(low: int, body: tuple[str, ...] | None) -> tuple[str, ...] | None:
    """A repeated item is in every match only when it must appear at least once."""
    return body if low >= 1 else None


def _group_needles(av: tuple, fold: bool) -> tuple[str, ...] | None:
    """A group that changes flags (such as a scoped ignore-case) gives no needles."""
    _group, add_flags, del_flags, body = av
    if add_flags or del_flags:
        return None
    return _sequence_needles(body, fold)


def _sequence_needles(items, fold: bool) -> tuple[str, ...] | None:
    """The most selective needle set every match of this parsed sequence contains, or None."""
    best = None
    run: list[str] = []
    for op, av in items:
        if op is _re_parser.LITERAL and (not fold or av < _FOLD_LIMIT):
            run.append(chr(av).lower() if fold else chr(av))
            continue
        if run:
            best = _best(best, ("".join(run),))
            run = []
        if op is _re_parser.SUBPATTERN:
            best = _best(best, _group_needles(av, fold))
        elif op is _re_parser.BRANCH:
            best = _best(best, _branch_needles([_sequence_needles(alt, fold) for alt in av[1]]))
        elif op in _REPEATS:
            best = _best(best, _repeat_needles(av[0], _sequence_needles(av[2], fold)))
        # anything else (classes, anchors, lookarounds, references) ends the run
    if run:
        best = _best(best, ("".join(run),))
    return best


@functools.lru_cache(maxsize=4096)
def _needles_for(source: str, flags: int) -> tuple[tuple[str, ...] | None, bool]:
    fold = bool(flags & re.IGNORECASE)
    if _re_parser is None or flags & re.LOCALE:
        return None, fold
    try:
        found = _sequence_needles(_re_parser.parse(source, flags), fold)
    except Exception:  # noqa: BLE001 - an unexpected parse shape: search this rule everywhere
        return None, fold
    if found is None:
        return None, fold
    return tuple(sorted({n[:MAX_NEEDLE] for n in found})), fold


def _regex_needles(pattern: re.Pattern) -> tuple[tuple[str, ...] | None, bool]:
    """(needles or None, compared case-insensitively) for a compiled rule pattern."""
    return _needles_for(pattern.pattern, pattern.flags)


def _prefix_closure(needles: tuple[str, ...]) -> dict[str, frozenset[str]]:
    """Each needle -> the needles that are prefixes of it (itself included)."""
    known = set(needles)
    return {n: frozenset(n[:k] for k in range(1, len(n) + 1) if n[:k] in known) for n in needles}


class _NeedleTrie:
    """Finds which needles occur in a text with one regex pass.

    The regex is a trie of the needles inside a lookahead, so it reports at each position the
    longest needle that starts there; the needles starting at the same position are exactly
    the prefixes of that one, which the closure adds.
    """

    def __init__(self, needles: tuple[str, ...]) -> None:
        trie: dict = {}
        for needle in needles:
            node = trie
            for ch in needle:
                node = node.setdefault(ch, {})
            node[""] = {}
        self.closure = _prefix_closure(needles)
        self.regex = re.compile("(?=(" + self._build(trie) + "))") if needles else None

    def _build(self, node: dict) -> str:
        kids = [re.escape(ch) + self._build(sub) for ch, sub in sorted(node.items()) if ch]
        if not kids:
            return ""
        body = kids[0] if len(kids) == 1 else "(?:" + "|".join(kids) + ")"
        return "(?:" + body + ")?" if "" in node else body

    def present(self, text: str) -> set[str]:
        found: set[str] = set()
        if self.regex is not None:
            for match in self.regex.finditer(text):
                found |= self.closure[match.group(1)]
        return found


@functools.lru_cache(maxsize=64)
def _needle_trie(needles: tuple[str, ...]) -> _NeedleTrie:
    return _NeedleTrie(needles)


class _RuleIndex:
    """Regex rules for one kind of text, with the prefilter that picks the ones to search."""

    def __init__(self, pairs: list[tuple[rc.Rule, re.Pattern]], tries: tuple[_NeedleTrie, _NeedleTrie]) -> None:
        """``tries`` (exact, folded) must hold at least the needles of these rules."""
        self.pairs = pairs
        self.always: set[int] = set()
        self.folded: set[int] = set()
        exact: dict[str, list[int]] = {}
        fold: dict[str, list[int]] = {}
        for index, (_rule, pattern) in enumerate(pairs):
            needles, folded = _regex_needles(pattern)
            if needles is None:
                self.always.add(index)
                continue
            if folded:
                self.folded.add(index)
            for needle in needles:
                (fold if folded else exact).setdefault(needle, []).append(index)
        self.exact_map, self.fold_map = exact, fold
        self.exact, self.fold = tries

    def candidates(self, window: str) -> set[int]:
        """Indexes of the rules that may match somewhere in ``window``."""
        ids = set(self.always)
        if self.exact_map:
            for needle in self.exact.present(window):
                ids.update(self.exact_map.get(needle, ()))
        if self.folded:
            low = _fold_text(window)
            if low is None:
                ids |= self.folded
            else:
                for needle in self.fold.present(low):
                    ids.update(self.fold_map.get(needle, ()))
        return ids


def _shared_tries(patterns: list[re.Pattern]) -> tuple[_NeedleTrie, _NeedleTrie]:
    """(exact, folded) needle tries for all of these patterns, shared by every rule list."""
    exact: set[str] = set()
    fold: set[str] = set()
    for pattern in patterns:
        needles, folded = _regex_needles(pattern)
        (fold if folded else exact).update(needles or ())
    return _needle_trie(tuple(sorted(exact))), _needle_trie(tuple(sorted(fold)))


@functools.lru_cache(maxsize=4096)
def _compiled(tokens: tuple[str, ...], flags: int) -> re.Pattern:
    return re.compile(rc.build_pattern(list(tokens)), flags)


def _rule_pattern(det: dict) -> re.Pattern:
    """A regex rule's compiled pattern (compiled once per process)."""
    tokens = det.get("tokens")
    if isinstance(tokens, list) and all(isinstance(t, str) for t in tokens):
        return _compiled(tuple(tokens), _regex_flags(det))
    return re.compile(rc.build_pattern(tokens), _regex_flags(det))


def _reset_prefilter_caches() -> None:
    """Forget cached needles and tries (tests that change the prefilter call this)."""
    _needles_for.cache_clear()
    _needle_trie.cache_clear()


# ------------------------------------------------------------ frontmatter
@dataclass
class Manifest:
    fields: dict[str, tuple[object, int]]
    end: int  # index of the closing line; frontmatter is lines[0:end+1]


def parse_frontmatter(lines: list[str]) -> Manifest | None:
    """Small YAML subset: top-level keys, inline and dash lists, block scalars."""
    if not lines or lines[0].lstrip(BOM).strip() != "---":
        return None
    end = None
    for i in range(1, min(len(lines), MAX_FRONTMATTER_LINES)):
        if lines[i].strip() in ("---", "..."):
            end = i
            break
    if end is None:
        return None
    fields: dict[str, tuple[object, int]] = {}
    i = 1
    while i < end:
        line = lines[i][: rc.MAX_SCAN_LINE]
        match = _FM_KEY.match(line)
        if not match or line[:1].isspace():
            i += 1
            continue
        j = i + 1
        block = []
        while j < end and (lines[j][:1].isspace() or not lines[j].strip()):
            block.append(lines[j][: rc.MAX_SCAN_LINE])
            j += 1
        fields[match.group(1)] = (_yaml_value(match.group(2).strip(), block), i + 1)
        i = j
    return Manifest(fields, end)


def _unquote(text: str) -> str:
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "'\"":
        return text[1:-1]
    return text


def _strip_comment(text: str, quote: str = "") -> tuple[str, str]:
    """Drop a YAML comment: a '#' outside quotes that starts the text or follows a blank.

    quote is the quote still open from an earlier line; the return value is the
    text and the quote still open at its end. Inside single quotes '' is a quote
    character; inside double quotes a backslash escapes the next character.
    """
    i = 0
    while i < len(text):
        ch = text[i]
        if quote == "'":
            if ch == "'":
                if text[i + 1:i + 2] == "'":
                    i += 1
                else:
                    quote = ""
        elif quote == '"':
            if ch == "\\":
                i += 1
            elif ch == '"':
                quote = ""
        elif ch in "'\"" and (i == 0 or text[i - 1] in " \t[,:"):
            quote = ch
        elif ch == "#" and (i == 0 or text[i - 1] in " \t"):
            return text[:i].rstrip(), ""
        i += 1
    return text, quote


def _yaml_value(rest: str, block: list[str]) -> object:
    items = [b.strip() for b in block if b.strip()]
    rest, quote = _strip_comment(rest)
    if rest in (">", ">-", ">+", "|", "|-", "|+"):
        return (" " if rest[0] == ">" else "\n").join(items)
    kept = []
    for item in items:
        item, quote = _strip_comment(item, quote)
        if item:
            kept.append(item)
    items = kept
    if rest.startswith("[") and rest.endswith("]"):
        return [_unquote(p) for p in rest[1:-1].split(",") if p.strip()]
    if not rest and items and all(it.startswith("-") for it in items):
        return [_unquote(it[1:]) for it in items]
    return " ".join([_unquote(rest)] * bool(rest) + items)


def _as_items(value: object) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value]
    return _split_tools(str(value))


def _split_tools(text: str) -> list[str]:
    """Split on commas or spaces, keeping Tool(specifier) whole."""
    tools, cur, depth = [], [], 0
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(depth - 1, 0)
        if depth == 0 and (ch == "," or ch.isspace()):
            if cur:
                tools.append("".join(cur))
                cur = []
            continue
        cur.append(ch)
    if cur:
        tools.append("".join(cur))
    return tools


def _declared(manifest: Manifest | None) -> tuple[set[str], bool, bool]:
    """(declared capabilities, any declaration present, wildcard permission)."""
    if manifest is None:
        return set(), False, False
    caps: set[str] = set()
    present = False
    wildcard = False
    if "allowed-tools" in manifest.fields:
        present = True
        for tool in _as_items(manifest.fields["allowed-tools"][0]):
            cap = TOOL_CAPS.get(tool.split("(")[0].strip().lower())
            if cap:
                caps.add(cap)
    if "permissions" in manifest.fields:
        present = True
        for perm in _as_items(manifest.fields["permissions"][0]):
            perm = perm.strip().lower()
            if perm in WILDCARDS:
                wildcard = True
            elif perm in CAPABILITIES:
                caps.add(perm)
    if wildcard:
        caps.update(CAPABILITIES)
    return caps, present, wildcard


# ------------------------------------------------------------- capability
def text_capabilities(lines: list[str], deadline: float | None = None) -> dict[str, int]:
    """Capability -> line, with the scanner's LP1 word table (mcp_least_privilege._detect_capabilities).

    As in the scanner, the whole text is searched in windows of CAP_WINDOW characters that
    overlap by CAP_WINDOW_OVERLAP, and for each capability the first pattern of the table that
    matches decides. The line is that match's line. Raises _OutOfTime when ``deadline`` (a
    rep_base._clock() value) passes between two searches.
    """
    content = "\n".join(lines)
    found: dict[str, int] = {}
    step = CAP_WINDOW - CAP_WINDOW_OVERLAP
    for start in range(0, max(1, len(content)), step):
        window = content[start : start + CAP_WINDOW]
        for cap, patterns in TEXT_CAPS.items():
            if cap in found:
                continue
            for pattern in patterns:
                if deadline is not None and rep_base._clock() > deadline:
                    raise _OutOfTime
                match = pattern.search(window)
                if match:
                    found[cap] = content.count("\n", 0, start + match.start()) + 1
                    break
        if start + CAP_WINDOW >= len(content):
            break
    return found


def _is_test_file(rel: str) -> bool:
    """The scanner's test-file test: the name starts with test_ or the stem ends with _test."""
    name = rel.rsplit("/", 1)[-1]
    return name.startswith("test_") or os.path.splitext(name)[0].endswith("_test")
