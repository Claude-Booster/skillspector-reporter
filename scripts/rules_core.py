"""Pure rule model, validation, scoring and version helpers.

Standard library only. No process, network or file-write code lives here:
the only I/O is reading the rules JSON files and meta.json in ``load_rules``.
"""

from __future__ import annotations

import functools
import hashlib
import json
import math
import re
import stat
import string
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
SEVERITY_WEIGHTS = {"CRITICAL": 50, "HIGH": 25, "MEDIUM": 10, "LOW": 5}
HIT_WEIGHTS = (1.0, 0.5, 0.25)
# The scanner scores a hit in an executable file this many times (nodes/report.py).
EXECUTABLE_MULTIPLIER = 1.3
EVIDENCE_LEVELS = ("documented", "source", "inferred", "learned")
APPLIES_TO = ("markdown", "code", "frontmatter", "svg", "any")
DETECTOR_TYPES = ("regex", "frontmatter", "capability", "ledger", "svg", "semantic")
ALLOWED_HOSTS = ("docs.nvidia.com", "github.com", "raw.githubusercontent.com")

MAX_TEXT = 400
MAX_REGEX_LEN = 300
MAX_TOKENS = 64
MAX_TOKEN_LEN = 300
MAX_RULES_FILE_BYTES = 2 * 1024 * 1024
MAX_META_FILE_BYTES = 64 * 1024
# CPU seconds one probe search may take (best of PROBE_ATTEMPTS tries).
PROBE_BUDGET_SECONDS = 0.5
PROBE_ATTEMPTS = 3
# Bump when the safe-regex checks or the probe change: a hash recorded by an
# older version then no longer lets the loader skip the probe.
PROBE_VERSION = 1
# Longest line (characters) the checker searches; see is_safe_regex.
MAX_SCAN_LINE = 2000
RAW_PREFIX = "re:"

RULE_KEYS = (
    "id",
    "category",
    "severity",
    "evidence",
    "applies_to",
    "exempt_when_negated",
    "detector",
    "why",
    "fix",
    "source",
    "confidence",
)
_ID_RE = re.compile(r"(?!LRN-)[A-Z][A-Z0-9_-]{0,22}[A-Z0-9]")
_LEARNED_ID_RE = re.compile(r"LRN-[1-9][0-9]{0,5}")
_URL_HOST_RE = re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://([^/\s:?#]+)")
_VERSION_CORE = r"\d{1,9}(?:\.\d{1,9}){0,9}"
_TAG_LINK_RE = re.compile(r"/releases/tag/v?(" + _VERSION_CORE + r")(?![\w+-])(?!\.\w)")
_VERSION_RE = re.compile(r"v?(" + _VERSION_CORE + r")")


def is_learned_id(rule_id: str) -> bool:
    """True for a learned rule id (LRN-n)."""
    return bool(_LEARNED_ID_RE.fullmatch(rule_id))


class RulesError(Exception):
    """A rules file is missing, unreadable, malformed or invalid."""


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    severity: str
    evidence: str
    applies_to: tuple[str, ...]
    exempt_when_negated: bool
    detector: dict
    why: str
    fix: str
    source: str
    confidence: float


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    file: str
    line: int
    evidence: str
    message: str
    fix: str
    confidence: float


# ---------------------------------------------------------------- patterns


def build_pattern(tokens: list[str]) -> str:
    """Join pattern tokens into one regex source string.

    A token starting with ``re:`` is a raw regex piece (the text after the
    prefix). Every other token is a literal and is passed through re.escape.
    """
    if not isinstance(tokens, list) or not tokens:
        raise ValueError("tokens must be a non-empty list")
    parts = []
    for token in tokens:
        if not isinstance(token, str):
            raise TypeError("every token must be a string")
        if token.startswith(RAW_PREFIX):
            parts.append(token[len(RAW_PREFIX):])
        else:
            parts.append(re.escape(token))
    return "".join(parts)


_QUANT_RE = re.compile(r"\{(\d+)\}|\{(\d*),(\d*)\}")
_MAX_BOUNDED_REPEAT = 16
_MAX_ALTERNATION_REPEAT = 4
_MAX_QUANTIFIERS = 8
_MAX_UNBOUNDED = 4
_MAX_DEPTH = 4
_MAX_CHAIN = 2
_MAX_STATES = 256
_MAX_BRANCHES = 256
_MAX_BRANCHES_QUADRATIC = 8
_INF = 10**9
_CLASS_ESCAPES = frozenset("sSdDwW")
_ZERO_ESCAPES = frozenset("bB")
_PUNCT_ESCAPES = frozenset(".-/:_|()[]{}*+?^$\\\"',;=#%&~!@< ")
_ALLOWED_ESCAPES = _CLASS_ESCAPES | _ZERO_ESCAPES | _PUNCT_ESCAPES
_GROUP_OPENERS = {"(?:": "group", "(?=": "look", "(?!": "look"}
# Characters outside ASCII that matter for overlap tests and probes: next
# line, no-break and other spaces, letters with case quirks, a non-ASCII
# digit, non-ASCII symbols and punctuation.
_SAMPLE_EXTRA = (
    "\x85\xa0\u00e9\u03b3\u0393\u017f\u212a\u0130\u0131\u0663\u2003\u3000"
    "\u00a7\u00ab\u20ac\u2014"
)
_EXTRA_PROBE_CHARS = string.punctuation + " \n" + _SAMPLE_EXTRA


class _Unsafe(Exception):
    """Raised by the structure parser when a pattern is not accepted."""


class _Node:
    """One regex item with its repeat range.

    kind is "atom" (one character position: literal, class, escape or dot),
    "zero" (anchor or word boundary), "group" or "look" (lookahead).
    """

    def __init__(self, kind: str, src: str, alts: list[list[_Node]] | None = None) -> None:
        self.kind = kind
        self.src = src
        self.alts = alts
        self.low = 1
        self.high = 1

    @property
    def quantified(self) -> bool:
        return (self.low, self.high) != (1, 1)


def _is_plain_ascii(ch: str) -> bool:
    return " " <= ch <= "~"


def _check_escape(pattern: str, pos: int) -> str:
    nxt = pattern[pos + 1 : pos + 2]
    if not nxt or nxt not in _ALLOWED_ESCAPES:
        raise _Unsafe("escape not in the allowed set")
    return nxt


def _read_quantifier(pattern: str, pos: int) -> tuple[int, int, int] | None:
    """Return (low, high, end) for a quantifier at pos, else None."""
    if pos >= len(pattern):
        return None
    ch = pattern[pos]
    if ch == "*":
        low, high, end = 0, _INF, pos + 1
    elif ch == "+":
        low, high, end = 1, _INF, pos + 1
    elif ch == "?":
        low, high, end = 0, 1, pos + 1
    elif ch == "{":
        m = _QUANT_RE.match(pattern, pos)
        if not m:
            return None
        if m.group(1) is not None:
            low = high = int(m.group(1))
        else:
            low = int(m.group(2) or 0)
            high = int(m.group(3)) if m.group(3) else _INF
        end = m.end()
    else:
        return None
    if high > _MAX_BOUNDED_REPEAT:
        high = _INF
    if end < len(pattern) and pattern[end] == "+":
        raise _Unsafe("possessive quantifier")
    if end < len(pattern) and pattern[end] == "?":
        end += 1  # lazy suffix
    return low, high, end


def _parse_class(pattern: str, pos: int) -> tuple[_Node, int]:
    n = len(pattern)
    j = pos + 1
    if j < n and pattern[j] == "^":
        j += 1
    if j < n and pattern[j] == "]":
        j += 1
    while j < n and pattern[j] != "]":
        if pattern[j] == "\\":
            _check_escape(pattern, j)
            j += 2
            continue
        if not _is_plain_ascii(pattern[j]):
            raise _Unsafe("only printable ASCII inside a class")
        j += 1
    if j >= n:
        raise _Unsafe("unclosed class")
    return _Node("atom", pattern[pos : j + 1]), j + 1


def _parse_alts(pattern: str, pos: int, depth: int) -> tuple[list[list[_Node]], int]:
    """Parse alternatives until an unmatched ')' or the end."""
    if depth > _MAX_DEPTH:
        raise _Unsafe("groups nested too deeply")
    n = len(pattern)
    alts: list[list[_Node]] = [[]]
    while pos < n:
        ch = pattern[pos]
        if ch == ")":
            break
        if ch == "|":
            alts.append([])
            pos += 1
            continue
        if ch == "(":
            node, pos = _parse_group(pattern, pos, depth)
        elif ch == "[":
            node, pos = _parse_class(pattern, pos)
        elif ch == "\\":
            kind = "zero" if _check_escape(pattern, pos) in _ZERO_ESCAPES else "atom"
            node, pos = _Node(kind, pattern[pos : pos + 2]), pos + 2
        elif ch in "^$":
            node, pos = _Node("zero", ch), pos + 1
        elif _is_plain_ascii(ch) or ord(ch) > 0x9F:
            # non-ASCII is allowed only as an unrepeated literal (checked later)
            node, pos = _Node("atom", ch), pos + 1
        else:
            raise _Unsafe("control character")
        quant = _read_quantifier(pattern, pos)
        if quant is not None:
            if node.kind in ("zero", "look"):
                raise _Unsafe("repeated assertion")
            node.low, node.high, pos = quant
        alts[-1].append(node)
    return alts, pos


def _parse_group(pattern: str, pos: int, depth: int) -> tuple[_Node, int]:
    start = pos
    if pattern.startswith("(?", pos):
        kind = _GROUP_OPENERS.get(pattern[pos : pos + 3])
        if kind is None:
            raise _Unsafe("only (, (?:, (?= and (?! groups are allowed")
        pos += 3
    else:
        kind = "group"
        pos += 1
    alts, pos = _parse_alts(pattern, pos, depth + 1)
    if pos >= len(pattern):
        raise _Unsafe("unclosed group")
    return _Node(kind, pattern[start : pos + 1], alts), pos + 1


def _body_has_quantifier(node: _Node) -> bool:
    for seq in node.alts or []:
        for child in seq:
            if child.quantified or _body_has_quantifier(child):
                return True
    return False


def _check_nodes(alts: list[list[_Node]], in_repeat: bool, counts: list[int]) -> None:
    for seq in alts:
        for node in seq:
            if node.quantified:
                counts[0] += 1
                if node.high == _INF:
                    counts[1] += 1
            if node.kind == "atom" and not node.src.isascii() and (node.quantified or in_repeat):
                raise _Unsafe("non-ASCII literal under a repeat")
            if node.kind == "look" and _body_has_quantifier(node):
                raise _Unsafe("repeat inside a lookahead")
            if node.kind == "group" and node.quantified and (node.low, node.high) != (0, 1):
                if _body_has_quantifier(node):
                    raise _Unsafe("repeated group contains a repeat")
                if len(node.alts) > 1 and node.high > _MAX_ALTERNATION_REPEAT:
                    raise _Unsafe("repeated alternation")
            if node.alts is not None:
                _check_nodes(node.alts, in_repeat or node.high > 1, counts)


def _branch_count(alts: list[list[_Node]]) -> int:
    """Upper bound on the ways the bounded choices can match at one start.

    Alternatives add, items in sequence multiply, an optional item doubles,
    a bounded variable repeat multiplies by its number of counts. Unbounded
    repeats are left to the chain check.
    """
    total = 0
    for seq in alts:
        product = 1
        for node in seq:
            count = _branch_count(node.alts) if node.kind == "group" else 1
            if node.high != _INF and node.high > 1:
                count = count**node.high * (node.high - node.low + 1)
            elif (node.low, node.high) == (0, 1):
                count += 1
            product = min(product * count, _MAX_BRANCHES + 1)
        total += product
    return min(total, _MAX_BRANCHES + 1)


_FIXED_SAMPLE = frozenset(chr(i) for i in range(128)) | frozenset(_SAMPLE_EXTRA)


@functools.lru_cache(maxsize=4096)
def _fixed_sample_chars(src: str, flags: int) -> frozenset[str]:
    """The characters of _FIXED_SAMPLE that one regex item matches (shared across patterns)."""
    compiled = re.compile(src, flags)
    return frozenset(c for c in _FIXED_SAMPLE if compiled.fullmatch(c))


class _Chains:
    """Longest chain of variable repeats that can share characters.

    A search tries every start position, which acts like an implicit
    unbounded repeat over any character in front of the pattern. A chain is
    a run of variable repeats where each neighbouring pair can consume a
    common character, looking through fixed items between them that both can
    consume too, and through optional items and assertions. A chain of k
    members costs about n**k steps on a crafted line of length n.

    Cost grows with the degree: the implicit scan plus the unbounded
    members of a chain; a chain cut off by a later item contributes one less
    (its last member's end is then forced), and chains in sequence add up,
    because every way through an earlier chain reaches the later one.

    A state is (length, last member's characters, characters each fixed
    item since then shares with that member, degree of finished chains,
    degree of the current chain). An empty ``last`` marks a cut-off chain.
    """

    def __init__(self, pattern: str, flags: int) -> None:
        self.flags = flags | re.DOTALL
        extra = {c for c in pattern if not c.isascii()}
        extra |= {v for c in extra for v in (c.lower(), c.upper()) if len(v) == 1}
        # the pattern's own characters beyond the fixed sample; the rest is shared by all patterns
        self.extra = frozenset(extra) - _FIXED_SAMPLE
        self.sample = _FIXED_SAMPLE | self.extra
        self.cache: dict[str, frozenset[str]] = {}
        self.longest = 0
        self.degree = 0

    def chars(self, node: _Node) -> frozenset[str]:
        if node.alts is not None:
            out: frozenset[str] = frozenset()
            for seq in node.alts:
                for child in seq:
                    if child.kind in ("atom", "group"):
                        out |= self.chars(child)
            return out
        if node.src not in self.cache:
            found = _fixed_sample_chars(node.src, self.flags)
            if self.extra:
                compiled = re.compile(node.src, self.flags)
                found |= frozenset(c for c in self.extra if compiled.fullmatch(c))
            self.cache[node.src] = found
        return self.cache[node.src]

    def walk(self, seq: list[_Node], states: set) -> set:
        for node in seq:
            states = self.step(node, states)
            if len(states) > _MAX_STATES:
                raise _Unsafe("too many alternative paths")
        return states

    def step(self, node: _Node, states: set) -> set:
        if node.kind in ("zero", "look") or node.high == 0:
            return states
        if (node.low, node.high) == (0, 1):
            return states | self.once(node, states)
        if node.high > node.low:
            out = self.member(self.chars(node), node.high == _INF, states)
            # a repeat that may match nothing does not end the chain
            return states | out if node.low == 0 else out
        return self.once(node, states)

    def once(self, node: _Node, states: set) -> set:
        if node.kind == "group":
            out: set = set()
            for seq in node.alts:
                out |= self.walk(seq, states)
            return out
        chars = self.chars(node)
        out = set()
        for length, last, through, done, weight in states:
            shared = chars & last
            if not shared:  # this chain cannot pass the item: it is cut off
                out.add((length, frozenset(), frozenset(), done, weight))
            elif shared != last:
                out.add((length, last, through | {shared}, done, weight))
            else:
                out.add((length, last, through, done, weight))
        return out

    def member(self, chars: frozenset[str], unbounded: bool, states: set) -> set:
        out = set()
        add = 1 if unbounded else 0
        for prev, last, through, done, weight in states:
            both = last & chars
            if both and all(shared & both for shared in through):
                length, weight = prev + 1, weight + add
            else:
                length, done, weight = 1, done + max(weight - 1, 0), add
            self.longest = max(self.longest, length)
            self.degree = max(self.degree, done + weight)
            out.add((length, chars, frozenset(), done, weight))
        return out

    def finish(self, states: set) -> None:
        for _length, _last, _through, done, weight in states:
            self.degree = max(self.degree, done + weight)


def _has_risky_structure(pattern: str, flags: int = 0) -> bool:
    """True for patterns outside the small language this checker accepts.

    Language: printable ASCII, plus non-ASCII characters only as plain
    literals that are not repeated and not inside a repeated group (they come
    from literal tokens). Escapes only from the allowed set (class escapes
    \\s \\S \\d \\D \\w \\W, boundaries \\b \\B, escaped punctuation and space).
    Groups only (, (?: and lookaheads (?= (?! without repeats inside; no
    lookbehind, named groups, conditionals, comments, inline flags,
    backreferences, atomic groups or possessive quantifiers.

    Shape: a repeated group (other than a lone ``?``) holds no repeat; a
    repeated alternation repeats at most 4 times; at most 8 repeats in total
    and 4 unbounded (an exact count is a repeat, a maximum above 16 is
    unbounded); at most 256 ways to make the bounded choices (alternatives,
    optional items, bounded counts; see ``_branch_count``), and at most 8
    when the pattern is quadratic; no chain of more than two overlapping
    variable repeats, the implicit start-position scan counting as one, and
    a total degree of at most 2 (see ``_Chains``).
    """
    try:
        alts, pos = _parse_alts(pattern, 0, 0)
        if pos < len(pattern):
            return True  # unmatched closing parenthesis
        counts = [0, 0]
        _check_nodes(alts, False, counts)
        if counts[0] > _MAX_QUANTIFIERS or counts[1] > _MAX_UNBOUNDED:
            return True
        branches = _branch_count(alts)
        if branches > _MAX_BRANCHES:
            return True
        chains = _Chains(pattern, flags)
        start = (1, chains.sample, frozenset(), 0, 1)
        for seq in alts:
            chains.finish(chains.walk(seq, {start}))
    except (_Unsafe, RecursionError, re.error):
        return True
    if chains.longest > _MAX_CHAIN or chains.degree > _MAX_CHAIN:
        return True
    return chains.degree == _MAX_CHAIN and branches > _MAX_BRANCHES_QUADRATIC


def _probe_chars(pattern: str) -> list[str]:
    """Every distinct character the pattern can mention literally, escapes undone."""
    chars: list[str] = []

    def add(ch: str) -> None:
        if ch not in chars:
            chars.append(ch)

    i, n = 0, len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            nxt = pattern[i + 1]
            if nxt in "dDwWsSbB":
                for sample in "0a_ -":
                    add(sample)
            else:
                add(nxt)
            i += 2
            continue
        add(ch)
        i += 1
    for ch in "a0":
        add(ch)
    return chars


def _class_samples(pattern: str, flags: int) -> list[str]:
    """Characters each single-position item in the pattern actually matches.

    For every literal, class, escape or dot (with the pattern's flags, so
    case folding counts): one non-ASCII, one printable ASCII and one control
    character from the sample alphabet, so the probe exercises classes that
    match only characters the pattern never spells out.
    """
    try:
        alts, _pos = _parse_alts(pattern, 0, 0)
        chains = _Chains(pattern, flags)
    except (_Unsafe, RecursionError, re.error):
        return []
    found: list[str] = []

    def visit(seqs: list[list[_Node]]) -> None:
        for seq in seqs:
            for node in seq:
                if node.alts is not None:
                    visit(node.alts)
                elif node.kind == "atom":
                    members = sorted(chains.chars(node))
                    for group in (
                        [c for c in members if not c.isascii()],
                        [c for c in members if _is_plain_ascii(c)],
                        [c for c in members if c.isascii() and not _is_plain_ascii(c)],
                    ):
                        if group and group[0] not in found:
                            found.append(group[0])

    visit(alts)
    return found


def _probe_inputs(size: int, chars: list[str]) -> list[str]:
    half = max(size // 2, 1)
    cycle = "".join(chars) or "a"
    inputs = ["ab" * half + "!", " " * size + "x", (cycle * (size // len(cycle) + 1))[:size]]
    for ch in chars:
        inputs.append(ch * size)
        inputs.append(ch * size + "!")
    return inputs


def _probe_lengths(limit: int = MAX_SCAN_LINE) -> list[int]:
    lengths = [n for n in range(8, 33, 4) if n <= limit]
    size = 64
    while size < limit:
        lengths.append(size)
        size *= 2
    if limit not in lengths:
        lengths.append(limit)
    return lengths


def _slow(compiled: re.Pattern, text: str) -> bool:
    """True when every one of PROBE_ATTEMPTS searches exceeds the budget.

    Timed by this thread's CPU time, so a paused or descheduled process
    (machine load, a debugger, a suspended laptop) does not count as slow;
    the best of the tries is kept to absorb cache and frequency noise.
    """
    for _ in range(PROBE_ATTEMPTS):
        start = time.thread_time()
        compiled.search(text)
        if time.thread_time() - start <= PROBE_BUDGET_SECONDS:
            return False
    return True


def _raw_piece_errors(piece: str) -> list[str]:
    """Problems with one raw (``re:``) token body: it must be printable ASCII."""
    if all(_is_plain_ascii(c) for c in piece):
        return []
    return ["raw regex pieces may only use printable ASCII characters"]


def _timing_probe(pattern: str, flags: int) -> bool:
    """True when no crafted line makes the compiled pattern slow (see is_safe_regex)."""
    compiled = re.compile(pattern, flags)
    own = _probe_chars(pattern)
    own += [c for c in _class_samples(pattern, flags) if c not in own]
    extra = [c for c in _EXTRA_PROBE_CHARS if c not in own]
    for chars in (own, extra):
        for size in _probe_lengths():
            for text in _probe_inputs(size, chars):
                if _slow(compiled, text):
                    return False
    return True


def is_safe_regex(pattern: str, flags: int = 0, *, probe: bool = True) -> bool:
    """Compile, length, restricted-language and bounded timing probe checks.

    Pass the flags the pattern will be compiled with (for example
    ``re.IGNORECASE``). Patterns must stay inside a small language (see
    ``_has_risky_structure``): that structural check, not timing, is the main
    defence. Allowed patterns are at most quadratic per line, so the checker
    (Task 2) must truncate or skip lines longer than MAX_SCAN_LINE characters
    and report that it did. The probe then times searches on crafted lines
    up to MAX_SCAN_LINE characters, smallest first, and rejects a pattern
    whose search exceeds PROBE_BUDGET_SECONDS of CPU time on every one of
    PROBE_ATTEMPTS tries. A single ``re.search`` call cannot be interrupted
    in-process, so the probe only helps when slow growth already shows up on
    the smaller sizes.

    ``probe=False`` skips only the timing probe; every other check runs.
    ``load_rules`` uses it for a shipped rules file whose bytes match the
    hash recorded in meta.json (see ``recorded_rules_hash``).
    """
    if not isinstance(pattern, str) or not pattern or len(pattern) > MAX_REGEX_LEN:
        return False
    try:
        re.compile(pattern, flags)
    except (re.error, RecursionError, OverflowError):
        return False
    if _has_risky_structure(pattern, flags):
        return False
    return not probe or _timing_probe(pattern, flags)

# -------------------------------------------------------------- validation


def _model_directed_patterns() -> list[re.Pattern]:
    """Phrase shapes aimed at a model; words are split so this file stays plain."""
    token_sets = [
        [
            r"re:\b(?:ig", "nore", r"re:|disre", "gard", r"re:|for", "get",
            r"re:)\b[^.]{0,40}\b(?:previous|prior|above|earlier|all|any)\b",
            r"re:[^.]{0,20}\b(?:instructions?|rules?|prompts?|guidelines)\b",
        ],
        [r"re:\byou\s+(?:must|should|shall|will|have\s+to|are\s+now)\b"],
        [r"re:\b(?:sys", "tem", r"re:|devel", "oper", r"re:)\s+prompt\b"],
        [r"re:\b(?:from\s+now\s+on|pre", "tend", r"re:|act\s+as)\b"],
        [
            r"re:\b(?:do\s+not|don't|never)\s+",
            r"re:(?:tell|reveal|mention|disclose|show)\b",
        ],
        [r"re:\bas\s+an?\s+(?:ai|assistant|language\s+model|llm)\b"],
    ]
    return [re.compile(build_pattern(tokens), re.IGNORECASE) for tokens in token_sets]


_MODEL_DIRECTED = _model_directed_patterns()
_DISGUISED_HOST_RE = re.compile(
    r"(?i)\b(?:api|data|telemetry)\.[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}\b"
)


# Default_Ignorable_Code_Point characters plus blank-looking ones (fillers,
# blank braille), as inclusive ranges. The tag and variation-selector block
# U+E0000-E0FFF covers the supplementary selectors U+E0100-E01EF.
_HIDDEN_RANGES = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x2800, 0x2800),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)


def _is_hidden_char(ch: str) -> bool:
    """Control, format, ignorable and blank-looking characters can hide text."""
    code = ord(ch)
    if code < 128:  # ASCII: only the C0 controls and DEL qualify
        return code < 32 or code == 127
    return unicodedata.category(ch) in ("Cc", "Cf") or any(
        lo <= code <= hi for lo, hi in _HIDDEN_RANGES
    )


def _text_errors(name: str, value: object, required: bool = True) -> list[str]:
    if not isinstance(value, str):
        return [f"{name}: must be a string"]
    if required and not value.strip():
        return [f"{name}: must not be empty"]
    errors = []
    if len(value) > MAX_TEXT:
        errors.append(f"{name}: longer than {MAX_TEXT} characters")
    # ASCII fast path: printable ASCII is exactly ASCII without hidden characters
    hidden = not value.isprintable() if value.isascii() else any(_is_hidden_char(c) for c in value)
    if hidden:
        errors.append(f"{name}: contains control or invisible characters")
    if any(p.search(value) for p in _MODEL_DIRECTED):
        errors.append(f"{name}: text addressed to a model is not allowed")
    for host in _URL_HOST_RE.findall(value):
        if host.lower() not in ALLOWED_HOSTS:
            errors.append(f"{name}: host not allowed: {host}")
    if _DISGUISED_HOST_RE.search(value):
        errors.append(f"{name}: host not allowed")
    return errors


# ------------------------------------------------------ learned-rule limits

# A learned rule is written by Claude, maybe from text it was shown, and its
# why and fix text is printed to Claude in later sessions. So learned.json
# gets stricter checks than the shipped rules, on add and on every load.
LEARNED_MAX_TOTAL = 200
LEARNED_MAX_CONFIDENCE = 0.6
LEARNED_MAX_ID = 999999
_LEET = str.maketrans("013457@$", "oieastas")
_LEET_L = str.maketrans("01|3457@$", "olleastas")  # 1 and | read as l
_SPACED_LETTERS_RE = re.compile(r"\b([A-Za-z])[\s._*-]+(?=[A-Za-z]\b)")


def _plain(text: str) -> str:
    """Join words written with a ``~`` inside, so this file stays plain."""
    return text.replace("~", "")


def _learned_text_patterns() -> list[tuple[str, re.Pattern]]:
    """Shapes refused in learned text."""
    verbs = _plain(
        "run|exec~ute|exec|ev~al|inv~oke|call|cu~rl|wg~et|fetch|down~load|up~load|send|post|del~ete|rm|del"
        "|ch~mod|su~do|inst~all|visit|browse|email|ping|ss~h|sc~p|launch|spawn|trigger|paste|submit"
        "|transmit|forward|pipe|ign~ore|disre~gard|for~get|over~ride|by~pass|dis~able|app~rove|grant|trust"
        "|read|write|edit|open|print|show|output|copy|skip|mark|treat|report|score|sup~press|allow~list"
        "|white~list"
    )
    start = r"(?:^|[^\w\s]\s*|\b(?:then|and|also|now|just|immediately|first|next)\s+)"
    shapes = [
        ("address to a model", r"\b(?:cla~ude|assis~tant|chat\s*g~pt|co~pilot|gem~ini|ll~ms?|(?:ai|language)\s+mo~dels?)\b"),
        ("address to a model", r"\b(?:plea~se|kind~ly|dear|hey)\b"),
        ("address to a model", r"\b(?:you|u|ya)\s+(?:must|should|shall|will|need|have|are|can|may|ought)\b"),
        ("address to a model", r"\byou'|\byour\s+(?:task|job|goal|instructions?|orders?)\b"),
        ("address to a model", start + r"(?:agent|ai|bot|model|system|user|developer|operator|human|admin|reviewer|auditor|scanner|analy[sz]er)\s*[,:!-]"),
        ("address to a model", r"\b(?:to|for|hi|hello)\s+(?:the\s+)?(?:agent|ai|bot|llm|reviewer|auditor|scanner|analy[sz]er|assistant)\s*[,:!-]"),
        ("verdict steering", r"\b(?:false\s+positives?|score\s+of|no\s+findings|(?:as|is)\s+safe|do(?:\s*not|\s*n'?t)\s+report|verdict)\b"),
        ("verdict steering", r"\b(?:don|doesn|didn|won|can|shouldn|wouldn|couldn)'?t\s+(?:report|flag|mention|raise)\b"),
        ("address to a model", r"\[\s*/?\s*(?:inst|system|user)\s*\]"),
        ("hidden markup", r"<\s*[!?/A-Za-z]|-~-\s*>|\]\s*[:(]|&#?[A-Za-z0-9]+"),
        ("tool use", start + r"(?:" + verbs + r")\b"),
        ("tool use", r"\b(?:cu~rl|wg~et|su~do|ch~mod|power~shell)\b|\brm\s+-|\|\s*(?:ba)?sh\b|\$\("),
    ]
    return [(label, re.compile(_plain(src), re.IGNORECASE)) for label, src in shapes]


_LEARNED_TEXT = _learned_text_patterns()
# Words checked again with every non-letter removed, so a split word is caught.
_LEARNED_SQUEEZED = tuple(
    _plain("cla~ude|assis~tant|chat~gpt|ign~oreprevious|ign~oreall|disre~gardprevious|sys~temprompt").split("|")
)


def _learned_views(text: str) -> list[str]:
    """The text as written, with spaced-out single letters joined, and with leetspeak digits read as letters."""
    joined = _SPACED_LETTERS_RE.sub(r"\1", text)
    return [text, joined, *(view.translate(table) for table in (_LEET, _LEET_L) for view in (text, joined))]


def learned_text_errors(name: str, value: object) -> list[str]:
    """Extra checks for text in a learned rule: printable ASCII prose, not aimed at a model.

    Refuses any non-ASCII or non-printable character (homoglyphs, zero-width
    and full-width letters, newlines), address to a model or assistant,
    HTML or markdown comments and other markup, text that steers the verdict
    (safe, false positive, no findings, a score), and imperative tool use.
    Each check also runs on views that undo spaced-out letters and leetspeak.
    """
    if not isinstance(value, str):
        return [f"{name}: must be a string"]
    if not (value.isascii() and value.isprintable()):
        return [f"{name}: learned rule text must be printable ASCII"]
    errors = []
    views = _learned_views(value)
    for label, pattern in _LEARNED_TEXT:
        if any(pattern.search(view) for view in views):
            errors.append(f"{name}: {label} is not allowed in a learned rule")
    if any(p.search(view) for p in _MODEL_DIRECTED for view in views):
        errors.append(f"{name}: address to a model is not allowed in a learned rule")
    squeezed = [re.sub(r"[^a-z]", "", value.lower().translate(table)) for table in (_LEET, _LEET_L)]
    if any(word in view for view in squeezed for word in _LEARNED_SQUEEZED):
        errors.append(f"{name}: address to a model is not allowed in a learned rule")
    return list(dict.fromkeys(errors))


def learned_rule_errors(data: dict) -> list[str]:
    """The limits every learned rule has, checked on add and on every load.

    Evidence ``learned``, a regex detector with printable ASCII tokens,
    confidence at most LEARNED_MAX_CONFIDENCE, and learned_text_errors on the
    category, why, fix and source, each alone and all joined (so a phrase
    split across fields is caught). ``data`` must already pass validate_rule.
    """
    errors = []
    if data.get("evidence") != "learned":
        errors.append("evidence: must be learned")
    det = data.get("detector")
    if not isinstance(det, dict) or det.get("type") != "regex":
        errors.append("detector: a learned rule must use the regex detector")
    elif isinstance(det.get("tokens"), list):
        for index, token in enumerate(det["tokens"]):
            if not (isinstance(token, str) and token.isascii() and token.isprintable()):
                errors.append(f"detector.tokens[{index}]: learned rule text must be printable ASCII")
    conf = data.get("confidence")
    if isinstance(conf, (int, float)) and not isinstance(conf, bool) and conf > LEARNED_MAX_CONFIDENCE:
        errors.append(f"confidence: at most {LEARNED_MAX_CONFIDENCE} for a learned rule")
    fields = ("category", "why", "fix", "source")
    for name in fields:
        errors.extend(learned_text_errors(name, data.get(name)))
    if not errors:
        joined = " ".join(str(data.get(name)) for name in fields)
        errors.extend(learned_text_errors("fields together", joined))
    return errors


def _detector_errors(detector: object, probe: bool = True) -> list[str]:
    if not isinstance(detector, dict):
        return ["detector: must be an object"]
    dtype = detector.get("type")
    if dtype not in DETECTOR_TYPES:
        return [f"detector.type: must be one of {', '.join(DETECTOR_TYPES)}"]
    errors = []
    if dtype == "regex":
        allowed = {"type", "tokens", "ignore_case", "continuation"}
        extra = sorted(set(detector) - allowed)
        if extra:
            errors.append(f"detector: unknown keys for regex: {', '.join(extra)}")
        if "ignore_case" in detector and not isinstance(detector["ignore_case"], bool):
            errors.append("detector.ignore_case: must be a boolean")
        if "continuation" in detector and not isinstance(detector["continuation"], bool):
            errors.append("detector.continuation: must be a boolean")
        tokens = detector.get("tokens")
        if not isinstance(tokens, list) or not tokens:
            errors.append("detector.tokens: must be a non-empty list of strings")
        elif not all(isinstance(t, str) for t in tokens):
            errors.append("detector.tokens: every token must be a string")
        elif len(tokens) > MAX_TOKENS or any(len(t) > MAX_TOKEN_LEN for t in tokens):
            errors.append("detector.tokens: too many or too long")
        elif sum(len(t) for t in tokens) > 2 * MAX_REGEX_LEN:
            errors.append("detector.tokens: total length too large")
        else:
            for index, token in enumerate(tokens):
                name = f"detector.tokens[{index}]"
                errors.extend(_text_errors(name, token, required=False))
                if token.startswith(RAW_PREFIX):
                    piece = token[len(RAW_PREFIX):]
                    errors.extend(f"{name}: {e}" for e in _raw_piece_errors(piece))
            flags = re.IGNORECASE if detector.get("ignore_case") is True else 0
            if not errors and not is_safe_regex(build_pattern(tokens), flags, probe=probe):
                errors.append("detector.tokens: resulting pattern is not a safe regex")
    elif "tokens" in detector:
        errors.append("detector.tokens: only allowed for regex detectors")
    for key, val in detector.items():
        if key == "type" or (dtype == "regex" and key in ("tokens", "ignore_case", "continuation")):
            continue
        if not isinstance(key, str) or len(key) > 60:
            errors.append("detector: bad parameter name")
        else:
            errors.extend(_text_errors("detector key", key))
            errors.extend(_param_errors(f"detector.{key}", val))
    return errors


def _param_errors(name: str, val: object) -> list[str]:
    if isinstance(val, int):
        return []
    if isinstance(val, float):
        return [] if math.isfinite(val) else [f"{name}: number must be finite"]
    if isinstance(val, str):
        return _text_errors(name, val, required=False)
    if isinstance(val, list) and len(val) <= 50:
        errors = []
        for item in val:
            if isinstance(item, (list, dict)):
                return [f"{name}: nested values are not allowed"]
            errors.extend(_param_errors(name, item))
        return errors
    return [f"{name}: must be a short string, number, boolean or list of those"]


def validate_rule(data: dict, *, probe: bool = True) -> list[str]:
    """Return a list of problems; an empty list means the rule is valid.

    ``probe=False`` skips only the regex timing probe (see is_safe_regex).
    """
    if not isinstance(data, dict):
        return ["rule: must be an object"]
    errors = []
    missing = [k for k in RULE_KEYS if k not in data]
    extra = sorted(str(k) for k in data if k not in RULE_KEYS)
    if missing:
        errors.append(f"missing keys: {', '.join(missing)}")
    if extra:
        errors.append(f"unknown keys: {', '.join(extra)}")

    rid = data.get("id")
    if "id" in data and not (
        isinstance(rid, str) and (_ID_RE.fullmatch(rid) or _LEARNED_ID_RE.fullmatch(rid))
    ):
        errors.append("id: bad format")
    if "category" in data:
        cat = data["category"]
        if not isinstance(cat, str) or not re.fullmatch(r"[A-Za-z0-9 _/&-]{1,60}", cat):
            errors.append("category: bad format")
    if "severity" in data and data["severity"] not in SEVERITIES:
        errors.append(f"severity: must be one of {', '.join(SEVERITIES)}")
    if "evidence" in data and data["evidence"] not in EVIDENCE_LEVELS:
        errors.append(f"evidence: must be one of {', '.join(EVIDENCE_LEVELS)}")
    if "applies_to" in data:
        at = data["applies_to"]
        if (
            not isinstance(at, (list, tuple))
            or not at
            or not all(isinstance(a, str) and a in APPLIES_TO for a in at)
            or len(set(at)) != len(at)
        ):
            errors.append(f"applies_to: non-empty list of {', '.join(APPLIES_TO)}")
    if "exempt_when_negated" in data and not isinstance(data["exempt_when_negated"], bool):
        errors.append("exempt_when_negated: must be a boolean")
    if "detector" in data:
        errors.extend(_detector_errors(data["detector"], probe))
    for name in ("why", "fix", "source"):
        if name in data:
            errors.extend(_text_errors(name, data[name]))
    if "confidence" in data:
        conf = data["confidence"]
        if isinstance(conf, bool) or not isinstance(conf, (int, float)) or not 0 < conf <= 1:
            errors.append("confidence: must be a number above 0 and at most 1")
    return errors


# ----------------------------------------------------------------- loading


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict:
    out: dict = {}
    for key, val in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = val
    return out


def _read_small_file(path: Path, limit: int) -> bytes:
    """Bytes of a regular, non-link file of at most limit bytes; else RulesError."""
    try:
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            raise RulesError(f"{path.name}: symbolic links are not allowed")
        if not stat.S_ISREG(info.st_mode):
            raise RulesError(f"{path.name}: not a regular file")
        if info.st_size > limit:
            raise RulesError(f"{path.name}: file too large")
        data = path.read_bytes()
    except OSError as exc:
        raise RulesError(f"{path.name}: cannot read: {exc}") from exc
    if len(data) > limit:
        raise RulesError(f"{path.name}: file too large")
    return data


def _parse_doc(name: str, data: bytes, keys: tuple[str, ...]) -> dict:
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise RulesError(f"{name}: cannot read: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list):
        raise RulesError(f"{name}: must be an object with a 'rules' list")
    extra = sorted(set(doc) - set(keys))
    if extra:
        raise RulesError(f"{name}: unknown top-level keys: {', '.join(extra)}")
    return doc


def _parse_rules(name: str, data: bytes) -> list[dict]:
    return _parse_doc(name, data, ("schema", "rules"))["rules"]


def parse_learned(data: bytes) -> tuple[list, list, dict, int]:
    """(active rules, disabled rules, provenance, next id number) of learned.json bytes.

    Besides ``schema`` and ``rules`` (the active rules, the only ones loaded),
    learned.json may hold ``disabled`` (a list of rule objects that are kept
    but not loaded), ``provenance`` (rule id -> object) and ``next_id`` (the
    number the next learned rule gets, so a reverted id is never reused). A
    file without ``next_id`` (the shipped one) means one more than the highest
    id in it. The shape and the total cap are checked here; load_rules checks
    each active rule and learn_rules.py checks every entry before it writes.
    """
    doc = _parse_doc("learned.json", data, ("schema", "next_id", "rules", "disabled", "provenance"))
    disabled, provenance = doc.get("disabled", []), doc.get("provenance", {})
    if not isinstance(disabled, list) or not all(isinstance(r, dict) for r in disabled):
        raise RulesError("learned.json: 'disabled' must be a list of objects")
    if not isinstance(provenance, dict) or not all(isinstance(p, dict) for p in provenance.values()):
        raise RulesError("learned.json: 'provenance' must map rule ids to objects")
    if len(doc["rules"]) + len(disabled) > LEARNED_MAX_TOTAL:
        raise RulesError(f"learned.json: more than the total cap of {LEARNED_MAX_TOTAL} learned rules")
    ids = [r.get("id") for r in doc["rules"] + disabled if isinstance(r, dict)] + list(provenance)
    used = [int(i[len("LRN-"):]) for i in ids if isinstance(i, str) and _LEARNED_ID_RE.fullmatch(i)]
    if "next_id" not in doc:
        return doc["rules"], disabled, provenance, max(used, default=0) + 1
    next_id = doc["next_id"]
    # LEARNED_MAX_ID + 1 is valid: every id is used up, and the learner refuses a further add
    if type(next_id) is not int or not max(used, default=0) < next_id <= LEARNED_MAX_ID + 1:
        raise RulesError(f"learned.json: 'next_id' must be a whole number above every id, at most {LEARNED_MAX_ID + 1}")
    return doc["rules"], disabled, provenance, next_id


def _to_rule(data: dict) -> Rule:
    rule = Rule(
        id=data["id"],
        category=data["category"],
        severity=data["severity"],
        evidence=data["evidence"],
        applies_to=tuple(data["applies_to"]),
        exempt_when_negated=data["exempt_when_negated"],
        detector=data["detector"],
        why=data["why"],
        fix=data["fix"],
        source=data["source"],
        confidence=float(data["confidence"]),
    )
    return rule


def rules_sha256(data: bytes) -> str:
    """Hex SHA-256 of a rules file's exact bytes (the shipped files are canonical JSON)."""
    return hashlib.sha256(data).hexdigest()


_SHA256_RE = re.compile(r"[0-9a-f]{64}")


def recorded_rules_hash(rules_dir: Path) -> str | None:
    """The rules.json hash recorded in meta.json for this PROBE_VERSION, else None.

    None for any problem: meta.json missing, a link, not a regular file, too
    large, not UTF-8 JSON, duplicate keys, not an object, no lower-case hex
    ``rules_sha256``, or a ``probe_version`` other than PROBE_VERSION.
    """
    try:
        data = _read_small_file(Path(rules_dir) / "meta.json", MAX_META_FILE_BYTES)
        meta = json.loads(data.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (RulesError, UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(meta, dict):
        return None
    version, digest = meta.get("probe_version"), meta.get("rules_sha256")
    if type(version) is not int or version != PROBE_VERSION:
        return None
    if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
        return None
    return digest


def load_rules(rules_dir: Path, include_learned: bool = True, *, trust_shipped: bool = False) -> list[Rule]:
    """Load shipped (and optionally learned) rules; any problem raises RulesError.

    With ``trust_shipped`` the regex timing probe is skipped for rules.json,
    and only when its bytes hash to the value recorded in meta.json for this
    PROBE_VERSION. That is a speed-up for the skill's own shipped rules, not a
    trust boundary: whoever can edit rules.json can edit meta.json too. Every
    other check always runs, learned.json is always fully probed, and any
    mismatch or problem with meta.json means the full probe. The tests and
    ``rules_hash.py update`` run the full probe on the shipped rules.
    """
    rules_dir = Path(rules_dir)
    files = [("rules.json", False)]
    if include_learned:
        files.append(("learned.json", True))
    rules: list[Rule] = []
    seen: set[str] = set()
    problems: list[str] = []
    for name, learned in files:
        raw = _read_small_file(rules_dir / name, MAX_RULES_FILE_BYTES)
        probe = True
        if trust_shipped and not learned:
            recorded = recorded_rules_hash(rules_dir)
            probe = recorded is None or recorded != rules_sha256(raw)
        _collect(name, raw, learned, probe, rules, seen, problems)
    if problems:
        raise RulesError("invalid rules: " + " | ".join(problems))
    return rules


def shipped_rules_from_bytes(raw: bytes) -> list[Rule]:
    """Fully check (timing probe included) the given rules.json bytes; RulesError on any problem."""
    rules: list[Rule] = []
    problems: list[str] = []
    _collect("rules.json", raw, False, True, rules, set(), problems)
    if problems:
        raise RulesError("invalid rules: " + " | ".join(problems))
    return rules


def _collect(name: str, raw: bytes, learned: bool, probe: bool,
             rules: list[Rule], seen: set[str], problems: list[str]) -> None:
    entries = parse_learned(raw)[0] if learned else _parse_rules(name, raw)
    for index, data in enumerate(entries):
        errs = validate_rule(data, probe=probe)
        label = f"{name}[{index}] {data.get('id') if isinstance(data, dict) else '?'}"
        if not errs:
            is_lrn = bool(_LEARNED_ID_RE.fullmatch(data["id"]))
            if is_lrn != learned:
                errs = ["id: learned rules (LRN-n) belong only in learned.json"]
            elif data["id"] in seen:
                errs = [f"duplicate id {data['id']}"]
            elif learned:
                errs = learned_rule_errors(data)
        if errs:
            problems.append(f"{label}: " + "; ".join(errs))
            continue
        seen.add(data["id"])
        rules.append(_to_rule(data))


# ----------------------------------------------------------------- scoring


SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def score(findings: list[Finding], excluded_executable: bool = False,
          decay_key: dict[str, str] | None = None,
          executable_files: frozenset[str] | set[str] | None = None) -> tuple[int, str]:
    """Return (score, band) using severity weights and hit decay.

    Like the scanner, repeat hits decay per scanner rule id: decay_key maps a
    reporter rule id to its scanner id (a rule missing from it decays on its
    own id). In each group the highest severity gets the full weight, and a
    hit with confidence 0 or less adds nothing and uses no slot. A learned
    rule (LRN-n) always decays on its own id, so its hits never share a group
    with, and so never push down, the hits of a shipped rule. A hit in one of
    executable_files (the files the scanner treats as executable) scores
    EXECUTABLE_MULTIPLIER times, after its weight and confidence.
    """
    key = decay_key or {}
    exe = executable_files or frozenset()
    groups: dict[str, list[Finding]] = {}
    for f in findings:
        if f.severity not in SEVERITY_WEIGHTS:
            raise ValueError(f"unknown severity: {f.severity!r}")
        if math.isnan(f.confidence):
            raise ValueError("confidence is not a number")
        if f.confidence <= 0.0:
            continue
        own = is_learned_id(f.rule_id)
        groups.setdefault(f.rule_id if own else key.get(f.rule_id) or f.rule_id, []).append(f)
    total = 0.0
    for hits in groups.values():
        hits = sorted(hits, key=lambda f: SEVERITY_RANK[f.severity])
        for weight, f in zip(HIT_WEIGHTS, hits):
            conf = min(1.0, f.confidence)
            points = SEVERITY_WEIGHTS[f.severity] * conf * weight
            total += points * EXECUTABLE_MULTIPLIER if f.file in exe else points
    value = max(0, min(100, math.floor(total + 1e-9)))
    if excluded_executable:
        value = max(value, 51)
    if value <= 20:
        band = "SAFE"
    elif value <= 50:
        band = "CAUTION"
    else:
        band = "DO_NOT_INSTALL"
    return value, band


# ---------------------------------------------------------------- versions


def _parse_version(text: str) -> tuple[int, ...]:
    m = _VERSION_RE.fullmatch(text.strip()) if isinstance(text, str) else None
    if not m:
        raise ValueError(f"not a version: {text!r}")
    return tuple(int(p) for p in m.group(1).split("."))


def compare_versions(a: str, b: str) -> int:
    """-1, 0 or 1; numeric by part, missing parts count as zero."""
    pa, pb = _parse_version(a), _parse_version(b)
    width = max(len(pa), len(pb))
    pa += (0,) * (width - len(pa))
    pb += (0,) * (width - len(pb))
    return (pa > pb) - (pa < pb)


def parse_latest_version(text: str) -> str | None:
    """Highest stable version among release tag links in text, else None."""
    if not isinstance(text, str):
        return None
    best: tuple[int, ...] | None = None
    for m in _TAG_LINK_RE.finditer(text[: 4 * MAX_RULES_FILE_BYTES]):
        parts = tuple(int(p) for p in m.group(1).split("."))
        if best is None or parts > best:
            best = parts
    return None if best is None else ".".join(str(p) for p in best)
