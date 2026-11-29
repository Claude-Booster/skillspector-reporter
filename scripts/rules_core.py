"""Pure rule model, validation, scoring and version helpers.

Standard library only. No process, network or file-write code lives here:
the only I/O is reading the rules JSON files in ``load_rules``.
"""

from __future__ import annotations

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
EVIDENCE_LEVELS = ("documented", "source", "inferred", "learned")
APPLIES_TO = ("markdown", "code", "frontmatter", "svg", "any")
DETECTOR_TYPES = ("regex", "frontmatter", "capability", "ledger", "svg", "semantic")
ALLOWED_HOSTS = ("docs.nvidia.com", "github.com", "raw.githubusercontent.com")

MAX_TEXT = 400
MAX_REGEX_LEN = 300
MAX_TOKENS = 64
MAX_TOKEN_LEN = 300
MAX_RULES_FILE_BYTES = 2 * 1024 * 1024
PROBE_BUDGET_SECONDS = 0.05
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
_INF = 10**9
_INLINE_FLAG_CHARS = "aiLmsux-"
_SAMPLE_CHARS = string.printable + "é"
_EXTRA_PROBE_CHARS = string.punctuation + " \n"


class _Unsafe(Exception):
    """Raised by the structure parser when a pattern is not accepted."""


class _Node:
    """One regex item: a single atom or a group, with its repeat range."""

    def __init__(self, src: str, alts: list[list[_Node]] | None = None) -> None:
        self.src = src
        self.alts = alts
        self.low = 1
        self.high = 1

    @property
    def quantified(self) -> bool:
        return (self.low, self.high) != (1, 1)

    @property
    def variable(self) -> bool:
        return self.high > self.low and self.high > 1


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
    if end < len(pattern) and pattern[end] in "?+":
        end += 1  # lazy or possessive suffix
    return low, high, end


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
            j = pos + 1
            if j < n and pattern[j] == "^":
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 2 if pattern[j] == "\\" else 1
            node, pos = _Node(pattern[pos : j + 1]), j + 1
        elif ch == "\\":
            if pattern[pos + 1 : pos + 2] in tuple("123456789"):
                raise _Unsafe("backreference")
            node, pos = _Node(pattern[pos : pos + 2]), pos + 2
        else:
            node, pos = _Node(ch), pos + 1
        quant = _read_quantifier(pattern, pos)
        if quant is not None:
            node.low, node.high, pos = quant
        alts[-1].append(node)
    return alts, pos


def _parse_group(pattern: str, pos: int, depth: int) -> tuple[_Node, int]:
    start = pos
    pos += 1
    if pattern[pos : pos + 1] == "?":
        rest = pattern[pos + 1 : pos + 3]
        if rest[:1] in tuple(_INLINE_FLAG_CHARS) or rest[:1] in ("(", "#"):
            raise _Unsafe("inline flags, conditionals and comments")
        if pattern.startswith("?P=", pos):
            raise _Unsafe("backreference")
    alts, pos = _parse_alts(pattern, pos, depth + 1)
    if pos >= len(pattern):
        raise _Unsafe("unclosed group")
    return _Node(pattern[start : pos + 1], alts), pos + 1


def _body_has_quantifier(node: _Node) -> bool:
    for seq in node.alts or []:
        for child in seq:
            if child.quantified or _body_has_quantifier(child):
                return True
    return False


def _atom_set(node: _Node, flags: int) -> frozenset[str]:
    if node.alts is not None:
        return frozenset(_SAMPLE_CHARS)
    try:
        compiled = re.compile(node.src, flags | re.DOTALL)
    except re.error:
        return frozenset(_SAMPLE_CHARS)
    return frozenset(c for c in _SAMPLE_CHARS if compiled.fullmatch(c))


def _check_sequences(alts: list[list[_Node]], flags: int, counts: list[int]) -> None:
    for seq in alts:
        previous: _Node | None = None
        for node in seq:
            if node.quantified:
                counts[0] += 1
                if node.high == _INF:
                    counts[1] += 1
            if node.alts is not None:
                if node.quantified and (node.low, node.high) != (0, 1):
                    if _body_has_quantifier(node):
                        raise _Unsafe("repeated group contains a repeat")
                    multiple = len(node.alts) > 1
                    if multiple and node.high > _MAX_ALTERNATION_REPEAT:
                        raise _Unsafe("repeated alternation")
                _check_sequences(node.alts, flags, counts)
            if (
                previous is not None
                and previous.variable
                and node.variable
                and _atom_set(previous, flags) & _atom_set(node, flags)
            ):
                raise _Unsafe("adjacent overlapping repeats")
            previous = node


def _has_risky_structure(pattern: str, flags: int = 0) -> bool:
    """True for patterns outside the small safe subset this checker accepts.

    Rejected: inline flags, backreferences, conditionals, a repeated group
    whose body holds any repeat, an alternation repeated more than a few
    times, adjacent variable repeats over overlapping characters, and too
    many repeats overall (8 in total, 4 unbounded). An exact count counts as
    a repeat and any maximum above 16 counts as unbounded. An optional group
    (a lone trailing ``?``) may hold repeats.
    """
    try:
        alts, pos = _parse_alts(pattern, 0, 0)
        if pos < len(pattern):
            return True  # unmatched closing parenthesis
        counts = [0, 0]
        _check_sequences(alts, flags, counts)
    except (_Unsafe, RecursionError):
        return True
    return counts[0] > _MAX_QUANTIFIERS or counts[1] > _MAX_UNBOUNDED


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
            elif nxt == "n":
                add("\n")
            elif nxt == "t":
                add("\t")
            else:
                add(nxt)
            i += 2
            continue
        add(ch)
        i += 1
    for ch in "a0":
        add(ch)
    return chars


def _probe_inputs(size: int, chars: list[str]) -> list[str]:
    half = max(size // 2, 1)
    inputs = ["ab" * half + "!", " " * size + "x"]
    for ch in chars:
        inputs.append(ch * size)
        inputs.append(ch * size + "!")
    return inputs


def _probe_lengths(limit: int = 10_000) -> list[int]:
    lengths = [n for n in range(8, 33, 4) if n <= limit]
    size = 64
    while size <= limit:
        lengths.append(size)
        size *= 2
    if limit not in lengths:
        lengths.append(limit)
    return lengths


def _slow(compiled: re.Pattern, text: str) -> bool:
    """True when a search exceeds the budget twice (one retry absorbs load spikes)."""
    for _ in range(2):
        start = time.perf_counter()
        compiled.search(text)
        if time.perf_counter() - start <= PROBE_BUDGET_SECONDS:
            return False
    return True


def is_safe_regex(pattern: str, flags: int = 0) -> bool:
    """Compile, length, structure and bounded timing probe checks.

    Pass the flags the pattern will be compiled with (for example
    ``re.IGNORECASE``). A single ``re.search`` call cannot be interrupted
    in-process, so the wall-clock check only helps when slow growth already
    shows up on the small probe sizes, which run first. The structural check
    rejects every shape outside a small safe subset before any search runs.
    """
    if not isinstance(pattern, str) or not pattern or len(pattern) > MAX_REGEX_LEN:
        return False
    try:
        compiled = re.compile(pattern, flags)
    except (re.error, RecursionError, OverflowError):
        return False
    if _has_risky_structure(pattern, flags):
        return False
    own = _probe_chars(pattern)
    extra = [c for c in _EXTRA_PROBE_CHARS if c not in own]
    for chars, limit in ((own, 10_000), (extra, 256)):
        for size in _probe_lengths(limit):
            for text in _probe_inputs(size, chars):
                if _slow(compiled, text):
                    return False
    return True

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


_HIDDEN_CODES = frozenset({0x034F, 0x115F, 0x1160, 0x2800, 0x3164, 0xFFA0})


def _is_hidden_char(ch: str) -> bool:
    """Control, format and variation-selector characters can hide text."""
    code = ord(ch)
    return (
        unicodedata.category(ch) in ("Cc", "Cf")
        or code in _HIDDEN_CODES
        or 0x180B <= code <= 0x180F
        or 0xFE00 <= code <= 0xFE0F
        or 0xE0100 <= code <= 0xE01EF
    )


def _text_errors(name: str, value: object, required: bool = True) -> list[str]:
    if not isinstance(value, str):
        return [f"{name}: must be a string"]
    if required and not value.strip():
        return [f"{name}: must not be empty"]
    errors = []
    if len(value) > MAX_TEXT:
        errors.append(f"{name}: longer than {MAX_TEXT} characters")
    if any(_is_hidden_char(c) for c in value):
        errors.append(f"{name}: contains control or invisible characters")
    if any(p.search(value) for p in _MODEL_DIRECTED):
        errors.append(f"{name}: text addressed to a model is not allowed")
    for host in _URL_HOST_RE.findall(value):
        if host.lower() not in ALLOWED_HOSTS:
            errors.append(f"{name}: host not allowed: {host}")
    if _DISGUISED_HOST_RE.search(value):
        errors.append(f"{name}: host not allowed")
    return errors


def _detector_errors(detector: object) -> list[str]:
    if not isinstance(detector, dict):
        return ["detector: must be an object"]
    dtype = detector.get("type")
    if dtype not in DETECTOR_TYPES:
        return [f"detector.type: must be one of {', '.join(DETECTOR_TYPES)}"]
    errors = []
    if dtype == "regex":
        allowed = {"type", "tokens", "ignore_case"}
        extra = sorted(set(detector) - allowed)
        if extra:
            errors.append(f"detector: unknown keys for regex: {', '.join(extra)}")
        if "ignore_case" in detector and not isinstance(detector["ignore_case"], bool):
            errors.append("detector.ignore_case: must be a boolean")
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
                errors.extend(_text_errors(f"detector.tokens[{index}]", token, required=False))
            flags = re.IGNORECASE if detector.get("ignore_case") is True else 0
            if not errors and not is_safe_regex(build_pattern(tokens), flags):
                errors.append("detector.tokens: resulting pattern is not a safe regex")
    elif "tokens" in detector:
        errors.append("detector.tokens: only allowed for regex detectors")
    for key, val in detector.items():
        if key == "type" or (dtype == "regex" and key in ("tokens", "ignore_case")):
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


def validate_rule(data: dict) -> list[str]:
    """Return a list of problems; an empty list means the rule is valid."""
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
        errors.extend(_detector_errors(data["detector"]))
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


def _read_rules_file(path: Path) -> list[dict]:
    try:
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            raise RulesError(f"{path.name}: symbolic links are not allowed")
        if not stat.S_ISREG(info.st_mode):
            raise RulesError(f"{path.name}: not a regular file")
        if info.st_size > MAX_RULES_FILE_BYTES:
            raise RulesError(f"{path.name}: file too large")
        raw = path.read_bytes().decode("utf-8")
        doc = json.loads(raw, object_pairs_hook=_reject_duplicate_keys)
    except RulesError:
        raise
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise RulesError(f"{path.name}: cannot read: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list):
        raise RulesError(f"{path.name}: must be an object with a 'rules' list")
    extra = sorted(set(doc) - {"schema", "rules"})
    if extra:
        raise RulesError(f"{path.name}: unknown top-level keys: {', '.join(extra)}")
    return doc["rules"]


def _to_rule(data: dict) -> Rule:
    return Rule(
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


def load_rules(rules_dir: Path, include_learned: bool = True) -> list[Rule]:
    """Load shipped (and optionally learned) rules; any problem raises RulesError."""
    rules_dir = Path(rules_dir)
    files = [("rules.json", False)]
    if include_learned:
        files.append(("learned.json", True))
    rules: list[Rule] = []
    seen: set[str] = set()
    problems: list[str] = []
    for name, learned in files:
        for index, data in enumerate(_read_rules_file(rules_dir / name)):
            errs = validate_rule(data)
            label = f"{name}[{index}] {data.get('id') if isinstance(data, dict) else '?'}"
            if not errs:
                is_lrn = bool(_LEARNED_ID_RE.fullmatch(data["id"]))
                if is_lrn != learned:
                    errs = ["id: learned rules (LRN-n) belong only in learned.json"]
                elif data["id"] in seen:
                    errs = [f"duplicate id {data['id']}"]
            if errs:
                problems.append(f"{label}: " + "; ".join(errs))
                continue
            seen.add(data["id"])
            rules.append(_to_rule(data))
    if problems:
        raise RulesError("invalid rules: " + " | ".join(problems))
    return rules


# ----------------------------------------------------------------- scoring


def score(findings: list[Finding], excluded_executable: bool = False) -> tuple[int, str]:
    """Return (score, band) using severity weights and per-rule hit decay."""
    per_rule: dict[str, list[Finding]] = {}
    for f in findings:
        if f.severity not in SEVERITY_WEIGHTS:
            raise ValueError(f"unknown severity: {f.severity!r}")
        if math.isnan(f.confidence):
            raise ValueError("confidence is not a number")
        per_rule.setdefault(f.rule_id, []).append(f)
    total = 0.0
    for hits in per_rule.values():
        for weight, f in zip(HIT_WEIGHTS, hits):
            conf = min(1.0, max(0.0, f.confidence))
            total += SEVERITY_WEIGHTS[f.severity] * conf * weight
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
