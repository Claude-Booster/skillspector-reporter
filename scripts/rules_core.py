"""Pure rule model, validation, scoring and version helpers.

Standard library only. No process, network or file-write code lives here:
the only I/O is reading the rules JSON files in ``load_rules``.
"""

from __future__ import annotations

import json
import math
import re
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
_LEARNED_ID_RE = re.compile(r"LRN-[0-9]{1,6}")
_URL_HOST_RE = re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://([^/\s:?#]+)")
_TAG_LINK_RE = re.compile(r"/releases/tag/v?(\d+(?:\.\d+)*)(?![\w.+-])")
_VERSION_RE = re.compile(r"v?(\d+(?:\.\d+)*)")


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


def _has_nested_unbounded(pattern: str) -> bool:
    """True when a group that holds an unbounded repeat is itself repeated unbounded."""
    n = len(pattern)
    stack: list[bool] = []
    i = 0

    def unbounded_at(pos: int) -> int:
        """Length of an unbounded quantifier at pos, else 0."""
        if pos >= n:
            return 0
        if pattern[pos] in "*+":
            return 1
        if pattern[pos] == "{":
            m = re.compile(r"\{\d*,\}").match(pattern, pos)
            if m:
                return m.end() - pos
        return 0

    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            q = unbounded_at(i)
            if q and stack:
                stack[-1] = True
            i += q
            continue
        if ch == "[":
            j = i + 1
            if j < n and pattern[j] == "^":
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 2 if pattern[j] == "\\" else 1
            i = j + 1
            q = unbounded_at(i)
            if q and stack:
                stack[-1] = True
            i += q
            continue
        if ch == "(":
            stack.append(False)
            i += 1
            continue
        if ch == ")":
            inner = stack.pop() if stack else False
            i += 1
            q = unbounded_at(i)
            if q and inner:
                return True
            if stack and (q or inner):
                stack[-1] = True
            i += q
            continue
        q = unbounded_at(i)
        if q:
            # quantifier on the previous atom (a plain character)
            if stack:
                stack[-1] = True
            i += q
            continue
        i += 1
    return False


def _probe_inputs(size: int) -> list[str]:
    half = max(size // 2, 1)
    return [
        "a" * size,
        "a" * size + "!",
        " " * size + "x",
        "ab" * half + "!",
        "0" * size + "-",
    ]


def _probe_lengths() -> list[int]:
    lengths = list(range(8, 33, 4))
    size = 64
    while size <= 10_000:
        lengths.append(size)
        size *= 2
    lengths.append(10_000)
    return lengths


def is_safe_regex(pattern: str) -> bool:
    """Compile, length, nested-repeat and bounded timing probe checks."""
    if not isinstance(pattern, str) or not pattern or len(pattern) > MAX_REGEX_LEN:
        return False
    try:
        compiled = re.compile(pattern)
    except (re.error, RecursionError, OverflowError):
        return False
    if _has_nested_unbounded(pattern):
        return False
    # Short inputs first: runaway backtracking shows up at small sizes
    # before a single call can take long.
    for size in _probe_lengths():
        for text in _probe_inputs(size):
            start = time.perf_counter()
            compiled.search(text)
            if time.perf_counter() - start > PROBE_BUDGET_SECONDS:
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


def _text_errors(name: str, value: object, required: bool = True) -> list[str]:
    if not isinstance(value, str):
        return [f"{name}: must be a string"]
    if required and not value.strip():
        return [f"{name}: must not be empty"]
    errors = []
    if len(value) > MAX_TEXT:
        errors.append(f"{name}: longer than {MAX_TEXT} characters")
    if any(unicodedata.category(c) in ("Cc", "Cf") for c in value):
        errors.append(f"{name}: contains control or invisible characters")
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
            if not is_safe_regex(build_pattern(tokens)):
                errors.append("detector.tokens: resulting pattern is not a safe regex")
    elif "tokens" in detector:
        errors.append("detector.tokens: only allowed for regex detectors")
    for key, val in detector.items():
        if key == "type" or (dtype == "regex" and key in ("tokens", "ignore_case")):
            continue
        if not isinstance(key, str) or len(key) > 60:
            errors.append("detector: bad parameter name")
        elif not _simple_param(val):
            errors.append(f"detector.{key}: must be a short string, number, boolean or list of those")
    return errors


def _simple_param(val: object) -> bool:
    if isinstance(val, (bool, int, float)):
        return True
    if isinstance(val, str):
        return len(val) <= MAX_TEXT
    if isinstance(val, list):
        return len(val) <= 50 and all(
            isinstance(v, (bool, int, float)) or (isinstance(v, str) and len(v) <= MAX_TEXT)
            for v in val
        )
    return False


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
            text_errors = _text_errors(name, data[name])
            errors.extend(text_errors)
            directed = name in ("why", "fix") and isinstance(data[name], str)
            if directed and any(p.search(data[name]) for p in _MODEL_DIRECTED):
                errors.append(f"{name}: text addressed to a model is not allowed")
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
        if not path.is_file():
            raise RulesError(f"{path.name}: file not found")
        if path.stat().st_size > MAX_RULES_FILE_BYTES:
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
        per_rule.setdefault(f.rule_id, []).append(f)
    total = 0.0
    for hits in per_rule.values():
        for weight, f in zip(HIT_WEIGHTS, hits):
            total += SEVERITY_WEIGHTS.get(f.severity, 0) * f.confidence * weight
    value = min(100, math.floor(total + 1e-9))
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
    m = _VERSION_RE.match(text.strip()) if isinstance(text, str) else None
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
