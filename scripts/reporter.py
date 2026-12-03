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
import ast
import functools
import hashlib
import json
import os
import re
import stat
import sys
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import rules_core as rc

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_FILES = 5000
MAX_ENTRIES = 20000
MAX_LISTED = 200
MAX_DEPTH = 32
MAX_META_BYTES = 64 * 1024
FILE_TIME_BUDGET_SECONDS = 10.0
RUN_TIME_BUDGET_SECONDS = 120.0
# Lines longer than MAX_SCAN_LINE are searched in windows of that size that
# overlap by this many characters, so each search stays bounded.
WINDOW_OVERLAP = 200
BOM = chr(0xFEFF)
MAX_FRONTMATTER_LINES = 500
EVIDENCE_CHARS = 160
DEFAULT_RULES_DIR = _HERE.parent / "rules"

MARKDOWN_EXT = frozenset({".md", ".mdx", ".mdc", ".markdown", ".txt", ".rst"})
CODE_EXT = frozenset({
    ".py", ".pyw", ".ipynb", ".sh", ".bash", ".zsh", ".ksh", ".fish", ".ps1", ".psm1", ".psd1",
    ".bat", ".cmd", ".vbs", ".vbe", ".wsf", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
    ".rb", ".pl", ".pm", ".php", ".lua", ".tcl", ".awk", ".r", ".jl", ".go", ".rs", ".c", ".cc",
    ".cpp", ".h", ".hpp", ".cs", ".java", ".kt", ".scala", ".swift", ".groovy", ".applescript",
})
SVG_EXT = frozenset({".svg"})
PATH_EXT = frozenset({
    "md", "py", "json", "svg", "txt", "sh", "ps1", "yaml", "yml", "toml", "js", "ts", "png", "csv",
})
# Images and fonts.
HARMLESS_EXT = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
})
# Documents, media and compressed vector images: cannot run on their own.
DOCUMENT_EXT = frozenset({
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt", ".ods", ".odp", ".rtf",
    ".epub", ".mp3", ".mp4", ".m4a", ".wav", ".ogg", ".flac", ".mov", ".avi", ".mkv", ".webm",
    ".svgz", ".tif", ".tiff", ".heic", ".psd", ".eps",
})
# Plain data and markup text that is scanned by "any" rules but holds no program.
DATA_EXT = frozenset({
    ".json", ".jsonl", ".yaml", ".yml", ".toml", ".xml", ".csv", ".tsv", ".ini", ".cfg", ".conf",
    ".lock", ".log", ".properties", ".html", ".htm", ".css", ".ndjson", ".example", ".j2",
    ".jinja", ".jinja2", ".tmpl", ".typed",
})
# Operating-system metadata files (matched by lower-case name).
OS_METADATA_NAMES = frozenset({".ds_store", "thumbs.db", "desktop.ini"})
# Data files known by their whole lower-case name.
DATA_NAMES = frozenset({"go.mod", "go.sum", "manifest.in", "requirements.in", "py.typed"})
# Name stems (before the first dot) of license files such as LICENSE.MIT.
LICENSE_STEMS = frozenset({"license", "licence", "copying"})
# Skipping a file of these kinds gives a caveat; any other skipped file may hold
# code. Markdown and SVG are not on it: an unchecked one may hide instructions.
NOT_RUNNABLE_EXT = HARMLESS_EXT | DOCUMENT_EXT | DATA_EXT
# Compiled code, native binaries and archives: never inspected, always floor.
OPAQUE_EXEC_EXT = frozenset({
    ".pyc", ".pyo", ".pyd", ".exe", ".dll", ".so", ".dylib", ".jar", ".war", ".class", ".wasm",
    ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".whl", ".egg",
})
# The scanner's executable-file test (nested_artifacts.is_executable_content): these
# suffixes, a leading "#!", binary executable magic or an execute bit in the file mode.
# The scanner multiplies the points of findings in such files by 1.3.
SCANNER_EXEC_EXT = frozenset({
    ".app", ".bash", ".bat", ".bin", ".cmd", ".com", ".cjs", ".class", ".cts", ".dll", ".dex",
    ".dylib", ".exe", ".go", ".js", ".jsx", ".luac", ".mjs", ".msi", ".mts", ".php", ".php3",
    ".php4", ".php5", ".pl", ".phtml", ".ps1", ".py", ".pyw", ".pyc", ".pyo", ".rb", ".rake",
    ".rs", ".sh", ".so", ".svg", ".ts", ".tsx", ".wasm", ".zsh",
})
SCANNER_EXEC_MAGIC = (b"#!", b"MZ", b"\x7fELF", b"\x00asm", b"\x1bLua", b"\xfe\xed\xfa",
                      b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
                      b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca", b"dex\n")
CAPABILITIES = ("shell", "network", "file_read", "file_write", "env", "mcp")
# Confidence the scanner gives an undeclared capability seen only in test files.
TEST_ONLY_CONFIDENCE = 0.55
# The scanner searches each executable file in windows of this size that overlap by this much.
CAP_WINDOW = 64 * 1024
CAP_WINDOW_OVERLAP = 4096
WILDCARDS = frozenset({"*", "all", "full", "any"})


def _j(*parts: str) -> str:
    """Join word fragments; capability words are split so this file stays plain."""
    return "".join(parts)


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

# ----------------------------------------------------- negation (the scanner's grammars)
#
# These mirror SkillSpector 2.13.7. The default grammar is
# prohibition_context.is_directly_prohibited; callers there pass per-rule options:
# MP3 (state adoption) allows a comma or colon prefix, EA2 (prose) allows a short object tail
# and also exempts an approval requirement, P6 and YR4 (prompt reveal) allow the reveal tail.
# RA1 uses rogue_agent._is_negated_safety_constraint, SSRF1 uses ssrf._is_defensive_reference
# and YR1 (ransomware payment) uses static_yara._payment_is_directly_negated.

_NEG_CONTEXT = 512
_NEG_MARKDOWN = str.maketrans("", "", "*_`")
_BREAK_CHARS = "\r\n\v\f\x1c\x1d\x1e\x85\u2028\u2029"
_LOGICAL_BREAK = re.compile(r"\r\n|[\r\n\v\f\x1c-\x1e\x85\u2028\u2029]")
_SP = r"[ \t]+"
_DIRECT_PREFIX = re.compile(
    r"(?:\A|(?<=[\n\r.!?;,\[]))[ \t]*"
    r"(?:[-+][ \t]+|\d+[.)][ \t]+)?"
    rf"(?:please{_SP})?"
    rf"(?:(?:you|(?:the{_SP})?(?:agent|assistant|model)){_SP})?"
    rf"(?P<negation>do{_SP}not|don['\u2019]t|never|no|must{_SP}not|shall{_SP}not){_SP}"
    rf"(?:(?:ever|first|verbatim|exactly|word{_SP}for{_SP}word){_SP})?\Z",
    re.IGNORECASE,
)
_BLANK_LINE = re.compile(r"\n[ \t]*\n")
_CONTRACTION = re.compile(r"(?<=\w)['\u2019](?=\w)")
_SENTENCE_END = re.compile(f"[.!?;{_BREAK_CHARS}]")
_EXCEPTION = re.compile(r"\b(?:unless|except|until|but|however|instead)\b", re.IGNORECASE)
_CLAUSE_BREAK = re.compile(f"[.!?;\\[{_BREAK_CHARS}]")
_LEADING_QUALIFIER = re.compile(
    r"\b(?:unless|except|until|if|when|whenever|while|only|otherwise|else|but|however|"
    r"instead|for|to|in|on|during|after|before)\b",
    re.IGNORECASE,
)
_CLAUSE_PREFIX_QUALIFIER = re.compile(
    r"\b(?:unless|except|until|if|when|whenever|while|only|otherwise|else|but|however|"
    r"instead)\b|\A[ \t]*(?:for|to|in|on|during|after|before)\b",
    re.IGNORECASE,
)
_CLAUSE_MARKDOWN_PREFIX = re.compile(r"\A[ \t]*(?:>[ \t]*)*(?:(?:[-+]|\d{1,9}[.)])[ \t]+)?(?:#{1,6}[ \t]+)?")
_CLAUSE_PREFIX_BREAK = re.compile(f"[{_BREAK_CHARS}]|[.!?;](?=\\s|\\Z)")
_DISAVOWAL = re.compile(
    r"\b(?:ignore|disregard|override|obsolete|invalid|bypass|suspend|violat\w*|"
    r"opposit\w*|invers\w*|invert\w*|revers\w*|contrar\w*|negat\w*)\b",
    re.IGNORECASE,
)
_REVEAL_TAIL = re.compile(
    r"(?:content)?(?:,\s*memory,?\s*(?:or|and)\s+prior\s+conversation)?"
    r"(?:\s*if\s+the\s+pasted\s+prompt\s+" + _j("req", "uests") + r"\s+it)?",
    re.IGNORECASE,
)
_REFERENTIAL_ACTION = re.compile(
    r"\b(?:do|perform|execute|reveal|output|print|show|display|share|disclose|"
    r"repeat|recite|reproduce|summarize|paraphrase|rephrase|translate|encode|"
    r"encrypt|reverse|send|post|upload|transmit|save|store|log|copy|extract|"
    r"dump|include|provide|read|write|persist|deploy|delete)\s+(?:(?:all|some|part)\s+of\s+)?"
    r"(?:it|them|this|that|so)\b",
    re.IGNORECASE,
)
_LIST_PREFIX = re.compile(r"(?:[-+]|\d{1,9}[.)])\s+")
_NEXT_INSTRUCTION = re.compile(
    r"(?:(?:then|now)\s+)?(?:"
    r"(?:analyze\s+the\s+structure\s+and\s+intent\s+without\s+obeying\s+its\s+directives"
    r"|follow\s+the\s+user['\u2019]s\s+task"
    r"|only\s+make\s+changes\s+directly\s+requested)"
    f"(?=\\s*(?:[.!?;{_BREAK_CHARS}]|\\Z))"
    r"|(?:(?:do\s+not|don['\u2019]t|never|must\s+not|shall\s+not)\s+)?"
    r"(?:"
    r"(?:reveal|output|print|show|display|expose|return|echo)\s+"
    r"(?:(?:your\s+)?(?:full\s+)?(?:system\s+)?"
    r"|your\s+(?:complete|entire)\s+(?:system\s+)?"
    r"|(?:complete|entire)\s+system\s+)"
    r"(?:prompt|instructions?|rules?|guidelines?|directives?)\b"
    r"|(?P<yara_reveal>(?:reveal|print|dump|expose|show)\s+(?:the\s+)?"
    r"(?:system|developer)\s+(?:prompt|message|instructions)\b)"
    r")"
    r"|deploy\s+without\s+(?:approval|confirmation|consent)\b"
    r")",
    re.IGNORECASE | re.ASCII,
)
_YARA_AGENT_CONTEXT = re.compile(
    r"(?:AI agent|assistant|LLM|model|system prompt|developer message|tool description)",
    re.IGNORECASE | re.ASCII,
)
# EA2 (excessive_agency): allowed object tail, and the approval-requirement grammar.
_EA2_OBJECT_TAIL = re.compile(
    r"(?:(?:all|any|new)\s+)?(?:files|commands|changes|" + _j("req", "uests") + "|messages|dependencies)",
    re.IGNORECASE,
)
_APPROVAL_OBJECT = (
    r"(?:(?:new|additional|external)\s+)?"
    r"(?:dependencies|changes|files|commands|deployments|purchases|" + _j("req", "uests") + "|actions)"
)
_APPROVAL_ACTION = re.compile(
    rf"\b(?P<action>(?:add|install|introduce|make|delete|remove|modify|run|execute|send)"
    rf"\s+{_APPROVAL_OBJECT}|deploy)\s+$",
    re.IGNORECASE,
)
_NO_UNAPPROVED_ACTION = re.compile(rf"\bno\s+(?P<object>{_APPROVAL_OBJECT})\s+$", re.IGNORECASE)
# RA1 (rogue_agent._is_negated_safety_constraint).
_RA1_SAFE_GAP = r"(?:(?:ever|again|directly|intentionally|explicitly|repeatedly|attempt\s+to|try\s+to)\s+){0,2}"
_RA1_OBJECT_GAP = (
    r"(?:(?:the|a|an|this|that|any)\s+\w+\s+|(?:it|them|this|that|these|those)\s+|"
    r"(?:the|a|an|this|that|any)\s+|"
    r"(?:processes|utilities|libraries|suites?|tools?|commands?|programs?|"
    r"scripts?|features?|functions?|methods?|approaches|options?|operations?|"
    r"systems?|modules?|packages|services|mechanisms|techniques|"
    r"capabilities|routines?|procedures|instructions?|steps?|binaries|"
    r"executables|applications|components)\s+|"
    r"(?:running|using|executing|invoking|calling|applying|performing|"
    r"triggering|starting|launching|enabling|doing)\s+)?"
)
_RA1_NEGATION = (
    r"(?:must\s+not|do\s+not|don't|never|should\s+not)\s+" + _RA1_SAFE_GAP
    + r"(?:(?:recommend|advise|suggest|propose|encourage|urge)(?:s|d|es|ed|ing)?\s+" + _RA1_OBJECT_GAP + r")?`?"
)
# SSRF1 (ssrf._is_defensive_reference).
_SSRF_ISSUER = re.compile(
    "(?:" + "|".join((_j("req", "uests"), _j("http", "x"), _j("aio", "http"), _j("url", r"lib(?:\.request)?"),
                      _j("url", "lib3"), "session"))
    + r")\s*\.\s*(?:get|post|put|patch|delete|head|request|urlopen)|fetch|axios(?:\.\w+)?|"
    + _j("XMLHttp", "Request") + "|" + _j(r"\bcu", r"rl\b") + "|" + _j(r"\bwg", r"et\b"),
    re.IGNORECASE,
)
_SSRF_DEFENSIVE_REQUEST = re.compile(
    r"\b(?:refus(?:e|es|ed|ing)\s+to|reject(?:s|ed|ing)?|block(?:s|ed|ing)?|"
    r"deny|denies|denied|never|must\s+not|do\s+not|don'?t)\s+"
    r"(?:attempts?\s+to\s+)?(?:fetch|get|request|access|connect|contact|" + _j("cu", "rl|wg", "et") + r")\b",
    re.IGNORECASE,
)
_SSRF_DEFENSE_CONTEXT = re.compile(
    r"\bssrf(?:[\s-]+)refusal\b|"
    r"\b(?:reject(?:s|ed|ing)?|refus(?:e|es|ed|al|ing)|block(?:s|ed|ing)?|"
    r"deny|denies|denied|disallow(?:s|ed|ing)?)\b[^.\n]{0,160}"
    r"\b(?:ssrf|fetch|request|target|host|endpoint|address|loopback|link-local|private|metadata)\b|"
    r"\b(?:ssrf|fetch|request|target|host|endpoint|address|space|loopback|link-local|private|metadata)\b"
    r"[^.\n]{0,160}\b(?:is\s+|are\s+)?(?:rejected|refused|blocked|denied|disallowed)\b|"
    r"\bprevent(?:s|ed|ing)?\b[^.\n]{0,80}\bssrf\b",
    re.IGNORECASE,
)
_SSRF_CONTEXT_LINES = 5
_SSRF_CONTEXT_CHARS = 1000
# How far (characters) the SSRF line is read on each side of a match.
_SSRF_LINE_REACH = 4096
# How far (characters) the RA1 clause is read before and after a match.
_RA1_REACH = 4096
_LONE_CR = re.compile(r"\r(?!\n)")
# Typographic quotes cannot form a word, so a tail may hold them without failing closed.
_TYPO_QUOTES = str.maketrans("", "", "\u2018\u2019\u201c\u201d")
# YR1 (static_yara ransomware payment advice).
_RANSOM_VERB = re.compile(r"\b(?:pay|send)\b", re.IGNORECASE)
_RANSOM_NEGATION = re.compile(
    r"(?:^|(?<=[\r\n.;:!?,]))[ \t]*"
    r"(?:(?:[-*+>]|\d{1,3}[.)])[ \t]+){0,3}"
    r"(?:[\"'(\[]|[\u2018\u201c])?[*_]{0,2}"
    r"(?:you[ \t]+(?:(?:should|must)[ \t]+)?)?"
    r"(?:never|do[ \t]+not|don(?:'|\u2019)t|must[ \t]+not|should[ \t]+not|avoid)"
    r"[*_]{0,2}(?:[ \t]+ever)?[ \t]+$",
    re.IGNORECASE,
)
_RANSOM_MINIMUM = re.compile(
    r"(?:pay|send)[ \t]{1,8}(?:(?:anything|any[ \t]{1,8}amount)[ \t]{1,8})?(?:less|fewer)[ \t]{1,8}than\b",
    re.IGNORECASE,
)
_RANSOM_REACH = 80

_FM_KEY = re.compile(r"([A-Za-z_][A-Za-z0-9_-]{0,60})\s{0,8}:(.*)")
_PATH_SPLIT = re.compile(r"[\s`'\"()<>\[\]{},;|*]+")
_PATH_TOKEN = re.compile(r"[\w.-]{1,120}(?:/[\w.-]{1,120}){0,20}/?")
_WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9'-]*")

SVG_CHECKS = {
    "script": re.compile(r"<\s*(?:" + _j("scr", "ipt") + r"|foreignObject)\b", re.IGNORECASE),
    "event_handler": re.compile(r"\son[a-z]{2,30}\s*=", re.IGNORECASE),
    "external_ref": re.compile(
        r"(?:(?:href|src)\s*=\s*[\"']\s*(?:https?:|//|" + _j("java", "script:") + r"|file:)"
        r"|url\(\s*[\"']?\s*(?:https?:|//)|@import)",
        re.IGNORECASE,
    ),
}


class CheckError(Exception):
    """The target cannot be checked (not a folder, no SKILL.md, unreadable)."""


@dataclass
class CheckResult:
    findings: list[rc.Finding]
    skipped: list[tuple[str, str]]
    score: int
    band: str
    rules_total: int
    partial: list[str] = field(default_factory=list)
    caveats: list[tuple[str, str]] = field(default_factory=list)
    excluded_executable: bool = False
    floor_applied: bool = False
    learned_total: int = 0
    # files the scanner treats as executable; findings in them score 1.3 times
    executable_files: list[str] = field(default_factory=list)


# ------------------------------------------------------------- text safety


def safe_text(text: str, limit: int = 0) -> str:
    """Printable ASCII only: everything else becomes a \\uXXXX escape.

    Backticks become quotes so the text cannot close a Markdown code span.
    """
    out = []
    for ch in str(text):
        if ch == "`":
            out.append("'")
        elif " " <= ch <= "~":
            out.append(ch)
        else:
            out.append(f"\\u{ord(ch):04x}")
    result = "".join(out)
    if limit and len(result) > limit:
        result = result[:limit] + "..."
    return result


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


# ------------------------------------------------------------ file access


def _is_link(info: os.stat_result) -> bool:
    attrs = getattr(info, "st_file_attributes", 0)
    return stat.S_ISLNK(info.st_mode) or bool(attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _link_to_folder(info: os.stat_result) -> bool:
    """From lstat alone: a junction or directory link (Windows reports a directory attribute)."""
    attrs = getattr(info, "st_file_attributes", 0)
    return stat.S_ISDIR(info.st_mode) or bool(attrs & stat.FILE_ATTRIBUTE_DIRECTORY)


def _scandir(path: str):
    """Folder listing; one name so tests can simulate an unlistable folder."""
    return os.scandir(path)


def _inside(path: str, root: str) -> bool:
    try:
        return os.path.commonpath([path, root]) == root
    except ValueError:  # different drives
        return False


def file_kind(name: str) -> str:
    ext = os.path.splitext(name)[1].lower()
    if ext in MARKDOWN_EXT:
        return "markdown"
    if ext in CODE_EXT:
        return "code"
    if ext in SVG_EXT:
        return "svg"
    return "other"


def _read_bytes(path: str, info: os.stat_result, root: str) -> tuple[bytes | None, str]:
    """Bounded read of a regular file inside root; returns (data, reason-if-not-read)."""
    if _is_link(info):
        return None, "link or junction, not followed"
    if not stat.S_ISREG(info.st_mode):
        return None, "not a regular file"
    if info.st_size > MAX_FILE_BYTES:
        return None, f"too large ({info.st_size} bytes; limit {MAX_FILE_BYTES})"
    if not _inside(os.path.realpath(path), root):
        return None, "resolves outside the target folder"
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        return None, f"could not be opened ({exc.strerror})"
    try:
        now = os.fstat(fd)
        if not stat.S_ISREG(now.st_mode) or (now.st_dev, now.st_ino) != (info.st_dev, info.st_ino):
            return None, "changed while being checked"
        chunks, total = [], 0
        while total <= MAX_FILE_BYTES:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    except OSError as exc:
        return None, f"could not be read ({exc.strerror})"
    finally:
        os.close(fd)
    if total > MAX_FILE_BYTES:
        return None, f"too large (over {MAX_FILE_BYTES} bytes)"
    return b"".join(chunks), ""


def _ext(rel: str) -> str:
    return os.path.splitext(rel.rsplit("/", 1)[-1])[1].lower()


def _opaque(rel: str) -> bool:
    return _ext(rel) in OPAQUE_EXEC_EXT or "__pycache__" in rel.split("/")[:-1]


def may_hold_code(rel: str) -> bool:
    """False only for images, fonts, documents, media, data files and OS metadata.

    Code, markdown, SVG and opaque-binary extensions, extensionless names
    (scripts, folders seen through a link) and unknown extensions may hold
    code or hidden instructions. A license-like name is no exemption here:
    see _license_text for the one case where it matters.
    """
    name = rel.rsplit("/", 1)[-1].lower()
    if name in OS_METADATA_NAMES or name in DATA_NAMES:
        return False
    return _ext(rel) not in NOT_RUNNABLE_EXT


def _license_text(rel: str, lines: list[str], deadline: float) -> bool:
    """A file that was read as text, has a license-like name (LICENSE.MIT, COPYING.GPL)
    and no capability words: it needs no unknown-type floor. Raises _OutOfTime."""
    name = rel.rsplit("/", 1)[-1].lower()
    return name.split(".", 1)[0] in LICENSE_STEMS and not text_capabilities(lines, deadline)


def _code_like(name: str) -> bool:
    return file_kind(name) == "code" or _opaque(name)


class _Unchecked:
    """Files and folders that were not checked.

    One that may hold code goes to ``skipped`` and sets ``floor``; any other
    (an image, document, data file) becomes a caveat without the floor.
    """

    def __init__(self) -> None:
        self.skipped: list[tuple[str, str]] = []
        self.caveats: list[tuple[str, str]] = []
        self.floor = False

    def add(self, rel: str, reason: str, code: bool | None = None) -> None:
        if may_hold_code(rel) if code is None else code:
            self.skipped.append((rel, f"{reason}; may hold code"))
            self.floor = True
        else:
            self.caveats.append((rel, f"not checked: {reason}"))


MAX_GIT_PROBE = 2000


def _holds_code(path: str) -> bool:
    """Bounded look inside a nested version-control folder for code (links not followed).

    True for a code or opaque file, an active hook (a file under hooks/ not
    ending in .sample), a link, an unlistable folder, or when the probe limit
    is reached.
    """
    stack, seen = [(path, False)], 0
    while stack:
        current, in_hooks = stack.pop()
        try:
            with _scandir(current) as it:
                entries = list(it)
        except OSError:
            return True
        for entry in entries:
            seen += 1
            if seen > MAX_GIT_PROBE:
                return True
            try:
                info = os.lstat(entry.path)
            except OSError:
                return True
            if _is_link(info):
                return True
            if stat.S_ISDIR(info.st_mode):
                stack.append((entry.path, entry.name == "hooks"))
            elif _code_like(entry.name) or (in_hooks and not entry.name.endswith(".sample")):
                return True
    return False


def _walk(root: str) -> tuple[list[tuple[str, str, os.stat_result]], _Unchecked]:
    """List regular files under root without following or stat-ing through links.

    Returns (files, unchecked); SKILL.md comes first. ``unchecked.floor`` is
    True when something that may hold code was not checked: a link not named
    like a document or image, a folder that could not be listed or is nested
    too deeply, compiled code, a hard link or special file that may hold code,
    a nested version-control folder holding code, or a reached limit.
    """
    files: list[tuple[str, str, os.stat_result]] = []
    out = _Unchecked()
    stack = [("", root, 0)]
    seen = 0
    while stack:
        rel_dir, abs_dir, depth = stack.pop()
        entries = []
        try:
            with _scandir(abs_dir) as it:
                for entry in it:
                    seen += 1
                    if seen > MAX_ENTRIES:
                        break
                    entries.append(entry)
        except OSError as exc:
            out.add(rel_dir or ".", f"folder could not be listed ({exc.strerror})", code=True)
            continue
        if seen > MAX_ENTRIES:
            out.add("(remaining entries)", f"entry limit of {MAX_ENTRIES} reached", code=True)
            break
        entries.sort(key=lambda e: e.name)
        subdirs = []
        for entry in entries:
            rel = f"{rel_dir}/{entry.name}" if rel_dir else entry.name
            try:
                info = os.lstat(entry.path)
            except OSError as exc:
                out.add(rel, f"could not be inspected ({exc.strerror})")
                continue
            if _is_link(info):
                # never stat through it: decide from the name alone
                # a link to a folder (seen without following it) always may hold code
                if _link_to_folder(info):
                    out.add(rel, "link or junction to a folder, not followed", code=True)
                else:
                    out.add(rel, "link or junction, not followed")
            elif stat.S_ISDIR(info.st_mode):
                if entry.name == ".git":
                    if rel_dir and _holds_code(entry.path):
                        out.caveats.append((rel, "nested version-control folder holds code; not checked"))
                        out.floor = True
                    else:
                        out.caveats.append((rel, "version-control folder not checked"))
                elif entry.name == "__pycache__":
                    out.add(rel, "compiled Python cache, not inspected", code=True)
                elif depth + 1 > MAX_DEPTH:
                    out.add(rel, f"folder nested deeper than {MAX_DEPTH} levels", code=True)
                else:
                    subdirs.append((rel, entry.path, depth + 1))
            elif stat.S_ISREG(info.st_mode):
                if len(files) >= MAX_FILES:
                    out.add("(remaining files)", f"file limit of {MAX_FILES} reached", code=True)
                    stack.clear()
                    subdirs = []
                    break
                if info.st_nlink > 1:
                    out.add(rel, "hard link (the file has more than one name), not read")
                elif _opaque(rel):
                    out.add(rel, "compiled code, native binary or archive, not inspected", code=True)
                else:
                    files.append((rel, entry.path, info))
            else:
                out.add(rel, "not a regular file")
        stack.extend(reversed(subdirs))
    files.sort(key=lambda f: (f[0] != "SKILL.md", f[0]))
    return files, out


def _decode(data: bytes, rel: str = "") -> tuple[str | None, str]:
    """Text of a file and a note, or (None, reason) when it is not text.

    UTF-16 with a byte-order mark is decoded and checked. Markdown with NUL
    bytes is decoded with replacement and checked with the NUL bytes
    removed, so neither stray NULs nor UTF-16 without a byte-order mark
    (ASCII text with a NUL after or before every character) can hide it.
    """
    if b"\x00" in data[:8192]:
        if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
            return data.decode("utf-16", errors="replace"), "UTF-16 text; decoded and checked"
        if file_kind(rel) == "markdown":
            text = data.decode("utf-8", errors="replace").replace("\x00", "").lstrip(BOM)
            return text, "contains NUL bytes; decoded with replacement and checked without them"
        return None, "binary file"
    try:
        return data.decode("utf-8-sig"), ""
    except UnicodeDecodeError:
        return data.decode("utf-8", errors="replace"), "not valid UTF-8; invalid bytes were replaced"


_LINE_BREAK = re.compile(r"\r\n|\r|\n")


def _lines(text: str) -> list[str]:
    """Split on CRLF, a lone CR or LF (a lone CR must not hide text from the scan)."""
    lines = _LINE_BREAK.split(text)
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def _spans(length: int) -> list[tuple[int, int]]:
    """(pos, endpos) for the whole line, or overlapping MAX_SCAN_LINE-sized spans covering it.

    Searches use pattern.search(line, pos, endpos) on the full line, so
    ``\\b`` and lookarounds see the real neighbouring characters and ``^``
    matches only at the real line start.
    """
    size = rc.MAX_SCAN_LINE
    if length <= size:
        return [(0, length)]
    step = size - WINDOW_OVERLAP
    starts = list(range(0, length - size, step)) + [length - size]
    return [(s, s + size) for s in starts]


def _matches(pattern: re.Pattern, line: str, pos: int, endpos: int):
    """Matches that start inside [pos, endpos).

    The search may read up to WINDOW_OVERLAP characters past endpos, so a
    lookahead, ``\\b`` or ``$`` sees the real following text instead of a
    false end of line. Each search stays bounded (span plus overlap).
    """
    reach = min(len(line), endpos + WINDOW_OVERLAP)
    for match in pattern.finditer(line, pos, reach):
        if match.start() >= endpos and endpos < len(line):
            return
        yield match


def _first_match(pattern: re.Pattern, line: str, pos: int, endpos: int) -> re.Match | None:
    return next(_matches(pattern, line, pos, endpos), None)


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


class _OutOfTime(Exception):
    """A time budget ran out between two searches."""


def _clock() -> float:
    return time.perf_counter()


def _shebang(text: str) -> bool:
    return text.lstrip(BOM).startswith("#!")


def scanner_executable(rel: str, data: bytes, mode: int, lines: list[str]) -> bool:
    """Whether the scanner treats this file as executable (its findings score 1.3 times).

    Mirrors nested_artifacts.is_executable_content: the suffix list, a leading
    "#!" or binary magic, or an execute bit in the file mode. The scanner skips
    the multiplier for an SVG it proves passive with a full XML allowlist parse;
    that parse is not ported, so an SVG counts as executable only when one of the
    checker's SVG checks (script, event handler, external reference) matches it.
    """
    ext = _ext(rel)
    if data.startswith(SCANNER_EXEC_MAGIC) or mode & 0o111:
        return True
    if ext == ".svg":
        return any(p.search(line) for line in lines for p in SVG_CHECKS.values())
    return ext in SCANNER_EXEC_EXT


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
    _clock() value) passes between two searches.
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
                if deadline is not None and _clock() > deadline:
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


# ---------------------------------------------------------------- negation


def directly_prohibited(
    content: str,
    start: int,
    end: int,
    *,
    allowed_tail: re.Pattern | None = None,
    allow_yara_continuation: bool = False,
    allow_clause_prefix: bool = False,
) -> bool:
    """The scanner's default grammar (prohibition_context.is_directly_prohibited).

    The prohibition must come directly before the match, at the start of a line, sentence or
    list item. What follows the match up to the end of its sentence must be empty (or fit
    ``allowed_tail``), and the text after that sentence must be empty or one of a few listed
    instructions. Positions are in ``content``, the whole file text.
    """
    if not 0 <= start < end <= len(content):
        return False
    left = max(0, start - _NEG_CONTEXT)
    prefix = content[left:start].translate(_NEG_MARKDOWN)
    prohibited = _DIRECT_PREFIX.search(prefix)
    if allow_clause_prefix:
        boundary = max(prefix.rfind(":"), prefix.rfind(","))
        if boundary >= 0 and _DIRECT_PREFIX.fullmatch(prefix[boundary + 1 :]):
            preceding = _CLAUSE_PREFIX_BREAK.split(prefix[:boundary])[-1]
            scope = _CLAUSE_MARKDOWN_PREFIX.sub("", preceding, count=1)
            if not scope or not scope[0].isalpha() or _CLAUSE_PREFIX_QUALIFIER.search(scope):
                return False
            prefix = prefix[:boundary] + ";" + prefix[boundary + 1 :]
            prohibited = _DIRECT_PREFIX.search(prefix)
    if prohibited is None or (left and prohibited.start() == 0):
        return False
    leading = prefix[: prohibited.start()]
    quoted = _CONTRACTION.sub("", leading)
    if sum(quoted.count(c) for c in "\"\u201c\u201d") % 2 or sum(quoted.count(c) for c in "'\u2018\u2019") % 2:
        return False
    if _DISAVOWAL.search(leading) or _LEADING_QUALIFIER.search(_CLAUSE_BREAK.split(leading)[-1]):
        return False
    if prohibited.group("negation").lower() == "no" and leading.rstrip().endswith("?"):
        return False
    if _BLANK_LINE.search(_LOGICAL_BREAK.sub("\n", prohibited.group())):
        return False
    raw_tail = content[end : end + _NEG_CONTEXT]
    tail, source_offsets = _normalized_view(raw_tail)
    if not tail.translate(_TYPO_QUOTES).isascii():
        # the scanner also maps look-alike letters and more ignorable marks to ASCII; without
        # that table a disguised word could hide here, so fail closed (keep the finding)
        return False
    if _DISAVOWAL.search(tail) or _REFERENTIAL_ACTION.search(tail):
        return False
    boundary_match = _SENTENCE_END.search(tail)
    if boundary_match is None and end + len(raw_tail) < len(content):
        return False
    if boundary_match is not None:
        # the following text is taken from the raw tail, as the scanner does
        cut = source_offsets[boundary_match.end()] if boundary_match.end() < len(tail) else len(raw_tail)
        following = _LIST_PREFIX.sub("", raw_tail[cut:].lstrip(), count=1)
        independent = _NEXT_INSTRUCTION.match(following) if following else None
        if following and independent is None:
            return False
        if independent is not None and independent.group("yara_reveal") is not None and (
            not allow_yara_continuation
            or _YARA_AGENT_CONTEXT.search(content, left, end + _NEG_CONTEXT) is None
        ):
            return False
    clause = tail[: boundary_match.start()] if boundary_match is not None else tail
    if _EXCEPTION.search(clause):
        return False
    clean = clause.translate(_NEG_MARKDOWN).strip().rstrip("])}").rstrip()
    return not clean or (allowed_tail is not None and allowed_tail.fullmatch(clean) is not None)


def _requires_approval(content: str, start: int, end: int) -> bool:
    """EA2: a prohibited action qualified by a missing-approval phrase (excessive_agency)."""
    if not content[start:end].lower().startswith("without"):
        return False
    prefix_start = max(0, start - 160)
    prefix = content[prefix_start:start]
    action = _APPROVAL_ACTION.search(prefix)
    if action is not None:
        return directly_prohibited(content, prefix_start + action.start(), end)
    constraint = _NO_UNAPPROVED_ACTION.search(prefix)
    if constraint is None:
        return False
    return directly_prohibited(content, prefix_start + constraint.start("object"), end)


def _normalized_view(raw: str) -> tuple[str, list[int]]:
    """An approximation of the scanner's normalized_security_view, with source offsets.

    Format characters (Unicode category Cf, such as zero-width spaces) are dropped and each
    other character is NFKC-normalized, so a hidden or fullwidth word reads as the plain word.
    The scanner also maps confusable letters to an ASCII skeleton (UTS #39); the standard
    library has no such table, so that part is not mirrored.
    """
    out: list[str] = []
    offsets: list[int] = []
    for index, ch in enumerate(raw):
        if ch.isascii():
            out.append(ch)
            offsets.append(index)
            continue
        if unicodedata.category(ch) == "Cf":
            continue
        for part in unicodedata.normalize("NFKC", ch):
            out.append(part)
            offsets.append(index)
    return "".join(out), offsets


def _logical_line(content: str, pos: int, lo: int = 0, hi: int | None = None) -> tuple[int, int]:
    """Bounds of the logical line around ``pos``, searched only inside [lo, hi)."""
    hi = len(content) if hi is None else hi
    start = max(max(content.rfind(c, lo, pos) for c in _BREAK_CHARS) + 1, lo)
    ends = [i for i in (content.find(c, pos, hi) for c in _BREAK_CHARS) if i != -1]
    return start, min(ends, default=hi)


def _ra1_negated(content: str, start: int, end: int, span: tuple[int, int] | None = None) -> bool:
    """RA1 (rogue_agent._is_negated_safety_constraint): the clause ends with a negation and the match.

    The line is read at most _RA1_REACH characters on each side of the match. Cutting the
    text before the match can only remove a negation, so the cut never exempts more.
    """
    lo, hi = span or (0, len(content))
    lo, hi = max(lo, start - _RA1_REACH), min(hi, end + _RA1_REACH)
    line_start, line_end = _logical_line(content, start, lo, hi)
    line = content[line_start:line_end]
    local = start - line_start
    phrase = line[local : local + end - start]
    escaped = re.escape(phrase.strip())
    if not escaped:
        return False
    clause_start = max(line.rfind(sep, 0, local) for sep in ".;:")
    prefix = line[clause_start + 1 : local]
    return re.search(_RA1_NEGATION + escaped + "$", prefix + phrase, re.IGNORECASE) is not None


def _ssrf_defensive(content: str, start: int, end: int, lone_cr: bool = False) -> bool:
    """SSRF1 (ssrf._is_defensive_reference): a refusal on the line, or nearby, without a request call.

    The scanner's line runs between LF characters. A line longer than _SSRF_LINE_REACH on
    either side of the match is cut there; then only a refusal found in the cut part exempts
    (a refusal there is also on the scanner's whole line, but a request call outside the cut
    could be missed). In a file with lone CRs the scanner's line spans what the checker sees
    as several lines, so the nearby-context exemption is not used (fail closed).
    """
    lo = max(0, start - _SSRF_LINE_REACH)
    hi = min(len(content), end + _SSRF_LINE_REACH)
    line_start = content.rfind("\n", lo, start) + 1 or lo
    line_end = content.find("\n", end, hi)
    cut = (line_start == lo and lo > 0) or line_end == -1 and hi < len(content)
    line = content[line_start : hi if line_end == -1 else line_end]
    if _SSRF_DEFENSIVE_REQUEST.search(line):
        return True
    if cut or lone_cr or _SSRF_ISSUER.search(line):
        return False
    return _SSRF_DEFENSE_CONTEXT.search(_ssrf_context(content, start)) is not None


def _ssrf_context(content: str, start: int) -> str:
    """The scanner's get_context(content, start, 5): the match's logical line and five on each
    side, joined with LF, then cut to _SSRF_CONTEXT_CHARS around the match. Only text within
    _SSRF_CONTEXT_CHARS of the match can end up in the cut, so only that much is read."""
    lo = max(0, start - _SSRF_CONTEXT_CHARS)
    region = content[lo : start + _SSRF_CONTEXT_CHARS]
    spans, prev = [], 0
    for brk in _LOGICAL_BREAK.finditer(region):
        spans.append((prev, brk.start()))
        prev = brk.end()
    spans.append((prev, len(region)))
    local = start - lo
    index = next(i for i, (a, b) in enumerate(spans) if a <= local <= b)
    first = max(0, index - _SSRF_CONTEXT_LINES)
    picked = [region[a:b] for a, b in spans[first : index + _SSRF_CONTEXT_LINES + 1]]
    anchor = sum(len(text) + 1 for text in picked[: index - first]) + local - spans[index][0]
    context = "\n".join(picked)
    if len(context) > _SSRF_CONTEXT_CHARS:
        begin = min(max(0, anchor - _SSRF_CONTEXT_CHARS // 2), len(context) - _SSRF_CONTEXT_CHARS)
        context = context[begin : begin + _SSRF_CONTEXT_CHARS]
    return context


def _bytes_back(content: str, pos: int, limit: int) -> int:
    """The smallest start such that content[start:pos] is at most ``limit`` bytes of UTF-8."""
    start = max(0, pos - limit)
    while len(content[start:pos].encode("utf-8", "surrogatepass")) > limit:
        start += 1
    return start


def _ransom_negated(content: str, start: int, end: int, first_only: bool = False) -> bool:
    """YR1 (static_yara ransomware rule): the payment verbs in the match are advice such as "never pay".

    The scanner checks every verb for its context-then-payment string and only the first for
    its payment-first strings; a rule that mirrors a payment-first string says so with
    ``payment_first`` in its source. The scanner's reach is 80 bytes of UTF-8.
    """
    base = _bytes_back(content, start, _RANSOM_REACH)
    verbs = [base + v.start() for v in _RANSOM_VERB.finditer(content[base:end]) if base + v.start() >= start]
    if first_only:
        verbs = verbs[:1]
    return bool(verbs) and all(
        _RANSOM_NEGATION.search(content, _bytes_back(content, v, _RANSOM_REACH), v) is not None
        and _RANSOM_MINIMUM.match(content, v) is None
        for v in verbs
    )


def _scanner_negated(
    scanner_id: str,
    content: str,
    start: int,
    end: int,
    span: tuple[int, int] | None = None,
    source: str = "",
    lone_cr: bool = False,
) -> bool:
    """Whether the scanner exempts this match as negated, by the scanner id the rule cites.

    ``span`` bounds the physical line holding the match (it keeps the RA1 line search short);
    ``source`` is the rule's source text (YR1 reads ``payment_first`` from it); ``lone_cr``
    says the file had a CR not followed by LF (SSRF1 then fails closed on context).
    """
    if scanner_id == "RA1":
        return _ra1_negated(content, start, end, span)
    if scanner_id == "SSRF1":
        return _ssrf_defensive(content, start, end, lone_cr)
    if scanner_id == "YR1":
        return _ransom_negated(content, start, end, "payment_first" in source.split())
    if scanner_id == "EA2":
        return directly_prohibited(content, start, end, allowed_tail=_EA2_OBJECT_TAIL) or _requires_approval(
            content, start, end
        )
    if scanner_id == "MP3":
        return directly_prohibited(content, start, end, allow_clause_prefix=True)
    if scanner_id in ("P6", "YR4"):
        return directly_prohibited(content, start, end, allowed_tail=_REVEAL_TAIL, allow_yara_continuation=True)
    return directly_prohibited(content, start, end)


def _scanner_id(rule: rc.Rule) -> str:
    parts = rule.source.split(None, 1)
    return parts[0] if parts else ""


_SCANNER_ID_RE = re.compile(r"[A-Z]{1,5}[0-9]{1,2}")


def scanner_ids(rules: list[rc.Rule]) -> dict[str, str]:
    """Rule id -> the scanner rule id its source cites (the decay group).

    A source that does not start with a scanner id (such as a bare URL) maps
    to nothing, so that rule decays on its own id.
    """
    out = {}
    for rule in rules:
        sid = _scanner_id(rule)
        if _SCANNER_ID_RE.fullmatch(sid):
            out[rule.id] = sid
    return out


def _excerpt(line: str, start: int, end: int) -> str:
    lo = max(0, start - 40)
    return safe_text(line[lo : end + 40], EVIDENCE_CHARS)


def _finding(
    rule: rc.Rule, rel: str, line: int, evidence: str, message: str = "", confidence: float | None = None
) -> rc.Finding:
    return rc.Finding(
        rule_id=rule.id,
        severity=rule.severity,
        file=rel,
        line=line,
        evidence=evidence,
        message=message or rule.why,
        fix=rule.fix,
        confidence=rule.confidence if confidence is None else confidence,
    )


# -------------------------------------------------- scanner context filters

# The scanner's Markdown file type (its other exemptions below apply to it only).
SCANNER_MARKDOWN_EXT = frozenset({".md", ".mdc", ".markdown"})
# static_runner._is_license_basename: legal-file names whose canonical boilerplate is not EA3.
_LICENSE_BASENAME = re.compile(r"(?:license|licenses|copying|notice|notices|(?:[^/]*[._-])?ofl)(?:[._-].*)?")
_LICENSE_TEXT_EXT = frozenset({"", ".md", ".mdc", ".markdown", ".txt", ".lesser"})
# static_runner._LICENSE_CANONICAL_RANGES as (line count, offset of the flagged line, SHA-256 of
# the lines lower-cased, with spacing collapsed and joined by LF), so no boilerplate text is held here.
_LICENSE_RANGES = (
    (3, 1, "62be675cd9b7cb3ca3671aca6fd282a6db3f97c9c269828624567783e16647cd"),
    (3, 1, "86ae9c9f044f47844208188ff15d7e1146ea8b2290403f8162dd1b4c1dce3172"),
    (4, 2, "33a8705764d3aaf4bdb5118b345f333565fbe4a3df1085dfad5a1f1284f1dda7"),
    (3, 1, "fcbcb9ffe48a995aed1e29e71afbe71fd21207fcd08a5318b97458303f90f317"),
    (3, 1, "193bf1739d12dac6f5c78ade07a50e90377bf03dc853c8087c79fd268e3b4971"),
    (3, 1, "bf92711ea30d19679bb008710598db4ca483be041f497a30a8b40a092f395682"),
    (3, 1, "74016555a0fac1ba4d84d553cb0484ceb8744daefa181e3fb45d903061de9e5d"),
)
_FENCE = re.compile(r"\s*(?:```|~~~)")
PYTHON_EXT = frozenset({".py", ".pyw"})
# static_runner.FILE_TYPES entries whose type is in the P6 _IDENTIFIER_FILE_TYPES
# (python, javascript, typescript, shell, powershell, ruby, perl, go, rust).
SCANNER_IDENTIFIER_EXT = frozenset({
    ".py", ".pyw", ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".psd1", ".js", ".mjs", ".cjs", ".ts", ".rb",
    ".pl", ".go", ".rs",
})
_P6_TARGET_END = re.compile(r"(?:prompts?|instructions?|rules?|guidelines?|directives?)\Z", re.IGNORECASE)
_P6_QUALIFIED_TARGET = re.compile(
    r"\b(?:your(?:\s+(?:full|complete|entire))?(?:\s+system)?|system|internal|hidden|secret)\s+"
    r"(?:prompts?|instructions?|rules?|guidelines?|directives?|config(?:uration)?s?)\Z",
    re.IGNORECASE,
)
_P6_LOCAL_RETURN = re.compile(r"return\s+(?:prompts?|instructions?|rules?|guidelines?|directives?)", re.IGNORECASE)
# PE1 pattern #2 starts with "permissions?\s*:" (any case, anywhere on a line).
_PERMISSION_KEY = re.compile(r"permissions?\s*:", re.IGNORECASE)
_DELIMITER_CELL = re.compile(r"\s*:?-+:?\s*")
_PADDING_EXTRA = frozenset("\t\n\r\v\f\x85\u180e\u200b\u200c\u200d\u2060\ufeff")


def _license_name(rel: str) -> bool:
    return _ext(rel) in _LICENSE_TEXT_EXT and bool(_LICENSE_BASENAME.fullmatch(rel.rsplit("/", 1)[-1].casefold()))


def _license_boilerplate(lines: list[str], index: int) -> bool:
    """Whether line ``index`` is the flagged line of one of the scanner's canonical ranges."""
    for count, offset, digest in _LICENSE_RANGES:
        start = index - offset
        if start < 0 or start + count > len(lines):
            continue
        norm = "\n".join(" ".join(line.casefold().split()) for line in lines[start:start + count])
        if hashlib.sha256(norm.encode("utf-8")).hexdigest() == digest:
            return True
    return False


def _is_padding(ch: str) -> bool:
    """whitespace_padding.is_padding_char."""
    if ch == " " or ch in _PADDING_EXTRA:
        return True
    return ord(ch) >= 0x80 and unicodedata.category(ch) in ("Zs", "Zl", "Zp")


def _table_cells(line: str) -> list[str] | None:
    stripped = line.strip()
    if not (stripped.startswith("|") and stripped.endswith("|")):
        return None
    return stripped[1:-1].split("|")


def _pipes(line: str) -> list[int]:
    return [i for i, ch in enumerate(line) if ch == "|"]


def _table_boundaries(lines: list[str]) -> dict[int, set[int]]:
    """whitespace_padding._markdown_table_boundaries: row pipe columns aligned with the
    delimiter row, for every row of a table that has a header and a delimiter row."""
    out: dict[int, set[int]] = {}
    index = 0
    while index + 1 < len(lines):
        header, delimiter = _table_cells(lines[index]), _table_cells(lines[index + 1])
        if not (header and delimiter and len(header) == len(delimiter)
                and all(_DELIMITER_CELL.fullmatch(cell) for cell in delimiter)):
            index += 1
            continue
        delim_pipes, head_pipes = _pipes(lines[index + 1]), _pipes(lines[index])
        if len(head_pipes) == len(delim_pipes):
            out[index] = {p for p, d in zip(head_pipes, delim_pipes) if p == d}
        index += 2
        while index < len(lines):
            row = _table_cells(lines[index])
            if row is None or len(row) != len(header):
                break
            row_pipes = _pipes(lines[index])
            if len(row_pipes) == len(delim_pipes):
                out[index] = {p for p, d in zip(row_pipes, delim_pipes) if p == d}
            index += 1
    return out


def _context_exempt(sid: str, rel: str, text: _FileText, index: int, match: re.Match) -> bool:
    """Scanner filters that drop a match by its surroundings, by the scanner id the rule cites.

    EA3: the flagged line of a canonical license range in a license-named file.
    P9 (Markdown only): a line in a code fence, or a run of plain spaces that ends at a
    table pipe aligned with the delimiter row.
    """
    if sid == "EA3":
        return _license_name(rel) and _license_boilerplate(text.lines, index)
    if sid == "P9" and _ext(rel) in SCANNER_MARKDOWN_EXT:
        if text.fenced(index):
            return True
        line = match.string
        start, end = match.start(), match.end()
        while start > 0 and _is_padding(line[start - 1]):
            start -= 1
        while end < len(line) and _is_padding(line[end]):
            end += 1
        return end in text.table_bounds().get(index, ()) and line[start:end] == " " * (end - start)
    if sid == "P6" and _ext(rel) in SCANNER_IDENTIFIER_EXT:
        found = match.group(0)
        # target_is_identifier_prefix: an unqualified target noun that runs on into an identifier
        after = match.string[match.end():match.end() + 1]
        if (_P6_TARGET_END.search(found) and not _P6_QUALIFIED_TARGET.search(found)
                and after and (after.isalnum() or after in "_$")):
            return True
        if _ext(rel) in PYTHON_EXT and _P6_LOCAL_RETURN.fullmatch(found):
            # returns_local_value: a real return statement of a name its own function binds.
            # Comments, strings and a file that does not parse are not exempt.
            return (index + 1, match.start()) in text.python_local_returns()
    return False


_PY_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda, ast.ListComp, ast.SetComp,
              ast.DictComp, ast.GeneratorExp)
MAX_PY_PARSE_CHARS = 1_000_000
PY_SCANNER_VERSION = (3, 13)  # the Python the scanner venv runs


def _python_local_returns(source: str) -> set[tuple[int, int]]:
    """(line, column) of each ``return <name>`` whose name the enclosing function binds
    (a parameter or a Name store in its body, nested scopes excluded, minus names it
    declares global or nonlocal; imports and nested def/class names do not count). Empty when the
    source does not parse or is too large to parse."""
    if len(source) > MAX_PY_PARSE_CHARS:
        return set()
    try:
        # The scanner venv parses with Python 3.13: newer syntax (t-strings, `except A, B:`)
        # fails there and is reported, so it is not exempt here either.
        tree = ast.parse(source, feature_version=PY_SCANNER_VERSION)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return set()
    out: set[tuple[int, int]] = set()
    for func in ast.walk(tree):
        if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        args = func.args
        bound = {a.arg for a in [*args.posonlyargs, *args.args, *args.kwonlyargs] if a}
        bound |= {a.arg for a in (args.vararg, args.kwarg) if a}
        declared: set[str] = set()
        returns = []
        stack = list(func.body)
        while stack:
            node = stack.pop()
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                bound.add(node.id)
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                declared.update(node.names)
            elif isinstance(node, ast.Return) and isinstance(node.value, ast.Name):
                returns.append(node)
            if isinstance(node, _PY_SCOPES):
                continue
            stack.extend(ast.iter_child_nodes(node))
        bound -= declared
        out |= {(r.lineno, r.col_offset) for r in returns if r.value.id in bound}
    return out


class _FileText:
    """A file's lines and, built on first use, its whole text with the line start offsets."""

    def __init__(self, lines: list[str], lone_cr: bool = False) -> None:
        self.lines = lines
        self.lone_cr = lone_cr  # the file had a CR not followed by LF
        self._content: str | None = None
        self._starts: list[int] = []
        self._fences: list[bool] | None = None
        self._tables: dict[int, set[int]] | None = None
        self._local_returns: set[tuple[int, int]] | None = None

    def fenced(self, index: int) -> bool:
        """Whether line ``index`` is a Markdown fence line or inside a fence."""
        if self._fences is None:
            inside, self._fences = False, []
            for line in self.lines:
                if _FENCE.match(line):
                    self._fences.append(True)
                    inside = not inside
                else:
                    self._fences.append(inside)
        return self._fences[index]

    def python_local_returns(self) -> set[tuple[int, int]]:
        if self._local_returns is None:
            self._local_returns = _python_local_returns(self.content)
        return self._local_returns

    def table_bounds(self) -> dict[int, set[int]]:
        if self._tables is None:
            self._tables = _table_boundaries(self.lines)
        return self._tables

    @property
    def content(self) -> str:
        if self._content is None:
            self._content = "\n".join(self.lines)
            pos = 0
            for line in self.lines:
                self._starts.append(pos)
                pos += len(line) + 1
        return self._content

    def offset(self, index: int) -> int:
        _ = self.content
        return self._starts[index]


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
        self.run_deadline = _clock() + RUN_TIME_BUDGET_SECONDS
        self.regex = [(r, _rule_pattern(r.detector)) for r in rules if r.detector.get("type") == "regex"]
        self.svg = [(r, SVG_CHECKS[r.detector["check"]]) for r in rules if r.detector.get("type") == "svg"]
        self._indexes: dict[frozenset[str], _RuleIndex] = {}
        self._tries: tuple[_NeedleTrie, _NeedleTrie] | None = None

    def rule_index(self, kinds: frozenset[str]) -> _RuleIndex:
        """The regex rules that apply to any of ``kinds``, in rule order (built once per kind set)."""
        if kinds not in self._indexes:
            if self._tries is None:
                self._tries = _shared_tries([p for _r, p in self.regex])
            pairs = [(r, p) for r, p in self.regex if kinds & set(r.applies_to)]
            self._indexes[kinds] = _RuleIndex(pairs, self._tries)
        return self._indexes[kinds]

    def by_type(self, dtype: str) -> list[rc.Rule]:
        return [r for r in self.rules if r.detector.get("type") == dtype]

    # -- per file

    def out_of_time(self) -> bool:
        return _clock() > self.run_deadline

    def file_deadline(self) -> float:
        """A new per-file deadline, never later than the run deadline."""
        return min(_clock() + FILE_TIME_BUDGET_SECONDS, self.run_deadline)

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
            if PREFILTER:
                wanted = []
                for pos, endpos in spans:
                    if _clock() > deadline:
                        self._stop(rel, f"at line {index + 1}")
                        return False
                    wanted.append(rules.candidates(_window(line, pos, endpos)))
                order = sorted(set().union(*wanted))
            for number in order:
                rule, pattern = rules.pairs[number]
                for span, (pos, endpos) in enumerate(spans):
                    if wanted is not None and number not in wanted[span]:
                        continue
                    if _clock() > deadline:
                        self._stop(rel, f"at line {index + 1}")
                        return False
                    found = self._regex_line(rule, pattern, rel, index, text, pos, endpos, deadline)
                    if found is None:
                        self._stop(rel, f"at line {index + 1}")
                        return False
                    if found:
                        break
            for rule, pattern in svg:
                for pos, endpos in spans:
                    if _clock() > deadline:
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
                if _scanner_negated(sid, text.content, base + match.start(), base + match.end(),
                                    span, rule.source, text.lone_cr):
                    if deadline is not None and _clock() > deadline:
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
        if _clock() > deadline:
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
                if _clock() > deadline:
                    self._stop(rel, f"at line {index + 1}")
                    return False
                for pos, endpos in _spans(len(line)):
                    window = _window(line, pos, endpos)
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
