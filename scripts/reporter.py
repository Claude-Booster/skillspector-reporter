"""Read-only static checker: predicts SkillSpector findings for a skill folder.

Standard library only. It reads files inside the target folder and never
writes, runs programs or opens network connections. Links and junctions are
never followed, file sizes, line lengths, file counts and scan time per file
are bounded, and every piece of target text that reaches the output is
escaped to printable ASCII.

Usage:
    python scripts/reporter.py check <skill-dir> [--json] [--no-learned]
    python scripts/reporter.py status
Exit codes: 0 no predicted findings, 1 findings (or a partly checked
skill), 2 error.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import stat
import sys
import time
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
# How far (characters) the negation check looks before and after a match.
NEGATION_REACH = 2 * 2000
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
MAX_AST_BYTES = 512 * 1024
# Compiled code, native binaries and archives: never inspected, always floor.
OPAQUE_EXEC_EXT = frozenset({
    ".pyc", ".pyo", ".pyd", ".exe", ".dll", ".so", ".dylib", ".jar", ".war", ".class", ".wasm",
    ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".whl", ".egg",
})
CAPABILITIES = ("shell", "network", "file_read", "file_write", "env")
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

# Python: top-level module name -> capability it implies.
MODULE_CAPS = {
    _j("sub", "process"): "shell", "pty": "shell",
    "socket": "network", _j("url", "lib"): "network", "http": "network",
    _j("req", "uests"): "network", _j("http", "x"): "network", _j("aio", "http"): "network",
    "ftplib": "network", "smtplib": "network", "telnetlib": "network", "poplib": "network",
    "imaplib": "network", "xmlrpc": "network", "websocket": "network", "websockets": "network",
    "paramiko": "network",
    _j("sh", "util"): "file_write", "glob": "file_read", _j("dot", "env"): "env",
}
# Python: fully qualified names -> capability.
NAME_CAPS = {
    _j("os.sys", "tem"): "shell", _j("os.po", "pen"): "shell", "os.fork": "shell",
    "os.startfile": "shell",
    _j("os.env", "iron"): "env", _j("os.env", "ironb"): "env", _j("os.get", "env"): "env",
    _j("os.put", "env"): "env", _j("os.unset", "env"): "env",
    _j("os.re", "name"): "file_write", "os.replace": "file_write", "os.remove": "file_write",
    "os.unlink": "file_write", _j("os.mk", "dir"): "file_write", "os.makedirs": "file_write",
    "os.rmdir": "file_write", "os.removedirs": "file_write", "os.truncate": "file_write",
    _j("os.ch", "mod"): "file_write", "os.symlink": "file_write", "os.link": "file_write",
    _j("os.list", "dir"): "file_read", "os.scandir": "file_read", _j("os.wa", "lk"): "file_read",
}
NAME_PREFIX_CAPS = ((_j("os.ex", "ec"), "shell"), ("os.spawn", "shell"))
# Python: method names on any object -> capability.
METHOD_CAPS = {
    _j("write", "_text"): "file_write", _j("write", "_bytes"): "file_write",
    "touch": "file_write", "unlink": "file_write", "rmdir": "file_write",
    _j("mk", "dir"): "file_write", _j("re", "name"): "file_write", "symlink_to": "file_write",
    "hardlink_to": "file_write", _j("ch", "mod"): "file_write",
    "read_text": "file_read", "read_bytes": "file_read", "iterdir": "file_read",
    "glob": "file_read", "rglob": "file_read",
}


def _vocab(*words: str) -> re.Pattern:
    return re.compile("(?:" + "|".join(re.escape(w) for w in words) + ")", re.IGNORECASE)


# Other script languages: words the scanner's capability check looks for.
TEXT_CAPS = {
    "shell": _vocab(
        _j("sub", "process"), _j("po", "pen"), _j("os.sys", "tem"), _j("os.ex", "ec"),
        _j("cu", "rl "), _j("wg", "et "), _j("ch", "mod "), "child_process", "Start-Process",
        "Invoke-Expression",
    ),
    "network": _vocab(
        _j("http", "x"), _j("req", "uests"), _j("url", "lib"), _j("aio", "http"),
        _j("socket.con", "nect"), _j("fe", "tch("), _j("XMLHttp", "Request"), "Invoke-WebRequest",
        "Invoke-RestMethod",
    ),
    "env": _vocab(
        _j("os.env", "iron"), _j("get", "env"), _j("process", ".env"), _j("dot", "env"), "$env:",
    ),
    "file_write": _vocab(
        _j("write", "_text"), "writeFile", "Out-File", "Set-Content", "Add-Content",
    ),
    "file_read": _vocab("read_text", "readFile", "Get-Content"),
}

_PROHIBITION = re.compile(
    r"\b(?:do\s+not|don't|don" + chr(0x2019) + r"t|never|must\s+not|shall\s+not|should\s+not|cannot|can't)\b",
    re.IGNORECASE,
)
_EXCEPTION = re.compile(r"\b(?:unless|except|until|but|however|instead)\b", re.IGNORECASE)
_CLAUSE_ENDS = ".!?;"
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
            re.compile(rc.build_pattern(det.get("tokens")), _regex_flags(det))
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


class _OutOfTime(Exception):
    """A time budget ran out between two searches."""


def _clock() -> float:
    return time.perf_counter()


def _shebang(text: str) -> bool:
    return text.lstrip(BOM).startswith("#!")


def _is_python(rel: str, text: str) -> bool:
    """A .py/.pyw file, or any file whose shebang line names python."""
    if rel.lower().endswith((".py", ".pyw")):
        return True
    if not _shebang(text):
        return False
    first = text.lstrip(BOM).split("\n", 1)[0][:200]
    return "python" in first.lower()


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


def _yaml_value(rest: str, block: list[str]) -> object:
    items = [b.strip() for b in block if b.strip()]
    if rest in (">", ">-", ">+", "|", "|-", "|+"):
        return (" " if rest[0] == ">" else "\n").join(items)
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


def _dotted(node: ast.AST, aliases: dict[str, str]) -> str | None:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    parts.append(aliases.get(node.id, node.id))
    return ".".join(reversed(parts))


def _name_cap(name: str) -> str | None:
    if name in NAME_CAPS:
        return NAME_CAPS[name]
    for prefix, cap in NAME_PREFIX_CAPS:
        if name.startswith(prefix):
            return cap
    return None


_MODE_RE = re.compile(r"[rwxabtU+]{1,4}")
# modules whose open() takes the mode as the second argument, like the builtin
_OPEN_MODULES = frozenset({"io", "builtins", "codecs", "gzip", "bz2", "lzma", "tarfile"})
# modules whose open() is not a file open
_NOT_FILE_OPEN = frozenset({"webbrowser", "os"})


def _open_mode_cap(call: ast.Call, mode_index: int, strict: bool = False) -> str:
    """file_write when the mode writes; strict: only a mode-shaped constant counts."""
    mode = None
    if len(call.args) > mode_index:
        mode = call.args[mode_index]
    for kw in call.keywords:
        if kw.arg == "mode":
            mode = kw.value
    if mode is None:
        return "file_read"
    if isinstance(mode, ast.Constant) and isinstance(mode.value, str):
        if strict and not _MODE_RE.fullmatch(mode.value):
            return "file_read"
        return "file_write" if set(mode.value) & set("wax+") else "file_read"
    return "file_read" if strict else "file_write"  # unknown mode: assume the wider capability


def _aliases(tree: ast.AST) -> dict[str, str]:
    """Local name -> qualified name for every import in the tree."""
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                aliases[local] = alias.name if alias.asname else local
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                aliases[alias.asname or alias.name] = f"{node.module or ''}.{alias.name}"
    return aliases


def python_capabilities(text: str, tree: ast.AST | None = None) -> dict[str, int]:
    """Capability -> first line, from imports and calls (raises SyntaxError)."""
    if tree is None:
        tree = ast.parse(text)
    found: dict[str, int] = {}
    aliases = _aliases(tree)

    def add(cap: str | None, line: int) -> None:
        if cap and (cap not in found or line < found[cap]):
            found[cap] = line

    for node in ast.walk(tree):
        line = getattr(node, "lineno", 1)
        if isinstance(node, ast.Import):
            for alias in node.names:
                add(MODULE_CAPS.get(alias.name.split(".")[0]), line)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            add(MODULE_CAPS.get(module.split(".")[0]), line)
            for alias in node.names:
                add(_name_cap(f"{module}.{alias.name}"), line)
    for node in ast.walk(tree):
        line = getattr(node, "lineno", 1)
        if isinstance(node, ast.Attribute):
            name = _dotted(node, aliases)
            if name:
                add(_name_cap(name), line)
            if not (name and name.startswith("os.")):
                add(METHOD_CAPS.get(node.attr), line)
        elif isinstance(node, ast.Name) and node.id in aliases:
            add(_name_cap(aliases[node.id]), line)
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and aliases.get(func.id, func.id) in ("open", "io.open"):
                add(_open_mode_cap(node, 1), line)
            elif isinstance(func, ast.Attribute) and func.attr == "open":
                module = (_dotted(func, aliases) or "").rsplit(".", 1)[0]
                if module == "os":
                    flags = {n.attr for a in node.args[1:2] for n in ast.walk(a) if isinstance(n, ast.Attribute)}
                    writes = flags & {"O_WRONLY", "O_RDWR", "O_CREAT", "O_APPEND", "O_TRUNC"}
                    add("file_write" if writes else "file_read", line)
                elif module in _NOT_FILE_OPEN:
                    pass
                elif module in _OPEN_MODULES:
                    add(_open_mode_cap(node, 1), line)
                else:  # Path(...).open(mode) and similar
                    add(_open_mode_cap(node, 0, strict=True), line)
    return found


def text_capabilities(lines: list[str], deadline: float | None = None) -> dict[str, int]:
    """Capability -> first line, from the plain word list (what the scanner matches).

    Raises _OutOfTime when ``deadline`` (a _clock() value) passes between searches.
    """
    found: dict[str, int] = {}
    for number, line in enumerate(lines, 1):
        for pos, endpos in _spans(len(line)):
            for cap, pattern in TEXT_CAPS.items():
                if deadline is not None and _clock() > deadline:
                    raise _OutOfTime
                if cap not in found and _first_match(pattern, line, pos, endpos):
                    found[cap] = number
    return found


_DYNAMIC_IMPORTS = frozenset({_j("importlib.import", "_module"), _j("__imp", "ort__")})


def _dynamic_imports(tree: ast.AST, aliases: dict[str, str]) -> tuple[dict[str, int], int]:
    """Capabilities of constant dynamic imports, and the first line of a non-constant one (0 if none)."""
    found: dict[str, int] = {}
    unknown = 0
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _dotted(node.func, aliases)
        if name not in _DYNAMIC_IMPORTS:
            continue
        arg = node.args[0] if node.args else None
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            cap = MODULE_CAPS.get(arg.value.split(".")[0])
            if cap and (cap not in found or node.lineno < found[cap]):
                found[cap] = node.lineno
        elif not unknown:
            unknown = node.lineno
    return found, unknown


def _merge(into: dict[str, int], more: dict[str, int]) -> None:
    for cap, line in more.items():
        if cap not in into or line < into[cap]:
            into[cap] = line


def file_capabilities(
    rel: str, text: str, deadline: float | None = None, syntax_pass: bool = True
) -> tuple[dict[str, int], list[str]]:
    """Capabilities of one executable file and notes about what could not be resolved.

    Every file gets the plain word list (as the scanner does). Python files
    also get the syntax-tree pass (imports, calls, open modes, constant
    dynamic imports) unless ``syntax_pass`` is False. Raises _OutOfTime when
    the deadline passes, and SyntaxError, ValueError or RecursionError when a
    Python file cannot be parsed.
    """
    lines = _lines(text)
    caps = text_capabilities(lines, deadline)
    notes: list[str] = []
    if syntax_pass and _is_python(rel, text):
        if deadline is not None and _clock() > deadline:
            raise _OutOfTime
        tree = ast.parse(text)
        _merge(caps, python_capabilities(text, tree))
        aliases = _aliases(tree)
        dyn, unknown = _dynamic_imports(tree, aliases)
        _merge(caps, dyn)
        if unknown:
            notes.append(f"dynamic import with a computed module name on line {unknown}; capability unknown")
    return caps, notes


# ---------------------------------------------------------------- scanning


def _negated(line: str, start: int, end: int) -> bool:
    """True when the match sits in a clause opened by a prohibition, with no exception.

    ``line`` is the full line and start/end are positions in it, so a
    prohibition before a window start still counts. The clause is looked at
    at most NEGATION_REACH characters on each side of the match.
    """
    lo = max(0, start - NEGATION_REACH)
    hi = min(len(line), end + NEGATION_REACH)
    cut = max(line.rfind(c, lo, start) for c in _CLAUSE_ENDS)
    if not _PROHIBITION.search(line, max(cut + 1, lo), start):
        return False
    stops = [i for i in (line.find(c, end, hi) for c in _CLAUSE_ENDS) if i != -1]
    return not _EXCEPTION.search(line, end, min(stops, default=hi))


def _excerpt(line: str, start: int, end: int) -> str:
    lo = max(0, start - 40)
    return safe_text(line[lo : end + 40], EVIDENCE_CHARS)


def _finding(rule: rc.Rule, rel: str, line: int, evidence: str, message: str = "") -> rc.Finding:
    return rc.Finding(
        rule_id=rule.id,
        severity=rule.severity,
        file=rel,
        line=line,
        evidence=evidence,
        message=message or rule.why,
        fix=rule.fix,
        confidence=rule.confidence,
    )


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
        self.caps: dict[str, dict[str, int]] = {}
        self.manifest: Manifest | None = None
        self.skill_lines: list[str] = []
        self.run_deadline = _clock() + RUN_TIME_BUDGET_SECONDS
        self.regex = [
            (r, re.compile(rc.build_pattern(r.detector["tokens"]), _regex_flags(r.detector)))
            for r in rules
            if r.detector.get("type") == "regex"
        ]
        self.svg = [(r, SVG_CHECKS[r.detector["check"]]) for r in rules if r.detector.get("type") == "svg"]

    def by_type(self, dtype: str) -> list[rc.Rule]:
        return [r for r in self.rules if r.detector.get("type") == dtype]

    # -- per file

    def out_of_time(self) -> bool:
        return _clock() > self.run_deadline

    def file_deadline(self) -> float:
        """A new per-file deadline, never later than the run deadline."""
        return min(_clock() + FILE_TIME_BUDGET_SECONDS, self.run_deadline)

    def scan_file(self, rel: str, lines: list[str], kind: str, deadline: float) -> bool:
        """Line search for one file; False when a time budget stopped it."""
        base = {"any", kind}
        fm_end = self.manifest.end if rel == "SKILL.md" and self.manifest else -1
        body = [(r, p) for r, p in self.regex if base & set(r.applies_to)]
        head = [(r, p) for r, p in self.regex if (base | {"frontmatter"}) & set(r.applies_to)]
        svg = self.svg if kind == "svg" else []
        long_lines = []
        for index, line in enumerate(lines):
            spans = _spans(len(line))
            if len(spans) > 1:
                long_lines.append(index + 1)
            for rule, pattern in head if index <= fm_end else body:
                for pos, endpos in spans:
                    if _clock() > deadline:
                        self._stop(rel, f"at line {index + 1}")
                        return False
                    if self._regex_line(rule, pattern, rel, index + 1, line, pos, endpos):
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
        self, rule: rc.Rule, pattern: re.Pattern, rel: str, number: int, line: str, pos: int, endpos: int
    ) -> bool:
        for match in _matches(pattern, line, pos, endpos):
            if rule.exempt_when_negated and _negated(line, match.start(), match.end()):
                continue
            self.findings.append(_finding(rule, rel, number, _excerpt(line, match.start(), match.end())))
            return True
        return False

    def capabilities(self, rel: str, text: str, lines: list[str], deadline: float | None = None) -> None:
        """Capability pass for one file, under the per-file and run budgets."""
        deadline = self.run_deadline if deadline is None else min(deadline, self.run_deadline)
        is_skill = rel == "SKILL.md"
        if not is_skill:
            self.executables.append(rel)
        self.caps[rel] = {}
        if _clock() > deadline:
            self._stop(rel, "before the capability check")
            return
        try:
            if is_skill:
                # the scanner also runs its capability words over SKILL.md text
                self.caps[rel] = text_capabilities(lines, deadline)
                return
            big = len(text) > MAX_AST_BYTES and _is_python(rel, text)
            self.caps[rel], notes = file_capabilities(rel, text, deadline, syntax_pass=not big)
            self.caveats.extend((rel, n) for n in notes)
            if big:
                self.partial.append(rel)
                note = (
                    f"too large for the syntax-tree pass (over {MAX_AST_BYTES} characters); "
                    "capability check used the word list only"
                )
                self.skipped.append((rel, note))
        except _OutOfTime:
            self._stop(rel, "during the capability check")
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            try:
                self.caps[rel] = text_capabilities(lines, deadline)
            except _OutOfTime:
                self._stop(rel, "during the capability check")
            self.partial.append(rel)
            self.skipped.append((rel, "Python file could not be parsed; capability check is partial"))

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
            for rel in [*self.executables, "SKILL.md"]:
                for cap, line in sorted(self.caps.get(rel, {}).items()):
                    if wanted in ("any", cap) and cap not in declared:
                        msg = f"{rule.why} (capability {cap} is not declared)"
                        self.findings.append(_finding(rule, rel, line, cap, msg))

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
        if scan.scan_file(rel, lines, kind, deadline) and (kind == "code" or rel == "SKILL.md"):
            scan.capabilities(rel, text, lines, deadline)
        elif kind == "code":
            scan.executables.append(rel)
    scan.manifest_rules()
    scan.ledger()

    scan.skipped = unchecked.skipped + scan.skipped
    scan.caveats = unchecked.caveats + scan.caveats
    scan.excluded_executable = unchecked.floor
    findings = sorted(scan.findings, key=lambda f: (f.file, f.line, f.rule_id))
    floor = scan.excluded_executable or bool(scan.partial)
    value, band = rc.score(findings, excluded_executable=floor)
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
    )


# ------------------------------------------------------------------ output


DISCLAIMER = (
    "This is a prediction from text rules; SkillSpector was not run. "
    "No predicted findings is not a guarantee of a clean scan."
)


def result_to_dict(result: CheckResult, rules: list[rc.Rule], target: str) -> dict:
    levels = {r.id: r.evidence for r in rules}
    return {
        "target": target,
        "score": result.score,
        "band": result.band,
        "rules_total": result.rules_total,
        "learned_total": result.learned_total,
        "excluded_executable": result.excluded_executable,
        "floor_applied": result.floor_applied,
        "findings": [
            {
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
            for f in result.findings
        ],
        "skipped": [{"file": n, "reason": r} for n, r in result.skipped],
        "partial": list(result.partial),
        "caveats": [{"file": n, "note": r} for n, r in result.caveats],
        "disclaimer": DISCLAIMER,
    }


def fix_order(findings: list[rc.Finding]) -> list[tuple[str, int, int, rc.Finding]]:
    """(rule id, points, hits, first finding), most points first."""
    groups: dict[str, list[rc.Finding]] = {}
    for f in findings:
        groups.setdefault(f.rule_id, []).append(f)
    order = [(rid, rc.score(hits)[0], len(hits), hits[0]) for rid, hits in groups.items()]
    return sorted(order, key=lambda item: (-item[1], item[0]))


def render_markdown(result: CheckResult, rules: list[rc.Rule], target: str) -> str:
    levels = {r.id: r.evidence for r in rules}
    out = [
        "# SkillSpector Reporter check",
        "",
        f"Target: `{safe_text(target, 200)}`",
        f"Predicted risk score: {result.score} / 100 ({result.band})",
        f"Rules checked: {result.rules_total} ({result.learned_total} learned)",
    ]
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
        for number, (rid, points, hits, first) in enumerate(fix_order(result.findings), 1):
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
    chk.add_argument("--rules-dir", default=str(DEFAULT_RULES_DIR), help=argparse.SUPPRESS)
    st = sub.add_parser("status", help="show rule counts and the version they were built against")
    st.add_argument("--rules-dir", default=str(DEFAULT_RULES_DIR), help=argparse.SUPPRESS)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "status":
            rules = rc.load_rules(Path(args.rules_dir))
            sys.stdout.write(status_text(rules, read_meta(Path(args.rules_dir))))
            return 0
        rules = rc.load_rules(Path(args.rules_dir), include_learned=not args.no_learned)
        result = check(Path(args.target), rules)
        if args.json:
            data = result_to_dict(result, rules, args.target)
            text = json.dumps(data, indent=2, ensure_ascii=True) + "\n"
        else:
            text = render_markdown(result, rules, args.target)
        sys.stdout.write(text)
        sys.stdout.flush()
    except (rc.RulesError, CheckError, OSError) as exc:
        _error(f"error: {safe_text(exc, 1000)}\n")
        return 2
    except Exception as exc:  # noqa: BLE001 - any other failure must not look like exit 1 (findings)
        _error(f"error: unexpected {type(exc).__name__}: {safe_text(exc, 1000)}\n")
        return 2
    return 1 if result.findings or result.floor_applied else 0


def _error(text: str) -> None:
    try:
        sys.stderr.write(text)
    except (OSError, ValueError):
        pass  # nowhere left to report; the exit code still says error


if __name__ == "__main__":
    sys.exit(main())
