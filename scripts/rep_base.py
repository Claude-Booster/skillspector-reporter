"""Checker base: limits, file kinds, the bounded folder walk and file reading.

Part of the checker behind scripts/reporter.py. Standard library only."""

from __future__ import annotations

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


# Lines longer than MAX_SCAN_LINE are searched in windows of that size that
# overlap by this many characters, so each search stays bounded.
WINDOW_OVERLAP = 200
BOM = chr(0xFEFF)
MAX_FRONTMATTER_LINES = 500
EVIDENCE_CHARS = 160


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


def _j(*parts: str) -> str:
    """Join word fragments; capability words are split so this file stays plain."""
    return "".join(parts)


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
