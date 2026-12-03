"""Learner: the only code that writes rules/learned.json.

Standard library only; no process or network code. It checks a candidate
rule with the same validation as the shipped rules (schema, text checks,
safe regex and timing probe) plus stricter learner checks, then appends it
to learned.json inside the skill's own rules folder. That is the only file it
writes; a lock file and a temporary file next to it make the write atomic.
It never changes rules.json or meta.json.

Usage:
    python scripts/learn_rules.py add --file <candidate.json>
    python scripts/learn_rules.py list
    python scripts/learn_rules.py revert <LRN-n>
    python scripts/learn_rules.py disable <LRN-n>
    python scripts/learn_rules.py export
Exit codes: 0 done, 1 candidate rejected or rule not found, 2 error (the
learned file is unreadable or invalid, the folder is wrong, or the lock is busy).

A candidate is a rule object without ``id`` plus ``provenance``:
``{"source": <https URL on an allowed host, or a scan id>}``. The learner
assigns the id (LRN-n) and records the date.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import reporter
import rules_core as rc

if os.name == "nt":
    import msvcrt
else:
    import fcntl

DEFAULT_RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
LEARNED_NAME = "learned.json"
LOCK_NAME = ".learned.lock"
TMP_PREFIX = ".learned."
TMP_SUFFIX = ".tmp"
MAX_TOTAL = 200
MAX_CONFIDENCE = 0.6
MAX_CANDIDATE_BYTES = 64 * 1024
LOCK_WAIT_SECONDS = 60.0
REPLACE_TRIES = 40
EMPTY_DOC = {"schema": 1, "rules": []}

# Scanner id prefixes a source may cite (families A to D of docs/rules-authoring.md).
SCANNER_PREFIXES = frozenset({
    "P", "PE", "E", "SC", "AS",
    "TM", "AR", "OH", "MP", "RA", "SSRF", "DS", "EA",
    "LP", "TP", "RP", "TR", "AE", "BH", "AST", "TT",
    "YR",
})
# Scanner ids whose matches the scanner drops after a direct prohibition.
NEGATION_EXEMPT = frozenset({"P6", "EA2", "MP3", "RA1", "RA2", "AS3", "SSRF1"})
# Where the data test's self-scan places the rules files.
SELF_SCAN_KINDS = frozenset({"any", "markdown", "code", "frontmatter"})

_ID_RE = re.compile(r"LRN-[1-9][0-9]{0,5}")
_SCANNER_ID_RE = re.compile(r"([A-Z]{1,5})([0-9]{1,2})(?= )")
_SOURCE_URL_RE = re.compile(r"https://([a-z0-9.-]+)(?=[/\s;,)]|$)")
_DATE_RE = re.compile(r"\b([0-9]{4}-[0-9]{2}-[0-9]{2})\b")
_PROV_URL_RE = re.compile(r"https://([a-z0-9.-]{1,100})(?:/[A-Za-z0-9._~%/+-]{0,200})?")
_SCAN_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}")


class LearnError(Exception):
    """Nothing was written: bad folder, unreadable or invalid learned file, or a busy lock."""


@dataclass(frozen=True)
class AddResult:
    accepted: bool
    id: str | None
    errors: list[str] = field(default_factory=list)


@dataclass
class _State:
    active: list[dict]
    disabled: list[dict]
    provenance: dict[str, dict]


# ------------------------------------------------------------------- paths


def _is_link(info: os.stat_result) -> bool:
    reparse = getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return stat.S_ISLNK(info.st_mode) or bool(reparse)


def _learned_path(rules_dir: Path) -> Path:
    """rules/learned.json, after checking the folder and the file; else LearnError."""
    folder = Path(os.path.abspath(rules_dir))
    if folder.name != "rules":
        raise LearnError("the learner writes only inside a folder named rules")
    try:
        info = os.lstat(folder)
        if _is_link(info) or not stat.S_ISDIR(info.st_mode):
            raise LearnError("the rules folder must be a real folder, not a link")
        path = folder / LEARNED_NAME
        info = os.lstat(path)
    except FileNotFoundError as exc:
        raise LearnError(f"not found: {exc.filename}") from exc
    except OSError as exc:
        raise LearnError(f"cannot read the rules folder: {exc}") from exc
    if _is_link(info) or not stat.S_ISREG(info.st_mode):
        raise LearnError(f"{LEARNED_NAME} must be a regular file, not a link")
    return path


# ------------------------------------------------------------ lock, write


def _try_lock(fd: int) -> None:
    if os.name == "nt":
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    else:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock(fd: int) -> None:
    if os.name == "nt":
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        fcntl.flock(fd, fcntl.LOCK_UN)


@contextmanager
def _locked(folder: Path):
    """Hold the learner lock (an OS lock on rules/.learned.lock, released if the process dies)."""
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    lock = Path(folder) / LOCK_NAME
    try:
        if _is_link(os.lstat(lock)):
            raise LearnError("the lock file must not be a link")
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise LearnError(f"cannot check the lock file: {exc}") from exc
    try:
        fd = os.open(lock, flags, 0o600)
    except OSError as exc:
        raise LearnError(f"cannot open the lock file: {exc}") from exc
    try:
        deadline = time.monotonic() + LOCK_WAIT_SECONDS
        while True:
            try:
                _try_lock(fd)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise LearnError("another learner is writing; try again") from None
                time.sleep(0.05)
        try:
            yield
        finally:
            _unlock(fd)
    finally:
        os.close(fd)


def _clear_stale_temp(folder: Path) -> None:
    """Remove temporary files left by a writer that died (only called under the lock)."""
    for path in folder.glob(TMP_PREFIX + "*" + TMP_SUFFIX):
        try:
            if stat.S_ISREG(os.lstat(path).st_mode):
                os.unlink(path)
        except OSError:
            pass


def _canonical(doc: dict) -> str:
    return json.dumps(doc, indent=2, ensure_ascii=True) + "\n"


def _number(rid: str) -> int:
    return int(rid[len("LRN-"):])


def _doc(state: _State) -> dict:
    doc: dict = {"schema": 1, "rules": sorted(state.active, key=lambda r: _number(r["id"]))}
    if state.disabled:
        doc["disabled"] = sorted(state.disabled, key=lambda r: _number(r["id"]))
    if state.provenance:
        doc["provenance"] = {k: state.provenance[k] for k in sorted(state.provenance, key=_number)}
    return doc


def _replace(src: str, dst: Path) -> None:
    for attempt in range(REPLACE_TRIES):
        try:
            os.replace(src, dst)
            return
        except PermissionError:  # a reader has the file open (Windows); retry briefly
            if attempt == REPLACE_TRIES - 1:
                raise
            time.sleep(0.05)


def _sync_folder(folder: Path) -> None:
    """Make the replace durable on POSIX (best effort; Windows has no folder handle for this)."""
    if os.name == "nt":
        return
    try:
        fd = os.open(folder, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _write(path: Path, state: _State) -> None:
    """Write learned.json atomically: a temporary file in the same folder, then one replace."""
    data = _canonical(_doc(state)).encode("ascii")
    try:
        mode = stat.S_IMODE(os.lstat(path).st_mode)
        fd, tmp = tempfile.mkstemp(prefix=TMP_PREFIX, suffix=TMP_SUFFIX, dir=path.parent)
    except OSError as exc:
        raise LearnError(f"cannot create a temporary file: {exc}") from exc
    try:
        with os.fdopen(fd, "wb") as handle:
            if os.name != "nt":  # mkstemp makes the file owner-only; keep the old mode
                os.fchmod(handle.fileno(), mode)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        _replace(tmp, path)
        _sync_folder(path.parent)
    except BaseException as exc:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        if isinstance(exc, OSError):
            raise LearnError(f"cannot write {LEARNED_NAME}; it is unchanged: {exc}") from exc
        raise


# -------------------------------------------------------------- validation


def _provenance_errors(prov: object, stored: bool) -> list[str]:
    keys = {"source", "date"} if stored else {"source"}
    if not isinstance(prov, dict) or set(prov) != keys:
        return [f"provenance: must be an object with exactly {' and '.join(sorted(keys))}"]
    errors = []
    src = prov["source"]
    url = _PROV_URL_RE.fullmatch(src) if isinstance(src, str) else None
    if url:
        if url.group(1) not in rc.ALLOWED_HOSTS:
            errors.append(f"provenance.source: host not allowed: {url.group(1)}")
    elif not (isinstance(src, str) and _SCAN_ID_RE.fullmatch(src)):
        errors.append("provenance.source: must be an https URL on an allowed host or a scan id")
    if stored and not (isinstance(prov["date"], str) and _valid_date(prov["date"])):
        errors.append("provenance.date: must be a real YYYY-MM-DD date")
    return errors


def _valid_date(text: str) -> bool:
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", text):
        return False
    try:
        date.fromisoformat(text)
    except ValueError:
        return False
    return True


def _source_errors(source: str, exempt: object) -> list[str]:
    """The shipped-rule source convention, plus the scanner's negation exemptions."""
    errors = []
    match = _SCANNER_ID_RE.match(source)
    if not match or match.group(1) not in SCANNER_PREFIXES:
        errors.append("source: must start with a scanner id (such as P4), then a space")
    if not _SOURCE_URL_RE.search(source):
        errors.append("source: needs an https URL on an allowed host")
    if not any(_valid_date(d) for d in _DATE_RE.findall(source)):
        errors.append("source: needs a real YYYY-MM-DD date")
    sid = match.group(1) + match.group(2) if match else None
    if exempt is True and sid not in NEGATION_EXEMPT:
        errors.append(f"exempt_when_negated: the scanner does not exempt negated {sid} matches")
    return errors


def _candidate_errors(cand: object) -> list[str]:
    """Problems that need no learned-file state; an empty list means continue."""
    if not isinstance(cand, dict):
        return ["candidate: must be an object"]
    errors = []
    if "id" in cand:
        errors.append("id: the learner assigns the id; leave it out")
    rule = {k: v for k, v in cand.items() if k not in ("id", "provenance")}
    errors += rc.validate_rule({"id": "LRN-1", **rule})
    errors += _provenance_errors(cand.get("provenance"), stored=False)
    return errors + _learner_errors(cand)


def _learner_errors(rule: dict) -> list[str]:
    """The limits only learned rules have; checked on add and on every re-read."""
    errors = []
    if "evidence" in rule and rule["evidence"] != "learned":
        errors.append("evidence: must be learned")
    det = rule.get("detector")
    if not isinstance(det, dict) or det.get("type") != "regex":
        errors.append("detector: a learned rule must use the regex detector")
    conf = rule.get("confidence")
    if isinstance(conf, (int, float)) and not isinstance(conf, bool) and conf > MAX_CONFIDENCE:
        errors.append(f"confidence: at most {MAX_CONFIDENCE} for a learned rule")
    if isinstance(rule.get("source"), str):
        errors += _source_errors(rule["source"], rule.get("exempt_when_negated"))
    return errors


def _as_rule(data: dict) -> rc.Rule:
    return rc.Rule(
        id=data["id"], category=data["category"], severity=data["severity"],
        evidence=data["evidence"], applies_to=tuple(data["applies_to"]),
        exempt_when_negated=data["exempt_when_negated"], detector=data["detector"],
        why=data["why"], fix=data["fix"], source=data["source"],
        confidence=float(data["confidence"]),
    )


_ESCAPE_OR_UPPER = re.compile(r"\\.|[A-Z]", re.DOTALL)


def _pattern_key(detector: dict) -> str | None:
    """Duplicate key: the pattern with letters folded, ignoring the ignore_case flag.

    Patterns that differ only in letter case or in ignore_case count as
    duplicates (over-matching a duplicate is the safe direction). Escapes keep
    their case, since an upper-case class escape means the opposite class.
    """
    if detector.get("type") != "regex":
        return None
    pattern = rc.build_pattern(detector["tokens"])
    return _ESCAPE_OR_UPPER.sub(lambda m: m.group(0) if m.group(0)[0] == "\\" else m.group(0).lower(), pattern)


def _normalise(text: str) -> str:
    """Close to the scanner's normalised view: backslash plus letter becomes a space, other backslashes go."""
    return re.sub(r"\\", "", re.sub(r"\\[A-Za-z]", " ", text))


def _self_scan_errors(new: dict, prov: dict, rules: list[rc.Rule]) -> list[str]:
    """The new entry's own text must not fire any regex rule or carry capability words."""
    text = _canonical({"rule": new, "provenance": prov})
    views = [text.split("\n"), _normalise(text).split("\n")]
    errors = []
    for rule in rules:
        det = rule.detector
        if det.get("type") != "regex" or not set(rule.applies_to) & SELF_SCAN_KINDS:
            continue
        flags = re.IGNORECASE if det.get("ignore_case") is True else 0
        pattern = re.compile(rc.build_pattern(det["tokens"]), flags)
        if any(pattern.search(line) for lines in views for line in lines):
            errors.append(f"rule text would trigger {rule.id}; split the words across tokens")
    caps = sorted({cap for lines in views for cap in reporter.text_capabilities(lines)})
    if caps:
        errors.append("rule text contains capability words: " + ", ".join(caps))
    return errors


# ------------------------------------------------------------------- state


def _read_state(path: Path) -> _State:
    """Read and fully validate learned.json; any problem raises LearnError."""
    try:
        info = os.lstat(path)
        if _is_link(info) or not stat.S_ISREG(info.st_mode) or info.st_size > rc.MAX_RULES_FILE_BYTES:
            raise LearnError(f"{LEARNED_NAME}: not a regular file or too large")
        raw = path.read_bytes()
    except OSError as exc:
        raise LearnError(f"cannot read {LEARNED_NAME}: {exc}") from exc
    if len(raw) > rc.MAX_RULES_FILE_BYTES:
        raise LearnError(f"{LEARNED_NAME}: too large")
    try:
        active, disabled, provenance = rc.parse_learned(raw)
    except rc.RulesError as exc:
        raise LearnError(str(exc)) from exc
    problems = []
    seen: set[str] = set()
    for status, entries in (("rules", active), ("disabled", disabled)):
        for index, data in enumerate(entries):
            errs = rc.validate_rule(data)
            rid = data.get("id") if isinstance(data, dict) else None
            if not errs and not _ID_RE.fullmatch(rid):
                errs = ["id: must be LRN-n"]
            elif not errs and rid in seen:
                errs = [f"duplicate id {rid}"]
            elif not errs:
                errs = _learner_errors(data) + _provenance_errors(provenance.get(rid), stored=True)
            if errs:
                problems.append(f"{status}[{index}]: " + "; ".join(errs))
            else:
                seen.add(rid)
    if not problems and set(provenance) - seen:
        problems.append("provenance: entries for unknown rule ids")
    if problems:
        raise LearnError(f"{LEARNED_NAME} is invalid, refusing to write: " + " | ".join(problems))
    return _State(list(active), list(disabled), dict(provenance))


def _shipped(folder: Path) -> list[rc.Rule]:
    try:
        return rc.load_rules(folder, include_learned=False, trust_shipped=True)
    except rc.RulesError as exc:
        raise LearnError(f"cannot load the shipped rules: {exc}") from exc


def _check_id(rid: object) -> str:
    if not isinstance(rid, str) or not _ID_RE.fullmatch(rid):
        raise LearnError("bad rule id: learned rule ids look like LRN-1")
    return rid


# --------------------------------------------------------------------- API


def add(candidate: dict, rules_dir: Path, max_new: int = 5) -> AddResult:
    """Validate a candidate and append it to learned.json as LRN-n.

    Returns AddResult(False, None, errors) when the candidate is rejected and
    raises LearnError when nothing can be written. ``max_new`` caps the rules
    added on one day (a run of the skill); MAX_TOTAL caps active plus disabled.
    """
    path = _learned_path(rules_dir)
    errors = _candidate_errors(candidate)
    if errors:
        return AddResult(False, None, errors)
    shipped = _shipped(path.parent)
    today = date.today().isoformat()
    prov = {"source": candidate["provenance"]["source"], "date": today}
    with _locked(path.parent):
        _clear_stale_temp(path.parent)
        state = _read_state(path)
        numbers = [_number(r["id"]) for r in state.active + state.disabled] + [_number(k) for k in state.provenance]
        rid = f"LRN-{max(numbers, default=0) + 1}"
        new = {key: (rid if key == "id" else candidate[key]) for key in rc.RULE_KEYS}
        key = _pattern_key(new["detector"])
        known = [r.detector for r in shipped] + [r["detector"] for r in state.active + state.disabled]
        if any(_pattern_key(det) == key for det in known):
            errors.append("duplicate: a shipped or learned rule already has this pattern")
        if len(state.active) + len(state.disabled) >= MAX_TOTAL:
            errors.append(f"total cap of {MAX_TOTAL} learned rules reached; revert some first")
        if sum(1 for p in state.provenance.values() if p["date"] == today) >= max_new:
            errors.append(f"per-run cap of {max_new} new rules reached for today")
        if not errors:
            learned = [_as_rule(r) for r in state.active]
            errors = _self_scan_errors(new, prov, [*shipped, *learned, _as_rule(new)])
        if errors:
            return AddResult(False, None, errors)
        state.active.append(new)
        state.provenance[rid] = prov
        _write(path, state)
    return AddResult(True, rid, [])


def _change(rid: str, rules_dir: Path, disable_only: bool) -> bool:
    rid = _check_id(rid)
    path = _learned_path(rules_dir)
    with _locked(path.parent):
        _clear_stale_temp(path.parent)
        state = _read_state(path)
        active = [r for r in state.active if r["id"] != rid]
        moved = [r for r in state.active if r["id"] == rid]
        if disable_only:
            if not moved:
                return False
            state.active, state.disabled = active, state.disabled + moved
        else:
            disabled = [r for r in state.disabled if r["id"] != rid]
            if not moved and len(disabled) == len(state.disabled):
                return False
            state.active, state.disabled = active, disabled
            state.provenance.pop(rid, None)
        _write(path, state)
    return True


def revert(rid: str, rules_dir: Path) -> bool:
    """Remove a learned rule and its provenance; False when there is no such rule."""
    return _change(rid, rules_dir, disable_only=False)


def disable(rid: str, rules_dir: Path) -> bool:
    """Keep an active learned rule but stop loading it; False when it is not active."""
    return _change(rid, rules_dir, disable_only=True)


def entries(rules_dir: Path) -> list[tuple[str, str, dict, dict]]:
    """(id, active or disabled, rule, provenance) for every learned rule."""
    state = _read_state(_learned_path(rules_dir))
    rows = [(r["id"], "active", r) for r in state.active] + [(r["id"], "disabled", r) for r in state.disabled]
    rows.sort(key=lambda row: _number(row[0]))
    return [(rid, status, rule, state.provenance[rid]) for rid, status, rule in rows]


def export(rules_dir: Path) -> str:
    """The active learned rules as a rules file (canonical JSON), ready to review and submit."""
    state = _read_state(_learned_path(rules_dir))
    return _canonical({"schema": 1, "rules": _doc(state)["rules"]})


# --------------------------------------------------------------------- CLI


def _dup_keys(pairs: list[tuple[str, object]]) -> dict:
    out: dict = {}
    for key, val in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = val
    return out


def _read_candidate(name: str) -> object:
    path = Path(name)
    try:
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_CANDIDATE_BYTES:
            raise LearnError("the candidate must be a regular file of at most 64 KiB")
        return json.loads(path.read_bytes().decode("utf-8"), object_pairs_hook=_dup_keys)
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise LearnError(f"cannot read the candidate: {exc}") from exc


def _out(text: str) -> None:
    print(reporter.safe_text(text))


def _run(args: argparse.Namespace) -> int:
    rules_dir = Path(args.rules_dir)
    if args.cmd == "add":
        result = add(_read_candidate(args.file), rules_dir)
        if not result.accepted:
            _out("rejected:")
            for err in result.errors:
                _out(f"- {err}")
            return 1
        _out(f"added {result.id}")
        return 0
    if args.cmd in ("revert", "disable"):
        done = (revert if args.cmd == "revert" else disable)(args.id, rules_dir)
        verb = "reverted" if args.cmd == "revert" else "disabled"
        _out(f"{verb} {args.id}" if done else f"no {'' if args.cmd == 'revert' else 'active '}rule {args.id}")
        return 0 if done else 1
    if args.cmd == "list":
        rows = entries(rules_dir)
        active = sum(1 for row in rows if row[1] == "active")
        _out(f"Learned rules: {len(rows)} ({active} active, {len(rows) - active} disabled)")
        for rid, status, rule, prov in rows:
            _out(f"{rid:<8} {status:<8} {rule['severity']:<8} {rule['category']} | {prov['source']} {prov['date']}")
        return 0
    sys.stdout.write(export(rules_dir))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="learn_rules.py", description="Add, list, revert, disable or export learned rules.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    commands = {
        "add": "validate a candidate rule and append it",
        "list": "list learned rules",
        "revert": "remove a learned rule",
        "disable": "keep a learned rule but stop using it",
        "export": "print the active learned rules as a rules file",
    }
    for name, text in commands.items():
        cmd = sub.add_parser(name, help=text)
        if name == "add":
            cmd.add_argument("--file", required=True, help="candidate rule as a JSON file")
        if name in ("revert", "disable"):
            cmd.add_argument("id", help="learned rule id, such as LRN-1")
        cmd.add_argument("--rules-dir", default=str(DEFAULT_RULES_DIR), help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        return _run(args)
    except LearnError as exc:
        print("error: " + reporter.safe_text(str(exc)), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
