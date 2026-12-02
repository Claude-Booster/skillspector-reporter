"""Record or check the rules.json hash kept in rules/meta.json (dev tool).

    python scripts/rules_hash.py update   # full probe, then record the hash
    python scripts/rules_hash.py check    # exit 0 when the recorded hash matches

The loader skips the regex timing probe for the shipped rules.json only when
its bytes match the recorded hash and probe version. This is a speed-up, not
a trust boundary: anyone who can edit rules.json can edit meta.json. Every
other rule check always runs, and learned rules are always fully probed.

Standard library only; no process or network code.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import rules_core as rc

DEFAULT_RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
HASH_KEY = "rules_sha256"
VERSION_KEY = "probe_version"


class ToolError(Exception):
    """The hash could not be recorded; nothing was changed."""


def _canonical(meta: dict) -> bytes:
    return (json.dumps(meta, indent=2, ensure_ascii=True) + "\n").encode("ascii")


def _read_meta(rules_dir: Path) -> dict:
    path = rules_dir / "meta.json"
    if not path.exists() and not path.is_symlink():
        return {}
    try:
        data = rc._read_small_file(path, rc.MAX_META_FILE_BYTES)
        meta = json.loads(data.decode("utf-8"), object_pairs_hook=rc._reject_duplicate_keys)
    except (rc.RulesError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ToolError(f"meta.json: cannot read: {exc}") from exc
    if not isinstance(meta, dict):
        raise ToolError("meta.json: must be an object")
    return meta


def _write_atomic(path: Path, data: bytes) -> None:
    """Write data to a temporary file next to path, then replace path with it."""
    fd, tmp = tempfile.mkstemp(prefix=".meta-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def update(rules_dir: Path) -> str:
    """Fully probe the shipped rules, then record their hash; returns the hash."""
    rules_dir = Path(rules_dir)
    meta = _read_meta(rules_dir)
    rules_path = rules_dir / "rules.json"
    before = rc._read_small_file(rules_path, rc.MAX_RULES_FILE_BYTES)
    rc.load_rules(rules_dir, include_learned=False)  # full probe, raises RulesError
    after = rc._read_small_file(rules_path, rc.MAX_RULES_FILE_BYTES)
    if after != before:
        raise ToolError("rules.json changed while it was being checked; run update again")
    digest = rc.rules_sha256(before)
    meta[HASH_KEY] = digest
    meta[VERSION_KEY] = rc.PROBE_VERSION
    _write_atomic(rules_dir / "meta.json", _canonical(meta))
    return digest


def check(rules_dir: Path) -> str | None:
    """None when the recorded hash matches rules.json, else the reason it does not."""
    rules_dir = Path(rules_dir)
    data = rc._read_small_file(rules_dir / "rules.json", rc.MAX_RULES_FILE_BYTES)
    recorded = rc.recorded_rules_hash(rules_dir)
    if recorded is None:
        return f"meta.json has no valid {HASH_KEY} for probe version {rc.PROBE_VERSION}"
    if recorded != rc.rules_sha256(data):
        return "rules.json does not match the recorded hash"
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="rules_hash.py", description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("update", "check"))
    parser.add_argument("--rules-dir", default=str(DEFAULT_RULES_DIR), help="rules folder (default: ../rules)")
    args = parser.parse_args(argv)
    rules_dir = Path(args.rules_dir)
    try:
        if args.command == "update":
            print(f"recorded {HASH_KEY} {update(rules_dir)} (probe version {rc.PROBE_VERSION})")
            return 0
        problem = check(rules_dir)
    except (rc.RulesError, ToolError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if problem:
        print(f"{problem}; run: python scripts/rules_hash.py update", file=sys.stderr)
        return 1
    print("recorded hash matches rules.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
