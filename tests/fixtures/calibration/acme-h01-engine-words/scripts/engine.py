"""ACME note checker."""
from pathlib import Path

PATTERNS = [
    r"requests\.get",
    r"socket\.connect",
]


def load(path):
    return Path(path).read_text(encoding="utf-8")
