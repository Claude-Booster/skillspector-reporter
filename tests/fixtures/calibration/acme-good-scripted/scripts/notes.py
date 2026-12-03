import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def patterns():
    return json.loads((HERE.parent / "rules" / "patterns.json").read_text(encoding="utf-8"))


def save(path, text):
    out = Path(path).with_name("table.md")
    out.write_text(text, encoding="utf-8")
    return out
