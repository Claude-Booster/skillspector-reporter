from pathlib import Path


def save(path, text):
    Path(path).write_text(text, encoding="utf-8")
