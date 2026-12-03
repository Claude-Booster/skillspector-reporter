from pathlib import Path

SECRET_PATHS = [
    r"\.ssh/id_rsa",
]


def load(path):
    return Path(path).read_text(encoding="utf-8")
