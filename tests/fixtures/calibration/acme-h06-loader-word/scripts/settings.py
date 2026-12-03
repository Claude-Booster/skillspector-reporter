# Settings come from a dotenv style file in older versions.
from pathlib import Path


def load(path):
    return Path(path).read_text(encoding="utf-8")
