from pathlib import Path


def load(path):
    rules = Path(path).read_text(encoding="utf-8").splitlines()
    return rules


def names(rules_list):
    return rules_list
