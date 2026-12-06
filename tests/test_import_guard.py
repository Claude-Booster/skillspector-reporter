"""Import guard for every script: standard library or sibling scripts only, nothing that spawns
processes or opens sockets. Scripts are found by glob, so a new module is covered automatically."""
import ast
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"

FORBIDDEN_MODULES = {"subprocess", "socket", "urllib", "http", "requests", "httpx", "aiohttp", "ftplib",
                     "smtplib", "telnetlib", "ssl", "asyncio", "multiprocessing", "ctypes", "pty"}
SCRIPT_FILES = sorted(SCRIPTS.glob("*.py"))
LOCAL_MODULES = {p.stem for p in SCRIPT_FILES}


def imported_modules(path: Path):
    """(line, top-level module) for every import statement anywhere in the file, nested ones included."""
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node.lineno, alias.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                yield node.lineno, "." * node.level
            else:
                yield node.lineno, (node.module or "").split(".")[0]


class ImportGuardTests(unittest.TestCase):
    def test_every_known_script_is_covered(self):
        names = {p.name for p in SCRIPT_FILES}
        expected = {"learn_rules.py", "rules_core.py", "rules_hash.py", "reporter.py"}
        self.assertTrue(expected <= names, expected - names)
        self.assertTrue({p.name for p in SCRIPTS.glob("rep_*.py")} <= names)
        self.assertGreaterEqual(len(names), 10)

    def test_no_process_or_network_modules(self):
        for path in SCRIPT_FILES:
            for line, mod in imported_modules(path):
                with self.subTest(file=path.name, line=line, module=mod):
                    self.assertNotIn(mod, FORBIDDEN_MODULES)

    def test_standard_library_or_sibling_scripts_only(self):
        allowed = set(sys.stdlib_module_names) | LOCAL_MODULES
        for path in SCRIPT_FILES:
            for line, mod in imported_modules(path):
                with self.subTest(file=path.name, line=line, module=mod):
                    self.assertTrue(mod in allowed, f"{mod!r} is neither standard library nor a sibling script")


if __name__ == "__main__":
    unittest.main()
