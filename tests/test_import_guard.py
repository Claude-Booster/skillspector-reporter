"""Import guard for every script: standard library or sibling scripts only, nothing that spawns
processes or opens sockets. Scripts are found by glob, so a new module is covered automatically."""
import ast
import sys
import unittest
from pathlib import Path

from tests.guard_common import FORBIDDEN_MODULES, FROZEN_FORBIDDEN_MODULES

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"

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

# Names that load or run code by string, which no import statement shows. Only the bare-name form is
# checked for exec/eval/compile, because re.compile is legitimate.
DYNAMIC_IMPORT_NAMES = {"__import__", "import_module"}
DYNAMIC_CODE_NAMES = {"exec", "eval", "compile"}
DYNAMIC_MODULES = {"importlib", "runpy"}


def dynamic_import_uses(path: Path):
    """(line, name) for every mention of __import__ or import_module, whether bare (Name) or reached
    through an object such as builtins.__import__ or importlib.import_module (Attribute)."""
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Name) and node.id in DYNAMIC_IMPORT_NAMES | DYNAMIC_CODE_NAMES:
            yield node.lineno, node.id
        elif isinstance(node, ast.Attribute) and node.attr in DYNAMIC_IMPORT_NAMES | {"modules"}:
            if node.attr != "modules" or (isinstance(node.value, ast.Name) and node.value.id == "sys"):
                yield node.lineno, node.attr


class ScriptsImportGuardTests(unittest.TestCase):
    def test_every_known_script_is_covered(self):
        names = {p.name for p in SCRIPT_FILES}
        expected = {"learn_rules.py", "rules_core.py", "rules_hash.py", "reporter.py"}
        self.assertTrue(expected <= names, expected - names)
        self.assertTrue({p.name for p in SCRIPTS.glob("rep_*.py")} <= names)
        self.assertGreaterEqual(len(names), 10)

    def test_scripts_folder_is_flat(self):
        # Flat on purpose: the guard globs scripts/*.py only and sibling imports assume one folder, so a
        # script in a subfolder would escape every check. Simpler than recursing and keeps the layout fixed.
        nested = sorted(str(p.relative_to(SCRIPTS)) for p in SCRIPTS.rglob("*.py") if p.parent != SCRIPTS)
        self.assertEqual(nested, [], "scripts must not be nested")

    def test_scripts_folder_holds_only_python_sources(self):
        # A sourceless .pyc/.pyd/.so next to the scripts would be importable but never parsed here.
        others = sorted(p.name for p in SCRIPTS.iterdir() if p.is_file() and p.suffix != ".py")
        dirs = sorted(p.name for p in SCRIPTS.iterdir() if p.is_dir() and p.name != "__pycache__")
        self.assertEqual((others, dirs), ([], []))

    def test_forbidden_modules_keep_the_frozen_minimum(self):
        self.assertTrue(FROZEN_FORBIDDEN_MODULES <= FORBIDDEN_MODULES, FROZEN_FORBIDDEN_MODULES - FORBIDDEN_MODULES)
        self.assertEqual(len(FROZEN_FORBIDDEN_MODULES), 15)

    def test_no_sibling_shadows_the_standard_library(self):
        # A scripts/json.py would pass the "sibling" check below and shadow the real module.
        self.assertEqual(sorted(LOCAL_MODULES & set(sys.stdlib_module_names)), [])

    def test_no_dynamic_imports(self):
        for path in SCRIPT_FILES:
            for line, mod in imported_modules(path):
                with self.subTest(file=path.name, line=line, module=mod):
                    self.assertNotIn(mod, DYNAMIC_MODULES)
            for line, name in dynamic_import_uses(path):
                with self.subTest(file=path.name, line=line, name=name):
                    self.fail(f"{name} loads or runs code the import checks cannot see")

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
