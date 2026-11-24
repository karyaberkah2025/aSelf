from __future__ import annotations

import ast
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"
CONTRACT = TESTS / "collection_contract.json"


def _test_definitions(path: Path) -> int:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    return sum(
        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name.startswith("test_")
        for node in ast.walk(tree)
    )


def test_test_module_and_case_inventory_never_shrinks_silently():
    baseline = json.loads(CONTRACT.read_text(encoding="utf-8"))
    expected_files = set(baseline["files"])
    actual_files = {path.name for path in TESTS.glob("test_*.py")}
    assert actual_files == expected_files

    reductions = {
        name: (expected, _test_definitions(TESTS / name))
        for name, expected in baseline["files"].items()
        if _test_definitions(TESTS / name) < expected
    }
    assert not reductions, f"test inventory shrank without Owner disposition: {reductions}"
