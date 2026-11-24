#!/usr/bin/env python3
"""Verify exact pytest node IDs against the reviewed collection baseline."""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Sequence

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "tests" / "collection_node_ids.json"
_NODE_LINE = re.compile(r"^tests/.*::.+$")
_SUMMARY = re.compile(r"^(\d+) tests? collected(?: in .*)?$")


def parse_node_ids(output: str) -> tuple[str, ...]:
    nodes = tuple(
        line.strip()
        for line in output.splitlines()
        if _NODE_LINE.fullmatch(line.strip())
    )
    if len(nodes) != len(set(nodes)):
        raise ValueError("pytest collection output contains duplicate node IDs")
    return tuple(sorted(nodes))


def verify_collection(manifest: dict[str, object], output: str) -> tuple[bool, dict[str, list[str]]]:
    actual = parse_node_ids(output)
    expected_raw = manifest.get("nodeids")
    if not isinstance(expected_raw, list) or any(type(item) is not str for item in expected_raw):
        raise ValueError("collection manifest nodeids must be a string array")
    expected = tuple(sorted(expected_raw))
    if len(expected) != len(set(expected)):
        raise ValueError("collection manifest contains duplicate node IDs")
    if manifest.get("count") != len(expected):
        raise ValueError("collection manifest count does not match its node ID list")
    removed = sorted(set(expected) - set(actual))
    added = sorted(set(actual) - set(expected))
    return not removed and not added, {"removed": removed, "added": added}


def main(argv: Sequence[str] | None = None) -> int:
    del argv  # Reserved for a stable CLI contract; no arbitrary pytest args accepted.
    try:
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        if manifest.get("schema") != "FRONTIER-PYTEST-NODEIDS-1":
            raise ValueError("unsupported collection manifest schema")
        result = subprocess.run(
            [sys.executable, "-m", "pytest", "--collect-only", "-q"],
            cwd=ROOT,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
            timeout=120,
        )
        if result.returncode != 0:
            print("COLLECTION_BLOCKED: pytest collection returned nonzero")
            print(result.stdout)
            return 2
        actual = parse_node_ids(result.stdout)
        summary_counts = [int(m.group(1)) for line in result.stdout.splitlines() if (m := _SUMMARY.fullmatch(line.strip()))]
        if len(summary_counts) != 1 or summary_counts[0] != len(actual):
            print("COLLECTION_BLOCKED: pytest summary count differs from parsed node IDs")
            return 2
        ok, delta = verify_collection(manifest, result.stdout)
        print(f"COLLECTION_BASELINE={manifest.get('baseline_label', 'UNLABELLED')}")
        print(f"EXPECTED_NODE_IDS={manifest['count']}")
        print(f"ACTUAL_NODE_IDS={len(actual)}")
        print(f"REMOVED_NODE_IDS={len(delta['removed'])}")
        print(f"ADDED_NODE_IDS={len(delta['added'])}")
        for node in delta["removed"]:
            print(f"REMOVED {node}")
        for node in delta["added"]:
            print(f"ADDED {node}")
        if not ok:
            return 1
        print("COLLECTION_RATCHET_PASS")
        return 0
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError, subprocess.SubprocessError) as exc:
        print(f"COLLECTION_BLOCKED: {type(exc).__name__}: {exc}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
