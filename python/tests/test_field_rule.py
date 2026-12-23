"""python/field_rule.py against the cases it shares with src/engine/fieldRule.ts."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "python"))

from field_rule import decide_write  # noqa: E402

CASES = json.loads((REPO_ROOT / "evals" / "field_rules.json").read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_shared_case(case: dict) -> None:
    assert decide_write(case["fields"], case["approval"], case["only_these_can_change"]) == case["expected"]
