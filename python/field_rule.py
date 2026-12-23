"""The MCP Gateway's "Only these can change" rule, applied to one Genie write."""

from __future__ import annotations

from typing import Iterable, Literal, Sequence, TypedDict


class WriteDecision(TypedDict):
    outcome: Literal["runs", "waits", "blocked"]
    outside: list[str]


def _key(name: str) -> str:
    return name.strip().lower()


def decide_write(
    fields: Iterable[str],
    approval: Literal["on", "off"],
    only_these_can_change: Sequence[str] | None,
) -> WriteDecision:
    """Decide before the app is called. A blocked write is never sent to a person to approve."""
    outside: list[str] = []
    if only_these_can_change is not None:
        allowed = {_key(name) for name in only_these_can_change}
        outside = [name for name in fields if _key(name) not in allowed]
    if outside:
        return {"outcome": "blocked", "outside": outside}
    return {"outcome": "waits" if approval == "on" else "runs", "outside": []}
