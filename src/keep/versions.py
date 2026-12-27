"""Compare product releases under a declared version scheme.

Each product declares one scheme. The dotted scheme compares dot-separated
integer segments and pads missing segments with zeros, so 2.3 equals 2.3.0.
Anything else a release may contain is incomparable: the caller must treat an
incomparable result as unknown, never as proof of safety.
"""

from __future__ import annotations

import re

_SEGMENT = re.compile(r"[0-9]+")

OLDER = -1
EQUAL = 0
NEWER = 1

COMPARISON_LABELS = {OLDER: "older", EQUAL: "equal", NEWER: "newer"}


def _segments(release: str) -> tuple[int, ...] | None:
    parts = release.strip().split(".")
    if not all(_SEGMENT.fullmatch(part) for part in parts):
        return None
    return tuple(int(part) for part in parts)


def compare(scheme: str, left: str, right: str) -> int | None:
    """Return -1, 0 or 1 for older/equal/newer, or None when incomparable."""
    if scheme != "dotted":
        return None
    left_parts = _segments(left)
    right_parts = _segments(right)
    if left_parts is None or right_parts is None:
        return None
    for position in range(max(len(left_parts), len(right_parts))):
        left_value = left_parts[position] if position < len(left_parts) else 0
        right_value = right_parts[position] if position < len(right_parts) else 0
        if left_value != right_value:
            return OLDER if left_value < right_value else NEWER
    return EQUAL
