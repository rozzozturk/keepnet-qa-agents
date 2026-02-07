from __future__ import annotations

from typing import Iterable, Set


def assert_status_allowed(
    *,
    status: int,
    allowed_statuses: Iterable[int],
    allow_any_2xx: bool,
    label: str = "",
) -> None:
    """
    Assert that status is allowed. Emits a structured error for parsing in conftest.
    """
    if allow_any_2xx and 200 <= status < 300:
        return
    allowed_set: Set[int] = set(int(x) for x in allowed_statuses)
    if status in allowed_set:
        return

    allowed_sorted = sorted(allowed_set)
    prefix = f"{label} | " if label else ""
    raise AssertionError(
        f"{prefix}QA_STATUS_MISMATCH actual={status} allowed={allowed_sorted} allow_any_2xx={allow_any_2xx}"
    )
