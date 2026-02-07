#!/usr/bin/env python3
"""
Manual-only seed runner (domain DSL skeleton).

Safety:
- Requires ALLOW_STATE_CHANGING=1 and MANUAL_APPROVAL=YES
- Never logs tokens
- Writes only seed parameter overrides (IDs) to logs/state/seed_overrides.json

This is a framework. It will NOT execute any steps unless you define them in
seed/scenarios.yaml.
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional


def _require(name: str, expected: Optional[str] = None) -> str:
    v = os.getenv(name, "")
    if not v:
        raise RuntimeError(f"Missing env var: {name}")
    if expected is not None and v != expected:
        raise RuntimeError(f"{name} must be {expected}")
    return v


def main() -> int:
    _require("ALLOW_STATE_CHANGING", "1")
    _require("MANUAL_APPROVAL", "YES")
    _require("KEEPNET_BASE_URL")
    _require("OPENAPI_PATH")

    scenario = os.getenv("SEED_SCENARIO", "company_user_enrollment_report")

    scenarios_path = Path(__file__).parent / "scenarios.yaml"
    if not scenarios_path.is_file():
        raise RuntimeError("seed/scenarios.yaml not found")

    # We intentionally do NOT parse YAML here to avoid extra dependencies.
    # Keep this as a skeleton until scenarios are defined.
    print(f"Seed runner is a framework. No steps executed. scenario={scenario}")

    # Write empty overrides file (placeholder for integration).
    out_dir = Path(__file__).resolve().parents[1] / "logs" / "state"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "seed_overrides.json"
    out_path.write_text(json.dumps({"scenario": scenario, "overrides": {}}, indent=2), encoding="utf-8")
    print(f"Wrote seed overrides: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

