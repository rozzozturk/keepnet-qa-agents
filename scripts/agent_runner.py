#!/usr/bin/env python3
"""
Agent runner (new architecture).

This runner does NOT replace pytest-based suites. It is a parallel, agent-native path.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from typing import List

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from agents.context import AgentContext
from agents.registry import select_agents


def utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def ensure_dirs() -> None:
    os.makedirs("logs/artifacts/agents", exist_ok=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--agents", default="", help="Comma-separated agent names (default: all)")
    args = ap.parse_args()

    names = [n.strip() for n in args.agents.split(",") if n.strip()]
    agents = select_agents(names)
    if not agents:
        print("No agents selected.")
        return 2

    ctx = AgentContext.from_env()
    ensure_dirs()

    results = []
    max_severity = "LOW"
    severity_rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

    for agent in agents:
        res = agent.run(ctx)
        results.append(res)

        for f in res.findings:
            if severity_rank.get(f.severity, 0) > severity_rank.get(max_severity, 0):
                max_severity = f.severity

        print(
            f"agent={res.agent} passed={res.passed} findings={len(res.findings)} "
            f"stats={res.stats}"
        )

    payload = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "base_url": ctx.base_url,
        "openapi_path": ctx.openapi_path,
        "allow_state_changing": ctx.allow_state_changing,
        "assumed_role": ctx.assumed_role,
        "results": [
            {
                "agent": r.agent,
                "passed": r.passed,
                "stats": r.stats,
                "findings": [f.__dict__ for f in r.findings],
                "metadata": r.metadata,
            }
            for r in results
        ],
        "max_severity": max_severity,
    }

    out_path = os.path.join("logs", "artifacts", "agents", f"{utc_stamp()}.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, sort_keys=True)

    # Non-zero exit on high/critical findings.
    return 1 if severity_rank.get(max_severity, 0) >= severity_rank["HIGH"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
