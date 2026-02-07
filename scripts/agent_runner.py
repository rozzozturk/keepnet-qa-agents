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
from scripts.agent_reporting import (
    SEVERITY_RANK,
    diff_state,
    fingerprint,
    load_risk_state,
    risk_bucket,
    save_risk_state,
    utc_now,
    verdict_from_counts,
)

try:
    from scripts.slack_notifier import SlackIssue, SlackNotifier  # type: ignore
except Exception:  # pragma: no cover
    SlackIssue = None  # type: ignore
    SlackNotifier = None  # type: ignore


def utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def ensure_dirs() -> None:
    os.makedirs("logs/artifacts/agents", exist_ok=True)
    os.makedirs("logs/state", exist_ok=True)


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

    for agent in agents:
        res = agent.run(ctx)
        results.append(res)

        for f in res.findings:
            if SEVERITY_RANK.get(f.severity, 0) > SEVERITY_RANK.get(max_severity, 0):
                max_severity = f.severity

        print(
            f"agent={res.agent} passed={res.passed} findings={len(res.findings)} "
            f"stats={res.stats}"
        )

    # Risk aggregation (across all agents)
    counts = {
        "auth-bypass": 0,
        "prod-5xx": 0,
        "timeout": 0,
        "rbac-regression": 0,
        "spec-drift": 0,
        "validation-mismatch": 0,
        "other": 0,
    }
    issues: Dict[str, Dict[str, str]] = {}

    for r in results:
        for f in r.findings:
            fd = f.__dict__
            bucket = risk_bucket(fd)
            counts[bucket] = counts.get(bucket, 0) + 1

            itype = bucket if bucket in {"auth-bypass", "prod-5xx", "timeout"} else None
            if itype:
                fp = fingerprint(itype, str(fd.get("method", "")), str(fd.get("path", "")))
                sev = str(fd.get("severity", "LOW"))
                issues[fp] = {"severity": sev, "rank": str(SEVERITY_RANK.get(sev, 0))}

    verdict = verdict_from_counts(counts)

    payload = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "base_url": ctx.base_url,
        "openapi_path": ctx.openapi_path,
        "allow_state_changing": ctx.allow_state_changing,
        "assumed_role": ctx.assumed_role,
        "verdict": verdict,
        "risk_counts": counts,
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

    # Persist & diff risk-state (for low-noise alerts)
    state_path = os.path.join("logs", "state", "agent_risk_state.json")
    prev = load_risk_state(state_path)
    now_ts = utc_now()
    current = {}
    for fp, meta in issues.items():
        sev = meta["severity"]
        rank = int(meta["rank"])
        if fp in prev:
            current[fp] = prev[fp].__class__(
                severity=sev,
                rank=rank,
                first_seen_utc=prev[fp].first_seen_utc or now_ts,
                last_seen_utc=now_ts,
            )
        else:
            current[fp] = prev.get(fp) or prev.__class__  # type: ignore
    # Rebuild current properly
    from scripts.agent_reporting import RiskStateEntry  # local import to avoid circularity

    current2 = {}
    for fp, meta in issues.items():
        sev = meta["severity"]
        rank = int(meta["rank"])
        old = prev.get(fp)
        current2[fp] = RiskStateEntry(
            severity=sev,
            rank=rank,
            first_seen_utc=old.first_seen_utc if old else now_ts,
            last_seen_utc=now_ts,
        )
    new_fps, increased_fps = diff_state(prev=prev, current=current2)
    save_risk_state(state_path, current2)

    # Slack (only for CONFIRMED signals; keep low-noise)
    slack_url = os.getenv("SLACK_WEBHOOK_URL", "").strip()
    if slack_url and SlackNotifier is not None and SlackIssue is not None:
        notifier = SlackNotifier(slack_url, os.path.join("logs", "state", "slack_sent_cache.json"))
        # Only send for auth-bypass (agent confirms repeat=2), and only if new or increased.
        if new_fps or increased_fps:
            allow_set = set(new_fps + increased_fps)
            for r in results:
                for f in r.findings:
                    fd = f.__dict__
                    bucket = risk_bucket(fd)
                    if bucket not in {"auth-bypass", "prod-5xx", "timeout"}:
                        continue
                    fp = fingerprint(bucket, str(fd.get("method", "")), str(fd.get("path", "")))
                    if fp not in allow_set:
                        continue
                    msg = str(fd.get("message", ""))
                    confidence = "CONFIRMED" if "repeat=2" in msg else "CONDITIONAL"
                    if confidence != "CONFIRMED":
                        continue
                    if bucket == "auth-bypass":
                        notifier.send_if_allowed(
                            SlackIssue(
                                issue_type="auth-bypass",
                                severity=str(fd.get("severity", "CRITICAL")),
                                confidence=confidence,
                                environment=ctx.base_url,
                                method=str(fd.get("method", "")),
                                path=str(fd.get("path", "")),
                                observed="Token'sız 2xx (spec auth-required).",
                                evidence=msg,
                                owner="security + backend + spec owner",
                                action="Confirm public/private intent; enforce auth or update spec security override.",
                                ts_utc=utc_now(),
                            )
                        )
                    elif bucket == "prod-5xx":
                        notifier.send_if_allowed(
                            SlackIssue(
                                issue_type="prod-5xx",
                                severity=str(fd.get("severity", "HIGH")),
                                confidence=confidence,
                                environment=ctx.base_url,
                                method=str(fd.get("method", "")),
                                path=str(fd.get("path", "")),
                                observed="Repeatable server 5xx (prod-risk).",
                                evidence=msg,
                                owner="backend",
                                action="Investigate server error; check logs correlated with request window.",
                                ts_utc=utc_now(),
                            )
                        )
                    elif bucket == "timeout":
                        notifier.send_if_allowed(
                            SlackIssue(
                                issue_type="timeout",
                                severity=str(fd.get("severity", "HIGH")),
                                confidence=confidence,
                                environment=ctx.base_url,
                                method=str(fd.get("method", "")),
                                path=str(fd.get("path", "")),
                                observed="Repeatable timeout (availability).",
                                evidence=msg,
                                owner="platform + backend",
                                action="Check latency/availability; confirm upstream dependencies.",
                                ts_utc=utc_now(),
                            )
                        )

    # Executive summary (max 5 lines)
    print("## Executive Summary (agents)")
    print(f"- Verdict: {verdict}")
    print(f"- prod-5xx: {counts.get('prod-5xx',0)} | auth-bypass: {counts.get('auth-bypass',0)} | timeout: {counts.get('timeout',0)}")
    print(f"- rbac-regression: {counts.get('rbac-regression',0)} | spec-drift: {counts.get('spec-drift',0)} | validation: {counts.get('validation-mismatch',0)}")
    print(f"- artifact_json: {out_path}")

    # Non-zero exit on high/critical findings.
    return 1 if SEVERITY_RANK.get(max_severity, 0) >= SEVERITY_RANK["HIGH"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
