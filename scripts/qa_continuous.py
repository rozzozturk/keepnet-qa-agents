#!/usr/bin/env python3
"""
Continuous integration QA runner (local / CI-friendly).

Runs existing OpenAPI-driven QA agents periodically, collecting a short
risk summary from pytest output (executive summary emitted by conftest.py).

Security:
- Never prints tokens/secrets.
- Stores only status/risk summaries + redacted pytest output to log files.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple
from urllib.request import Request, urlopen


PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
LOG_DIR = os.path.join(PROJECT_ROOT, "logs", "continuous")


AGENT_COMMANDS: Dict[str, List[str]] = {
    # API + Spec contract sweep (all operations)
    "api": ["python3", "-m", "pytest", "-q", "-rs", "test_api_contract_guardian.py"],
    # Auth/RBAC regression signals
    "auth": ["python3", "-m", "pytest", "-q", "-rs", "test_auth_permission_regression_agent.py"],
    # Reporting integrity (subset by tags)
    "reporting": ["python3", "-m", "pytest", "-q", "-rs", "test_data_reporting_integrity_agent.py"],
    # Explicit “risk” is derived from conftest executive summary sections.
}


EXEC_HEADER_RE = re.compile(r"^=+ Keepnet QA Executive Summary \(OpenAPI-driven\) =+$", re.M)


@dataclass
class ExecSummary:
    passed: int
    failed: int
    skipped: int
    prod_risk_5xx: int
    auth_bypass: int
    rbac_403: int
    spec_drift: int


def _now_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _ensure_dirs() -> None:
    os.makedirs(LOG_DIR, exist_ok=True)


def _parse_exec_summary(pytest_output: str) -> Optional[ExecSummary]:
    """
    Parses the executive summary block printed by conftest.py.
    Returns None if not found (e.g., test crashed before terminal summary).
    """
    if not EXEC_HEADER_RE.search(pytest_output):
        return None

    # Totals line: Totals: 286 passed | 32 failed | 647 skipped
    m_totals = re.search(r"^Totals:\s+(\d+)\s+passed\s+\|\s+(\d+)\s+failed\s+\|\s+(\d+)\s+skipped\s*$", pytest_output, re.M)
    if not m_totals:
        return None
    passed, failed, skipped = (int(m_totals.group(1)), int(m_totals.group(2)), int(m_totals.group(3)))

    # Risk summary lines:
    # - 5xx/prod-risk endpoints: 3
    def _find_int(label: str) -> int:
        mm = re.search(rf"^- {re.escape(label)}:\s+(\d+)\s*$", pytest_output, re.M)
        return int(mm.group(1)) if mm else 0

    return ExecSummary(
        passed=passed,
        failed=failed,
        skipped=skipped,
        prod_risk_5xx=_find_int("5xx/prod-risk endpoints"),
        auth_bypass=_find_int("Auth bypass endpoints (401->2xx)"),
        rbac_403=_find_int("RBAC mismatches (expected 2xx, got 403)"),
        spec_drift=_find_int("Spec drift candidates (expected != actual)"),
    )


def _redact_output(text: str) -> str:
    """
    Best-effort redaction. Token should not appear due to conftest protections,
    but we also scrub common patterns defensively.
    """
    # JWT-like pattern
    text = re.sub(r"([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)", "<REDACTED_JWT>", text)
    # client_secret in logs (if any)
    text = re.sub(r"(KEEPNET_OAUTH_CLIENT_SECRET\s*=\s*)\S+", r"\1<REDACTED>", text)
    return text


def _post_webhook(webhook_url: str, payload: dict) -> None:
    body = json.dumps(payload).encode("utf-8")
    req = Request(webhook_url, data=body, headers={"Content-Type": "application/json"}, method="POST")
    with urlopen(req, timeout=10) as resp:
        _ = resp.read()


def _should_notify(mode: str, any_failed: bool, changed: bool) -> bool:
    mode = (mode or "fail").lower()
    if mode == "always":
        return True
    if mode == "change":
        return changed
    # default: fail
    return any_failed


def _load_last_snapshot(path: str) -> Optional[dict]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def _save_snapshot(path: str, data: dict) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, sort_keys=True)
    os.replace(tmp, path)


def run_cycle(agent_names: List[str]) -> Tuple[dict, bool]:
    """
    Runs one full cycle across selected agents.
    Returns: (snapshot, any_failed)
    """
    snapshot = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "project_root": PROJECT_ROOT,
        "base_url": os.getenv("KEEPNET_BASE_URL", ""),
        "openapi_path": os.getenv("OPENAPI_PATH", ""),
        "allow_state_changing": os.getenv("ALLOW_STATE_CHANGING", ""),
        "agents": [],
    }

    any_failed = False

    for name in agent_names:
        cmd = AGENT_COMMANDS.get(name)
        if not cmd:
            continue

        started = time.time()
        proc = subprocess.run(
            cmd,
            cwd=PROJECT_ROOT,
            env={**os.environ, "ALLOW_STATE_CHANGING": "0"},
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        dur_s = round(time.time() - started, 3)
        out = proc.stdout or ""
        out_redacted = _redact_output(out)
        summary = _parse_exec_summary(out)

        agent_entry = {
            "agent": name,
            "exit_code": proc.returncode,
            "duration_s": dur_s,
            "exec_summary": summary.__dict__ if summary else None,
        }
        snapshot["agents"].append(agent_entry)

        if proc.returncode != 0:
            any_failed = True

        # Write per-agent log
        stamp = _now_stamp()
        log_path = os.path.join(LOG_DIR, f"{stamp}.{name}.log")
        with open(log_path, "w", encoding="utf-8") as f:
            f.write(out_redacted)

        # One-line console heartbeat
        if summary:
            print(
                f"{stamp} agent={name} passed={summary.passed} failed={summary.failed} skipped={summary.skipped} "
                f"risk5xx={summary.prod_risk_5xx} bypass={summary.auth_bypass} rbac403={summary.rbac_403} drift={summary.spec_drift} "
                f"dur_s={dur_s} exit={proc.returncode}"
            )
        else:
            print(f"{stamp} agent={name} exec_summary=missing dur_s={dur_s} exit={proc.returncode}")

    return snapshot, any_failed


def main() -> int:
    _ensure_dirs()

    interval_s = int(os.getenv("QA_POLL_INTERVAL_SECONDS", "900"))
    agents_raw = os.getenv("QA_AGENTS", "api,auth,reporting")
    agent_names = [a.strip() for a in agents_raw.split(",") if a.strip()]
    if not agent_names:
        agent_names = ["api", "auth", "reporting"]

    # Safety: continuous runner is read-only by default.
    os.environ["ALLOW_STATE_CHANGING"] = "0"

    webhook_url = os.getenv("QA_NOTIFY_WEBHOOK_URL", "").strip()
    notify_mode = os.getenv("QA_NOTIFY_MODE", "fail").strip()  # always|change|fail
    snapshot_path = os.path.join(LOG_DIR, "last_snapshot.json")

    print(f"Continuous QA started. interval_s={interval_s} agents={agent_names}")

    while True:
        stamp = _now_stamp()
        try:
            snapshot, any_failed = run_cycle(agent_names)
        except KeyboardInterrupt:
            print("Continuous QA stopped.")
            return 0
        except Exception as e:
            # Keep looping, but record the infra failure.
            snapshot = {
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "error": f"{e.__class__.__name__}: {e}",
                "agents": [],
            }
            any_failed = True

        # Compare to last snapshot for "change" notifications.
        last = _load_last_snapshot(snapshot_path)
        changed = (last != snapshot)
        _save_snapshot(snapshot_path, snapshot)

        # Persist cycle snapshot
        with open(os.path.join(LOG_DIR, f"{stamp}.snapshot.json"), "w", encoding="utf-8") as f:
            json.dump(snapshot, f, indent=2, sort_keys=True)

        if webhook_url and _should_notify(notify_mode, any_failed, changed):
            try:
                _post_webhook(
                    webhook_url,
                    {
                        "type": "keepnet_qa_continuous",
                        "timestamp": snapshot.get("timestamp_utc"),
                        "base_url": snapshot.get("base_url", ""),
                        "any_failed": any_failed,
                        "agents": snapshot.get("agents", []),
                    },
                )
            except Exception:
                # Do not crash the loop on notification failures.
                pass

        time.sleep(max(30, interval_s))


if __name__ == "__main__":
    raise SystemExit(main())

