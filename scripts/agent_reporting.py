from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


SEVERITY_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def _as_int_status(v: Any) -> Optional[int]:
    if isinstance(v, int):
        return v
    return None


def risk_bucket(f: Dict[str, Any]) -> str:
    kind = (f.get("kind") or "").lower()
    actual = f.get("actual")
    status = _as_int_status(actual)

    if kind in {"auth-bypass"}:
        return "auth-bypass"
    if kind in {"timeout"}:
        return "timeout"
    if kind in {"prod-5xx"} or (status is not None and status >= 500):
        return "prod-5xx"
    if kind in {"rbac-regression", "rbac-deny-bypass"}:
        return "rbac-regression"
    if kind in {"validation-mismatch"}:
        return "validation-mismatch"
    if kind in {"spec-drift", "json-parse"}:
        return "spec-drift"
    if kind.startswith("auth-"):
        return "auth"
    return "other"


def fingerprint(issue_type: str, method: str, path: str) -> str:
    return f"{issue_type}|{method.upper()}|{path}"


@dataclass(frozen=True)
class RiskStateEntry:
    severity: str
    rank: int
    first_seen_utc: str
    last_seen_utc: str


def load_risk_state(path: str) -> Dict[str, RiskStateEntry]:
    p = Path(path)
    if not p.exists():
        return {}
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return {}
        out: Dict[str, RiskStateEntry] = {}
        for k, v in raw.items():
            if not isinstance(v, dict):
                continue
            sev = str(v.get("severity", "LOW"))
            out[k] = RiskStateEntry(
                severity=sev,
                rank=int(v.get("rank", SEVERITY_RANK.get(sev, 0))),
                first_seen_utc=str(v.get("first_seen_utc", "")),
                last_seen_utc=str(v.get("last_seen_utc", "")),
            )
        return out
    except Exception:
        return {}


def save_risk_state(path: str, state: Dict[str, RiskStateEntry]) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    data = {
        k: {
            "severity": v.severity,
            "rank": v.rank,
            "first_seen_utc": v.first_seen_utc,
            "last_seen_utc": v.last_seen_utc,
        }
        for k, v in sorted(state.items())
    }
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, p)


def diff_state(
    *,
    prev: Dict[str, RiskStateEntry],
    current: Dict[str, RiskStateEntry],
) -> Tuple[List[str], List[str]]:
    """
    Returns (new_fingerprints, increased_severity_fingerprints).
    """
    new: List[str] = []
    increased: List[str] = []
    for fp, cur in current.items():
        old = prev.get(fp)
        if old is None:
            new.append(fp)
            continue
        if cur.rank > old.rank:
            increased.append(fp)
    return new, increased


def verdict_from_counts(counts: Dict[str, int]) -> str:
    if counts.get("auth-bypass", 0) > 0 or counts.get("prod-5xx", 0) > 0:
        return "BLOCKER"
    if counts.get("timeout", 0) > 0 or counts.get("rbac-regression", 0) > 0:
        return "SAFE WITH WARNINGS"
    if counts.get("spec-drift", 0) > 0 or counts.get("validation-mismatch", 0) > 0:
        return "SAFE WITH WARNINGS"
    return "SAFE"

