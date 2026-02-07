#!/usr/bin/env python3
"""
Slack notifier for Keepnet QA Early Warning System.

Design goals:
- Low-noise, high-trust alerts.
- No secrets/tokens in messages.
- Block Kit payloads.
- File-based 24h dedupe via fingerprint(issue_type+method+path).
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional

import requests


DEDUP_TTL_SECONDS = 24 * 60 * 60


@dataclass(frozen=True)
class SlackIssue:
    issue_type: str  # auth-bypass | prod-5xx | timeout
    severity: str  # e.g. CRITICAL | HIGH | MEDIUM
    confidence: str  # CONFIRMED | CONDITIONAL | POSSIBLE
    environment: str  # base url / env name
    method: str
    path: str
    observed: str  # concise behavior summary
    evidence: str  # repeatability summary (e.g. "2/2 no-auth=200; 2/2 auth=200")
    owner: str  # suggested owner (backend/security/spec/qa)
    action: str  # concise next action
    ts_utc: str

    def fingerprint(self) -> str:
        return f"{self.issue_type}|{self.method.upper()}|{self.path}"


class SlackSentCache:
    def __init__(self, path: str) -> None:
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)

    def _load(self) -> Dict[str, float]:
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {k: float(v) for k, v in data.items()}
        except Exception:
            pass
        return {}

    def _save(self, data: Dict[str, float]) -> None:
        tmp = self._path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self._path)

    def should_send(self, fingerprint: str, now_epoch: Optional[float] = None) -> bool:
        now_epoch = time.time() if now_epoch is None else now_epoch
        data = self._load()
        sent_at = data.get(fingerprint)
        if sent_at and (now_epoch - sent_at) < DEDUP_TTL_SECONDS:
            return False
        return True

    def mark_sent(self, fingerprint: str, now_epoch: Optional[float] = None) -> None:
        now_epoch = time.time() if now_epoch is None else now_epoch
        data = self._load()
        data[fingerprint] = now_epoch
        self._save(data)


class SlackNotifier:
    def __init__(self, webhook_url: str, cache_path: str) -> None:
        self._webhook_url = webhook_url.strip()
        self._cache = SlackSentCache(cache_path)

    @staticmethod
    def _emoji(issue_type: str, severity: str) -> str:
        if issue_type == "auth-bypass":
            return "🚨"
        if issue_type in {"prod-5xx", "timeout"}:
            return "🔥" if severity in {"CRITICAL", "HIGH"} else "⚠️"
        return "⚠️"

    @staticmethod
    def _label(issue_type: str) -> str:
        return {
            "auth-bypass": "AUTH BYPASS",
            "prod-5xx": "SERVER 5XX",
            "timeout": "TIMEOUT",
        }.get(issue_type, issue_type.upper())

    def _payload(self, issue: SlackIssue) -> Dict[str, Any]:
        emoji = self._emoji(issue.issue_type, issue.severity)
        label = self._label(issue.issue_type)
        title = f"{emoji} {label} — {issue.environment}"

        fields = [
            {"type": "mrkdwn", "text": f"*Endpoint*\\n`{issue.method} {issue.path}`"},
            {"type": "mrkdwn", "text": f"*Confidence*\\n`{issue.confidence}`"},
            {"type": "mrkdwn", "text": f"*Severity*\\n`{issue.severity}`"},
            {"type": "mrkdwn", "text": f"*Observed*\\n{issue.observed}"},
            {"type": "mrkdwn", "text": f"*Evidence*\\n{issue.evidence}"},
            {"type": "mrkdwn", "text": f"*Owner*\\n{issue.owner}"},
        ]

        blocks: list[dict] = [
            {"type": "header", "text": {"type": "plain_text", "text": title}},
            {
                "type": "section",
                "fields": fields,
            },
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"*Action*\\n{issue.action}"},
            },
            {
                "type": "context",
                "elements": [
                    {"type": "mrkdwn", "text": f"ts: `{issue.ts_utc}`"},
                    {"type": "mrkdwn", "text": f"fingerprint: `{issue.fingerprint()}` (24h dedupe)"},
                ],
            },
        ]

        return {"blocks": blocks}

    def send_if_allowed(self, issue: SlackIssue) -> bool:
        """
        Returns True if sent, False if deduped or disabled.
        """
        if not self._webhook_url:
            return False

        fp = issue.fingerprint()
        if not self._cache.should_send(fp):
            return False

        payload = self._payload(issue)
        resp = requests.post(self._webhook_url, json=payload, timeout=10)
        # Slack returns 200 OK with "ok" body on success.
        if not resp.ok:
            # Do not mark as sent on failure.
            return False

        self._cache.mark_sent(fp)
        return True

