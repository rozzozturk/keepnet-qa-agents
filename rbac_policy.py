from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, Optional

try:
    import yaml  # type: ignore
except Exception:  # pragma: no cover
    yaml = None


def load_rbac_policy(path: Optional[str] = None) -> Dict[str, Any]:
    """
    Loads RBAC policy from YAML.
    Returns empty dict if file missing or yaml not available.
    """
    if path is None:
        path = os.getenv("KEEPNET_RBAC_POLICY_PATH", "config/rbac_policy.yaml")

    p = Path(path)
    if not p.is_file() or yaml is None:
        return {}

    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
        return data or {}
    except Exception:
        return {}


def _match_rule(rule: Dict[str, Any], *, method: str, path: str) -> bool:
    m = rule.get("method")
    if m and str(m).upper() != method.upper():
        return False

    path_prefix = rule.get("path_prefix")
    if path_prefix and not str(path).startswith(str(path_prefix)):
        return False

    path_regex = rule.get("path_regex")
    if path_regex:
        try:
            if re.search(str(path_regex), path) is None:
                return False
        except re.error:
            return False

    return True


def rbac_expectation(
    *,
    policy: Dict[str, Any],
    role: str,
    method: str,
    path: str,
) -> Optional[str]:
    """
    Returns "allow" | "deny" | None based on role policy.
    Policy format (YAML):
      roles:
        admin:
          allow:
            - method: GET
              path_prefix: /api/pbi/
          deny:
            - method: GET
              path_regex: ^/api/internal/
    """
    if not role:
        return None

    roles = policy.get("roles", {}) if isinstance(policy, dict) else {}
    role_cfg = roles.get(role) or {}
    allow_rules = role_cfg.get("allow") or []
    deny_rules = role_cfg.get("deny") or []

    for rule in deny_rules:
        if isinstance(rule, dict) and _match_rule(rule, method=method, path=path):
            return "deny"

    for rule in allow_rules:
        if isinstance(rule, dict) and _match_rule(rule, method=method, path=path):
            return "allow"

    return None
