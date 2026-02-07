from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class Finding:
    kind: str  # e.g., "spec-drift", "auth-bypass", "rbac-regression"
    severity: str  # LOW | MEDIUM | HIGH | CRITICAL
    method: str
    path: str
    expected: Optional[Any]
    actual: Optional[Any]
    message: str


@dataclass
class AgentResult:
    agent: str
    passed: bool
    findings: List[Finding] = field(default_factory=list)
    stats: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)
