from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Dict, Optional

from agents.http import KeepnetSession, build_token_provider
from openapi_loader import load_openapi


@dataclass
class AgentContext:
    base_url: str
    openapi_path: str
    openapi_spec: Dict[str, Any]
    session: KeepnetSession
    allow_state_changing: bool
    request_timeout: float
    assumed_role: str
    has_auth: bool

    @staticmethod
    def from_env() -> "AgentContext":
        base_url = os.getenv("KEEPNET_BASE_URL", "").strip()
        if not base_url:
            raise RuntimeError("KEEPNET_BASE_URL is required")

        request_timeout = float(os.getenv("KEEPNET_REQUEST_TIMEOUT", "30"))
        allow_state_changing = os.getenv("ALLOW_STATE_CHANGING", "").lower() in {"1", "true", "yes"}
        assumed_role = os.getenv("KEEPNET_ASSUMED_ROLE", "").strip()

        # Load spec via standard loader (env OPENAPI_PATH or swagger.json fallback)
        spec = load_openapi()
        openapi_path = os.getenv("OPENAPI_PATH", "").strip()

        provider = build_token_provider(base_url, request_timeout)
        has_auth = bool(provider)
        session = KeepnetSession(provider)

        return AgentContext(
            base_url=base_url,
            openapi_path=openapi_path,
            openapi_spec=spec,
            session=session,
            allow_state_changing=allow_state_changing,
            request_timeout=request_timeout,
            assumed_role=assumed_role,
            has_auth=has_auth,
        )
