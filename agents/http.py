from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass
from typing import Any, Mapping, Optional, Tuple

import requests


class _SecretToken(str):
    def __repr__(self) -> str:  # pragma: no cover
        return "<KEEPNET_TEST_TOKEN:REDACTED>"


@dataclass(frozen=True)
class OAuthClientCredentialsConfig:
    token_url: str
    client_id: str
    client_secret: str
    scope: Optional[str] = None
    timeout_s: float = 15.0


class ClientCredentialsTokenProvider:
    def __init__(self, cfg: OAuthClientCredentialsConfig) -> None:
        self._cfg = cfg
        self._lock = threading.Lock()
        self._access_token: Optional[str] = None
        self._expires_at_epoch: float = 0.0

    def __repr__(self) -> str:  # pragma: no cover
        return "<OAuth2ClientCredentialsTokenProvider:REDACTED>"

    def __bool__(self) -> bool:
        return bool(self._cfg.client_id and self._cfg.client_secret and self._cfg.token_url)

    def get_access_token(self, *, force_refresh: bool = False) -> str:
        with self._lock:
            now = time.time()
            refresh_skew_s = 30.0
            is_valid = self._access_token is not None and (now + refresh_skew_s) < self._expires_at_epoch
            if is_valid and not force_refresh:
                return self._access_token  # type: ignore[return-value]

            token, expires_in = self._request_new_token()
            self._access_token = token
            ttl = float(expires_in or 120)
            self._expires_at_epoch = now + ttl
            return token

    def _request_new_token(self) -> Tuple[str, Optional[int]]:
        data = {
            "grant_type": "client_credentials",
            "client_id": self._cfg.client_id,
            "client_secret": self._cfg.client_secret,
        }
        if self._cfg.scope:
            data["scope"] = self._cfg.scope

        resp = requests.post(
            self._cfg.token_url,
            data=data,
            timeout=self._cfg.timeout_s,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        if not resp.ok:
            raise RuntimeError(f"OAuth token request failed: HTTP {resp.status_code}")

        payload = resp.json()
        access_token = payload.get("access_token")
        if not access_token or not isinstance(access_token, str):
            raise RuntimeError("OAuth token response missing access_token")

        expires_in = payload.get("expires_in")
        try:
            expires_in_i = int(expires_in) if expires_in is not None else None
        except (TypeError, ValueError):
            expires_in_i = None
        return access_token, expires_in_i


class StaticTokenProvider:
    def __init__(self, token: str) -> None:
        self._token = _SecretToken(token)

    def __repr__(self) -> str:  # pragma: no cover
        return "<StaticTokenProvider:REDACTED>"

    def __bool__(self) -> bool:
        return bool(self._token)

    def get_access_token(self, *, force_refresh: bool = False) -> str:
        return str(self._token)


class KeepnetSession(requests.Session):
    """
    Requests session that can inject Authorization without leaking tokens.
    """

    _USE_AUTH_HEADER = "X-Keepnet-Use-Auth"

    def __init__(self, token_provider: Optional[object]) -> None:
        super().__init__()
        self._token_provider = token_provider

    def request(self, method: str, url: str, **kwargs: Any) -> requests.Response:  # type: ignore[override]
        headers_in: Optional[Mapping[str, str]] = kwargs.get("headers")
        headers = dict(headers_in or {})

        use_auth = headers.pop(self._USE_AUTH_HEADER, None) is not None
        if use_auth and self._token_provider:
            token = self._token_provider.get_access_token()  # type: ignore[attr-defined]
            headers["Authorization"] = f"Bearer {token}"

        kwargs["headers"] = headers or None
        resp = super().request(method, url, **kwargs)

        if use_auth and self._token_provider and resp.status_code == 401:
            token = self._token_provider.get_access_token(force_refresh=True)  # type: ignore[attr-defined]
            headers_retry = dict(headers)
            headers_retry["Authorization"] = f"Bearer {token}"
            kwargs["headers"] = headers_retry
            return super().request(method, url, **kwargs)

        return resp


def build_token_provider(base_url: str, request_timeout: float) -> Optional[object]:
    static = os.getenv("KEEPNET_TEST_TOKEN", "")
    if static:
        return StaticTokenProvider(static)

    client_id = os.getenv("KEEPNET_OAUTH_CLIENT_ID", "")
    client_secret = os.getenv("KEEPNET_OAUTH_CLIENT_SECRET", "")
    if not client_id or not client_secret:
        return None

    token_url = os.getenv("KEEPNET_OAUTH_TOKEN_URL") or (base_url.rstrip("/") + "/connect/token")
    scope = os.getenv("KEEPNET_OAUTH_SCOPE") or None
    timeout_s = float(os.getenv("KEEPNET_OAUTH_TIMEOUT", str(min(30.0, request_timeout))))
    cfg = OAuthClientCredentialsConfig(
        token_url=token_url,
        client_id=client_id,
        client_secret=client_secret,
        scope=scope,
        timeout_s=timeout_s,
    )
    return ClientCredentialsTokenProvider(cfg)


def auth_headers() -> dict:
    """
    Mark request to inject Authorization via KeepnetSession.
    """
    return {KeepnetSession._USE_AUTH_HEADER: "1"}
