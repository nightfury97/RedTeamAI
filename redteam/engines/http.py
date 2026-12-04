"""Scope-enforcing HTTP engine.

All modules make their requests through this engine, so the scope guard and
rate limiting are impossible to bypass accidentally.
"""
from __future__ import annotations

import time
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Optional
from urllib.parse import urlparse

import httpx

from redteam.core.scope import Scope, ScopeError


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    text: str
    elapsed_ms: float
    url: str
    request_method: str
    request_headers: dict[str, str]

    @property
    def body_snippet(self) -> str:
        return self.text[:1500]


class HttpEngine:
    def __init__(
        self,
        scope: Scope,
        *,
        timeout: float = 15.0,
        user_agent: str = "RedTeamAI/0.1 (authorized-testing)",
        delay_ms: int = 0,
        verify_tls: bool = True,
    ) -> None:
        self.scope = scope
        self.delay_ms = delay_ms
        self._counts: dict[str, int] = defaultdict(int)
        # Session auth attached to every request (set by the Authenticator).
        self.default_headers: dict[str, str] = {}
        self._client = httpx.Client(
            timeout=timeout,
            follow_redirects=False,
            verify=verify_tls,
            headers={"User-Agent": user_agent},
        )

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[dict[str, str]] = None,
        params: Optional[dict[str, Any]] = None,
        data: Any = None,
        json: Any = None,
        follow_redirects: bool = False,
        no_auth: bool = False,
    ) -> Response:
        # 1. Scope enforcement — before anything leaves the process.
        self.scope.check_url(url)

        # Attach session auth (unless explicitly testing the anonymous case).
        if self.default_headers and not no_auth:
            merged = dict(self.default_headers)
            if headers:
                merged.update(headers)
            headers = merged

        host = urlparse(url).hostname or ""
        self._counts[host] += 1
        if self._counts[host] > self.scope.max_requests_per_host:
            raise ScopeError(
                f"Rate cap reached for {host} ({self.scope.max_requests_per_host} requests). "
                "Raise max_requests_per_host in the scope file if this is intentional."
            )

        if self.delay_ms:
            time.sleep(self.delay_ms / 1000.0)

        start = time.perf_counter()
        resp = self._client.request(
            method.upper(),
            url,
            headers=headers,
            params=params,
            data=data,
            json=json,
            follow_redirects=follow_redirects,
        )
        elapsed = (time.perf_counter() - start) * 1000.0
        return Response(
            status=resp.status_code,
            headers={k.lower(): v for k, v in resp.headers.items()},
            text=resp.text,
            elapsed_ms=elapsed,
            url=str(resp.url),
            request_method=method.upper(),
            request_headers=dict(resp.request.headers),
        )

    def get(self, url: str, **kw: Any) -> Response:
        return self.request("GET", url, **kw)

    def post(self, url: str, **kw: Any) -> Response:
        return self.request("POST", url, **kw)

    @property
    def total_requests(self) -> int:
        return sum(self._counts.values())

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "HttpEngine":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
