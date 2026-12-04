"""
guardrails/llm_gateway.py

Minimal client for the self-hosted LLM gateway
(github.com/sugarhillconsultants/self-hosted-llm-platform): client-
credentials JWT from /token, then POST /v1/chat with routing tags.

The gateway owns the routing decision. Tagging a request
`classification:S` or `classification:TS` pins it to the gateway's
self-hosted model (vLLM in the cluster): it is never sent to a
third-party API, and it waits for the model to start instead of falling
back. `classification:U` may fall back to the Claude API.

Configured by LLM_GATEWAY_URL, LLM_GATEWAY_CLIENT_ID (default
injection-screener) and LLM_GATEWAY_CLIENT_SECRET.
"""

import os
import time

LEVELS = ("U", "S", "TS")


def classification(label) -> str:
    """A document's label as the gateway should see it. Unknown or missing
    counts as TS: a typo must keep text in the cluster, not send it out."""
    return label if label in LEVELS else "TS"


class GatewayError(Exception):
    pass


class GatewayChat:
    def __init__(self, base_url: str, client_id: str, client_secret: str,
                 timeout_s: float = 900.0, transport=None):
        import httpx  # deferred: only needed when the gateway is actually used

        # 900 s: S/TS requests wait for the self-hosted model to cold-start.
        self._http = httpx.Client(base_url=base_url, timeout=timeout_s, transport=transport)
        self._id, self._secret = client_id, client_secret
        self._token, self._expires = None, 0.0

    @classmethod
    def from_env(cls):
        url, secret = os.environ.get("LLM_GATEWAY_URL"), os.environ.get("LLM_GATEWAY_CLIENT_SECRET")
        if not url or not secret:
            raise GatewayError("LLM gateway not configured: set LLM_GATEWAY_URL and LLM_GATEWAY_CLIENT_SECRET")
        return cls(url, os.environ.get("LLM_GATEWAY_CLIENT_ID", "injection-screener"), secret)

    def _bearer(self) -> str:
        if not self._token or time.time() > self._expires - 60:
            r = self._http.post("/token", json={"client_id": self._id, "client_secret": self._secret})
            if r.status_code != 200:
                raise GatewayError(f"gateway rejected credentials for {self._id} ({r.status_code})")
            body = r.json()
            self._token, self._expires = body["access_token"], time.time() + body.get("expires_in", 900)
        return self._token

    def complete(self, prompt: str, *, tags: list, max_tokens: int = 100) -> dict:
        """Returns the gateway's response body (content, served_by, route, ...).
        Raises GatewayError on any non-200, so callers fail closed."""
        body = {"messages": [{"role": "user", "content": prompt}], "max_tokens": max_tokens,
                "temperature": 0.0, "tags": tags}
        r = self._http.post("/v1/chat", json=body, headers={"Authorization": f"Bearer {self._bearer()}"})
        if r.status_code != 200:
            raise GatewayError(f"gateway returned {r.status_code}: {r.text[:200]}")
        return r.json()
