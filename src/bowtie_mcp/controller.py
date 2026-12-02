"""Client for a controller's own HTTP API.

Talks only to the customer's controller. Signs in the way the Terraform
provider does: a local admin's email and password exchanged for a session
cookie that lasts twenty minutes.
"""

from __future__ import annotations

import time
from typing import Any

import httpx

API = "/-net/api/v0"
_SESSION_SECONDS = 15 * 60

# Keys whose values never go back to the model.
_SECRET_MARKERS = ("secret", "password", "psk", "private", "token", "hash", "credential")


class ControllerError(Exception):
    pass


def scrub(value: Any) -> Any:
    """Drop secret-looking fields from anything returned to the agent."""
    if isinstance(value, dict):
        return {
            k: ("<hidden>" if _is_secret(k) and v not in (None, "", [], {}) else scrub(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [scrub(v) for v in value]
    return value


def _is_secret(key: str) -> bool:
    key = key.lower()
    return any(marker in key for marker in _SECRET_MARKERS)


class Controller:
    def __init__(
        self,
        host: str,
        email: str | None,
        password: str | None,
        transport: httpx.BaseTransport | None = None,
        *,
        base_url: str | None = None,
        api_key: tuple[str, str] | None = None,
    ):
        self.host = host
        self.email = email or (f"API key {api_key[0]}" if api_key else "")
        self._password = password
        self._api_key = api_key
        self._logged_in_at = 0.0
        self._http = httpx.Client(
            base_url=base_url or f"https://{host}",
            timeout=30,
            follow_redirects=False,
            headers={"User-Agent": "bowtie-mcp"},
            transport=transport,
            # An API key is sent with every request; there is no session to keep.
            auth=httpx.BasicAuth(*api_key) if api_key else None,
        )

    @classmethod
    def for_connection(cls, conn, transport: httpx.BaseTransport | None = None) -> Controller:
        return cls(conn.host, conn.email, conn.password, transport, base_url=conn.base_url, api_key=conn.api_key)

    def close(self) -> None:
        self._http.close()

    # -- session -------------------------------------------------------------

    def reachable(self) -> bool:
        try:
            return self._http.get(f"{API}/ok", timeout=8).status_code == 200
        except httpx.HTTPError:
            return False

    def login(self) -> None:
        if self._api_key:
            return
        if not (self.email and self._password):
            raise ControllerError(
                f"No sign-in for {self.host}: give an API key, or an admin email and password."
            )
        resp = self._http.post(
            f"{API}/user/login", json={"email": self.email, "password": self._password}
        )
        if resp.status_code not in (200, 303) or "user" not in self._http.cookies:
            raise ControllerError(
                f"Sign-in to {self.host} failed (HTTP {resp.status_code}). "
                "Check the admin email and password stored for this deployment."
            )
        self._logged_in_at = time.monotonic()

    def _ensure_session(self) -> None:
        if not self._api_key and time.monotonic() - self._logged_in_at > _SESSION_SECONDS:
            self.login()

    def request(self, method: str, path: str, body: Any = None, params: dict | None = None) -> Any:
        self._ensure_session()
        resp = self._send(method, path, body, params)
        if resp.status_code in (401, 403) and not self._api_key:
            self.login()
            resp = self._send(method, path, body, params)
        if resp.status_code >= 400:
            detail = resp.text.strip()[:300]
            raise ControllerError(f"{method} {path} returned HTTP {resp.status_code}: {detail}")
        if not resp.content:
            return None
        try:
            return resp.json()
        except ValueError:
            return resp.text

    def _send(self, method: str, path: str, body: Any, params: dict | None) -> httpx.Response:
        return self._http.request(method, f"{API}{path}", json=body, params=params)

    def me(self) -> dict:
        """The signed-in user. The controller wraps it: {"user": {...}, "devices": {...}}."""
        answer = self.get("/user/me") or {}
        return answer.get("user") or {}

    def get(self, path: str, params: dict | None = None) -> Any:
        return self.request("GET", path, params=params)

    def post(self, path: str, body: Any = None) -> Any:
        return self.request("POST", path, body)

    def delete(self, path: str) -> Any:
        return self.request("DELETE", path)
