"""Client for a controller's own HTTP API.

Talks only to the customer's controller. Signs in the way the Terraform
provider does: a local admin's email and password exchanged for a session
cookie that lasts twenty minutes.
"""

from __future__ import annotations

import time
from typing import Any

import httpx

from . import net, redact
from .redact import scrub  # noqa: F401  (re-exported: the tools import it from here)
from .validate import display

API = "/-net/api/v0"
_SESSION_SECONDS = 15 * 60


class ControllerError(Exception):
    """A Controller refused or failed a request. The message never carries the
    raw response: only the status and a short, cleaned excerpt."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


def said(body: str) -> str:
    """What a Controller answered, cut down for display: one line, no control
    characters, no credential this process knows, at most 160 characters."""
    excerpt = display(redact.text(body or ""), 160)
    return f' The Controller said: "{excerpt}"' if excerpt else ""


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
        connect_to: str | None = None,
    ):
        """`connect_to` is the address reserved for a Controller that is being
        set up: every request then goes to that address, with the certificate
        still checked against the name."""
        self.host = host
        self.email = email or (f"API key {api_key[0]}" if api_key else "")
        self._password = password
        self._api_key = api_key
        self._logged_in_at = 0.0
        redact.remember(password)
        if api_key:
            redact.remember(api_key[1])
        if connect_to and transport is None:
            transport = net.PinnedTransport(host, connect_to)
        self._http = httpx.Client(
            base_url=base_url or f"https://{host}",
            timeout=30,
            follow_redirects=False,
            headers=dict(net.HEADERS),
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
            return self._exchange("GET", f"{API}/ok", timeout=8).status_code == 200
        except httpx.HTTPError:
            return False

    def login(self) -> None:
        if self._api_key:
            return
        if not (self.email and self._password):
            raise ControllerError(
                f"No sign-in for {self.host}: give an API key, or an admin email and password."
            )
        resp = self._exchange("POST", f"{API}/user/login", json={"email": self.email, "password": self._password})
        if resp.status_code not in (200, 303) or "user" not in self._http.cookies:
            raise ControllerError(
                f"Sign-in to {self.host} failed (HTTP {resp.status_code}). "
                "Check the admin email and password stored for this deployment.",
                resp.status_code,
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
            raise ControllerError(
                f"{method} {display(path, 80)} returned HTTP {resp.status_code}.{said(resp.text)}",
                resp.status_code,
            )
        if not resp.content:
            return None
        try:
            return resp.json()
        except ValueError:
            return resp.text

    def _send(self, method: str, path: str, body: Any, params: dict | None) -> httpx.Response:
        return self._exchange(method, f"{API}{path}", json=body, params=params)

    def _exchange(self, method: str, url: str, **kwargs) -> httpx.Response:
        """One request, with the answer bounded in size and time. Whatever
        session cookie the Controller sets, on any answer, is kept out of
        everything these tools return."""
        def ask() -> httpx.Response:
            with self._http.stream(method, url, **kwargs) as resp:
                return net.bounded(resp)

        # One limit on the whole exchange, from the request to the last byte.
        # An exchange that is abandoned takes this connection with it.
        answer = net.within(net.RESPONSE_SECONDS, ask, self._http.close)
        for cookie in self._http.cookies.jar:
            redact.remember(cookie.value)
        return answer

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
