"""How these tools talk to a Controller: bounded answers, and for a
Controller they have just made, a connection that can only reach the
machine they made.
"""

from __future__ import annotations

import ipaddress
import socket
import threading
import time

import httpx

# The largest answer accepted from a Controller, and the longest one may take
# to arrive. A Controller is someone else's machine as far as memory goes.
MAX_RESPONSE_BYTES = 32 * 1024 * 1024
RESPONSE_SECONDS = 120

# Sent with every request. Nothing compressed is accepted, so the limit
# above is on what is actually held in memory.
HEADERS = {"User-Agent": "bowtie-mcp", "Accept-Encoding": "identity"}


class ResponseRefused(httpx.TransportError):
    """An answer that was too large, too slow or compressed."""


def _check(response: httpx.Response) -> None:
    if response.headers.get("content-encoding", "identity").strip().lower() not in ("", "identity"):
        raise ResponseRefused("The Controller answered in a compressed form these tools do not accept.")


def _rebuilt(response: httpx.Response, body: bytes) -> httpx.Response:
    return httpx.Response(
        response.status_code, headers=response.headers, content=body, request=response.request
    )


def bounded(response: httpx.Response, limit: int = MAX_RESPONSE_BYTES, seconds: float = RESPONSE_SECONDS) -> httpx.Response:
    """Read a streamed answer, refusing one that is too large or too slow."""
    _check(response)
    deadline = time.monotonic() + seconds
    parts, size = [], 0
    for chunk in response.iter_bytes():
        size += len(chunk)
        if size > limit:
            raise ResponseRefused("The Controller's answer was larger than these tools accept.")
        if time.monotonic() > deadline:
            raise ResponseRefused("The Controller's answer took too long to arrive.")
        parts.append(chunk)
    return _rebuilt(response, b"".join(parts))


async def abounded(response: httpx.Response, limit: int = MAX_RESPONSE_BYTES, seconds: float = RESPONSE_SECONDS) -> httpx.Response:
    _check(response)
    deadline = time.monotonic() + seconds
    parts, size = [], 0
    async for chunk in response.aiter_bytes():
        size += len(chunk)
        if size > limit:
            raise ResponseRefused("The Controller's answer was larger than these tools accept.")
        if time.monotonic() > deadline:
            raise ResponseRefused("The Controller's answer took too long to arrive.")
        parts.append(chunk)
    return _rebuilt(response, b"".join(parts))


def within(seconds: float, work, give_up=None):
    """Run `work()` and stop waiting for it after `seconds`.

    The timeouts a connection offers are for silence: each read may take
    that long, and an answer that trickles in can take as long as it likes.
    This is a limit on the whole exchange. When it passes, `give_up()` is
    called to close what `work` was using, and the caller is told."""
    if seconds <= 0:
        raise ResponseRefused("The time allowed had already passed, so nothing was asked.")
    done: dict = {}

    def run() -> None:
        try:
            done["value"] = work()
        except BaseException as exc:  # handed to the caller below
            done["error"] = exc

    worker = threading.Thread(target=run, daemon=True, name="bowtie-mcp-request")
    worker.start()
    worker.join(seconds)
    if worker.is_alive():
        if give_up is not None:
            try:
                give_up()
            except Exception:
                pass
        raise ResponseRefused("The answer took too long to arrive and was abandoned.")
    if "error" in done:
        raise done["error"]
    return done["value"]


def _address(ip: str) -> str:
    return str(ipaddress.ip_address(ip))


class PinnedTransport(httpx.HTTPTransport):
    """Reaches `host` at one address and nowhere else.

    While a Controller is being set up these tools know the address they
    reserved for it. Looking the name up again for each connection would let
    DNS decide, at that moment, who receives the admin sign-in. So the
    connection goes to the reserved address, and the certificate presented
    there must still be valid for the name. No proxy is used."""

    def __init__(self, host: str, ip: str, port: int = 443, **kwargs):
        super().__init__(trust_env=False, **kwargs)
        self._host, self._ip, self._port = host.lower(), _address(ip), port

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.scheme != "https" or request.url.host.lower() != self._host or request.url.port not in (None, 443):
            raise httpx.ConnectError("This connection only reaches the Controller being set up.", request=request)
        # The name is kept for the certificate check and the Host header; only
        # the place the connection goes to is fixed. The caller's own request
        # is left as it was, so cookies stay filed under the name.
        pinned = httpx.Request(
            request.method,
            request.url.copy_with(host=self._ip, port=self._port),
            headers=request.headers,
            stream=request.stream,
            extensions={**request.extensions, "sni_hostname": self._host},
        )
        return super().handle_request(pinned)


def connect_to(ip: str, port: int = 443, timeout: float = 15) -> socket.socket:
    """A plain TCP connection to the reserved address, for a caller that will
    run TLS over it with the Controller's name."""
    return socket.create_connection((_address(ip), port), timeout=timeout)
