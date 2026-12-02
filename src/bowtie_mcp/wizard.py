"""Finish a controller's first-run setup wizard without a browser.

Only the bowtie.direct naming option needs this: that name is handed out by
the wizard and nowhere else. The one-time setup key and the temporary
certificate's fingerprints are read from the instance's serial console.

Until the controller has its name, it can only be reached on its bare
address. If it offers TLS there, the connection is pinned to the certificate
it printed on its console. If it answers plain HTTP instead, as it can for a
person using the wizard in a browser, the same is done here, and only what
the wizard needs to reserve the name is sent: a cookie derived from the setup
key, and the organization name. The admin password is sent only once the
controller serves a publicly trusted certificate on its final name.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import re
import socket
import ssl
import time
import urllib.parse

import certifi
import httpx
from websockets.sync.client import connect as ws_connect

KEY_RE = re.compile(
    r"This Controller is still being set up\. "
    r"Please use the following key to continue at (?P<where>.*?): "
    r"(?P<key>[^\s\x1b]+)\s*$",
    re.MULTILINE,
)
FINGERPRINT_RE = re.compile(r"(?<![0-9A-F:])((?:[0-9A-F]{2}:){31}[0-9A-F]{2})(?![0-9A-F:])")
ORG_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 -]{1,43}[A-Za-z0-9]$")
SUFFIX = ".bowtie.direct"


class WizardError(Exception):
    pass


def read_console(text: str) -> tuple[str | None, list[str]]:
    """The setup key and certificate fingerprints the controller printed, if both are there yet."""
    keys = KEY_RE.findall(text or "")
    key = keys[-1][1] if keys else None
    return key, sorted(set(FINGERPRINT_RE.findall(text or "")))


def cookie_for(key: str) -> str:
    """The wizard's auth cookie is derived from the key; there is no server session."""
    value = base64.b64encode(hashlib.sha256(key.encode()).digest()).decode()
    return "setup-key=" + urllib.parse.quote(value, safe="")


def _pinned_socket(ip: str, pins: list[str], timeout: float = 15, port: int = 443) -> ssl.SSLSocket:
    """TLS to the bare address, accepted only if the certificate is one the
    instance itself printed on its console. Checked before any byte is sent."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((ip, port), timeout=timeout)
    try:
        tls = context.wrap_socket(raw)
    except Exception:
        raw.close()
        raise
    digest = hashlib.sha256(tls.getpeercert(binary_form=True)).digest()
    seen = ":".join(f"{byte:02X}" for byte in digest)
    if seen not in pins:
        tls.close()
        raise WizardError(
            "The certificate presented at the controller's address is not one it printed on its "
            "own console. Refusing to send the setup key."
        )
    return tls


def _pinned_stream(ip: str, pins: list[str], port: int = 443) -> ssl.SSLSocket:
    """A pinned socket for the websocket library, which reads and writes from
    two threads and expects a blocking socket (it makes the ones it opens
    itself blocking). Left in timeout mode, about 3 in 100 handshakes never
    reached the server. The handshake and each read keep their own deadlines."""
    tls = _pinned_socket(ip, pins, port=port)
    tls.settimeout(None)
    return tls


class _PinnedConnection(http.client.HTTPConnection):
    def __init__(self, ip: str, pins: list[str], port: int = 443):
        super().__init__(ip, port, timeout=15)
        self._pins = pins

    def connect(self) -> None:
        self.sock = _pinned_socket(self.host, self._pins, self.timeout, self.port)


class Setup:
    """A controller that is still in its setup wizard."""

    def __init__(self, ip: str, key: str, pins: list[str], port: int = 443, plain: bool = False,
                 plain_port: int = 80):
        self.ip, self.key, self.pins, self.port = ip, key, pins, port
        self.plain, self.plain_port = plain, plain_port
        self.cookie = cookie_for(key)

    # -- on the bare address: pinned TLS if offered, else plain HTTP --------------------

    def _connection(self) -> http.client.HTTPConnection:
        if self.plain:
            return http.client.HTTPConnection(self.ip, self.plain_port, timeout=15)
        return _PinnedConnection(self.ip, self.pins, self.port)

    def _request(self, method: str, path: str, body=None) -> tuple[int, bytes]:
        try:
            return self._send(method, path, body)
        except ssl.SSLError:
            if self.plain:
                raise
            # The controller is not speaking TLS on its bare address.
            self.plain = True
            return self._send(method, path, body)

    def _send(self, method: str, path: str, body=None) -> tuple[int, bytes]:
        conn = self._connection()
        try:
            headers = {"Host": self.ip, "Cookie": self.cookie}
            data = None
            if body is not None:
                data = json.dumps(body)
                headers["Content-Type"] = "application/json"
            conn.request(method, path, body=data, headers=headers)
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()

    def state(self) -> dict:
        """Read the wizard's state. Doubles as the check that the key is right:
        the cookie is derived from it here, so the key itself is never sent."""
        status, body = self._request("GET", "/-net/setup")
        if status == 401:
            raise WizardError("The controller did not accept the setup key read from its console.")
        if status != 200:
            raise WizardError(f"Could not read the setup state (HTTP {status}).")
        return json.loads(body)

    def exchange(self, messages: list[dict], done, seconds: float = 20) -> dict:
        """Send wizard messages on the pinned connection and read state pushes
        until `done(state)` holds. Returns the last state seen."""
        if self.plain:
            return _exchange(
                lambda: ws_connect(f"ws://{self.ip}:{self.plain_port}/-net/setup/stream",
                                   additional_headers={"Cookie": self.cookie}, open_timeout=15),
                messages, done, seconds,
            )
        tls = _pinned_stream(self.ip, self.pins, self.port)
        return _exchange(
            lambda: ws_connect(f"ws://{self.ip}/-net/setup/stream", sock=tls,
                               additional_headers={"Cookie": self.cookie}, open_timeout=15),
            messages, done, seconds,
        )

    # -- on the final name, normal certificate checks --------------------------------------

    def name_is_live(self, fqdn: str) -> bool:
        """True once DNS resolves and a publicly trusted certificate is being served."""
        try:
            resp = httpx.get(f"https://{fqdn}/-net/setup/rx_hostname", timeout=8)
            return resp.status_code == 200 and resp.json().get("ok") is True
        except (httpx.HTTPError, ValueError):
            return False

    def finished(self, fqdn: str) -> bool:
        try:
            resp = httpx.get(f"https://{fqdn}/-net/setup", timeout=8, headers={"Cookie": self.cookie})
            return resp.status_code == 200 and resp.json().get("done") is True
        except (httpx.HTTPError, ValueError):
            return False

    def exchange_on_name(self, fqdn: str, messages: list[dict], done, seconds: float = 20,
                         want_reply: str | None = None) -> dict:
        context = ssl.create_default_context(cafile=certifi.where())
        return _exchange(
            lambda: ws_connect(f"wss://{fqdn}/-net/setup/stream", ssl=context,
                               additional_headers={"Cookie": self.cookie}, open_timeout=15),
            messages, done, seconds, want_reply,
        )

    def commit(self, fqdn: str) -> None:
        resp = httpx.post(
            f"https://{fqdn}/-net/setup/commit_and_continue",
            content=json.dumps("initialize"),
            headers={"Content-Type": "application/json", "Cookie": self.cookie},
            timeout=15,
        )
        answer = resp.json() if resp.content else {}
        if resp.status_code != 200 or answer.get("ok") is not True:
            raise WizardError(f"The controller was not ready to finish setup: {answer.get('error', resp.status_code)}")


def _exchange(open_socket, messages: list[dict], done, seconds: float, want_reply: str | None = None) -> dict:
    """Open the wizard's websocket, send, and collect state until satisfied.

    The server only pushes when something changed, so a snapshot is always
    asked for as well. Messages it rejects come back as named replies."""
    latest: dict = {}
    replies: set[str] = set()
    deadline = time.monotonic() + seconds
    with open_socket() as ws:
        for message in messages:
            ws.send(json.dumps(message))
        ws.send(json.dumps({"type": "get-setup-configuration"}))
        while time.monotonic() < deadline:
            try:
                frame = ws.recv(timeout=max(0.1, min(3.0, deadline - time.monotonic())))
            except TimeoutError:
                ws.send(json.dumps({"type": "get-setup-configuration"}))
                continue
            message = json.loads(frame)
            kind = message.get("type")
            if kind == "setup-configuration":
                latest = message.get("value") or {}
            elif kind in ("invalid-payload", "network-invalid", "interface-invalid", "name-invalid"):
                raise WizardError(f"The controller rejected a setup value ({kind}): {message.get('value', '')}")
            elif kind:
                replies.add(kind)
            if latest and done(latest) and (want_reply is None or want_reply in replies):
                return latest
    if want_reply and want_reply not in replies:
        raise WizardError(
            f"The controller never confirmed the change ('{want_reply}'). It only accepts the admin "
            "account over an encrypted connection."
        )
    return latest


def fqdn_of(state: dict) -> str:
    return f"{state['hostname']['value']}.{state['domain']}".lower()


def first_interface(state: dict) -> tuple[str, str]:
    """The interface and address the wizard's own page would pick."""
    options = state.get("network_options") or {}
    for nic in sorted(options):
        if options[nic]:
            return nic, options[nic][0]
    raise WizardError("The controller has not reported a network interface yet.")
