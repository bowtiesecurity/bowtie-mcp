"""Keeps secrets out of anything a tool returns or records.

Two independent checks. Fields whose names look like credentials are
blanked. Separately, every credential this process has handled is remembered,
and any text that contains one, as is or in a common encoding, has it
removed, whatever the field is called and wherever the text came from."""

from __future__ import annotations

import base64
import binascii
import threading
from typing import Any
from urllib.parse import quote

HIDDEN = "<hidden>"
_MARKERS = (
    "secret", "password", "passwd", "psk", "private", "token", "hash", "credential",
    "cookie", "session", "authorization", "license_text", "key",
)
_known: set[str] = set()
_lock = threading.Lock()


def remember(value: object) -> None:
    """Register a credential so it can never appear in output."""
    if not isinstance(value, str) or len(value) < 6:
        return
    raw = value.encode()
    forms = {
        value,
        quote(value, safe=""),
        base64.b64encode(raw).decode(),
        base64.urlsafe_b64encode(raw).decode(),
        base64.b64encode(raw).decode().rstrip("="),
        binascii.hexlify(raw).decode(),
    }
    with _lock:
        _known.update(form for form in forms if len(form) >= 6)


def text(value: str) -> str:
    with _lock:
        known = sorted(_known, key=len, reverse=True)
    for secret in known:
        if secret in value:
            value = value.replace(secret, HIDDEN)
    return value


def _secret_name(key: object) -> bool:
    name = str(key).lower()
    if "public" in name or name.endswith(("_id", "_ids", "keychain")):
        return False
    return any(marker in name for marker in _MARKERS)


def scrub(value: Any) -> Any:
    """A copy of `value` that is safe to hand to a model or write to a log."""
    if isinstance(value, dict):
        return {
            (text(k) if isinstance(k, str) else k): (
                HIDDEN if _secret_name(k) and v not in (None, "", [], {}, False, True) else scrub(v)
            )
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [scrub(v) for v in value]
    if isinstance(value, str):
        return text(value)
    return value
