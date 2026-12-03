"""Keeps secrets out of anything a tool returns or records.

Three independent checks, because none is complete alone. Fields whose names
look like credentials are blanked. Every credential this process has handled
is remembered, and text that contains one is cleaned whatever the field is
called: as is, in a common encoding, or inside something that was encoded as
a whole, such as an HTTP Basic header. And text that has the shape of a
credential is cleaned even when it is one this process never saw."""

from __future__ import annotations

import base64
import binascii
import re
import threading
from typing import Any
from urllib.parse import quote

HIDDEN = "<hidden>"
_MARKERS = (
    "secret", "password", "passwd", "psk", "private", "token", "hash", "credential",
    "cookie", "session", "authorization", "license_text", "key",
)
_raw: set[str] = set()     # the credentials themselves
_forms: set[str] = set()   # each one as is and in the usual encodings
_lock = threading.Lock()

# Shorter than this, a credential is only removed where it stands as a word
# of its own: taking "admin" out of every longer word would wreck the output.
_WHOLE_WORD_BELOW = 6

_B64_RUN = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_HEX_RUN = re.compile(r"(?:[0-9a-fA-F]{2}){6,}")

# Things that have the shape of a credential, whoever they belong to.
_SHAPES: tuple[tuple[re.Pattern, str], ...] = (
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), HIDDEN),
    (re.compile(r"(?i)\b((?:proxy-)?authorization|x-api-key|(?:set-)?cookie)\b(\s*[:=]\s*)[^\r\n]+"), rf"\1\2{HIDDEN}"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), rf"\1 {HIDDEN}"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}"), HIDDEN),
    (re.compile(r"\bbts1_[A-Za-z0-9_-]{6,}"), HIDDEN),
    (
        re.compile(
            r"(?i)\b(pass(?:word|wd)?|secret|client_secret|token|api[_-]?key|psk|private[_-]?key)\b"
            r"([\"']?\s*[=:]\s*[\"']?)[^\s\"',;&]{4,}"
        ),
        rf"\1\2{HIDDEN}",
    ),
)


def remember(value: object) -> None:
    """Register a credential so it can never appear in output."""
    if not isinstance(value, str) or not value:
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
        _raw.add(value)
        _forms.update(form for form in forms if len(form) >= _WHOLE_WORD_BELOW)


def _holds_secret(blob: bytes, secrets: list[bytes], depth: int = 2) -> bool:
    """True if these decoded bytes contain a known credential, directly or
    encoded once more inside."""
    if any(secret in blob for secret in secrets):
        return True
    if depth <= 0:
        return False
    try:
        inner = blob.decode("ascii")
    except UnicodeDecodeError:
        return False
    return any(_holds_secret(decoded, secrets, depth - 1) for run in _B64_RUN.findall(inner) for decoded in _decoded(run))


def _decoded(run: str):
    padded = run + "=" * (-len(run) % 4)
    for decode in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            yield decode(padded)
        except (binascii.Error, ValueError):
            continue


def text(value: str) -> str:
    with _lock:
        forms = sorted(_forms, key=len, reverse=True)
        raw = sorted(_raw, key=len, reverse=True)
    for form in forms:
        if form in value:
            value = value.replace(form, HIDDEN)
    for secret in raw:
        if len(secret) < _WHOLE_WORD_BELOW and secret in value:
            value = re.sub(rf"(?<![A-Za-z0-9]){re.escape(secret)}(?![A-Za-z0-9])", HIDDEN, value)
    # A credential inside something that was encoded as a whole.
    secrets = [secret.encode() for secret in raw if len(secret) >= 4]
    if secrets:
        for run in set(_B64_RUN.findall(value)):
            if any(_holds_secret(decoded, secrets) for decoded in _decoded(run)):
                value = value.replace(run, HIDDEN)
        for run in set(_HEX_RUN.findall(value)):
            try:
                found = _holds_secret(bytes.fromhex(run), secrets)
            except ValueError:
                found = False
            if found:
                value = value.replace(run, HIDDEN)
    for pattern, replacement in _SHAPES:
        value = pattern.sub(replacement, value)
    return value


def _secret_name(key: object) -> bool:
    name = str(key).lower()
    if "public" in name or name.endswith(("_id", "_ids", "keychain")):
        return False
    return any(marker in name for marker in _MARKERS)


def hidden_fields(value: Any, path: str = "") -> list[str]:
    """Where `scrub` would blank a field by its name. A preview that hides a
    value still has to say that a value is there."""
    found: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            here = f"{path}.{key}" if path else str(key)
            if _secret_name(key) and item not in (None, "", [], {}, False, True):
                found.append(here)
            else:
                found += hidden_fields(item, here)
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            found += hidden_fields(item, f"{path}[{index}]")
    return found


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
