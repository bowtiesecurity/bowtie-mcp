"""Strict parsing of values that arrive from outside: tool arguments, command
line arguments, environment variables, Controller answers and download
metadata. Anything used in a URL path, a query, a file name or a command
passes through here first."""

from __future__ import annotations

import ipaddress
import re
import unicodedata
import uuid
from urllib.parse import urlsplit

HOSTNAME_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_LOOPBACK = {"localhost", "127.0.0.1", "::1"}
# Installer file names as the download service publishes them.
_PACKAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,120}\.(pkg|msi|deb|rpm)$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class Invalid(ValueError):
    pass


def hostname(value: object) -> str:
    text = str(value or "").strip().lower().rstrip(".")
    if not HOSTNAME_RE.match(text):
        raise Invalid(f"'{_short(value)}' is not a valid DNS hostname.")
    return text


def origin(value: object) -> str:
    """A Controller address as scheme://host[:port] and nothing else. HTTPS is
    required, except for a Controller on this computer."""
    text = str(value or "").strip()
    if "://" not in text:
        text = f"https://{text}"
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        raise Invalid(f"'{_short(value)}' is not a valid Controller address.") from None
    host = (parts.hostname or "").lower()
    if parts.username or parts.password or parts.query or parts.fragment or parts.path not in ("", "/"):
        raise Invalid(
            "A Controller address is just https://hostname, with no path, query, "
            "fragment or sign-in details."
        )
    if host not in _LOOPBACK:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            host = hostname(host)
    if parts.scheme != "https" and not (parts.scheme == "http" and host in _LOOPBACK):
        raise Invalid("A Controller address must use https://.")
    if port is not None and not 0 < port < 65536:
        raise Invalid("That port is not valid.")
    shown = f"[{host}]" if ":" in host else host
    return f"{parts.scheme}://{shown}" + (f":{port}" if port else "")


def object_id(value: object, what: str = "id") -> str:
    """Controller object ids are UUIDs. Refusing anything else keeps a
    crafted id from changing which API route a request reaches."""
    try:
        return str(uuid.UUID(str(value)))
    except (ValueError, TypeError, AttributeError):
        raise Invalid(f"'{_short(value)}' is not a valid {what}; ids are UUIDs.") from None


def package_name(value: object, extension: str) -> str:
    text = str(value or "")
    if not _PACKAGE_RE.match(text) or not text.endswith(f".{extension}"):
        raise Invalid("The download service named an installer in a form that is not accepted.")
    return text


def sha256(value: object) -> str:
    text = str(value or "").strip().lower()
    if not _SHA256_RE.match(text):
        raise Invalid("The download service returned a checksum that is not a SHA-256.")
    return text


def display(value: object, limit: int = 120) -> str:
    """Text written by someone else, made safe to show inside a preview: one
    line, no control or formatting characters, bounded length."""
    text = "".join(
        " " if unicodedata.category(ch)[0] in ("C", "Z") else ch for ch in str(value if value is not None else "")
    )
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _short(value: object) -> str:
    return display(value, 60)
