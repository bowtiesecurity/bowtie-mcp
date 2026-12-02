"""Which controller a tool call talks to, and how it signs in.

Looked up in this order:

1. A deployment named in the call.
2. BOWTIE_MCP_DEPLOYMENT: a stored deployment chosen in the server's configuration.
3. BOWTIE_HOST with BOWTIE_API_KEY_ID + BOWTIE_API_KEY_SECRET, or with
   BOWTIE_USERNAME + BOWTIE_PASSWORD.
4. The only stored deployment, when there is exactly one.

A stored deployment is one this package deployed, or one attached with
`bowtie-mcp connect`. Its sign-in lives in the operating system keychain, so
no password has to sit in an agent's configuration file.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field

from . import redact, state, validate


class NoController(Exception):
    """No controller could be chosen, or its sign-in is missing."""


@dataclass(frozen=True)
class Connection:
    label: str  # the name proposals and the change record are kept under
    base_url: str  # https://controller.example.com
    email: str | None = None
    password: str | None = field(default=None, repr=False)
    api_key: tuple[str, str] | None = field(default=None, repr=False)

    @property
    def host(self) -> str:
        return self.base_url.split("://", 1)[-1].strip("/")

    @property
    def signed_in_as(self) -> str:
        if self.email:
            return self.email
        return f"API key {self.api_key[0]}" if self.api_key else "unknown"

    @property
    def identity(self) -> str:
        """Which Controller, as whom. Staged changes are bound to this, so one
        cannot be carried out against another Controller or as another user."""
        return f"{self.base_url}|{self.signed_in_as}"

    @property
    def session_key(self) -> str:
        """Changes whenever the target, the user or the credential changes,
        without containing the credential."""
        secret = self.password or (self.api_key[1] if self.api_key else "")
        return hashlib.sha256(f"{self.identity}|{secret}".encode()).hexdigest()


def _stored(name: str) -> Connection:
    dep = state.load(name)
    if dep.get("phase") != "ready":
        raise NoController(
            f"Deployment '{name}' is not ready yet (phase: {dep.get('phase')}). "
            "Follow it with deployment_status."
        )
    password = state.get_secret(name, "admin_password")
    if not password:
        raise NoController(
            f"No sign-in is stored for '{name}'. In a terminal, run: bowtie-mcp connect {name} "
            f"--url https://{dep['hostname']} --email <admin email>"
        )
    try:
        base = validate.origin(f"https://{validate.hostname(dep.get('hostname'))}")
    except validate.Invalid as exc:
        raise NoController(f"The record for '{name}' has an address that is not accepted. {exc}") from None
    redact.remember(password)
    return Connection(name, base, dep.get("admin_email"), password)


def _from_env() -> Connection | None:
    raw = os.environ.get("BOWTIE_HOST", "").strip()
    if not raw:
        return None
    try:
        base = validate.origin(raw)
    except validate.Invalid as exc:
        raise NoController(f"BOWTIE_HOST is not accepted. {exc}") from None
    # Derived from the whole address, and in a form no stored deployment can
    # take (names starting with "env-" are refused when one is created).
    label = "env-" + hashlib.sha256(base.encode()).hexdigest()[:16]
    key_id = os.environ.get("BOWTIE_API_KEY_ID")
    key_secret = os.environ.get("BOWTIE_API_KEY_SECRET")
    if key_id and key_secret:
        redact.remember(key_secret)
        return Connection(label, base, api_key=(key_id, key_secret))
    password = os.environ.get("BOWTIE_PASSWORD")
    redact.remember(password)
    return Connection(label, base, os.environ.get("BOWTIE_USERNAME"), password)


def resolve(name: str = "") -> Connection:
    if name:
        return _stored(name)
    chosen = os.environ.get("BOWTIE_MCP_DEPLOYMENT", "").strip()
    if chosen:
        return _stored(chosen)
    from_env = _from_env()
    if from_env:
        return from_env
    names = state.list_names()
    if len(names) == 1:
        return _stored(names[0])
    if not names:
        raise NoController(
            "No controller is set up for these tools yet. Deploy one with plan_deployment, or "
            "attach an existing one by running `bowtie-mcp connect <name> --url https://... "
            "--email <admin email>` in a terminal."
        )
    raise NoController(
        f"More than one deployment is known ({', '.join(names)}). Pass `deployment` where a tool "
        "takes it, or set BOWTIE_MCP_DEPLOYMENT in this server's configuration."
    )
