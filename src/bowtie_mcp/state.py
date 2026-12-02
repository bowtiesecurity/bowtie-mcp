"""Local state. Everything these tools remember lives on this machine.

One JSON file per deployment under ~/.bowtie-mcp (override with
BOWTIE_MCP_HOME). Secrets go to the operating system keychain when one
is available and to a 0600 file otherwise.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
from pathlib import Path

NAME_RE = re.compile(r"^[a-z][a-z0-9-]{1,30}[a-z0-9]$")
_SERVICE = "bowtie-mcp"


class StateError(Exception):
    pass


def home() -> Path:
    root = Path(os.environ.get("BOWTIE_MCP_HOME", Path.home() / ".bowtie-mcp"))
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    return root


def check_name(name: str) -> str:
    if not NAME_RE.match(name or ""):
        raise StateError(
            "Deployment names are 3-32 characters: lowercase letters, digits and "
            "dashes, starting with a letter."
        )
    return name


def _deployments() -> Path:
    path = home() / "deployments"
    path.mkdir(mode=0o700, exist_ok=True)
    return path


def _path(name: str) -> Path:
    return _deployments() / f"{check_name(name)}.json"


def _side_file(name: str, suffix: str) -> Path:
    return _deployments() / f"{check_name(name)}.{suffix}"


def exists(name: str) -> bool:
    return _path(name).exists()


def load(name: str) -> dict:
    path = _path(name)
    if not path.exists():
        known = ", ".join(list_names()) or "none"
        raise StateError(f"No deployment named '{name}'. Known deployments: {known}.")
    return json.loads(path.read_text())


def save(name: str, data: dict) -> None:
    path = _path(name)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True))
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def delete(name: str) -> None:
    _path(name).unlink(missing_ok=True)
    for suffix in ("changes.jsonl", "proposals.json"):
        _side_file(name, suffix).unlink(missing_ok=True)
    delete_secrets(name)


def list_names() -> list[str]:
    return sorted(p.stem for p in _deployments().glob("*.json") if NAME_RE.match(p.stem))


# -- secrets ---------------------------------------------------------------


def _use_file() -> bool:
    return os.environ.get("BOWTIE_MCP_SECRETS") == "file"


def _secrets_file() -> Path:
    return home() / "secrets.json"


def _read_file_secrets() -> dict:
    path = _secrets_file()
    return json.loads(path.read_text()) if path.exists() else {}


def _write_file_secrets(data: dict) -> None:
    path = _secrets_file()
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data))
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def _keyring():
    if _use_file():
        return None
    try:
        import keyring
        from keyring.backends import fail

        if isinstance(keyring.get_keyring(), fail.Keyring):
            return None
        return keyring
    except Exception:
        return None


def secret_store() -> str:
    return "the operating system keychain" if _keyring() else str(_secrets_file())


def set_secret(name: str, key: str, value: str) -> None:
    ring = _keyring()
    if ring:
        ring.set_password(_SERVICE, f"{name}:{key}", value)
        return
    data = _read_file_secrets()
    data[f"{name}:{key}"] = value
    _write_file_secrets(data)


def get_secret(name: str, key: str) -> str | None:
    ring = _keyring()
    if ring:
        value = ring.get_password(_SERVICE, f"{name}:{key}")
        if value is not None:
            return value
    return _read_file_secrets().get(f"{name}:{key}")


def delete_secrets(name: str) -> None:
    ring = _keyring()
    if ring:
        for key in ("admin_password", "setup_key"):
            try:
                ring.delete_password(_SERVICE, f"{name}:{key}")
            except Exception:
                pass
    data = _read_file_secrets()
    kept = {k: v for k, v in data.items() if not k.startswith(f"{name}:")}
    if kept != data:
        _write_file_secrets(kept)


# -- change log --------------------------------------------------------------


def log_change(name: str, entry: dict) -> None:
    """Append one applied change. The controller keeps no record of its own
    for policy edits, so this file is the trail."""
    path = _side_file(name, "changes.jsonl")
    entry = {"at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), **entry}
    with path.open("a") as fh:
        fh.write(json.dumps(entry, sort_keys=True) + "\n")
    os.chmod(path, 0o600)


def read_changes(name: str, limit: int = 20) -> list[dict]:
    path = _side_file(name, "changes.jsonl")
    if not path.exists():
        return []
    lines = path.read_text().splitlines()[-limit:]
    return [json.loads(line) for line in lines]


def load_proposals(name: str) -> dict:
    path = _side_file(name, "proposals.json")
    return json.loads(path.read_text()) if path.exists() else {}


def save_proposals(name: str, data: dict) -> None:
    path = _side_file(name, "proposals.json")
    path.write_text(json.dumps(data, indent=2, sort_keys=True))
    os.chmod(path, 0o600)
