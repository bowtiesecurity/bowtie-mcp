"""First-boot configuration handed to the controller through cloud-init."""

from __future__ import annotations

import os
import secrets
import uuid

import yaml
from argon2.low_level import Type, hash_secret


def new_password() -> str:
    return secrets.token_urlsafe(24)


def hash_password(password: str) -> str:
    """argon2i with the parameters from the controller docs. The controller
    only accepts hashes that start with $argon2i$ or $bcrypt$."""
    return hash_secret(
        password.encode(),
        os.urandom(16),
        time_cost=3,
        memory_cost=4096,
        parallelism=1,
        hash_len=32,
        type=Type.I,
    ).decode()


def new_sync_key() -> str:
    """The key a cluster's Controllers prove themselves to each other with."""
    return str(uuid.uuid4())


def _cluster_settings(sync_key: str, site_id: str | None = None) -> dict:
    """Settings read by the Controller service at start, kept readable by root only."""
    lines = [f"BOWTIE_SYNC_PSK={sync_key}"]
    if site_id:
        lines.insert(0, f"SITE_ID={site_id}")
    return {"path": "/etc/bowtie-server.d/bowtie-mcp.conf", "permissions": "0600", "content": "\n".join(lines) + "\n"}


def _doc(hostname: str, files: list[dict]) -> str:
    doc = {
        "fqdn": hostname,
        "hostname": hostname,
        "preserve_hostname": False,
        "prefer_fqdn_over_hostname": True,
        "write_files": files,
    }
    return "#cloud-config\n" + yaml.safe_dump(doc, sort_keys=False, width=1000)


def unattended(hostname: str, admin_email: str, password_hash: str, sync_key: str) -> str:
    """Skip the setup wizard, set the endpoint name, seed the first admin, and
    give the Controller a sync key so that more Controllers can join it later.

    What leaves this machine is the password hash and the sync key. Both are
    readable from the instance's own metadata, like any user data.
    """
    return _doc(hostname, [
        {"path": "/var/lib/bowtie/skip-gui-init"},
        {"path": "/var/lib/bowtie/init-users", "content": f"{admin_email}:{password_hash}\n"},
        _cluster_settings(sync_key),
    ])


def joining(hostname: str, entrypoint: str, site_id: str, sync_key: str) -> str:
    """Start a Controller that joins an existing cluster through `entrypoint`
    (https://host of one of its Controllers), in site `site_id`. It gets its
    users and everything else from the cluster, so no admin is seeded."""
    return _doc(hostname, [
        {"path": "/var/lib/bowtie/skip-gui-init"},
        {"path": "/var/lib/bowtie/should-join.conf", "content": f'entrypoint = "{entrypoint}"\n'},
        _cluster_settings(sync_key, site_id),
    ])


def wizard() -> str:
    """Leave the setup wizard on. Used for the bowtie.direct option, where the
    wizard is completed by wizard.py."""
    return "#cloud-config\n{}\n"
