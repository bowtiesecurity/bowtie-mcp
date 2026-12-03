"""First-boot configuration handed to the controller through cloud-init."""

from __future__ import annotations

import os
import secrets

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
    """A cluster's sync key: 256 random bits, in characters the Controller's
    settings file takes as they are."""
    return secrets.token_urlsafe(32)


def unattended(hostname: str, admin_email: str, password_hash: str) -> str:
    """Skip the setup wizard, set the endpoint name and seed the first admin.

    Only the password hash leaves this machine; it is readable from the
    instance's own metadata, like any user data. No sync key is given: a
    Controller holding one serves the organization's whole database to
    anyone who presents it, so it never goes in start-up data.
    """
    doc = {
        "fqdn": hostname,
        "hostname": hostname,
        "preserve_hostname": False,
        "prefer_fqdn_over_hostname": True,
        "write_files": [
            {"path": "/var/lib/bowtie/skip-gui-init"},
            {"path": "/var/lib/bowtie/init-users", "content": f"{admin_email}:{password_hash}\n"},
        ],
    }
    return "#cloud-config\n" + yaml.safe_dump(doc, sort_keys=False, width=1000)


def wizard() -> str:
    """Leave the setup wizard on. Used for the bowtie.direct option and for a
    Controller joining a cluster, where the wizard is completed by wizard.py."""
    return "#cloud-config\n{}\n"
