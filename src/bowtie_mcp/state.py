"""Local state. Everything these tools remember lives on this machine.

One JSON file per deployment under ~/.bowtie-mcp (override with
BOWTIE_MCP_HOME). Secrets go to the operating system keychain when one
is available and to an owner-only file otherwise.

Files are created owner-only from the first byte, written through a unique
temporary file and moved into place, and never followed through a symbolic
link. Changes to staged proposals happen under a lock.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import subprocess
import tempfile
from pathlib import Path

from . import redact

NAME_RE = re.compile(r"^[a-z][a-z0-9-]{1,30}[a-z0-9]$")
_SERVICE = "bowtie-mcp"
_POSIX = os.name == "posix"


class StateError(Exception):
    pass


class Busy(StateError):
    """Another operation holds the deployment."""


# -- the folder -------------------------------------------------------------


def _own_private_dir(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not _POSIX and getattr(os.lstat(path), "st_file_attributes", 0) & 0x400:  # FILE_ATTRIBUTE_REPARSE_POINT
        raise StateError(f"{path} is a link to somewhere else; state is not kept behind one.")
    if _POSIX:
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise StateError(f"{path} must be a real folder, not a link.")
        if info.st_uid != os.getuid():
            raise StateError(f"{path} belongs to another user; refusing to keep state there.")
        if info.st_mode & 0o077:
            os.chmod(path, 0o700)
    return path


def _check_above(path: Path) -> None:
    """No other user may be able to swap the state folder, or any folder
    above it, for one of their own. A folder like /tmp, where only the owner
    of an entry can move it, is fine."""
    me = os.getuid()
    for parent in path.parents:
        try:
            info = os.stat(parent)
        except FileNotFoundError:
            continue  # not made yet; it is looked at again once it has been
        if info.st_uid not in (0, me):
            raise StateError(f"{parent} belongs to another user, so state is not kept beneath it.")
        if info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX:
            raise StateError(
                f"{parent} can be changed by its group or by everyone, so state is not kept beneath "
                "it. Make it writable only by you (chmod go-w), or point BOWTIE_MCP_HOME at a place "
                "only you can write."
            )


# Sets the folder's access list to exactly the user, the system and the
# administrators, inheriting nothing, and prints the result for checking.
_WINDOWS_OWNER_ONLY = (
    "$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value; "
    "$acl = New-Object System.Security.AccessControl.DirectorySecurity; "
    "$acl.SetAccessRuleProtection($true, $false); "
    "foreach ($sid in @($me, 'S-1-5-18', 'S-1-5-32-544')) { "
    "$rule = New-Object System.Security.AccessControl.FileSystemAccessRule("
    "(New-Object System.Security.Principal.SecurityIdentifier($sid)), 'FullControl', "
    "'ContainerInherit,ObjectInherit', 'None', 'Allow'); $acl.AddAccessRule($rule) }; "
    "Set-Acl -LiteralPath $env:BOWTIE_MCP_DIR -AclObject $acl; "
    "Write-Output $me; Write-Output (Get-Acl -LiteralPath $env:BOWTIE_MCP_DIR).Sddl"
)
_windows_checked: set[str] = set()


def _windows_private(path: Path) -> None:
    """On Windows a folder's mode bits mean little: what counts is its access
    list, and whether the folder is a link to somewhere else. Done once for
    the state folder; everything inside inherits from it."""
    key = str(path)
    if key in _windows_checked:
        return
    if getattr(os.lstat(path), "st_file_attributes", 0) & 0x400:  # FILE_ATTRIBUTE_REPARSE_POINT
        raise StateError(f"{path} is a link to somewhere else; state is not kept behind one.")
    shell = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    try:
        done = subprocess.run(
            [shell, "-NoProfile", "-NonInteractive", "-Command", _WINDOWS_OWNER_ONLY],
            capture_output=True, text=True, timeout=60, env={**os.environ, "BOWTIE_MCP_DIR": key},
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise StateError(f"{path} could not be made private ({type(exc).__name__}).") from None
    lines = [line.strip() for line in done.stdout.splitlines() if line.strip()]
    if done.returncode != 0 or len(lines) != 2 or not windows_owner_only(lines[1], lines[0]):
        raise StateError(f"{path} could not be made private to you, so nothing is kept there.")
    _windows_checked.add(key)


def windows_owner_only(sddl: str, me: str) -> bool:
    """True if an access list, in Windows' own notation, is protected from
    inheritance and names nobody but this user, the system and administrators."""
    dacl = sddl.split("D:", 1)[-1].split("S:", 1)[0]
    entries = re.findall(r"\(([^()]*)\)", dacl)
    flags = dacl.split("(", 1)[0]
    who = {entry.split(";")[-1] for entry in entries}
    return "P" in flags and bool(entries) and who <= {me, "SY", "BA", "S-1-5-18", "S-1-5-32-544"}


def _inside_profile(path: Path) -> None:
    """On Windows, who may replace a folder is a matter of each access list
    above it, which these tools do not judge. The user's own folder is one
    that Windows itself keeps from other users, so state lives inside it."""
    profile = Path(os.path.realpath(Path.home()))
    if profile not in path.parents:
        raise StateError(
            f"On Windows, state is kept only inside your own user folder ({profile}). Point "
            "BOWTIE_MCP_HOME at a folder there, or leave it unset."
        )


def home() -> Path:
    configured = Path(os.environ.get("BOWTIE_MCP_HOME", Path.home() / ".bowtie-mcp"))
    # Everything is opened through the path returned here, so that is the
    # path that is checked. The folders above the state folder are taken by
    # their real names first: a link in the spelling that was given cannot
    # then lead anywhere that was not looked at.
    path = Path(os.path.realpath(configured.parent)) / configured.name
    if _POSIX:
        _check_above(path)  # before anything is made or opened there
        folder = _own_private_dir(path)
        _check_above(folder)  # and again, with whatever was just made
    else:
        _inside_profile(path)
        folder = _own_private_dir(path)
        _windows_private(folder)
    return folder


def private_dir(*parts: str) -> Path:
    """A folder under the state folder, checked the same way."""
    path = home()
    for part in parts:
        path = _own_private_dir(path / part)
    return path


def check_name(name: str) -> str:
    if not NAME_RE.match(name or ""):
        raise StateError(
            "Deployment names are 3-32 characters: lowercase letters, digits and "
            "dashes, starting with a letter."
        )
    return name


def _deployments() -> Path:
    return private_dir("deployments")


def _path(name: str) -> Path:
    return _deployments() / f"{check_name(name)}.json"


def _side_file(name: str, suffix: str) -> Path:
    return _deployments() / f"{check_name(name)}.{suffix}"


# -- reading and writing ------------------------------------------------------


def _read(path: Path) -> str | None:
    """The file's text, or None if it does not exist. Links are not followed."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise StateError(f"Could not open {path.name}: {exc.strerror}.") from None
    with os.fdopen(fd, "r", encoding="utf-8") as fh:
        info = os.fstat(fh.fileno())
        if not stat.S_ISREG(info.st_mode) or (_POSIX and info.st_uid != os.getuid()):
            raise StateError(f"{path.name} is not a file this user owns.")
        return fh.read()


def _write(path: Path, text: str) -> None:
    """Owner-only from creation, complete or absent, never through a link."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


@contextlib.contextmanager
def _locked():
    """One writer at a time across processes."""
    lock = _deployments() / ".lock"
    fd = os.open(lock, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        if _POSIX:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX)
        else:
            import msvcrt

            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
        yield
    finally:
        if not _POSIX:
            import msvcrt

            with contextlib.suppress(OSError):
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        os.close(fd)


@contextlib.contextmanager
def deployment_lock(name: str):
    """One operation at a time on a deployment, across threads and processes.
    Planning, applying, following and removing a deployment each read its
    record, act in the cloud and write the record back; two of them at once
    could act on the same stale record. An operation that finds another one
    under way does not wait for it: it says so."""
    path = _side_file(name, "lock")
    busy = Busy(
        f"Another operation on deployment '{name}' is still running. Nothing was done; "
        "try again when it has finished."
    )
    for _attempt in range(5):
        fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            if _POSIX:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            else:
                import msvcrt

                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError:
            os.close(fd)
            raise busy from None
        # The lock is on a file, and the last holder may have removed that
        # file's name between our opening it and locking it. Only a lock on
        # the file the name still leads to is the deployment's lock.
        try:
            ours, named = os.fstat(fd), os.stat(path, follow_symlinks=False)
            current = (ours.st_dev, ours.st_ino) == (named.st_dev, named.st_ino)
        except OSError:
            current = False
        if current:
            break
        os.close(fd)
    else:
        raise busy
    try:
        yield
    finally:
        # A deployment that no longer exists needs no lock file. Its name is
        # removed while the lock is still held, so nobody can take the old
        # file for the lock afterwards (see above).
        if not _path(name).exists():
            with contextlib.suppress(OSError):
                path.unlink()
        if not _POSIX:
            import msvcrt

            with contextlib.suppress(OSError):
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        os.close(fd)


def exists(name: str) -> bool:
    return _path(name).exists()


def load(name: str) -> dict:
    text = _read(_path(name))
    if text is None:
        known = ", ".join(list_names()) or "none"
        raise StateError(f"No deployment named '{name}'. Known deployments: {known}.")
    return json.loads(text)


def save(name: str, data: dict) -> None:
    _write(_path(name), json.dumps(data, indent=2, sort_keys=True))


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
    text = _read(_secrets_file())
    return json.loads(text) if text else {}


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
    with _locked():
        data = _read_file_secrets()
        data[f"{name}:{key}"] = value
        _write(_secrets_file(), json.dumps(data))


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
        for key in ("admin_password", "admin_password_hash", "setup_key", "sync_key"):
            try:
                ring.delete_password(_SERVICE, f"{name}:{key}")
            except Exception:
                pass
    with _locked():
        data = _read_file_secrets()
        kept = {k: v for k, v in data.items() if not k.startswith(f"{name}:")}
        if kept != data:
            _write(_secrets_file(), json.dumps(kept))


# -- change log --------------------------------------------------------------


def log_change(name: str, entry: dict) -> None:
    """Append one applied change. The controller keeps no record of its own
    for policy edits, so this file is the trail."""
    path = _side_file(name, "changes.jsonl")
    # The record is for reading back later: nothing secret is written to it.
    entry = redact.scrub({"at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), **entry})
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    with _locked():
        fd = os.open(path, flags, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")


def read_changes(name: str, limit: int = 20) -> list[dict]:
    text = _read(_side_file(name, "changes.jsonl"))
    if not text:
        return []
    return [json.loads(line) for line in text.splitlines()[-max(1, limit):]]


# -- staged proposals ---------------------------------------------------------


# A proposal is sealed with a key that exists only in this server process.
# What comes back from disk is carried out only if the seal still fits: it
# was prepared here, in this session, and has not been edited since.
_SEAL_KEY = secrets.token_bytes(32)
# Preparing a change needs no approval, so what can be kept is bounded.
MAX_PROPOSAL_BYTES = 1024 * 1024
MAX_PROPOSALS = 20
MAX_PROPOSALS_BYTES = 8 * 1024 * 1024


def _seal(record: dict) -> str:
    body = json.dumps(
        {k: v for k, v in record.items() if k != "seal"}, sort_keys=True, separators=(",", ":"), default=str
    )
    return hmac.new(_SEAL_KEY, body.encode(), hashlib.sha256).hexdigest()


def _unsealed(record: dict | None) -> dict | None:
    if record is None:
        return None
    record = dict(record)
    seal = str(record.pop("seal", ""))
    if not hmac.compare_digest(seal, _seal(record)):
        raise StateError(
            "That proposal was not prepared in this session, or was changed on disk. Nothing was "
            "changed; make the request again."
        )
    return record


def _proposals(name: str) -> dict:
    text = _read(_side_file(name, "proposals.json"))
    return json.loads(text) if text else {}


def add_proposal(name: str, change_id: str, record: dict, keep_seconds: float, now: float) -> None:
    """Store a proposal and drop the ones that have lapsed."""
    record = {**record, "seal": _seal(record)}
    size = len(json.dumps(record, default=str))
    if size > MAX_PROPOSAL_BYTES:
        raise StateError("That change is too large to keep for approval. Make it in smaller parts.")
    with _locked():
        kept = {k: v for k, v in _proposals(name).items() if now - v.get("created", 0) < keep_seconds}
        if len(kept) >= MAX_PROPOSALS or sum(len(json.dumps(v, default=str)) for v in kept.values()) + size > MAX_PROPOSALS_BYTES:
            raise StateError(
                "Too many changes are already waiting for approval here. Apply them or let them "
                "lapse (30 minutes) before preparing more."
            )
        kept[change_id] = record
        _write(_side_file(name, "proposals.json"), json.dumps(kept, indent=2, sort_keys=True, default=str))


def peek_proposal(name: str, change_id: str) -> dict | None:
    return _unsealed(_proposals(name).get(change_id))


def take_proposal(name: str, change_id: str) -> dict | None:
    """Remove a proposal and hand it back. A proposal can be taken once, so
    it can be carried out once."""
    with _locked():
        proposals = _proposals(name)
        record = proposals.pop(change_id, None)
        if record is not None:
            _write(_side_file(name, "proposals.json"), json.dumps(proposals, indent=2, sort_keys=True, default=str))
    return _unsealed(record)


# -- diagnostics for the user ---------------------------------------------------


def diagnostics_path() -> Path:
    return home() / "diagnostics.log"


def diagnostic(kind: str, text: str) -> None:
    """Keep raw output (installer messages, console text) where only the user
    can read it. It is never returned by a tool."""
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    stamp = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    fd = os.open(diagnostics_path(), flags, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8", errors="replace") as fh:
        fh.write(f"--- {stamp} {kind}\n{redact.text((text or '')[-20000:])}\n")
