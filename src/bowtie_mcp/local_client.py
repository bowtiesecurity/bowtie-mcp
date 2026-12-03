"""Put the Bowtie client on this computer and connect it to a controller.

The installer comes from Bowtie's public download service, anonymously.
Before anything runs with administrator rights it must match its published
SHA-256 and carry Bowtie's own signature, checked against an identity pinned
in this file. The administrator step is one fixed program: values reach it
as data, never as program text. It installs from a copy it has made in a
place only administrators can write, after checking that copy again, and it
runs nothing but the operating system's own tools.

Another process running as the same user is inside the trust boundary here:
it could ask for administrator rights itself. The checks below are there so
that no other user, download service or network can change what is
installed.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import platform
import re
import shlex
import socket
import subprocess
import sys
import tempfile
import time
import tomllib
from importlib import resources
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from . import state, validate
from .controller import Controller

DOWNLOADS = "https://api.bowtie.works/api/v1/package"
# The only places the download service may send these tools. A redirect to
# anywhere else is refused before any request is made there.
_DOWNLOAD_HOST = re.compile(r"^(api\.bowtie\.works|bowtie-os-artifacts\.s3(\.[a-z0-9-]+)?\.amazonaws\.com)$")
MAX_PACKAGE_BYTES = 300 * 1024 * 1024
MAX_ANSWER_BYTES = 1024 * 1024
DOWNLOAD_SECONDS = 15 * 60
ANSWER_SECONDS = 60
# The longest silence tolerated on a connection, which is also how far past
# one of the limits above a stalled read can run.
READ_SECONDS = 30

# Who signs Bowtie's installers. A package signed by anyone else is refused.
MACOS_TEAM_ID = "V8DM4V2QD9"
# The common name on Bowtie's Windows code-signing certificate, compared whole,
# and the start of the common name of the authority that issued it.
WINDOWS_SIGNER = "Bowtie Works, Inc."
WINDOWS_ISSUER = "GlobalSign "
LINUX_KEY_FINGERPRINT = "0E2427FFFF26F303A7B9C9C83748D6633E2FAB3A"

_KEY_RE = re.compile(r"[A-Za-z0-9+/]{43}=")
# The Bowtie client's own status interface. It listens on this computer only.
LOCAL_STATUS = "http://127.0.0.1:17133/organizations/states"

# Operating system tools are run from the system's own folders, never found
# through PATH.
_SYSTEM_FOLDERS = ("/usr/bin", "/bin", "/usr/sbin", "/sbin")


class ClientError(Exception):
    pass


class _SetUpElsewhere(ClientError):
    pass


def this_computer() -> str:
    """The computer these tools run on, which is the one a client install changes."""
    return f"{validate.display(socket.gethostname(), 80)} ({platform.system()})"


def _system_tool(name: str) -> str | None:
    for folder in _SYSTEM_FOLDERS:
        candidate = os.path.join(folder, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def _powershell() -> str:
    root = os.environ.get("SystemRoot", r"C:\Windows")
    return os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")


# -- which package ---------------------------------------------------------------


def _linux_family() -> str:
    info = {}
    try:
        for line in Path("/etc/os-release").read_text().splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                info[key] = value.strip('"').lower()
    except OSError:
        pass
    like = f"{info.get('ID', '')} {info.get('ID_LIKE', '')}"
    if any(word in like for word in ("debian", "ubuntu")):
        return "deb"
    if any(word in like for word in ("rhel", "fedora", "centos", "suse")):
        return "rpm"
    raise ClientError("This Linux distribution has no Bowtie package (Debian/Ubuntu and RHEL/Fedora families do).")


def target() -> dict:
    """What this computer needs: operating system and package type."""
    system = platform.system()
    machine = platform.machine().lower()
    if system == "Darwin":
        return {"os": "macos", "type": "pkg"}
    if system == "Windows":
        return {"os": "windows", "type": "msi"}
    if system == "Linux":
        if machine not in ("x86_64", "amd64"):
            raise ClientError(f"Bowtie publishes Linux packages for x86_64 only; this machine is {machine}.")
        return {"os": "linux", "type": _linux_family()}
    raise ClientError(f"No Bowtie client is published for {system}.")


# -- the download service ------------------------------------------------------------


def _http() -> httpx.Client:
    # The system's proxy settings are honoured, as for any download of a
    # public file: the installer is trusted for its signature, not its route.
    # Nothing is sent but the request itself, and nothing compressed is
    # accepted, so the size limits below apply to what is actually received.
    return httpx.Client(
        timeout=httpx.Timeout(READ_SECONDS),
        follow_redirects=False,
        headers={"User-Agent": "bowtie-mcp", "Accept-Encoding": "identity"},
    )


@contextlib.contextmanager
def _response(http: httpx.Client, url: str, params: dict | None, deadline: float):
    """Open `url`. A redirect is followed only to one of Bowtie's own hosts,
    over HTTPS, and each hop is checked before it is requested."""
    for _hop in range(5):
        parts = urlsplit(url)
        try:
            port = parts.port
        except ValueError:
            port = -1
        if (
            parts.scheme != "https" or port not in (None, 443) or parts.username or parts.password
            or not _DOWNLOAD_HOST.match((parts.hostname or "").lower())
        ):
            raise ClientError(
                "The download service pointed somewhere that is not Bowtie's, so nothing was downloaded."
            )
        if time.monotonic() > deadline:
            raise ClientError("The download service took too long to answer.")
        resp = http.send(http.build_request("GET", url, params=params), stream=True)
        try:
            if resp.status_code in (301, 302, 303, 307, 308):
                location = resp.headers.get("location")
                if not location:
                    raise ClientError("The download service sent a redirect to nowhere.")
                url, params = str(resp.url.join(location)), None
                continue
            if resp.status_code != 200:
                raise ClientError(f"The download service answered HTTP {resp.status_code}.")
            if resp.headers.get("content-encoding", "identity").strip().lower() not in ("", "identity"):
                raise ClientError("The download service answered in a compressed form these tools do not accept.")
            yield resp
            return
        finally:
            resp.close()
    raise ClientError("The download service redirected too many times.")


def _chunks(resp: httpx.Response, limit: int, deadline: float, too_big: str):
    size = 0
    for chunk in resp.iter_bytes():
        size += len(chunk)
        if size > limit:
            raise ClientError(too_big)
        if time.monotonic() > deadline:
            raise ClientError("The download took too long and was stopped.")
        yield chunk


def _answer(http: httpx.Client, url: str, params: dict | None = None):
    """A small JSON answer from the download service, bounded in size and time."""
    deadline = time.monotonic() + ANSWER_SECONDS
    try:
        with _response(http, url, params, deadline) as resp:
            body = b"".join(_chunks(resp, MAX_ANSWER_BYTES, deadline, "The download service's answer was too large."))
        return json.loads(body)
    except httpx.HTTPError as exc:
        raise ClientError(f"The download service could not be reached ({type(exc).__name__}).") from None
    except ValueError:
        raise ClientError("The download service's answer was not understood.") from None


def latest_package(want: dict, headless: bool = False) -> dict:
    """Newest released client for this platform, with its published checksum.
    Every field is checked before it is used."""
    with _http() as http:
        package = _answer(http, f"{DOWNLOADS}/latest/", {"operating_system": want["os"], "package_type": want["type"]})
        if headless and want["os"] == "linux" and isinstance(package, dict):
            # Same release, the variant with no desktop tray.
            rows = _answer(http, f"{DOWNLOADS}/", {"version": str(package.get("version", ""))})
            rows = rows.get("results", rows) if isinstance(rows, dict) else rows
            core = [
                row for row in rows if isinstance(row, dict)
                and row.get("package_type") == want["type"] and str(row.get("name", "")).startswith("bowtie-core")
            ] if isinstance(rows, list) else []
            if not core:
                raise ClientError("No headless Linux package is published for the current release.")
            package = core[0]
    try:
        return {
            "id": int(package["id"]),
            "name": validate.package_name(package.get("name"), want["type"]),
            "version": validate.display(package.get("version"), 40),
            "sha256": validate.sha256(package.get("checksum")),
        }
    except (validate.Invalid, AttributeError, KeyError, TypeError, ValueError) as exc:
        raise ClientError(f"The download service's answer was not accepted, so nothing was installed. {exc}") from None


def download(package: dict, folder: Path) -> Path:
    """Fetch the installer into a private folder. A partial, oversized, slow
    or mismatching download is removed and never leaves a file behind."""
    final = folder / package["name"]
    digest = hashlib.sha256()
    deadline = time.monotonic() + DOWNLOAD_SECONDS
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".download-")
    try:
        with os.fdopen(fd, "wb") as fh, _http() as http, _response(
            http, f"{DOWNLOADS}/{int(package['id'])}/download/", None, deadline
        ) as resp:
            for chunk in _chunks(
                resp, MAX_PACKAGE_BYTES, deadline, "The download was larger than any Bowtie installer and was stopped."
            ):
                digest.update(chunk)
                fh.write(chunk)
        if digest.hexdigest() != package["sha256"]:
            raise ClientError(
                f"{package['name']} did not match its published checksum and was deleted. Nothing was installed."
            )
        os.replace(tmp, final)
    except httpx.HTTPError as exc:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise ClientError(f"The download did not finish ({type(exc).__name__}). Nothing was installed.") from None
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    return final


# -- is it really Bowtie's? --------------------------------------------------------


def _read_once(path: Path) -> bytes:
    """The whole installer, read one time. What is checked and what is hashed
    are then the same bytes, whatever happens to the file afterwards."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as fh:
        data = fh.read(MAX_PACKAGE_BYTES + 1)
    if len(data) > MAX_PACKAGE_BYTES:
        raise ClientError("The installer is larger than any Bowtie installer. Nothing was installed.")
    return data


def _release_key() -> str:
    """Bowtie's release key, shipped inside this package."""
    return resources.files("bowtie_mcp").joinpath("data/bowtie-release.gpg.asc").read_text()


def _release_keyring(folder: Path) -> Path:
    body = [
        line for line in _release_key().splitlines()
        if line and not line.startswith(("-----", "=")) and ":" not in line
    ]
    keyring = folder / "bowtie-release.gpg"
    keyring.write_bytes(base64.b64decode("".join(body)))
    return keyring


_AR_NAME = re.compile(r"[A-Za-z0-9._-]+")
_AR_SIZE = re.compile(r"[0-9]+ *")
_DEB_CONTROL = {"control.tar", "control.tar.gz", "control.tar.xz", "control.tar.zst"}
_DEB_DATA = {"data.tar", "data.tar.gz", "data.tar.xz", "data.tar.zst", "data.tar.bz2", "data.tar.lzma"}


def _deb_signed_parts(data: bytes) -> tuple[list[memoryview], bytes]:
    """What a Debian package's origin signature covers, and the signature.

    The package manager installs from the first three members of the archive
    and ignores what follows, so the archive must be exactly those three, in
    its order, followed only by signature members. Anything it could read
    differently from this code is refused: a repeated or unexpected member,
    an odd name, a size that runs past the end."""
    odd = ClientError("The Linux package is not in the form Bowtie publishes, so it was not installed.")
    view = memoryview(data)
    if bytes(view[:8]) != b"!<arch>\n":
        raise odd
    members: list[tuple[str, memoryview]] = []
    pos = 8
    while pos < len(view):
        header = bytes(view[pos:pos + 60])
        if len(header) != 60 or header[58:] != b"`\n":
            raise odd
        try:
            name = header[:16].decode("ascii").rstrip(" ")
            size_text = header[48:58].decode("ascii")
        except UnicodeDecodeError:
            raise odd from None
        if name.endswith("/"):
            name = name[:-1]
        if not _AR_NAME.fullmatch(name) or not _AR_SIZE.fullmatch(size_text):
            raise odd
        start = pos + 60
        end = start + int(size_text)
        if end > len(view):
            raise odd
        members.append((name, view[start:end]))
        pos = end
        if (end - start) % 2:
            if pos < len(view) and bytes(view[pos:pos + 1]) != b"\n":
                raise odd
            pos += 1
    names = [name for name, _ in members]
    if (
        len(set(names)) != len(names) or len(names) < 3 or names[0] != "debian-binary"
        or names[1] not in _DEB_CONTROL or names[2] not in _DEB_DATA
        or not bytes(members[0][1]).startswith(b"2.") or any(not name.startswith("_gpg") for name in names[3:])
    ):
        raise odd
    if "_gpgorigin" not in names[3:]:
        raise ClientError("The Linux package carries no Bowtie signature, so it was not installed.")
    return [part for _, part in members[:3]], bytes(dict(members)["_gpgorigin"])


def _verify_deb(data: bytes) -> None:
    gpgv = _system_tool("gpgv")
    if not gpgv:
        raise ClientError("gpgv is needed to check the package's signature and is not installed.")
    parts, signature = _deb_signed_parts(data)
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder / "signature").write_bytes(signature)
        done = subprocess.run(
            [gpgv, "--status-fd", "1", "--keyring", str(_release_keyring(folder)), str(folder / "signature"), "-"],
            input=b"".join(parts), capture_output=True, timeout=120,
        )
    status = [line.split() for line in done.stdout.decode("ascii", "replace").splitlines() if line.startswith("[GNUPG:] ")]
    valid = [fields for fields in status if fields[1:2] == ["VALIDSIG"]]
    bad = [fields for fields in status if fields[1:2] and fields[1] in ("BADSIG", "ERRSIG", "EXPKEYSIG", "REVKEYSIG")]
    if done.returncode != 0 or bad or not valid or not all(LINUX_KEY_FINGERPRINT in fields for fields in valid):
        raise ClientError("The Linux package is not signed by Bowtie's release key, so it was not installed.")


# One line of `rpm -K -v` per signature. Older rpm prints a short key id,
# newer rpm the whole fingerprint when the key is known.
_RPM_SIGNATURE = re.compile(r"signature, key (?:id|fingerprint:) ([0-9a-f]{8,40}): ([a-z]+)")


def _rpm_signed_by_bowtie(returncode: int, report: str) -> bool:
    """True only if rpm found nothing wrong, the package carries a signature,
    and every signature on it is good and made with Bowtie's release key. An
    unsigned package passes older rpm with digests alone, so a signature line
    is required."""
    signatures = _RPM_SIGNATURE.findall(report.lower())
    fingerprint = LINUX_KEY_FINGERPRINT.lower()
    return (
        returncode == 0
        and bool(signatures)
        and all(result == "ok" and fingerprint.endswith(key) for key, result in signatures)
    )


def _verify_rpm(path: Path) -> None:
    rpm = _system_tool("rpm")
    if not rpm:
        raise ClientError("rpm is needed to check the package's signature and is not installed.")
    with tempfile.TemporaryDirectory() as tmp:
        key = Path(tmp) / "bowtie-release.asc"
        key.write_text(_release_key())
        database = ["--dbpath", str(Path(tmp) / "db")]
        subprocess.run([rpm, *database, "--import", str(key)], capture_output=True, timeout=60, check=False)
        done = subprocess.run([rpm, *database, "-K", "-v", str(path)], capture_output=True, text=True, timeout=120)
    if not _rpm_signed_by_bowtie(done.returncode, done.stdout + done.stderr):
        raise ClientError("The Linux package is not signed by Bowtie's release key, so it was not installed.")


# Prints the signature's status, then the common name of the signer and of the
# authority that issued its certificate. The names are compared, not searched
# for inside the full subject, so a longer name that contains Bowtie's does
# not pass.
_WINDOWS_SIGNATURE_QUERY = (
    "$s = Get-AuthenticodeSignature -LiteralPath $env:BOWTIE_MCP_FILE; "
    "Write-Output ([string]$s.Status); "
    "if ($null -eq $s.SignerCertificate) { exit 1 }; "
    "$n = [System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName; "
    "Write-Output $s.SignerCertificate.GetNameInfo($n, $false); "
    "Write-Output $s.SignerCertificate.GetNameInfo($n, $true)"
)


def verify_publisher(path: Path, want: dict, data: bytes | None = None) -> str:
    """Refuse an installer Bowtie did not sign. If the check itself cannot be
    run, the installer is refused.

    A Debian package is checked from `data`, the same bytes whose hash the
    administrator step then demands of its own copy. The other formats are
    checked here for an early answer and again by the administrator step, on
    its copy, with the operating system's own verifier."""
    try:
        return _verify_publisher(path, want, data)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ClientError(
            f"The installer's signature could not be checked ({type(exc).__name__}), so it was not installed."
        ) from None


def _verify_publisher(path: Path, want: dict, data: bytes | None) -> str:
    kind = want["type"]
    if kind == "deb":
        _verify_deb(data if data is not None else _read_once(path))
        return "signed by Bowtie's release key"
    if kind == "rpm":
        _verify_rpm(path)
        return "signed by Bowtie's release key"
    if kind == "pkg":
        done = subprocess.run(["/usr/sbin/pkgutil", "--check-signature", str(path)],
                              capture_output=True, text=True, timeout=120)
        if done.returncode != 0 or f"({MACOS_TEAM_ID})" not in done.stdout or "Developer ID Installer" not in done.stdout:
            raise ClientError("The macOS package is not signed by Bowtie, so it was not installed.")
        return "signed with Bowtie's Apple Developer ID"
    if kind == "msi":
        done = subprocess.run(
            [_powershell(), "-NoProfile", "-NonInteractive", "-Command", _WINDOWS_SIGNATURE_QUERY],
            capture_output=True, text=True, timeout=120, env={**os.environ, "BOWTIE_MCP_FILE": str(path)},
        )
        lines = [line.strip() for line in done.stdout.splitlines() if line.strip()]
        if (
            done.returncode != 0 or len(lines) != 3 or lines[0] != "Valid"
            or lines[1].lower() != WINDOWS_SIGNER.lower() or not lines[2].lower().startswith(WINDOWS_ISSUER.lower())
        ):
            raise ClientError("The Windows installer is not signed by Bowtie, so it was not installed.")
        return "signed with Bowtie's code-signing certificate"
    raise ClientError("Unknown package type.")


# -- configuration on this computer --------------------------------------------------


def config_dir() -> Path:
    if platform.system() == "Windows":
        return Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "Bowtie" / "configuration"
    return Path("/etc/bowtie/configuration")


def existing_controllers() -> dict[str, list[str]] | None:
    """The Controllers this computer's client is already set up for, by
    configuration file. None when that cannot be read from here; the
    administrator step, which can read it, then makes the same check."""
    folder = config_dir()
    try:
        names = sorted(os.listdir(folder))
    except FileNotFoundError:
        return {}
    except OSError:
        return None
    found: dict[str, list[str]] = {}
    for name in names:
        if not name.endswith(".conf"):
            continue
        try:
            entry = tomllib.loads((folder / name).read_text()).get("entrypoint", [])
        except OSError:
            return None
        except (tomllib.TOMLDecodeError, UnicodeDecodeError):
            entry = ["(not understood)"]
        urls = []
        for value in entry if isinstance(entry, list) else [entry]:
            try:
                urls.append(validate.origin(value))
            except validate.Invalid:
                urls.append(validate.display(value, 80))
        found[validate.display(name, 80)] = urls
    return found


def config_text(hostname: str) -> str:
    return f'entrypoint = [ "https://{validate.hostname(hostname)}" ]\n'


# -- the administrator step ----------------------------------------------------------

# One fixed program per platform. Nothing is substituted into this text.
# Exit codes: 64 a value was refused, 65 the copy does not match, 66 not
# signed by Bowtie, 67 set up for another Controller, 70 the installer failed.
_UNIX_HELPER = r"""
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077
kind=$1; src=$2; want=$3; confname=$4; host=$5; team=$6; fpr=$7; key=$8
confdir=/etc/bowtie/configuration
case "$kind" in pkg|deb|rpm) ;; *) echo "unknown package type" >&2; exit 64 ;; esac
printf '%s' "$host" | grep -Eq '^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$' || { echo "host name not accepted" >&2; exit 64; }
printf '%s' "$confname" | grep -Eq '^[a-z][a-z0-9-]{1,30}[a-z0-9]\.conf$' || { echo "file name not accepted" >&2; exit 64; }
printf '%s' "$want" | grep -Eq '^[0-9a-f]{64}$' || { echo "checksum not accepted" >&2; exit 64; }
printf '%s' "$fpr" | grep -Eq '^[0-9a-f]{40}$' || { echo "key fingerprint not accepted" >&2; exit 64; }
if [ -d "$confdir" ]; then
  for f in "$confdir"/*.conf; do
    [ -f "$f" ] || continue
    for url in $(grep -Eo "https?://[^]\"' ,]+" "$f" | sed 's#/*$##' || true); do
      [ "$url" = "https://$host" ] || { echo "This computer's client is already set up for another Controller. Nothing was changed." >&2; exit 67; }
    done
  done
fi
work=$(mktemp -d /tmp/bowtie-install.XXXXXXXX)
trap 'rm -rf "${work:?}"' EXIT
cp -- "$src" "$work/package.$kind"
if command -v sha256sum >/dev/null 2>&1; then got=$(sha256sum "$work/package.$kind" | cut -d' ' -f1)
else got=$(shasum -a 256 "$work/package.$kind" | cut -d' ' -f1); fi
[ "$got" = "$want" ] || { echo "The installer changed after it was checked. Nothing was installed." >&2; exit 65; }
if [ "$kind" = pkg ]; then
  pkgutil --check-signature "$work/package.pkg" | grep -F "($team)" | grep -Fq "Developer ID Installer" \
    || { echo "The package is not signed by Bowtie. Nothing was installed." >&2; exit 66; }
fi
if [ "$kind" = rpm ]; then
  printf '%s\n' "$key" > "$work/key.asc"
  mkdir "$work/db"
  rpm --dbpath "$work/db" --import "$work/key.asc" >/dev/null 2>&1 \
    || { echo "Bowtie's release key could not be loaded. Nothing was installed." >&2; exit 66; }
  report=$(rpm --dbpath "$work/db" -K -v "$work/package.rpm" 2>&1) \
    || { echo "The package is not signed by Bowtie. Nothing was installed." >&2; exit 66; }
  sigs=$(printf '%s\n' "$report" | tr 'A-Z' 'a-z' | grep -E 'signature, key (id|fingerprint:) [0-9a-f]+: ' || true)
  [ -n "$sigs" ] || { echo "The package carries no signature. Nothing was installed." >&2; exit 66; }
  printf '%s\n' "$sigs" | while IFS= read -r line; do
    id=$(printf '%s\n' "$line" | sed -nE 's/.*signature, key (id|fingerprint:) ([0-9a-f]{8,40}): ok$/\2/p')
    [ -n "$id" ] || exit 66
    case "$fpr" in *"$id") ;; *) exit 66 ;; esac
  done || { echo "The package is not signed by Bowtie. Nothing was installed." >&2; exit 66; }
fi
had=0
if [ "$kind" = pkg ]; then
  if launchctl print system/works.bowtie.bowtie-service >/dev/null 2>&1; then had=1; fi
else
  if systemctl is-active --quiet bowtie-service.service; then had=1; fi
fi
mkdir -p "$confdir"
before=0
if [ -f "$confdir/$confname" ]; then cp -p "$confdir/$confname" "$work/conf.before"; before=1; fi
printf 'entrypoint = [ "https://%s" ]\n' "$host" > "$work/conf"
install -m 644 "$work/conf" "$confdir/$confname"
run_installer() {
  case "$kind" in
    pkg) installer -pkg "$work/package.pkg" -target / >&2 ;;
    deb) chmod 755 "$work"; chmod 644 "$work/package.deb"
         apt-get update -q >&2 || true
         DEBIAN_FRONTEND=noninteractive apt-get install -y "$work/package.deb" >&2 ;;
    rpm) chmod 755 "$work"; chmod 644 "$work/package.rpm"
         if command -v dnf >/dev/null 2>&1; then dnf install -y "$work/package.rpm" >&2
         else yum install -y "$work/package.rpm" >&2; fi ;;
  esac
}
if ! run_installer; then
  if [ "$before" = 1 ]; then install -m 644 "$work/conf.before" "$confdir/$confname"
  else rm -f "${confdir:?}/${confname:?}" "${confdir:?}/${confname:?}.bowtie-saved"; fi
  echo "The installer failed. This computer's client configuration was put back as it was." >&2
  exit 70
fi
if [ "$had" = 1 ]; then
  if [ "$kind" = pkg ]; then launchctl kickstart -k system/works.bowtie.bowtie-service
  else systemctl restart bowtie-service.service; fi
fi
"""

_WINDOWS_HELPER = r"""
$ErrorActionPreference = 'Stop'
function Plain($b) { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b)) }
$src = Plain('@SRC@'); $want = Plain('@WANT@'); $hostName = Plain('@HOST@'); $confName = Plain('@CONF@')
if ($hostName -cnotmatch '^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$') { exit 64 }
if ($confName -cnotmatch '^[a-z][a-z0-9-]{1,30}[a-z0-9]\.conf$') { exit 64 }
if ($want -cnotmatch '^[0-9a-f]{64}$') { exit 64 }
$sys = Join-Path $env:SystemRoot 'System32'
$confDir = Join-Path $env:ProgramData 'Bowtie\configuration'
$wantUrl = 'https://' + $hostName
if (Test-Path -LiteralPath $confDir) {
  foreach ($f in @(Get-ChildItem -LiteralPath $confDir -Filter '*.conf' -File -ErrorAction SilentlyContinue)) {
    $text = [string](Get-Content -LiteralPath $f.FullName -Raw)
    foreach ($m in [regex]::Matches($text, 'https?://[^\]"'' ,\s]+')) {
      if ($m.Value.TrimEnd('/') -cne $wantUrl) { exit 67 }
    }
  }
}
$work = Join-Path $env:SystemRoot ('Temp\bowtie-install-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
& (Join-Path $sys 'icacls.exe') $work /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
try {
  $msi = Join-Path $work 'bowtie.msi'
  Copy-Item -LiteralPath $src -Destination $msi
  if ((Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash.ToLower() -cne $want) { exit 65 }
  $sig = Get-AuthenticodeSignature -LiteralPath $msi
  if ([string]$sig.Status -ne 'Valid' -or $null -eq $sig.SignerCertificate) { exit 66 }
  $nameType = [System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName
  if ($sig.SignerCertificate.GetNameInfo($nameType, $false) -ne (Plain('@SIGNER@'))) { exit 66 }
  if (-not $sig.SignerCertificate.GetNameInfo($nameType, $true).StartsWith((Plain('@ISSUER@')), [System.StringComparison]::OrdinalIgnoreCase)) { exit 66 }
  $had = Get-Service -Name bowtie -ErrorAction SilentlyContinue
  New-Item -ItemType Directory -Force -Path $confDir | Out-Null
  $conf = Join-Path $confDir $confName
  $before = $null
  if (Test-Path -LiteralPath $conf) { $before = Join-Path $work 'conf.before'; Copy-Item -LiteralPath $conf -Destination $before }
  Set-Content -LiteralPath $conf -Value ('entrypoint = [ "' + $wantUrl + '" ]') -Encoding ascii
  $p = Start-Process (Join-Path $sys 'msiexec.exe') -ArgumentList '/i', ('"' + $msi + '"'), '/passive', '/norestart' -Wait -PassThru
  if ($p.ExitCode -ne 0) {
    if ($before) { Copy-Item -LiteralPath $before -Destination $conf -Force }
    else { Remove-Item -LiteralPath $conf -Force -ErrorAction SilentlyContinue; Remove-Item -LiteralPath ($conf + '.bowtie-saved') -Force -ErrorAction SilentlyContinue }
    exit 70
  }
  if ($had) { Restart-Service -Name bowtie -Force }
} finally {
  Remove-Item -Recurse -Force -LiteralPath $work -ErrorAction SilentlyContinue
}
exit 0
"""


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def _windows_command(path: Path, sha: str, conf_name: str, hostname: str) -> list[str]:
    """The fixed helper with its values embedded as base64, which cannot
    break out of a quoted string, passed to PowerShell without a script file."""
    script = _WINDOWS_HELPER
    values = (("@SRC@", str(path)), ("@WANT@", sha), ("@HOST@", hostname), ("@CONF@", conf_name),
              ("@SIGNER@", WINDOWS_SIGNER), ("@ISSUER@", WINDOWS_ISSUER))
    for mark, value in values:
        script = script.replace(mark, _b64(value))
    encoded = base64.b64encode(script.encode("utf-16-le")).decode()
    shell = "(Join-Path $env:SystemRoot 'System32\\WindowsPowerShell\\v1.0\\powershell.exe')"
    launcher = (
        f"$p = Start-Process {shell} -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList "
        f"'-NoProfile','-NonInteractive','-EncodedCommand','{encoded}'; exit $p.ExitCode"
    )
    return [_powershell(), "-NoProfile", "-NonInteractive", "-Command", launcher]


def _unix_command(kind: str, path: Path, sha: str, conf_name: str, hostname: str) -> list[str]:
    return [
        "/bin/sh", "-c", _UNIX_HELPER, "bowtie-install", kind, str(path), sha, conf_name, hostname,
        MACOS_TEAM_ID, LINUX_KEY_FINGERPRINT.lower(), _release_key() if kind == "rpm" else "",
    ]


def _has_desktop_session() -> bool:
    """True when a person is at a macOS desktop that can show a password prompt
    (not an ssh login or a background job)."""
    try:
        done = subprocess.run(["/bin/launchctl", "managername"], capture_output=True, text=True, timeout=10)
        return done.stdout.strip() == "Aqua"
    except (OSError, subprocess.TimeoutExpired):
        return False


def _run_elevated(command: list[str]) -> tuple[bool, str]:
    """Run the fixed helper with administrator rights. Uses rights already
    held when there are any, otherwise asks the person through the system's
    own prompt. Returns (ran, output); ran is False when no prompt could be
    shown. Arguments are passed as a list everywhere a list is accepted, and
    the tools that grant the rights are run from the system's own folders."""
    system = platform.system()
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"}
    sudo = "/usr/bin/sudo" if os.path.isfile("/usr/bin/sudo") else None
    pkexec = "/usr/bin/pkexec" if os.path.isfile("/usr/bin/pkexec") else None
    try:
        if system == "Windows":
            done = subprocess.run(command, capture_output=True, text=True, timeout=900)
        elif os.geteuid() == 0:
            done = subprocess.run(command, capture_output=True, text=True, timeout=900, env=env)
        elif sudo and subprocess.run([sudo, "-n", "true"], capture_output=True, env=env).returncode == 0:
            done = subprocess.run([sudo, "--", *command], capture_output=True, text=True, timeout=900, env=env)
        elif system == "Darwin" and _has_desktop_session():
            # AppleScript takes one string. Each argument is quoted for the
            # shell, then the whole is escaped for AppleScript.
            shell = shlex.join(command).replace("\\", "\\\\").replace('"', '\\"')
            done = subprocess.run(
                ["/usr/bin/osascript", "-e", f'do shell script "{shell}" with administrator privileges'],
                capture_output=True, text=True, timeout=900, env=env,
            )
        elif pkexec and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            done = subprocess.run([pkexec, *command], capture_output=True, text=True, timeout=900)
        elif sudo and sys.stdin is not None and sys.stdin.isatty():
            # A person at a terminal: sudo asks them there.
            done = subprocess.run([sudo, "--", *command], stdout=subprocess.PIPE, text=True, timeout=900, env=env)
        else:
            return False, ""
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ClientError(f"The installer could not be started: {validate.display(exc, 200)}") from None
    if done.returncode == 67:
        raise _SetUpElsewhere("This computer's client is already set up for another Controller.")
    if done.returncode != 0:
        state.diagnostic("install", (done.stdout or "") + (done.stderr or ""))
        reasons = {
            64: "a value was not accepted",
            65: "the installer changed after it was checked",
            66: "the package is not signed by Bowtie",
            70: "the installer failed, and the client's configuration was put back as it was",
        }
        why = reasons.get(done.returncode, f"exit code {done.returncode}")
        raise ClientError(
            f"The installer stopped ({why}). Nothing more was done. Details are in {state.diagnostics_path()}."
        )
    return True, done.stdout or ""


def _elsewhere(others: dict | None) -> dict:
    return {
        "installed": False,
        "computer": this_computer(),
        "reason": (
            "This computer's Bowtie client is already set up for another controller, and a "
            "client belongs to one organization at a time. Nothing was changed."
        ),
        **({"existing_configuration": others} if others else {}),
        "configuration_folder": str(config_dir()),
        "next": (
            "Tell the user. Moving this computer means removing it from the controller it "
            "uses now; that is theirs to decide and do. Another computer can be connected "
            "by running install_client there."
        ),
    }


def install(name: str, hostname: str, headless: bool = False) -> dict:
    hostname = validate.hostname(hostname)
    state.check_name(name)
    want = target()
    ours = f"https://{hostname}"
    # The client refuses a second organization ("not currently a supported
    # operation"), so this is never done on the user's behalf. Where the
    # configuration cannot be read from here, the administrator step checks.
    already = existing_controllers()
    others = {file: urls for file, urls in (already or {}).items() if any(url != ours for url in urls)}
    if others:
        return _elsewhere(others)
    package = latest_package(want, headless)
    folder = state.private_dir("installs", name)
    path = download(package, folder)
    try:
        data = _read_once(path)
        sha = hashlib.sha256(data).hexdigest()
        if sha != package["sha256"]:
            raise ClientError("The installer changed after it was downloaded. Nothing was installed.")
        signed = verify_publisher(path, want, data)
        del data
        if want["type"] == "msi":
            command = _windows_command(path, sha, f"{name}.conf", hostname)
        else:
            command = _unix_command(want["type"], path, sha, f"{name}.conf", hostname)
        result = {
            "computer": this_computer(),
            "package": f"{package['name']} {package['version']}",
            "checksum": "matches the published SHA-256",
            "publisher": signed,
            "controller": ours,
        }
        try:
            ran, _output = _run_elevated(command)
        except _SetUpElsewhere:
            return _elsewhere(None)
    finally:
        with contextlib.suppress(OSError):
            path.unlink()
    if not ran:
        result.update(
            installed=False,
            reason="Could not show an admin prompt from here.",
            next=(
                f"Ask the user to run `bowtie-mcp install-client {name}` in their own terminal, "
                "where the system can ask for their password. Then call enroll_this_device."
            ),
        )
        return result
    result.update(installed=True, next=f"Call enroll_this_device('{name}') to approve this computer.")
    return result


# -- which device on the Controller is this computer ---------------------------------


def local_pending_device(hostname: str) -> dict | None:
    """What the Bowtie client on this computer says about itself while it
    waits for approval on `hostname`: the device id the Controller gave it and
    its tunnel public key. None when the client is not running, is not waiting
    for approval, or is waiting on a different Controller.

    The client answers on a loopback port, so this is its own account of
    itself and nothing a remote party can influence."""
    try:
        with httpx.Client(timeout=5, trust_env=False) as http:
            resp = http.get(LOCAL_STATUS)
        data = resp.json() if resp.status_code == 200 else None
    except (httpx.HTTPError, ValueError):
        return None
    device = data.get("pending_device") if isinstance(data, dict) else None
    if not isinstance(device, dict):
        return None
    waiting_on = set()
    for entry in data.get("pending_entrypoints") or []:
        with contextlib.suppress(ValueError):
            waiting_on.add((urlsplit(str(entry)).hostname or "").lower())
    key = str(device.get("public_key") or "")
    try:
        device_id = validate.object_id(device.get("id"), "device id")
    except validate.Invalid:
        return None
    if hostname.lower() not in waiting_on or not _KEY_RE.fullmatch(key):
        return None
    return {"id": device_id, "public_key": key}


def _is_controller(device: dict) -> bool:
    return bool(device.get("controller_id")) or "controller" in str(device.get("device_os", "")).lower()


def waiting_device(ctl: Controller, mine: dict) -> dict | None:
    """The Controller's record of the device this computer's client reports,
    if it is still waiting for approval under the same id and key."""
    devices = (ctl.get("/device") or {}).get("devices") or {}
    device = devices.get(mine["id"])
    if (
        isinstance(device, dict)
        and device.get("public_key") == mine["public_key"]
        and device.get("state") == "pending"
        and not _is_controller(device)
    ):
        return device
    return None


def find_this_device(ctl: Controller, name: str, wait_seconds: int = 40) -> dict:
    """The device on the Controller that is this computer.

    A name is not proof: anyone can register a device under any name. So the
    client on this computer is asked which device it is, and the Controller
    must hold a waiting device with that same id and tunnel key."""
    hostname = validate.hostname(state.load(name)["hostname"])
    deadline = time.monotonic() + max(0, min(wait_seconds, 50))
    while True:
        mine = local_pending_device(hostname)
        device = waiting_device(ctl, mine) if mine else None
        if device:
            return {"device": device, "reported": mine}
        if time.monotonic() >= deadline:
            break
        time.sleep(4)
    if not mine:
        return {
            "reason": (
                f"The Bowtie client on this computer is not waiting for approval on {hostname}, so "
                "these tools cannot tell which device on the Controller is this computer. Nothing "
                "was approved."
            ),
            "next": (
                "If install_client has only just finished, call enroll_this_device again in a "
                "minute. If this computer is already connected, nothing needs doing. Otherwise ask "
                "the user to approve it in the Controller's web console, where they can see it."
            ),
        }
    return {
        "reason": (
            "The Controller does not list this computer as waiting for approval under the id and "
            "key its client reports. Nothing was approved."
        ),
        "next": "Call enroll_this_device again in a minute.",
    }
