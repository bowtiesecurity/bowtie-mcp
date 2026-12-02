"""Put the Bowtie client on this computer and connect it to a controller.

The installer comes from Bowtie's public download service, anonymously.
Before anything runs with administrator rights it must match its published
SHA-256 and carry Bowtie's own signature, checked against an identity pinned
in this file. The administrator step is one fixed program: values reach it
as data, never as program text, and it installs from a copy it has made in a
place only administrators can write, after checking that copy again.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import os
import platform
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from importlib import resources
from pathlib import Path

import httpx

from . import state, validate
from .controller import Controller

DOWNLOADS = "https://api.bowtie.works/api/v1/package"
MAX_PACKAGE_BYTES = 600 * 1024 * 1024
DOWNLOAD_SECONDS = 15 * 60

# Who signs Bowtie's installers. A package signed by anyone else is refused.
MACOS_TEAM_ID = "V8DM4V2QD9"
# The common name on Bowtie's Windows code-signing certificate, compared whole,
# and the start of the common name of the authority that issued it.
WINDOWS_SIGNER = "Bowtie Works, Inc."
WINDOWS_ISSUER = "GlobalSign "
LINUX_KEY_FINGERPRINT = "0E2427FFFF26F303A7B9C9C83748D6633E2FAB3A"

_KEY_RE = re.compile(r"public key:\s*([A-Za-z0-9+/]{43}=)")
_CLI_PLACES = (
    "/usr/local/bin/bowtie-cli",
    "/usr/bin/bowtie-cli",
    "/opt/bowtie/bin/bowtie-cli",
    "/Applications/Bowtie.app/Contents/MacOS/bowtie-cli",
)


class ClientError(Exception):
    pass


def this_computer() -> str:
    """The computer these tools run on, which is the one a client install changes."""
    return f"{validate.display(socket.gethostname(), 80)} ({platform.system()})"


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


def latest_package(want: dict, headless: bool = False) -> dict:
    """Newest released client for this platform, with its published checksum.
    Every field is checked before it is used."""
    with httpx.Client(timeout=30, follow_redirects=True, max_redirects=5, headers={"User-Agent": "bowtie-mcp"}) as http:
        params = {"operating_system": want["os"], "package_type": want["type"]}
        resp = http.get(f"{DOWNLOADS}/latest/", params=params)
        resp.raise_for_status()
        package = resp.json()
        if headless and want["os"] == "linux":
            # Same release, the variant with no desktop tray.
            listing = http.get(f"{DOWNLOADS}/", params={"version": package["version"]})
            listing.raise_for_status()
            rows = listing.json()
            rows = rows.get("results", rows) if isinstance(rows, dict) else rows
            core = [
                row for row in rows
                if row.get("package_type") == want["type"] and str(row.get("name", "")).startswith("bowtie-core")
            ]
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
    except (validate.Invalid, KeyError, TypeError, ValueError) as exc:
        raise ClientError(f"The download service's answer was not accepted, so nothing was installed. {exc}") from None


def download(package: dict, folder: Path) -> Path:
    """Fetch the installer into a private folder. A partial, oversized, slow
    or mismatching download is removed and never leaves a file behind."""
    final = folder / package["name"]
    digest = hashlib.sha256()
    deadline = time.monotonic() + DOWNLOAD_SECONDS
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".download-")
    try:
        with os.fdopen(fd, "wb") as fh, httpx.Client(
            timeout=120, follow_redirects=True, max_redirects=5, headers={"User-Agent": "bowtie-mcp"}
        ) as http, http.stream("GET", f"{DOWNLOADS}/{package['id']}/download/") as resp:
            resp.raise_for_status()
            size = 0
            for chunk in resp.iter_bytes(1 << 20):
                size += len(chunk)
                if size > MAX_PACKAGE_BYTES:
                    raise ClientError("The download was larger than any Bowtie installer and was stopped.")
                if time.monotonic() > deadline:
                    raise ClientError("The download took too long and was stopped.")
                digest.update(chunk)
                fh.write(chunk)
        if digest.hexdigest() != package["sha256"]:
            raise ClientError(
                f"{package['name']} did not match its published checksum and was deleted. Nothing was installed."
            )
        os.replace(tmp, final)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    return final


# -- is it really Bowtie's? --------------------------------------------------------


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _release_keyring(folder: Path) -> Path:
    """Bowtie's release key, shipped inside this package, as a keyring file."""
    armored = resources.files("bowtie_mcp").joinpath("data/bowtie-release.gpg.asc").read_text()
    body = [
        line for line in armored.splitlines()
        if line and not line.startswith(("-----", "=")) and ":" not in line
    ]
    keyring = folder / "bowtie-release.gpg"
    keyring.write_bytes(base64.b64decode("".join(body)))
    return keyring


def _deb_signed_parts(path: Path) -> tuple[bytes, bytes]:
    """What a Debian package's origin signature covers, and the signature."""
    members: dict[str, bytes] = {}
    order: list[str] = []
    with path.open("rb") as fh:
        if fh.read(8) != b"!<arch>\n":
            raise ClientError("The Linux package is not in the expected format.")
        while True:
            header = fh.read(60)
            if len(header) < 60:
                break
            name = header[:16].decode("ascii", "replace").strip().rstrip("/")
            size = int(header[48:58].decode("ascii").strip())
            members[name] = fh.read(size)
            order.append(name)
            if size % 2:
                fh.read(1)
    signature = members.get("_gpgorigin")
    control = next((n for n in order if n.startswith("control.tar")), None)
    data = next((n for n in order if n.startswith("data.tar")), None)
    if not signature or "debian-binary" not in members or not control or not data:
        raise ClientError("The Linux package carries no Bowtie signature, so it was not installed.")
    return members["debian-binary"] + members[control] + members[data], signature


def _verify_deb(path: Path) -> None:
    gpgv = shutil.which("gpgv")
    if not gpgv:
        raise ClientError("gpgv is needed to check the package's signature and is not installed.")
    payload, signature = _deb_signed_parts(path)
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder / "payload").write_bytes(payload)
        (folder / "signature").write_bytes(signature)
        done = subprocess.run(
            [gpgv, "--status-fd", "1", "--keyring", str(_release_keyring(folder)),
             str(folder / "signature"), str(folder / "payload")],
            capture_output=True, text=True, timeout=60,
        )
    valid = [line.split() for line in done.stdout.splitlines() if line.startswith("[GNUPG:] VALIDSIG ")]
    if done.returncode != 0 or not any(LINUX_KEY_FINGERPRINT in fields for fields in valid):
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
    rpm = shutil.which("rpm")
    if not rpm:
        raise ClientError("rpm is needed to check the package's signature and is not installed.")
    with tempfile.TemporaryDirectory() as tmp:
        key = Path(tmp) / "bowtie-release.asc"
        key.write_text(resources.files("bowtie_mcp").joinpath("data/bowtie-release.gpg.asc").read_text())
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


def verify_publisher(path: Path, want: dict) -> str:
    """Refuse an installer Bowtie did not sign. macOS and Windows packages are
    checked here and again, as administrator, on the copy that is installed.
    If the check itself cannot be run, the installer is refused."""
    try:
        return _verify_publisher(path, want)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ClientError(
            f"The installer's signature could not be checked ({type(exc).__name__}), so it was not installed."
        ) from None


def _verify_publisher(path: Path, want: dict) -> str:
    kind = want["type"]
    if kind == "deb":
        _verify_deb(path)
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
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", _WINDOWS_SIGNATURE_QUERY],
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


def existing_entrypoints() -> dict[str, str]:
    """Controllers this computer's client is already pointed at: {file: text}."""
    found = {}
    try:
        for conf in sorted(config_dir().glob("*.conf")):
            try:
                text = conf.read_text()
            except OSError:
                text = "(not readable)"
            if "entrypoint" in text or text == "(not readable)":
                found[validate.display(conf.name, 80)] = validate.display(text, 200)
    except OSError:
        pass
    return found


def config_text(hostname: str) -> str:
    return f'entrypoint = [ "https://{validate.hostname(hostname)}" ]\n'


# -- the administrator step ----------------------------------------------------------

# One fixed program per platform. Nothing is substituted into this text.
_UNIX_HELPER = r"""
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077
kind=$1; src=$2; want=$3; confname=$4; host=$5; team=$6
confdir=/etc/bowtie/configuration
case "$kind" in pkg|deb|rpm) ;; *) echo "unknown package type" >&2; exit 64 ;; esac
printf '%s' "$host" | grep -Eq '^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$' || { echo "host name not accepted" >&2; exit 64; }
printf '%s' "$confname" | grep -Eq '^[a-z][a-z0-9-]{1,30}[a-z0-9]\.conf$' || { echo "file name not accepted" >&2; exit 64; }
printf '%s' "$want" | grep -Eq '^[0-9a-f]{64}$' || { echo "checksum not accepted" >&2; exit 64; }
work=$(mktemp -d /tmp/bowtie-install.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
cp -- "$src" "$work/package.$kind"
if command -v sha256sum >/dev/null 2>&1; then got=$(sha256sum "$work/package.$kind" | cut -d' ' -f1)
else got=$(shasum -a 256 "$work/package.$kind" | cut -d' ' -f1); fi
[ "$got" = "$want" ] || { echo "The installer changed after it was checked. Nothing was installed." >&2; exit 65; }
if [ "$kind" = pkg ]; then
  pkgutil --check-signature "$work/package.pkg" | grep -F "($team)" | grep -Fq "Developer ID Installer" \
    || { echo "The package is not signed by Bowtie. Nothing was installed." >&2; exit 66; }
fi
had=0
if [ "$kind" = pkg ]; then
  if launchctl print system/works.bowtie.bowtie-service >/dev/null 2>&1; then had=1; fi
else
  if systemctl is-active --quiet bowtie-service.service; then had=1; fi
fi
mkdir -p "$confdir"
printf 'entrypoint = [ "https://%s" ]\n' "$host" > "$work/conf"
install -m 644 "$work/conf" "$confdir/$confname"
case "$kind" in
  pkg) installer -pkg "$work/package.pkg" -target / >&2 ;;
  deb) chmod 755 "$work"; chmod 644 "$work/package.deb"
       apt-get update -q >&2 || true
       DEBIAN_FRONTEND=noninteractive apt-get install -y "$work/package.deb" >&2 ;;
  rpm) chmod 755 "$work"; chmod 644 "$work/package.rpm"
       if command -v dnf >/dev/null 2>&1; then dnf install -y "$work/package.rpm" >&2
       else yum install -y "$work/package.rpm" >&2; fi ;;
esac
if [ "$had" = 1 ]; then
  if [ "$kind" = pkg ]; then launchctl kickstart -k system/works.bowtie.bowtie-service
  else systemctl restart bowtie-service.service; fi
fi
cli=""
for c in /usr/local/bin/bowtie-cli /usr/bin/bowtie-cli /opt/bowtie/bin/bowtie-cli /Applications/Bowtie.app/Contents/MacOS/bowtie-cli; do
  if [ -x "$c" ]; then cli=$c; break; fi
done
if [ -n "$cli" ]; then
  i=0
  while [ "$i" -lt 20 ]; do
    key=$("$cli" wg 2>/dev/null | sed -n 's/^ *public key: *//p' | head -n 1 || true)
    if [ -n "$key" ]; then echo "BOWTIE_PUBLIC_KEY=$key"; break; fi
    i=$((i + 1)); sleep 2
  done
fi
"""

_WINDOWS_HELPER = r"""
$ErrorActionPreference = 'Stop'
function Plain($b) { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b)) }
$src = Plain('@SRC@'); $want = Plain('@WANT@'); $hostName = Plain('@HOST@'); $confName = Plain('@CONF@'); $token = Plain('@TOKEN@')
if ($hostName -cnotmatch '^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$') { exit 64 }
if ($confName -cnotmatch '^[a-z][a-z0-9-]{1,30}[a-z0-9]\.conf$') { exit 64 }
if ($want -cnotmatch '^[0-9a-f]{64}$') { exit 64 }
if ($token -cnotmatch '^[0-9a-f]{32}$') { exit 64 }
$work = Join-Path $env:SystemRoot ('Temp\bowtie-install-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
& icacls.exe $work /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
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
  $confDir = Join-Path $env:ProgramData 'Bowtie\configuration'
  New-Item -ItemType Directory -Force -Path $confDir | Out-Null
  Set-Content -LiteralPath (Join-Path $confDir $confName) -Value ('entrypoint = [ "https://' + $hostName + '" ]') -Encoding ascii
  $p = Start-Process msiexec.exe -ArgumentList '/i', ('"' + $msi + '"'), '/passive', '/norestart' -Wait -PassThru
  if ($p.ExitCode -ne 0) { exit $p.ExitCode }
  if ($had) { Restart-Service -Name bowtie -Force }
  $cli = Get-ChildItem -LiteralPath (Join-Path $env:ProgramFiles 'Bowtie') -Filter 'bowtie-cli.exe' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
  $key = $null
  if ($cli) {
    for ($i = 0; $i -lt 20 -and -not $key; $i++) {
      $out = (& $cli.FullName wg 2>$null) -join "`n"
      $m = [regex]::Match($out, 'public key:\s*([A-Za-z0-9+/]{43}=)')
      if ($m.Success) { $key = $m.Groups[1].Value } else { Start-Sleep -Seconds 2 }
    }
  }
  if ($key) {
    $report = Join-Path $env:SystemRoot ('Temp\bowtie-mcp-' + $token + '.txt')
    $fs = [IO.File]::Open($report, [IO.FileMode]::CreateNew)
    $bytes = [Text.Encoding]::ASCII.GetBytes($key); $fs.Write($bytes, 0, $bytes.Length); $fs.Close()
    & icacls.exe $report /grant '*S-1-5-32-545:R' | Out-Null
  }
} finally {
  Remove-Item -Recurse -Force -LiteralPath $work -ErrorAction SilentlyContinue
}
exit 0
"""


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def _windows_command(path: Path, sha: str, conf_name: str, hostname: str, token: str) -> list[str]:
    """The fixed helper with its values embedded as base64, which cannot
    break out of a quoted string, passed to PowerShell without a script file."""
    script = _WINDOWS_HELPER
    values = (("@SRC@", str(path)), ("@WANT@", sha), ("@HOST@", hostname), ("@CONF@", conf_name), ("@TOKEN@", token),
              ("@SIGNER@", WINDOWS_SIGNER), ("@ISSUER@", WINDOWS_ISSUER))
    for mark, value in values:
        script = script.replace(mark, _b64(value))
    encoded = base64.b64encode(script.encode("utf-16-le")).decode()
    launcher = (
        "$p = Start-Process powershell -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList "
        f"'-NoProfile','-NonInteractive','-EncodedCommand','{encoded}'; exit $p.ExitCode"
    )
    return ["powershell", "-NoProfile", "-NonInteractive", "-Command", launcher]


def _unix_command(kind: str, path: Path, sha: str, conf_name: str, hostname: str) -> list[str]:
    return ["/bin/sh", "-c", _UNIX_HELPER, "bowtie-install", kind, str(path), sha, conf_name, hostname, MACOS_TEAM_ID]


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
    shown. Arguments are passed as a list everywhere a list is accepted."""
    system = platform.system()
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"}
    try:
        if system == "Windows":
            done = subprocess.run(command, capture_output=True, text=True, timeout=900)
        elif os.geteuid() == 0:
            done = subprocess.run(command, capture_output=True, text=True, timeout=900, env=env)
        elif subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0:
            done = subprocess.run(["sudo", "--", *command], capture_output=True, text=True, timeout=900, env=env)
        elif system == "Darwin" and _has_desktop_session():
            # AppleScript takes one string. Each argument is quoted for the
            # shell, then the whole is escaped for AppleScript.
            shell = shlex.join(command).replace("\\", "\\\\").replace('"', '\\"')
            done = subprocess.run(
                ["/usr/bin/osascript", "-e", f'do shell script "{shell}" with administrator privileges'],
                capture_output=True, text=True, timeout=900,
            )
        elif shutil.which("pkexec") and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            done = subprocess.run(["pkexec", *command], capture_output=True, text=True, timeout=900)
        elif sys.stdin is not None and sys.stdin.isatty() and shutil.which("sudo"):
            # A person at a terminal: sudo asks them there.
            done = subprocess.run(["sudo", "--", *command], stdout=subprocess.PIPE, text=True, timeout=900, env=env)
        else:
            return False, ""
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ClientError(f"The installer could not be started: {validate.display(exc, 200)}") from None
    if done.returncode != 0:
        state.diagnostic("install", (done.stdout or "") + (done.stderr or ""))
        reasons = {
            64: "a value was not accepted",
            65: "the installer changed after it was checked",
            66: "the package is not signed by Bowtie",
        }
        why = reasons.get(done.returncode, f"exit code {done.returncode}")
        raise ClientError(
            f"The installer stopped ({why}). Nothing more was done. Details are in {state.diagnostics_path()}."
        )
    return True, done.stdout or ""


def install(name: str, hostname: str, headless: bool = False) -> dict:
    hostname = validate.hostname(hostname)
    state.check_name(name)
    want = target()
    already = existing_entrypoints()
    ours = f"https://{hostname}"
    others = {f: t for f, t in already.items() if ours not in t}
    if others:
        # The client refuses a second organization ("not currently a supported
        # operation"), so this is never done on the user's behalf.
        return {
            "installed": False,
            "computer": this_computer(),
            "reason": (
                "This computer's Bowtie client is already set up for another controller, and a "
                "client belongs to one organization at a time. Nothing was changed."
            ),
            "existing_configuration": others,
            "configuration_folder": str(config_dir()),
            "next": (
                "Tell the user. Moving this computer means removing it from the controller it "
                "uses now; that is theirs to decide and do. Another computer can be connected "
                "by running install_client there."
            ),
        }
    package = latest_package(want, headless)
    folder = state.private_dir("installs", name)
    path = download(package, folder)
    try:
        signed = verify_publisher(path, want)
        sha = _file_sha256(path)
        if sha != package["sha256"]:
            raise ClientError("The installer changed after it was downloaded. Nothing was installed.")
        token = secrets.token_hex(16)
        if want["type"] == "msi":
            command = _windows_command(path, sha, f"{name}.conf", hostname, token)
        else:
            command = _unix_command(want["type"], path, sha, f"{name}.conf", hostname)
        result = {
            "computer": this_computer(),
            "package": f"{package['name']} {package['version']}",
            "checksum": "matches the published SHA-256",
            "publisher": signed,
            "controller": ours,
        }
        ran, output = _run_elevated(command)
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
    keys = set(_KEY_RE.findall(output.replace("BOWTIE_PUBLIC_KEY=", "public key: ")))
    keys |= _windows_report(token) | local_public_keys()
    _remember_keys(name, keys)
    result.update(installed=True, next=f"Call enroll_this_device('{name}') to approve this computer.")
    return result


# -- which device on the Controller is this computer ---------------------------------


def _windows_report(token: str) -> set[str]:
    if platform.system() != "Windows":
        return set()
    report = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Temp" / f"bowtie-mcp-{token}.txt"
    try:
        return set(_KEY_RE.findall("public key: " + report.read_text().strip()))
    except OSError:
        return set()


def local_public_keys() -> set[str]:
    """The tunnel public keys of this computer's client, as the client itself
    reports them. Empty when that needs rights this process does not have."""
    places = [shutil.which("bowtie-cli"), *_CLI_PLACES]
    if platform.system() == "Windows":
        root = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Bowtie"
        places += [str(p) for p in root.rglob("bowtie-cli.exe")] if root.is_dir() else []
    for place in places:
        if not place or not Path(place).is_file():
            continue
        try:
            done = subprocess.run([place, "wg"], capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            continue
        return set(_KEY_RE.findall(done.stdout))
    return set()


def _remember_keys(name: str, keys: set[str]) -> None:
    if not keys or not state.exists(name):
        return
    dep = state.load(name)
    dep["local_public_keys"] = sorted(set(dep.get("local_public_keys", [])) | keys)
    state.save(name, dep)


def _is_controller(device: dict) -> bool:
    return bool(device.get("controller_id")) or "controller" in str(device.get("device_os", "")).lower()


def find_this_device(ctl: Controller, name: str, wait_seconds: int = 40) -> dict:
    """The device on the Controller whose tunnel key is this computer's key.

    A name is not proof: anyone can register a device under any name. The key
    is, because only this computer's client holds the matching private key."""
    deadline = time.monotonic() + max(0, min(wait_seconds, 50))
    stored = set(state.load(name).get("local_public_keys", [])) if state.exists(name) else set()
    while True:
        keys = stored | local_public_keys()
        devices = (ctl.get("/device") or {}).get("devices") or {}
        matches = [
            d for d in devices.values()
            if isinstance(d, dict) and d.get("public_key") in keys and keys and not _is_controller(d)
        ]
        if matches or time.monotonic() >= deadline:
            break
        time.sleep(4)
    if len(matches) == 1:
        _remember_keys(name, keys)
        return {"device": matches[0]}
    if not keys:
        return {
            "reason": (
                "These tools could not read this computer's tunnel key, so they cannot tell which "
                "device on the Controller is this computer. Nothing was approved."
            ),
            "next": (
                "Ask the user to approve this computer in the Controller's web console, where they "
                "can see it, or to run `bowtie-mcp install-client` again from their own terminal."
            ),
        }
    return {
        "reason": (
            "This computer has not shown up on the Controller yet. The client may still be "
            "starting, or it may be waiting for a sign-in in its own window."
        ),
        "next": "Call enroll_this_device again in a minute.",
    }
