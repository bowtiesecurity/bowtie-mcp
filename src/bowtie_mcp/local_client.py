"""Put the Bowtie client on this computer and connect it to a controller.

The installer comes from Bowtie's public download service, anonymously, and
is checked against its published SHA-256 before anything runs. Nothing about
the customer is sent with the request.
"""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
import socket
import subprocess
import time
from pathlib import Path

import httpx

from . import state
from .controller import Controller

DOWNLOADS = "https://api.bowtie.works/api/v1/package"


class ClientError(Exception):
    pass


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
    """Newest released client for this platform, with its published checksum."""
    with httpx.Client(timeout=30, follow_redirects=True, headers={"User-Agent": "bowtie-mcp"}) as http:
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
    if not package.get("checksum"):
        raise ClientError("The download service returned no checksum; refusing to install an unverifiable package.")
    return {
        "id": package["id"],
        "name": package["name"],
        "version": package["version"],
        "sha256": package["checksum"].lower(),
    }


def download(package: dict, folder: Path) -> Path:
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = folder / Path(package["name"]).name
    digest = hashlib.sha256()
    with httpx.Client(timeout=120, follow_redirects=True, headers={"User-Agent": "bowtie-mcp"}) as http:
        with http.stream("GET", f"{DOWNLOADS}/{package['id']}/download/") as resp:
            resp.raise_for_status()
            with path.open("wb") as fh:
                for chunk in resp.iter_bytes(1 << 20):
                    digest.update(chunk)
                    fh.write(chunk)
    if digest.hexdigest() != package["sha256"]:
        path.unlink(missing_ok=True)
        raise ClientError(
            f"{package['name']} did not match its published checksum and was deleted. Nothing was installed."
        )
    return path


# -- configuration on this computer --------------------------------------------------


def this_computer() -> str:
    """The computer these tools run on, which is the one a client install changes."""
    return f"{socket.gethostname()} ({platform.system()})"


def config_dir() -> Path:
    if platform.system() == "Windows":
        return Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "Bowtie" / "configuration"
    return Path("/etc/bowtie/configuration")


def _device_id_dirs() -> list[Path]:
    if platform.system() == "Windows":
        base = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "Bowtie"
        return [base / "run", base / "state"]
    if platform.system() == "Darwin":
        return [Path("/etc/bowtie/run"), Path("/etc/bowtie/state")]
    return [Path("/var/run/bowtie"), Path("/etc/bowtie/state")]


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
                found[conf.name] = text.strip()
    except OSError:
        pass
    return found


def config_text(hostname: str) -> str:
    return f'entrypoint = [ "https://{hostname}" ]\n'


def _script(package_path: Path, conf_name: str, hostname: str) -> tuple[Path, list[str]]:
    """Write the install script and return it with the command that runs it elevated.

    If a client was already running, the script restarts it afterwards:
    installing the same version again leaves it running, and it only reads
    its configuration when it starts."""
    folder = package_path.parent
    conf = config_dir() / conf_name
    system = platform.system()
    if system == "Windows":
        script = folder / "install.ps1"
        script.write_text(
            "$ErrorActionPreference = 'Stop'\n"
            "$had = Get-Service -Name bowtie -ErrorAction SilentlyContinue\n"
            f"New-Item -ItemType Directory -Force -Path '{conf.parent}' | Out-Null\n"
            f"Set-Content -Path '{conf}' -Value '{config_text(hostname).strip()}' -Encoding ascii\n"
            f"$p = Start-Process msiexec.exe -ArgumentList '/i','\"{package_path}\"','/passive','/norestart' -Wait -PassThru\n"
            "if ($p.ExitCode -ne 0) { exit $p.ExitCode }\n"
            "if ($had) { Restart-Service -Name bowtie -Force }\n"
            "exit 0\n"
        )
        command = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)]
        return script, command
    running = "systemctl is-active --quiet bowtie-service.service"
    again = "systemctl restart bowtie-service.service"
    if system == "Darwin":
        install = f'/usr/sbin/installer -pkg "{package_path}" -target /'
        running = "launchctl print system/works.bowtie.bowtie-service >/dev/null 2>&1"
        again = "launchctl kickstart -k system/works.bowtie.bowtie-service"
    elif package_path.suffix == ".deb":
        # Seen live: a fresh Ubuntu cloud server has no package lists yet, so
        # the client's dependencies (wireguard, debsig-verify) cannot be found.
        install = (
            "apt-get update -q || true\n"
            f'DEBIAN_FRONTEND=noninteractive apt-get install -y "{package_path}"'
        )
    else:
        tool = "dnf" if shutil.which("dnf") else "yum"
        install = f'{tool} install -y "{package_path}"'
    script = folder / "install.sh"
    script.write_text(
        "#!/bin/sh\nset -eu\n"
        f"if {running}; then had=1; else had=0; fi\n"
        f'mkdir -p "{conf.parent}"\n'
        f"printf '%s\\n' '{config_text(hostname).strip()}' > \"{conf}\"\n"
        f'chmod 644 "{conf}"\n'
        f"{install}\n"
        f'if [ "$had" = 1 ]; then {again}; fi\n'
    )
    script.chmod(0o700)
    return script, ["sh", str(script)]


def _has_desktop_session() -> bool:
    """True when a person is at a macOS desktop that can show a password prompt
    (not an ssh login or a background job)."""
    try:
        done = subprocess.run(["launchctl", "managername"], capture_output=True, text=True, timeout=10)
        return done.stdout.strip() == "Aqua"
    except (OSError, subprocess.TimeoutExpired):
        return False


def _run_elevated(command: list[str]) -> tuple[bool, str]:
    """Run with admin rights. Uses rights already held when there are any,
    otherwise asks the person through the system's own prompt. Returns
    (ran, output); ran is False when no prompt could be shown."""
    system = platform.system()
    try:
        if system == "Windows":
            inner = " ".join(f'"{part}"' if " " in part else part for part in command[1:])
            wrapped = [
                "powershell", "-NoProfile", "-Command",
                f"$p = Start-Process powershell -Verb RunAs -Wait -PassThru -ArgumentList '{inner}'; exit $p.ExitCode",
            ]
            done = subprocess.run(wrapped, capture_output=True, text=True, timeout=900)
        elif os.geteuid() == 0:
            done = subprocess.run(command, capture_output=True, text=True, timeout=900)
        elif subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0:
            done = subprocess.run(["sudo", *command], capture_output=True, text=True, timeout=900)
        elif system == "Darwin" and _has_desktop_session():
            shell = " ".join(command).replace("\\", "\\\\").replace('"', '\\"')
            done = subprocess.run(
                ["osascript", "-e", f'do shell script "{shell}" with administrator privileges'],
                capture_output=True, text=True, timeout=900,
            )
        elif shutil.which("pkexec") and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            done = subprocess.run(["pkexec", *command], capture_output=True, text=True, timeout=900)
        else:
            return False, ""
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
    output = (done.stdout + done.stderr).strip()[-1500:]
    if done.returncode != 0:
        raise ClientError(f"The installer stopped with an error (exit {done.returncode}): {output}")
    return True, output


def install(name: str, hostname: str, headless: bool = False, run: bool = True) -> dict:
    want = target()
    already = existing_entrypoints()
    ours = f"https://{hostname}"
    others = {f: t for f, t in already.items() if ours not in t}
    if others:
        # Seen live: the client refuses a second organization ("not currently
        # a supported operation"), so this is never done on the user's behalf.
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
    folder = state.home() / "installs" / name
    path = download(package, folder)
    script, command = _script(path, f"{name}.conf", hostname)
    result = {
        "computer": this_computer(),
        "package": f"{package['name']} {package['version']}",
        "checksum": "matches the published SHA-256",
        "controller": ours,
    }
    if not run:
        result.update(installed=False, run_this_with_admin_rights=_manual(command))
        return result
    ran, output = _run_elevated(command)
    if not ran:
        result.update(
            installed=False,
            reason="Could not show an admin prompt from here.",
            run_this_with_admin_rights=_manual(command),
            next="Have the user run that command, then call enroll_this_device.",
        )
        return result
    result.update(installed=True, next=f"Call enroll_this_device('{name}') to approve this computer.")
    if output:
        result["installer_output"] = output
    return result


def _manual(command: list[str]) -> str:
    if platform.system() == "Windows":
        return "In an Administrator PowerShell: " + " ".join(command)
    return "sudo " + " ".join(command)


# -- approving this computer -----------------------------------------------------------


def local_device_id(hostname: str) -> str | None:
    for folder in _device_id_dirs():
        try:
            text = (folder / f"{hostname}.device-id").read_text().strip()
            if text:
                return text
        except OSError:
            continue
    return None


def _is_controller(device: dict) -> bool:
    return bool(device.get("controller_id")) or "controller" in str(device.get("device_os", "")).lower()


def enroll(ctl: Controller, hostname: str, wait_seconds: int = 40) -> dict:
    """Approve this computer on the controller and assign it to the signed-in admin."""
    me = ctl.me()
    deadline = time.monotonic() + max(0, min(wait_seconds, 50))
    this_host = socket.gethostname().split(".")[0].lower()
    device = None
    how = ""
    while True:
        devices = (ctl.get("/device") or {}).get("devices") or {}
        device_id = local_device_id(hostname)
        if device_id and device_id in devices:
            device, how = devices[device_id], "matched by this computer's device id"
        else:
            pending = [
                d for d in devices.values()
                if d.get("state") == "pending" and not _is_controller(d)
                and str(d.get("name", "")).split(".")[0].lower() == this_host
            ]
            if len(pending) == 1:
                device, how = pending[0], "matched by this computer's name among pending devices"
        if device or time.monotonic() >= deadline:
            break
        time.sleep(4)

    if not device:
        return {
            "enrolled": False,
            "reason": (
                "This computer has not shown up on the controller yet. The client may still be "
                "starting, or it may be waiting for a sign-in in its own window."
            ),
            "next": "Call enroll_this_device again in a minute, or use list_devices to find it.",
        }
    if _is_controller(device):
        return {"enrolled": False, "reason": "The matching device is a controller; refusing to assign it to a user."}

    steps = []
    if device.get("state") != "accepted":
        ctl.post("/device/state", {"devices": [{"id": device["id"], "state": "accepted"}]})
        steps.append("approved")
    if me.get("id") and device.get("assigned_to_user") != me["id"]:
        ctl.post("/device/assign", {"device_id": device["id"], "user_id": me["id"]})
        steps.append(f"assigned to {me.get('email') or 'the admin'}")
    deployment = _deployment_for(hostname)
    if deployment and steps:
        state.log_change(
            deployment,
            {
                "by": ctl.email,
                "reason": "enroll this computer",
                "applied": [f"Device '{device.get('name')}' {' and '.join(steps)}"],
            },
        )
    return {
        "enrolled": True,
        "device": device.get("name"),
        "device_id": device["id"],
        "how_found": how,
        "did": steps or ["nothing; it was already approved and assigned"],
        "next": "The tunnel comes up within a minute. check_access can confirm what this user can reach.",
    }


def _deployment_for(hostname: str) -> str | None:
    for name in state.list_names():
        if state.load(name).get("hostname") == hostname:
            return name
    return None
