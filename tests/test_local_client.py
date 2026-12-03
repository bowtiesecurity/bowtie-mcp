"""Installing the client on this computer: what is downloaded, how it is
proven to be Bowtie's, and what runs with administrator rights."""

import base64
import hashlib
import http.server
import json
import os
import platform
import shutil
import socket
import subprocess
import threading
import time

import httpx
import pytest
from fake_controller import CONTROLLER_DEVICE_ID, LAPTOP_ID, LAPTOP_KEY

from bowtie_mcp import local_client, state


@pytest.fixture
def downloads(monkeypatch):
    """Stand in for the public download service."""
    body = b"pretend installer bytes"
    served = {"body": body, "sha": hashlib.sha256(body).hexdigest(), "requests": [], "name": "Bowtie.pkg"}

    def handle(request: httpx.Request) -> httpx.Response:
        served["requests"].append(request)
        path = request.url.path
        if path.endswith("/latest/"):
            return httpx.Response(200, json={"id": 7, "name": served["name"], "version": "26.11.003", "checksum": served["sha"]})
        if path.endswith("/download/"):
            return httpx.Response(200, content=served["body"])
        if path.endswith("/package/"):
            return httpx.Response(200, json=[
                {"id": 7, "name": "bowtie-service_amd64.deb", "package_type": "deb"},
                {"id": 8, "name": "bowtie-core_amd64.deb", "package_type": "deb", "version": "26.11.003", "checksum": served["sha"]},
            ])
        return httpx.Response(404)

    real = httpx.Client

    def patched(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handle)
        return real(*args, **kwargs)

    monkeypatch.setattr(local_client.httpx, "Client", patched)
    return served


@pytest.fixture
def mac(monkeypatch, tmp_path, downloads):
    """A Mac with no client yet, a signature check that passes, and an
    administrator step that records what it was asked to run."""
    monkeypatch.setattr(local_client, "config_dir", lambda: tmp_path / "configuration")
    monkeypatch.setattr(local_client.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(local_client, "verify_publisher", lambda path, want, data=None: "signed with Bowtie's Apple Developer ID")
    ran = []
    monkeypatch.setattr(local_client, "_run_elevated", lambda command: ran.append(command) or (True, ""))
    return ran


# -- the download ------------------------------------------------------------------


def test_download_is_checked_against_the_published_checksum(downloads, tmp_path):
    package = local_client.latest_package({"os": "macos", "type": "pkg"})
    path = local_client.download(package, tmp_path)
    assert path.read_bytes() == downloads["body"]


def test_a_tampered_download_is_deleted_and_nothing_is_left_behind(downloads, tmp_path):
    package = local_client.latest_package({"os": "macos", "type": "pkg"})
    downloads["body"] = b"something else"
    with pytest.raises(local_client.ClientError, match="did not match its published checksum"):
        local_client.download(package, tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_an_oversized_download_is_stopped_and_removed(downloads, tmp_path, monkeypatch):
    package = local_client.latest_package({"os": "macos", "type": "pkg"})
    monkeypatch.setattr(local_client, "MAX_PACKAGE_BYTES", 5)
    with pytest.raises(local_client.ClientError, match="larger than any Bowtie installer"):
        local_client.download(package, tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_download_requests_carry_nothing_about_the_customer(downloads, tmp_path):
    local_client.download(local_client.latest_package({"os": "macos", "type": "pkg"}), tmp_path)
    for request in downloads["requests"]:
        assert request.headers["user-agent"] == "bowtie-mcp"
        assert "cookie" not in request.headers and "authorization" not in request.headers
        assert set(request.url.params.keys()) <= {"operating_system", "package_type"}


def test_headless_linux_picks_the_core_package(downloads):
    package = local_client.latest_package({"os": "linux", "type": "deb"}, headless=True)
    assert package["name"] == "bowtie-core_amd64.deb"


@pytest.mark.parametrize("name", [
    'Bowtie";id;".pkg', "Bowtie$(id).pkg", "Bowtie`id`.pkg", "../../etc/cron.d/x.pkg", "Bowtie .pkg", "Bowtie.pkg.sh", "",
])
def test_an_installer_name_that_could_carry_a_command_is_refused(downloads, name):
    downloads["name"] = name
    with pytest.raises(local_client.ClientError, match="not accepted"):
        local_client.latest_package({"os": "macos", "type": "pkg"})
    assert not [r for r in downloads["requests"] if r.url.path.endswith("/download/")]


def test_a_checksum_that_is_not_a_checksum_is_refused(downloads):
    downloads["sha"] = "abc'; rm -rf /"
    with pytest.raises(local_client.ClientError, match="not accepted"):
        local_client.latest_package({"os": "macos", "type": "pkg"})


# -- where the download service may send us ---------------------------------------------


def _service(monkeypatch, handle):
    asked = []

    def record(request):
        asked.append(str(request.url))
        return handle(request)

    real = httpx.Client
    monkeypatch.setattr(local_client.httpx, "Client",
                        lambda *a, **k: real(*a, **{**k, "transport": httpx.MockTransport(record)}))
    return asked


PACKAGE = {"id": 7, "name": "Bowtie.pkg", "version": "1", "sha256": hashlib.sha256(b"x").hexdigest()}


@pytest.mark.parametrize("location", [
    "https://evil.example.com/Bowtie.pkg",
    "http://bowtie-os-artifacts.s3.amazonaws.com/Bowtie.pkg",       # not HTTPS
    "https://bowtie-os-artifacts.s3.amazonaws.com.evil.example/x",  # a look-alike name
    "https://169.254.169.254/latest/meta-data/",                     # an address inside the user's network
    "https://user@api.bowtie.works/x",
    "https://api.bowtie.works:8443/x",
])
def test_a_redirect_away_from_bowties_hosts_is_not_followed(monkeypatch, tmp_path, location):
    asked = _service(monkeypatch, lambda request: httpx.Response(302, headers={"location": location}))
    with pytest.raises(local_client.ClientError, match="not Bowtie's"):
        local_client.download(PACKAGE, tmp_path)
    assert len(asked) == 1 and list(tmp_path.iterdir()) == []  # nothing was requested there


def test_a_redirect_to_bowties_own_storage_is_followed(monkeypatch, tmp_path):
    def handle(request):
        if request.url.host == "api.bowtie.works":
            return httpx.Response(302, headers={"location": "https://bowtie-os-artifacts.s3.amazonaws.com/Bowtie.pkg?sig=1"})
        return httpx.Response(200, content=b"x")

    asked = _service(monkeypatch, handle)
    assert local_client.download(PACKAGE, tmp_path).read_bytes() == b"x"
    assert [httpx.URL(url).host for url in asked] == ["api.bowtie.works", "bowtie-os-artifacts.s3.amazonaws.com"]


def test_an_endless_chain_of_redirects_stops(monkeypatch, tmp_path):
    asked = _service(monkeypatch, lambda request: httpx.Response(302, headers={"location": "https://api.bowtie.works/again"}))
    with pytest.raises(local_client.ClientError, match="too many times"):
        local_client.download(PACKAGE, tmp_path)
    assert len(asked) == 5


def test_a_compressed_answer_is_refused(monkeypatch, tmp_path):
    _service(monkeypatch, lambda request: httpx.Response(200, content=b"x", headers={"content-encoding": "gzip"}))
    with pytest.raises(local_client.ClientError, match="compressed"):
        local_client.download(PACKAGE, tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_an_oversized_answer_about_packages_is_refused(monkeypatch):
    monkeypatch.setattr(local_client, "MAX_ANSWER_BYTES", 10)
    _service(monkeypatch, lambda request: httpx.Response(200, content=b"[" + b"1," * 50 + b"1]"))
    with pytest.raises(local_client.ClientError, match="too large"):
        local_client.latest_package({"os": "macos", "type": "pkg"})


def test_a_download_that_outlives_its_time_is_stopped_and_removed(monkeypatch, tmp_path):
    _service(monkeypatch, lambda request: httpx.Response(200, content=b"x" * 10))
    monkeypatch.setattr(local_client, "DOWNLOAD_SECONDS", -1)
    with pytest.raises(local_client.ClientError, match="too long"):
        local_client.download(PACKAGE, tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_requests_to_the_download_service_refuse_compression_and_do_not_follow_redirects_themselves():
    with local_client._http() as http:
        assert http.follow_redirects is False and http.headers["accept-encoding"] == "identity"


# -- which Controller this computer already belongs to -------------------------------------


def test_another_controller_is_told_apart_exactly_not_by_how_its_name_starts(mac, downloads, tmp_path):
    conf = tmp_path / "configuration"
    conf.mkdir()
    # A different Controller whose address merely begins with ours.
    (conf / "work.conf").write_text('entrypoint = [ "https://bowtie.example.com.evil.example" ]\n')
    result = local_client.install("acme", "bowtie.example.com")
    assert result["installed"] is False and mac == [] and downloads["requests"] == []
    assert result["existing_configuration"] == {"work.conf": ["https://bowtie.example.com.evil.example"]}


OURS = 'entrypoint = [ "https://bowtie.example.com" ]\n'

# Configuration that might already be on a computer, and whether it is what
# these tools would have written for bowtie.example.com. Only that is accepted.
CONFIGURATIONS = [
    (OURS, True),
    ('entrypoint = [ "https://bowtie.example.com/" ]\n', True),
    ('entrypoint=["https://bowtie.example.com"]', True),
    ('# kept by IT\n\nentrypoint = [ "https://bowtie.example.com", ]\r\n', True),
    ('entrypoint = [ "https://BOWTIE.example.com" ]\n', False),
    ('entrypoint = [ "https://bowtie.example.com.evil.example" ]\n', False),
    ('entrypoint = [ "https://other.example.org" ]\n', False),
    ('entrypoint = [ "https://bowtie.example.com", "https://other.example.org" ]\n', False),
    ("entrypoint = [ 'https://bowtie.example.com' ]\n", False),
    ('entrypoint = [ "http://bowtie.example.com" ]\n', False),
    ('entrypoint = [ "https://bowtie.example.com:8443" ]\n', False),
    # The same Controller, said in ways a line-by-line reading would get wrong.
    ('entrypoint = [\n  "https://bowtie.example.com"\n]\n', False),
    ('entrypoint = [ "https://bowtie.example.com" ] # mine\n', False),
    ('entrypoint = [ "https://\\u0062owtie.example.com" ]\n', False),
    ('entrypoint = [ """https://other.example.org""" ]\n', False),
    # Our line, and something else as well.
    (OURS + 'metrics_socket_address = "127.0.0.1:9"\n', False),
    (OURS + OURS, False),
    (OURS + '[extra]\nentrypoint = [ "https://other.example.org" ]\n', False),
    ("", False),
    ("# nothing here\n", False),
    ("entrypoint = [ not toml", False),
]


def _shell_rule(folder, host="bowtie.example.com", conf_name="acme.conf"):
    """The administrator step's own check, run on a folder of our choosing. 0 means nothing there stands in the way."""
    program = "set -eu\nconfdir=$1; host=$2; confname=$3\n" + local_client._UNIX_CONF_CHECK + "\nexit 0\n"
    return subprocess.run(["/bin/sh", "-c", program, "check", str(folder), host, conf_name], capture_output=True, text=True)


@pytest.fixture
def folder(tmp_path, monkeypatch):
    """A client configuration folder, seen by these tools and by the administrator step's check alike."""
    conf = tmp_path / "configuration"
    conf.mkdir()
    monkeypatch.setattr(local_client, "config_dir", lambda: conf)
    return conf


def _stands_in_the_way(folder) -> bool:
    ours = local_client.other_configuration("acme.conf", "bowtie.example.com")
    theirs = _shell_rule(folder).returncode
    assert theirs in (0, 67) and (theirs == 67) == bool(ours), (ours, theirs)   # the two always agree
    return bool(ours)


@pytest.mark.parametrize("text, ours", CONFIGURATIONS)
def test_the_file_these_tools_write_is_accepted_only_exactly_as_they_write_it(folder, text, ours):
    assert local_client.written_for(text, "bowtie.example.com") is ours
    (folder / "acme.conf").write_bytes(text.encode())
    assert _stands_in_the_way(folder) is not ours


SET_UP_IN_THE_CLIENTS_OWN_WINDOW = (
    "# Bowtie autogenerated\n#\n# This file has been auto-generated from user preferences entered via the\n"
    "# Bowtie GUI.  Do not manually edit directly.\n\n"
    'entrypoint = [ "https://{host}/" ]\n'
)
TUNING = "StateLogRows = 0\nStoreMaximumTunnelStatsRows = 0\n"   # settings a real client carried, naming no Controller

# Whole folders: each file the client would read, and whether these tools may go ahead.
FOLDERS = [
    ({}, True),
    ({"acme.conf": OURS, "acme.conf.bowtie-saved": OURS}, True),                      # our own earlier install
    ({"_disarm.conf": TUNING, "_disarm.conf.bowtie-saved": TUNING}, True),
    # Set up through the client's own window, which keeps its Controller in a .toml file.
    ({"dcc7c0b9-f188-4647-9a52-e32136d3d421.toml": SET_UP_IN_THE_CLIENTS_OWN_WINDOW.format(host="other.example.org")}, False),
    # The same Controller, already in another file: a second file would be a second organization.
    ({"dcc7c0b9-f188-4647-9a52-e32136d3d421.toml": SET_UP_IN_THE_CLIENTS_OWN_WINDOW.format(host="bowtie.example.com")}, False),
    ({"work.conf": OURS}, False),
    ({"acme.conf": OURS, "work.toml": 'entrypoint = [ "https://other.example.org" ]\n'}, False),
    ({"tuning.toml": TUNING + 'Entrypoint = [ "https://other.example.org" ]\n'}, False),      # the other spelling the client accepts
    ({"tuning.toml": TUNING + '"entry\\u0070oint" = [ "https://other.example.org" ]\n'}, False),  # spelled with an escape
    ({"tuning.toml": TUNING + "LogDirectory = 'C:\\logs'\n"}, False),                    # a backslash: could not be checked
    # What the client does not read.
    ({"notes.txt": 'entrypoint = [ "https://other.example.org" ]\n'}, True),
    ({".hidden.conf": 'entrypoint = [ "https://other.example.org" ]\n'}, True),
    ({"old.toml.bowtie": 'entrypoint = [ "https://other.example.org" ]\n'}, True),
    # Its saved copies: read only when the original is gone, and then put back.
    ({"acme.conf": OURS, "acme.conf.bowtie-saved": 'entrypoint = [ "https://other.example.org" ]\n'}, True),
    ({"gone.conf.bowtie-saved": 'entrypoint = [ "https://other.example.org" ]\n'}, False),
    ({"acme.conf.bowtie-saved": OURS}, True),
    ({"acme.conf.bowtie-saved": OURS + TUNING}, False),
    ({"plain": 'entrypoint = [ "https://other.example.org" ]\n', "plain.bowtie-saved": TUNING}, False),
    ({"plain": TUNING, "plain.bowtie-saved": 'entrypoint = [ "https://other.example.org" ]\n'}, True),
]


@pytest.mark.parametrize("files, go_ahead", FOLDERS)
def test_every_file_the_client_would_read_is_looked_at_and_both_checks_agree(folder, files, go_ahead):
    for name, text in files.items():
        (folder / name).write_bytes(text.encode())
    assert _stands_in_the_way(folder) is not go_ahead


def test_a_computer_set_up_in_the_clients_own_window_is_left_alone(mac, downloads, folder):
    (folder / "dcc7c0b9-f188-4647-9a52-e32136d3d421.toml").write_text(
        SET_UP_IN_THE_CLIENTS_OWN_WINDOW.format(host="other.example.org"))
    result = local_client.install("acme", "bowtie.example.com")
    assert result["installed"] is False and mac == [] and downloads["requests"] == []
    assert result["existing_configuration"] == {"dcc7c0b9-f188-4647-9a52-e32136d3d421.toml": ["https://other.example.org"]}
    assert "already set up" in result["reason"]


def test_a_configuration_that_is_a_link_or_not_a_file_is_not_accepted(mac, downloads, folder, tmp_path):
    (tmp_path / "elsewhere").write_text(OURS)
    (folder / "acme.conf").symlink_to(tmp_path / "elsewhere")
    assert _stands_in_the_way(folder) is True
    assert local_client.other_configuration("acme.conf", "bowtie.example.com") == {"acme.conf": ["(not a plain file)"]}
    (folder / "acme.conf").unlink()
    (folder / "acme.conf").mkdir()
    assert _stands_in_the_way(folder) is True
    assert local_client.install("acme", "bowtie.example.com")["installed"] is False and mac == []


def test_settings_that_name_no_controller_do_not_stop_an_install(mac, downloads, folder):
    (folder / "_disarm.conf").write_text(TUNING)
    assert local_client.install("acme", "bowtie.example.com")["installed"] is True


def test_the_same_controller_set_up_by_hand_in_another_form_is_left_alone(mac, downloads, folder):
    (folder / "acme.conf").write_text(OURS + 'log_level = "debug"\n')
    result = local_client.install("acme", "bowtie.example.com")
    assert result["installed"] is False and mac == [] and downloads["requests"] == []
    assert result["existing_configuration"] == {"acme.conf": ["https://bowtie.example.com"]}
    assert "set up by hand" in result["reason"] and "enroll_this_device" in result["next"]


def test_a_configuration_that_cannot_be_understood_counts_as_another_controller(mac, downloads, tmp_path):
    conf = tmp_path / "configuration"
    conf.mkdir()
    (conf / "odd.conf").write_text("entrypoint = [ not toml")
    assert local_client.install("acme", "bowtie.example.com")["installed"] is False and mac == []


def test_when_the_configuration_cannot_be_read_the_administrator_step_decides(mac, downloads, monkeypatch):
    monkeypatch.setattr(local_client, "other_configuration", lambda conf_name, hostname: None)

    def refuse(command):
        raise local_client._SetUpElsewhere("elsewhere")

    monkeypatch.setattr(local_client, "_run_elevated", refuse)
    result = local_client.install("acme", "bowtie.example.com")
    assert result["installed"] is False and "already set up" in result["reason"]
    assert not list((state.home() / "installs" / "acme").iterdir())


def _program_with_config(tmp_path, text, file="other.conf"):
    """The fixed program with its configuration folder moved to a temporary place, run up to its first check."""
    folder = tmp_path / "etc"
    folder.mkdir(exist_ok=True)
    (folder / file).write_text(text)
    program = local_client._UNIX_HELPER.replace("confdir=/etc/bowtie/configuration", f"confdir={folder}")
    return subprocess.run(["/bin/sh", "-c", program, "bowtie-install", "pkg", "/nonexistent", "0" * 64, "acme.conf",
                           "bowtie.example.com", "T", FPR, ""], capture_output=True, text=True)


@pytest.mark.parametrize("text, code", [
    ('entrypoint = [ "https://other.example.org" ]\n', 67),
    ('entrypoint = [ "https://bowtie.example.com.evil.example" ]\n', 67),
    ('entrypoint = [ "https://bowtie.example.com", "https://other.example.org" ]\n', 67),
    ("entrypoint = [ 'http://bowtie.example.com' ]\n", 67),
])
def test_the_fixed_program_itself_refuses_a_computer_set_up_elsewhere(tmp_path, text, code):
    done = _program_with_config(tmp_path, text)
    assert done.returncode == code and "already set up" in done.stderr


def test_the_windows_step_applies_the_same_rule_and_puts_configuration_back_on_any_failure():
    program = local_client._WINDOWS_HELPER
    # Read strictly, one line that is ours, compared whole.
    assert "ReadAllBytes" in program and "$lines.Count -ne 1" in program
    assert "$m.Groups[1].Value -cne $wantUrl" in program and "https?://" not in program
    # Every file the client reads, not only .conf, and its saved copies.
    assert "'*.toml'" in program and "'*.conf'" in program and "'*.bowtie-saved'" in program
    assert ".Contains('entrypoint')" in program
    # Starting the installer is inside the same guarded block as its result.
    guarded = program[program.index("$installed = $false"):program.index("if (-not $installed)")]
    assert "Set-Content" in guarded and "Start-Process" in guarded and "catch" in guarded
    restore = program[program.index("if (-not $installed)"):]
    assert "Copy-Item -LiteralPath $before" in restore and "exit 70" in restore


def test_the_fixed_program_accepts_its_own_controller_and_goes_on_to_check_the_file(tmp_path):
    done = _program_with_config(tmp_path, 'entrypoint = [ "https://bowtie.example.com/" ]\n', "acme.conf")
    assert done.returncode not in (0, 64, 67)  # past the configuration check; the missing file stops it next


# -- one install at a time ---------------------------------------------------------------------


def _locked(tmp_path, body, *args):
    """The administrator step's lock, on a lock file of our own."""
    program = local_client._UNIX_LOCKED.replace("lock=/var/run/bowtie-mcp-install.lock", f"lock={tmp_path / 'install.lock'}")
    assert program != local_client._UNIX_LOCKED
    return ["/bin/sh", "-c", program, "bowtie-install", body, *args]


def test_two_installs_on_one_computer_do_not_overlap(tmp_path):
    started, finish = tmp_path / "started", tmp_path / "finish"
    # One install is inside its administrator step: past its checks, not yet done.
    first = subprocess.Popen(_locked(tmp_path, 'touch "$1"; while [ ! -e "$2" ]; do sleep 0.1; done', str(started), str(finish)))
    try:
        for _ in range(100):
            if started.exists():
                break
            time.sleep(0.05)
        assert started.exists()
        # Another, for another Controller, starts meanwhile. It is the real program, and it does not get as far as its first check.
        (tmp_path / "etc").mkdir()
        helper = local_client._UNIX_HELPER.replace("confdir=/etc/bowtie/configuration", f"confdir={tmp_path / 'etc'}")
        second = _locked(tmp_path, helper, "pkg", "/nonexistent", "0" * 64, "other.conf", "other.example.org", "T", FPR, "")
        assert subprocess.run(second, capture_output=True, text=True).returncode == 75
        assert list((tmp_path / "etc").iterdir()) == []
    finally:
        finish.touch()
        first.wait(timeout=10)
    # With the first one finished the lock is free: the program runs, and stops where it should, at the missing file.
    done = subprocess.run(second, capture_output=True, text=True)
    assert done.returncode not in (0, 64, 67, 75) and "No such file" in done.stderr


def test_the_lock_passes_the_programs_own_answer_through(tmp_path):
    assert subprocess.run(_locked(tmp_path, "exit 67")).returncode == 67
    assert subprocess.run(_locked(tmp_path, 'test "$1" = pkg && test "$2" = "a b"', "pkg", "a b")).returncode == 0


def test_an_install_that_meets_another_one_says_so(monkeypatch):
    monkeypatch.setattr(local_client.platform, "system", lambda: "Linux")
    monkeypatch.setattr(local_client.os, "geteuid", lambda: 0)
    monkeypatch.setattr(local_client.subprocess, "run",
                        lambda command, **kwargs: subprocess.CompletedProcess(command, 75, "", ""))
    with pytest.raises(local_client.ClientError, match="Another install of the Bowtie client is running"):
        local_client._run_elevated(["/bin/sh", "-c", "x"])


def test_every_install_goes_through_the_lock():
    command = local_client._unix_command("deb", local_client.Path("/x/b.deb"), "0" * 64, "acme.conf", "bowtie.example.com")
    assert command[:5] == ["/bin/sh", "-c", local_client._UNIX_LOCKED, "bowtie-install", local_client._UNIX_HELPER]
    assert "/var/run/bowtie-mcp-install.lock" in local_client._UNIX_LOCKED
    windows = local_client._WINDOWS_HELPER
    assert windows.index("Global\\bowtie-mcp-install") < windows.index("$confDir = ") and "exit 75" in windows


def test_only_an_rpm_install_carries_the_release_key_to_the_administrator_step():
    command = local_client._unix_command("rpm", local_client.Path("/x/bowtie.rpm"), "0" * 64, "acme.conf", "bowtie.example.com")
    assert command[-2] == FPR and "BEGIN PGP PUBLIC KEY BLOCK" in command[-1]
    assert local_client._unix_command("deb", local_client.Path("/x/b.deb"), "0" * 64, "acme.conf", "bowtie.example.com")[-1] == ""


# -- the administrator step ---------------------------------------------------------


def test_config_file_points_the_client_at_the_controller():
    assert local_client.config_text("bowtie.example.com") == 'entrypoint = [ "https://bowtie.example.com" ]\n'


def test_the_administrator_step_is_one_fixed_program_with_values_passed_as_data(mac, downloads):
    result = local_client.install("acme", "bowtie.example.com")
    assert result["installed"] is True and result["publisher"].startswith("signed with Bowtie")
    assert result["computer"] == local_client.this_computer() and "installer_output" not in result
    (command,) = mac
    # the lock, then the fixed program it runs, then the values
    assert command[:5] == ["/bin/sh", "-c", local_client._UNIX_LOCKED, "bowtie-install", local_client._UNIX_HELPER]
    kind, path, sha, conf, host, team, fingerprint, key = command[5:]
    assert (kind, sha, conf, host, team) == ("pkg", downloads["sha"], "acme.conf", "bowtie.example.com", local_client.MACOS_TEAM_ID)
    assert fingerprint == local_client.LINUX_KEY_FINGERPRINT.lower() and key == ""  # the key only travels with an RPM
    assert path.endswith("/installs/acme/Bowtie.pkg")
    # nothing about this install is written into the program text, and no script file is left on disk
    for program in (local_client._UNIX_HELPER, local_client._UNIX_LOCKED):
        assert "bowtie.example.com" not in program and "acme" not in program
    assert not list((state.home() / "installs" / "acme").iterdir())


FPR = local_client.LINUX_KEY_FINGERPRINT.lower()


def _run_program(*args, cwd=None):
    # Never the configuration of a Bowtie client that may be installed on the computer running the tests.
    program = local_client._UNIX_HELPER.replace("confdir=/etc/bowtie/configuration", "confdir=/nonexistent/bowtie")
    assert program != local_client._UNIX_HELPER
    return subprocess.run(["/bin/sh", "-c", program, "bowtie-install", *args], capture_output=True, text=True, cwd=cwd)


def test_the_fixed_program_parses_and_rechecks_what_it_is_given():
    assert subprocess.run(["/bin/sh", "-n", "-c", local_client._UNIX_HELPER]).returncode == 0
    # it refuses a host, file name, checksum, package type or fingerprint outside the expected form, before touching anything
    for bad in (["pkg", "/nonexistent", "0" * 64, "acme.conf", "host';id;'", "T", FPR, ""],
                ["pkg", "/nonexistent", "0" * 64, "../x.conf", "bowtie.example.com", "T", FPR, ""],
                ["pkg", "/nonexistent", "nothex", "acme.conf", "bowtie.example.com", "T", FPR, ""],
                ["exe", "/nonexistent", "0" * 64, "acme.conf", "bowtie.example.com", "T", FPR, ""],
                ["rpm", "/nonexistent", "0" * 64, "acme.conf", "bowtie.example.com", "T", "not-a-fingerprint", ""]):
        done = _run_program(*bad)
        assert done.returncode == 64, done.stderr
    # and it stops if the file is not the one that was checked (a missing file here)
    done = _run_program("pkg", "/nonexistent", "0" * 64, "acme.conf", "bowtie.example.com", "T", FPR, "")
    assert done.returncode not in (0, 64, 67)


def test_the_fixed_program_uses_only_system_tools_and_runs_nothing_it_was_handed():
    program = local_client._UNIX_HELPER
    assert "PATH=/usr/sbin:/usr/bin:/sbin:/bin" in program.splitlines()[2]
    assert "bowtie-cli" not in program and "/usr/local" not in program  # no client binary is run with these rights
    assert "bowtie-cli" not in local_client._WINDOWS_HELPER
    # the tools that grant the rights are named by full path
    assert "'System32\\WindowsPowerShell" in local_client._windows_command(local_client.Path("x.msi"), "0" * 64, "acme.conf", "bowtie.example.com")[4]
    assert local_client._powershell().lower().endswith("windowspowershell\\v1.0\\powershell.exe".replace("\\", local_client.os.sep))


def test_a_host_name_that_is_not_a_host_name_never_reaches_the_installer(mac, downloads):
    with pytest.raises(Exception, match="not a valid DNS hostname"):
        local_client.install("acme", "bowtie.example.com#';touch /tmp/x;'")
    assert mac == [] and downloads["requests"] == []


def test_an_installer_bowtie_did_not_sign_is_not_run(monkeypatch, downloads):
    # The signature check is not replaced here: the real one runs on bytes Bowtie never signed.
    ran = []
    monkeypatch.setattr(local_client, "_run_elevated", lambda command: ran.append(command) or (True, ""))
    monkeypatch.setattr(local_client, "config_dir", lambda: state.home() / "configuration")
    monkeypatch.setattr(local_client, "target", lambda: {"os": "macos", "type": "pkg"})
    real = httpx.Client
    body = downloads["body"]

    def handle(request):
        if request.url.path.endswith("/latest/"):
            return httpx.Response(200, json={"id": 7, "name": "Bowtie.pkg", "version": "1", "checksum": downloads["sha"]})
        return httpx.Response(200, content=body)

    monkeypatch.setattr(local_client.httpx, "Client", lambda *a, **k: real(*a, **{**k, "transport": httpx.MockTransport(handle)}))
    # "not signed" where the platform's checker exists, "could not be checked" where it does not
    with pytest.raises(local_client.ClientError, match="not signed by Bowtie|could not be checked"):
        local_client.install("acme", "bowtie.example.com")
    assert ran == [] and not list((state.home() / "installs" / "acme").iterdir())


def test_if_the_signature_cannot_be_checked_the_installer_is_refused(tmp_path, monkeypatch):
    def missing(*args, **kwargs):
        raise FileNotFoundError("pkgutil")

    monkeypatch.setattr(local_client.subprocess, "run", missing)
    package = tmp_path / "Bowtie.pkg"
    package.write_bytes(b"x")
    with pytest.raises(local_client.ClientError, match="could not be checked"):
        local_client.verify_publisher(package, {"os": "macos", "type": "pkg"})


def test_a_computer_already_set_up_elsewhere_is_left_alone(mac, downloads, tmp_path):
    conf = tmp_path / "configuration"
    conf.mkdir()
    (conf / "work.conf").write_text('entrypoint = [ "https://other.example.org" ]\n')
    result = local_client.install("acme", "bowtie.example.com")
    assert result["installed"] is False and "another controller" in result["reason"]
    assert "one organization at a time" in result["reason"]
    assert mac == [] and downloads["requests"] == []
    assert [p.name for p in conf.iterdir()] == ["work.conf"]


def test_when_no_admin_prompt_is_possible_the_user_is_sent_to_their_own_terminal(mac, monkeypatch):
    monkeypatch.setattr(local_client, "_run_elevated", lambda command: (False, ""))
    result = local_client.install("acme", "bowtie.example.com")
    assert result["installed"] is False
    assert "bowtie-mcp install-client acme" in result["next"] and "run_this_with_admin_rights" not in result


def test_the_windows_step_embeds_values_as_data_and_writes_no_script_file():
    command = local_client._windows_command(
        local_client.Path(r"C:\Users\A B\.bowtie-mcp\installs\acme\bowtie.msi"), "0" * 64, "acme.conf",
        "bowtie.example.com",
    )
    assert command[:4] == [local_client._powershell(), "-NoProfile", "-NonInteractive", "-Command"]
    encoded = command[4].split("'-EncodedCommand','")[1].split("'")[0]
    script = base64.b64decode(encoded).decode("utf-16-le")
    assert "@" not in script.replace("@(", "")  # every placeholder was filled
    for value in ("bowtie.example.com", "acme.conf", r"C:\Users\A B"):
        assert value not in script and base64.b64encode(value.encode()).decode() in script
    # only base64 characters ever sit between the launcher's quotes
    assert set(encoded) <= set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")


# -- the Windows installer carries Bowtie's signature ------------------------------------

# What PowerShell reports for Bowtie's published installer (26.11.003, read on a Windows laptop).
REAL_SIGNER = "BOWTIE WORKS, INC."
REAL_ISSUER = "GlobalSign GCC R45 EV CodeSigning CA 2020"


def _windows_reports(monkeypatch, *lines, code=0):
    asked = []

    def run(command, **kwargs):
        asked.append((command, kwargs))
        return subprocess.CompletedProcess(command, code, stdout="\r\n".join(lines) + "\r\n", stderr="")

    monkeypatch.setattr(local_client.subprocess, "run", run)
    return asked


def test_bowties_windows_installer_is_accepted(monkeypatch, tmp_path):
    asked = _windows_reports(monkeypatch, "Valid", REAL_SIGNER, REAL_ISSUER)
    package = tmp_path / "bowtie.msi"
    assert local_client.verify_publisher(package, {"os": "windows", "type": "msi"}).startswith("signed with Bowtie")
    command, kwargs = asked[0]
    # the file's path travels in the environment, never inside the command text
    assert str(package) not in " ".join(command) and kwargs["env"]["BOWTIE_MCP_FILE"] == str(package)


@pytest.mark.parametrize("lines", [
    ("NotSigned",),
    ("HashMismatch", REAL_SIGNER, REAL_ISSUER),
    ("Valid", "Not Bowtie Works, Inc.", REAL_ISSUER),
    ("Valid", "Bowtie Works, Inc. Holdings", REAL_ISSUER),
    ("Valid", REAL_SIGNER, "Some Other CA"),
    ("Valid", REAL_SIGNER, "NotGlobalSign CA"),
    ("Valid", REAL_SIGNER),
])
def test_a_windows_installer_signed_by_anyone_else_is_refused(monkeypatch, tmp_path, lines):
    _windows_reports(monkeypatch, *lines)
    with pytest.raises(local_client.ClientError, match="not signed by Bowtie"):
        local_client.verify_publisher(tmp_path / "bowtie.msi", {"os": "windows", "type": "msi"})


# -- Linux packages carry Bowtie's signature -------------------------------------------


def _ar(members: dict) -> bytes:
    out = b"!<arch>\n"
    for name, data in members.items():
        out += f"{name:<16}{'0':<12}{'0':<6}{'0':<6}{'100644':<8}{len(data):<10}`\n".encode() + data
        if len(data) % 2:
            out += b"\n"
    return out


GOOD_DEB = {"debian-binary": b"2.0\n", "control.tar.xz": b"CTRL", "data.tar.xz": b"DATA!", "_gpgorigin": b"SIG"}


def test_the_signed_part_of_a_debian_package_is_what_debsigs_covers():
    parts, signature = local_client._deb_signed_parts(_ar(GOOD_DEB))
    assert b"".join(parts) == b"2.0\nCTRLDATA!" and signature == b"SIG"


def test_a_debian_package_with_no_signature_is_refused():
    unsigned = {name: data for name, data in GOOD_DEB.items() if name != "_gpgorigin"}
    with pytest.raises(local_client.ClientError, match="no Bowtie signature"):
        local_client._deb_signed_parts(_ar(unsigned))
    with pytest.raises(local_client.ClientError, match="not in the form Bowtie publishes"):
        local_client._deb_signed_parts(b"not an archive at all")


def _ar_list(members: list) -> bytes:
    """An archive from (name, data) pairs, so a name can be repeated."""
    out = b"!<arch>\n"
    for name, data in members:
        out += f"{name:<16}{'0':<12}{'0':<6}{'0':<6}{'100644':<8}{len(data):<10}`\n".encode() + data
        if len(data) % 2:
            out += b"\n"
    return out


GOOD = list(GOOD_DEB.items())


@pytest.mark.parametrize("label, members", [
    # The package manager installs from the first data member; a verifier that kept the last one would check other bytes.
    ("a second data member after the signed one", GOOD[:3] + [("data.tar.xz", b"EVIL!")] + GOOD[3:]),
    ("a second data member before the signed one", GOOD[:2] + [("data.tar.xz", b"EVIL!")] + GOOD[2:]),
    ("a second control member", GOOD[:1] + [("control.tar.xz", b"EVIL")] + GOOD[1:]),
    ("two signatures under one name", GOOD + [("_gpgorigin", b"SIG2")]),
    ("an extra member that is not a signature", GOOD[:3] + [("extra.bin", b"x")] + GOOD[3:]),
    ("an ignored member before the control archive", GOOD[:1] + [("_ignored", b"x")] + GOOD[1:]),
    ("members out of order", [GOOD[0], GOOD[2], GOOD[1], GOOD[3]]),
    ("no format member first", GOOD[1:]),
    ("a name with a path in it", GOOD[:3] + [("_gpg/../x", b"x")] + GOOD[3:]),
    ("another format version", [("debian-binary", b"3.0\n")] + GOOD[1:]),
])
def test_a_debian_archive_the_package_manager_could_read_differently_is_refused(label, members):
    with pytest.raises(local_client.ClientError, match="not in the form Bowtie publishes"):
        local_client._deb_signed_parts(_ar_list(members))


def test_a_debian_archive_that_is_cut_short_or_padded_is_refused():
    good = _ar(GOOD_DEB)
    for broken in (good[:-2], good + b"trailing bytes that are not a member", good.replace(b"`\n", b"!!", 1)):
        with pytest.raises(local_client.ClientError, match="not in the form Bowtie publishes"):
            local_client._deb_signed_parts(broken)


def test_the_release_key_shipped_here_is_bowties(tmp_path):
    keyring = local_client._release_keyring(tmp_path)
    assert len(keyring.read_bytes()) > 500
    gpg = shutil.which("gpg")
    if gpg:
        shown = subprocess.run([gpg, "--show-keys", "--with-colons", str(keyring)], capture_output=True, text=True).stdout
        assert local_client.LINUX_KEY_FINGERPRINT in shown


# What `rpm -K -v` printed for Bowtie's published package (26.11.003) with an
# older and a newer rpm, copied from real runs: as published, with the key
# unknown, with one payload byte changed, and with the signature removed.
RPM_REPORTS = {
    "4.18 as published": (0, """
    Header V4 RSA/SHA256 Signature, key ID 3e2fab3a: OK
    Header SHA256 digest: OK
    Header SHA1 digest: OK
    Payload SHA256 digest: OK"""),
    "4.18 key unknown": (1, """
    Header V4 RSA/SHA256 Signature, key ID 3e2fab3a: NOKEY
    Header SHA256 digest: OK
    Header SHA1 digest: OK
    Payload SHA256 digest: OK"""),
    "4.18 tampered": (1, """
    Header V4 RSA/SHA256 Signature, key ID 3e2fab3a: OK
    Header SHA256 digest: OK
    Header SHA1 digest: OK
    Payload SHA256 digest: BAD (Expected ba2a8e0a != 52aebba4)
    RSA signature: NOTFOUND"""),
    "4.18 signature removed": (0, """
    Header SHA256 digest: OK
    Header SHA1 digest: OK
    Payload SHA256 digest: OK"""),
    "6.1 as published": (0, """
    Header OpenPGP V4 RSA/SHA256 signature, key fingerprint: 0e2427ffff26f303a7b9c9c83748d6633e2fab3a: OK
    Header SHA256 digest: OK
    Payload SHA256 digest: OK"""),
    "6.1 key unknown": (1, """
    Header OpenPGP DSA signature: NOTFOUND
    Header OpenPGP V4 RSA/SHA256 signature, key ID 3748d6633e2fab3a: NOKEY
    Header SHA256 digest: OK
    Payload SHA256 digest: OK"""),
    "6.1 tampered": (1, """
    Header OpenPGP V4 RSA/SHA256 signature, key fingerprint: 0e2427ffff26f303a7b9c9c83748d6633e2fab3a: OK
    Header SHA256 digest: OK
    Payload SHA256 digest: BAD (Expected ba2a8e0a != 52aebba4)"""),
    "6.1 signature removed": (1, """
    Header OpenPGP DSA signature: NOTFOUND
    Header OpenPGP RSA signature: NOTFOUND
    Header SHA256 digest: OK
    Payload SHA256 digest: OK"""),
}


@pytest.mark.parametrize("case", sorted(RPM_REPORTS))
def test_only_an_rpm_signed_by_bowtie_and_intact_is_accepted(case):
    code, report = RPM_REPORTS[case]
    assert local_client._rpm_signed_by_bowtie(code, report) is case.endswith("as published")


def test_an_rpm_signed_with_another_key_is_refused():
    report = "    Header V4 RSA/SHA256 Signature, key ID deadbeef: OK\n    Header SHA256 digest: OK"
    assert local_client._rpm_signed_by_bowtie(0, report) is False
    both = RPM_REPORTS["4.18 as published"][1] + "\n" + report
    assert local_client._rpm_signed_by_bowtie(0, both) is False


# -- which device is this computer ---------------------------------------------------

# Other tests are kept away from the real status interface (see conftest); these use it through a stand-in.
_REAL_LOCAL_PENDING_DEVICE = local_client.local_pending_device


# What a client waiting for approval answered on its local status interface
# (release 26.11.003 on Linux), with the id and key replaced.
def _waiting_client(device_id=LAPTOP_ID, key=LAPTOP_KEY, controller="https://bowtie.example.com/"):
    return {
        "pending_device": {"id": device_id, "name": "alice-laptop", "public_key": key, "public_key_type": "X25519",
                           "state": "pending", "device_os": "linux", "controller_id": None},
        "pending_entrypoints": [controller],
        "service_error": None,
    }


class _Status(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # the connection stays open after the answer, as the client's does

    def do_GET(self):
        said = self.server.said
        said["asked"].append(self.path)
        body = json.dumps(said["answer"]).encode()
        self.send_response(said["status"])
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if said["close"]:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def local_status(monkeypatch):
    """Something answering on this computer where the client's status
    interface would be, and what the operating system says about who it is."""
    monkeypatch.setattr(local_client, "local_pending_device", _REAL_LOCAL_PENDING_DEVICE)
    said = {"answer": _waiting_client(), "status": 200, "asked": [], "close": False, "proven": True, "checked": []}
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Status)
    server.said = said
    said["server"] = server
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(local_client, "STATUS_PORT", server.server_address[1])
    monkeypatch.setattr(local_client, "_held_by_the_service", lambda mine: said["checked"].append(mine) or said["proven"])
    yield said
    server.shutdown()
    server.server_close()


def test_the_client_on_this_computer_says_which_device_it_is(local_status):
    assert local_client.local_pending_device("bowtie.example.com") == {"id": LAPTOP_ID, "public_key": LAPTOP_KEY}
    assert local_status["asked"] == ["/organizations/states"]
    # The operating system was asked about the connection the answer came on.
    assert len(local_status["checked"]) == 1 and 0 < local_status["checked"][0] < 65536


def test_an_answer_the_system_does_not_tie_to_the_bowtie_service_is_not_believed(local_status):
    local_status["proven"] = False
    with pytest.raises(local_client.Unproven, match="does not show it to be the Bowtie service"):
        local_client.local_pending_device("bowtie.example.com")


def test_an_answer_on_a_connection_that_is_then_closed_cannot_be_checked_and_is_not_believed(local_status):
    local_status["close"] = True
    with pytest.raises(local_client.Unproven):
        local_client.local_pending_device("bowtie.example.com")
    assert local_status["checked"] == []


@pytest.mark.parametrize("change", [
    {"pending_entrypoints": ["https://other.example.org/"]},   # waiting on a different Controller
    {"pending_entrypoints": []},
    {"pending_device": {"id": "../../user", "public_key": LAPTOP_KEY}},
    {"pending_device": {"id": LAPTOP_ID, "public_key": "not a key"}},
    {"pending_device": {"id": LAPTOP_ID}},
])
def test_an_answer_that_is_not_a_device_waiting_on_this_controller_is_ignored(local_status, change):
    local_status["answer"] = {**_waiting_client(), **change}
    assert local_client.local_pending_device("bowtie.example.com") is None


def test_no_client_running_means_no_answer(local_status):
    local_status["answer"] = {**_waiting_client(), "pending_device": None}   # not waiting for approval
    assert local_client.local_pending_device("bowtie.example.com") is None
    local_status["answer"], local_status["status"] = ["unexpected"], 200
    assert local_client.local_pending_device("bowtie.example.com") is None
    local_status["answer"], local_status["status"] = _waiting_client(), 503
    assert local_client.local_pending_device("bowtie.example.com") is None
    assert local_status["checked"] == []  # nothing was there to act on, so nobody had to be identified
    local_status["server"].shutdown()
    local_status["server"].server_close()
    assert local_client.local_pending_device("bowtie.example.com") is None


def test_an_oversized_answer_on_the_status_port_is_ignored(local_status, monkeypatch):
    monkeypatch.setattr(local_client, "MAX_STATUS_BYTES", 20)
    assert local_client.local_pending_device("bowtie.example.com") is None


@pytest.mark.skipif(platform.system() not in ("Linux", "Darwin") or os.geteuid() == 0,
                    reason="needs an ordinary user on Linux or macOS")
def test_a_program_of_the_users_own_listening_on_the_port_is_not_the_bowtie_service(local_status, monkeypatch):
    # The real check, against a real listener that this test user owns: what
    # another program on the computer would be if it took the port.
    monkeypatch.undo()
    port = local_status["server"].server_address[1]
    monkeypatch.setattr(local_client, "STATUS_PORT", port)
    with socket.create_connection(("127.0.0.1", port)) as ours:
        ours.sendall(b"GET /organizations/states HTTP/1.1\r\nHost: x\r\n\r\n")
        assert ours.recv(65536)
        assert local_client._held_by_the_service(ours.getsockname()[1]) is False
    with pytest.raises(local_client.Unproven):
        local_client._client_status()


# /proc/net/tcp as Linux prints it. The status port here is 17133 (42ED) and our end is 54004 (D2F4).
_TCP_HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"


def _tcp_row(local="0100007F:42ED", remote="0100007F:D2F4", st="01", uid="0", inode="31337"):
    return f"   0: {local} {remote} {st} 00000000:00000000 02:000AFC2C 00000000 {uid:>5}        0 {inode} 2 ffff 20 4 30 10 -1\n"


def _listed(*rows):
    return [_TCP_HEADER + "".join(rows)]


def test_on_linux_the_far_end_must_be_a_live_socket_owned_by_root():
    held = local_client._linux_held_by_root
    assert held(_listed(_tcp_row()), 54004) is True
    # The client's own end of the same connection is listed too, and is not the far end.
    assert held(_listed(_tcp_row(), _tcp_row(local="0100007F:D2F4", remote="0100007F:42ED", uid="1000")), 54004) is True
    assert held(_listed(_tcp_row(uid="1000")), 54004) is False            # another user's program answered
    assert held(_listed(_tcp_row(uid="0", inode="0")), 54004) is False    # closed by whoever answered: listed as root, held by nobody
    assert held(_listed(_tcp_row(st="08")), 54004) is False               # no longer established
    assert held(_listed(_tcp_row(), _tcp_row(uid="1000")), 54004) is False
    assert held(_listed(_tcp_row(remote="0100007F:D2F5")), 54004) is False
    assert held(_listed(_tcp_row(local="0500A8C0:42ED", remote="0600A8C0:D2F4")), 54004) is False  # root, but another connection
    assert held(_listed(), 54004) is False and held([], 54004) is False
    mapped = "0000000000000000FFFF00000100007F"
    assert held(["", _TCP_HEADER + _tcp_row(local=f"{mapped}:42ED", remote=f"{mapped}:D2F4")], 54004) is True


# `netstat -anv -p tcp` as macOS 26 prints it, and as older releases did.
_NETSTAT_26 = """Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)          rxbytes      txbytes  rhiwat  shiwat          process:pid    state  options           gencnt    flags   flags1 usecnt rtncnt fltrs
tcp4       0      0  127.0.0.1.17133        127.0.0.1.58864        ESTABLISHED         3144          246  406976  146988   bowtie-service:78446  00182 00000004 0000000002beae72 00000081 01000800      2      0 000000
tcp4       0      0  127.0.0.1.58864        127.0.0.1.17133        ESTABLISHED          648         1494  408128  146988 Google Chrome He:9300   00102 00000008 0000000002beae71 00000080 04000800      2      0 000000
tcp4       0      0  127.0.0.1.17133        127.0.0.1.62543        ESTABLISHED          206     13625275  408256  146988       odd: name 7:4242  00182 00000004 000000000294fb15 00000081 01000800      2      0 000000
tcp4       0      0  127.0.0.1.17133        *.*                    LISTEN                 0            0  131072  131072   bowtie-service:78446  00180 00000006 0000000000000003 00000000 00000800      1      0 000000
"""
_NETSTAT_OLDER = """Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)      rhiwat  shiwat    pid   epid state  options
tcp4       0      0  127.0.0.1.17133        127.0.0.1.58864        ESTABLISHED  408300  146988    612      0 00102 00000004
tcp4       0      0  127.0.0.1.58864        127.0.0.1.17133        ESTABLISHED  408300  146988    977      0 00102 00000008
"""


def test_on_macos_the_process_holding_the_far_end_is_read_from_the_systems_list():
    owner = local_client._mac_owner
    assert owner(_NETSTAT_26, 58864) == 78446
    assert owner(_NETSTAT_26, 62543) == 4242          # a process name with spaces and colons
    assert owner(_NETSTAT_26, 17133) is None          # our own end is not the far end
    assert owner(_NETSTAT_26, 50000) is None
    assert owner(_NETSTAT_OLDER, 58864) == 612
    assert owner(_NETSTAT_26 + _NETSTAT_26.splitlines()[2] + "\n", 58864) is None   # listed twice: not taken
    assert owner("", 58864) is None


def test_on_macos_only_the_bowtie_service_running_as_the_system_counts(monkeypatch):
    said = {"ps": "    0     0 /usr/local/lib/bowtie/bowtie-service\n"}

    def run(command, **kwargs):
        text = _NETSTAT_26 if command[0].endswith("netstat") else said["ps"]
        return subprocess.CompletedProcess(command, 0, text, "")

    monkeypatch.setattr(local_client.subprocess, "run", run)
    assert local_client._mac_held_by_the_service(58864) is True
    said["ps"] = "  501   501 /usr/local/lib/bowtie/bowtie-service\n"      # the same program, started by a user
    assert local_client._mac_held_by_the_service(58864) is False
    said["ps"] = "  501     0 /sbin/ping\n"                                # a set-user-id program a user started
    assert local_client._mac_held_by_the_service(58864) is False
    said["ps"] = "    0     0 /usr/libexec/something-else\n"
    assert local_client._mac_held_by_the_service(58864) is False
    said["ps"] = ""
    assert local_client._mac_held_by_the_service(58864) is False


def test_on_windows_the_far_end_must_belong_to_the_bowtie_service_process(monkeypatch):
    seen = {}

    def run(command, **kwargs):
        seen.update(command=command, env=kwargs["env"])
        return subprocess.CompletedProcess(command, 0, seen.get("says", "held by the Bowtie service\r\n"), "")

    monkeypatch.setattr(local_client.subprocess, "run", run)
    assert local_client._windows_held_by_the_service(50123) is True
    assert seen["env"]["BOWTIE_MCP_OUR_PORT"] == "50123" and "50123" not in " ".join(seen["command"])
    query = seen["command"][-1]
    assert "Name=''bowtie''" in query and "LocalSystem" in query and "OwningProcess" in query and "Established" in query
    assert '"' not in query  # nothing in it for a command line to mangle
    seen["says"] = ""
    assert local_client._windows_held_by_the_service(50123) is False


def test_on_any_other_system_nothing_is_believed(monkeypatch):
    monkeypatch.setattr(local_client.platform, "system", lambda: "FreeBSD")
    assert local_client._held_by_the_service(50123) is False


def _this_computer_is(monkeypatch, device_id=LAPTOP_ID, key=LAPTOP_KEY):
    asked = []
    monkeypatch.setattr(local_client, "local_pending_device",
                        lambda hostname: asked.append(hostname) or {"id": device_id, "public_key": key})
    return asked


def test_this_computer_is_found_by_the_id_and_key_its_client_reports(ctl, fake, live, monkeypatch):
    asked = _this_computer_is(monkeypatch)
    found = local_client.find_this_device(ctl, live, wait_seconds=0)
    assert found["device"]["id"] == LAPTOP_ID
    assert asked == [state.load(live)["hostname"]]  # only a client waiting on this Controller counts
    assert not [call for call in fake.calls if call[0] == "POST" and "login" not in call[1]]  # looking changes nothing


def test_a_device_with_this_computers_name_but_another_identity_is_not_ours(ctl, fake, live, monkeypatch):
    # Someone else registered a device under this computer's name. This computer's
    # own client reports a different id, or the same id with a different key.
    monkeypatch.setattr(local_client.socket, "gethostname", lambda: "alice-laptop")
    _this_computer_is(monkeypatch, device_id="99999999-9999-4999-8999-999999999999")
    found = local_client.find_this_device(ctl, live, wait_seconds=0)
    assert "device" not in found and "does not list this computer" in found["reason"]
    _this_computer_is(monkeypatch, key="b3RoZXIta2V5LW5vdC1vbi10aGUtY29udHJvbGxlcjAwMDA=")
    assert "device" not in local_client.find_this_device(ctl, live, wait_seconds=0)


def test_when_the_answer_cannot_be_tied_to_the_bowtie_service_approval_is_left_to_a_person(ctl, fake, live, monkeypatch):
    def unproven(hostname):
        raise local_client.Unproven("Something on this computer answers on the Bowtie client's status port.")

    monkeypatch.setattr(local_client, "local_pending_device", unproven)
    found = local_client.find_this_device(ctl, live, wait_seconds=30)
    assert "device" not in found and "Nothing was approved" in found["reason"]
    assert "web console" in found["next"] and "Do not approve" in found["next"]
    assert not [call for call in fake.calls if call[0] == "POST" and "login" not in call[1]]


def test_without_a_waiting_client_nothing_is_guessed(ctl, fake, live, monkeypatch):
    monkeypatch.setattr(local_client.socket, "gethostname", lambda: "alice-laptop")
    found = local_client.find_this_device(ctl, live, wait_seconds=0)
    assert "device" not in found and "is not waiting for approval" in found["reason"]
    assert "web console" in found["next"]


def test_a_controller_is_never_taken_for_this_computer(ctl, fake, live, monkeypatch):
    fake.devices[CONTROLLER_DEVICE_ID]["public_key"] = LAPTOP_KEY
    fake.devices[CONTROLLER_DEVICE_ID]["state"] = "pending"
    _this_computer_is(monkeypatch, device_id=CONTROLLER_DEVICE_ID)
    assert "device" not in local_client.find_this_device(ctl, live, wait_seconds=0)


def test_a_device_that_is_no_longer_waiting_is_not_offered_for_approval(ctl, fake, live, monkeypatch):
    fake.devices[LAPTOP_ID]["state"] = "rejected"
    _this_computer_is(monkeypatch)
    assert "device" not in local_client.find_this_device(ctl, live, wait_seconds=0)
