"""Installing the client on this computer: what is downloaded, how it is
proven to be Bowtie's, and what runs with administrator rights."""

import base64
import hashlib
import shutil
import subprocess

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


def test_the_same_controller_written_another_way_is_still_the_same(mac, downloads, tmp_path):
    conf = tmp_path / "configuration"
    conf.mkdir()
    (conf / "acme.conf").write_text('entrypoint = [ "https://BOWTIE.example.com/" ]\n')
    assert local_client.install("acme", "bowtie.example.com")["installed"] is True


def test_a_configuration_that_cannot_be_understood_counts_as_another_controller(mac, downloads, tmp_path):
    conf = tmp_path / "configuration"
    conf.mkdir()
    (conf / "odd.conf").write_text("entrypoint = [ not toml")
    assert local_client.install("acme", "bowtie.example.com")["installed"] is False and mac == []


def test_when_the_configuration_cannot_be_read_the_administrator_step_decides(mac, downloads, monkeypatch):
    monkeypatch.setattr(local_client, "existing_controllers", lambda: None)

    def refuse(command):
        raise local_client._SetUpElsewhere("elsewhere")

    monkeypatch.setattr(local_client, "_run_elevated", refuse)
    result = local_client.install("acme", "bowtie.example.com")
    assert result["installed"] is False and "another controller" in result["reason"]
    assert not list((state.home() / "installs" / "acme").iterdir())


def _program_with_config(tmp_path, text):
    """The fixed program with its configuration folder moved to a temporary place, run up to its first check."""
    folder = tmp_path / "etc"
    folder.mkdir(exist_ok=True)
    (folder / "other.conf").write_text(text)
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
    assert done.returncode == code and "another Controller" in done.stderr


def test_the_fixed_program_accepts_its_own_controller_and_goes_on_to_check_the_file(tmp_path):
    done = _program_with_config(tmp_path, 'entrypoint = [ "https://bowtie.example.com/" ]\n')
    assert done.returncode not in (0, 64, 67)  # past the configuration check; the missing file stops it next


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
    assert command[:4] == ["/bin/sh", "-c", local_client._UNIX_HELPER, "bowtie-install"]
    kind, path, sha, conf, host, team, fingerprint, key = command[4:]
    assert (kind, sha, conf, host, team) == ("pkg", downloads["sha"], "acme.conf", "bowtie.example.com", local_client.MACOS_TEAM_ID)
    assert fingerprint == local_client.LINUX_KEY_FINGERPRINT.lower() and key == ""  # the key only travels with an RPM
    assert path.endswith("/installs/acme/Bowtie.pkg")
    # nothing about this install is written into the program text, and no script file is left on disk
    assert "bowtie.example.com" not in local_client._UNIX_HELPER and "acme" not in local_client._UNIX_HELPER
    assert not list((state.home() / "installs" / "acme").iterdir())


FPR = local_client.LINUX_KEY_FINGERPRINT.lower()


def _run_program(*args, cwd=None):
    return subprocess.run(["/bin/sh", "-c", local_client._UNIX_HELPER, "bowtie-install", *args],
                          capture_output=True, text=True, cwd=cwd)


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


@pytest.fixture
def local_status(monkeypatch):
    """Stand in for the client's status interface on this computer."""
    monkeypatch.setattr(local_client, "local_pending_device", _REAL_LOCAL_PENDING_DEVICE)
    said = {"answer": _waiting_client(), "status": 200, "asked": [], "options": []}

    def handle(request):
        said["asked"].append(str(request.url))
        if said["answer"] is None:
            raise httpx.ConnectError("refused")
        return httpx.Response(said["status"], json=said["answer"])

    real = httpx.Client

    def patched(*args, **kwargs):
        said["options"].append(kwargs)
        return real(*args, **{**kwargs, "transport": httpx.MockTransport(handle)})

    monkeypatch.setattr(local_client.httpx, "Client", patched)
    return said


def test_the_client_on_this_computer_says_which_device_it_is(local_status):
    assert local_client.local_pending_device("bowtie.example.com") == {"id": LAPTOP_ID, "public_key": LAPTOP_KEY}
    assert local_status["asked"] == ["http://127.0.0.1:17133/organizations/states"]
    assert local_status["options"][0]["trust_env"] is False  # never through a proxy


@pytest.mark.parametrize("change", [
    {"pending_entrypoints": ["https://other.example.org/"]},   # waiting on a different Controller
    {"pending_entrypoints": []},
    {"pending_device": None},                                  # not waiting for approval
    {"pending_device": {"id": "../../user", "public_key": LAPTOP_KEY}},
    {"pending_device": {"id": LAPTOP_ID, "public_key": "not a key"}},
    {"pending_device": {"id": LAPTOP_ID}},
])
def test_an_answer_that_is_not_a_device_waiting_on_this_controller_is_ignored(local_status, change):
    local_status["answer"] = {**_waiting_client(), **change}
    assert local_client.local_pending_device("bowtie.example.com") is None


def test_no_client_running_means_no_answer(local_status):
    local_status["answer"] = None
    assert local_client.local_pending_device("bowtie.example.com") is None
    local_status["answer"], local_status["status"] = ["unexpected"], 200
    assert local_client.local_pending_device("bowtie.example.com") is None
    local_status["answer"], local_status["status"] = _waiting_client(), 503
    assert local_client.local_pending_device("bowtie.example.com") is None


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
