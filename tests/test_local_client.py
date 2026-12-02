import hashlib

import httpx
import pytest
from fake_controller import ADMIN_ID, CONTROLLER_DEVICE_ID, LAPTOP_ID

from bowtie_mcp import local_client, state


@pytest.fixture
def downloads(monkeypatch):
    """Stand in for the public download service."""
    body = b"pretend installer bytes"
    served = {"body": body, "sha": hashlib.sha256(body).hexdigest(), "requests": []}

    def handle(request: httpx.Request) -> httpx.Response:
        served["requests"].append(request)
        path = request.url.path
        if path.endswith("/latest/"):
            return httpx.Response(200, json={"id": 7, "name": "Bowtie.pkg", "version": "26.11.003", "checksum": served["sha"]})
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


def test_download_is_checked_against_the_published_checksum(downloads, tmp_path):
    package = local_client.latest_package({"os": "macos", "type": "pkg"})
    path = local_client.download(package, tmp_path / "dl")
    assert path.read_bytes() == downloads["body"]


def test_a_tampered_download_is_deleted_and_nothing_runs(downloads, tmp_path):
    package = local_client.latest_package({"os": "macos", "type": "pkg"})
    downloads["body"] = b"something else"
    with pytest.raises(local_client.ClientError, match="did not match its published checksum"):
        local_client.download(package, tmp_path / "dl")
    assert not list((tmp_path / "dl").glob("*"))


def test_download_requests_carry_nothing_about_the_customer(downloads, tmp_path):
    local_client.download(local_client.latest_package({"os": "macos", "type": "pkg"}), tmp_path / "dl")
    for request in downloads["requests"]:
        assert request.headers["user-agent"] == "bowtie-mcp"
        assert "cookie" not in request.headers and "authorization" not in request.headers
        assert set(request.url.params.keys()) <= {"operating_system", "package_type"}


def test_headless_linux_picks_the_core_package(downloads):
    package = local_client.latest_package({"os": "linux", "type": "deb"}, headless=True)
    assert package["name"] == "bowtie-core_amd64.deb"


def test_config_file_points_the_client_at_the_controller():
    assert local_client.config_text("bowtie.example.com") == 'entrypoint = [ "https://bowtie.example.com" ]\n'


def test_a_computer_already_set_up_elsewhere_is_left_alone(downloads, monkeypatch, tmp_path):
    conf = tmp_path / "configuration"
    conf.mkdir()
    (conf / "work.conf").write_text('entrypoint = [ "https://other.example.org" ]\n')
    monkeypatch.setattr(local_client, "config_dir", lambda: conf)
    ran = []
    monkeypatch.setattr(local_client, "_run_elevated", lambda command: ran.append(command) or (True, ""))
    result = local_client.install("acme", "bowtie.example.com")
    assert result["installed"] is False and "another controller" in result["reason"]
    assert "one organization at a time" in result["reason"]
    assert ran == [] and downloads["requests"] == []
    assert [p.name for p in conf.iterdir()] == ["work.conf"]


def test_install_runs_one_elevated_script_that_writes_config_then_installs(downloads, monkeypatch, tmp_path):
    conf = tmp_path / "configuration"
    monkeypatch.setattr(local_client, "config_dir", lambda: conf)
    monkeypatch.setattr(local_client.platform, "system", lambda: "Darwin")
    ran = []
    monkeypatch.setattr(local_client, "_run_elevated", lambda command: ran.append(command) or (True, "ok"))
    result = local_client.install("acme", "bowtie.example.com")
    assert result["installed"] is True and result["checksum"] == "matches the published SHA-256"
    # the result names the computer that was changed, so a mix-up is visible
    assert result["computer"] == local_client.this_computer() and "Darwin" in result["computer"]
    (command,) = ran
    script = open(command[1]).read()
    assert 'entrypoint = [ "https://bowtie.example.com" ]' in script
    assert f'{conf}/acme.conf' in script
    assert script.index("entrypoint") < script.index("/usr/sbin/installer -pkg")


@pytest.mark.parametrize(
    "system, was_running, restart",
    [
        ("Darwin", "if launchctl print system/works.bowtie.bowtie-service >/dev/null 2>&1; then had=1",
         'if [ "$had" = 1 ]; then launchctl kickstart -k system/works.bowtie.bowtie-service; fi'),
        ("Windows", "$had = Get-Service -Name bowtie -ErrorAction SilentlyContinue",
         "if ($had) { Restart-Service -Name bowtie -Force }"),
        ("Linux", "if systemctl is-active --quiet bowtie-service.service; then had=1",
         'if [ "$had" = 1 ]; then systemctl restart bowtie-service.service; fi'),
    ],
)
def test_a_client_that_was_already_running_is_restarted_to_read_its_config(
    downloads, monkeypatch, tmp_path, system, was_running, restart
):
    # Seen live on Windows: the same version installed again leaves the client
    # running, and it only reads its configuration when it starts.
    conf = tmp_path / "configuration"
    monkeypatch.setattr(local_client, "config_dir", lambda: conf)
    monkeypatch.setattr(local_client.platform, "system", lambda: system)
    monkeypatch.setattr(local_client, "target", lambda: {"os": "macos", "type": "pkg"})
    ran = []
    monkeypatch.setattr(local_client, "_run_elevated", lambda command: ran.append(command) or (True, ""))
    assert local_client.install("acme", "bowtie.example.com")["installed"] is True
    script = open(ran[0][-1]).read()
    # noted before anything changes, acted on after the install
    assert script.index(was_running) < script.index("acme.conf") < script.index(restart)


def test_a_debian_install_refreshes_the_package_lists_first(downloads, monkeypatch, tmp_path):
    # Seen live on a fresh Ubuntu server: with no package lists the client's
    # dependencies are "not installable" and the install stops.
    monkeypatch.setattr(local_client, "config_dir", lambda: tmp_path / "configuration")
    monkeypatch.setattr(local_client.platform, "system", lambda: "Linux")
    monkeypatch.setattr(local_client, "target", lambda: {"os": "linux", "type": "deb"})
    ran = []
    monkeypatch.setattr(local_client, "_run_elevated", lambda command: ran.append(command) or (True, ""))
    assert local_client.install("acme", "bowtie.example.com", headless=True)["installed"] is True
    script = open(ran[0][-1]).read()
    assert script.index("apt-get update") < script.index("apt-get install -y")
    assert "bowtie-core_amd64.deb" in script


def test_when_no_admin_prompt_is_possible_the_command_is_handed_back(downloads, monkeypatch, tmp_path):
    monkeypatch.setattr(local_client, "config_dir", lambda: tmp_path / "configuration")
    monkeypatch.setattr(local_client.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(local_client, "_run_elevated", lambda command: (False, ""))
    result = local_client.install("acme", "bowtie.example.com")
    assert result["installed"] is False
    assert result["run_this_with_admin_rights"].startswith("sudo sh ")


# -- approving this computer -----------------------------------------------------------------


def test_enroll_approves_and_assigns_the_device_this_computer_reports(ctl, fake, live, monkeypatch):
    monkeypatch.setattr(local_client, "local_device_id", lambda host: LAPTOP_ID)
    result = local_client.enroll(ctl, fake.host, wait_seconds=0)
    assert result["enrolled"] is True and result["how_found"].startswith("matched by this computer's device id")
    assert fake.devices[LAPTOP_ID]["state"] == "accepted"
    assert fake.devices[LAPTOP_ID]["assigned_to_user"] == ADMIN_ID
    assert state.read_changes(live)[0]["reason"] == "enroll this computer"


def test_enroll_falls_back_to_this_computers_name_among_pending_devices(ctl, fake, monkeypatch):
    monkeypatch.setattr(local_client, "local_device_id", lambda host: None)
    monkeypatch.setattr(local_client.socket, "gethostname", lambda: "Alice-Laptop.local")
    assert local_client.enroll(ctl, fake.host, wait_seconds=0)["enrolled"] is True


def test_enroll_does_nothing_when_this_computer_is_not_there_yet(ctl, fake, monkeypatch):
    monkeypatch.setattr(local_client, "local_device_id", lambda host: None)
    monkeypatch.setattr(local_client.socket, "gethostname", lambda: "someone-else")
    result = local_client.enroll(ctl, fake.host, wait_seconds=0)
    assert result["enrolled"] is False
    assert not [call for call in fake.calls if call[0] == "POST"]


def test_enroll_never_assigns_a_controller_to_a_user(ctl, fake, monkeypatch):
    monkeypatch.setattr(local_client, "local_device_id", lambda host: CONTROLLER_DEVICE_ID)
    result = local_client.enroll(ctl, fake.host, wait_seconds=0)
    assert result["enrolled"] is False and "controller" in result["reason"]
    assert fake.devices[CONTROLLER_DEVICE_ID]["assigned_to_user"] is None
    assert not [call for call in fake.calls if call[0] == "POST"]
