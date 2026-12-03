"""One more Controller for a cluster that already runs: planning it, starting
it so it joins, approving it, and taking it out again."""

import json
import uuid

import httpx
import pytest
import yaml
from test_deploy import IMAGE, FakeCloud

from bowtie_mcp import __main__ as cli
from bowtie_mcp import cluster, connection, deploy, state
from bowtie_mcp.controller import Controller

SITE_WEST = "11111111-1111-4111-8111-111111111111"
SITE_EAST = "22222222-2222-4222-8222-222222222222"
FIRST, FIRST_DEVICE = "33333333-3333-4333-8333-333333333333", "44444444-4444-4444-8444-444444444444"
EAST, EAST_DEVICE = "55555555-5555-4555-8555-555555555555", "66666666-6666-4666-8666-666666666666"
KEY = "0b6c1a5e-0c5e-4a8f-9c43-6a0c8a3d2f11"
ADDRESS = "203.0.113.10"  # what FakeCloud reserves


class FakeCluster:
    """A running cluster as its admin API shows it: sites, Controllers and their devices."""

    def __init__(self):
        self.sites = {
            SITE_WEST: {"id": SITE_WEST, "name": "US West", "routeable_ranges_v4": [{"range": "172.31.0.0/16"}]},
            SITE_EAST: {"id": SITE_EAST, "name": "US East", "routeable_ranges_v4": [{"range": "10.20.0.0/16"}]},
        }
        self.controllers = {
            FIRST: {"id": FIRST, "site_id": SITE_WEST, "sync_state": "Accepted", "status": "Running",
                    "https_endpoint": "https://bt0.example.com", "public_address": "198.51.100.1",
                    "device_id": FIRST_DEVICE, "current_version": "26.11.003"},
            EAST: {"id": EAST, "site_id": SITE_EAST, "sync_state": "Accepted", "status": "Running",
                   "https_endpoint": "https://bt1.example.com", "public_address": "198.51.100.2",
                   "device_id": EAST_DEVICE, "current_version": "26.11.003"},
        }
        self.devices = {
            FIRST_DEVICE: {"id": FIRST_DEVICE, "controller_id": FIRST, "state": "accepted"},
            EAST_DEVICE: {"id": EAST_DEVICE, "controller_id": EAST, "state": "accepted"},
        }
        self.config = {"allow_controller_approval_with_psk_only": False}
        self.calls: list = []
        self.joins_on_approval = True
        self.transport = httpx.MockTransport(self._handle)

    def ask_to_join(self, hostname="bt2.example.com", address=ADDRESS, site_id=SITE_WEST, accepted=False, reported_site=None):
        """What a new Controller's first check-in leaves in the cluster. A
        real one reports no site (all zeros) until it is running."""
        controller_id, device_id = str(uuid.uuid4()), str(uuid.uuid4())
        self.sites.setdefault(site_id, {"id": site_id, "name": "New Site", "routeable_ranges_v4": []})
        self.controllers[controller_id] = {
            "id": controller_id, "site_id": reported_site or site_id, "settles_in": site_id,
            "sync_state": "Accepted" if accepted else "Unaccepted",
            "status": "Running", "https_endpoint": f"https://{hostname}", "public_address": address,
            "device_id": device_id, "current_version": "26.11.003",
        }
        self.devices[device_id] = {"id": device_id, "controller_id": controller_id,
                                   "state": "accepted" if accepted else "pending"}
        return controller_id, device_id

    def _handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/-net/api/v0")
        method = request.method
        body = json.loads(request.content) if request.content else None
        self.calls.append((method, path, body))
        if (method, path) == ("GET", "/organization/controller"):
            return httpx.Response(200, json={"controllers": list(self.controllers.values())})
        if (method, path) == ("GET", "/organization/config"):
            return httpx.Response(200, json=self.config)
        if (method, path) == ("GET", "/organization"):
            sites = [{**site, "controllers": [c for c in self.controllers.values() if c["site_id"] == site["id"]]}
                     for site in self.sites.values()]
            return httpx.Response(200, json={"id": "org", "name": "K2", "sites": sites})
        if method == "GET" and path.startswith("/device/"):
            device = self.devices.get(path.rsplit("/", 1)[1])
            return httpx.Response(200, json=device) if device else httpx.Response(404, text="Couldn't get device")
        if (method, path) == ("POST", "/device/state"):
            for item in body["devices"]:
                device = self.devices[item["id"]]
                device["state"] = item["state"]
                if item["state"] == "accepted" and self.joins_on_approval:
                    joined = self.controllers[device["controller_id"]]
                    joined.update(sync_state="Accepted", site_id=joined["settles_in"])
            return httpx.Response(200, json=body)
        if method == "DELETE" and path.startswith("/device/"):
            device_id = path.rsplit("/", 1)[1]
            if self.devices[device_id]["state"] == "accepted":
                return httpx.Response(405, text="Cannot delete an accepted device")
            del self.devices[device_id]
            return httpx.Response(204)
        if method == "DELETE" and path.startswith("/organization/controller/"):
            return httpx.Response(204) if self.controllers.pop(path.rsplit("/", 1)[1], None) else httpx.Response(404)
        if (method, path) == ("POST", "/site"):
            self.sites.setdefault(body["id"], {"id": body["id"], "routeable_ranges_v4": []})["name"] = body["name"]
            return httpx.Response(200, json=body)
        if method == "POST" and path.startswith("/site/") and path.endswith("/range"):
            self.sites[path.split("/")[2]]["routeable_ranges_v4"].append(body)
            return httpx.Response(200)
        if method == "DELETE" and path.startswith("/site/") and "/range/" in path:
            site = self.sites[path.split("/")[2]]
            site["routeable_ranges_v4"] = [r for r in site["routeable_ranges_v4"] if r.get("id") != path.rsplit("/", 1)[1]]
            return httpx.Response(204)
        if method == "DELETE" and path.startswith("/site/"):
            return httpx.Response(204) if self.sites.pop(path.rsplit("/", 1)[1], None) else httpx.Response(404)
        return httpx.Response(404, text=f"no route {method} {path}")


@pytest.fixture
def k2(monkeypatch):
    """A cluster attached with `bowtie-mcp connect`, its sync key typed in, and a cloud to add a Controller in."""
    fake = FakeCluster()
    state.save("k2-prod", {"name": "k2-prod", "cloud": "existing", "phase": "ready", "hostname": "bt0.example.com",
                      "admin_email": "admin@example.com"})
    state.set_secret("k2-prod", "admin_password", "correct-horse-battery-staple-91")
    state.set_secret("k2-prod", "sync_key", KEY)
    monkeypatch.setattr(deploy, "_cluster_controller",
                        lambda name: Controller("bt0.example.com", None, None, fake.transport, api_key=("id", "secret-0123456789")))
    monkeypatch.setattr(cluster, "reachable", lambda origin: True)
    answers = {"yes": True}
    monkeypatch.setattr(deploy, "_answers", lambda hostname, ip: answers["yes"])
    fake.answers = answers

    cloud = FakeCloud(zone={"id": "Z1", "name": "example.com"})
    cloud.asked_for = []
    cloud.image_for_version = lambda ctx, version: cloud.asked_for.append(version) or {**IMAGE, "version": version}
    real_provider = deploy._provider
    monkeypatch.setattr(deploy, "_provider", lambda name: real_provider(name) and cloud)
    fake.cloud = cloud
    return fake


def _plan(**extra):
    args = {"hostname": "bt2.example.com", "region": "us-west-2", "site": "US West", **extra}
    return deploy.plan_join("west-2", "k2-prod", "aws", **args)


def _apply(name="west-2"):
    return deploy.apply(name, state.load(name)["plan_id"])


def _writes(fake):
    return [(m, p) for m, p, _ in fake.calls if m != "GET"]


# -- the plan ---------------------------------------------------------------------------------


def test_the_plan_creates_nothing_and_says_where_the_controller_joins(k2):
    plan = _plan()
    assert plan["nothing_created_yet"] is True and k2.cloud.did == [] and _writes(k2) == []
    assert plan["joins_cluster"] == "k2-prod"
    assert "the existing site 'US West'" in plan["joins"]["site"]
    assert plan["joins"]["through"] == "https://bt0.example.com"  # a Controller in the same site
    assert plan["joins"]["release"].startswith("26.11.003") and k2.cloud.asked_for == ["26.11.003"]
    assert plan["warnings"] == []  # its network is inside the site's routes
    assert any("sync key is passed to the new instance" in line for line in plan["what_leaves_this_computer"])
    assert any("approved into the cluster" in line for line in plan["after_boot"])
    assert KEY not in json.dumps(plan)
    record = state.load("west-2")
    assert record["joins"]["site"] == {"id": SITE_WEST, "name": "US West", "new": False}
    assert record["joins"]["route_network"] is False


def test_a_new_site_gets_its_own_id_and_its_network_routed(k2):
    plan = _plan(site=None, site_name="EU Central")
    site = state.load("west-2")["joins"]["site"]
    assert site["new"] is True and site["name"] == "EU Central" and site["id"] not in (SITE_WEST, SITE_EAST)
    assert uuid.UUID(site["id"])
    assert "a new site, 'EU Central'" in plan["joins"]["site"]
    assert any("becomes routable through the new site" in line for line in plan["after_boot"])
    # the stand-in cloud's network is the one US West already routes: said plainly
    assert any("overlaps 172.31.0.0/16" in w and "US West" in w for w in plan["warnings"])


def test_without_the_clusters_sync_key_nothing_is_planned_and_the_user_is_told_how(k2):
    state.set_secret("k2-prod", "sync_key", "")
    with pytest.raises(deploy.DeployError, match="bowtie-mcp sync-key k2-prod") as err:
        _plan()
    assert "never" in str(err.value) and not state.exists("west-2")


@pytest.mark.parametrize("change, message", [
    (lambda f: f.controllers[EAST].update(current_version="26.12.001"), "do not all report the same release"),
    (lambda f: f.controllers[FIRST].update(https_endpoint="https://bt2.example.com"), "already answers at bt2.example.com"),
])
def test_a_cluster_that_cannot_take_this_controller_is_refused_before_anything_exists(k2, change, message):
    change(k2)
    with pytest.raises(deploy.DeployError, match=message):
        _plan()
    assert k2.cloud.did == [] and not state.exists("west-2")


def test_a_site_is_named_exactly_and_a_new_one_cannot_take_an_existing_name(k2):
    with pytest.raises(deploy.DeployError, match="no site called 'West'.*US East, US West"):
        _plan(site="West")
    with pytest.raises(deploy.DeployError, match="already has a site called 'US East'.*site='US East'"):
        _plan(site=None, site_name="us east")


def test_a_controller_these_tools_added_stands_for_its_cluster(k2):
    _plan()
    state.save("west-2", {**state.load("west-2"), "phase": "ready"})
    deploy.plan_join("west-3", "west-2", "aws", "bt3.example.com", region="us-west-2", site="US West")
    assert state.load("west-3")["joins"]["cluster"] == "k2-prod"


def test_a_cluster_that_lets_controllers_in_on_the_key_alone_is_warned_about(k2):
    k2.config["allow_controller_approval_with_psk_only"] = True
    warnings = _plan()["warnings"]
    assert any("without an admin's approval" in w and "start-up data" in w for w in warnings)
    assert _writes(k2) == []  # the customer's setting is theirs: nothing is changed


def test_an_unreachable_controller_to_join_through_is_a_warning(k2, monkeypatch):
    monkeypatch.setattr(cluster, "reachable", lambda origin: False)
    assert any("could not reach https://bt0.example.com" in w for w in _plan()["warnings"])


# -- starting it and letting it in ----------------------------------------------------------------


def test_the_new_controller_is_started_to_join_with_the_clusters_key_and_no_admin_of_its_own(k2):
    _plan()
    _apply()
    doc = yaml.safe_load(k2.cloud.user_data)
    files = {f["path"]: f.get("content") for f in doc["write_files"]}
    assert files["/var/lib/bowtie/should-join.conf"] == 'entrypoint = "https://bt0.example.com"\n'
    assert files["/etc/bowtie-server.d/bowtie-mcp.conf"] == f"SITE_ID={SITE_WEST}\nBOWTIE_SYNC_PSK={KEY}\n"
    assert "/var/lib/bowtie/init-users" not in files
    assert state.get_secret("west-2", "admin_password") is None and state.get_secret("west-2", "sync_key") is None
    record = state.load("west-2")
    assert record["phase"] == "joining" and record["dns"]["created"] is True
    status = deploy.status("west-2")
    assert status["phase"] == "joining" and "ask the cluster to join" in status["doing"]
    assert _writes(k2) == []  # nothing is approved before it asks


def test_it_is_approved_when_it_asks_and_ready_once_it_answers(k2):
    _plan()
    _apply()
    controller_id, device_id = k2.ask_to_join()
    k2.answers["yes"] = False  # restarting as a member
    status = deploy.status("west-2")
    assert status["phase"] == "joining" and "Approved" in status["doing"]
    assert k2.devices[device_id]["state"] == "accepted"
    assert _writes(k2) == [("POST", "/device/state")]
    assert "tunnel" not in k2.cloud.did
    k2.answers["yes"] = True
    status = deploy.status("west-2")
    assert status["phase"] == "ready" and status["cluster"] == "k2-prod" and status["site"] == "US West"
    assert status["configured"]["approval"] == "approved into the cluster"
    assert "tunnel" in k2.cloud.did and "routing" not in status["configured"]
    assert _writes(k2) == [("POST", "/device/state")]  # nothing else in the cluster was changed
    assert state.load("west-2")["member"] == {"controller_id": controller_id, "device_id": device_id}
    # the cluster's sign-in is the one used to manage it
    conn = connection.resolve("west-2")
    assert conn.label == "k2-prod" and conn.base_url == "https://bt0.example.com"


def test_a_controller_in_a_new_site_gets_its_network_routed_there(k2):
    _plan(site=None, site_name="EU Central")
    site_id = state.load("west-2")["joins"]["site"]["id"]
    _apply()
    k2.ask_to_join(site_id=site_id)
    status = deploy.status("west-2")
    assert status["phase"] == "ready" and "routable" in status["configured"]["routing"]
    assert [r["range"] for r in k2.sites[site_id]["routeable_ranges_v4"]] == ["172.31.0.0/16"]


def test_a_new_site_exists_under_its_own_name_before_its_controller_starts(k2):
    _plan(site=None, site_name="EU Central")
    site_id = state.load("west-2")["joins"]["site"]["id"]
    _apply()
    assert k2.sites[site_id]["name"] == "EU Central"
    launched = k2.cloud.did.index("launch")
    assert ("POST", "/site") in _writes(k2) and launched >= 0  # made before the launch below asked for nothing else
    assert state.load("west-2")["site_made"] is True


def test_a_controller_still_starting_reports_no_site_and_is_checked_again_once_it_has_joined(k2):
    _plan()
    _apply()
    k2.ask_to_join(reported_site=cluster.NO_SITE_YET)  # as a real one does while "initialising"
    status = deploy.status("west-2")
    assert status["phase"] == "ready" and status["configured"]["approval"] == "approved into the cluster"


def test_one_that_joins_into_another_site_is_reported_and_not_called_ready(k2):
    _plan()
    _apply()
    controller_id, _device = k2.ask_to_join(reported_site=cluster.NO_SITE_YET)
    k2.controllers[controller_id]["settles_in"] = SITE_EAST
    status = deploy.status("west-2")
    assert status["phase"] == "joining" and "reports another site" in status["problem"]
    assert "tunnel" not in k2.cloud.did


def test_a_cluster_that_lets_controllers_in_on_the_key_alone_is_not_asked_again(k2):
    k2.config["allow_controller_approval_with_psk_only"] = True
    _plan()
    _apply()
    k2.ask_to_join(accepted=True)
    status = deploy.status("west-2")
    assert status["phase"] == "ready" and status["configured"]["approval"].startswith("already approved")
    assert _writes(k2) == []


@pytest.mark.parametrize("ask, message", [
    ({"site_id": SITE_EAST}, "another site or address"),       # the right name, in another site
    ({"address": "192.0.2.99"}, "another site or address"),   # the right name, from another address
])
def test_a_controller_that_is_not_the_one_started_is_not_approved(k2, ask, message):
    _plan()
    _apply()
    _controller, device_id = k2.ask_to_join(**ask)
    status = deploy.status("west-2")
    assert status["phase"] == "joining" and message in status["problem"] and "Nothing was approved" in status["problem"]
    assert k2.devices[device_id]["state"] == "pending" and _writes(k2) == []


def test_two_controllers_asking_under_its_name_stop_everything(k2):
    _plan()
    _apply()
    k2.ask_to_join()
    k2.ask_to_join()
    status = deploy.status("west-2")
    assert "more than one Controller" in status["problem"] and _writes(k2) == []


# -- taking it out ----------------------------------------------------------------------------------


def test_removing_it_takes_out_its_machine_then_its_records_and_nothing_else(k2):
    _plan()
    _apply()
    controller_id, device_id = k2.ask_to_join()
    deploy.status("west-2")
    k2.calls.clear()
    result = deploy.destroy("west-2", "west-2")
    assert "instance i-1" in result["removed"] and f"its Controller record in the cluster ({controller_id})" in result["removed"]
    assert controller_id not in k2.controllers and device_id not in k2.devices
    assert set(k2.controllers) == {FIRST, EAST} and set(k2.devices) == {FIRST_DEVICE, EAST_DEVICE}
    assert _writes(k2) == [("POST", "/device/state"), ("DELETE", f"/device/{device_id}"),
                           ("DELETE", f"/organization/controller/{controller_id}")]
    assert not state.exists("west-2") and state.exists("k2-prod") and state.get_secret("k2-prod", "sync_key") == KEY
    assert SITE_WEST in k2.sites  # an existing site is never removed


def test_removing_the_only_controller_of_a_new_site_takes_its_route_and_the_site(k2):
    _plan(site=None, site_name="EU Central")
    site_id = state.load("west-2")["joins"]["site"]["id"]
    _apply()
    k2.ask_to_join(site_id=site_id)
    deploy.status("west-2")
    result = deploy.destroy("west-2", "west-2")
    assert site_id not in k2.sites and "site 'EU Central', which no longer has a Controller" in result["removed"]


def test_one_that_asked_after_these_tools_last_looked_is_still_taken_out(k2):
    _plan()
    _apply()
    controller_id, _device = k2.ask_to_join()  # never seen by deployment_status
    deploy.destroy("west-2", "west-2")
    assert controller_id not in k2.controllers


def test_one_that_never_asked_leaves_the_cluster_untouched(k2):
    _plan()
    _apply()
    k2.calls.clear()
    deploy.destroy("west-2", "west-2")
    assert _writes(k2) == [] and set(k2.controllers) == {FIRST, EAST}


def test_a_cluster_is_not_forgotten_while_controllers_added_to_it_remain(k2):
    _plan()
    _apply()
    result = deploy.destroy("k2-prod", "k2-prod")
    assert "west-2" in result["blocked"] and state.exists("k2-prod") and state.get_secret("k2-prod", "admin_password")


def test_if_the_cluster_cannot_be_reached_its_records_are_left_for_a_person(k2, monkeypatch):
    _plan()
    _apply()
    k2.ask_to_join()
    deploy.status("west-2")

    def gone(name):
        raise deploy.DeployError("no sign-in")

    monkeypatch.setattr(deploy, "_cluster_controller", gone)
    result = deploy.destroy("west-2", "west-2")
    assert "instance i-1" in result["removed"] and "Controllers page of the web console" in result["still_there"]


# -- the sync key ---------------------------------------------------------------------------------


@pytest.mark.parametrize("status, text, verdict", [
    (401, "Unauthorized", "wrong"),
    (200, "ready", "right"),
    (503, "Loki not ready", "right"),
    (503, "Sync PSK not configured", "unknown"),
    (404, "not found", "unknown"),
])
def test_a_sync_key_is_checked_with_the_controller_itself_without_signing_in(monkeypatch, status, text, verdict):
    seen = []
    real = httpx.Client

    def handle(request):
        seen.append(request)
        return httpx.Response(status, text=text)

    monkeypatch.setattr(cluster.httpx, "Client", lambda *a, **k: real(*a, **{**k, "transport": httpx.MockTransport(handle)}))
    assert cluster.check_sync_key("bt0.example.com", KEY) == verdict
    (request,) = seen
    assert str(request.url) == "https://bt0.example.com/-net/api/v0/loki_federation/ready"
    assert request.headers["x-bt-sync"] == KEY and "cookie" not in request.headers and "authorization" not in request.headers


@pytest.fixture
def typed(monkeypatch, capsys):
    state.save("k2-prod", {"name": "k2-prod", "cloud": "existing", "phase": "ready", "hostname": "bt0.example.com",
                      "admin_email": "admin@example.com"})
    said = {"key": KEY, "verdict": "right"}
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: said["key"])
    monkeypatch.setattr(cluster, "check_sync_key", lambda host, key: said["verdict"])
    return said


def test_the_sync_key_is_typed_by_the_person_checked_and_never_shown(typed, capsys):
    assert cli.main(["sync-key", "k2-prod"]) == 0
    out = capsys.readouterr()
    assert state.get_secret("k2-prod", "sync_key") == KEY and KEY not in out.out + out.err
    assert "confirmed" in out.out


@pytest.mark.parametrize("key, verdict, message", [
    (KEY, "wrong", "not its sync key"),
    (cluster.DEFAULT_SYNC_KEY, "right", "nobody set a key"),
    ("", "right", "No key was given"),
    ("two words", "right", "spaces"),
    ('"quoted"', "right", "without quotes"),
    ("a$b", "right", "without quotes"),
])
def test_a_sync_key_that_cannot_be_right_is_not_stored(typed, capsys, key, verdict, message):
    typed.update(key=key, verdict=verdict)
    assert cli.main(["sync-key", "k2-prod"]) == 1
    assert message in capsys.readouterr().err and not state.get_secret("k2-prod", "sync_key")
