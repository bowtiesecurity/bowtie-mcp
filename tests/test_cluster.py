"""One more Controller for a cluster that already runs: planning it, starting
it in its setup wizard, handing it the sync key there, approving only the
Controller that reported itself, and taking it out again."""

import base64
import json
import uuid

import httpx
import pytest
from test_deploy import IMAGE, FakeCloud
from test_wizard import CONSOLE

from bowtie_mcp import __main__ as cli
from bowtie_mcp import cloudinit, cluster, connection, deploy, state
from bowtie_mcp.controller import Controller
from bowtie_mcp.wizard import WizardError

SITE_WEST = "11111111-1111-4111-8111-111111111111"
SITE_EAST = "22222222-2222-4222-8222-222222222222"
FIRST, FIRST_DEVICE = "33333333-3333-4333-8333-333333333333", "44444444-4444-4444-8444-444444444444"
EAST, EAST_DEVICE = "55555555-5555-4555-8555-555555555555", "66666666-6666-4666-8666-666666666666"
# Who the new Controller's own wizard says it is.
NEW, NEW_DEVICE = "77777777-7777-4777-8777-777777777777", "88888888-8888-4888-8888-888888888888"
NEW_KEY = base64.b64encode(bytes(range(32))).decode()
OTHER_KEY = base64.b64encode(bytes(range(1, 33))).decode()
TEMP_SITE = "99999999-9999-4999-8999-999999999999"  # the site its setup makes while it waits
KEY = "0b6c1a5e-0c5e-4a8f-9c43-6a0c8a3d2f11"
ADDRESS = "203.0.113.10"  # what FakeCloud reserves
PIN = ":".join(["AB"] * 32)


class FakeCluster:
    """A running cluster as its admin API shows it: sites, Controllers and their devices."""

    def __init__(self):
        self.key = KEY  # the sync key its Controllers hold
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
            FIRST_DEVICE: {"id": FIRST_DEVICE, "controller_id": FIRST, "state": "accepted", "public_key": "a"},
            EAST_DEVICE: {"id": EAST_DEVICE, "controller_id": EAST, "state": "accepted", "public_key": "b"},
        }
        self.config = {"allow_controller_approval_with_psk_only": False}
        self.calls: list = []
        self.on_accept = None
        self.transport = httpx.MockTransport(self._handle)

    def check_in(self, controller_id=NEW, device_id=NEW_DEVICE, public_key=NEW_KEY, hostname="bt2.example.com",
                 site_id=TEMP_SITE, site_name="Joining", settles_in=SITE_WEST):
        """What a joining Controller's check-in does to the cluster, as the
        Controller's own handler does it: the record is keyed by the
        controller id it sends and shows no site, a record that exists keeps
        its device id, the device takes whatever key it sends, and the site
        id and name it sends become a (temporary) site."""
        self.sites.setdefault(site_id, {"id": site_id, "routeable_ranges_v4": []})["name"] = site_name
        record = self.controllers.setdefault(controller_id, {
            "id": controller_id, "sync_state": "Unaccepted", "status": "Running", "device_id": device_id,
            "current_version": "26.11.003", "site_id": cluster.NO_SITE_YET,
        })
        record.update(temp_site=site_id, settles_in=settles_in, https_endpoint=f"https://{hostname}",
                      public_address=hostname)
        device = self.devices.setdefault(record["device_id"], {"id": record["device_id"], "state": "pending"})
        device.update(controller_id=controller_id, public_key=public_key)
        if self.config["allow_controller_approval_with_psk_only"]:
            device["state"] = "accepted"
        if device["state"] == "accepted":
            record["sync_state"] = "Accepted"
        return device

    def settle(self, controller_id=NEW):
        """The new Controller restarts as a member, in its site, and removes its temporary one."""
        record = self.controllers[controller_id]
        record["site_id"] = record["settles_in"]
        self.sites.pop(record["temp_site"], None)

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
                if item["state"] == "accepted":
                    self.controllers[device["controller_id"]]["sync_state"] = "Accepted"
                    if self.on_accept:
                        self.on_accept(device)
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


class FakeJoinSetup:
    """The new Controller in its setup wizard, as wizard.Setup reaches it.
    Records everything asked of it, and where it was sent."""

    def __init__(self, world, fake):
        self.world, self.fake = world, fake

    def _view(self):
        view = json.loads(json.dumps(self.world["state"]))
        device = self.fake.devices.get(self.world["state"]["device"]["id"]) or {}
        view["ready_to_join"] = (not self.world["committed"] and bool(self.world.get("psk"))
                                 and device.get("state") == "accepted" and bool(view["join"]))
        return view

    def state(self):
        self.world["log"].append("state")
        for meddle in self.world.get("meddle", []):  # someone else using the setup key meanwhile
            meddle(self.world["state"])
        return self._view()

    def exchange(self, messages, done, seconds=20):
        current = self.world["state"]
        for message in messages:
            self.world["log"].append(("on_address", message))
            value = message.get("value") or {}
            if "hostname" in value:
                current["hostname"]["value"] = value["hostname"]
            if "domain" in value:
                current["domain"] = value["domain"]
            if message["type"] == "finalize-dns":
                current["hostname"]["ready_to_dns"] = True
        return self._view()

    def name_is_live(self, fqdn):
        return self.world["live"]

    def exchange_on_name(self, fqdn, messages, done, seconds=20, want_reply=None):
        current = self.world["state"]
        for message in messages:
            self.world["log"].append(("on_name", fqdn, message))
            if message["type"] == "update-setup-configuration":
                value = message["value"]
                self.world["psk"] = value.get("psk", self.world.get("psk"))
                self.world["site"] = value["site_configuration"]["value"]
                current["site_configuration"] = value["site_configuration"]
            elif message["type"] == "checkin":
                peer = message["value"]
                if self.world.get("psk") != self.fake.key:
                    current["join"][peer] = {"type": "invalid-psk"}
                elif self.world.get("unreachable"):
                    current["join"][peer] = {"type": "unknown-error"}
                else:
                    mine = current["device"]
                    device = self.fake.check_in(mine["controller_id"], mine["id"], mine["public_key"],
                                                fqdn, settles_in=self.world["site"], site_name=f"Joining: {fqdn}")
                    current["join"][peer] = {"type": "device", "value": dict(device)}
        return self._view()

    def commit(self, fqdn, kind="initialize"):
        self.world["log"].append(("commit", fqdn, kind))
        if not self._view()["ready_to_join"]:
            raise WizardError("The controller was not ready to finish setup: Not Ready")
        self.world["committed"] = True
        self.fake.settle(self.world["state"]["device"]["controller_id"])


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
    fake.redirects = False
    monkeypatch.setattr(cluster, "redirects_join", lambda origin: fake.redirects)
    answers = {"yes": True}
    monkeypatch.setattr(deploy, "_answers", lambda hostname, ip: answers["yes"])
    fake.answers = answers
    resolves = {"yes": True}
    monkeypatch.setattr(deploy, "_resolves_to", lambda host, ip: resolves["yes"])
    fake.resolves = resolves

    cloud = FakeCloud(zone={"id": "Z1", "name": "example.com"})
    cloud.WIZARD_OVER_TLS = True  # like AWS
    cloud.asked_for = []
    cloud.image_for_version = lambda ctx, version: cloud.asked_for.append(version) or {**IMAGE, "version": version}
    real_provider = deploy._provider
    monkeypatch.setattr(deploy, "_provider", lambda name: real_provider(name) and cloud)
    fake.cloud = cloud

    # The new Controller, ready at each step unless a test says otherwise.
    fake.world = {
        "log": [], "live": True, "committed": False,
        "state": {"hostname": {"value": "bt0", "public_ip": ADDRESS, "test_ok": True, "ready_to_dns": False},
                  "domain": "brave-copper-1234.bowtie.direct", "tls_ok": True, "tls": "acme",
                  "site_configuration": {"type": "new"}, "sso_files": [],
                  "network_options": {"ens5": ["172.31.5.9/20"]}, "join": {},
                  "device": {"id": NEW_DEVICE, "controller_id": NEW, "public_key": NEW_KEY, "state": "accepted"}},
    }
    monkeypatch.setattr(deploy.wizard, "Setup", lambda ip, key, pins: FakeJoinSetup(fake.world, fake))
    cloud.console = CONSOLE.format(fp=PIN)
    return fake


def _plan(**extra):
    args = {"hostname": "bt2.example.com", "region": "us-west-2", "site": "US West", **extra}
    return deploy.plan_join("west-2", "k2-prod", "aws", **args)


def _apply(name="west-2"):
    return deploy.apply(name, state.load(name)["plan_id"])


def _until(phase, name="west-2", tries=12):
    """Call deployment_status until the phase is reached; returns the last answer."""
    for _ in range(tries):
        status = deploy.status(name)
        if status["phase"] == phase or "problem" in status:
            return status
    return status


def _writes(fake):
    return [(m, p) for m, p, _ in fake.calls if m != "GET"]


def _sent(fake, where):
    return [entry for entry in fake.world["log"] if isinstance(entry, tuple) and entry[0] == where]


# -- the plan ---------------------------------------------------------------------------------


def test_the_plan_creates_nothing_and_says_where_the_controller_joins(k2):
    plan = _plan()
    assert plan["nothing_created_yet"] is True and k2.cloud.did == [] and _writes(k2) == []
    assert plan["joins_cluster"] == "k2-prod"
    assert "the existing site 'US West'" in plan["joins"]["site"]
    assert plan["joins"]["through"] == "https://bt0.example.com"  # a Controller in the same site
    assert plan["joins"]["release"].startswith("26.11.003") and k2.cloud.asked_for == ["26.11.003"]
    assert plan["warnings"] == []  # its network is inside the site's routes
    assert any("never put in the instance's start-up data" in line for line in plan["what_leaves_this_computer"])
    assert (
        "Its setup wizard checks its name the way the web console's join does: it sends Bowtie's setup service its "
        "hostname (bt2.example.com), its public address and a temporary organization name, so Bowtie can confirm "
        "the name reaches it, and it asks a third-party service (api.ipify.org) for its own public address."
    ) in plan["what_leaves_this_computer"]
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
    assert any("without an admin's approval" in w and "do not change it" in w for w in warnings)
    assert _writes(k2) == []  # the customer's setting is theirs: nothing is changed


def test_an_unreachable_controller_to_join_through_is_a_warning(k2, monkeypatch):
    monkeypatch.setattr(cluster, "reachable", lambda origin: False)
    assert any("could not reach https://bt0.example.com" in w for w in _plan()["warnings"])


def test_a_deployment_made_without_a_key_takes_no_controller_and_says_why(k2):
    state.save("acme", {"name": "acme", "cloud": "gcp", "phase": "ready", "hostname": "bt0.example.com",
                        "admin_email": "admin@example.com"})
    with pytest.raises(deploy.DeployError, match="deployed without a sync key") as err:
        deploy.plan_join("west-2", "acme", "aws", "bt2.example.com", region="us-west-2", site="US West")
    assert "act as one of the cluster's Controllers" in str(err.value) and not state.exists("west-2")


def test_a_deployment_these_tools_made_with_a_key_takes_another_controller(k2, monkeypatch):
    state.save("acme", {"name": "acme", "cloud": "aws", "phase": "ready", "hostname": "bt0.example.com",
                        "admin_email": "admin@example.com", "first_boot": "wizard"})
    state.set_secret("acme", "admin_password", "correct-horse-battery-staple-91")
    state.set_secret("acme", "sync_key", KEY)
    plan = deploy.plan_join("west-2", "acme", "aws", "bt2.example.com", region="us-west-2", site="US West")
    assert plan["joins_cluster"] == "acme" and state.load("west-2")["joins"]["cluster"] == "acme"
    _apply()
    assert _until("ready")["phase"] == "ready"
    assert _sent(k2, "on_name")[0][2]["value"]["psk"] == KEY


def test_no_controller_is_added_where_the_images_wizard_cannot_be_used(k2):
    k2.cloud.WIZARD_OVER_TLS = False  # Google Cloud's image, as tested
    with pytest.raises(deploy.DeployError, match="not supported yet") as err:
        deploy.plan_join("west-2", "k2-prod", "gcp", "bt2.example.com", region="us-west1", site="US West")
    assert "Google Cloud" in str(err.value) and not state.exists("west-2") and k2.cloud.did == []


# -- starting it in its setup wizard --------------------------------------------------------------


def test_the_new_controller_starts_in_its_wizard_with_nothing_of_the_clusters(k2):
    _plan()
    _apply()
    assert k2.cloud.user_data == cloudinit.wizard() and KEY not in k2.cloud.user_data
    assert state.get_secret("west-2", "admin_password") is None and state.get_secret("west-2", "sync_key") is None
    record = state.load("west-2")
    assert record["phase"] == "join_key" and record["dns"]["created"] is True
    status = deploy.status("west-2")
    assert status["phase"] == "join_name" and state.get_secret("west-2", "setup_key") == "maple-thirst-orbit-candle-upward"
    assert _writes(k2) == []  # nothing in the cluster yet


def test_it_is_identified_before_it_is_given_anything_and_the_key_goes_only_to_its_name(k2):
    _plan()
    _apply()
    status = _until("joining")
    assert status["phase"] == "joining", status
    assert state.load("west-2")["identity"] == {"device_id": NEW_DEVICE, "controller_id": NEW, "public_key": NEW_KEY}
    on_address = _sent(k2, "on_address")
    assert [m[1]["type"] for m in on_address] == ["update-setup-configuration", "finalize-dns"]
    assert on_address[0][1]["value"] == {"hostname": "bt2", "domain": "example.com"}
    assert KEY not in json.dumps(on_address)
    (update, checkin) = _sent(k2, "on_name")
    assert update[1] == checkin[1] == "bt2.example.com"
    assert update[2]["value"] == {
        "nic": ["ens5", "172.31.5.9/20"], "site_configuration": {"type": "existing", "value": SITE_WEST},
        "first_site_name": "Joining: bt2.example.com", "psk": KEY,
    }
    assert checkin[2] == {"type": "checkin", "value": "https://bt0.example.com/"}
    assert _writes(k2) == []  # nothing approved yet


def test_it_is_approved_by_what_it_reported_and_then_finishes_joining_itself(k2):
    _plan()
    _apply()
    _until("joining")
    k2.answers["yes"] = False  # restarting as a member
    status = deploy.status("west-2")
    assert status["phase"] == "joining" and "Joining" in status["doing"]
    assert k2.devices[NEW_DEVICE]["state"] == "accepted"
    assert ("commit", "bt2.example.com", "join") in k2.world["log"]
    assert state.get_secret("west-2", "setup_key") in (None, "")
    assert "tunnel" not in k2.cloud.did
    k2.answers["yes"] = True
    status = deploy.status("west-2")
    assert status["phase"] == "ready" and status["cluster"] == "k2-prod" and status["site"] == "US West"
    assert status["configured"]["approval"] == "approved into the cluster"
    assert "tunnel" in k2.cloud.did and "routing" not in status["configured"]
    assert _writes(k2) == [("POST", "/device/state")]  # nothing else in the cluster was changed
    assert state.load("west-2")["member"] == {"controller_id": NEW, "device_id": NEW_DEVICE}
    assert TEMP_SITE not in k2.sites  # the new Controller removed its temporary site itself
    conn = connection.resolve("west-2")
    assert conn.label == "k2-prod" and conn.base_url == "https://bt0.example.com"


def test_a_controller_in_a_new_site_gets_its_network_routed_there(k2):
    _plan(site=None, site_name="EU Central")
    site_id = state.load("west-2")["joins"]["site"]["id"]
    _apply()
    assert k2.sites[site_id]["name"] == "EU Central" and state.load("west-2")["site_made"] is True
    status = _until("ready")
    assert status["phase"] == "ready" and "routable" in status["configured"]["routing"]
    assert [r["range"] for r in k2.sites[site_id]["routeable_ranges_v4"]] == ["172.31.0.0/16"]
    assert _sent(k2, "on_name")[0][2]["value"]["site_configuration"] == {"type": "existing", "value": site_id}


def test_a_cluster_that_lets_controllers_in_on_the_key_alone_is_still_checked_before_it_joins(k2):
    k2.config["allow_controller_approval_with_psk_only"] = True
    _plan()
    _apply()
    status = _until("ready")
    assert status["phase"] == "ready" and status["configured"]["approval"].startswith("already approved")
    assert _writes(k2) == []


@pytest.mark.parametrize("meddle, message", [
    # Someone with the key checked in under its controller id first, with a device of their own.
    (lambda f: f.check_in(device_id=str(uuid.uuid4()), public_key=OTHER_KEY), "does not match what the new Controller reported"),
    # A later check-in under its ids put another key on its device.
    (lambda f: f.check_in(public_key=OTHER_KEY), "does not carry the key"),
])
def test_a_record_that_is_not_what_the_new_controller_reported_is_not_approved(k2, meddle, message):
    _plan()
    _apply()
    if "does not match" in message:
        meddle(k2)
    _until("joining")
    if "does not carry" in message:
        meddle(k2)
    status = deploy.status("west-2")
    assert status["phase"] == "joining" and message in status["problem"] and "Nothing was approved" in status["problem"]
    assert _writes(k2) == [] and not any(e[0] == "commit" for e in k2.world["log"] if isinstance(e, tuple))


def test_a_device_an_admin_rejected_stays_rejected(k2):
    _plan()
    _apply()
    _until("joining")
    k2.devices[NEW_DEVICE]["state"] = "rejected"
    status = deploy.status("west-2")
    assert "stays rejected" in status["problem"] and _writes(k2) == []
    assert k2.devices[NEW_DEVICE]["state"] == "rejected"


def test_a_key_changed_while_it_was_approved_is_rejected_again(k2):
    _plan()
    _apply()
    _until("joining")
    k2.on_accept = lambda device: device.update(public_key=OTHER_KEY)
    status = deploy.status("west-2")
    assert "rejected again" in status["problem"]
    assert k2.devices[NEW_DEVICE]["state"] == "rejected"
    assert _writes(k2) == [("POST", "/device/state"), ("POST", "/device/state")]


def test_a_key_the_cluster_refuses_is_reported_and_nothing_joins(k2):
    k2.key = "the-clusters-real-key-is-another-one"
    _plan()
    _apply()
    status = _until("joining")
    assert status["phase"] == "join_ask" and "refused the sync key" in status["problem"]
    assert "bowtie-mcp sync-key k2-prod" in status["problem"] and KEY not in json.dumps(status)
    assert _writes(k2) == []


def test_the_key_is_not_sent_to_a_name_that_leads_elsewhere(k2):
    _plan()
    _apply()
    k2.resolves["yes"] = False
    status = _until("joining")
    assert status["phase"] == "join_ask" and "sync key was not sent" in status["problem"]
    assert _sent(k2, "on_name") == []


def test_a_controller_that_sees_the_wrong_address_is_sent_nothing(k2):
    k2.world["state"]["hostname"]["public_ip"] = "198.51.100.77"
    _plan()
    _apply()
    status = _until("joining")
    assert status["phase"] == "join_name" and "not the reserved address" in status["problem"]
    assert _sent(k2, "on_address") == [] and "identity" not in state.load("west-2")


def test_a_controller_without_a_usable_tunnel_key_is_sent_nothing(k2):
    k2.world["state"]["device"]["public_key"] = "short"
    _plan()
    _apply()
    status = _until("joining")
    assert "usable tunnel key" in status["problem"] and _sent(k2, "on_address") == []


def test_a_controller_whose_ids_change_between_steps_is_sent_nothing_more(k2):
    _plan()
    _apply()
    _until("join_dns")
    k2.world["state"]["device"]["id"] = str(uuid.uuid4())
    dep = state.load("west-2")
    dep["phase"] = "join_name"
    state.save("west-2", dep)
    status = deploy.status("west-2")
    assert "different ids" in status["problem"] and _sent(k2, "on_name") == []


def test_one_that_settles_into_another_site_is_reported_and_not_called_ready(k2):
    _plan()
    _apply()
    _until("joining")
    k2.world["site"] = SITE_EAST
    k2.controllers[NEW]["settles_in"] = SITE_EAST
    status = _until("ready")
    assert status["phase"] == "joining" and "reports another site" in status["problem"]
    assert "tunnel" not in k2.cloud.did


# -- taking it out ----------------------------------------------------------------------------------


def test_removing_it_takes_out_its_machine_then_its_records_and_nothing_else(k2):
    _plan()
    _apply()
    _until("ready")
    k2.calls.clear()
    result = deploy.destroy("west-2", "west-2")
    assert "instance i-1" in result["removed"] and f"its Controller record in the cluster ({NEW})" in result["removed"]
    assert NEW not in k2.controllers and NEW_DEVICE not in k2.devices
    assert set(k2.controllers) == {FIRST, EAST} and set(k2.devices) == {FIRST_DEVICE, EAST_DEVICE}
    assert _writes(k2) == [("POST", "/device/state"), ("DELETE", f"/device/{NEW_DEVICE}"),
                           ("DELETE", f"/organization/controller/{NEW}")]
    assert "still_there" not in result
    assert not state.exists("west-2") and state.exists("k2-prod") and state.get_secret("k2-prod", "sync_key") == KEY
    assert SITE_WEST in k2.sites  # an existing site is never removed


def test_removing_the_only_controller_of_a_new_site_takes_its_route_and_the_site(k2):
    _plan(site=None, site_name="EU Central")
    site_id = state.load("west-2")["joins"]["site"]["id"]
    _apply()
    _until("ready")
    result = deploy.destroy("west-2", "west-2")
    assert site_id not in k2.sites and "site 'EU Central', which no longer has a Controller" in result["removed"]
    assert any("the route to 172.31.0.0/16" in line for line in result["removed"])


def test_a_new_sites_route_and_site_stay_while_another_controller_is_in_it(k2):
    _plan(site=None, site_name="EU Central")
    site_id = state.load("west-2")["joins"]["site"]["id"]
    _apply()
    _until("ready")
    other = str(uuid.uuid4())
    k2.controllers[other] = {"id": other, "site_id": site_id, "sync_state": "Accepted", "https_endpoint": "https://bt3.example.com"}
    result = deploy.destroy("west-2", "west-2")
    assert site_id in k2.sites and [r["range"] for r in k2.sites[site_id]["routeable_ranges_v4"]] == ["172.31.0.0/16"]
    assert not any("route" in line or "EU Central" in line for line in result["removed"])


def test_one_that_asked_after_these_tools_last_looked_is_found_by_its_own_ids(k2):
    _plan()
    _apply()
    _until("joining")  # it has asked; deployment_status has not looked since
    result = deploy.destroy("west-2", "west-2")
    assert NEW not in k2.controllers and NEW_DEVICE not in k2.devices
    # Its temporary site is tied to it by name only: pointed out, never removed.
    assert TEMP_SITE in k2.sites and k2.sites[TEMP_SITE]["name"] == "Joining: bt2.example.com"
    assert "empty site named 'Joining: bt2.example.com'" in result["still_there"]
    assert ("DELETE", f"/site/{TEMP_SITE}") not in _writes(k2)


def test_a_record_that_does_not_match_its_ids_is_left_alone_at_removal(k2):
    _plan()
    _apply()
    _until("joining")
    k2.controllers[NEW]["device_id"] = EAST_DEVICE  # not what the new Controller reported
    result = deploy.destroy("west-2", "west-2")
    assert "Controllers page of the web console" in result["still_there"]
    assert EAST_DEVICE in k2.devices and NEW in k2.controllers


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
    _until("ready")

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


# -- someone else using the new Controller's setup, and a cluster that changed ------------------------


def test_a_join_request_to_another_peer_stops_approval_and_says_to_change_the_key(k2):
    _plan()
    _apply()
    _until("joining")
    k2.world["meddle"] = [lambda st: st["join"].setdefault("https://elsewhere.example/", {"type": "initial"})]
    status = deploy.status("west-2")
    assert "Controllers it asked to join" in status["problem"] and "change it" in status["problem"]
    assert _writes(k2) == [] and k2.devices[NEW_DEVICE]["state"] == "pending"


def test_a_change_after_approval_rejects_it_again_and_it_does_not_join(k2):
    k2.config["allow_controller_approval_with_psk_only"] = True  # approved at its first request
    _plan()
    _apply()
    _until("joining")
    k2.world["meddle"] = [lambda st: st.update(owners={"someone@else.example": {}})]
    status = deploy.status("west-2")
    assert "first admin accounts" in status["problem"]
    assert k2.devices[NEW_DEVICE]["state"] == "rejected"
    assert not any(e[0] == "commit" for e in k2.world["log"] if isinstance(e, tuple))


def test_a_join_set_up_for_another_site_is_not_approved(k2):
    _plan()
    _apply()
    _until("joining")
    k2.world["meddle"] = [lambda st: st.update(site_configuration={"type": "existing", "value": SITE_EAST})]
    status = deploy.status("west-2")
    assert "the site it is set up for" in status["problem"] and _writes(k2) == []


def test_a_peer_that_redirects_is_refused_at_planning(k2):
    k2.redirects = True
    with pytest.raises(deploy.DeployError, match="redirect"):
        _plan()
    assert not state.exists("west-2")


@pytest.mark.parametrize("change, said", [
    (lambda f: setattr(f, "redirects", True), "redirect"),
    (lambda f: [c.update(current_version="26.12.001") for c in f.controllers.values()], "its release"),
    (lambda f: f.controllers[FIRST].update(sync_state="Unaccepted"), "not one of its joined Controllers"),
])
def test_the_key_is_not_sent_if_the_cluster_changed_since_the_plan(k2, change, said):
    _plan()
    _apply()
    change(k2)
    status = _until("joining")
    assert status["phase"] == "join_ask" and said in status["problem"] and "sync key was not sent" in status["problem"]
    assert _sent(k2, "on_name") == []


def test_a_new_site_that_was_removed_since_the_plan_gets_no_key(k2):
    _plan(site=None, site_name="EU Central")
    site_id = state.load("west-2")["joins"]["site"]["id"]
    _apply()
    del k2.sites[site_id]
    status = _until("joining")
    assert "site 'EU Central' is gone" in status["problem"] and _sent(k2, "on_name") == []


def test_it_joins_through_the_controller_these_tools_reach_the_cluster_through(k2):
    k2.controllers[FIRST]["sync_state"] = "Unaccepted"
    with pytest.raises(deploy.DeployError, match="bt0.example.com, the Controller these tools reach"):
        _plan(site="US East")  # not taken from the cluster's list, even where another would do


def test_a_device_that_now_carries_another_key_is_left_alone_at_removal(k2):
    _plan()
    _apply()
    _until("ready")
    k2.devices[NEW_DEVICE]["public_key"] = OTHER_KEY
    k2.devices[NEW_DEVICE]["state"] = "pending"
    result = deploy.destroy("west-2", "west-2")
    assert "another tunnel key" in result["still_there"] and NEW_DEVICE in k2.devices and NEW in k2.controllers
