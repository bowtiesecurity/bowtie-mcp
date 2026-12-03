import pytest
import yaml
from argon2.low_level import Type, verify_secret

from bowtie_mcp import aws, bootstrap, cloudinit, deploy, state
from bowtie_mcp.controller import Controller, ControllerError, scrub

IMAGE = {"id": "ami-1", "name": "bowtie-controller-amazon-26.11.003", "version": "26.11.003", "root_device": "/dev/xvda"}
NET = {"vpc_id": "vpc-1", "cidr": "172.31.0.0/16", "subnet": "subnet-1", "zone": "us-west-2a"}


class FakeCloud:
    """Stands in for a cloud module; records what the deployment asked for."""

    DEFAULT_TYPE = "t3.medium"
    DISK_GB = 50
    DNS_SERVICE = "Route 53"
    RECORD_TTL = 0
    CONFIRMS_REMOVAL = True  # like Route 53: it says when a removal has reached all its name servers
    WIZARD_OVER_TLS = False  # like Google Cloud: the first Controller starts unattended

    def __init__(self, zone=None):
        self.ttl = 0             # the lifetime the record has in the zone
        self.confirmed = True    # whether the provider says a removal has reached all its servers
        self.other: set = set()  # names held in a layout these tools do not interpret
        self.instance_gone = False
        self.zone = zone
        self.did: list = []
        self.ids: set = set()
        self.user_data = None
        self.account = "123456789012"
        self.existing_record = None
        self.console = ""
        self.records: dict = {}  # what the zone itself answers
        self.left: list = []
        self.fail_on = None

    def connect(self, region, account=None):
        return {"region": region or "us-west-2", "account": account}

    def identity(self, sess):
        return {"account": self.account, "signed_in_as": f"arn:aws:iam::{self.account}:user/me",
                "region": sess["region"]}

    def plan_lines(self, dep):
        return [f"1 instance ({dep['instance_type']})", "1 address", "1 firewall rule"]

    def latest_image(self, sess):
        return IMAGE

    def network(self, sess, subnet=None):
        return NET

    def find_zone(self, sess, hostname):
        return self.zone

    def estimate(self, instance_type):
        return "about $0.05 an hour"

    def ensure_firewall(self, sess, name, net, dep_id=None):
        if self.fail_on == "firewall":
            raise aws.AwsError("the cloud said no")
        self.did.append("firewall")
        self.ids.add(dep_id)
        return "sg-1"

    def ensure_address(self, sess, name, dep_id=None):
        if self.fail_on == "address":
            raise aws.AwsError("the cloud said no")
        self.did.append("address")
        self.ids.add(dep_id)
        return {"id": "eipalloc-1", "ip": "203.0.113.10"}

    def create_record(self, sess, zone_id, hostname, ip):
        if self.existing_record and self.existing_record != ip:
            raise aws.AwsError(f"{hostname} already has an A record in this zone, pointing somewhere else.")
        self.did.append(("record", zone_id, hostname, ip))
        self.records[hostname] = [ip]
        return not self.existing_record

    def open_tunnel(self, sess, name, firewall_id, dep_id=None):
        self.did.append("tunnel")
        self.ids.add(dep_id)

    def record_state(self, sess, zone_id, hostname):
        if hostname in self.other:
            return {"layout": "other"}
        if hostname not in self.records:
            return {"layout": "none"}
        return {"layout": "plain", "values": self.records[hostname], "ttl": self.ttl}

    def delete_record(self, sess, zone_id, hostname, ip):
        if hostname in self.other or self.records.get(hostname) != [ip]:
            return None  # changed since it was made: left alone
        del self.records[hostname]
        self.did.append(("unrecord", hostname))
        return {"change_id": "/change/C1", "ttl": self.ttl}

    def change_done(self, sess, zone_id, change_id, wait_seconds=90):
        self.did.append(("asked", change_id))
        return self.confirmed

    def leftovers(self, sess, dep):
        return self.left

    def launch(self, sess, name, image, net, firewall_id, address, instance_type, user_data, dep_id=None):
        self.did.append("launch")
        self.ids.add(dep_id)
        self.user_data = user_data
        return "i-1"

    def console_output(self, sess, name, instance_id, dep_id=None, zone=None):
        return self.console

    def destroy(self, sess, name, dep_id=None, zone=None, before_release=None, keep_address=False):
        gone = [] if self.instance_gone else ["instance i-1"]
        self.instance_gone = True
        if keep_address:
            self.did.append(("all-but-address", dep_id))
            return gone
        if before_release:
            before_release()
        self.did.append(("destroy", dep_id))  # the address is given up here
        return [*gone, "address 203.0.113.10"]


@pytest.fixture
def cloud(monkeypatch, fake):
    fake_aws = FakeCloud(zone={"id": "Z1", "name": "example.com"})
    real_provider = deploy._provider

    def provider(cloud_name):
        real_provider(cloud_name)  # keep the real check on the cloud's name
        return fake_aws

    monkeypatch.setattr(deploy, "_provider", provider)

    def controller_for(name):
        dep = state.load(name)
        # the stand-in controller was "booted" with whatever password was seeded
        fake.password = state.get_secret(name, "admin_password")
        return Controller(dep["hostname"], dep["admin_email"], fake.password, transport=fake.transport)

    monkeypatch.setattr(deploy, "controller_for", controller_for)
    return fake_aws


def _plan(**extra):
    return deploy.plan("acme", "aws", "admin@example.com", hostname="bowtie.example.com", region="us-west-2", **extra)


def _apply(name="acme"):
    """Apply the plan currently on record, as the tool does with the id the user was shown."""
    return deploy.apply(name, state.load(name)["plan_id"])


# -- cloud-init ------------------------------------------------------------------------


def test_user_data_skips_the_wizard_and_seeds_only_a_hash():
    password = cloudinit.new_password()
    text = cloudinit.unattended("bowtie.example.com", "admin@example.com", cloudinit.hash_password(password))
    assert text.startswith("#cloud-config\n")
    assert password not in text
    doc = yaml.safe_load(text)
    assert doc["fqdn"] == doc["hostname"] == "bowtie.example.com"
    assert doc["preserve_hostname"] is False and doc["prefer_fqdn_over_hostname"] is True
    files = {f["path"]: f.get("content") for f in doc["write_files"]}
    assert set(files) == {"/var/lib/bowtie/skip-gui-init", "/var/lib/bowtie/init-users"}
    email, hashed = files["/var/lib/bowtie/init-users"].strip().split(":", 1)
    assert email == "admin@example.com"
    assert hashed.startswith("$argon2i$")  # the controller rejects $argon2id$
    assert verify_secret(hashed.encode(), password.encode(), Type.I)
    # No sync key in start-up data: whoever holds it can act as one of the cluster's Controllers.
    assert "BOWTIE_SYNC_PSK" not in text


def test_a_controller_these_tools_deploy_makes_joining_controllers_wait_for_approval(cloud, fake, monkeypatch):
    monkeypatch.setattr(deploy, "_resolves_to", lambda host, ip: True)
    _plan()
    _apply()
    before = dict(fake.config)
    assert deploy.status("acme")["phase"] == "ready"
    assert fake.config == {**before, "allow_controller_approval_with_psk_only": False}  # nothing else lost
    assert state.load("acme")["bootstrap"]["controller_approval"] == "required"
    assert any("needs an admin's approval" in step for step in deploy._describe_plan(state.load("acme"))["after_boot"])


def test_a_new_deployment_is_started_without_a_sync_key(cloud):
    _plan()
    _apply()
    assert state.get_secret("acme", "sync_key") is None
    assert "BOWTIE_SYNC_PSK" not in cloud.user_data and "bowtie-server.d" not in cloud.user_data


def test_a_configuration_that_cannot_be_read_stops_first_boot_instead_of_being_skipped(fake, monkeypatch):
    ctl = Controller("bowtie.example.com", "admin@example.com", "pw", transport=fake.transport)
    monkeypatch.setattr(ctl, "get", lambda path: {})
    with pytest.raises(ControllerError, match="approval setting was not checked"):
        bootstrap.require_controller_approval(ctl)


# -- plan / apply / status ----------------------------------------------------------------


def test_plan_creates_nothing_and_says_what_bowtie_receives(cloud):
    plan = _plan()
    assert plan["nothing_created_yet"] is True and cloud.did == []
    assert state.load("acme")["phase"] == "planned"
    assert state.get_secret("acme", "admin_password") is None
    assert any("Route 53 zone example.com" in line for line in plan["will_create"])
    # telemetry stays on unless asked otherwise, and the plan says what it contains
    assert not any("telemetry" in line.lower() for line in plan["after_boot"])
    assert any("usage telemetry" in line and "No traffic content" in line for line in plan["what_bowtie_receives"])
    assert any("licence check" in line for line in plan["what_bowtie_receives"])
    assert any("send nothing to Bowtie" in line for line in plan["what_bowtie_receives"])


@pytest.mark.parametrize(
    "kwargs, message",
    [
        ({"name": "Bad Name"}, "Deployment names"),
        ({"cloud": "azure"}, "cloud must be"),
        ({"admin_email": "not-an-email"}, "admin_email"),
        ({"hostname": "no spaces.example.com"}, "not a valid DNS hostname"),
        ({"hostname": ""}, "Give the hostname"),
    ],
)
def test_plan_refuses_bad_input(cloud, kwargs, message):
    args = {"name": "acme", "cloud": "aws", "admin_email": "admin@example.com", "hostname": "bowtie.example.com"}
    args.update(kwargs)
    with pytest.raises((deploy.DeployError, state.StateError), match=message):
        deploy.plan(args.pop("name"), args.pop("cloud"), args.pop("admin_email"), **args)
    assert cloud.did == []


def test_apply_with_dns_in_the_account_creates_the_record_then_launches(cloud, fake):
    _plan()
    status = _apply()
    assert cloud.did == ["firewall", "address", ("record", "Z1", "bowtie.example.com", "203.0.113.10"), "launch"]
    assert status["phase"] == "booting" and "admin_login" not in status
    status = deploy.status("acme")
    assert status["phase"] == "ready"
    assert "admin_password" not in status and "show-login" in status["admin_login"]
    password = state.get_secret("acme", "admin_password")
    assert password and password not in str(status)
    hashed = yaml.safe_load(cloud.user_data)["write_files"][1]["content"].split(":", 1)[1].strip()
    assert verify_secret(hashed.encode(), password.encode(), Type.I)


def test_a_plan_with_telemetry_off_says_so(cloud):
    plan = _plan(telemetry=False)
    assert any("telemetry to Bowtie is switched off" in line for line in plan["after_boot"])
    assert any("one report may be sent" in line for line in plan["what_bowtie_receives"])


def test_when_asked_first_boot_turns_telemetry_off_before_anything_else(cloud, fake):
    _plan(telemetry=False)
    _apply()
    deploy.status("acme")
    writes = [(m, p) for m, p, _ in fake.calls if m == "POST"]
    # Only having the Controller confirm its access rules comes before it.
    assert writes[:2] == [("POST", "/policy/force_refresh"), ("POST", "/organization/config/telemetry")]
    assert not any(fake.telemetry.values())
    assert fake.ranges[0]["range"] == "172.31.0.0/16" and fake.ranges[0]["is_v4"] is True
    (rule,) = fake.policies.values()
    assert rule["action"] == "Accept" and "User" in rule["source"]["predicate"]


def test_telemetry_is_left_on_by_default(cloud, fake):
    _plan(starter_access=False)
    _apply()
    status = deploy.status("acme")
    assert all(fake.telemetry.values())
    assert status["configured"]["telemetry"] == "left on"
    assert not [c for c in fake.calls if c[1] == "/organization/config/telemetry"]
    assert "starter_rule" not in status["configured"] and "routing" not in status["configured"]
    assert not fake.policies and not fake.ranges


def test_without_dns_in_the_account_nothing_launches_until_the_name_resolves(cloud, fake, monkeypatch):
    cloud.zone = None
    plan = _plan()
    assert any("add one A record" in line for line in plan["will_create"])
    monkeypatch.setattr(deploy, "_resolves_to", lambda host, ip: False)
    status = _apply()
    assert status["phase"] == "awaiting_dns" and "launch" not in cloud.did
    assert "bowtie.example.com  A  203.0.113.10" in status["next"]
    monkeypatch.setattr(deploy, "_resolves_to", lambda host, ip: True)
    assert deploy.status("acme")["phase"] == "booting"
    assert deploy.status("acme")["phase"] == "ready"
    assert cloud.did.count("launch") == 1


def test_apply_can_be_run_again_without_creating_things_twice(cloud):
    _plan()
    _apply()
    first = list(cloud.did)
    password = state.get_secret("acme", "admin_password")
    _apply()
    assert [step for step in cloud.did if step != "tunnel"] == first  # nothing was made a second time
    assert state.get_secret("acme", "admin_password") == password


def test_the_tunnel_port_opens_only_after_the_controllers_rules_are_set(cloud, fake, monkeypatch):
    _plan()
    _apply()
    # The Controller still has the wizard's allow-everything rule on, and it cannot be switched off.
    fake.resource_groups["g-open"] = {"id": "g-open", "name": "Allow All", "resources": [], "inherited": []}
    fake.policies["p-open"] = {"id": "p-open", "source": {"id": "s", "predicate": "Always"}, "dest": "g-open",
                               "action": "Accept", "order": 0, "status": "Enabled"}
    fake.fail_on = "/policy/upsert_policy"
    status = deploy.status("acme")
    assert status["phase"] != "ready" and "tunnel" not in cloud.did
    fake.fail_on = None
    assert deploy.status("acme")["phase"] == "ready"
    assert cloud.did[-1] == "tunnel"


def test_the_tunnel_port_stays_shut_until_the_controller_confirms_its_rules_are_in_force(cloud, fake):
    _plan()
    _apply()
    fake.fail_on = "/policy/force_refresh"  # the rules read back fine, but the Controller will not say they are enforced
    status = deploy.status("acme")
    assert status["phase"] == "booting" and "tunnel" not in cloud.did
    assert "did not confirm that its access rules are in force" in status["problem"]
    fake.fail_on = None
    assert deploy.status("acme")["phase"] == "ready" and "tunnel" in cloud.did
    assert fake.refreshes >= 1


def test_a_live_deployment_cannot_be_planned_over(cloud):
    _plan()
    _apply()
    deploy.status("acme")
    with pytest.raises(deploy.DeployError, match="already exists"):
        _plan()


def test_destroy_needs_the_name_repeated_and_forgets_everything(cloud):
    _plan()
    _apply()
    with pytest.raises(deploy.DeployError, match="confirm_name"):
        deploy.destroy("acme", "acme-typo")
    assert state.exists("acme")
    result = deploy.destroy("acme", "acme")
    assert result["removed"] == [
        "DNS record bowtie.example.com", "instance i-1", "address 203.0.113.10",
        "this computer's record of it and the stored admin sign-in",
    ]
    # the record was removed, the provider confirmed it, and only then was the address given up
    assert [d[0] for d in cloud.did if isinstance(d, tuple)][-3:] == ["unrecord", "asked", "destroy"]
    assert not state.exists("acme") and state.get_secret("acme", "admin_password") is None
    assert "still_there" not in result  # the record was ours and went with the rest


def test_destroy_stops_while_someone_elses_dns_record_points_at_the_address(cloud, monkeypatch):
    cloud.zone = None  # the user added the record where their domain is hosted
    _plan()
    monkeypatch.setattr(deploy, "_resolves_to", lambda host, ip: True)
    monkeypatch.setattr(deploy, "_points_at", lambda host, ip: "yes")
    _apply()
    result = deploy.destroy("acme", "acme")
    assert result["removed"] == [] and "still points at this deployment's address" in result["blocked"]
    assert state.exists("acme") and not [d for d in cloud.did if d[0] == "destroy"]
    # only after the user accepts leaving the name behind
    result = deploy.destroy("acme", "acme", accept_dangling_dns=True)
    assert "instance i-1" in result["removed"] and "may still point at 203.0.113.10" in result["still_there"]
    assert not state.exists("acme")


def test_a_plan_that_was_never_applied_is_removed_without_touching_the_cloud(cloud):
    _plan()
    result = deploy.destroy("acme", "acme")
    assert result["removed"] == ["the plan; nothing had been created in the cloud"]
    assert cloud.did == [] and not state.exists("acme")


def test_only_the_plan_the_user_was_shown_can_be_applied(cloud):
    first = _plan()
    with pytest.raises(deploy.DeployError, match="not the id of the current plan"):
        deploy.apply("acme", "000000000000")
    second = _plan(instance_type="t3.xlarge")  # a later plan replaces the first
    assert second["plan_id"] != first["plan_id"]
    with pytest.raises(deploy.DeployError, match="not the id of the current plan"):
        deploy.apply("acme", first["plan_id"])
    assert cloud.did == []
    deploy.apply("acme", second["plan_id"])
    assert "firewall" in cloud.did


def test_resources_are_tied_to_an_id_made_for_this_plan(cloud):
    _plan()
    dep_id = state.load("acme")["deployment_id"]
    _apply()
    deploy.status("acme")
    assert len(dep_id) == 32 and cloud.ids == {dep_id}
    deploy.destroy("acme", "acme")
    assert cloud.did[-1] == ("destroy", dep_id)
    _plan()
    assert state.load("acme")["deployment_id"] != dep_id  # never reused


def test_other_cloud_credentials_stop_everything(cloud):
    _plan()
    _apply()
    cloud.account = "999999999999"  # a different account is now signed in
    with pytest.raises(deploy.DeployError, match="belongs to cloud account 123456789012"):
        deploy.destroy("acme", "acme")
    assert state.exists("acme") and not [d for d in cloud.did if d[0] == "destroy"]


def test_an_existing_dns_record_is_never_replaced(cloud):
    cloud.existing_record = "198.51.100.7"  # the name is in use for something else
    _plan()
    with pytest.raises(aws.AwsError, match="already has an A record"):
        _apply()
    assert "launch" not in cloud.did


def test_a_record_the_user_already_made_stays_theirs(cloud, monkeypatch):
    cloud.existing_record = "203.0.113.10"  # already points at this deployment's address
    monkeypatch.setattr(deploy, "_resolves_to", lambda host, ip: True)
    monkeypatch.setattr(deploy, "_points_at", lambda host, ip: "yes")
    _plan()
    _apply()
    assert state.load("acme")["dns"]["created"] is False
    blocked = deploy.destroy("acme", "acme")
    assert "cannot remove that DNS record" in blocked["blocked"] and cloud.records  # their record is untouched


def test_deployment_names_cannot_collide_with_environment_labels(cloud):
    with pytest.raises(deploy.DeployError, match='cannot start with "env-"'):
        deploy.plan("env-0123456789abcdef", "aws", "admin@example.com", hostname="bowtie.example.com")


def test_forgetting_an_attached_controller_touches_no_cloud(cloud, live):
    result = deploy.destroy(live, live)
    assert "was not touched" in result["removed"][0]
    assert not any(isinstance(d, tuple) and d[0] == "destroy" for d in cloud.did)


# -- first configuration -----------------------------------------------------------------------


def test_first_configuration_can_be_repeated(ctl, fake):
    dep = {"name": "acme", "hostname": fake.host, "network": {"cidr": "172.31.0.0/16"},
           "telemetry": False, "starter_access": True, "naming": "own_domain", "org_name": "Acme"}
    first = bootstrap.run(ctl, dep)
    second = bootstrap.run(ctl, dep)
    assert first["telemetry"] == "switched off" and second["telemetry"] == "already off"
    assert "already routable" in second["routing"]
    assert len(fake.ranges) == 1 and len(fake.policies) == 1 and len(fake.resources) == 1
    assert len(fake.pools) == 1 and len(fake.dns) == 1
    assert "already" in second["device_addresses"] and "already" in second["dns"]
    assert second["organization"] == "left as it was"


def test_an_unattended_controller_gets_what_the_wizard_would_have_made(ctl, fake):
    dep = {"name": "acme", "hostname": fake.host, "network": {"cidr": "172.31.0.0/16"},
           "telemetry": False, "starter_access": False, "naming": "own_domain", "org_name": "Acme Rockets"}
    done = bootstrap.run(ctl, dep)
    assert fake.org == {"name": "Acme Rockets", "domain": "example.com"}
    (pool,) = fake.pools.values()
    assert pool["range"] == "10.128.0.0/16" and pool["assign-addresses-from-here"] == "always-assign-random"
    assert list(pool["site-strategies"].values()) == [{"type": "nat"}]
    (dns,) = fake.dns.values()
    assert dns["name"] == "example.com" and dns["strategy_dns64"] == "fallback"
    assert sorted(s["addr"] for s in dns["servers"].values()) == ["1.1.1.1", "8.8.8.8"]
    assert [e["name"] for e in dns["dns64_exclude"].values()] == ["bowtie.example.com"]
    assert "10.128.0.0/16" in done["device_addresses"]


def test_device_addresses_avoid_the_controllers_own_network(ctl, fake):
    dep = {"name": "acme", "hostname": fake.host, "network": {"cidr": "10.128.4.0/22"},
           "telemetry": True, "starter_access": False, "naming": "own_domain"}
    bootstrap.run(ctl, dep)
    assert next(iter(fake.pools.values()))["range"] == "10.129.0.0/16"


def test_a_wizard_built_controller_is_not_given_a_second_set_of_defaults(ctl, fake):
    dep = {"name": "acme", "hostname": fake.host, "network": {"cidr": "172.31.0.0/16"},
           "telemetry": False, "starter_access": False, "naming": "bowtie_direct"}
    fake.pools["wizard"] = {"id": "wizard", "range": "10.128.0.0/16"}  # what the wizard made
    done = bootstrap.run(ctl, dep)
    assert list(fake.pools) == ["wizard"] and not fake.dns and fake.org["name"] == "Demonstration"
    assert done["device_addresses"] == "devices already get private IPv4 addresses"


def test_a_wizard_built_controller_whose_device_range_was_refused_gets_one(ctl, fake):
    # The wizard drops its device range when it overlaps the network it was given.
    dep = {"name": "acme", "hostname": fake.host, "network": {"cidr": "10.128.4.0/22"},
           "telemetry": False, "starter_access": False, "naming": "own_domain", "first_boot": "wizard"}
    bootstrap.run(ctl, dep)
    assert [p["range"] for p in fake.pools.values()] == ["10.129.0.0/16"] and not fake.dns


# -- controller session ----------------------------------------------------------------------


def test_session_is_renewed_when_the_controller_says_it_expired(ctl, fake):
    ctl.get("/users")
    fake.expire_next = True
    assert ctl.get("/users")
    assert fake.logins == 2


def test_wrong_password_is_a_plain_error(fake):
    bad = Controller(fake.host, fake.email, "wrong", transport=fake.transport)
    with pytest.raises(ControllerError, match="Sign-in to bowtie.example.com failed"):
        bad.get("/users")


def test_secret_looking_fields_never_leave():
    cleaned = scrub({"name": "x", "dex_client_secret": "s3", "nested": [{"password_hash": "h", "ok": 1}],
                     "BOWTIE_SYNC_PSK": "p", "empty_secret": ""})
    assert cleaned == {"name": "x", "dex_client_secret": "<hidden>", "nested": [{"password_hash": "<hidden>", "ok": 1}],
                       "BOWTIE_SYNC_PSK": "<hidden>", "empty_secret": ""}


# -- one operation at a time, and a plan that cannot be lost -------------------------------


def test_a_second_operation_on_the_same_deployment_does_not_run_alongside(cloud):
    _plan()
    with state.deployment_lock("acme"):
        for busy in (lambda: _apply(), lambda: deploy.status("acme"), lambda: deploy.destroy("acme", "acme"), _plan):
            with pytest.raises(state.Busy, match="still running"):
                busy()
    assert cloud.did == [] and state.load("acme")["phase"] == "planned"
    _apply()  # the lock is free again


def test_an_interrupted_apply_keeps_what_it_made_and_cannot_be_planned_over(cloud):
    plan = _plan()
    cloud.fail_on = "address"
    with pytest.raises(aws.AwsError):
        deploy.apply("acme", plan["plan_id"])
    record = state.load("acme")
    assert record["phase"] == "applying" and record["firewall"] == "sg-1" and "address" not in record
    # a new plan would have forgotten the firewall rule that now exists
    with pytest.raises(deploy.DeployError, match="already exists"):
        _plan()
    assert "did not finish" in deploy.status("acme")["next"]
    # finishing it takes the same approved plan id, and makes nothing twice
    with pytest.raises(deploy.DeployError, match="not the id of the current plan"):
        deploy.apply("acme", "000000000000")
    cloud.fail_on = None
    deploy.apply("acme", plan["plan_id"])
    assert cloud.did.count("firewall") == 1 and cloud.did.count("address") == 1
    assert state.load("acme")["phase"] != "applying"


def test_an_interrupted_apply_can_be_removed(cloud):
    plan = _plan()
    cloud.fail_on = "address"
    with pytest.raises(aws.AwsError):
        deploy.apply("acme", plan["plan_id"])
    result = deploy.destroy("acme", "acme")
    assert cloud.did[-1][0] == "destroy"
    assert "instance i-1" in result["removed"] and not state.exists("acme")


def test_the_plan_id_is_needed_at_every_later_step_too(cloud):
    _plan()
    _apply()
    with pytest.raises(deploy.DeployError, match="not the id of the current plan"):
        deploy.apply("acme", "000000000000")


# -- records made by 0.2.0 -----------------------------------------------------------------


def _old_record(phase="ready"):
    _plan()
    _apply()
    record = state.load("acme")
    for key in ("deployment_id", "plan_id", "applied_plan"):
        record.pop(key, None)
    record.update(phase=phase, instance_id="i-1")
    state.save("acme", record)


def test_a_record_without_its_own_id_gets_no_cloud_changes(cloud):
    _old_record(phase="awaiting_dns")
    before = list(cloud.did)
    assert "0.2.0" in deploy.status("acme")["problem"]
    with pytest.raises(deploy.DeployError, match="not the id of the current plan"):
        deploy.apply("acme", "anything")
    assert cloud.did == before


def test_removing_an_old_record_deletes_nothing_in_the_cloud(cloud):
    _old_record()
    before = list(cloud.did)
    cloud.left = ["instance i-1", "address 203.0.113.10 (eipalloc-1)"]
    result = deploy.destroy("acme", "acme")
    assert result["removed"] == [] and result["still_there"] == cloud.left and "0.2.0" in result["blocked"]
    assert cloud.did == before and state.exists("acme")
    cloud.left = []  # the user removed them in the cloud console
    result = deploy.destroy("acme", "acme")
    assert "already gone" in result["removed"][0] and cloud.did == before and not state.exists("acme")


@pytest.mark.parametrize("module", ["aws", "gcp"])
@pytest.mark.parametrize("missing", [None, "", "prod", "0" * 31, "G" * 32])
def test_no_cloud_lookup_is_ever_made_by_name_alone(module, missing):
    import importlib

    provider = importlib.import_module(f"bowtie_mcp.{module}")
    with pytest.raises(Exception, match="no id of its own"):
        provider._id(missing)
    assert provider._id("0123456789abcdef0123456789abcdef")


# -- the name and the address at removal ------------------------------------------------------


def test_a_record_of_ours_that_someone_changed_still_blocks_removal(cloud):
    _plan()
    _apply()
    cloud.records["bowtie.example.com"] = ["203.0.113.10", "198.51.100.7"]  # edited since
    result = deploy.destroy("acme", "acme")
    assert "still points at this deployment's address" in result["blocked"]
    assert not [d for d in cloud.did if d[0] == "destroy"] and state.exists("acme")


def test_a_dns_check_that_fails_blocks_removal_instead_of_passing(cloud, monkeypatch):
    cloud.zone = None
    _plan()
    monkeypatch.setattr(deploy, "_resolves_to", lambda host, ip: True)
    _apply()
    monkeypatch.setattr(deploy, "_points_at", lambda host, ip: "unknown")
    result = deploy.destroy("acme", "acme")
    assert "could not be checked" in result["blocked"] and state.exists("acme")
    assert not [d for d in cloud.did if d[0] == "destroy"]


def _destroyed(cloud):
    """The times the address was given up."""
    return [d for d in cloud.did if d[0] == "destroy"]


def _held(result):
    return "kept reserved" in result.get("still_there", "") and "blocked" in result


def test_the_address_is_kept_for_the_lifetime_the_removed_record_actually_had(cloud, monkeypatch):
    _plan()
    _apply()
    cloud.ttl = 90  # someone raised it after these tools published it with their own
    waited = []
    monkeypatch.setattr(deploy.time, "sleep", waited.append)
    deploy.destroy("acme", "acme")
    assert len(waited) == 1 and 85 < waited[0] <= 90


def test_the_address_is_not_given_up_until_the_provider_confirms_the_record_is_gone_everywhere(cloud, monkeypatch):
    _plan()
    _apply()
    cloud.confirmed = False  # the zone lists it as gone; not every name server has caught up
    waited = []
    monkeypatch.setattr(deploy.time, "sleep", waited.append)
    result = deploy.destroy("acme", "acme")
    assert _held(result) and "has not yet confirmed" in result["blocked"]
    assert result["removed"] == ["DNS record bowtie.example.com", "instance i-1"]  # everything but the address
    record = state.load("acme")
    assert not _destroyed(cloud) and record["phase"] == "address_held" and record["dns"]["change_id"] == "/change/C1"
    assert not record["dns"].get("removed_at")
    assert "kept reserved" in deploy.status("acme")["next"]
    # asked again later: the same change is followed, nothing is removed twice, and no agreement is needed
    cloud.confirmed = True
    result = deploy.destroy("acme", "acme")
    assert result["removed"][0] == "address 203.0.113.10" and not state.exists("acme")
    assert [d[0] for d in cloud.did if isinstance(d, tuple)][-5:] == ["unrecord", "asked", "all-but-address", "asked", "destroy"]


def test_the_wait_for_resolvers_starts_when_the_provider_confirms_not_when_removal_was_asked(cloud, monkeypatch):
    _plan()
    _apply()
    cloud.ttl, cloud.confirmed = 60, False
    now = [1_000_000.0]
    monkeypatch.setattr(deploy.time, "time", lambda: now[0])
    waited = []
    monkeypatch.setattr(deploy.time, "sleep", waited.append)
    assert _held(deploy.destroy("acme", "acme"))
    now[0] += 600  # ten minutes pass before the provider confirms
    cloud.confirmed = True
    deploy.destroy("acme", "acme")
    assert waited == [60.0]


def test_a_provider_that_cannot_confirm_a_removal_keeps_the_address_until_the_person_says(cloud, monkeypatch):
    _plan()
    _apply()
    cloud.CONFIRMS_REMOVAL, cloud.ttl = False, 60  # like Cloud DNS: "done" means sent, not served
    waited = []
    monkeypatch.setattr(deploy.time, "sleep", waited.append)
    result = deploy.destroy("acme", "acme")
    assert _held(result) and "does not say when all of its name servers" in result["blocked"]
    assert "accept_dangling_dns=true" in result["blocked"] and "lifetime of 60 seconds" in result["blocked"]
    assert result["removed"] == ["DNS record bowtie.example.com", "instance i-1"]
    # However long passes, time alone never releases it.
    now = deploy.time.time()
    monkeypatch.setattr(deploy.time, "time", lambda: now + 86400)
    again = deploy.destroy("acme", "acme")
    assert _held(again) and again["removed"] == [] and not _destroyed(cloud) and waited == []
    result = deploy.destroy("acme", "acme", accept_dangling_dns=True)
    assert result["removed"][0] == "address 203.0.113.10" and not state.exists("acme") and waited == []
    assert "still_there" not in result  # the record itself is gone


def test_a_record_with_a_long_lifetime_is_waited_for_across_calls_with_only_the_address_kept(cloud, monkeypatch):
    _plan()
    _apply()
    cloud.ttl = 3600
    now = [1_000_000.0]
    monkeypatch.setattr(deploy.time, "time", lambda: now[0])
    waited = []
    monkeypatch.setattr(deploy.time, "sleep", waited.append)
    result = deploy.destroy("acme", "acme")
    assert _held(result) and "(3600 seconds)" in result["blocked"] and "about 60 more minutes" in result["blocked"]
    assert "instance i-1" in result["removed"] and not _destroyed(cloud) and waited == [] and state.exists("acme")
    now[0] += 1800
    assert "about 30 more minutes" in deploy.destroy("acme", "acme")["blocked"]
    now[0] += 1790
    result = deploy.destroy("acme", "acme")
    assert result["removed"][0] == "address 203.0.113.10" and waited == [10.0]
    assert len([d for d in cloud.did if d[0] == "unrecord"]) == 1


def test_a_record_layout_these_tools_do_not_interpret_blocks_removal(cloud):
    _plan()
    _apply()
    cloud.other.add("bowtie.example.com")  # now several record sets under the name, or an alias
    result = deploy.destroy("acme", "acme")
    assert "could not be checked" in result["blocked"] and result["removed"] == []
    assert not [d for d in cloud.did if d[0] in ("destroy", "all-but-address")] and state.exists("acme")


def test_a_record_of_ours_that_someone_else_removed_keeps_the_address_until_the_person_says(cloud, monkeypatch):
    _plan()
    _apply()
    del cloud.records["bowtie.example.com"]  # or the removal was asked for and this computer stopped before noting it
    waited = []
    monkeypatch.setattr(deploy.time, "sleep", waited.append)
    result = deploy.destroy("acme", "acme")
    assert _held(result) and "did not remove it themselves" in result["blocked"]
    assert "accept_dangling_dns=true" in result["blocked"] and not _destroyed(cloud) and waited == []
    dns = state.load("acme")["dns"]
    assert dns["created"] is False and dns["lost"] is True and not [d for d in cloud.did if d[0] == "asked"]
    assert _held(deploy.destroy("acme", "acme"))
    assert "address 203.0.113.10" in deploy.destroy("acme", "acme", accept_dangling_dns=True)["removed"]


def test_a_name_kept_somewhere_else_that_stopped_pointing_here_keeps_the_address_until_the_person_says(cloud, monkeypatch):
    cloud.zone = None  # the user keeps the record where their domain is hosted
    _plan()
    monkeypatch.setattr(deploy, "_resolves_to", lambda host, ip: True)
    _apply()
    deploy.status("acme")  # the name led here, so the Controller was started
    monkeypatch.setattr(deploy, "_points_at", lambda host, ip: "no")  # they have since deleted their record
    result = deploy.destroy("acme", "acme")
    assert _held(result) and "do not manage that DNS record" in result["blocked"] and "instance i-1" in result["removed"]
    assert not _destroyed(cloud)
    assert "address 203.0.113.10" in deploy.destroy("acme", "acme", accept_dangling_dns=True)["removed"]


def test_an_address_no_name_ever_led_to_is_given_up_at_once(cloud, monkeypatch):
    cloud.zone = None
    _plan()
    monkeypatch.setattr(deploy, "_resolves_to", lambda host, ip: False)
    _apply()  # waiting for the user to add a record they never added: nothing was started
    monkeypatch.setattr(deploy, "_points_at", lambda host, ip: "no")
    result = deploy.destroy("acme", "acme")
    assert "address 203.0.113.10" in result["removed"] and not state.exists("acme")


def test_the_user_can_accept_the_risk_and_skip_the_waits(cloud, monkeypatch):
    _plan()
    _apply()
    cloud.ttl, cloud.confirmed = 3600, False
    waited = []
    monkeypatch.setattr(deploy.time, "sleep", waited.append)
    result = deploy.destroy("acme", "acme", accept_dangling_dns=True)
    assert "instance i-1" in result["removed"] and waited == [] and not state.exists("acme")


def test_a_retried_launch_sends_the_same_request(cloud, monkeypatch):
    monkeypatch.setattr(deploy, "_resolves_to", lambda host, ip: True)
    _plan()
    _apply()
    deploy.status("acme")
    first = cloud.user_data
    assert first and "$argon2i$" in first
    record = state.load("acme")
    record["phase"] = "awaiting_dns"  # as if the launch had been interrupted before it was recorded
    record.pop("instance_id", None)
    state.save("acme", record)
    deploy.status("acme")
    assert cloud.did.count("launch") == 2 and cloud.user_data == first


def test_whether_a_name_points_at_an_address(monkeypatch):
    import socket

    def answers(*ips):
        return lambda *a, **k: [(socket.AF_INET, 0, 0, "", (ip, 443)) for ip in ips]

    monkeypatch.setattr(deploy.socket, "getaddrinfo", answers("198.51.100.7", "203.0.113.10"))
    assert deploy._points_at("bowtie.example.com", "203.0.113.10") == "yes"  # one of several still counts
    monkeypatch.setattr(deploy.socket, "getaddrinfo", answers("198.51.100.7"))
    assert deploy._points_at("bowtie.example.com", "203.0.113.10") == "no"

    def fail(code):
        def lookup(*a, **k):
            raise socket.gaierror(code, "x")
        return lookup

    monkeypatch.setattr(deploy.socket, "getaddrinfo", fail(socket.EAI_NONAME))
    assert deploy._points_at("bowtie.example.com", "203.0.113.10") == "no"
    monkeypatch.setattr(deploy.socket, "getaddrinfo", fail(socket.EAI_AGAIN))
    assert deploy._points_at("bowtie.example.com", "203.0.113.10") == "unknown"
