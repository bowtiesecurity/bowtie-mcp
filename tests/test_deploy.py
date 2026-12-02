import pytest
import yaml
from argon2.low_level import Type, verify_secret

from bowtie_mcp import bootstrap, cloudinit, deploy, state
from bowtie_mcp.controller import Controller, ControllerError, scrub

IMAGE = {"id": "ami-1", "name": "bowtie-controller-amazon-26.11.003", "version": "26.11.003", "root_device": "/dev/xvda"}
NET = {"vpc_id": "vpc-1", "cidr": "172.31.0.0/16", "subnet": "subnet-1", "zone": "us-west-2a"}


class FakeCloud:
    """Stands in for a cloud module; records what the deployment asked for."""

    DEFAULT_TYPE = "t3.medium"
    DISK_GB = 50
    DNS_SERVICE = "Route 53"

    def __init__(self, zone=None):
        self.zone = zone
        self.did: list = []
        self.user_data = None

    def connect(self, region, account=None):
        return {"region": region or "us-west-2", "account": account}

    def identity(self, sess):
        return {"account": "123456789012", "signed_in_as": "arn:aws:iam::123456789012:user/me",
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

    def ensure_firewall(self, sess, name, net):
        self.did.append("firewall")
        return "sg-1"

    def ensure_address(self, sess, name):
        self.did.append("address")
        return {"id": "eipalloc-1", "ip": "203.0.113.10"}

    def upsert_record(self, sess, zone_id, hostname, ip):
        self.did.append(("record", zone_id, hostname, ip))

    def launch(self, sess, name, image, net, firewall_id, address, instance_type, user_data):
        self.did.append("launch")
        self.user_data = user_data
        return "i-1"

    def destroy(self, sess, name, dns=None):
        self.did.append(("destroy", dns))
        return ["instance i-1", "address 203.0.113.10"]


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
    assert "/var/lib/bowtie/skip-gui-init" in files
    email, hashed = files["/var/lib/bowtie/init-users"].strip().split(":", 1)
    assert email == "admin@example.com"
    assert hashed.startswith("$argon2i$")  # the controller rejects $argon2id$
    assert verify_secret(hashed.encode(), password.encode(), Type.I)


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
    status = deploy.apply("acme")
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
    deploy.apply("acme")
    deploy.status("acme")
    writes = [(m, p) for m, p, _ in fake.calls if m == "POST"]
    assert writes[0] == ("POST", "/organization/config/telemetry")
    assert not any(fake.telemetry.values())
    assert fake.ranges[0]["range"] == "172.31.0.0/16" and fake.ranges[0]["is_v4"] is True
    (rule,) = fake.policies.values()
    assert rule["action"] == "Accept" and "User" in rule["source"]["predicate"]


def test_telemetry_is_left_on_by_default(cloud, fake):
    _plan(starter_access=False)
    deploy.apply("acme")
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
    status = deploy.apply("acme")
    assert status["phase"] == "awaiting_dns" and "launch" not in cloud.did
    assert "bowtie.example.com  A  203.0.113.10" in status["next"]
    monkeypatch.setattr(deploy, "_resolves_to", lambda host, ip: True)
    assert deploy.status("acme")["phase"] == "booting"
    assert deploy.status("acme")["phase"] == "ready"
    assert cloud.did.count("launch") == 1


def test_apply_can_be_run_again_without_creating_things_twice(cloud):
    _plan()
    deploy.apply("acme")
    first = list(cloud.did)
    password = state.get_secret("acme", "admin_password")
    deploy.apply("acme")
    assert cloud.did == first
    assert state.get_secret("acme", "admin_password") == password


def test_a_live_deployment_cannot_be_planned_over(cloud):
    _plan()
    deploy.apply("acme")
    deploy.status("acme")
    with pytest.raises(deploy.DeployError, match="already exists"):
        _plan()


def test_destroy_needs_the_name_repeated_and_forgets_everything(cloud):
    _plan()
    deploy.apply("acme")
    with pytest.raises(deploy.DeployError, match="confirm_name"):
        deploy.destroy("acme", "acme-typo")
    assert state.exists("acme")
    result = deploy.destroy("acme", "acme")
    assert result["removed"] == [
        "instance i-1", "address 203.0.113.10", "this computer's record of it and the stored admin sign-in",
    ]
    assert cloud.did[-1][0] == "destroy" and cloud.did[-1][1]["zone_id"] == "Z1"
    assert not state.exists("acme") and state.get_secret("acme", "admin_password") is None
    assert "still_there" not in result  # the record was ours and went with the rest


def test_destroy_says_when_the_users_own_dns_record_is_left_behind(cloud, monkeypatch):
    cloud.zone = None  # the user added the record where their domain is hosted
    _plan()
    monkeypatch.setattr(deploy, "_resolves_to", lambda host, ip: True)
    deploy.apply("acme")
    result = deploy.destroy("acme", "acme")
    assert "bowtie.example.com was added by the user" in result["still_there"]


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
    bootstrap.run(ctl, dep)
    assert not fake.pools and not fake.dns and fake.org["name"] == "Demonstration"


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
