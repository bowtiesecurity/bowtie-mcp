"""The bowtie.direct path: finishing the setup wizard without a browser."""

import datetime as dt
import hashlib
import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from websockets.sync.server import serve

from bowtie_mcp import bootstrap, deploy, state, wizard
from bowtie_mcp.controller import ControllerError

KEY = "maple-thirst-orbit-candle-upward"
CONSOLE = (
    "\x1b[2m2026-12-01T20:00:01Z\x1b[0m \x1b[32m INFO\x1b[0m main bowtie_server: This Controller is still "
    "being set up. Please use the following key to continue at your Controller's endpoint: stale-older-key-from-before\n"
    "[   61.2] cloud-init finished\n"
    "\nThis Controller is still being set up. Please use the following key to continue at https://203.0.113.10: "
    f"{KEY}\n\n"
    "When connecting over self-signed TLS, these fingerprints may be trusted:\n"
    "{fp} (name: bowtie)\n"
)


# -- reading the console -----------------------------------------------------------------


def test_the_newest_key_and_the_fingerprints_are_read_from_the_console():
    fingerprint = ":".join(["AB"] * 32)
    key, pins = wizard.read_console(CONSOLE.format(fp=fingerprint))
    assert key == KEY and pins == [fingerprint]


def test_nothing_is_found_before_the_banner_appears():
    assert wizard.read_console("[  12.1] Reached target network-online.target\n") == (None, [])
    assert wizard.read_console("") == (None, [])


def test_the_cookie_is_the_hashed_key_the_wizard_expects():
    # base64(sha256(key)), percent-encoded the way a browser returns it
    assert wizard.cookie_for("a") == "setup-key=ypeBEsobvcr6wjGzmiPcTaeG7%2FgUfE5yuYB3ha%2FuSLs%3D"


@pytest.mark.parametrize("name, ok", [
    ("Acme Rockets", True), ("acme-2", True), ("A" * 45, True),
    ("ab", False), ("Acme, Inc.", False), ("acme.example", False), ("-acme", False), ("A" * 46, False), ("Ünïcode", False),
])
def test_org_names_are_limited_to_what_makes_a_valid_hostname(name, ok):
    assert bool(wizard.ORG_NAME_RE.match(name)) is ok


# -- a local stand-in for a controller in setup mode ------------------------------------------


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    """A throwaway self-signed certificate, like the one a new controller serves."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "bowtie")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(hours=1)).sign(key, hashes.SHA256())
    )
    folder = tmp_path_factory.mktemp("tls")
    (folder / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (folder / "key.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(folder / "cert.pem", folder / "key.pem")
    # No session tickets from the stand-in. On loopback they arrive while the
    # websocket library is writing its first request from its other thread,
    # and the request is then lost: 87 of 27,400 opening handshakes with
    # tickets on Python 3.11 to 3.13, none of 15,000 without.
    context.num_tickets = 0
    digest = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).digest()
    return context, ":".join(f"{b:02X}" for b in digest)


@pytest.fixture
def http_side(certificate):
    """Answers the wizard's plain HTTPS calls and records what it was sent."""
    context, fingerprint = certificate
    seen = {"requests": []}

    class Handler(BaseHTTPRequestHandler):
        def _reply(self, status, body=b"", headers=()):
            self.send_response(status)
            for key, value in headers:
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen["requests"].append(("POST", self.path, body))
            ok = self.path == "/-net/setup/authenticate" and body == {"key": KEY}
            self._reply(303 if ok else 401, headers=[("Location", "/setup")] if ok else ())

        def do_GET(self):
            seen["requests"].append(("GET", self.path, self.headers.get("Cookie")))
            if self.headers.get("Cookie") != wizard.cookie_for(KEY):
                return self._reply(401)
            self._reply(200, json.dumps({"org_name": "Cool Ltd", "hostname": {"value": "bt0"}}).encode())

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield wizard.Setup("127.0.0.1", KEY, [fingerprint], port=server.server_address[1]), seen
    server.shutdown()


@pytest.fixture
def stream_side(certificate):
    """Speaks the wizard's websocket messages, as read from the controller's source."""
    context, fingerprint = certificate
    seen = {"cookies": [], "messages": []}
    config = {"org_name": "Cool Ltd", "domain": "cool-ltd-4821.bowtie.direct",
              "hostname": {"value": "bt0", "ready_to_dns": False}}

    def handler(ws):
        seen["cookies"].append(ws.request.headers.get("Cookie"))
        for frame in ws:
            message = json.loads(frame)
            seen["messages"].append(message)
            kind, value = message["type"], message.get("value") or {}
            if kind == "update-setup-configuration" and "org_name" in value:
                config["org_name"] = value["org_name"]
                config["domain"] = value["org_name"].lower().replace(" ", "-") + "-7001.bowtie.direct"
            elif kind == "update-setup-configuration" and "site_range" in value:
                ws.send(json.dumps({"type": "network-invalid"}))
                continue
            elif kind == "finalize-dns":
                config["hostname"]["ready_to_dns"] = True
            elif kind != "get-setup-configuration":
                continue  # like the real one: an update that changes nothing gets no reply
            ws.send(json.dumps({"type": "setup-configuration", "value": config}))

    server = serve(handler, "127.0.0.1", 0, ssl=context)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.socket.getsockname()[1]
    yield wizard.Setup("127.0.0.1", KEY, [fingerprint], port=port), seen
    server.shutdown()


def test_the_pinned_connection_reads_state_without_ever_sending_the_key(http_side):
    setup, seen = http_side
    assert setup.state()["org_name"] == "Cool Ltd"
    assert seen["requests"] == [("GET", "/-net/setup", wizard.cookie_for(KEY))]


def test_a_certificate_the_console_did_not_print_gets_nothing(http_side):
    setup, seen = http_side
    impostor = wizard.Setup(setup.ip, KEY, [":".join(["00"] * 32)], port=setup.port)
    with pytest.raises(wizard.WizardError, match="not one it printed"):
        impostor.state()
    with pytest.raises(wizard.WizardError, match="not one it printed"):
        impostor.exchange([{"type": "finalize-dns"}], lambda s: True, seconds=2)
    assert seen["requests"] == []  # nothing sent


def test_a_wrong_key_is_reported_plainly(http_side):
    setup, _ = http_side
    wrong = wizard.Setup(setup.ip, "not-the-key", setup.pins, port=setup.port)
    with pytest.raises(wizard.WizardError, match="did not accept the setup key"):
        wrong.state()


def test_setting_the_org_name_returns_the_name_bowtie_will_register(stream_side):
    setup, seen = stream_side
    result = setup.exchange(
        [{"type": "update-setup-configuration", "value": {"org_name": "Acme Rockets"}}],
        lambda s: s.get("org_name") == "Acme Rockets", seconds=5,
    )
    assert wizard.fqdn_of(result) == "bt0.acme-rockets-7001.bowtie.direct"
    assert seen["cookies"] == [wizard.cookie_for(KEY)]
    assert seen["messages"][0]["value"] == {"org_name": "Acme Rockets"}


def test_a_value_the_controller_rejects_is_an_error_not_a_silent_stall(stream_side):
    setup, _ = stream_side
    with pytest.raises(wizard.WizardError, match="network-invalid"):
        setup.exchange([{"type": "update-setup-configuration", "value": {"site_range": "10.9.0.0/16"}}],
                       lambda s: False, seconds=5)


def test_a_missing_confirmation_is_an_error(stream_side):
    setup, _ = stream_side
    tls = wizard._pinned_stream(setup.ip, setup.pins, setup.port)
    with pytest.raises(wizard.WizardError, match="never confirmed"):
        wizard._exchange(
            lambda: wizard.ws_connect(f"ws://{setup.ip}/-net/setup/stream", sock=tls,
                                      additional_headers={"Cookie": setup.cookie}),
            [], lambda s: True, seconds=1, want_reply="user-saved")


# -- the deployment flow around it --------------------------------------------------------------


class FakeSetup:
    """Scripted controller-in-setup. Records the order of everything asked of it."""

    def __init__(self, world):
        self.world = world

    def state(self):
        self.world["log"].append("state")
        return json.loads(json.dumps(self.world["state"]))

    def exchange(self, messages, done, seconds=20):
        for message in messages:
            self.world["log"].append(("on_address", message))
            value = message.get("value") or {}
            current = self.world["state"]
            # In the order the Controller applies them.
            if "hostname" in value:
                current["hostname"]["value"] = value["hostname"]
            if "domain" in value:
                current["domain"] = value["domain"]
            if "org_name" in value:
                current["org_name"] = value["org_name"]
                if current["domain"].endswith(".bowtie.direct"):  # only a bowtie.direct name is re-rolled
                    current["domain"] = "acme-rockets-%d.bowtie.direct" % self.world["roll"]
                    self.world["roll"] += 1
            if message["type"] == "finalize-dns":
                self.world["state"]["hostname"]["ready_to_dns"] = True
        return self.state()

    def name_is_live(self, fqdn):
        return self.world["live"]

    def finished(self, fqdn):
        return self.world["committed"]

    def exchange_on_name(self, fqdn, messages, done, seconds=20, want_reply=None):
        self.world["log"].append(("on_name", fqdn, messages[0]))
        value = messages[0].get("value") or {}
        current = self.world["state"]
        current["owners"] = {email: {} for email in value.get("owners", {})}  # passwords are never shown
        current["ipv4_pool"] = value.get("ipv4_pool") or None
        current.setdefault("join", {})
        current["ready_to_initialize"] = True
        for meddle in self.world.get("meddle", []):  # someone else using the setup key meanwhile
            meddle(current)
        return self.state()

    def commit(self, fqdn):
        self.world["log"].append(("commit", fqdn))
        self.world["committed"] = True


@pytest.fixture
def direct(monkeypatch, fake):
    from test_deploy import FakeCloud

    cloud = FakeCloud()
    real_provider = deploy._provider
    monkeypatch.setattr(deploy, "_provider", lambda n: real_provider(n) and cloud)
    world = {
        "log": [], "roll": 4821, "live": False, "committed": False,
        "state": {"org_name": "Cool Ltd", "domain": "cool-ltd-1111.bowtie.direct", "tls_ok": False,
                  "hostname": {"value": "bt0", "public_ip": None, "test_ok": False, "ready_to_dns": False},
                  "network_options": {}, "ready_to_initialize": False,
                  "tls": "acme", "site_configuration": {"type": "new"}, "sso_files": []},
    }
    monkeypatch.setattr(deploy.wizard, "Setup", lambda ip, key, pins: FakeSetup(world))
    world["key_verdict"] = "right"  # what the running Controller says of the stored sync key
    monkeypatch.setattr(deploy.cluster, "check_sync_key", lambda host, key: world["key_verdict"])

    def controller_for(name):
        from bowtie_mcp.controller import Controller
        dep = state.load(name)
        fake.host = dep["hostname"]
        fake.password = state.get_secret(name, "admin_password")
        return Controller(dep["hostname"], dep["admin_email"], fake.password, transport=fake.transport)

    monkeypatch.setattr(deploy, "controller_for", controller_for)
    monkeypatch.setattr(deploy, "_resolves_to", lambda host, ip: True)
    deploy.plan("acme", "aws", "admin@example.com", region="us-west-2", bowtie_direct=True, org_name="Acme Rockets")
    return cloud, world


def test_the_plan_says_what_the_bowtie_direct_option_sends(direct):
    plan = deploy._describe_plan(state.load("acme"))
    assert any("bt0.acme-rockets-NNNN.bowtie.direct" in line for line in plan["will_create"])
    told = " ".join(plan["what_bowtie_receives"])
    assert "hostname, public IP address and organization name" in told and "api.ipify.org" in told
    assert any("switched off (not deleted)" in line for line in plan["after_boot"])


def test_bowtie_direct_and_a_hostname_cannot_both_be_given():
    with pytest.raises(deploy.DeployError, match="not both"):
        deploy.plan("x-1", "aws", "a@example.com", hostname="bowtie.example.com", bowtie_direct=True, org_name="Acme")
    with pytest.raises(deploy.DeployError, match="needs org_name"):
        deploy.plan("x-1", "aws", "a@example.com", bowtie_direct=True, org_name="Acme, Inc.")


def test_the_whole_bowtie_direct_path_in_order(direct, fake, monkeypatch):
    cloud, world = direct
    status = deploy.apply("acme", state.load("acme")["plan_id"])
    assert status["phase"] == "wizard_key"
    # launched in wizard mode: nothing seeded, no unattended flag
    assert "skip-gui-init" not in cloud.user_data and "init-users" not in cloud.user_data

    cloud.console = CONSOLE.format(fp=":".join(["AB"] * 32))
    assert deploy.status("acme")["phase"] == "wizard_name"
    assert state.get_secret("acme", "setup_key") == KEY

    # the controller has not found its network or address yet: wait, send nothing
    assert deploy.status("acme")["phase"] == "wizard_name"
    assert world["log"] == ["state"]

    world["state"]["hostname"]["public_ip"] = "203.0.113.10"
    world["state"]["network_options"] = {"ens5": ["172.31.5.9/20"]}
    status = deploy.status("acme")
    assert status["phase"] == "wizard_dns" and status["hostname"] == "bt0.acme-rockets-4821.bowtie.direct"

    # name not resolving yet, then flags without a real certificate: still waiting
    assert deploy.status("acme")["phase"] == "wizard_dns"
    world["state"]["hostname"]["test_ok"] = world["state"]["tls_ok"] = True
    assert deploy.status("acme")["phase"] == "wizard_dns"
    world["live"] = True
    assert deploy.status("acme")["phase"] == "wizard_admin"

    assert deploy.status("acme")["phase"] == "booting"
    assert state.get_secret("acme", "setup_key") in (None, "")
    status = deploy.status("acme")
    assert status["phase"] == "ready" and status["url"] == "https://bt0.acme-rockets-4821.bowtie.direct"

    sent = [entry for entry in world["log"] if isinstance(entry, tuple)]
    kinds = [(e[0], (e[1] if e[0] != "on_name" else e[2]).get("type") if e[0] != "commit" else None) for e in sent]
    assert kinds == [("on_address", "update-setup-configuration"), ("on_address", "finalize-dns"),
                     ("on_name", "update-setup-configuration"), ("commit", None)]
    # the organization name went once; the password went only over the final, publicly certified name
    password = state.get_secret("acme", "admin_password")
    assert sent[0][1]["value"] == {"org_name": "Acme Rockets"}
    assert password not in json.dumps([e for e in sent if e[0] == "on_address"])
    on_name = sent[2]
    assert on_name[1] == "bt0.acme-rockets-4821.bowtie.direct"
    key = state.get_secret("acme", "sync_key")
    assert len(key) == 43 and key not in json.dumps([e for e in sent if e[0] == "on_address"])
    assert on_name[2]["value"] == {"owners": {"admin@example.com": {"password": password}},
                                   "nic": ["ens5", "172.31.5.9/20"], "site_range": "172.31.0.0/16",
                                   "ipv4_pool": "10.128.0.0/16", "psk": key}

    # the name stays in Bowtie's DNS, so removal stops until the user accepts that
    monkeypatch.setattr(deploy, "_points_at", lambda host, ip: "yes")
    blocked = deploy.destroy("acme", "acme")
    assert blocked["removed"] == [] and "Only Bowtie can remove a bowtie.direct name" in blocked["blocked"]
    result = deploy.destroy("acme", "acme", accept_dangling_dns=True)
    assert "bt0.acme-rockets-4821.bowtie.direct may still point at" in result["still_there"]


def test_a_repeated_step_never_resends_the_org_name(direct):
    cloud, world = direct
    deploy.apply("acme", state.load("acme")["plan_id"])
    cloud.console = CONSOLE.format(fp=":".join(["AB"] * 32))
    deploy.status("acme")
    world["state"]["hostname"]["public_ip"] = "203.0.113.10"
    world["state"]["network_options"] = {"ens5": ["172.31.5.9/20"]}
    deploy.status("acme")
    name = state.load("acme")["hostname"]
    # pretend the last save was lost and the step runs again
    dep = state.load("acme")
    dep["phase"] = "wizard_name"
    state.save("acme", dep)
    deploy.status("acme")
    assert state.load("acme")["hostname"] == name and world["roll"] == 4822
    org_messages = [e for e in world["log"] if isinstance(e, tuple) and "org_name" in json.dumps(e)]
    assert len(org_messages) == 1


def test_a_controller_that_sees_the_wrong_address_stops_before_registering_anything(direct):
    cloud, world = direct
    deploy.apply("acme", state.load("acme")["plan_id"])
    cloud.console = CONSOLE.format(fp=":".join(["AB"] * 32))
    deploy.status("acme")
    world["state"]["hostname"]["public_ip"] = "198.51.100.77"
    world["state"]["network_options"] = {"ens5": ["172.31.5.9/20"]}
    status = deploy.status("acme")
    assert status["phase"] == "wizard_name" and "wrong address" in status["problem"]
    assert not [e for e in world["log"] if isinstance(e, tuple)]


def test_first_configuration_switches_off_the_wizards_open_rule(ctl, fake):
    fake.resource_groups["g-open"] = {"id": "g-open", "name": "Allow All", "resources": [], "inherited": []}
    fake.policies["p-open"] = {"id": "p-open", "source": {"id": "s", "predicate": "Always"}, "dest": "g-open",
                               "action": "Accept", "order": 0, "status": "Enabled"}
    dep = {"name": "acme", "hostname": fake.host, "network": {"cidr": "172.31.0.0/16"},
           "telemetry": False, "starter_access": True, "naming": "bowtie_direct"}
    done = bootstrap.run(ctl, dep)
    assert "switched off" in done["default_rule"]
    assert fake.policies["p-open"]["status"] == "Disabled" and "p-open" in fake.policies
    starter = [p for p in fake.policies.values() if p["id"] != "p-open"]
    assert len(starter) == 1 and starter[0]["status"] == "Enabled" and starter[0]["order"] == 1
    assert bootstrap.run(ctl, dep)["default_rule"] == "no allow-everything rule is in force"


def test_the_open_rule_is_closed_even_without_starter_access_and_before_anything_else(ctl, fake):
    fake.resource_groups["g-open"] = {"id": "g-open", "name": "Allow All", "resources": [], "inherited": []}
    fake.policies["p-open"] = {"id": "p-open", "source": {"id": "s", "predicate": "Always"}, "dest": "g-open",
                               "action": "Accept", "order": 0, "status": "Enabled"}
    dep = {"name": "acme", "hostname": fake.host, "network": {"cidr": "172.31.0.0/16"},
           "telemetry": True, "starter_access": False, "naming": "bowtie_direct"}
    bootstrap.run(ctl, dep)
    writes = [path for method, path, _ in fake.calls if method == "POST" and "login" not in path]
    assert writes[0] == "/policy/upsert_policy" and fake.policies["p-open"]["status"] == "Disabled"


def test_a_controller_whose_open_rule_stays_on_is_not_reported_ready(ctl, fake, monkeypatch):
    fake.resource_groups["g-open"] = {"id": "g-open", "name": "Allow All", "resources": [], "inherited": []}
    fake.policies["p-open"] = {"id": "p-open", "source": {"id": "s", "predicate": "Always"}, "dest": "g-open",
                               "action": "Accept", "order": 0, "status": "Enabled"}
    fake.fail_on = "/policy/upsert_policy"
    dep = {"name": "acme", "hostname": fake.host, "network": {"cidr": "172.31.0.0/16"},
           "telemetry": True, "starter_access": True, "naming": "bowtie_direct"}
    with pytest.raises(ControllerError):
        bootstrap.run(ctl, dep)
    assert fake.policies["p-open"]["status"] == "Enabled"


# -- a controller that answers plain HTTP where TLS was expected ----------------------------


@pytest.fixture
def plain_side():
    """A controller before it has a name, answering plain HTTP on the TLS port too."""
    seen = {"requests": []}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen["requests"].append(("GET", self.path, self.headers.get("Cookie")))
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield wizard.Setup("127.0.0.1", KEY, [":".join(["AB"] * 32)], port=server.server_address[1]), seen
    server.shutdown()


def test_when_the_controller_offers_no_tls_setup_stops_and_sends_nothing(plain_side):
    setup, seen = plain_side
    with pytest.raises(wizard.WizardError, match="did not offer its temporary certificate"):
        setup.state()
    with pytest.raises(wizard.WizardError, match="did not offer its temporary certificate"):
        setup.exchange([{"type": "finalize-dns"}], lambda s: True)
    # neither the key nor the cookie derived from it left this computer
    assert not [r for r in seen["requests"] if r[2]]


def test_a_name_that_setup_had_already_reserved_must_be_one_we_asked_for(direct):
    cloud, world = direct
    deploy.apply("acme", state.load("acme")["plan_id"])
    cloud.console = CONSOLE.format(fp=":".join(["AB"] * 32))
    deploy.status("acme")
    world["state"]["network_options"] = {"ens5": ["172.31.5.9/20"]}
    world["state"]["hostname"].update(public_ip="203.0.113.10", ready_to_dns=True)
    world["state"]["domain"] = "attacker.example.net"  # finalized by someone else, for another name
    status = deploy.status("acme")
    assert status["phase"] == "wizard_name" and "did not ask for" in status["problem"]
    assert not [e for e in world["log"] if isinstance(e, tuple) and e[0] == "on_name"]


def test_the_admin_sign_in_is_not_sent_to_a_name_that_points_elsewhere(direct, monkeypatch):
    cloud, world = direct
    deploy.apply("acme", state.load("acme")["plan_id"])
    dep = state.load("acme")
    dep.update(phase="wizard_admin", hostname="bt0.acme-rockets-4821.bowtie.direct", wizard_pins=["AB"])
    state.save("acme", dep)
    state.set_secret("acme", "setup_key", KEY)
    monkeypatch.setattr(deploy, "_resolves_to", lambda host, ip: False)
    status = deploy.status("acme")
    assert "admin sign-in was not sent" in status["problem"]
    assert not [e for e in world["log"] if isinstance(e, tuple) and e[0] == "on_name"]


# -- an own-domain deployment set up through the wizard (AWS) ---------------------------------


@pytest.fixture
def own(monkeypatch, fake):
    from test_deploy import FakeCloud

    cloud = FakeCloud(zone={"id": "Z1", "name": "example.com"})
    cloud.WIZARD_OVER_TLS = True  # like AWS
    real_provider = deploy._provider
    monkeypatch.setattr(deploy, "_provider", lambda n: real_provider(n) and cloud)
    world = {
        "log": [], "roll": 4821, "live": False, "committed": False,
        "state": {"org_name": "Cool Ltd", "domain": "cool-ltd-1111.bowtie.direct", "tls_ok": False,
                  "hostname": {"value": "bt0", "public_ip": None, "test_ok": False, "ready_to_dns": False},
                  "network_options": {}, "ready_to_initialize": False,
                  "tls": "acme", "site_configuration": {"type": "new"}, "sso_files": []},
    }
    monkeypatch.setattr(deploy.wizard, "Setup", lambda ip, key, pins: FakeSetup(world))
    world["key_verdict"] = "right"  # what the running Controller says of the stored sync key
    monkeypatch.setattr(deploy.cluster, "check_sync_key", lambda host, key: world["key_verdict"])

    def controller_for(name):
        from bowtie_mcp.controller import Controller
        dep = state.load(name)
        fake.host = dep["hostname"]
        fake.password = state.get_secret(name, "admin_password")
        return Controller(dep["hostname"], dep["admin_email"], fake.password, transport=fake.transport)

    monkeypatch.setattr(deploy, "controller_for", controller_for)
    monkeypatch.setattr(deploy, "_resolves_to", lambda host, ip: True)
    plan = deploy.plan("acme", "aws", "admin@example.com", hostname="bowtie.example.com", region="us-west-2")
    return cloud, world, plan


def test_an_own_domain_deployment_is_set_up_through_its_wizard_and_given_a_sync_key(own):
    cloud, world, plan = own
    assert (
        "The controller is set up through its setup wizard, which checks its name with Bowtie's setup service: "
        "it sends Bowtie its hostname, public IP address and organization name, and asks a third-party service "
        "(api.ipify.org) for its own public address."
    ) in plan["what_bowtie_receives"]
    assert any("the sync key are only sent" in line for line in plan["what_bowtie_receives"])
    assert any("A sync key is made for this deployment" in step for step in plan["after_boot"])
    assert state.load("acme")["first_boot"] == "wizard"

    # Its DNS record is made here, so it is started in its wizard at once.
    assert deploy.apply("acme", state.load("acme")["plan_id"])["phase"] == "wizard_key"
    assert cloud.user_data == "#cloud-config\n{}\n"  # nothing in start-up data, not even a password hash
    assert state.get_secret("acme", "admin_password_hash") is None

    cloud.console = CONSOLE.format(fp=":".join(["AB"] * 32))
    assert deploy.status("acme")["phase"] == "wizard_name"
    world["state"]["hostname"]["public_ip"] = "203.0.113.10"
    world["state"]["network_options"] = {"ens5": ["172.31.5.9/20"]}
    assert deploy.status("acme")["phase"] == "wizard_dns"
    world["state"]["hostname"]["test_ok"] = world["state"]["tls_ok"] = world["live"] = True
    assert deploy.status("acme")["phase"] == "wizard_admin"
    assert deploy.status("acme")["phase"] == "booting"
    status = deploy.status("acme")
    assert status["phase"] == "ready" and status["url"] == "https://bowtie.example.com"

    sent = [entry for entry in world["log"] if isinstance(entry, tuple)]
    assert sent[0] == ("on_address", {"type": "update-setup-configuration", "value": {
        "hostname": "bowtie", "domain": "example.com", "org_name": "Demonstration"}})
    assert sent[1] == ("on_address", {"type": "finalize-dns"})
    key = state.get_secret("acme", "sync_key")
    on_name = [e for e in sent if e[0] == "on_name"]
    assert on_name[0][1] == "bowtie.example.com" and on_name[0][2]["value"]["psk"] == key
    assert key not in json.dumps([e for e in sent if e[0] == "on_address"])
    assert ("commit", "bowtie.example.com") in sent
    # The wizard made the organization's defaults itself; only the unattended path adds them.
    # It was given a device range that avoids the VPC, and the range is checked once it runs.
    assert on_name[0][2]["value"]["ipv4_pool"] == "10.128.0.0/16"
    configured = status["configured"]
    assert "default_rule" in configured and "controller_approval" in configured and "device_addresses" in configured
    assert not {"organization", "dns"} & set(configured)


@pytest.mark.parametrize("meddle, said", [
    (lambda s: s["owners"].update({"someone@else.example": {}}), "its first admin accounts"),
    (lambda s: s["join"].update({"https://elsewhere.example/": {"type": "initial"}}), "Controllers it asked to join"),
    (lambda s: s.update(ipv4_pool=None), "its device address range"),
    (lambda s: s.update(sso_files=["idp.yaml"]), "files uploaded to it"),
    (lambda s: s.update(tls="byo"), "how it gets its certificate"),
])
def test_setup_changed_by_someone_else_is_not_finished(own, meddle, said):
    cloud, world, _plan = own
    world["meddle"] = [meddle]
    deploy.apply("acme", state.load("acme")["plan_id"])
    cloud.console = CONSOLE.format(fp=":".join(["AB"] * 32))
    world["state"]["hostname"].update(public_ip="203.0.113.10", test_ok=True)
    world["state"].update(network_options={"ens5": ["172.31.5.9/20"]}, tls_ok=True)
    world["live"] = True
    for _ in range(4):
        status = deploy.status("acme")
    assert status["phase"] == "wizard_admin" and said in status["problem"] and "not finished" in status["problem"]
    assert not any(e[0] == "commit" for e in world["log"] if isinstance(e, tuple))


def test_where_the_images_wizard_cannot_be_used_the_plan_says_no_controller_can_be_added(direct):
    from test_deploy import FakeCloud

    assert FakeCloud.WIZARD_OVER_TLS is False  # stands in for Google Cloud
    plan = deploy.plan("plain", "gcp", "admin@example.com", hostname="bowtie.example.com", region="us-west1")
    assert any("No sync key is set" in step for step in plan["after_boot"])
    assert state.load("plain")["first_boot"] == "unattended"


def test_a_controller_that_does_not_hold_the_key_it_was_given_is_not_called_ready(own):
    # The wizard never shows its key: someone with the setup key could have replaced it after ours.
    cloud, world, _plan = own
    world["key_verdict"] = "wrong"
    deploy.apply("acme", state.load("acme")["plan_id"])
    cloud.console = CONSOLE.format(fp=":".join(["AB"] * 32))
    world["state"]["hostname"].update(public_ip="203.0.113.10", test_ok=True)
    world["state"].update(network_options={"ens5": ["172.31.5.9/20"]}, tls_ok=True)
    world["live"] = True
    for _ in range(6):
        status = deploy.status("acme")
    assert status["phase"] == "booting" and "does not hold the sync key" in status["problem"]
