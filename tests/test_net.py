"""Reaching a Controller: only the machine that was made, and only answers of a sane size."""

import datetime as dt
import gzip
import ipaddress
import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fake_controller import LAPTOP_ID

from bowtie_mcp import bootstrap, net, redact
from bowtie_mcp.client import BowtieClient
from bowtie_mcp.controller import Controller


def _certificate(folder, name):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    (folder / f"{name}.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (folder / f"{name}.key").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return folder / f"{name}.pem", folder / f"{name}.key"


@pytest.fixture
def machine(tmp_path):
    """A machine on this computer that holds a certificate for bowtie.example.com."""
    cert, key = _certificate(tmp_path, "bowtie.example.com")
    seen = []
    cookies = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.headers.get("Host"), self.path))
            cookies.append(self.headers.get("Cookie"))
            body = json.dumps({"ok": True}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Set-Cookie", "user=session-from-the-machine; Path=/; HttpOnly; Secure")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    context.num_tickets = 0
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    trust = ssl.create_default_context(cafile=str(cert))
    yield {"port": server.server_address[1], "trust": trust, "seen": seen, "cookies": cookies, "folder": tmp_path}
    server.shutdown()


def test_a_controller_being_set_up_is_reached_at_its_reserved_address_under_its_name(machine):
    # The name is not looked up at all: example.com names resolve nowhere useful.
    transport = net.PinnedTransport("bowtie.example.com", "127.0.0.1", port=machine["port"], verify=machine["trust"])
    with httpx.Client(transport=transport) as http:
        assert http.get("https://bowtie.example.com/-net/api/v0/ok").json() == {"ok": True}
    assert machine["seen"] == [("bowtie.example.com", "/-net/api/v0/ok")]


def test_a_session_started_on_a_pinned_connection_carries_on(machine):
    # The sign-in cookie is filed under the Controller's name, so the next request sends it.
    transport = net.PinnedTransport("bowtie.example.com", "127.0.0.1", port=machine["port"], verify=machine["trust"])
    with httpx.Client(transport=transport) as http:
        http.get("https://bowtie.example.com/-net/api/v0/user/login")
        http.get("https://bowtie.example.com/-net/api/v0/policy")
        assert http.cookies.jar and all(c.domain == "bowtie.example.com" for c in http.cookies.jar)
    assert machine["cookies"] == [None, "user=session-from-the-machine"]


def test_the_certificate_at_that_address_must_be_for_the_name(machine):
    transport = net.PinnedTransport("other.example.com", "127.0.0.1", port=machine["port"], verify=machine["trust"])
    with httpx.Client(transport=transport) as http, pytest.raises(httpx.ConnectError):
        http.get("https://other.example.com/")
    assert machine["seen"] == []


def test_a_pinned_connection_goes_nowhere_else(machine):
    transport = net.PinnedTransport("bowtie.example.com", "127.0.0.1", port=machine["port"], verify=machine["trust"])
    with httpx.Client(transport=transport) as http:
        for elsewhere in ("https://evil.example.com/", "http://bowtie.example.com/", "https://bowtie.example.com:8443/"):
            with pytest.raises(httpx.ConnectError, match="only reaches the Controller being set up"):
                http.get(elsewhere)
    assert machine["seen"] == []
    with pytest.raises(ValueError):
        net.PinnedTransport("bowtie.example.com", "not-an-address")


def test_a_new_deployments_controller_is_pinned_to_its_address(monkeypatch):
    from bowtie_mcp import deploy, state

    state.save("acme", {"name": "acme", "hostname": "bowtie.example.com", "admin_email": "a@example.com",
                        "address": {"ip": "203.0.113.10"}, "phase": "booting"})
    state.set_secret("acme", "admin_password", "pw-123456789")
    ctl = deploy.controller_for("acme")
    transport = ctl._http._transport
    assert isinstance(transport, net.PinnedTransport) and (transport._host, transport._ip) == ("bowtie.example.com", "203.0.113.10")
    ctl.close()


# -- answers --------------------------------------------------------------------------


def _controller(handle):
    return Controller("bowtie.example.com", None, None, httpx.MockTransport(handle), api_key=("id", "bts1_secret-value"))


def test_an_answer_larger_than_the_limit_is_refused(monkeypatch):
    monkeypatch.setattr(net, "MAX_RESPONSE_BYTES", 100)
    monkeypatch.setattr(net.bounded, "__defaults__", (100, net.RESPONSE_SECONDS))
    ctl = _controller(lambda request: httpx.Response(200, content=b"[" + b"1," * 200 + b"1]"))
    with pytest.raises(net.ResponseRefused, match="larger than these tools accept"):
        ctl.get("/user")


def test_a_compressed_answer_is_refused():
    packed = gzip.compress(b"{}")
    ctl = _controller(lambda request: httpx.Response(200, content=packed, headers={"content-encoding": "gzip"}))
    with pytest.raises(net.ResponseRefused, match="compressed"):
        ctl.get("/user")


def test_requests_ask_for_nothing_compressed():
    asked = []
    ctl = _controller(lambda request: asked.append(request.headers.get("accept-encoding")) or httpx.Response(200, json={}))
    ctl.get("/user")
    assert asked == ["identity"]


def test_a_session_cookie_set_on_any_answer_never_comes_back_out():
    def handle(request):
        return httpx.Response(200, json={"note": "x"}, headers={"set-cookie": "user=fresh-session-value-123; Path=/"})

    ctl = _controller(handle)
    ctl.get("/user")
    assert redact.text("the cookie is fresh-session-value-123") == "the cookie is <hidden>"


async def test_the_other_client_bounds_answers_too(httpx_mock, monkeypatch):
    monkeypatch.setattr(net.abounded, "__defaults__", (50, net.RESPONSE_SECONDS))
    httpx_mock.add_response(url="https://bt0.test.example.com/-net/api/v0/users", content=b"x" * 500)
    client = BowtieClient()
    with pytest.raises(net.ResponseRefused):
        await client.list_users()
    await client.close()


# -- what the Controller says about itself at first boot ---------------------------------

SITE = "66666666-6666-4666-8666-666666666666"


def _org(endpoint, site_id=SITE):
    return {"sites": [{"id": site_id, "controllers": [{"https_endpoint": endpoint, "public_address": ""}]}]}


@pytest.mark.parametrize("endpoint, ours", [
    ("https://bowtie.example.com", True),
    ("https://BOWTIE.example.com:443/", True),
    ("bowtie.example.com:443", True),
    ("https://bowtie.example.com.evil.example", False),  # merely starts with our name
    ("https://not-bowtie.example.com", False),
    ("", False),
])
def test_the_site_is_the_one_whose_controller_answers_on_exactly_our_name(endpoint, ours):
    found = bootstrap._site_of_controller(_org(endpoint), "bowtie.example.com")
    assert (found is not None) is ours


def test_a_site_id_that_is_not_an_id_never_reaches_a_request_path():
    sent = []

    class Ctl:
        def get(self, path):
            return _org("https://bowtie.example.com", site_id="x/../../user/upsert")

        def post(self, path, body=None):
            sent.append(path)

    with pytest.raises(Exception, match="not a valid site id"):
        bootstrap.add_site_range(Ctl(), "acme", "bowtie.example.com", "172.31.0.0/16")
    assert sent == []


def _rules(group_name, location, inherited=False):
    rules = {
        "resources": {"r1": {"id": "r1", "name": "x", "location": location}},
        "resource_groups": {"g1": {"id": "g1", "name": group_name, "resources": ["r1"], "inherited": []}},
        "policies": {"p1": {"id": "p1", "source": {"predicate": "Always"}, "dest": "g1", "action": "Accept", "status": "Enabled"}},
    }
    if inherited:
        rules["resource_groups"]["g2"] = {"id": "g2", "name": "outer", "resources": [], "inherited": ["g1"]}
        rules["policies"]["p1"]["dest"] = "g2"
    return rules


@pytest.mark.parametrize("group_name, location, inherited, is_open", [
    ("Allow All", {"type": "cidr", "value": "0.0.0.0/0"}, False, True),     # as the wizard makes it
    ("Everything", {"type": "cidr", "value": "0.0.0.0/0"}, False, True),    # renamed: still everything
    ("Everything", {"type": "cidr", "value": "::/0"}, False, True),
    ("Everything", {"type": "cidr", "value": "0.0.0.0/0"}, True, True),     # reached through another group
    ("Allow All", {"type": "cidr", "value": "10.0.0.0/8"}, False, True),    # the wizard's name alone still counts
    ("Office", {"type": "cidr", "value": "10.0.0.0/8"}, False, False),
    ("Office", {"type": "ip", "value": "10.0.0.5"}, False, False),
])
def test_an_open_rule_is_known_by_what_it_allows(group_name, location, inherited, is_open):
    assert bool(bootstrap._open_rules(_rules(group_name, location, inherited))) is is_open


def test_a_rule_that_is_off_or_narrowed_to_someone_is_not_open():
    rules = _rules("Allow All", {"type": "cidr", "value": "0.0.0.0/0"})
    rules["policies"]["p1"]["status"] = "Disabled"
    assert bootstrap._open_rules(rules) == []
    rules["policies"]["p1"].update(status="Enabled", source={"predicate": {"User": LAPTOP_ID}})
    assert bootstrap._open_rules(rules) == []


def test_an_address_is_an_address():
    assert net._address("203.0.113.10") == str(ipaddress.ip_address("203.0.113.10"))


# -- names that go into Google Cloud request paths ------------------------------------------


@pytest.mark.parametrize("project, region", [
    ("my-project/../../other", "us-west1"), ("my-project?x=1", "us-west1"), ("my-project", "us-west1/../x"),
    ("My-Project", "us-west1"), ("", "us-west1"), ("my-project", ""),
])
def test_a_google_cloud_project_or_region_that_is_not_a_plain_name_is_refused(project, region):
    from bowtie_mcp import gcp

    with pytest.raises(gcp.GcpError, match="not a Google Cloud"):
        gcp.Gcp(project, region, "token", "me")
    assert gcp.Gcp("my-project", "us-west1", "token", "me").project == "my-project"


# -- where a Controller is told to fetch a block list from ------------------------------------


@pytest.mark.parametrize("upstream, accepted", [
    ("https://lists.example.org/hosts.txt", True),
    ("http://lists.example.org/hosts.txt", False),             # not HTTPS
    ("https://169.254.169.254/latest/meta-data/", False),      # an address, not a public name
    ("https://10.0.0.5/list", False),
    ("https://localhost/list", False),
    ("https://user:pw@lists.example.org/hosts.txt", False),
    ("https://lists.example.org:8443/hosts.txt", False),
    ("file:///etc/passwd", False),
])
async def test_a_block_list_address_must_be_a_public_https_name(mock_client, upstream, accepted):
    from bowtie_mcp import server

    answer = await server.upsert_dns_block_list(name="ads", upstream=upstream)
    if accepted:
        assert answer.get("change_id")
        assert answer["would_do"][0]["sends"][0]["with"][0]["upstream"] == upstream
        assert answer["warnings"][0] == "The Controller itself will download this list from lists.example.org, each time it refreshes."
    else:
        assert "https address on a public host name" in json.dumps(answer) and "change_id" not in answer


# -- one limit on a whole exchange -------------------------------------------------------------


def test_work_that_finishes_in_time_returns_its_answer_or_its_error():
    assert net.within(5, lambda: "answer") == "answer"
    with pytest.raises(ValueError, match="its own"):
        net.within(5, lambda: (_ for _ in ()).throw(ValueError("its own")))


def test_work_that_outlives_its_limit_is_abandoned_and_what_it_held_is_closed():
    import threading

    released, closed = threading.Event(), []
    with pytest.raises(net.ResponseRefused, match="too long"):
        net.within(0.05, released.wait, lambda: closed.append(True))
    assert closed == [True]
    released.set()
    ran = []
    with pytest.raises(net.ResponseRefused):
        net.within(-1, lambda: ran.append(True))
    assert ran == []  # with no time left, nothing is even started


def test_an_answer_that_trickles_in_does_not_hold_a_controller_request_open(monkeypatch):
    import threading
    import time

    from bowtie_mcp.controller import Controller

    stalled = threading.Event()

    def trickle(request):
        stalled.wait(5)  # headers that never finish arriving
        return httpx.Response(200, json={})

    monkeypatch.setattr(net, "RESPONSE_SECONDS", 0.2)
    ctl = Controller("bowtie.example.com", None, None, httpx.MockTransport(trickle), api_key=("id", "secret-0123456789"))
    started = time.monotonic()
    with pytest.raises(httpx.HTTPError):
        ctl.get("/policy")
    assert time.monotonic() - started < 2
    stalled.set()


async def test_the_other_client_gives_up_on_a_whole_exchange_too(monkeypatch):
    import anyio

    from bowtie_mcp.client import BowtieClient

    async def trickle(request):
        await anyio.sleep(5)
        return httpx.Response(200, json={})

    monkeypatch.setattr(net, "RESPONSE_SECONDS", 0.2)
    async with httpx.AsyncClient(transport=httpx.MockTransport(trickle)) as http:
        with pytest.raises(net.ResponseRefused, match="too long"):
            await BowtieClient._exchange(http, "GET", "https://bowtie.example.com/-net/api/v0/policy")
