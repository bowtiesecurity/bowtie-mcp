"""Drive the whole tool set the way an agent does."""

import json

import anyio
import pytest
from mcp import Client

from bowtie_mcp import app as app_mod
from bowtie_mcp import local_client, state
from bowtie_mcp.controller import Controller
from bowtie_mcp.server import app


def _call(tool, arguments=None):
    async def go():
        async with Client(app) as client:
            result = await client.call_tool(tool, arguments or {})
            assert not result.is_error, result.content
            assert result.content, f"{tool} returned nothing an agent could read"
            return json.loads(result.content[0].text)

    return anyio.run(go)


@pytest.fixture
def wired(monkeypatch, fake, live):
    """One stored deployment, answered by the stand-in controller, and no
    controller named in the environment."""
    monkeypatch.delenv("BOWTIE_HOST", raising=False)
    monkeypatch.setattr(app_mod, "controller_for", lambda conn, transport=None: Controller.for_connection(conn, fake.transport))
    return live


def test_the_agent_sees_one_tool_set_with_descriptions():
    async def go():
        async with Client(app) as client:
            return (await client.list_tools()).tools

    tools = {tool.name: tool for tool in anyio.run(go)}
    quickstart = {
        "check_prerequisites", "plan_deployment", "apply_deployment", "deployment_status",
        "list_deployments", "destroy_deployment", "install_client", "enroll_this_device",
    }
    access = {"list_rules", "list_people", "list_devices", "check_access", "propose_change",
              "apply_change", "recent_changes"}
    assert quickstart | access <= set(tools)
    assert {"get_policy", "upsert_dns_config", "query_verdict_logs", "list_controllers"} <= set(tools)
    # one way to change access: the single-object rule tools are gone, and nothing takes "confirm"
    assert not {"upsert_policy", "upsert_resource", "upsert_resource_group", "change_device_state",
                "upsert_user_group", "force_policy_refresh"} & set(tools)
    assert not [name for name, tool in tools.items() if "confirm" in tool.input_schema.get("properties", {})]
    assert all(tool.description and len(tool.description) > 20 for tool in tools.values())
    assert set(tools["plan_deployment"].input_schema["required"]) == {"name", "cloud", "admin_email"}
    assert set(tools["apply_deployment"].input_schema["required"]) == {"name", "plan_id"}
    # console text is for the user's terminal only
    assert "deployment_console" not in tools
    assert tools["propose_change"].input_schema["required"] == ["changes"]


def test_an_agent_can_grant_access_end_to_end(wired, fake):
    proposal = _call("propose_change", {"reason": "onboard alice", "changes": [
        {"kind": "resource", "op": "upsert", "name": "Wiki", "protocol": "https", "location": "wiki.example.com", "ports": [443]},
        {"kind": "resource_group", "op": "upsert", "name": "Staff apps", "resources": ["Wiki"]},
        {"kind": "policy", "op": "upsert", "who": {"user": "alice@example.com"}, "to": "Staff apps"},
    ]})
    assert proposal["nothing_changed_yet"] is True and not fake.policies
    assert proposal["controller"] == fake.host
    applied = _call("apply_change", {"change_id": proposal["change_id"]})
    assert len(applied["applied"]) == 3
    rules = _call("list_rules")
    assert rules["rules"][0]["rule"] == "ALLOW user alice@example.com -> Staff apps: Wiki (https to wiki.example.com, ports 443)"
    assert _call("recent_changes")["changes"][0]["reason"] == "onboard alice"


def test_the_deployment_can_be_named_and_is_asked_for_when_unclear(wired, fake):
    assert _call("list_rules", {"deployment": wired})["rules"] == []
    state.save("second", {"name": "second", "cloud": "existing", "phase": "ready",
                          "hostname": "other.example.com", "admin_email": "x@example.com"})
    assert "More than one deployment is known (acme, second)" in _call("list_rules")["error"]
    proposal = _call("propose_change", {"deployment": wired, "changes": [
        {"kind": "resource", "op": "upsert", "name": "Wiki", "location": "10.0.0.5"}]})
    assert proposal["next"].endswith("Pass deployment='acme' again.")
    assert len(_call("apply_change", {"change_id": proposal["change_id"], "deployment": wired})["applied"]) == 1


def test_with_no_controller_set_up_the_agent_is_told_how_to_get_one(monkeypatch):
    monkeypatch.delenv("BOWTIE_HOST", raising=False)
    assert "Deploy one with plan_deployment" in _call("list_rules")["error"]
    assert "Deploy one with plan_deployment" in _call("list_users")["error"]


def test_mistakes_come_back_as_a_message_not_a_crash(wired):
    result = _call("propose_change", {"changes": [
        {"kind": "policy", "op": "upsert", "who": {"user": "ghost@example.com"}, "to": "Nowhere"}]})
    assert result == {"error": "Change 1: There is no user 'ghost@example.com'."}
    assert "No deployment named 'missing'" in _call("list_rules", {"deployment": "missing"})["error"]


def test_pending_devices_can_be_listed(wired):
    rows = _call("list_devices", {"state_filter": "pending"})["devices"]
    assert [row["name"] for row in rows] == ["alice-laptop"]


def test_no_tool_result_ever_contains_the_admin_password(wired, fake):
    for tool, args in [("list_deployments", {}), ("list_people", {}), ("list_devices", {}), ("list_rules", {}),
                       ("deployment_status", {"name": wired})]:
        assert fake.password not in json.dumps(_call(tool, args))


def test_the_agent_is_told_which_computer_a_client_install_changes():
    # Seen live: with the tools running on another machine, an agent installed
    # the client there before noticing it was not the user's laptop.
    assert local_client.this_computer() in app_mod.INSTRUCTIONS
    assert app.instructions == app_mod.INSTRUCTIONS


def test_removing_a_deployment_clears_every_keychain_entry_it_made(monkeypatch):
    class Ring:
        def __init__(self):
            self.items = {}

        def set_password(self, service, key, value):
            self.items[(service, key)] = value

        def get_password(self, service, key):
            return self.items.get((service, key))

        def delete_password(self, service, key):
            del self.items[(service, key)]

    ring = Ring()
    monkeypatch.setattr(state, "_keyring", lambda: ring)
    state.set_secret("acme", "admin_password", "x")
    state.set_secret("acme", "setup_key", "")  # what a finished bowtie.direct setup leaves
    state.delete_secrets("acme")
    assert ring.items == {}
