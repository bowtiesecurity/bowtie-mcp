import pytest
from fake_controller import ADMIN_ID, ALICE_ID, CONTROLLER_DEVICE_ID, LAPTOP_ID

from bowtie_mcp import policy, state

GIT = {"kind": "resource", "op": "upsert", "name": "Git server", "protocol": "tcp",
       "location": "10.0.4.12", "ports": [443, 22]}
TOOLS = {"kind": "resource_group", "op": "upsert", "name": "Engineering tools", "resources": ["Git server"]}
ENG = {"kind": "user_group", "op": "upsert", "name": "Engineering", "members": ["alice@example.com"]}
RULE = {"kind": "policy", "op": "upsert", "who": {"user_group": "Engineering"}, "to": "Engineering tools"}


def _grant(ctl, name="acme"):
    proposal = policy.propose(ctl, name, [RULE, TOOLS, GIT, ENG], reason="give engineering git")
    return proposal, policy.apply(ctl, name, proposal["change_id"])


def test_propose_changes_nothing(ctl, fake, live):
    proposal = policy.propose(ctl, live, [GIT, TOOLS, ENG, RULE])
    assert proposal["nothing_changed_yet"] is True
    assert not fake.resources and not fake.policies and not fake.groups
    assert not [call for call in fake.calls if call[0] != "GET"]
    assert len(proposal["would_do"]) == 5  # resource, destination, group, members, rule


def test_apply_builds_in_dependency_order_whatever_order_was_given(ctl, fake, live):
    _, result = _grant(ctl)
    writes = [path for method, path, _ in fake.calls if method == "POST" and "explain" not in path]
    assert writes == ["/policy/upsert_resource", "/policy/upsert_resource_group", "/group/upsert",
                      f"/group/{next(iter(fake.groups))}/set_membership", "/policy/upsert_policy",
                      "/policy/force_refresh"]
    assert len(result["applied"]) == 5
    rule = next(iter(fake.policies.values()))
    group = next(iter(fake.groups.values()))
    assert rule["source"]["predicate"] == {"InUserGroup": group["id"]}
    assert rule["dest"] == next(iter(fake.resource_groups))
    assert rule["action"] == "Accept" and rule["status"] == "Enabled"
    resource = next(iter(fake.resources.values()))
    assert resource["location"] == {"type": "ip", "value": "10.0.4.12"}
    assert resource["ports"] == {"collection": {"ports": [22, 443]}}
    assert fake.memberships[group["id"]] == [ALICE_ID]


def test_apply_is_recorded_locally_with_reason(ctl, live):
    _grant(ctl)
    (entry,) = state.read_changes(live)
    assert entry["reason"] == "give engineering git"
    assert entry["by"] == "admin@example.com"
    assert len(entry["applied"]) == 5 and entry["failure"] is None


def test_a_proposal_cannot_be_applied_twice(ctl, live):
    proposal, _ = _grant(ctl)
    with pytest.raises(policy.PolicyError, match="no pending proposal"):
        policy.apply(ctl, live, proposal["change_id"])


def test_apply_refuses_when_the_controller_changed_since_the_proposal(ctl, fake, live):
    proposal = policy.propose(ctl, live, [GIT, TOOLS, ENG, RULE])
    fake.devices[LAPTOP_ID]["state"] = "accepted"  # someone else acted in the meantime
    with pytest.raises(policy.PolicyError, match="changed since"):
        policy.apply(ctl, live, proposal["change_id"])
    assert not fake.policies


def test_old_proposals_lapse(ctl, live, monkeypatch):
    proposal = policy.propose(ctl, live, [GIT])
    real = policy.time.time()
    monkeypatch.setattr(policy.time, "time", lambda: real + policy.PROPOSAL_SECONDS + 1)
    with pytest.raises(policy.PolicyError, match="30 minutes"):
        policy.apply(ctl, live, proposal["change_id"])


@pytest.mark.parametrize(
    "changes, message",
    [
        ([{"kind": "policy", "op": "upsert", "who": {"user": "nobody@example.com"}, "to": "x"}], "no user"),
        ([RULE], "no user group 'Engineering'"),
        ([ENG, RULE], "no destination 'Engineering tools'"),
        ([{**GIT, "location": "not a host"}], "not an IP address"),
        ([{**GIT, "ports": [70000]}], "not valid"),
        ([{**GIT, "protocol": "sctp"}], "protocol must be"),
        ([{"kind": "policy", "op": "upsert", "to": "x"}], "needs 'who'"),
        ([{"kind": "firewall", "op": "upsert"}], "Unknown kind/op"),
        ([{"kind": "device", "op": "set_state", "device": "alice-laptop", "state": "banana"}], "state must be"),
        ([], "at least one change"),
    ],
)
def test_bad_requests_are_refused_with_the_reason(ctl, live, changes, message):
    with pytest.raises(policy.PolicyError, match=message):
        policy.propose(ctl, live, changes)


def test_a_rule_cannot_point_at_a_bare_resource(ctl, live):
    with pytest.raises(policy.PolicyError, match="no destination 'Git server'"):
        policy.propose(ctl, live, [GIT, {"kind": "policy", "op": "upsert", "who": "any_signed_in_user", "to": "Git server"}])


def test_deleting_a_destination_in_use_is_refused_unless_the_rule_goes_too(ctl, fake, live):
    _grant(ctl)
    rule_id = next(iter(fake.policies))
    with pytest.raises(policy.PolicyError, match="is used by rule"):
        policy.propose(ctl, live, [{"kind": "resource_group", "op": "delete", "name": "Engineering tools"}])
    proposal = policy.propose(ctl, live, [
        {"kind": "resource_group", "op": "delete", "name": "Engineering tools"},
        {"kind": "policy", "op": "delete", "id": rule_id},
    ])
    assert any("takes away access" in warning for warning in proposal["warnings"])
    fake.calls.clear()
    policy.apply(ctl, live, proposal["change_id"])
    deletes = [path for method, path, _ in fake.calls if method == "DELETE"]
    assert deletes[0] == f"/policy/{rule_id}"  # the rule goes before what it points at
    assert not fake.policies and not fake.resource_groups


def test_warnings_for_open_rules_and_large_networks(ctl, live):
    proposal = policy.propose(ctl, live, [
        {"kind": "resource", "op": "upsert", "name": "Everything", "location": "10.0.0.0/8"},
        {"kind": "resource_group", "op": "upsert", "name": "All", "resources": ["Everything"]},
        {"kind": "policy", "op": "upsert", "who": "everyone", "to": "All"},
    ])
    text = " ".join(proposal["warnings"])
    assert "very large network" in text and "very open" in text


def test_controllers_are_never_approved_or_rejected_as_devices(ctl, live):
    with pytest.raises(policy.PolicyError, match="is a controller"):
        policy.propose(ctl, live, [{"kind": "device", "op": "set_state", "device": CONTROLLER_DEVICE_ID, "state": "rejected"}])


def test_approving_a_device_warns_and_applies(ctl, fake, live):
    proposal = policy.propose(ctl, live, [{"kind": "device", "op": "set_state", "device": "alice-laptop", "state": "accepted"}])
    assert any("lets it onto the network" in warning for warning in proposal["warnings"])
    policy.apply(ctl, live, proposal["change_id"])
    assert fake.devices[LAPTOP_ID]["state"] == "accepted"
    assert fake.refreshes == 0  # device approval alone does not rebuild the rules


def test_a_failed_step_stops_and_reports_what_is_live(ctl, fake, live):
    proposal = policy.propose(ctl, live, [GIT, TOOLS, ENG, RULE])
    fake.fail_on = "/group/upsert"
    result = policy.apply(ctl, live, proposal["change_id"])
    assert len(result["applied"]) == 2
    assert "Create user group Engineering" in result["failed_step"]
    assert len(result["not_attempted"]) == 2
    assert not fake.policies
    assert state.read_changes(live)[0]["failure"]["failed_step"] == result["failed_step"]


def test_updating_by_name_keeps_the_same_object(ctl, fake, live):
    _grant(ctl)
    before = next(iter(fake.resources))
    proposal = policy.propose(ctl, live, [{"kind": "resource", "op": "upsert", "name": "git server", "ports": "8000-8100"}])
    assert proposal["would_do"][0]["before"] != proposal["would_do"][0]["after"]
    policy.apply(ctl, live, proposal["change_id"])
    assert list(fake.resources) == [before]
    assert fake.resources[before]["ports"] == {"range": [8000, 8100]}
    assert fake.resources[before]["location"] == {"type": "ip", "value": "10.0.4.12"}


def test_new_rules_go_after_existing_ones(ctl, fake, live):
    _grant(ctl)
    proposal = policy.propose(ctl, live, [{"kind": "policy", "op": "upsert", "who": {"user": "alice@example.com"}, "to": "Engineering tools"}])
    policy.apply(ctl, live, proposal["change_id"])
    assert sorted(p["order"] for p in fake.policies.values()) == [0, 1]


def test_rules_read_back_in_plain_words(ctl, live):
    _grant(ctl)
    view = policy.describe(policy.snapshot(ctl))
    assert view["rules"][0]["rule"] == (
        "ALLOW user group Engineering -> Engineering tools: Git server (tcp to 10.0.4.12, ports 22, 443)"
    )


def test_check_access_says_when_there_is_no_device_to_check(ctl, live):
    answer = policy.check_access(ctl, {"user": "alice@example.com"}, "10.0.4.12", "tcp", 22)
    assert answer["answer"].startswith("nothing to check")


def test_check_access_reports_blocked_when_no_rule_matches(ctl, fake, live):
    fake.devices[LAPTOP_ID]["assigned_to_user"] = ALICE_ID
    answer = policy.check_access(ctl, {"user": "alice@example.com"}, "10.0.4.12", "tcp", 22)
    sent = [body for method, path, body in fake.calls if path == "/policy/explain"][0]
    assert sent["source"] == {"type": "User", "value": ALICE_ID}
    assert sent["destination"] == {"type": "Raw", "value": "10.0.4.12"}
    assert sent["party_two_port"] == 22
    assert answer["answer"] == "blocked"
    assert answer["per_device"] == [{"device": "alice-laptop", "verdict": "dropped",
                                     "because": "no rule matched, and unmatched traffic is dropped"}]


def test_check_access_names_the_rule_that_allows(ctl, fake, live):
    fake.devices[LAPTOP_ID]["assigned_to_user"] = ALICE_ID
    _grant(ctl)
    answer = policy.check_access(ctl, {"user": "alice@example.com"}, "10.0.4.12", "tcp", 22)
    assert answer["answer"] == "allowed"
    assert answer["per_device"][0]["because"].startswith("rule: ALLOW user group Engineering -> Engineering tools")
    assert ADMIN_ID  # imported for clarity of the fixture's cast


# -- brought over from the single-object tools this flow replaces ---------------------


def test_group_members_can_be_added_or_removed_a_few_at_a_time(ctl, fake, live):
    _grant(ctl)
    group = next(iter(fake.groups))
    assert fake.memberships[group] == [ALICE_ID]
    proposal = policy.propose(ctl, live, [
        {"kind": "user_group", "op": "upsert", "name": "Engineering", "add_members": ["admin@example.com"]}])
    assert proposal["would_do"] == [{"change": "Add admin@example.com to Engineering"}]
    policy.apply(ctl, live, proposal["change_id"])
    assert sorted(fake.memberships[group]) == sorted([ADMIN_ID, ALICE_ID])
    proposal = policy.propose(ctl, live, [
        {"kind": "user_group", "op": "upsert", "name": "Engineering", "remove_members": ["alice@example.com"]}])
    policy.apply(ctl, live, proposal["change_id"])
    assert fake.memberships[group] == [ADMIN_ID]
    with pytest.raises(policy.PolicyError, match="not both"):
        policy.propose(ctl, live, [{"kind": "user_group", "op": "upsert", "name": "Engineering",
                                    "members": [], "add_members": ["admin@example.com"]}])


def test_a_resource_can_point_at_a_collection_by_name(ctl, fake, live):
    fake.collections = {"c-1": {"id": "c-1", "name": "Datacenter ranges"}}
    proposal = policy.propose(ctl, live, [
        {"kind": "resource", "op": "upsert", "name": "Datacenter", "location": {"collection": "Datacenter ranges"}}])
    policy.apply(ctl, live, proposal["change_id"])
    assert next(iter(fake.resources.values()))["location"] == {"type": "collection", "value": "c-1"}
    with pytest.raises(policy.PolicyError, match="no collection 'Nope'"):
        policy.propose(ctl, live, [
            {"kind": "resource", "op": "upsert", "name": "X", "location": {"collection": "Nope"}}])
