"""Read and change access rules on a live controller.

Changes are always two steps: `propose` works out exactly what would change
and checks it, `apply` carries it out. The controller itself does not check
that a rule points at things that exist and keeps no record of rule edits, so
both of those jobs are done here.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import time
import uuid
from typing import Any

from . import redact, state
from .controller import Controller, ControllerError
from .validate import display, object_id

PROTOCOLS = ("all", "tcp", "udp", "http", "https", "icmp4", "icmp6")
ACTIONS = ("Accept", "Reject", "Drop")
DEVICE_STATES = ("pending", "accepted", "rejected")
PROPOSAL_SECONDS = 30 * 60

# Order in which steps are sent: build things up before using them, and
# take rules away before the things they point at.
_STEP_ORDER = [
    ("resource", "upsert"),
    ("resource_group", "upsert"),
    ("user_group", "upsert"),
    ("user_group", "members"),
    ("policy", "upsert"),
    ("device", "set_state"),
    ("policy", "delete"),
    ("resource_group", "delete"),
    ("resource", "delete"),
    ("user_group", "delete"),
]


class PolicyError(Exception):
    pass


# -- reading ---------------------------------------------------------------------


def _by_id(value: Any, wrapper: str | None = None) -> dict:
    """The controller returns collections as {id: object}, sometimes wrapped."""
    if isinstance(value, dict) and wrapper and isinstance(value.get(wrapper), (dict, list)):
        value = value[wrapper]
    if isinstance(value, list):
        return {str(item["id"]): item for item in value if isinstance(item, dict) and "id" in item}
    return dict(value or {})


def snapshot(ctl: Controller) -> dict:
    rules = ctl.get("/policy") or {}
    snap = {
        "policies": _by_id(rules.get("policies")),
        "resources": _by_id(rules.get("resources")),
        "resource_groups": _by_id(rules.get("resource_groups")),
        "users": _by_id(ctl.get("/users")),
        "user_groups": _by_id(ctl.get("/group")),
        "devices": _by_id(ctl.get("/device"), "devices"),
    }
    for key, path in (("device_groups", "/device_group"), ("collections", "/collection")):
        try:
            snap[key] = _by_id(ctl.get(path), key)
        except ControllerError as exc:
            # A Controller without the feature has nothing there. Any other
            # failure leaves the state unknown, and unknown is not "empty".
            if exc.status != 404:
                raise
            snap[key] = {}
    org = ctl.get("/organization") or {}
    snap["dns"] = org.get("dns") or {}
    snap["sites"] = {
        str(site.get("id")): {
            "name": site.get("name"),
            "ranges": sorted(
                str(r.get("range")) for r in (site.get("routeable_ranges_v4") or []) + (site.get("routeable_ranges_v6") or [])
            ),
        }
        for site in org.get("sites") or [] if isinstance(site, dict)
    }
    return snap


def memberships(ctl: Controller, snap: dict) -> dict:
    """Who is in each user group. Asked per group, so only done when a
    proposal is made or applied."""
    found = {}
    for group_id in snap["user_groups"]:
        # A group that cannot be read stops the proposal: who is in it decides what a rule allows.
        answer = ctl.get(f"/group/{object_id(group_id)}/list") or {}
        found[group_id] = sorted(str(u) for u in answer.get("users") or [])
    return found


def fingerprint(snap: dict, members: dict | None = None) -> str:
    """Changes when anything a proposal could depend on changes."""
    stable = {
        "policies": snap["policies"],
        "resources": snap["resources"],
        "resource_groups": snap["resource_groups"],
        "users": {i: [u.get("email"), u.get("status"), u.get("role")] for i, u in snap["users"].items()},
        "user_groups": {i: g.get("name") for i, g in snap["user_groups"].items()},
        "memberships": members or {},
        "devices": {
            i: [d.get("state"), d.get("assigned_to_user"), d.get("controller_id"), d.get("device_os")]
            for i, d in snap["devices"].items()
        },
        "device_groups": snap.get("device_groups", {}),
        "collections": snap.get("collections", {}),
        "dns": snap.get("dns", {}),
        "sites": snap.get("sites", {}),
    }
    return hashlib.sha256(json.dumps(stable, sort_keys=True, default=str).encode()).hexdigest()[:32]


def _user_label(user: dict | None, user_id: str = "") -> str:
    if not user:
        return f"unknown user {user_id}"
    return display(user.get("email") or user.get("username") or user.get("name") or user_id)


def _device_label(device: dict | None, device_id: str = "") -> str:
    if not device:
        return f"unknown device {device_id}"
    return display(device.get("name") or device.get("serial") or device_id)


def who_text(predicate: Any, snap: dict) -> str:
    if predicate == "Always":
        return "every device, signed in or not"
    if predicate == "AuthenticatedUser":
        return "any signed-in user"
    if isinstance(predicate, dict) and len(predicate) == 1:
        kind, value = next(iter(predicate.items()))
        if kind == "User":
            return f"user {_user_label(snap['users'].get(value), value)}"
        if kind == "InUserGroup":
            group = snap["user_groups"].get(value)
            return f"user group {display(group['name']) if group else 'unknown ' + display(value)}"
        if kind == "Device":
            return f"device {_device_label(snap['devices'].get(value), value)}"
        if kind == "InDeviceGroup":
            group = snap["device_groups"].get(value)
            return f"device group {display(group['name']) if group else display(value)}"
        if kind in ("And", "Or", "Nor"):
            word = {"And": "all of", "Or": "any of", "Nor": "none of"}[kind]
            parts = [who_text(node.get("predicate"), snap) for node in value]
            return f"{word} ({'; '.join(parts)})"
    return f"unrecognised condition {predicate!r}"


def ports_text(ports: Any) -> str:
    if isinstance(ports, dict):
        if "range" in ports:
            low, high = ports["range"]
            return "all ports" if (low, high) in ((1, 65535), (0, 65535)) else f"ports {low}-{high}"
        if "collection" in ports:
            listed = ports["collection"].get("ports", [])
            return "ports " + ", ".join(str(p) for p in listed) if listed else "no ports listed"
    return "ports unknown"


def resource_text(resource: dict) -> str:
    location = resource.get("location")
    where = location.get("value") if isinstance(location, dict) and "value" in location else location
    if isinstance(location, dict) and location.get("type") == "collection":
        where = f"collection {where}"
    protocol = resource.get("protocol", "all")
    tail = "" if protocol in ("icmp4", "icmp6") else f", {ports_text(resource.get('ports'))}"
    return f"{display(resource.get('name', '?'))} ({display(protocol, 12)} to {display(where)}{tail})"


def group_resources(group: dict, snap: dict, _seen: set | None = None) -> list[dict]:
    """Resources in a group, including the groups it inherits from."""
    seen = _seen if _seen is not None else set()
    if group["id"] in seen:
        return []
    seen.add(group["id"])
    found = [snap["resources"][r] for r in group.get("resources", []) if r in snap["resources"]]
    for parent_id in group.get("inherited", []):
        parent = snap["resource_groups"].get(parent_id)
        if parent:
            found += group_resources(parent, snap, seen)
    return found


def group_text(group_id: str, snap: dict) -> str:
    group = snap["resource_groups"].get(group_id)
    if not group:
        return f"a destination that does not exist ({group_id}); this rule matches nothing"
    inside = [resource_text(r) for r in group_resources(group, snap)]
    return f"{display(group['name'])}: " + ("; ".join(inside) if inside else "empty, matches nothing")


def policy_text(policy: dict, snap: dict) -> str:
    verb = {"Accept": "ALLOW", "Reject": "REFUSE", "Drop": "DROP"}.get(policy.get("action"), "?")
    off = " [disabled]" if policy.get("status") == "Disabled" else ""
    who = who_text(policy.get("source", {}).get("predicate"), snap)
    return f"{verb} {who} -> {group_text(policy.get('dest', ''), snap)}{off}"


def describe(snap: dict) -> dict:
    ordered = sorted(snap["policies"].values(), key=lambda p: (p.get("order", 0), p["id"]))
    return {
        "how_rules_work": (
            "Rules are checked in order and the first one that matches decides. "
            "Traffic that matches no rule is dropped."
        ),
        "rules": [
            {"id": p["id"], "order": p.get("order", 0), "rule": policy_text(p, snap)} for p in ordered
        ],
        "destinations": [
            {
                "id": g["id"],
                "name": g["name"],
                "contains": [resource_text(r) for r in group_resources(g, snap)],
            }
            for g in sorted(snap["resource_groups"].values(), key=lambda g: g["name"].lower())
        ],
        "resources": [
            {"id": r["id"], "resource": resource_text(r)}
            for r in sorted(snap["resources"].values(), key=lambda r: r.get("name", "").lower())
        ],
    }


# -- working out a change -----------------------------------------------------------


def _is_uuid(value: Any) -> bool:
    try:
        uuid.UUID(str(value))
        return True
    except (ValueError, TypeError):
        return False


def _find(items: dict, ref: Any, what: str, label=lambda o: o.get("name", "")) -> dict | None:
    """Look something up by id or by exact name. None if absent; error if unclear."""
    if ref is None or ref == "":
        return None
    if _is_uuid(ref) and str(ref) in items:
        return items[str(ref)]
    wanted = str(ref).strip().lower()
    matches = [obj for obj in items.values() if str(label(obj)).strip().lower() == wanted]
    if len(matches) > 1:
        ids = ", ".join(m["id"] for m in matches)
        raise PolicyError(f"More than one {what} is called '{ref}'. Use its id instead: {ids}.")
    return matches[0] if matches else None


def _need(items: dict, ref: Any, what: str, label=lambda o: o.get("name", "")) -> dict:
    found = _find(items, ref, what, label)
    if not found:
        raise PolicyError(f"There is no {what} '{ref}'.")
    return found


def _location(value: Any, work: dict) -> dict:
    if isinstance(value, dict) and set(value) == {"collection"}:
        found = _need(work.get("collections", {}), value["collection"], "collection")
        return {"type": "collection", "value": found["id"]}
    text = str(value).strip()
    try:
        if "/" in text:
            return {"type": "cidr", "value": str(ipaddress.ip_network(text, strict=False))}
        return {"type": "ip", "value": str(ipaddress.ip_address(text))}
    except ValueError:
        pass
    host = text.lower().rstrip(".")
    if not host or " " in host or "/" in host or "." not in host:
        raise PolicyError(
            f"'{value}' is not an IP address, a network like 10.0.0.0/16, a DNS name, "
            "or {\"collection\": name}."
        )
    return {"type": "dns", "value": host}


def _ports(value: Any) -> dict:
    if value in (None, "all", "any", "*"):
        return {"range": [1, 65535]}
    if isinstance(value, int):
        value = [value]
    if isinstance(value, str) and "-" in value:
        low, high = (int(part) for part in value.split("-", 1))
        if not 0 < low <= high <= 65535:
            raise PolicyError(f"Port range '{value}' is not valid.")
        return {"range": [low, high]}
    if isinstance(value, str):
        value = [part for part in value.replace(" ", "").split(",") if part]
    ports = sorted({int(p) for p in value})
    if not ports or not all(0 < p <= 65535 for p in ports):
        raise PolicyError(f"Ports {value!r} are not valid.")
    return {"collection": {"ports": ports}}


def _predicate(who: Any, work: dict) -> Any:
    """Turn a plain description of who a rule covers into the controller's form."""
    if who in ("everyone", "always"):
        return "Always"
    if who in ("any_signed_in_user", "authenticated", "signed_in"):
        return "AuthenticatedUser"
    if isinstance(who, dict) and len(who) == 1:
        kind, value = next(iter(who.items()))
        if kind == "user":
            return {"User": _need(work["users"], value, "user", _user_label)["id"]}
        if kind == "user_group":
            return {"InUserGroup": _need(work["user_groups"], value, "user group")["id"]}
        if kind == "device":
            return {"Device": _need(work["devices"], value, "device", _device_label)["id"]}
        if kind == "device_group":
            return {"InDeviceGroup": _need(work["device_groups"], value, "device group")["id"]}
        if kind in ("all_of", "any_of", "none_of"):
            tag = {"all_of": "And", "any_of": "Or", "none_of": "Nor"}[kind]
            if not isinstance(value, list) or not value:
                raise PolicyError(f"'{kind}' needs a list of conditions.")
            return {
                tag: [{"id": str(uuid.uuid4()), "predicate": _predicate(v, work)} for v in value]
            }
    raise PolicyError(
        "'who' must be one of: \"any_signed_in_user\", \"everyone\", {\"user\": email}, "
        "{\"user_group\": name}, {\"device\": name or id}, {\"device_group\": name}, or "
        "{\"all_of\" | \"any_of\" | \"none_of\": [...]}."
    )


def _step(kind, op, method, path, body, summary, before=None, after=None) -> dict:
    return {
        "kind": kind,
        "op": op,
        "method": method,
        "path": path,
        "body": body,
        "summary": summary,
        "before": before,
        "after": after,
    }


def _is_broad(resource: dict) -> bool:
    location = resource.get("location", {})
    if isinstance(location, dict) and location.get("type") == "cidr":
        try:
            return ipaddress.ip_network(location["value"], strict=False).prefixlen < 16
        except ValueError:
            return False
    return False


def build(snap: dict, changes: list[dict]) -> dict:
    """Check a list of requested changes and turn it into exact API steps.
    Raises PolicyError, naming the problem, if anything does not add up."""
    if not isinstance(changes, list) or not changes:
        raise PolicyError("Give at least one change.")
    # `work` is the world as it will look once earlier changes in the list are applied.
    work = {key: dict(value) for key, value in snap.items()}
    steps: list[dict] = []
    warnings: list[str] = []

    # Changes may arrive in any order: a rule can be listed before the group
    # it refers to. Work through them in dependency order, keeping each one's
    # position in the request for error messages.
    numbered = list(enumerate(changes, 1))
    for number, change in numbered:
        if not isinstance(change, dict):
            raise PolicyError(f"Change {number} must be an object with 'kind' and 'op'.")
        if (change.get("kind"), change.get("op", "upsert")) not in _STEP_ORDER:
            _one(change, snap, work, steps, warnings)  # raises with the allowed list
    touched: dict = {}
    for number, change in numbered:
        ref = str(change.get("id") or change.get("name") or "").lower()
        deleting = change.get("op") == "delete"
        if ref and touched.setdefault((change.get("kind"), ref), deleting) != deleting:
            raise PolicyError(
                f"Change {number}: '{ref}' is both changed and deleted in one request. "
                "Make those two separate proposals."
            )
    numbered.sort(key=lambda item: _STEP_ORDER.index((item[1].get("kind"), item[1].get("op", "upsert"))))
    for number, change in numbered:
        try:
            _one(change, snap, work, steps, warnings)
        except PolicyError as exc:
            raise PolicyError(f"Change {number}: {exc}") from None
        except (KeyError, TypeError, ValueError) as exc:
            raise PolicyError(f"Change {number} is malformed: {exc!r}") from None

    # After everything, no enabled rule may point at a missing destination.
    for policy in work["policies"].values():
        if policy.get("dest") not in work["resource_groups"]:
            raise PolicyError(
                f"Rule {policy['id']} would be left pointing at a destination that no longer exists."
            )
    steps.sort(key=lambda s: _STEP_ORDER.index((s["kind"], s["op"])))
    return {"steps": steps, "warnings": warnings}


def _one(change: dict, snap: dict, work: dict, steps: list, warnings: list) -> None:
    kind, op = change.get("kind"), change.get("op", "upsert")
    if (kind, op) not in _STEP_ORDER or (kind, op) == ("user_group", "members"):
        allowed = "resource, resource_group, policy, user_group (op upsert or delete); device (op set_state)"
        raise PolicyError(f"Unknown kind/op '{kind}/{op}'. Allowed: {allowed}.")

    if kind == "resource" and op == "upsert":
        existing = _find(work["resources"], change.get("id") or change.get("name"), "resource")
        protocol = str(change.get("protocol", existing["protocol"] if existing else "all")).lower()
        if protocol not in PROTOCOLS:
            raise PolicyError(f"protocol must be one of {', '.join(PROTOCOLS)}.")
        body = {
            "id": existing["id"] if existing else str(uuid.uuid4()),
            "name": change.get("name") or (existing or {}).get("name"),
            "protocol": protocol,
            "location": _location(change["location"], work) if "location" in change else existing["location"],
            "ports": _ports(change.get("ports")) if "ports" in change or not existing else existing["ports"],
        }
        if not body["name"]:
            raise PolicyError("A resource needs a name.")
        if _is_broad(body):
            warnings.append(f"Resource '{body['name']}' covers a very large network ({body['location']['value']}).")
        work["resources"][body["id"]] = body
        verb = "Change" if existing else "Create"
        steps.append(
            _step(kind, op, "POST", "/policy/upsert_resource", body, f"{verb} resource {resource_text(body)}",
                  resource_text(existing) if existing else None, resource_text(body))
        )

    elif kind == "resource" and op == "delete":
        existing = _need(work["resources"], change.get("id") or change.get("name"), "resource")
        used_by = [g["name"] for g in work["resource_groups"].values() if existing["id"] in g.get("resources", [])]
        if used_by:
            warnings.append(
                f"Deleting resource '{existing['name']}' also removes it from: {', '.join(used_by)}."
            )
        del work["resources"][existing["id"]]
        for group in work["resource_groups"].values():
            if existing["id"] in group.get("resources", []):
                group["resources"] = [r for r in group["resources"] if r != existing["id"]]
        steps.append(
            _step(kind, op, "DELETE", f"/policy/resource/{object_id(existing['id'])}", None,
                  f"Delete resource {resource_text(existing)}", resource_text(existing), None)
        )

    elif kind == "resource_group" and op == "upsert":
        existing = _find(work["resource_groups"], change.get("id") or change.get("name"), "destination")
        body = {
            "id": existing["id"] if existing else str(uuid.uuid4()),
            "name": change.get("name") or (existing or {}).get("name"),
            "resources": (
                [_need(work["resources"], ref, "resource")["id"] for ref in change["resources"]]
                if "resources" in change else list((existing or {}).get("resources", []))
            ),
            "inherited": (
                [_need(work["resource_groups"], ref, "destination")["id"] for ref in change["inherits"]]
                if "inherits" in change else list((existing or {}).get("inherited", []))
            ),
        }
        if not body["name"]:
            raise PolicyError("A destination needs a name.")
        if body["id"] in body["inherited"]:
            raise PolicyError("A destination cannot inherit from itself.")
        before = group_text(existing["id"], work) if existing else None
        work["resource_groups"][body["id"]] = body
        after = group_text(body["id"], work)
        verb = "Change" if existing else "Create"
        steps.append(_step(kind, op, "POST", "/policy/upsert_resource_group", body,
                           f"{verb} destination {after}", before, after))

    elif kind == "resource_group" and op == "delete":
        existing = _need(work["resource_groups"], change.get("id") or change.get("name"), "destination")
        users = [p["id"] for p in work["policies"].values() if p.get("dest") == existing["id"]]
        if users:
            raise PolicyError(
                f"Destination '{existing['name']}' is used by rule(s) {', '.join(users)}. "
                "Delete or repoint those rules in the same request."
            )
        before = group_text(existing["id"], work)
        del work["resource_groups"][existing["id"]]
        steps.append(_step(kind, op, "DELETE", f"/policy/resource_group/{object_id(existing['id'])}", None,
                           f"Delete destination {existing['name']}", before, None))

    elif kind == "policy" and op == "upsert":
        existing = work["policies"].get(str(change["id"])) if change.get("id") else None
        if change.get("id") and not existing:
            raise PolicyError(f"There is no rule {change['id']}. Leave 'id' out to create a new rule.")
        action = change.get("action", existing["action"] if existing else "Accept")
        if action not in ACTIONS:
            raise PolicyError(f"action must be one of {', '.join(ACTIONS)}.")
        status = change.get("status", (existing or {}).get("status", "Enabled"))
        if status not in ("Enabled", "Disabled"):
            raise PolicyError("status must be Enabled or Disabled.")
        if "who" in change:
            source = {"id": str(uuid.uuid4()), "predicate": _predicate(change["who"], work)}
        elif existing:
            source = existing["source"]
        else:
            raise PolicyError("A new rule needs 'who'.")
        if "to" in change:
            dest = _need(work["resource_groups"], change["to"], "destination")["id"]
        elif existing:
            dest = existing["dest"]
        else:
            raise PolicyError("A new rule needs 'to': the name of a destination.")
        if "order" in change:
            order = int(change["order"])
        elif existing:
            order = existing.get("order", 0)
        else:
            order = max([p.get("order", 0) for p in work["policies"].values()], default=-1) + 1
        body = {
            "id": existing["id"] if existing else str(uuid.uuid4()),
            "source": source, "dest": dest, "action": action, "order": order, "status": status,
        }
        before = policy_text(existing, work) if existing else None
        work["policies"][body["id"]] = body
        after = policy_text(body, work)
        if action == "Accept" and status == "Enabled":
            if source["predicate"] == "Always":
                warnings.append("A rule that allows every device, signed in or not, is very open.")
            group = work["resource_groups"][dest]
            if not group_resources(group, work):
                warnings.append(f"Destination '{group['name']}' is empty, so this rule allows nothing yet.")
        if existing and (action != "Accept" or status == "Disabled") and existing.get("action") == "Accept":
            warnings.append(f"This takes away access that rule {existing['id']} grants today.")
        clash = [p["id"] for p in work["policies"].values() if p["id"] != body["id"] and p.get("order") == order]
        if clash:
            warnings.append(f"Order {order} is shared with rule(s) {', '.join(clash)}; which is checked first is not defined.")
        verb = "Change" if existing else "Create"
        steps.append(_step(kind, op, "POST", "/policy/upsert_policy", body,
                           f"{verb} rule #{order}: {after}", before, after))

    elif kind == "policy" and op == "delete":
        existing = work["policies"].get(str(change.get("id")))
        if not existing:
            raise PolicyError(f"There is no rule {change.get('id')}. Rules are deleted by id.")
        before = policy_text(existing, work)
        if existing.get("action") == "Accept" and existing.get("status") != "Disabled":
            warnings.append(f"Deleting this rule takes away access: {before}")
        del work["policies"][existing["id"]]
        steps.append(_step(kind, op, "DELETE", f"/policy/{object_id(existing['id'])}", None,
                           f"Delete rule: {before}", before, None))

    elif kind == "user_group" and op == "upsert":
        existing = _find(work["user_groups"], change.get("id") or change.get("name"), "user group")
        body = {
            "id": existing["id"] if existing else str(uuid.uuid4()),
            "name": change.get("name") or (existing or {}).get("name"),
        }
        if not body["name"]:
            raise PolicyError("A user group needs a name.")
        if not existing or body["name"] != existing.get("name"):
            verb = "Rename" if existing else "Create"
            steps.append(_step(kind, op, "POST", "/group/upsert", body,
                               f"{verb} user group {body['name']}",
                               existing.get("name") if existing else None, body["name"]))
        work["user_groups"][body["id"]] = {**(existing or {}), **body}
        if "members" in change:
            if "add_members" in change or "remove_members" in change:
                raise PolicyError(
                    "Give 'members' (the whole list) or 'add_members' / 'remove_members', not both."
                )
            members = [_need(work["users"], ref, "user", _user_label) for ref in change["members"]]
            emails = sorted(_user_label(m) for m in members)
            steps.append(_step("user_group", "members", "POST", f"/group/{object_id(body['id'])}/set_membership",
                               {"users": [{"id": m["id"]} for m in members]},
                               f"Set members of {body['name']} to exactly: {', '.join(emails) or 'nobody'}",
                               None, emails))
        for key, path, words in (
            ("add_members", "/group/addusers", "Add {who} to {group}"),
            ("remove_members", "/group/removeusers", "Remove {who} from {group}"),
        ):
            if change.get(key):
                members = [_need(work["users"], ref, "user", _user_label) for ref in change[key]]
                emails = sorted(_user_label(m) for m in members)
                steps.append(_step("user_group", "members", "POST", path,
                                   {"group_id": body["id"], "users": [{"id": m["id"]} for m in members]},
                                   words.format(who=", ".join(emails), group=body["name"]), None, emails))

    elif kind == "user_group" and op == "delete":
        existing = _need(work["user_groups"], change.get("id") or change.get("name"), "user group")
        used = [p["id"] for p in work["policies"].values()
                if json.dumps(p.get("source", {})).find(existing["id"]) >= 0]
        if used:
            raise PolicyError(
                f"User group '{existing['name']}' is used by rule(s) {', '.join(used)}. "
                "Delete or change those rules in the same request."
            )
        del work["user_groups"][existing["id"]]
        steps.append(_step(kind, op, "DELETE", f"/group/{object_id(existing['id'])}", None,
                           f"Delete user group {existing['name']}", existing["name"], None))

    elif kind == "device":
        device = _need(work["devices"], change.get("device") or change.get("id"), "device", _device_label)
        new_state = change.get("state")
        if new_state not in DEVICE_STATES:
            raise PolicyError(f"state must be one of {', '.join(DEVICE_STATES)}.")
        if _is_controller(device):
            raise PolicyError("That device is a controller; its state is not changed from here.")
        label = _device_label(device)
        if new_state == "accepted":
            owner = _user_label(work["users"].get(device.get("assigned_to_user") or ""), "nobody")
            warnings.append(f"Accepting '{label}' lets it onto the network under the existing rules (owner: {owner}).")
        work["devices"][device["id"]] = {**device, "state": new_state}
        steps.append(_step(kind, "set_state", "POST", "/device/state",
                           {"devices": [{"id": device["id"], "state": new_state}]},
                           f"Set device '{label}' to {new_state}", device.get("state"), new_state))


# -- proposals ----------------------------------------------------------------------


# What a stored step may ask the Controller to do. A step read back from disk
# is checked against this before it is sent.
_STEP_ROUTES = {
    "POST": re.compile(
        r"^/(policy/(upsert_resource|upsert_resource_group|upsert_policy)|group/upsert|group/addusers"
        r"|group/removeusers|group/[0-9a-f-]{36}/set_membership|device/state)$"
    ),
    "DELETE": re.compile(r"^/(policy/(resource/|resource_group/)?[0-9a-f-]{36}|group/[0-9a-f-]{36})$"),
}


def _is_controller(device: dict) -> bool:
    return bool(device.get("controller_id")) or "controller" in str(device.get("device_os", "")).lower()


def propose(ctl: Controller, name: str, changes: list[dict], reason: str = "", binding: dict | None = None) -> dict:
    snap = snapshot(ctl)
    built = build(snap, changes)
    change_id = uuid.uuid4().hex[:12]
    state.add_proposal(
        name,
        change_id,
        {
            "created": time.time(),
            **(binding or {}),
            "fingerprint": fingerprint(snap, memberships(ctl, snap)),
            "reason": display(reason, 300),
            "steps": built["steps"],
            "warnings": built["warnings"],
        },
        PROPOSAL_SECONDS,
        time.time(),
    )
    return {
        "change_id": change_id,
        "nothing_changed_yet": True,
        "would_do": [_diff_line(step) for step in built["steps"]],
        "warnings": built["warnings"],
        "next": (
            "Show the user exactly what would change, including any warnings. Only after they "
            f"agree, call apply_change('{change_id}'). The proposal lapses in 30 minutes."
        ),
    }


def _diff_line(step: dict) -> dict:
    line = {"change": step["summary"]}
    if step.get("before") is not None and step.get("after") is not None and step["before"] != step["after"]:
        line["before"] = step["before"]
        line["after"] = step["after"]
    return line


def apply(ctl: Controller, name: str, change_id: str) -> dict:
    """Take a proposal and carry it out. It is removed before anything is
    sent, so it can be carried out once."""
    proposal = state.take_proposal(name, change_id)
    if not proposal or "steps" not in proposal:
        raise PolicyError(f"There is no pending proposal '{change_id}'. Propose the change again.")
    return apply_taken(ctl, name, change_id, proposal)


def apply_taken(ctl: Controller, name: str, change_id: str, proposal: dict) -> dict:
    if time.time() - proposal["created"] > PROPOSAL_SECONDS:
        raise PolicyError("That proposal is more than 30 minutes old. Propose the change again.")
    for step in proposal["steps"]:
        route = _STEP_ROUTES.get(step.get("method"))
        if not route or not route.match(str(step.get("path"))):
            raise PolicyError("That proposal contains a step these tools do not make. Propose the change again.")
    snap = snapshot(ctl)
    if fingerprint(snap, memberships(ctl, snap)) != proposal["fingerprint"]:
        raise PolicyError(
            "The controller's rules, users or devices have changed since this was proposed. "
            "Propose the change again so it is checked against the current state."
        )
    for step in proposal["steps"]:
        if step["kind"] == "device":
            for item in (step.get("body") or {}).get("devices", []):
                if _is_controller(snap["devices"].get(str(item.get("id")), {"controller_id": "unknown"})):
                    raise PolicyError("That proposal touches a controller or an unknown device. Nothing was changed.")

    done: list[str] = []
    failure = None
    for step in proposal["steps"]:
        try:
            ctl.request(step["method"], step["path"], step["body"])
            done.append(step["summary"])
        except Exception as exc:
            failure = {"failed_step": step["summary"], "error": redact.text(display(exc, 300))}
            break
    if any(step["kind"] != "device" for step in proposal["steps"]) and done:
        try:
            ctl.post("/policy/force_refresh")
        except Exception:
            pass  # rules still take effect on the controller's normal refresh

    state.log_change(
        name,
        {
            "change_id": change_id,
            "by": ctl.email,
            "reason": proposal.get("reason", ""),
            "applied": done,
            "failure": failure,
        },
    )

    result: dict = {"applied": done}
    if failure:
        not_done = [s["summary"] for s in proposal["steps"][len(done) + 1:]]
        result.update(failure)
        result["not_attempted"] = not_done
        result["note"] = (
            "The steps listed under 'applied' are live. Nothing was rolled back; "
            "review the rules and propose a fix."
        )
    return result


# -- checking access ------------------------------------------------------------------


def check_access(ctl: Controller, who: dict | str, destination: str, protocol: str = "tcp",
                 port: int | None = None) -> dict:
    """Ask the controller how it would treat a connection under the rules as they stand."""
    snap = snapshot(ctl)
    protocol = protocol.lower()
    if protocol not in PROTOCOLS:
        raise PolicyError(f"protocol must be one of {', '.join(PROTOCOLS)}.")
    if isinstance(who, dict) and "user" in who:
        source = {"type": "User", "value": _need(snap["users"], who["user"], "user", _user_label)["id"]}
    elif isinstance(who, dict) and "user_group" in who:
        source = {"type": "UserGroup", "value": _need(snap["user_groups"], who["user_group"], "user group")["id"]}
    elif isinstance(who, dict) and "device" in who:
        source = {"type": "Raw", "value": _need(snap["devices"], who["device"], "device", _device_label)["id"]}
    else:
        raise PolicyError("'who' must be {\"user\": email}, {\"user_group\": name} or {\"device\": name or id}.")
    body = {
        "protocol": protocol,
        "party_two_port": port,
        "source": source,
        "destination": {"type": "Raw", "value": destination},
    }
    asked = {"who": who, "destination": destination, "protocol": protocol, "port": port}
    try:
        answer = ctl.post("/policy/explain", body) or {}
    except ControllerError as exc:
        if "No devices found" in str(exc):
            return {"asked": asked, "answer": "nothing to check: no device is assigned to that user or group yet"}
        raise

    # For a user or group the controller answers per device; for a single
    # device the verdicts sit at the top level.
    per_device = []
    groups = answer.get("grouped_responses") or [{"device_name": None, "responses": answer.get("responses") or []}]
    for group in groups:
        for response in group.get("responses") or []:
            verdict = response.get("verdict") or {}
            per_device.append(
                {
                    "device": group.get("device_name") or _device_label(snap["devices"].get(str(group.get("device_id")))),
                    "verdict": {"Accept": "allowed", "Reject": "refused", "Drop": "dropped"}.get(
                        verdict.get("compute_verdict"), str(verdict.get("compute_verdict"))
                    ),
                    "because": _reason_text(verdict.get("reason"), snap),
                }
            )
    # A device with both an IPv4 and an IPv6 address inside Bowtie answers once per address.
    per_device = [row for index, row in enumerate(per_device) if row not in per_device[:index]]
    verdicts = {row["verdict"] for row in per_device}
    if not per_device:
        summary = "no answer: the destination did not resolve to an address"
    elif verdicts == {"allowed"}:
        summary = "allowed"
    elif "allowed" not in verdicts:
        summary = "blocked"
    else:
        summary = "mixed: allowed from some devices and not others"
    return {"asked": asked, "answer": summary, "per_device": per_device}


def _reason_text(reason: Any, snap: dict) -> str:
    if isinstance(reason, dict) and reason.get("type") == "PolicyMatched":
        policy = snap["policies"].get(str(reason.get("value")))
        return "rule: " + policy_text(policy, snap) if policy else f"rule {reason.get('value')}"
    if isinstance(reason, dict):
        label = str(reason.get("type"))
    else:
        label = str(reason)
    if "DropAll" in label or "NoPolicy" in label:
        return "no rule matched, and unmatched traffic is dropped"
    return label
