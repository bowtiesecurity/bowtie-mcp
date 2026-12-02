"""Tools for who can reach what on a live controller, and the one apply step
every staged change goes through."""

from __future__ import annotations

import inspect
import time

from . import policy, state
from .app import tool, with_controller
from .client import BowtieClient
from .connection import resolve


@tool
def list_rules(deployment: str = "") -> dict:
    """The access rules in force, in the order they are checked, with the
    destinations and resources they refer to, in plain words. `deployment`
    is only needed when more than one controller is set up.
    """
    return with_controller(deployment, lambda ctl, conn: policy.describe(policy.snapshot(ctl)))


@tool
def list_people(deployment: str = "") -> dict:
    """Users and user groups on the controller, with each user's role and status."""

    def read(ctl, conn):
        snap = policy.snapshot(ctl)
        return {
            "users": [
                {"id": u["id"], "email": u.get("email"), "name": u.get("name"),
                 "role": u.get("role"), "status": u.get("status")}
                for u in sorted(snap["users"].values(), key=lambda u: str(u.get("email")))
            ],
            "user_groups": [
                {"id": g["id"], "name": g.get("name")}
                for g in sorted(snap["user_groups"].values(), key=lambda g: str(g.get("name")))
            ],
        }

    return with_controller(deployment, read)


@tool
def list_devices(state_filter: str = "", deployment: str = "") -> dict:
    """Devices known to the controller, summarised: name, state, operating
    system, owner, last seen, and whether it is a controller. state_filter
    may be "pending", "accepted" or "rejected"; pending devices are waiting
    for approval. get_device has everything about one device.
    """

    def read(ctl, conn):
        snap = policy.snapshot(ctl)
        rows = []
        for device in snap["devices"].values():
            if state_filter and device.get("state") != state_filter:
                continue
            owner = snap["users"].get(device.get("assigned_to_user") or "")
            rows.append({
                "id": device["id"],
                "name": device.get("name"),
                "state": device.get("state"),
                "os": device.get("device_os"),
                "owner": (owner or {}).get("email"),
                "last_seen": device.get("last_seen"),
                "is_controller": bool(device.get("controller_id")),
            })
        return {"devices": sorted(rows, key=lambda r: str(r["name"]))}

    return with_controller(deployment, read)


@tool
def check_access(who: dict, destination: str, protocol: str = "tcp", port: int = 0, deployment: str = "") -> dict:
    """Ask the controller how it would treat a connection under the rules as
    they stand now. `who` is {"user": email}, {"user_group": name} or
    {"device": name or id}. `destination` is an IP address or DNS name.
    """
    return with_controller(
        deployment, lambda ctl, conn: policy.check_access(ctl, who, destination, protocol, port or None)
    )


@tool
def propose_change(changes: list[dict], reason: str = "", deployment: str = "") -> dict:
    """Check a set of access changes and show exactly what they would do.
    Changes nothing. Returns a change_id for apply_change.

    Each change is an object with "kind" and "op":
      {"kind":"resource","op":"upsert","name":"Git server","protocol":"tcp",
       "location":"10.0.4.12" | "10.0.0.0/16" | "git.example.com" | {"collection":"name or id"},
       "ports":[22,443] | "8000-8100" | "all"}
      {"kind":"resource_group","op":"upsert","name":"Engineering tools","resources":["Git server"]}
      {"kind":"policy","op":"upsert","who":{"user_group":"Engineering"},"to":"Engineering tools","action":"Accept"}
      {"kind":"user_group","op":"upsert","name":"Engineering","members":["a@example.com"]}
         ("members" sets the whole list; "add_members" / "remove_members" change it by a few)
      {"kind":"device","op":"set_state","device":"name or id","state":"accepted" | "rejected"}
      {"kind":"policy","op":"delete","id":"..."}   (also resource, resource_group, user_group by name or id)
    "who" may be "any_signed_in_user", "everyone", {"user":email}, {"user_group":name},
    {"device":name}, {"device_group":name}, or {"all_of"|"any_of"|"none_of":[...]}.
    A rule's "to" is a destination (resource group), never a bare resource.
    Changes may be listed in any order and may refer by name to things created in the same list.
    Give "reason" in the user's words; it is kept in the local change record.
    """

    def run(ctl, conn):
        proposal = policy.propose(ctl, conn.label, changes, reason)
        proposal["controller"] = conn.host
        if deployment:
            proposal["next"] += f" Pass deployment='{deployment}' again."
        return proposal

    return with_controller(deployment, run)


@tool
async def apply_change(change_id: str, deployment: str = "") -> dict:
    """Carry out a change the user has seen and agreed to. `change_id` comes
    from propose_change or from any other tool that returned one. A set of
    rule changes is refused if the controller's state has changed since it
    was proposed.
    """
    conn = resolve(deployment)
    proposal = state.load_proposals(conn.label).get(change_id)
    if proposal and "call" in proposal:
        return await _apply_single(conn, change_id, proposal)
    return with_controller(deployment, lambda ctl, _conn: policy.apply(ctl, conn.label, change_id))


async def _apply_single(conn, change_id: str, proposal: dict) -> dict:
    """One staged API call, from a tool in server.py."""
    from . import server  # the API client lives with those tools

    if time.time() - proposal["created"] > policy.PROPOSAL_SECONDS:
        raise policy.PolicyError("That proposal is more than 30 minutes old. Make the change request again.")
    method, args = proposal["call"]
    send = getattr(BowtieClient, method, None)
    if method.startswith("_") or not inspect.iscoroutinefunction(send):
        raise policy.PolicyError(f"Proposal '{change_id}' names something that cannot be carried out.")

    failure = None
    result = None
    try:
        result = await getattr(server._get_client(conn), method)(*args)
    except Exception as exc:
        failure = {"failed_step": proposal["action"], "error": str(exc)}
    state.log_change(
        conn.label,
        {
            "change_id": change_id,
            "by": conn.signed_in_as,
            "reason": "",
            "applied": [] if failure else [proposal["action"]],
            "details": proposal["details"],
            "failure": failure,
        },
    )
    proposals = state.load_proposals(conn.label)
    proposals.pop(change_id, None)
    state.save_proposals(conn.label, proposals)
    if failure:
        return {"applied": [], **failure, "note": "Nothing was changed."}
    return {"applied": [proposal["action"]], "result": result}


@tool
def recent_changes(limit: int = 20, deployment: str = "") -> dict:
    """Changes made through these tools, newest last. Kept on this computer;
    the controller keeps no record of rule edits itself.
    """
    return {"changes": state.read_changes(resolve(deployment).label, limit)}
