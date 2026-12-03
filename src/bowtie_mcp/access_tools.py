"""Tools for who can reach what on a live controller, and the one apply step
every staged change goes through."""

from __future__ import annotations

import time

import anyio

from . import local_client, policy, redact, state, validate
from . import app as _app
from .app import tool, with_controller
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
        binding = {"target": conn.base_url, "principal": conn.signed_in_as}
        proposal = policy.propose(ctl, conn.label, changes, reason, binding)
        proposal["controller"] = conn.host
        if deployment:
            proposal["next"] += f" Pass deployment='{deployment}' again."
        return proposal

    return with_controller(deployment, run)


@tool
async def apply_change(change_id: str, deployment: str = "") -> dict:
    """Carry out a change the user has seen and agreed to. `change_id` comes
    from propose_change or from any other tool that returned one. Each
    change can be applied once, only on the Controller and as the user it
    was made for, and a set of rule changes is refused if the Controller's
    state has changed since it was proposed.
    """
    conn = resolve(deployment)
    # Taken out of the store before anything runs, so it cannot run twice.
    record = state.take_proposal(conn.label, str(change_id))
    if not record:
        raise policy.PolicyError(f"There is no pending proposal '{validate.display(change_id, 40)}'. Make the request again.")
    if time.time() - record.get("created", 0) > policy.PROPOSAL_SECONDS:
        raise policy.PolicyError("That proposal is more than 30 minutes old. Make the request again.")
    if record.get("target") != conn.base_url or record.get("principal") != conn.signed_in_as:
        raise policy.PolicyError(
            "That proposal was made for a different Controller or sign-in. Nothing was changed; "
            "make the request again."
        )
    if "steps" in record:
        # The Controller that was just checked against the proposal is the one that is used.
        ctl = _app.controller_for(conn)
        try:
            return policy.apply_taken(ctl, conn.label, change_id, record)
        finally:
            ctl.close()
    return await _apply_calls(conn, change_id, record)


async def _checks(conn, record: dict, client) -> None:
    """What had to be true when the change was prepared must still be true."""
    for check in record.get("checks") or []:
        if check.get("kind") != "device_waiting":
            raise policy.PolicyError("That proposal carries a condition these tools do not know. Nothing was changed.")
        found = await client.get_device(validate.object_id(check.get("id"), "device id"))
        device = found.get("device", found) if isinstance(found, dict) else {}
        try:
            mine = await anyio.to_thread.run_sync(local_client.local_pending_device, str(check.get("hostname")))
        except local_client.ClientError:
            mine = None  # an answer that cannot be tied to the Bowtie service is no answer
        if (
            not isinstance(device, dict)
            or device.get("public_key") != check.get("public_key")
            or device.get("state") != "pending"
            or mine != {"id": check.get("id"), "public_key": check.get("public_key")}
        ):
            raise policy.PolicyError(
                "This computer's client no longer reports the device that was shown, or the Controller no "
                "longer holds it waiting under the same key. Nothing was approved; run enroll_this_device again."
            )
    wanted = record.get("fingerprint")
    if wanted and await anyio.to_thread.run_sync(_app.state_fingerprint, conn) != wanted:
        raise policy.PolicyError(
            "The controller's rules, users, devices, DNS or sites have changed since this was prepared. "
            "Nothing was changed; make the request again so it is checked against the current state."
        )


async def _apply_calls(conn, change_id: str, record: dict) -> dict:
    """The API calls staged by one tool in server.py or deploy_tools.py."""
    from . import server  # the API client and the list of calls that may be staged live there

    calls = record.get("calls") or []
    for method, _args in calls:
        if method not in server.STAGED_CALLS:
            raise policy.PolicyError("That proposal names something these tools do not do. Nothing was changed.")
    client = server._get_client(conn)
    await _checks(conn, record, client)
    done, failure, result = [], None, None
    try:
        for method, args in calls:
            # Rechecked now, not only when staged: a Controller is never
            # approved, assigned or deleted through the device tools.
            for device_id in server.devices_touched(method, args):
                await server._refuse_controller(device_id, client)
            result = await getattr(client, method)(*args)
            done.append(method)
    except Exception as exc:
        failure = {"failed_step": record["action"], "error": redact.text(validate.display(exc, 300))}
    state.log_change(
        conn.label,
        {
            "change_id": change_id,
            "by": conn.signed_in_as,
            "reason": "",
            "applied": [record["action"]] if not failure else [],
            "details": record.get("details"),
            "failure": failure,
        },
    )
    if failure:
        note = "Nothing was changed." if not done else "Part of this change was made before the failure."
        return {"applied": [], **failure, "note": note}
    return {"applied": [record["action"]], "result": result}


@tool
def recent_changes(limit: int = 20, deployment: str = "") -> dict:
    """Changes made through these tools, newest last. Kept on this computer;
    the controller keeps no record of rule edits itself.
    """
    return {"changes": state.read_changes(resolve(deployment).label, limit)}
