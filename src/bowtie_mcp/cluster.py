"""Adding a Controller to a cluster that already runs, and taking one out again.

A cluster is any deployment these tools can sign in to: one they made, or one
attached with `bowtie-mcp connect`. Its Controllers prove themselves to each
other with a shared sync key. No API returns that key, so these tools hold it
only when they made the cluster themselves or the person typed it in with
`bowtie-mcp sync-key` in their own terminal.

What a new Controller is told, and how it is recognised when it asks to join,
is worked out here from the cluster's own answers. Nothing here touches a
Controller these tools did not add.
"""

from __future__ import annotations

import httpx

from . import net, validate
from .bootstrap import _host_of
from .controller import Controller, ControllerError

# The value a Controller runs with when nobody set a sync key. A cluster that
# still has it cannot take another Controller.
DEFAULT_SYNC_KEY = "insecure-YouShouldSetYourOwnPSK"


class ClusterError(Exception):
    pass


def _state(value: object) -> str:
    return str(value or "").strip().lower()


def controllers(ctl: Controller) -> list[dict]:
    """Every Controller the cluster lists, as it lists them."""
    answer = ctl.get("/organization/controller") or {}
    found = answer.get("controllers") if isinstance(answer, dict) else answer
    return [c for c in found or [] if isinstance(c, dict)]


def sites(ctl: Controller) -> list[dict]:
    return [s for s in (ctl.get("/organization") or {}).get("sites") or [] if isinstance(s, dict)]


def _joined(controller: dict) -> bool:
    return _state(controller.get("sync_state")) == "accepted"


def version(listed: list[dict]) -> str:
    """The one release every joined Controller runs. A new Controller starts
    on the same one; while they differ, none is added."""
    seen = {str(c.get("current_version") or "").strip() for c in listed if _joined(c)}
    seen.discard("")
    if len(seen) != 1:
        raise ClusterError(
            "The cluster's Controllers do not all report the same release "
            f"({', '.join(sorted(seen)) or 'none reported'}). Add a Controller once they match."
        )
    return seen.pop()


def entrypoint(listed: list[dict], site_id: str | None) -> str:
    """https://host of a joined Controller for the new one to join through:
    one in the same site when there is one, otherwise any."""
    usable = [c for c in listed if _joined(c) and _host_of(c.get("https_endpoint"))]
    usable.sort(key=lambda c: (str(c.get("site_id")) != str(site_id), _host_of(c.get("https_endpoint"))))
    if not usable:
        raise ClusterError("The cluster lists no joined Controller with an HTTPS address to join through.")
    return f"https://{validate.hostname(_host_of(usable[0].get('https_endpoint')))}"


def reachable(origin: str) -> bool:
    """Whether a Controller answers at `origin` with a certificate this
    computer trusts. The new Controller makes the same check when it joins."""
    try:
        with httpx.Client(timeout=10, trust_env=False, headers=dict(net.HEADERS)) as http:
            return http.get(f"{origin}/-net/api/v0/ok").status_code == 200
    except httpx.HTTPError:
        return False


def check_sync_key(hostname: str, key: str) -> str:
    """Ask one of the cluster's Controllers whether `key` is its sync key,
    without signing in: "right", "wrong" or "unknown". It is sent only to the
    Controller's own name, over HTTPS with the certificate checked."""
    url = f"https://{validate.hostname(hostname)}/-net/api/v0/loki_federation/ready"
    try:
        with httpx.Client(timeout=15, trust_env=False, follow_redirects=False) as http:
            resp = http.get(url, headers={**net.HEADERS, "X-BT-Sync": key})
    except httpx.HTTPError:
        return "unknown"
    if resp.status_code == 401:
        return "wrong"
    # A Controller that accepted the key answers 200, or 503 when its log store is not up yet.
    if resp.status_code == 200 or (resp.status_code == 503 and "Loki" in resp.text):
        return "right"
    return "unknown"


NO_SITE_YET = "00000000-0000-0000-0000-000000000000"


def make_site(ctl: Controller, site_id: str, name: str) -> None:
    """Create a new site under its own name before its first Controller asks
    to join; otherwise the cluster calls it "New Site"."""
    ctl.post("/site", {"id": validate.object_id(site_id, "site id"), "name": name})


def waiting(ctl: Controller, hostname: str, ip: str, site_id: str) -> dict | None:
    """The cluster's record of the Controller these tools started, once it
    has asked to join: the one whose HTTPS address is exactly its name,
    reporting its reserved address or its name, in the site it was started
    for. While it is still starting a Controller reports no site yet; that
    is checked again once it has joined (see in_site). None until it has
    asked. Anything less certain stops."""
    hostname = hostname.lower()
    named = [c for c in controllers(ctl) if _host_of(c.get("https_endpoint")) == hostname]
    if not named:
        return None
    if len(named) > 1:
        raise ClusterError(f"The cluster lists more than one Controller at {hostname}; nothing was approved.")
    found = named[0]
    if str(found.get("site_id")) not in (str(site_id), NO_SITE_YET) or _host_of(found.get("public_address")) not in (ip, hostname):
        raise ClusterError(
            f"A Controller at {hostname} asked to join, but from another site or address than the one "
            "these tools started. Nothing was approved."
        )
    validate.object_id(found.get("id"), "controller id")
    validate.object_id(found.get("device_id"), "device id")
    return found


def approve(ctl: Controller, found: dict) -> str:
    """Let the Controller these tools started into the cluster."""
    device_id = validate.object_id(found.get("device_id"), "device id")
    device = (ctl.get(f"/device/{device_id}") or {})
    device = device.get("device", device) if isinstance(device, dict) else {}
    if str(device.get("controller_id")) != str(found.get("id")):
        raise ClusterError("The device record does not belong to that Controller; nothing was approved.")
    if _state(device.get("state")) == "accepted":
        return "already approved (the cluster lets Controllers with its sync key in without approval)"
    ctl.post("/device/state", {"devices": [{"id": device_id, "state": "accepted"}]})
    return "approved into the cluster"


def joined(ctl: Controller, controller_id: str, site_id: str) -> bool:
    """Whether the Controller has joined, in the site it was started for."""
    for controller in controllers(ctl):
        if str(controller.get("id")) == str(controller_id) and _joined(controller):
            if str(controller.get("site_id")) not in (str(site_id), NO_SITE_YET):
                raise ClusterError(
                    "The new Controller joined, but it reports another site than the one it was started for. "
                    "Check it on the Controllers page of the web console."
                )
            return str(controller.get("site_id")) == str(site_id)
    return False


def remove(ctl: Controller, controller_id: str, device_id: str) -> list[str]:
    """Take a Controller these tools added out of the cluster's records, as
    the web console does: its device is rejected and deleted, then the
    Controller record. Only the ids recorded when it was approved are used."""
    controller_id = validate.object_id(controller_id, "controller id")
    device_id = validate.object_id(device_id, "device id")
    done = []
    try:
        device = ctl.get(f"/device/{device_id}") or {}
        device = device.get("device", device) if isinstance(device, dict) else {}
    except ControllerError as exc:
        if exc.status != 404:
            raise
        device = None
    if device:
        if str(device.get("controller_id")) != controller_id:
            raise ClusterError("That device record no longer belongs to the Controller; it was left alone.")
        if _state(device.get("state")) != "rejected":
            ctl.post("/device/state", {"devices": [{"id": device_id, "state": "rejected"}]})
        ctl.delete(f"/device/{device_id}")
        done.append(f"its device record in the cluster ({device_id})")
    try:
        ctl.delete(f"/organization/controller/{controller_id}")
        done.append(f"its Controller record in the cluster ({controller_id})")
    except ControllerError as exc:
        if exc.status != 404:
            raise
    return done
