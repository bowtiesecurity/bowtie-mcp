"""Adding a Controller to a cluster that already runs, and taking one out again.

A cluster is any deployment these tools can sign in to whose Controllers
share a sync key: one they set up through its wizard, which they gave the
key, or one attached with `bowtie-mcp connect`, whose key the person typed
in with `bowtie-mcp sync-key` in their own terminal. No API returns the key.
Whoever holds it can act as one of the cluster's Controllers, so it is sent
only to a Controller itself over its trusted name (see wizard.py), never in
start-up data.

Which site and release a new Controller gets is worked out here from the
cluster's own answers. Nothing here touches a Controller these tools did not
add.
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


def entrypoint(listed: list[dict], attached_host: str) -> str:
    """https://host the new Controller joins through: the Controller these
    tools reach the cluster through (the one the user named, or the one they
    deployed), not one picked from the cluster's own list. It must be one of
    the cluster's joined Controllers."""
    host = validate.hostname(attached_host)
    if not any(_joined(c) and _host_of(c.get("https_endpoint")) == host for c in listed):
        raise ClusterError(
            f"{host}, the Controller these tools reach the cluster through, is not one of its joined Controllers, "
            "so no Controller is added through it."
        )
    return f"https://{host}"


def _ask(origin: str, path: str, headers: dict | None = None) -> httpx.Response:
    """One bounded request to a Controller's name: certificate checked, no
    redirect followed, a small answer read within a fixed time."""
    http = httpx.Client(timeout=10, trust_env=False, follow_redirects=False, headers={**net.HEADERS, **(headers or {})})

    def ask() -> httpx.Response:
        with http.stream("GET", f"{origin}{path}") as resp:
            return net.bounded(resp, limit=64 * 1024, seconds=15)

    try:
        return net.within(20, ask, http.close)
    finally:
        http.close()


def reachable(origin: str) -> bool:
    """Whether a Controller answers at `origin` with a certificate this
    computer trusts. The new Controller makes the same check when it joins."""
    try:
        return _ask(origin, "/-net/api/v0/ok").status_code == 200
    except httpx.HTTPError:
        return False


def redirects_join(origin: str) -> bool:
    """Whether `origin` answers the path a joining Controller sends the sync
    key to with a redirect. The Controller's setup follows redirects and keeps
    the key header, so a key must never be sent towards such a peer."""
    try:
        return 300 <= _ask(origin, "/-net/api/v0/device/controller_checkin").status_code < 400
    except httpx.HTTPError:
        return False


def check_sync_key(hostname: str, key: str) -> str:
    """Ask one of the cluster's Controllers whether `key` is its sync key,
    without signing in: "right", "wrong" or "unknown". It is sent only to the
    Controller's own name, over HTTPS with the certificate checked."""
    try:
        resp = _ask(f"https://{validate.hostname(hostname)}", "/-net/api/v0/loki_federation/ready", {"X-BT-Sync": key})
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


# What a new Controller says about itself is read from its own setup wizard,
# over TLS pinned to the certificate it printed on its console and with the
# setup key from that console, before it has been given the sync key or
# spoken to the cluster: its device id, its controller id and the public key
# of its tunnel. Only the cluster's records carrying those are approved or
# removed. The cluster's own records cannot prove which machine sent them.


def candidate(ctl: Controller, identity: dict, hostname: str) -> dict | None:
    """The cluster's record of the Controller these tools started, once it
    has asked to join, found by the controller id it reported about itself.
    It must carry the device id it reported and answer at its name. None
    until it has asked; anything else stops."""
    controller_id = validate.object_id(identity.get("controller_id"), "controller id")
    found = next((c for c in controllers(ctl) if str(c.get("id")) == controller_id), None)
    if found is None:
        return None
    if (str(found.get("device_id")) != str(identity.get("device_id"))
            or _host_of(found.get("https_endpoint")) != hostname.lower()):
        raise ClusterError(
            "The cluster's record of the new Controller does not match what the new Controller reported "
            "about itself. Nothing was approved or removed."
        )
    return found


def setup_site_name(hostname: str) -> str:
    """The name a joining Controller's setup gives the temporary site the
    cluster shows while it waits. The Controller removes that site once it
    has joined. Nothing in the cluster's records ties the site to it, so
    these tools never remove a site by this name; they only point it out."""
    return validate.display(f"Joining: {hostname}", 60)


def _device(ctl: Controller, device_id: str) -> dict:
    found = ctl.get(f"/device/{validate.object_id(device_id, 'device id')}") or {}
    return found.get("device", found) if isinstance(found, dict) else {}


def _is(device: dict, identity: dict) -> bool:
    return (str(device.get("controller_id")) == str(identity.get("controller_id"))
            and str(device.get("public_key") or "") == str(identity.get("public_key") or "")
            and bool(identity.get("public_key")))


def approve(ctl: Controller, identity: dict) -> str:
    """Let the Controller these tools started into the cluster, and only it.
    Its device record must carry the public key the new Controller reported
    about itself, before and after approval. Only a device that is waiting
    is approved: one an admin rejected stays rejected."""
    device_id = validate.object_id(identity.get("device_id"), "device id")
    device = _device(ctl, device_id)
    if not _is(device, identity):
        raise ClusterError(
            "The cluster's device record does not carry the key the new Controller reported about itself. "
            "Nothing was approved."
        )
    now = _state(device.get("state"))
    if now == "accepted":
        return "already approved (the cluster lets Controllers with its sync key in without approval)"
    if now == "rejected":
        raise ClusterError(
            "An admin has rejected the new Controller in the cluster, so it stays rejected and nothing was "
            "approved. Remove this deployment, or approve it on the Controllers page of the web console."
        )
    if now != "pending":
        raise ClusterError(f"The new Controller is '{validate.display(now, 20)}' in the cluster, not waiting for approval.")
    ctl.post("/device/state", {"devices": [{"id": device_id, "state": "accepted"}]})
    # A check-in with the sync key can change a device's key at any time.
    if not _is(_device(ctl, device_id), identity):
        ctl.post("/device/state", {"devices": [{"id": device_id, "state": "rejected"}]})
        raise ClusterError(
            "The new Controller's device record changed while it was being approved, so it was rejected "
            "again. Someone else holding the sync key may be using its name."
        )
    return "approved into the cluster"


def refuse(ctl: Controller, identity: dict) -> None:
    """Take back the new Controller's admission when its setup cannot be
    trusted: its device is rejected if it was let in. A waiting one is left
    waiting, for an admin to decide."""
    device_id = validate.object_id(identity.get("device_id"), "device id")
    device = _device(ctl, device_id)
    # Whatever key it carries now: under these ids, it is the Controller these tools started.
    if str(device.get("controller_id")) == str(identity.get("controller_id")) and _state(device.get("state")) == "accepted":
        ctl.post("/device/state", {"devices": [{"id": device_id, "state": "rejected"}]})


def joined(ctl: Controller, controller_id: str, site_id: str) -> bool:
    """Whether the Controller has joined, in the site it was started for.
    Until it restarts as a member its record shows no site."""
    for controller in controllers(ctl):
        if str(controller.get("id")) == str(controller_id) and _joined(controller):
            reported = str(controller.get("site_id"))
            if reported == str(site_id):
                return True
            if reported == NO_SITE_YET:
                return False
            raise ClusterError(
                "The new Controller joined, but it reports another site than the one it was started for. "
                "Check it on the Controllers page of the web console."
            )
    return False


def remove(ctl: Controller, controller_id: str, device_id: str, public_key: str | None = None) -> list[str]:
    """Take a Controller these tools added out of the cluster's records, as
    the web console does: its device is rejected and deleted, then the
    Controller record. Only the ids it reported about itself are used, and a
    device carrying another tunnel key than the one it reported is left alone."""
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
        if public_key and str(device.get("public_key") or "") != public_key:
            raise ClusterError("That device record carries another tunnel key than the Controller reported; it was left alone.")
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
