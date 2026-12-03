"""Tools that stand a deployment up and connect this computer to it."""

from __future__ import annotations

from . import app as _app
from . import deploy, local_client, state, validate
from .app import stage, tool
from .connection import resolve

# -- deploy ----------------------------------------------------------------------


@tool
def check_prerequisites(cloud: str, region: str = "", cloud_account: str = "") -> dict:
    """Read-only check before planning a deployment: which cloud account the
    user's credentials reach, the newest controller version and the default
    network. `cloud` is "aws" or "gcp". `region` is the cloud's own name for
    it, such as us-west-2 (AWS) or us-west1 (Google Cloud). `cloud_account`
    is optional: an AWS profile name, or a Google Cloud project id.
    """
    return deploy.prerequisites(cloud, region or None, cloud_account or None)


@tool
def plan_deployment(
    name: str,
    cloud: str,
    admin_email: str,
    hostname: str = "",
    region: str = "",
    instance_type: str = "",
    subnet: str = "",
    cloud_account: str = "",
    telemetry: bool = True,
    starter_access: bool = True,
    bowtie_direct: bool = False,
    org_name: str = "",
) -> dict:
    """Work out what deploying a controller would create and cost. Creates
    nothing. Returns the plan and a plan_id; apply_deployment needs that id.
    `name` is a short label for this deployment (lowercase letters, digits,
    dashes). `admin_email` becomes the first admin.

    Naming, pick one. Default: `hostname`, the DNS name the controller will
    answer on, in a domain the user controls. On AWS the controller is set
    up through its setup wizard, which checks the name with Bowtie's setup
    service (its hostname, public IP and organization name) and is given a
    sync key so that Controllers can be added to it later; on Google Cloud
    it starts unattended and nothing is registered. Only if the user has no domain to use, or
    asks for the quickest start: `bowtie_direct=true` with `org_name`, and
    Bowtie assigns a name like bt0.<org>-1234.bowtie.direct. That option
    sends the hostname, public IP and organization name to Bowtie, so say so
    when offering it.

    `cloud` is "aws" or "gcp"; `cloud_account` is optionally an AWS profile
    name or a Google Cloud project id; `subnet` optionally names a subnet
    other than the default network's.
    `telemetry` is on by default: the controller sends Bowtie usage reports,
    as every Bowtie controller does. The plan lists what they contain. Pass
    false if the user wants them off; they are then switched off right after boot.
    `starter_access` adds one rule letting the admin reach the controller's
    own network.
    """
    return deploy.plan(
        name, cloud, admin_email, hostname=hostname, region=region or None,
        instance_type=instance_type or None, subnet=subnet or None,
        cloud_account=cloud_account or None, telemetry=telemetry, starter_access=starter_access,
        bowtie_direct=bowtie_direct, org_name=org_name or None,
    )


@tool
def plan_controller(
    name: str,
    cluster: str,
    cloud: str,
    hostname: str,
    region: str = "",
    site: str = "",
    site_name: str = "",
    instance_type: str = "",
    subnet: str = "",
    cloud_account: str = "",
    route_network: bool = True,
) -> dict:
    """Work out what adding one more Controller to an existing deployment
    would create and cost. Creates nothing. Returns the plan and a plan_id
    for apply_deployment; deployment_status then follows it as for any
    deployment, and approves it into the cluster when it asks to join.

    `cluster` is the deployment to add to: one these tools deployed on AWS,
    or one attached with `bowtie-mcp connect`. These tools must hold its
    sync key: they do for a deployment they made on AWS; for an attached
    cluster, the user types it once in their own terminal with
    `bowtie-mcp sync-key <cluster>`. If the plan says the key is missing,
    tell the user that; never ask them to put the key in the conversation.
    The new Controller can be added on AWS only, for now.

    `name` is a new label for the added Controller. `hostname` is the DNS
    name it answers on, in the user's own domain. `site` is the name of an
    existing site to add it to (for example a second Controller beside the
    first); leave it empty for a new site, named `site_name`, such as for
    another region. `route_network` (new site only) makes the new
    Controller's cloud network reachable through it. `cloud`, `region`,
    `subnet` and `cloud_account` are as for plan_deployment. The new
    Controller runs the release the cluster runs.
    """
    return deploy.plan_join(
        name, cluster, cloud, hostname, region=region or None, site=site or None, site_name=site_name or None,
        instance_type=instance_type or None, subnet=subnet or None, cloud_account=cloud_account or None,
        route_network=route_network,
    )


@tool
def apply_deployment(name: str, plan_id: str) -> dict:
    """Create the cloud resources from the plan the user has agreed to: this
    costs money. `plan_id` is the id of the plan they were shown; a plan made
    since then has a different id and must be shown first. Returns within
    about a minute; the controller then takes a few more minutes to start.
    Follow it with deployment_status.
    """
    return deploy.apply(name, plan_id)


@tool
def deployment_status(name: str, wait_seconds: int = 0) -> dict:
    """Where a deployment stands, and what to do next. For a deployment whose
    plan has been applied it also carries the plan forward: it starts the
    controller once DNS is in place and makes the settings listed in the
    plan the first time the controller answers. Pass wait_seconds (up to 50)
    to wait for progress.
    """
    return deploy.status(name, wait_seconds)


@tool
def list_deployments() -> dict:
    """Deployments this computer knows about, with their cloud, phase and hostname.
    A deployment is a controller these tools deployed, or one attached with
    `bowtie-mcp connect`."""
    return {"deployments": deploy.list_all()}


@tool
def destroy_deployment(name: str, confirm_name: str, accept_dangling_dns: bool = False) -> dict:
    """Permanently delete a deployment's cloud resources (instance, address,
    firewall rule, the DNS record it created) and its local records. The
    controller and everything configured on it are gone for good. Get the
    user's explicit agreement first; confirm_name must repeat the name.

    For a Controller added with plan_controller, only that Controller goes:
    its machine, then its records in the cluster, and for a site it was the
    only Controller in, the route and the site these tools made for it. No
    other Controller in the cluster is touched. A deployment that others
    were added to is not removed until they have been.

    If a DNS record these tools did not create still points at the
    deployment's address, nothing is removed and the answer says why.

    The DNS record these tools created goes first. The address is given up
    only when it is established that no resolver can still be answering with
    it: the DNS provider has confirmed the record is gone from all its name
    servers, and the record's lifetime has passed since. On AWS that is
    usually a minute or two inside this call. Where it cannot be established
    (Google Cloud, a record kept somewhere else, a record someone else
    removed), everything else is removed and the answer lists the address
    under still_there, kept reserved, and says under blocked what to do.

    Pass accept_dangling_dns=true only after the user has agreed to give up
    an address that a name may still lead to.
    """
    return deploy.destroy(name, confirm_name, accept_dangling_dns)


# -- this computer -----------------------------------------------------------------


@tool
def install_client(name: str, headless: bool = False) -> dict:
    """Download the newest Bowtie client for this computer, check it against
    its published checksum and Bowtie's signature, point it at the
    deployment's controller and install it. The operating system asks the
    user for admin rights. If this computer's client is already set up, for
    another controller or by hand or through its own window, nothing is
    changed: a client belongs to one organization at a time. `headless`
    picks the Linux package with no desktop tray.
    """
    dep = state.load(name)
    if dep.get("phase") != "ready":
        return {"error": f"Deployment '{name}' is not ready yet (phase: {dep.get('phase')})."}
    return local_client.install(name, dep["hostname"], headless=headless)


@tool
def enroll_this_device(name: str, wait_seconds: int = 40) -> dict:
    """Find this computer on the controller and prepare its approval, so the
    tunnel can come up without anyone opening the web console. The computer
    is recognised by the device id and tunnel key its own client reports,
    never by its name, and only when the operating system shows that the
    answer came from the Bowtie service itself. When it does not, nothing is
    prepared and the user approves the device in the web console. Changes
    nothing: returns a change_id for apply_change, to be used after the user
    agrees.
    """
    conn = resolve(name)
    ctl = _app.controller_for(conn)
    try:
        found = local_client.find_this_device(ctl, name, wait_seconds)
        if "device" not in found:
            return {"enrolled": False, **found}
        device = found["device"]
        me = ctl.me()
    finally:
        ctl.close()
    mark = _app.state_fingerprint(conn)
    device_id = validate.object_id(device.get("id"), "device id")
    user_id = validate.object_id(me.get("id"), "user id")
    label = validate.display(device.get("name") or device_id, 80)
    calls = []
    if device.get("state") != "accepted":
        calls.append(["change_device_state", [[{"id": device_id, "state": "accepted"}]]])
    if device.get("assigned_to_user") != user_id:
        calls.append(["assign_device", [device_id, user_id]])
    if not calls:
        return {"enrolled": True, "device": label, "did": ["nothing; it was already approved and assigned"]}
    details = {
        "device": label,
        "device_id": device_id,
        "operating_system": validate.display(device.get("device_os"), 40),
        "recognised_by": "the device id and tunnel key this computer's own client reports",
        "tunnel_public_key": found["reported"]["public_key"],
        "assign_to": conn.signed_in_as,
    }
    # Checked again when the change is applied: the same device, still
    # waiting, under the same key, and still what this computer's client says it is.
    checks = [{
        "kind": "device_waiting", "id": device_id, "public_key": found["reported"]["public_key"],
        "hostname": state.load(name)["hostname"],
    }]
    return stage(
        conn, "enroll_this_device", f"approve this computer ({label}) and assign it to {conn.signed_in_as}",
        details, calls,
        ["Approving this computer lets it onto the network under the existing rules."],
        checks=checks, fingerprint=mark,
    )
