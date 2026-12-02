"""Tools that stand a deployment up and connect this computer to it."""

from __future__ import annotations

from . import deploy, local_client, state
from .app import tool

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
    nothing. `name` is a short label for this deployment (lowercase letters,
    digits, dashes). `admin_email` becomes the first admin.

    Naming, pick one. Default: `hostname`, the DNS name the controller will
    answer on, in a domain the user controls; nothing about the deployment
    is registered with Bowtie. Only if the user has no domain to use, or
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
def apply_deployment(name: str) -> dict:
    """Create the cloud resources from a plan the user has agreed to: this
    costs money. Returns within about a minute; the controller then takes a
    few more minutes to start. Follow it with deployment_status.
    """
    return deploy.apply(name)


@tool
def deployment_status(name: str, wait_seconds: int = 0) -> dict:
    """Where a deployment stands, and what to do next. Also moves it forward:
    launches once DNS is in place, and configures the controller the first
    time it answers. Pass wait_seconds (up to 50) to wait for progress.
    """
    return deploy.status(name, wait_seconds)


@tool
def deployment_console(name: str, lines: int = 40) -> dict:
    """The last lines the controller's instance wrote to its serial console.
    For working out why a boot is stuck; not needed in a normal deployment.
    """
    out = deploy.console_tail(name, lines)
    out["console"] = [line for line in out["console"] if "following key" not in line]
    return out


@tool
def list_deployments() -> dict:
    """Deployments this computer knows about, with their cloud, phase and hostname.
    A deployment is a controller these tools deployed, or one attached with
    `bowtie-mcp connect`."""
    return {"deployments": deploy.list_all()}


@tool
def destroy_deployment(name: str, confirm_name: str) -> dict:
    """Permanently delete a deployment's cloud resources (instance, address,
    firewall rule, the DNS record it created) and its local records. The
    controller and everything configured on it are gone for good. Get the
    user's explicit agreement first; confirm_name must repeat the name.
    """
    return deploy.destroy(name, confirm_name)


# -- this computer -----------------------------------------------------------------


@tool
def install_client(name: str, headless: bool = False) -> dict:
    """Download the newest Bowtie client for this computer, check it against
    its published checksum, point it at the deployment's controller and
    install it. The operating system asks the user for admin rights. If this
    computer is already set up for a different controller nothing is
    changed: a client belongs to one organization at a time. `headless`
    picks the Linux package with no desktop tray.
    """
    dep = state.load(name)
    if dep.get("phase") != "ready":
        return {"error": f"Deployment '{name}' is not ready yet (phase: {dep.get('phase')})."}
    return local_client.install(name, dep["hostname"], headless=headless)


@tool
def enroll_this_device(name: str, wait_seconds: int = 40) -> dict:
    """Approve this computer on the controller and assign it to the admin, so
    the tunnel comes up without anyone opening the web console.
    """
    dep = state.load(name)
    ctl = deploy.controller_for(name)
    try:
        return local_client.enroll(ctl, dep["hostname"], wait_seconds)
    finally:
        ctl.close()
