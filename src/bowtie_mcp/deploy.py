"""Plan, launch, follow and remove a controller deployment.

A deployment moves through phases, and every call picks up where the last one
stopped, so a failed or interrupted step can simply be run again:

    own domain, AWS:  planned -> awaiting_dns -> wizard_key -> wizard_name
                              -> wizard_dns -> wizard_admin -> booting -> ready
    own domain, Google Cloud (unattended):
                      planned -> awaiting_dns -> booting -> ready
    bowtie.direct:    planned -> wizard_key -> wizard_name -> wizard_dns
                              -> wizard_admin -> booting -> ready
    joining a cluster (one more Controller for an existing deployment):
                    planned -> awaiting_dns -> join_key -> join_name -> join_dns
                            -> join_ask -> joining -> ready
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
import secrets
import socket
import time
import uuid

import httpx

from . import aws, bootstrap, cloudinit, cluster, gcp, redact, state, validate, wizard
from .cluster import ClusterError
from .controller import Controller, ControllerError
from .validate import HOSTNAME_RE, display
from .wizard import WizardError

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
CLOUDS = {"aws": "AWS", "gcp": "Google Cloud"}
CLOUD_ERRORS = (aws.AwsError, gcp.GcpError)
SYNC_KEY_HOWTO = (
    "In their own terminal, the user runs `bowtie-mcp sync-key {cluster}` and types the cluster's sync "
    "key (BOWTIE_SYNC_PSK) at the hidden prompt. It is in a file under /etc/bowtie-server.d/ or in "
    "/etc/default/bowtie-server on any of the cluster's Controllers. These tools never show it."
)
NO_SYNC_KEY_HERE = (
    "'{cluster}' was deployed without a sync key, so no Controller can be added to it. These tools give "
    "a new deployment a key only through its setup wizard, never in start-up data: a Controller that "
    "holds the key can act as one of the cluster's Controllers. On Google Cloud "
    "the image's wizard cannot be used safely, and deployments made before this version have none."
)
REDIRECTING_PEER = (
    "{peer} answers the address a joining Controller sends the sync key to with a redirect. A Controller "
    "in setup follows redirects and keeps the key with it, so no Controller is added through it."
)
SETUP_KEY_EXPOSURE = (
    "Until setup finishes, a few minutes after launch, anyone who can read this instance's console output "
    "in the cloud account, and can reach the instance, could use its one-time setup key too. Before "
    "finishing, these tools check that the setup holds only what they gave it, and once it runs that it "
    "holds the sync key they gave it, and stop if not."
)
SETUP_TAMPERED = (
    "This Controller's setup was changed by something other than these tools ({what}), so setup was not "
    "finished. Anyone who can read the instance's console output in the cloud account, and reach it, can "
    "use its setup key while it is being set up."
)
NO_WIZARD_HERE = (
    "Adding a Controller on {cloud} is not supported yet. The new Controller is given the cluster's sync "
    "key through its setup wizard, and on {cloud} the image's wizard did not offer its temporary "
    "certificate in tests, so the key could not be sent to it safely. Add it on AWS instead."
)


class DeployError(Exception):
    pass


def _provider(cloud: str):
    """The module that knows one cloud. Looked up at call time so tests can
    stand in for it."""
    if cloud not in CLOUDS:
        raise DeployError('cloud must be "aws" or "gcp".')
    return aws if cloud == "aws" else gcp


def _connect(dep: dict):
    """The cloud session for a deployment. It must be the account the plan
    was made for: with other credentials active, nothing is looked up,
    created or removed."""
    cloud = _provider(dep["cloud"])
    ctx = cloud.connect(dep["region"], dep.get("cloud_account"))
    account = cloud.identity(ctx)["account"]
    if dep.get("account") and account != dep["account"]:
        raise DeployError(
            f"This deployment belongs to cloud account {dep['account']}, but the credentials in use "
            f"now are for {account}. Nothing was done."
        )
    return cloud, ctx


OLD_RECORD = (
    "This deployment was made by version 0.2.0, which told its cloud resources apart by name alone. "
    "A name does not prove they are this deployment's, so these tools look at them but create, "
    "change and remove nothing for it."
)


def _ids(dep: dict) -> dict:
    """What tells this deployment's cloud resources from any other's: an id
    made at random when it was planned. A record without one gets no cloud
    changes at all."""
    if not dep.get("deployment_id"):
        raise DeployError(OLD_RECORD + " Remove its resources in the cloud console, then call destroy_deployment.")
    return {"dep_id": dep["deployment_id"], "zone": (dep.get("network") or {}).get("zone")}


def _cluster_controller(cluster_name: str) -> Controller:
    """The cluster a new Controller joins, reached the way its other tools reach it."""
    from .connection import NoController, resolve

    try:
        return Controller.for_connection(resolve(cluster_name))
    except NoController as exc:
        raise DeployError(str(exc)) from None


def controller_for(name: str) -> Controller:
    dep = state.load(name)
    if dep.get("joins"):
        # A Controller added to a cluster shares the cluster's sign-in.
        return _cluster_controller(dep["joins"]["cluster"])
    password = state.get_secret(name, "admin_password")
    if not dep.get("hostname") or not password:
        raise DeployError(f"Deployment '{name}' has no controller sign-in stored yet.")
    redact.remember(password)
    # While a deployment is being set up, its Controller is reached only at
    # the address reserved for it, whatever the name resolves to just then.
    return Controller(
        validate.hostname(dep["hostname"]), dep["admin_email"], password,
        connect_to=(dep.get("address") or {}).get("ip"),
    )


# -- plan ----------------------------------------------------------------------


def prerequisites(cloud_name: str, region: str | None = None, cloud_account: str | None = None) -> dict:
    cloud = _provider(cloud_name)
    ctx = cloud.connect(region, cloud_account)
    who = cloud.identity(ctx)
    return {
        "cloud": CLOUDS[cloud_name],
        "account": who["account"],
        "signed_in_as": who["signed_in_as"],
        "region": who["region"],
        "latest_controller_version": cloud.latest_image(ctx)["version"],
        "default_network": cloud.network(ctx),
        "note": (
            f"If the controller's hostname is in a {cloud.DNS_SERVICE} zone in this account, its DNS "
            "record is created automatically. Any other hostname works too; the user is asked to "
            "add one DNS record."
        ),
    }


def plan(
    name: str,
    cloud_name: str,
    admin_email: str,
    hostname: str | None = None,
    region: str | None = None,
    instance_type: str | None = None,
    subnet: str | None = None,
    cloud_account: str | None = None,
    telemetry: bool = True,
    starter_access: bool = True,
    bowtie_direct: bool = False,
    org_name: str | None = None,
) -> dict:
    state.check_name(name)
    if name.startswith("env-"):
        raise DeployError('Deployment names cannot start with "env-"; pick another name.')
    with state.deployment_lock(name):
        return _plan(
            name, cloud_name, admin_email, hostname, region, instance_type, subnet, cloud_account,
            telemetry, starter_access, bowtie_direct, org_name,
        )


def _plan(
    name: str,
    cloud_name: str,
    admin_email: str,
    hostname: str | None,
    region: str | None,
    instance_type: str | None,
    subnet: str | None,
    cloud_account: str | None,
    telemetry: bool,
    starter_access: bool,
    bowtie_direct: bool,
    org_name: str | None,
) -> dict:
    cloud = _provider(cloud_name)
    if not EMAIL_RE.match(admin_email or ""):
        raise DeployError("admin_email must be an email address; it becomes the first admin's sign-in.")
    if bowtie_direct:
        if hostname:
            raise DeployError("Give either a hostname in the user's own domain or bowtie_direct, not both.")
        if not wizard.ORG_NAME_RE.match(org_name or ""):
            raise DeployError(
                "bowtie_direct needs org_name: 3 to 45 letters, digits, spaces or dashes. "
                "It becomes part of the controller's public hostname."
            )
    else:
        if not hostname:
            raise DeployError(
                "Give the hostname the controller should answer on, such as bowtie.example.com, "
                "in a domain the user controls. If they have no domain to use, offer bowtie_direct."
            )
        hostname = hostname.strip().rstrip(".").lower()
        if not HOSTNAME_RE.match(hostname):
            raise DeployError(f"'{hostname}' is not a valid DNS hostname.")
    if state.exists(name) and state.load(name).get("phase") != "planned":
        raise DeployError(
            f"A deployment named '{name}' already exists. Pick another name, or remove it first."
        )

    ctx = cloud.connect(region, cloud_account)
    who = cloud.identity(ctx)
    zone = None if bowtie_direct else cloud.find_zone(ctx, hostname)
    dep = {
        "name": name,
        "cloud": cloud_name,
        "phase": "planned",
        "region": who["region"],
        "cloud_account": cloud_account,
        "account": who["account"],
        "hostname": None if bowtie_direct else hostname,
        "naming": "bowtie_direct" if bowtie_direct else "own_domain",
        "org_name": org_name or None,
        "admin_email": admin_email,
        "image": cloud.latest_image(ctx),
        "network": cloud.network(ctx, subnet),
        "instance_type": instance_type or cloud.DEFAULT_TYPE,
        "dns": {"hostname": hostname, "zone_id": zone["id"], "zone": zone["name"]} if zone else None,
        "telemetry": telemetry,
        "starter_access": starter_access,
        # Set up through the setup wizard where the image allows it: then the
        # Controller is given a sync key without one ever being in start-up
        # data, and more Controllers can be added to it later.
        "first_boot": "wizard" if bowtie_direct or getattr(cloud, "WIZARD_OVER_TLS", False) else "unattended",
        "created_at": int(time.time()),
        # A new plan gets new ids. Applying needs the id of the plan the user
        # was shown, so a plan made afterwards cannot be applied in its place.
        "plan_id": secrets.token_hex(6),
        "deployment_id": uuid.uuid4().hex,
    }
    state.save(name, dep)
    return _describe_plan(dep)


def _describe_plan(dep: dict) -> dict:
    if dep.get("joins"):
        return _describe_join(dep)
    cloud = _provider(dep["cloud"])
    if dep["naming"] == "bowtie_direct":
        slug = dep["org_name"].lower().replace(" ", "-")
        dns = (
            f"No DNS work on your side: Bowtie assigns a name of the form "
            f"bt0.{slug}-NNNN.bowtie.direct and the controller gets its own certificate for it. "
            "This usually takes about five minutes. Bowtie's service creating the name is the "
            "part that varies, from under a minute to about 20 minutes."
        )
    elif dep["dns"]:
        dns = (
            f"An A record for {dep['hostname']} is created in your {cloud.DNS_SERVICE} zone "
            f"{dep['dns']['zone']}."
        )
    else:
        dns = (
            f"{dep['hostname']} is not in a {cloud.DNS_SERVICE} zone in this account. After the "
            "address is reserved you will be asked to add one A record wherever that domain is "
            "hosted; the controller starts once the record resolves."
        )
    return {
        "deployment": dep["name"],
        "nothing_created_yet": True,
        "will_create": cloud.plan_lines(dep) + [dns],
        "cloud": CLOUDS[dep["cloud"]],
        "account": dep["account"],
        "estimated_cost": cloud.estimate(dep["instance_type"]),
        "first_admin": dep["admin_email"],
        "after_boot": _after_boot(dep),
        "what_bowtie_receives": _disclosure(dep),
        "plan_id": dep["plan_id"],
        "after_you_agree": (
            "Agreeing to this plan covers everything listed here: creating the resources, starting "
            "the controller, and the steps under after_boot. deployment_status carries those out "
            "as the controller comes up, without asking again."
        ),
        "next": (
            "Show this plan to the user. When they agree, call "
            f"apply_deployment('{dep['name']}', '{dep['plan_id']}')."
        ),
    }


def _after_boot(dep: dict) -> list[str]:
    steps = []
    if not dep["telemetry"]:
        steps.append("Usage telemetry to Bowtie is switched off.")
    wizard_made = bootstrap.made_by_wizard(dep)
    if not wizard_made:
        steps.append(
            "The defaults the setup wizard would have created are added: private addresses for "
            "devices and a DNS entry for the controller's domain."
        )
    if wizard_made:
        steps.append(
            "A sync key is made for this deployment and kept on this computer, so Controllers can be added "
            "to it later (plan_controller). It goes to the controller only with the admin password, over its "
            "trusted name, and never in start-up data."
        )
    else:
        steps.append(
            "No sync key is set: on Google Cloud there is no safe way to give the controller one, so no "
            "Controller can be added to this deployment later."
        )
    steps.append(
        "A Controller that later asks to join this one needs an admin's approval. Out of the box, any "
        "Controller holding the cluster's sync key is let in without it."
    )
    if wizard_made:
        steps.append(
            "The setup wizard's own default rule, which lets every approved device reach "
            "everything, is switched off (not deleted) before anything else."
        )
    if dep["starter_access"]:
        steps.append(
            f"A starter rule lets {dep['admin_email']} reach the instance's network "
            f"({dep['network']['cidr']}) through the controller. Nothing else is allowed."
        )
    return steps


def _disclosure(dep: dict) -> list[str]:
    lines = [
        "These tools send nothing to Bowtie. The image is looked up in your own cloud account.",
        "The controller makes its normal licence check with Bowtie from first boot: organization "
        "name, domain and the controller's address.",
    ]
    if dep["naming"] == "bowtie_direct":
        lines.append(
            "Because you chose a bowtie.direct name, the controller also sends Bowtie its hostname, "
            "public IP address and organization name so the DNS record can be created, and asks a "
            "third-party service (api.ipify.org) for its own public address."
        )
    elif bootstrap.made_by_wizard(dep):
        lines.append(
            "The controller is set up through its setup wizard, which checks its name with Bowtie's setup "
            "service: it sends Bowtie its hostname, public IP address and organization name, and asks a "
            "third-party service (api.ipify.org) for its own public address."
        )
    if bootstrap.made_by_wizard(dep):
        lines.append(
            "The first setup steps go to the controller's bare address, over a connection pinned to the "
            "certificate the controller prints on its own console. If the controller does not offer that "
            "certificate, setup stops and nothing is sent. The admin password and the sync key are only "
            "sent once the controller has a trusted certificate for its name."
        )
        lines.append(SETUP_KEY_EXPOSURE)
    if dep["telemetry"]:
        lines.append(
            "The controller sends Bowtie usage telemetry, as every Bowtie controller does by default: "
            "organization and controller details, version and uptime, counts of devices by operating "
            "system, users, groups, rules and sites, and network and database health figures. No "
            "traffic content. Ask for telemetry off and it is switched off right after boot."
        )
    else:
        lines.append(
            "Usage telemetry is on by default in the image and is switched off as the first step "
            "after boot; one report may be sent before that."
        )
    return lines


# -- one more Controller for a cluster --------------------------------------------


def _the_cluster(cluster_name: str) -> str:
    """The deployment whose Controllers a new one joins. A Controller these
    tools added stands for its cluster."""
    state.check_name(cluster_name)
    if not state.exists(cluster_name):
        raise DeployError(
            f"No deployment named '{cluster_name}' is known. Attach the cluster first: in a terminal, "
            "`bowtie-mcp connect <name> --url https://<one of its Controllers> --email <admin email>`."
        )
    record = state.load(cluster_name)
    cluster_name = (record.get("joins") or {}).get("cluster") or cluster_name
    if state.load(cluster_name).get("phase") != "ready":
        raise DeployError(f"Deployment '{cluster_name}' is not ready yet, so nothing can join it.")
    return cluster_name


def _find_site(listed_sites: list[dict], wanted: str) -> dict:
    wanted = wanted.strip()
    for site in listed_sites:
        if str(site.get("id")) == wanted or str(site.get("name", "")).strip().lower() == wanted.lower():
            return site
    names = ", ".join(sorted(validate.display(s.get("name"), 60) for s in listed_sites)) or "none"
    raise DeployError(f"The cluster has no site called '{display(wanted, 60)}'. Its sites: {names}.")


def plan_join(
    name: str,
    cluster_name: str,
    cloud_name: str,
    hostname: str,
    region: str | None = None,
    site: str | None = None,
    site_name: str | None = None,
    instance_type: str | None = None,
    subnet: str | None = None,
    cloud_account: str | None = None,
    route_network: bool = True,
) -> dict:
    state.check_name(name)
    if name.startswith("env-"):
        raise DeployError('Deployment names cannot start with "env-"; pick another name.')
    with state.deployment_lock(name):
        return _plan_join(
            name, cluster_name, cloud_name, hostname, region, site, site_name, instance_type, subnet,
            cloud_account, route_network,
        )


def _plan_join(
    name: str,
    cluster_name: str,
    cloud_name: str,
    hostname: str,
    region: str | None,
    site: str | None,
    site_name: str | None,
    instance_type: str | None,
    subnet: str | None,
    cloud_account: str | None,
    route_network: bool,
) -> dict:
    cloud = _provider(cloud_name)
    if not getattr(cloud, "WIZARD_OVER_TLS", False):
        raise DeployError(NO_WIZARD_HERE.format(cloud=CLOUDS[cloud_name]))
    hostname = str(hostname or "").strip().rstrip(".").lower()
    if not HOSTNAME_RE.match(hostname):
        raise DeployError(
            "Give the hostname the new Controller should answer on, such as bowtie-2.example.com, in a "
            "domain the user controls."
        )
    if state.exists(name) and state.load(name).get("phase") != "planned":
        raise DeployError(f"A deployment named '{name}' already exists. Pick another name, or remove it first.")
    cluster_name = _the_cluster(cluster_name)
    if not state.get_secret(cluster_name, "sync_key"):
        if state.load(cluster_name).get("cloud") != "existing":
            raise DeployError(NO_SYNC_KEY_HERE.format(cluster=cluster_name))
        raise DeployError(
            f"These tools do not hold the sync key of '{cluster_name}', which a new Controller needs to "
            "join. " + SYNC_KEY_HOWTO.format(cluster=cluster_name)
        )
    ctl = _cluster_controller(cluster_name)
    attached = ctl.host
    try:
        listed = cluster.controllers(ctl)
        listed_sites = cluster.sites(ctl)
        release = cluster.version(listed)
        key_alone = (ctl.get("/organization/config") or {}).get(bootstrap.APPROVAL_FIELD) is not False
    except ClusterError as exc:
        raise DeployError(str(exc)) from None
    finally:
        ctl.close()
    if hostname in {bootstrap._host_of(c.get("https_endpoint")) for c in listed}:
        raise DeployError(f"A Controller in this cluster already answers at {hostname}. Pick a new name.")

    warnings = []
    if key_alone:
        warnings.append(
            "This cluster lets any Controller that presents its sync key join without an admin's approval "
            "(\"Allow Controller Approval with PSK Only\" in the web console's configuration). These tools "
            "still check the new Controller before it joins, but anyone else who holds the key could add a "
            "Controller of their own. Consider switching that setting off; these tools do not change it."
        )
    if site:
        chosen = _find_site(listed_sites, site)
        joins_site = {"id": validate.object_id(chosen.get("id"), "site id"), "name": validate.display(chosen.get("name"), 60), "new": False}
        if site_name:
            warnings.append("site_name is used only for a new site; the new Controller joins the existing one.")
    else:
        new_name = validate.display(site_name or f"{CLOUDS[cloud_name]} {region or ''}".strip(), 60)
        taken = next((s for s in listed_sites if str(s.get("name", "")).strip().lower() == new_name.lower()), None)
        if taken:
            existing = validate.display(taken.get("name"), 60)
            raise DeployError(
                f"The cluster already has a site called '{existing}'. To add a Controller to it, pass "
                f"site='{existing}'. For a new site, give a different site_name."
            )
        joins_site = {"id": str(uuid.uuid4()), "name": new_name, "new": True}
    try:
        through = cluster.entrypoint(listed, attached)
    except ClusterError as exc:
        raise DeployError(str(exc)) from None
    if cluster.redirects_join(through):
        raise DeployError(REDIRECTING_PEER.format(peer=through))
    if not cluster.reachable(through):
        warnings.append(
            f"This computer could not reach {through} with a certificate it trusts. The new Controller "
            "joins through that address and makes the same check, so it may not be able to join."
        )

    ctx = cloud.connect(region, cloud_account)
    who = cloud.identity(ctx)
    network = cloud.network(ctx, subnet)
    zone = cloud.find_zone(ctx, hostname)
    ours = ipaddress.ip_network(network["cidr"], strict=False)
    if not joins_site["new"]:
        site_ranges = next((s for s in listed_sites if str(s.get("id")) == joins_site["id"]), {})
        ranges = [r.get("range") for r in (site_ranges.get("routeable_ranges_v4") or []) if r.get("range")]
        if ranges and not any(ours.subnet_of(ipaddress.ip_network(r, strict=False)) for r in ranges if _v4(r)):
            warnings.append(
                f"The new Controller's network ({ours}) is not inside any range site '{joins_site['name']}' "
                "routes. Controllers in one site normally share a network; check the subnet."
            )
    elif route_network:
        for other in listed_sites:
            for r in other.get("routeable_ranges_v4") or []:
                if r.get("range") and _v4(r["range"]) and ours.overlaps(ipaddress.ip_network(r["range"], strict=False)):
                    warnings.append(
                        f"{ours} overlaps {r['range']}, which site '{validate.display(other.get('name'), 60)}' "
                        "already routes. Clients could be sent to either site for those addresses."
                    )

    signed_in = state.load(cluster_name).get("admin_email")
    dep = {
        "name": name,
        "cloud": cloud_name,
        "phase": "planned",
        "region": who["region"],
        "cloud_account": cloud_account,
        "account": who["account"],
        "hostname": hostname,
        "naming": "own_domain",
        "org_name": None,
        "admin_email": signed_in,
        "image": cloud.image_for_version(ctx, release),
        "network": network,
        "instance_type": instance_type or cloud.DEFAULT_TYPE,
        "dns": {"hostname": hostname, "zone_id": zone["id"], "zone": zone["name"]} if zone else None,
        "telemetry": None,
        "starter_access": False,
        "joins": {
            "cluster": cluster_name,
            "through": through,
            "site": joins_site,
            "version": release,
            "route_network": bool(route_network and joins_site["new"]),
        },
        "plan_warnings": warnings,
        "created_at": int(time.time()),
        "plan_id": secrets.token_hex(6),
        "deployment_id": uuid.uuid4().hex,
    }
    state.save(name, dep)
    return _describe_plan(dep)


def _v4(text: str) -> bool:
    try:
        return ipaddress.ip_network(text, strict=False).version == 4
    except ValueError:
        return False


def _describe_join(dep: dict) -> dict:
    cloud = _provider(dep["cloud"])
    j = dep["joins"]
    if dep["dns"]:
        dns = f"An A record for {dep['hostname']} is created in your {cloud.DNS_SERVICE} zone {dep['dns']['zone']}."
    else:
        dns = (
            f"{dep['hostname']} is not in a {cloud.DNS_SERVICE} zone in this account. After the address is "
            "reserved you will be asked to add one A record wherever that domain is hosted; the new "
            "Controller starts once the record resolves."
        )
    if j["site"]["new"]:
        where = f"a new site, '{j['site']['name']}'"
    else:
        where = f"the existing site '{j['site']['name']}', alongside the Controllers already there"
    after = [
        "The new Controller starts in its setup wizard. These tools read its one-time setup key from the "
        "instance's console and take its name, its ids and its tunnel key from the wizard, before it is "
        "given anything.",
        "Once its name has a trusted certificate, it is given the cluster's sync key there, at its own "
        f"address, and asks {j['through']} to join.",
        "It is approved into the cluster only if the cluster's record of it carries the ids and the tunnel "
        "key it reported itself; nothing else is approved. A request an admin has rejected stays rejected.",
        "Its tunnel port opens once it has joined.",
    ]
    if j["route_network"]:
        after.append(f"The new Controller's network ({dep['network']['cidr']}) becomes routable through the new site.")
    return {
        "deployment": dep["name"],
        "nothing_created_yet": True,
        "joins_cluster": j["cluster"],
        "will_create": cloud.plan_lines(dep) + [dns],
        "joins": {
            "site": where,
            "through": j["through"],
            "release": f"{j['version']}, the release the cluster's Controllers run",
        },
        "cloud": CLOUDS[dep["cloud"]],
        "account": dep["account"],
        "estimated_cost": cloud.estimate(dep["instance_type"]),
        "after_boot": after,
        "what_leaves_this_computer": [
            "These tools send nothing to Bowtie. Like every Controller, the new one makes Bowtie's normal "
            "licence check, and it follows the cluster's own telemetry setting.",
            "Its setup wizard checks its name the way the web console's join does: it sends Bowtie's setup "
            f"service its hostname ({dep['hostname']}), its public address and a temporary organization "
            "name, so Bowtie can confirm the name reaches it, and it asks a third-party service "
            "(api.ipify.org) for its own public address.",
            "The cluster's sync key goes only to the new Controller, over a connection to its own name at "
            "its own address with a trusted certificate. It is never put in the instance's start-up data.",
            SETUP_KEY_EXPOSURE,
            "While it waits for approval the cluster shows a temporary site named after it, which the new "
            "Controller removes once it has joined.",
            "Joining copies the organization's data to the new Controller. For a large organization this can "
            "take a while and adds load on the Controller it joins through.",
        ],
        "warnings": dep.get("plan_warnings", []),
        "plan_id": dep["plan_id"],
        "after_you_agree": (
            "Agreeing to this plan covers everything listed here: creating the resources, starting the "
            "Controller, approving it into the cluster and the steps under after_boot. deployment_status "
            "carries those out as it comes up, without asking again. No Controller already in the cluster "
            "is changed."
        ),
        "next": (
            "Show this plan to the user, warnings included. When they agree, call "
            f"apply_deployment('{dep['name']}', '{dep['plan_id']}')."
        ),
    }


# -- apply and follow ------------------------------------------------------------


def apply(name: str, plan_id: str) -> dict:
    with state.deployment_lock(name):
        return _apply(name, plan_id)


def _apply(name: str, plan_id: str) -> dict:
    dep = state.load(name)
    if dep["phase"] == "ready":
        return _status(name)
    # Every call needs the id of the plan the user agreed to, a retry included.
    approved = dep.get("plan_id") if dep["phase"] == "planned" else dep.get("applied_plan")
    if not approved or not secrets.compare_digest(str(plan_id), str(approved)):
        raise DeployError(
            "That is not the id of the current plan for this deployment. Show the user the "
            "current plan (plan_deployment) and apply that one."
        )
    dep_id = _ids(dep)["dep_id"]
    if dep["phase"] not in ("planned", "applying"):
        return _status(name)
    if dep["phase"] == "planned":
        # Claimed before anything is created. From here a new plan cannot
        # take this one's place, and whatever is created is recorded under
        # it as it is made, so an interrupted apply can be finished or removed.
        dep["applied_plan"] = dep["plan_id"]
        dep["phase"] = "applying"
        state.save(name, dep)
    cloud, ctx = _connect(dep)

    if "firewall" not in dep:
        dep["firewall"] = cloud.ensure_firewall(ctx, name, dep["network"], dep_id)
        state.save(name, dep)
    if "address" not in dep:
        dep["address"] = cloud.ensure_address(ctx, name, dep_id)
        state.save(name, dep)
    if not dep.get("joins") and not state.get_secret(name, "admin_password"):
        state.set_secret(name, "admin_password", cloudinit.new_password())

    if dep["naming"] == "bowtie_direct":
        _launch(name, dep, cloudinit.wizard(), "wizard_key")
        return _status(name)

    if dep["dns"] and "created" not in dep["dns"]:
        # False when a record already pointed here: it is the user's, and stays theirs.
        dep["dns"]["created"] = cloud.create_record(
            ctx, dep["dns"]["zone_id"], dep["hostname"], dep["address"]["ip"]
        )
        state.save(name, dep)
    dep["phase"] = "awaiting_dns"
    state.save(name, dep)
    return _status(name)


def _resolves_to(hostname: str, ip: str) -> bool:
    try:
        found = {info[4][0] for info in socket.getaddrinfo(hostname, 443, socket.AF_INET)}
    except OSError:
        return False
    return found == {ip}


def _points_at(hostname: str, ip: str) -> str:
    """Whether the name still leads to the address: "yes", "no", or "unknown"
    when the lookup itself failed. One address among several counts."""
    try:
        found = {info[4][0] for info in socket.getaddrinfo(hostname, 443, socket.AF_INET)}
    except socket.gaierror as exc:
        gone = {socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)}
        return "no" if exc.errno in gone else "unknown"
    except OSError:
        return "unknown"
    return "yes" if ip in found else "no"


def _launch(name: str, dep: dict, user_data: str | None = None, phase: str = "booting") -> None:
    if user_data is None and dep.get("joins"):
        j = dep["joins"]
        if not state.get_secret(j["cluster"], "sync_key"):
            raise DeployError(
                f"The sync key of '{j['cluster']}' is no longer stored here, so the new Controller was not "
                "started. " + SYNC_KEY_HOWTO.format(cluster=j["cluster"])
            )
        if j["site"]["new"] and not dep.get("site_made"):
            ctl = _cluster_controller(j["cluster"])
            try:
                cluster.make_site(ctl, j["site"]["id"], j["site"]["name"])
            finally:
                ctl.close()
            dep["site_made"] = True
            state.save(name, dep)
        # Nothing about the cluster goes in start-up data. The new Controller
        # waits in its setup wizard, and the key is handed over there.
        user_data, phase = cloudinit.wizard(), "join_key"
    if user_data is None and bootstrap.made_by_wizard(dep):
        user_data, phase = cloudinit.wizard(), "wizard_key"
    if user_data is None:
        # The hash is salted, so making it again would give a different
        # launch request, and a cloud that is asked twice for "the same"
        # machine with different contents refuses. It is made once and kept.
        password_hash = state.get_secret(name, "admin_password_hash")
        if not password_hash:
            password_hash = cloudinit.hash_password(state.get_secret(name, "admin_password"))
            state.set_secret(name, "admin_password_hash", password_hash)
        user_data = cloudinit.unattended(dep["hostname"], dep["admin_email"], password_hash)
    cloud, ctx = _connect(dep)
    dep["instance_id"] = cloud.launch(
        ctx, name, dep["image"], dep["network"], dep["firewall"], dep["address"],
        dep["instance_type"], user_data, _ids(dep)["dep_id"],
    )
    dep["phase"] = phase
    dep["launched_at"] = int(time.time())
    state.save(name, dep)


def _setup(name: str, dep: dict) -> wizard.Setup:
    return wizard.Setup(dep["address"]["ip"], state.get_secret(name, "setup_key"), dep["wizard_pins"])


def _name_in_wizard(setup: wizard.Setup, current: dict, hostname: str, extra: dict | None = None) -> None:
    """Give a Controller in its setup wizard the name planned for it, in a
    domain the user controls, and have it check that name."""
    label, domain = hostname.split(".", 1)
    wanted = {"hostname": label, "domain": domain, **(extra or {})}

    def took(s: dict) -> bool:
        return (s["hostname"].get("value"), s.get("domain")) == (label, domain) and all(
            s.get(key) == value for key, value in (extra or {}).items()
        )

    if not current["hostname"].get("ready_to_dns"):
        if not took(current):
            current = setup.exchange([{"type": "update-setup-configuration", "value": wanted}], took)
        if wizard.fqdn_of(current) != hostname:
            raise DeployError(f"The controller did not take the name {hostname}.")
        setup.exchange([{"type": "finalize-dns"}], lambda s: s["hostname"].get("ready_to_dns"))
    elif wizard.fqdn_of(current) != hostname:
        raise DeployError(
            "The controller's setup had already settled on a name these tools did not ask for. "
            "Remove this deployment and deploy again."
        )


def _advance_wizard(name: str, dep: dict) -> None:
    """One step of the bowtie.direct path. Each step can be repeated safely."""
    phase = dep["phase"]
    if phase == "wizard_key":
        cloud, ctx = _connect(dep)
        key, pins = wizard.read_console(cloud.console_output(ctx, name, dep["instance_id"], **_ids(dep)))
        if key and pins:
            state.set_secret(name, "setup_key", key)
            dep["wizard_pins"] = pins
            dep["phase"] = "wizard_name"
            state.save(name, dep)

    elif phase == "wizard_name":
        setup = _setup(name, dep)
        current = setup.state()
        seen = (current.get("hostname") or {}).get("public_ip")
        if not seen or not current.get("network_options"):
            return  # the controller is still finding its network; try again shortly
        if seen != dep["address"]["ip"]:
            raise DeployError(
                f"The controller sees itself at {seen}, not the reserved address "
                f"{dep['address']['ip']}. The name would be registered to the wrong address. "
                "Remove this deployment and deploy again."
            )
        if dep["naming"] != "bowtie_direct":
            _name_in_wizard(setup, current, dep["hostname"], {"org_name": dep.get("org_name") or "Demonstration"})
            dep["phase"] = "wizard_dns"
            state.save(name, dep)
            return
        if not current["hostname"].get("ready_to_dns"):
            # Sending the organization name re-rolls the random part of the
            # name every time, so it is sent at most once.
            if current.get("org_name") != dep["org_name"]:
                current = setup.exchange(
                    [{"type": "update-setup-configuration", "value": {"org_name": dep["org_name"]}}],
                    lambda s: s.get("org_name") == dep["org_name"],
                )
            fqdn = wizard.fqdn_of(current)
            if current.get("org_name") != dep["org_name"] or not fqdn.endswith(wizard.SUFFIX) or not HOSTNAME_RE.match(fqdn):
                raise DeployError(f"The controller proposed an unusable name ({fqdn}).")
            dep["hostname"] = fqdn
            state.save(name, dep)  # recorded before the name is committed
            setup.exchange([{"type": "finalize-dns"}], lambda s: s["hostname"].get("ready_to_dns"))
        else:
            # Setup had already reserved a name. It gets the same checks as a
            # name reserved just now, and must be for this organization.
            fqdn = wizard.fqdn_of(current)
            if current.get("org_name") != dep["org_name"] or not fqdn.endswith(wizard.SUFFIX) or not HOSTNAME_RE.match(fqdn):
                raise DeployError(
                    "The controller had already reserved a name that these tools did not ask for. "
                    "Remove this deployment and deploy again."
                )
            dep["hostname"] = fqdn
        dep["phase"] = "wizard_dns"
        state.save(name, dep)

    elif phase == "wizard_dns":
        setup = _setup(name, dep)
        current = setup.state()
        flags = current["hostname"].get("test_ok") and current.get("tls_ok")
        if flags and setup.name_is_live(dep["hostname"]):
            dep["phase"] = "wizard_admin"
            state.save(name, dep)

    elif phase == "wizard_admin":
        setup = _setup(name, dep)
        fqdn = dep["hostname"]
        # The admin password goes to this name. It must be this deployment's
        # own address that answers there.
        if not _resolves_to(fqdn, dep["address"]["ip"]):
            raise DeployError(
                f"{fqdn} does not resolve to this deployment's address ({dep['address']['ip']}), "
                "so the admin sign-in was not sent."
            )
        if not setup.finished(fqdn):
            current = setup.state()
            nic, address = wizard.first_interface(current)
            # Made once and kept, so a repeated step sends the same key. The
            # Controller saves it as its sync key; Controllers added later
            # prove themselves with it.
            key = state.get_secret(name, "sync_key")
            if not key:
                key = cloudinit.new_sync_key()
                state.set_secret(name, "sync_key", key)
            redact.remember(key)
            pool = bootstrap.device_pool(dep["network"]["cidr"])
            ready = setup.exchange_on_name(
                fqdn,
                [{
                    "type": "update-setup-configuration",
                    "value": {
                        "owners": {dep["admin_email"]: {"password": state.get_secret(name, "admin_password")}},
                        "nic": [nic, address],
                        "site_range": dep["network"]["cidr"],
                        "ipv4_pool": pool or "",
                        "psk": key,
                    },
                }],
                lambda s: s.get("ready_to_initialize"),
                want_reply="user-saved",
            )
            if not ready.get("ready_to_initialize"):
                return
            _check_setup(ready, fqdn, owners={dep["admin_email"]}, peers=set(), pool=pool, site={"type": "new"})
            setup.commit(fqdn)
        state.set_secret(name, "setup_key", "")
        dep["phase"] = "booting"
        state.save(name, dep)


def _advance(name: str, dep: dict) -> None:
    """Move forward one phase if the world is ready for it."""
    if dep["phase"].startswith("wizard_"):
        _advance_wizard(name, dep)
    elif dep["phase"].startswith("join_"):
        _advance_join_setup(name, dep)
    elif dep["phase"] == "awaiting_dns":
        # With a record we created ourselves the name is already live at the
        # authoritative servers, which is what certificate issuance checks.
        if (dep["dns"] and dep["dns"].get("created")) or _resolves_to(
            dep["hostname"], dep["address"]["ip"]
        ):
            _launch(name, dep)
    elif dep["phase"] == "joining":
        _advance_join(name, dep)
    elif dep["phase"] == "booting":
        ctl = controller_for(name)
        try:
            if ctl.reachable():
                ctl.login()
                key = state.get_secret(name, "sync_key") if bootstrap.made_by_wizard(dep) else None
                if key and cluster.check_sync_key(dep["hostname"], key) == "wrong":
                    # The wizard never shows the key it holds; its setup key let
                    # someone else change it after these tools sent theirs.
                    raise DeployError(
                        "The Controller does not hold the sync key these tools gave it, so its setup was changed by "
                        "something other than these tools. It is not reported ready. Remove this deployment."
                    )
                dep["bootstrap"] = bootstrap.run(ctl, dep)
                # The tunnel port opens last, after open access has been
                # confirmed off: until then no tunnel can carry anything.
                cloud, ctx = _connect(dep)
                cloud.open_tunnel(ctx, name, dep["firewall"], _ids(dep)["dep_id"])
                dep["phase"] = "ready"
                dep["ready_at"] = int(time.time())
                state.save(name, dep)
        finally:
            ctl.close()


def _answers(hostname: str, ip: str) -> bool:
    """Once approved, a joining Controller restarts as a member. It is ready
    when it answers on its own name, at its own address, with a certificate
    for that name."""
    mine = Controller(hostname, None, None, connect_to=ip)
    try:
        return mine.reachable()
    finally:
        mine.close()


def _identity(current: dict) -> dict:
    """Who the new Controller says it is: its own device id, controller id
    and tunnel key, read from its setup wizard before it has been given the
    sync key or spoken to the cluster."""
    device = current.get("device") or {}
    public_key = str(device.get("public_key") or "")
    try:
        usable = len(base64.b64decode(public_key, validate=True)) == 32
    except (binascii.Error, ValueError):
        usable = False
    if not usable:
        raise DeployError("The new Controller did not report a usable tunnel key, so nothing was sent to it.")
    return {
        "device_id": validate.object_id(device.get("id"), "device id"),
        "controller_id": validate.object_id(device.get("controller_id"), "controller id"),
        "public_key": public_key,
    }


def _join_entry(current: dict, peer: str) -> dict:
    """The wizard's record of its request to `peer`: {"type": "device", "value": ...} once answered."""
    for url, entry in (current.get("join") or {}).items():
        if url.rstrip("/") == peer.rstrip("/") and isinstance(entry, dict):
            return entry
    return {}


def _check_setup(current: dict, fqdn: str, owners: set, peers: set, pool: str | None = None, site: dict | None = None) -> None:
    """Before a Controller's setup is finished, check it holds only what
    these tools gave it. Its setup key is printed on its console, and anyone
    who can read that and reach the Controller can change its setup."""
    found = []
    if wizard.fqdn_of(current) != fqdn:
        found.append(f"its name is now {validate.display(wizard.fqdn_of(current), 80)}")
    if {str(e).lower() for e in (current.get("owners") or {})} != {e.lower() for e in owners}:
        found.append("its first admin accounts")
    if {str(u).rstrip("/") for u in (current.get("join") or {})} != {p.rstrip("/") for p in peers}:
        found.append("the Controllers it asked to join; the sync key may have been sent to one of them, so change it")
    if pool is not None and current.get("ipv4_pool") != pool:
        found.append("its device address range")
    if site is not None and current.get("site_configuration") != site:
        found.append("the site it is set up for")
    if str(current.get("tls") or "").lower() != "acme":
        found.append("how it gets its certificate")
    if any(current.get(key) for key in ("sso_files", "sso_cert_files", "scrape_config_files", "otel_config_present")):
        found.append("files uploaded to it (sign-in, monitoring or telemetry settings)")
    if found:
        raise DeployError(SETUP_TAMPERED.format(what="; ".join(found)))


def _still_as_planned(dep: dict) -> None:
    """Just before the sync key goes to the new Controller: the Controller it
    joins through is still a joined member that does not redirect, the site
    is still there, and the cluster still runs the planned release."""
    j = dep["joins"]
    ctl = _cluster_controller(j["cluster"])
    try:
        listed = cluster.controllers(ctl)
        cluster.entrypoint(listed, bootstrap._host_of(j["through"]))
        changed = []
        if cluster.version(listed) != j["version"]:
            changed.append("its release")
        if not any(str(s.get("id")) == j["site"]["id"] for s in cluster.sites(ctl)):
            changed.append(f"site '{j['site']['name']}' is gone")
    except ClusterError as exc:
        raise DeployError(f"{exc} The sync key was not sent.") from None
    finally:
        ctl.close()
    if changed:
        raise DeployError(
            f"The cluster changed since this plan was made ({', '.join(changed)}), so the sync key was not sent. "
            "Remove this deployment and plan the Controller again."
        )
    if cluster.redirects_join(j["through"]):
        raise DeployError(REDIRECTING_PEER.format(peer=j["through"]) + " The sync key was not sent.")


def _advance_join_setup(name: str, dep: dict) -> None:
    """The setup wizard of a Controller joining a cluster. Each step can be
    repeated safely. The order matters: the new Controller's identity is
    recorded before it is given anything, and the sync key goes only to its
    final name, at its reserved address, with a publicly trusted certificate."""
    phase, ip, j = dep["phase"], dep["address"]["ip"], dep["joins"]
    if phase == "join_key":
        cloud, ctx = _connect(dep)
        key, pins = wizard.read_console(cloud.console_output(ctx, name, dep["instance_id"], **_ids(dep)))
        if key and pins:
            state.set_secret(name, "setup_key", key)
            dep["wizard_pins"] = pins
            dep["phase"] = "join_name"
            state.save(name, dep)

    elif phase == "join_name":
        setup = _setup(name, dep)
        current = setup.state()
        seen = (current.get("hostname") or {}).get("public_ip")
        if not seen or not current.get("network_options"):
            return  # still finding its network
        if seen != ip:
            raise DeployError(
                f"The new Controller sees itself at {seen}, not the reserved address {ip}. Nothing was sent "
                "to it. Remove this deployment and add the Controller again."
            )
        mine = _identity(current)
        if dep.get("identity") and dep["identity"] != mine:
            raise DeployError(
                "The new Controller now reports different ids from the ones it reported before, so nothing "
                "more is sent to it. Remove this deployment and add the Controller again."
            )
        dep["identity"] = mine
        state.save(name, dep)
        _name_in_wizard(setup, current, dep["hostname"])
        dep["phase"] = "join_dns"
        state.save(name, dep)

    elif phase == "join_dns":
        setup = _setup(name, dep)
        current = setup.state()
        if current["hostname"].get("test_ok") and current.get("tls_ok") and setup.name_is_live(dep["hostname"]):
            dep["phase"] = "join_ask"
            state.save(name, dep)

    elif phase == "join_ask":
        fqdn = dep["hostname"]
        if not _resolves_to(fqdn, ip):
            raise DeployError(f"{fqdn} does not resolve to this deployment's address ({ip}), so the sync key was not sent.")
        key = state.get_secret(j["cluster"], "sync_key")
        if not key:
            raise DeployError(
                f"The sync key of '{j['cluster']}' is no longer stored here, so it was not sent. "
                + SYNC_KEY_HOWTO.format(cluster=j["cluster"])
            )
        redact.remember(key)
        _still_as_planned(dep)
        setup = _setup(name, dep)
        nic, address = wizard.first_interface(setup.state())
        answered = setup.exchange_on_name(
            fqdn,
            [
                {"type": "update-setup-configuration", "value": {
                    "nic": [nic, address],
                    "site_configuration": {"type": "existing", "value": j["site"]["id"]},
                    # Names the temporary site the cluster shows while it waits.
                    "first_site_name": cluster.setup_site_name(fqdn),
                    "psk": key,
                }},
                {"type": "checkin", "value": j["through"].rstrip("/") + "/"},
            ],
            lambda s: _join_entry(s, j["through"]).get("type") in ("device", "invalid-psk", "unknown-error"),
            seconds=40,
        )
        kind = _join_entry(answered, j["through"]).get("type")
        if kind == "invalid-psk":
            raise DeployError(
                f"{j['through']} refused the sync key stored for '{j['cluster']}'. "
                + SYNC_KEY_HOWTO.format(cluster=j["cluster"])
            )
        if kind == "unknown-error":
            raise DeployError(
                f"The new Controller could not reach {j['through']} to ask to join. It must reach it over "
                "HTTPS with a certificate it trusts. deployment_status asks again."
            )
        if kind != "device":
            return  # no answer yet; asked again next time
        dep["phase"] = "joining"
        state.save(name, dep)


def _advance_join(name: str, dep: dict) -> None:
    """One step of joining a cluster. Each step can be repeated safely."""
    j, ip = dep["joins"], dep["address"]["ip"]
    identity = dep["identity"]
    ctl = _cluster_controller(j["cluster"])
    try:
        if not dep.get("member"):
            found = cluster.candidate(ctl, identity, dep["hostname"])
            if not found:
                return  # its request has not reached the cluster yet
            dep["member"] = {"controller_id": identity["controller_id"], "device_id": identity["device_id"]}
            state.save(name, dep)
        member = dep["member"]
        if not dep.get("approved"):
            try:
                _check_setup(_setup(name, dep).state(), dep["hostname"], owners=set(), peers={j["through"]},
                             site={"type": "existing", "value": j["site"]["id"]})
            except DeployError:
                cluster.refuse(ctl, identity)  # a cluster that lets Controllers in on the key alone took it already
                raise
            dep["approved"] = cluster.approve(ctl, identity)
            dep["approved_at"] = int(time.time())
            state.save(name, dep)
        in_place = cluster.joined(ctl, member["controller_id"], j["site"]["id"])
        if not in_place and not dep.get("committed"):
            # Approved. The wizard can finish the join once it has the organization from the cluster.
            setup = _setup(name, dep)
            current = setup.state()
            if not current.get("ready_to_join"):
                return
            try:
                _check_setup(current, dep["hostname"], owners=set(), peers={j["through"]},
                             site={"type": "existing", "value": j["site"]["id"]})
            except DeployError:
                cluster.refuse(ctl, identity)  # not let in after all: its setup may have sent the key elsewhere
                raise
            setup.commit(dep["hostname"], "join")
            state.set_secret(name, "setup_key", "")
            dep["committed"] = True
            state.save(name, dep)
            return
        if not in_place or not _answers(dep["hostname"], ip):
            return
        done = {"cluster": f"joined {j['cluster']}, site '{j['site']['name']}'", "approval": dep["approved"]}
        if j["site"]["new"]:
            cluster.make_site(ctl, j["site"]["id"], j["site"]["name"])  # in case the cluster named it first
            dep["site_made"] = True
        if j.get("route_network"):
            # Recorded before it is made, so that removal can find it whatever happens next.
            dep["site_range"] = bootstrap._stable_id(name, f"range:{ipaddress.ip_network(dep['network']['cidr'], strict=False)}")
            state.save(name, dep)
            done["routing"] = bootstrap.add_site_range(ctl, name, dep["hostname"], dep["network"]["cidr"], j["site"]["id"])
        cloud, ctx = _connect(dep)
        cloud.open_tunnel(ctx, name, dep["firewall"], _ids(dep)["dep_id"])
        dep["bootstrap"] = done
        dep["phase"] = "ready"
        dep["ready_at"] = int(time.time())
        state.save(name, dep)
    except ClusterError as exc:
        raise DeployError(str(exc)) from None
    finally:
        ctl.close()


def status(name: str, wait_seconds: int = 0) -> dict:
    """Report where a deployment stands, moving it forward when possible.
    Waits up to `wait_seconds` for the phase to change."""
    with state.deployment_lock(name):
        return _status(name, wait_seconds)


def _status(name: str, wait_seconds: int = 0) -> dict:
    dep = state.load(name)
    deadline = time.monotonic() + max(0, min(wait_seconds, 50))
    while True:
        before = dep["phase"]
        problem = None
        try:
            _advance(name, dep)
        except (ControllerError, WizardError, DeployError, validate.Invalid, *CLOUD_ERRORS) as exc:
            problem = redact.text(display(exc, 400))
        except (OSError, httpx.HTTPError) as exc:
            problem = f"Could not reach the controller yet ({type(exc).__name__}); it may still be starting."
        dep = state.load(name)
        if dep["phase"] == "ready" or problem or time.monotonic() >= deadline:
            break
        if dep["phase"] == before:
            time.sleep(5)
    return _describe_status(dep, problem)


def _describe_status(dep: dict, problem: str | None = None) -> dict:
    out: dict = {"deployment": dep["name"], "phase": dep["phase"], "hostname": dep.get("hostname")}
    if problem:
        out["problem"] = problem
    phase = dep["phase"]
    if phase == "planned":
        out["next"] = "Nothing exists yet. Show the user the plan (plan_deployment), then apply it with its plan_id."
    elif phase == "applying":
        out["next"] = (
            "Creating the cloud resources did not finish. Call apply_deployment again with the same "
            "plan_id to finish it, or destroy_deployment to remove what was created."
        )
    elif phase == "address_held":
        out["address"] = dep["address"]["ip"]
        out["next"] = (
            "This deployment has been removed except for its address, which is kept reserved until "
            "its name can no longer lead anyone to it. Call destroy_deployment to see what that is "
            "waiting for."
        )
    elif phase == "awaiting_dns":
        out["address"] = dep["address"]["ip"]
        out["next"] = (
            f"Ask the user to add this DNS record where {dep['hostname']} is hosted, then call "
            f"deployment_status again:  {dep['hostname']}  A  {dep['address']['ip']}"
        )
    elif phase.startswith("wizard_"):
        waited = int(time.time()) - dep.get("launched_at", int(time.time()))
        out["address"] = dep["address"]["ip"]
        out["minutes_since_launch"] = round(waited / 60, 1)
        out["doing"] = {
            "wizard_key": "Waiting for the new controller to print its one-time setup key on its console.",
            "wizard_name": (
                "Reserving the bowtie.direct name." if dep["naming"] == "bowtie_direct"
                else "Giving the controller its name."
            ),
            "wizard_dns": (
                "Waiting for Bowtie's service to create the name, then for its certificate. "
                "Usually under a minute; it can take about 20 minutes."
                if dep["naming"] == "bowtie_direct"
                else "Waiting for the controller's name to be confirmed and its certificate issued."
            ),
            "wizard_admin": "Creating the admin account and finishing setup.",
        }[phase]
        out["next"] = "This takes several minutes in all. Call deployment_status again with wait_seconds=45."
        if waited > 45 * 60:
            out["hint"] = (
                "This is taking much longer than normal, and this step reports no errors of its own. "
                f"The user can read the instance's console with `bowtie-mcp console {dep['name']}` in "
                "their own terminal. A failed attempt cannot be retried on the same instance: remove "
                "the deployment and deploy again."
            )
    elif phase.startswith("join_") or phase == "joining":
        waited = int(time.time()) - dep.get("launched_at", int(time.time()))
        out["address"] = dep["address"]["ip"]
        out["minutes_since_launch"] = round(waited / 60, 1)
        if dep.get("committed"):
            doing = "Joining: copying the organization's data, then restarting as a member of the cluster."
        elif dep.get("approved"):
            doing = "Approved; the new Controller is fetching the organization before it joins."
        else:
            doing = {
                "join_key": "Waiting for the new Controller to print its one-time setup key on its console.",
                "join_name": "Recording who the new Controller says it is, and giving it its name.",
                "join_dns": "Waiting for the new Controller's name to be confirmed and its certificate issued.",
                "join_ask": "Giving the new Controller the cluster's sync key and asking the cluster to let it join.",
                "joining": "Waiting for the new Controller's request to reach the cluster.",
            }[phase]
        out["doing"] = doing
        out["next"] = "This usually takes a few minutes. Call deployment_status again with wait_seconds=45."
        if waited > 20 * 60:
            out["hint"] = (
                f"This is taking longer than normal. The new Controller joins through {dep['joins']['through']}, "
                "which it must reach over HTTPS with a certificate it trusts. The user can read its console "
                f"with `bowtie-mcp console {dep['name']}` in their own terminal."
            )
    elif phase == "booting":
        waited = int(time.time()) - dep.get("launched_at", int(time.time()))
        out["address"] = dep["address"]["ip"]
        out["minutes_since_launch"] = round(waited / 60, 1)
        out["next"] = (
            "The controller is starting and getting its certificate; this usually takes a few "
            "minutes. Call deployment_status again with wait_seconds=45."
        )
        if waited > 15 * 60:
            out["hint"] = (
                "This is taking longer than normal. Check that the hostname resolves to the "
                "address above from the public internet; the certificate cannot be issued otherwise."
            )
    elif phase == "ready" and dep.get("joins"):
        out["url"] = f"https://{dep['hostname']}"
        out["cluster"] = dep["joins"]["cluster"]
        out["site"] = dep["joins"]["site"]["name"]
        out["configured"] = dep.get("bootstrap", {})
        out["next"] = (
            "The new Controller is part of the cluster and signs in with the cluster's own admin sign-in. "
            "Clients learn of it at their next check-in."
        )
    elif phase == "ready":
        out["url"] = f"https://{dep['hostname']}"
        out["admin_email"] = dep["admin_email"]
        out["admin_login"] = (
            f"kept in {state.secret_store()}; the user can print it by running "
            f"`bowtie-mcp show-login {dep['name']}` in their own terminal"
        )
        out["configured"] = dep.get("bootstrap", {})
        out["next"] = "The controller is live. install_client connects this computer to it."
    return out


def console_tail(name: str, lines: int = 40) -> dict:
    """The end of the instance's serial console, for working out a stuck boot.
    Only the command line shows this: console text can hold credentials and
    is written by the machine, so it is never returned by a tool."""
    dep = state.load(name)
    if not dep.get("instance_id"):
        raise DeployError(f"Deployment '{name}' has not launched an instance yet.")
    cloud, ctx = _connect(dep)
    text = cloud.console_output(ctx, name, dep["instance_id"], **_ids(dep))
    return {"deployment": name, "console": text.splitlines()[-max(1, min(lines, 200)):]}


# -- remove ----------------------------------------------------------------------


def destroy(name: str, confirm_name: str, accept_dangling_dns: bool = False) -> dict:
    if confirm_name != name:
        raise DeployError("confirm_name must repeat the deployment name exactly.")
    with state.deployment_lock(name):
        return _destroy(name, accept_dangling_dns)


# The longest one call will wait, holding the address, for resolvers to forget
# a removed record. Longer than this, everything else is removed and the
# address is released by a later call.
MAX_ADDRESS_HOLD = 150

RELEASE_YOURSELF = (
    "When the user is satisfied that no resolver can still be answering with it, call "
    "destroy_deployment again with accept_dangling_dns=true to release the address."
)


def _clock(when: float) -> str:
    return time.strftime("%H:%M UTC", time.gmtime(when))


def _release_dns(cloud, ctx, name: str, dep: dict, removed: list[str]) -> tuple[str, float | None, str]:
    """Take away the DNS record these tools made, and establish when the last
    resolver can have forgotten it.

    An address is given up only when two things are established: the
    provider has said the record is gone from every one of its name servers,
    and the lifetime the record had has passed since. Returns whether the zone still
    leads the name to this deployment's address ("yes", "no", or "unknown"
    for a record these tools do not interpret); the time from which the
    address may be given up, or None when that cannot be established; and,
    for None, what to tell the person. Each step is saved as it is taken, so
    a later call carries on from it."""
    dns, hostname, address = dep["dns"], dep["hostname"], dep["address"]["ip"]
    zone = dns["zone_id"]
    if dns.get("created"):
        gone = cloud.delete_record(ctx, zone, hostname, address)
        if gone:
            removed.append(f"DNS record {hostname}")
            dns.update(created=False, change_id=gone["change_id"], ttl=int(gone["ttl"]), removed_at=None,
                       asked_at=int(time.time()))
            state.save(name, dep)
    pending = False
    if dns.get("change_id"):
        # The zone lists the record as gone at once. Its name servers stop
        # answering with it only when the provider says the change is done.
        if cloud.change_done(ctx, zone, dns["change_id"]):
            dns.update(change_id=None, removed_at=int(time.time()) if cloud.CONFIRMS_REMOVAL else None)
            state.save(name, dep)
        else:
            pending = True
    found = cloud.record_state(ctx, zone, hostname)
    if found["layout"] == "plain":
        pointing = "yes" if address in found["values"] else "no"
    else:
        pointing = "no" if found["layout"] == "none" else "unknown"
    if pointing == "no" and dns.get("created"):
        # The record these tools made is gone, or points elsewhere, and they
        # did not remove it. When that happened, and with what lifetime, is
        # not known, and is not guessed.
        dns.update(created=False, ttl=None, removed_at=None, lost=True)
        state.save(name, dep)
    if dns.get("removed_at") and dns.get("ttl") is not None:
        return pointing, dns["removed_at"] + dns["ttl"], ""
    if pending:
        why = (
            f"The DNS provider has not yet confirmed that the record for {hostname} is gone from all of "
            "its name servers. Call destroy_deployment again in a minute; the address is released once "
            "it has."
        )
    elif dns.get("lost"):
        why = (
            f"The DNS record these tools made for {hostname} is gone or was changed, and they did not "
            "remove it themselves, so when that happened and how long resolvers may keep the old answer "
            f"are not known. {RELEASE_YOURSELF}"
        )
    else:
        why = (
            f"The DNS record for {hostname} was removed at {_clock(dns.get('asked_at') or time.time())} "
            f"(it had a lifetime of {dns.get('ttl')} seconds), but {cloud.DNS_SERVICE} does not say when "
            f"all of its name servers have stopped answering with a removed record. {RELEASE_YOURSELF}"
        )
    return pointing, None, why


def _whose_dns(dep: dict) -> str:
    if dep.get("naming") == "bowtie_direct":
        return "Only Bowtie can remove a bowtie.direct name; ask Bowtie support."
    return "Delete that record where the domain is hosted first."


def _members(name: str) -> list[str]:
    """The Controllers these tools added to this deployment's cluster."""
    return [
        other for other in state.list_names()
        if other != name and (state.load(other).get("joins") or {}).get("cluster") == name
    ]


def _leave_cluster(name: str, dep: dict, removed: list[str]) -> str | None:
    """Take the Controller these tools added out of the cluster's records,
    once its machine is gone. Returns what is left to do by hand, if anything."""
    j = dep.get("joins")
    if not j or dep.get("left_cluster"):
        return None
    try:
        ctl = _cluster_controller(j["cluster"])
    except DeployError:
        ctl = None
    if ctl is None:
        return (
            f"its records in cluster '{j['cluster']}': these tools can no longer sign in to it. Remove the "
            f"Controller at {dep['hostname']} on the Controllers page of the web console."
        )
    try:
        member = dep.get("member")
        if not member and dep.get("identity"):
            # It may have asked to join after these tools last looked. Only
            # a record carrying the ids it reported about itself is touched.
            found = cluster.candidate(ctl, dep["identity"], dep["hostname"])
            if found:
                member = {"controller_id": dep["identity"]["controller_id"], "device_id": dep["identity"]["device_id"]}
        if member:
            removed += cluster.remove(ctl, member["controller_id"], member["device_id"],
                                      (dep.get("identity") or {}).get("public_key"))

        def in_use(site_id: str) -> bool:
            return any(str(c.get("site_id")) == str(site_id) for c in cluster.controllers(ctl))

        # A site's route and the site itself stay while any other Controller is in it.
        if j["site"].get("new") and not in_use(j["site"]["id"]):
            if dep.get("site_range"):
                site_id = validate.object_id(j["site"]["id"], "site id")
                range_id = validate.object_id(dep["site_range"], "range id")
                try:
                    ctl.delete(f"/site/{site_id}/range/{range_id}")
                    removed.append(f"the route to {dep['network']['cidr']} through site '{j['site']['name']}'")
                except ControllerError as exc:
                    if exc.status != 404:
                        raise
            if dep.get("site_made"):
                try:
                    ctl.delete(f"/site/{validate.object_id(j['site']['id'], 'site id')}")
                    removed.append(f"site '{j['site']['name']}', which no longer has a Controller")
                except ControllerError as exc:
                    if exc.status != 404:
                        raise
        # A new Controller that never finished joining leaves the temporary
        # site its setup made. Nothing ties that site to it but its name, so
        # it is pointed out, not removed.
        temporary = cluster.setup_site_name(dep["hostname"])
        left = [s for s in cluster.sites(ctl) if s.get("name") == temporary and not in_use(s.get("id"))]
        if left:
            dep["left_cluster"] = True
            state.save(name, dep)
            return (
                f"an empty site named '{temporary}' in cluster '{j['cluster']}', which the new Controller's "
                "setup made while it waited to join. Remove it on the Sites page of the web console."
            )
    except (ControllerError, ClusterError, validate.Invalid) as exc:
        return (
            f"its records in cluster '{j['cluster']}' ({redact.text(display(exc, 200))}). Remove the Controller "
            f"at {dep['hostname']} on the Controllers page of the web console."
        )
    finally:
        ctl.close()
    dep["left_cluster"] = True
    state.save(name, dep)
    return None


def _destroy(name: str, accept_dangling_dns: bool) -> dict:
    dep = state.load(name)
    members = _members(name)
    if members:
        return {
            "deployment": name,
            "removed": [],
            "blocked": (
                f"Nothing was removed: these tools added {', '.join(members)} to this deployment's cluster, "
                "and they reach the cluster through it. Remove those first with destroy_deployment."
            ),
        }
    if dep.get("cloud") == "existing":
        state.delete(name)
        return {"deployment": name, "removed": ["the stored sign-in; the controller itself was not touched"]}
    if dep.get("phase") == "planned":
        # Applying a plan moves it out of this phase before anything is
        # created, so a plan still here made nothing and nothing is looked for.
        state.delete(name)
        return {"deployment": name, "removed": ["the plan; nothing had been created in the cloud"]}
    cloud, ctx = _connect(dep)
    if not dep.get("deployment_id"):
        left = cloud.leftovers(ctx, dep)
        if left:
            return {
                "deployment": name,
                "removed": [],
                "still_there": left,
                "blocked": (
                    OLD_RECORD + " Remove what is listed under still_there in the cloud console, "
                    "after checking it is this deployment's, then call destroy_deployment again."
                ),
            }
        state.delete(name)
        return {"deployment": name, "removed": ["this computer's record of it; its cloud resources were already gone"]}

    hostname = dep.get("hostname")
    address = (dep.get("address") or {}).get("ip")
    dns = dep.get("dns") or {}
    removed: list[str] = []
    # `safe_at` is the time from which no resolver can still be sending
    # anyone to the address, or None when that cannot be established.
    pointing, safe_at, why = "no", 0.0, ""
    if hostname and address:
        if dns.get("zone_id") and any(dns.get(key) for key in ("created", "change_id", "removed_at", "asked_at", "lost")):
            pointing, safe_at, why = _release_dns(cloud, ctx, name, dep, removed)
        else:
            pointing = _points_at(hostname, address)
            if pointing == "no" and dep.get("instance_id"):
                # The name led here once, or the Controller could not have
                # started. The record is not one these tools manage, so when
                # it stopped, and with what lifetime, only its owner knows.
                safe_at, why = None, (
                    f"{hostname} no longer points at this deployment's address, but these tools do not "
                    "manage that DNS record, so when it stopped and how long resolvers may keep the old "
                    f"answer are not known to them. {RELEASE_YOURSELF}"
                )
    if pointing != "no" and not accept_dangling_dns:
        seen = (
            f"{hostname} still points at this deployment's address ({address})"
            if pointing == "yes"
            else f"whether {hostname} still points at this deployment's address ({address}) could not be checked"
        )
        return {
            "deployment": name,
            "removed": removed,
            "blocked": (
                f"Nothing in the cloud was removed: {seen}, and these tools cannot remove that DNS "
                "record. Giving the address up now could leave the name pointing at an address "
                f"someone else is given. {_whose_dns(dep)} To remove the deployment anyway, call "
                "destroy_deployment again with accept_dangling_dns=true after the user agrees to that."
            ),
        }

    wait = None if safe_at is None else safe_at - time.time()
    if not accept_dangling_dns and (wait is None or wait > MAX_ADDRESS_HOLD):
        # Everything goes but the address. While it stays reserved nobody
        # else can be given it, whatever a resolver still answers.
        removed += cloud.destroy(ctx, name, keep_address=True, **_ids(dep))
        dep["phase"] = "address_held"
        state.save(name, dep)
        by_hand = _leave_cluster(name, dep, removed)
        if wait is not None:
            minutes = max(1, int(-(-wait // 60)))  # rounded up
            why = (
                f"The DNS record for {hostname} is gone, but resolvers may answer with it for about "
                f"{minutes} more minutes: the lifetime it was published with ({dns.get('ttl')} seconds), "
                "counted from when its removal reached every name server. Call destroy_deployment again "
                "after that; the address is released then."
            )
        held = {
            "deployment": name,
            "removed": removed,
            "still_there": (
                f"the address {address}, kept reserved so that nobody else can be given it while the "
                "name might still lead there. A reserved address has a small charge while it is kept."
            ),
            "blocked": why,
        }
        if by_hand:
            held["still_there"] = [held["still_there"], by_hand]
        return held

    def before_release() -> None:
        if not accept_dangling_dns:
            time.sleep(max(0.0, safe_at - time.time()))

    removed += cloud.destroy(ctx, name, before_release=before_release, **_ids(dep))
    by_hand = _leave_cluster(name, dep, removed)
    state.delete(name)
    out = {
        "deployment": name,
        "removed": (removed or ["nothing was running"]) + [
            "this computer's record of it" if dep.get("joins") else "this computer's record of it and the stored admin sign-in"
        ],
    }
    left = [by_hand] if by_hand else []
    if pointing != "no":
        left.append(
            f"{hostname} may still point at {address}, an address you no longer hold. "
            + (
                "Only Bowtie can remove it; ask Bowtie support."
                if dep.get("naming") == "bowtie_direct"
                else "Delete that DNS record, and stop using the name."
            )
        )
    if left:
        out["still_there"] = left[0] if len(left) == 1 else left
    return out


def list_all() -> list[dict]:
    out = []
    for name in state.list_names():
        dep = state.load(name)
        out.append(
            {
                "deployment": name,
                "cloud": dep.get("cloud"),
                "region": dep.get("region"),
                "phase": dep.get("phase"),
                "hostname": dep.get("hostname"),
                **({"joins": dep["joins"]["cluster"]} if dep.get("joins") else {}),
            }
        )
    return out
