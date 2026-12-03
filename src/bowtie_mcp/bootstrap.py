"""First configuration of a freshly booted controller.

Every step can be run again without doing harm: ids are derived from the
deployment name, so a second run updates the same objects.
"""

from __future__ import annotations

import ipaddress
import uuid

from urllib.parse import urlsplit

from . import validate
from .controller import Controller, ControllerError

_NAMESPACE = uuid.UUID("6f0e1c1e-6a8c-4f52-9d35-0b7f1f8a2c11")


def _stable_id(deployment: str, what: str) -> str:
    return str(uuid.uuid5(_NAMESPACE, f"{deployment}:{what}"))


def turn_off_telemetry(ctl: Controller) -> bool:
    """Switch off every usage report to Bowtie. Returns True if anything changed."""
    current = ctl.get("/organization/config/telemetry") or {}
    wanted = {key: False for key in current}
    wanted["enabled"] = False
    if current == wanted:
        return False
    ctl.post("/organization/config/telemetry", wanted)
    return True


def _host_of(value: object) -> str:
    """The host part of an address the Controller reports, with or without a scheme or port."""
    text = str(value or "").strip().lower()
    if not text:
        return ""
    try:
        return urlsplit(text if "://" in text else f"//{text}").hostname or ""
    except ValueError:
        return ""


def _site_of_controller(org: dict, hostname: str) -> dict | None:
    """The site whose controller answers on exactly this name. A name that
    merely contains ours is someone else's."""
    wanted = hostname.lower()
    for site in org.get("sites") or []:
        for ctrl in site.get("controllers") or []:
            if wanted in (_host_of(ctrl.get("public_address")), _host_of(ctrl.get("https_endpoint"))):
                return site
    return None


def add_site_range(ctl: Controller, deployment: str, hostname: str, cidr: str, site_id: str | None = None) -> str:
    """Tell the controller it can route to `cidr` (the network it sits in).
    The site is the one given, or the one whose controller answers on `hostname`."""
    network = ipaddress.ip_network(cidr, strict=False)
    org = ctl.get("/organization") or {}
    if site_id:
        site = next((s for s in org.get("sites") or [] if str(s.get("id")) == str(site_id)), None)
    else:
        site = _site_of_controller(org, hostname)
    if not site:
        return "skipped: could not tell which site this controller belongs to"
    # The id goes into a request path, so it must be an id and nothing else.
    site_id = validate.object_id(site.get("id"), "site id")
    known = (site.get("routeable_ranges_v4") or []) + (site.get("routeable_ranges_v6") or [])
    if any(str(r.get("range")) == str(network) for r in known):
        return f"{network} was already routable"
    ctl.post(
        f"/site/{site_id}/range",
        {
            "id": _stable_id(deployment, f"range:{network}"),
            "site_id": site_id,
            "name": f"{deployment} network",
            "description": "Added by bowtie-mcp at first setup",
            "range": str(network),
            "is_v4": network.version == 4,
            "is_v6": network.version == 6,
            "weight": 1,
            "metric": 255,
        },
    )
    return f"{network} is routable through this controller"


def add_starter_access(ctl: Controller, deployment: str, cidr: str) -> str:
    """One rule: the first admin may reach the controller's own network."""
    me = ctl.me()
    if not me.get("id"):
        raise ControllerError("Could not read the signed-in user, so no starter rule was added.")
    resource_id = _stable_id(deployment, "starter-resource")
    group_id = _stable_id(deployment, "starter-group")
    ctl.post(
        "/policy/upsert_resource",
        {
            "id": resource_id,
            "name": f"{deployment} network",
            "protocol": "all",
            "location": {"type": "cidr", "value": cidr},
            "ports": {"range": [1, 65535]},
        },
    )
    ctl.post(
        "/policy/upsert_resource_group",
        {
            "id": group_id,
            "name": f"{deployment} network (starter)",
            "resources": [resource_id],
            "inherited": [],
        },
    )
    existing = (ctl.get("/policy") or {}).get("policies") or {}
    policy_id = _stable_id(deployment, "starter-policy")
    order = existing.get(policy_id, {}).get(
        "order", max([p.get("order", 0) for p in existing.values()], default=-1) + 1
    )
    ctl.post(
        "/policy/upsert_policy",
        {
            "id": policy_id,
            "source": {"id": _stable_id(deployment, "starter-source"), "predicate": {"User": me["id"]}},
            "dest": group_id,
            "action": "Accept",
            "order": order,
            "status": "Enabled",
        },
    )
    try:
        ctl.post("/policy/force_refresh")
    except Exception:
        pass
    return f"{me.get('email') or 'the first admin'} may reach {cidr}"


# Tried in order for the private addresses handed to devices; the first that
# does not overlap the controller's own network is used. The first entry is
# the setup wizard's default.
DEVICE_POOLS = ("10.128.0.0/16", "10.129.0.0/16", "172.20.0.0/16", "192.168.128.0/17")
PUBLIC_RESOLVERS = ("1.1.1.1", "8.8.8.8")


def name_organization(ctl: Controller, org_name: str | None, domain: str) -> str:
    """A controller set up without the wizard is called "Demonstration" and has
    no domain. Give it the domain its hostname sits in, and a name if one was given."""
    org = ctl.get("/organization") or {}
    change = {}
    if not org.get("domain"):
        change["domain"] = domain
    if org_name and org.get("name") in ("", "Demonstration", None):
        change["name"] = org_name
    if not change:
        return "left as it was"
    ctl.post("/organization", change)
    return "set " + " and ".join(f"{key} to {value}" for key, value in sorted(change.items()))


def device_pool(cidr: str) -> str | None:
    """A private range for device addresses that does not overlap the Controller's network."""
    network = ipaddress.ip_network(cidr, strict=False)
    return next((p for p in DEVICE_POOLS if not ipaddress.ip_network(p).overlaps(network)), None)


def add_device_addresses(ctl: Controller, deployment: str, hostname: str, cidr: str) -> str:
    """Give devices private IPv4 addresses, as the setup wizard does. Without
    this a device has only an IPv6 address inside Bowtie and cannot reach
    IPv4 addresses on the controller's network."""
    if ctl.get("/organization/ipv4"):
        return "devices already get private IPv4 addresses"
    site = _site_of_controller(ctl.get("/organization") or {}, hostname)
    if not site:
        return "skipped: could not tell which site this controller belongs to"
    pool = device_pool(cidr)
    if not pool:
        return "skipped: no free private range found for device addresses"
    ctl.post(
        "/organization/ipv4",
        {
            "id": _stable_id(deployment, "device-pool"),
            "range": pool,
            "assign-addresses-from-here": "always-assign-random",
            "skip-first-n-addresses": 1,
            "site-strategies": {validate.object_id(site.get("id"), "site id"): {"type": "nat"}},
        },
    )
    return f"devices get private addresses from {pool}"


def add_default_dns(ctl: Controller, deployment: str, hostname: str, domain: str) -> str:
    """The wizard's default DNS entry: the organization's own domain, answered
    by public resolvers, with the controller's own name left untranslated."""
    if (ctl.get("/organization") or {}).get("dns"):
        return "DNS was already configured"
    servers = {}
    for address in PUBLIC_RESOLVERS:
        server_id = _stable_id(deployment, f"dns-server:{address}")
        servers[server_id] = {"id": server_id, "addr": address, "order": 0}
    exclude_id = _stable_id(deployment, "dns-exclude")
    ctl.post(
        "/organization/dns/upsert",
        {
            "id": _stable_id(deployment, "dns"),
            "name": domain,
            "servers": servers,
            "is_counted": True,
            "is_log": True,
            "strategy_dns64": "fallback",
            "strategy_resolver": "overlay",
            "is_search_domain": False,
            "dns64_exclude": {exclude_id: {"id": exclude_id, "name": hostname, "order": 0}},
        },
    )
    return f"default DNS entry added for {domain}"


def _everywhere(resource: dict) -> bool:
    """True for a destination that is every address there is."""
    location = resource.get("location") or {}
    if str(location.get("type", "")).lower() != "cidr":
        return False
    try:
        return ipaddress.ip_network(str(location.get("value")), strict=False).prefixlen == 0
    except ValueError:
        return False


def _members(groups: dict, group_id: object, seen: set | None = None) -> set:
    """The resources in a group, through the groups it inherits from."""
    seen = set() if seen is None else seen
    if group_id in seen or not isinstance(groups.get(group_id), dict):
        return set()
    seen.add(group_id)
    group = groups[group_id]
    found = set(group.get("resources") or [])
    for parent in group.get("inherited") or []:
        found |= _members(groups, parent, seen)
    return found


def _open_rules(rules: dict) -> list[dict]:
    """Enabled rules that let every approved device reach everything, as the
    setup wizard's own rule does. Found by what a rule allows as well as by
    the wizard's name for it, so a renamed copy still counts."""
    groups = rules.get("resource_groups") or {}
    resources = rules.get("resources") or {}
    found = []
    for policy in (rules.get("policies") or {}).values():
        if (
            policy.get("source", {}).get("predicate") != "Always"
            or policy.get("action") != "Accept"
            or policy.get("status") == "Disabled"
        ):
            continue
        named = (groups.get(policy.get("dest")) or {}).get("name") == "Allow All"
        wide = any(_everywhere(resources.get(member) or {}) for member in _members(groups, policy.get("dest")))
        if named or wide:
            found.append(policy)
    return found


def close_open_rules(ctl: Controller) -> str:
    """Switch off the wizard's allow-everything rule, have the Controller put
    its rules into force, then read the rules back. If the Controller does
    not confirm, or a rule is still on, this fails: the controller is not
    reported ready and its tunnel port stays shut."""
    found = _open_rules(ctl.get("/policy") or {})
    for policy in found:
        ctl.post("/policy/upsert_policy", {**policy, "status": "Disabled"})
    # The Controller rebuilds what it enforces from its rules and answers
    # only once that is done. Asked every time, not only after a change here,
    # so what is in force is known to match what is read back below.
    try:
        ctl.post("/policy/force_refresh")
    except ControllerError as exc:
        raise ControllerError(
            "The controller did not confirm that its access rules are in force, so it was not "
            f"marked ready and its tunnel port stays shut. {exc}",
            exc.status,
        ) from None
    if _open_rules(ctl.get("/policy") or {}):
        raise ControllerError(
            "The setup wizard's allow-everything rule could not be switched off, so the "
            "controller was not marked ready."
        )
    if found:
        return "the wizard's allow-everything rule is switched off (still there to re-enable)"
    return "no allow-everything rule is in force"


APPROVAL_FIELD = "allow_controller_approval_with_psk_only"


def require_controller_approval(ctl: Controller) -> str:
    """Make a Controller that asks to join wait for an admin's approval.

    The image lets in any Controller that presents the cluster's sync key.
    Holding the key must not be enough on its own. A configuration that
    cannot be read is an error, so the deployment is not reported ready
    without this setting."""
    config = ctl.get("/organization/config")
    if not isinstance(config, dict) or not config:
        raise ControllerError("The controller did not return its configuration, so the approval setting was not checked.")
    if config.get(APPROVAL_FIELD) is False:
        return "already required"
    # The endpoint replaces the whole configuration, so all of it goes back.
    ctl.post("/organization/config", {**config, APPROVAL_FIELD: False})
    if (ctl.get("/organization/config") or {}).get(APPROVAL_FIELD) is not False:
        raise ControllerError("The controller did not keep the setting that new Controllers need approval.")
    return "required"


def made_by_wizard(dep: dict) -> bool:
    """Whether the Controller was set up through its setup wizard, which makes
    the organization's defaults itself, rather than started unattended."""
    default = "wizard" if dep.get("naming") == "bowtie_direct" else "unattended"
    return dep.get("first_boot", default) == "wizard"


def run(ctl: Controller, dep: dict) -> dict:
    """Run after the controller first answers. Closing open access goes first."""
    done: dict = {"default_rule": close_open_rules(ctl)}
    if not dep.get("telemetry"):
        changed = turn_off_telemetry(ctl)
        done["telemetry"] = "switched off" if changed else "already off"
    else:
        done["telemetry"] = "left on"
    done["controller_approval"] = require_controller_approval(ctl)
    cidr = (dep.get("network") or {}).get("cidr")
    if cidr:
        # The setup wizard makes a device range itself, unless the one it was
        # given was refused; an unattended boot makes none.
        done["device_addresses"] = add_device_addresses(ctl, dep["name"], dep["hostname"], cidr)
    if not made_by_wizard(dep) and cidr:
        # The setup wizard creates these itself; an unattended boot does not.
        domain = dep["hostname"].split(".", 1)[1]
        done["organization"] = name_organization(ctl, dep.get("org_name"), domain)
        done["dns"] = add_default_dns(ctl, dep["name"], dep["hostname"], domain)
    if dep.get("starter_access") and cidr:
        done["routing"] = add_site_range(ctl, dep["name"], dep["hostname"], cidr)
        done["starter_rule"] = add_starter_access(ctl, dep["name"], cidr)
    return done
