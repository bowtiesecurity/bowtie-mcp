"""Plan, launch, follow and remove a controller deployment.

A deployment moves through phases, and every call picks up where the last one
stopped, so a failed or interrupted step can simply be run again:

    own domain:     planned -> awaiting_dns -> booting -> ready
    bowtie.direct:  planned -> wizard_key -> wizard_name -> wizard_dns
                            -> wizard_admin -> booting -> ready
"""

from __future__ import annotations

import re
import secrets
import socket
import time
import uuid

import httpx

from . import aws, bootstrap, cloudinit, gcp, redact, state, validate, wizard
from .controller import Controller, ControllerError
from .validate import HOSTNAME_RE, display
from .wizard import WizardError

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
CLOUDS = {"aws": "AWS", "gcp": "Google Cloud"}
CLOUD_ERRORS = (aws.AwsError, gcp.GcpError)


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


def controller_for(name: str) -> Controller:
    dep = state.load(name)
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
        "created_at": int(time.time()),
        # A new plan gets new ids. Applying needs the id of the plan the user
        # was shown, so a plan made afterwards cannot be applied in its place.
        "plan_id": secrets.token_hex(6),
        "deployment_id": uuid.uuid4().hex,
    }
    state.save(name, dep)
    return _describe_plan(dep)


def _describe_plan(dep: dict) -> dict:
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
    if dep["naming"] != "bowtie_direct":
        steps.append(
            "The defaults the setup wizard would have created are added: private addresses for "
            "devices and a DNS entry for the controller's domain."
        )
    if dep["naming"] == "bowtie_direct":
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
            "third-party service (api.ipify.org) for its own public address. Using your own domain "
            "avoids both."
        )
        lines.append(
            "With this option the first setup steps go to the controller's bare address, over a "
            "connection pinned to the certificate the controller prints on its own console. If "
            "the controller does not offer that certificate, setup stops and nothing is sent. "
            "The admin password is only sent once the controller has a trusted certificate."
        )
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
    if not state.get_secret(name, "admin_password"):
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
            ready = setup.exchange_on_name(
                fqdn,
                [{
                    "type": "update-setup-configuration",
                    "value": {
                        "owners": {dep["admin_email"]: {"password": state.get_secret(name, "admin_password")}},
                        "nic": [nic, address],
                        "site_range": dep["network"]["cidr"],
                    },
                }],
                lambda s: s.get("ready_to_initialize"),
                want_reply="user-saved",
            )
            if not ready.get("ready_to_initialize"):
                return
            setup.commit(fqdn)
        state.set_secret(name, "setup_key", "")
        dep["phase"] = "booting"
        state.save(name, dep)


def _advance(name: str, dep: dict) -> None:
    """Move forward one phase if the world is ready for it."""
    if dep["phase"].startswith("wizard_"):
        _advance_wizard(name, dep)
    elif dep["phase"] == "awaiting_dns":
        # With a record we created ourselves the name is already live at the
        # authoritative servers, which is what certificate issuance checks.
        if (dep["dns"] and dep["dns"].get("created")) or _resolves_to(
            dep["hostname"], dep["address"]["ip"]
        ):
            _launch(name, dep)
    elif dep["phase"] == "booting":
        ctl = controller_for(name)
        try:
            if ctl.reachable():
                ctl.login()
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
            "wizard_name": "Reserving the bowtie.direct name.",
            "wizard_dns": (
                "Waiting for Bowtie's service to create the name, then for its certificate. "
                "Usually under a minute; it can take about 20 minutes."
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


def _destroy(name: str, accept_dangling_dns: bool) -> dict:
    dep = state.load(name)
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
        if wait is not None:
            minutes = max(1, int(-(-wait // 60)))  # rounded up
            why = (
                f"The DNS record for {hostname} is gone, but resolvers may answer with it for about "
                f"{minutes} more minutes: the lifetime it was published with ({dns.get('ttl')} seconds), "
                "counted from when its removal reached every name server. Call destroy_deployment again "
                "after that; the address is released then."
            )
        return {
            "deployment": name,
            "removed": removed,
            "still_there": (
                f"the address {address}, kept reserved so that nobody else can be given it while the "
                "name might still lead there. A reserved address has a small charge while it is kept."
            ),
            "blocked": why,
        }

    def before_release() -> None:
        if not accept_dangling_dns:
            time.sleep(max(0.0, safe_at - time.time()))

    removed += cloud.destroy(ctx, name, before_release=before_release, **_ids(dep))
    state.delete(name)
    out = {
        "deployment": name,
        "removed": (removed or ["nothing was running"]) + ["this computer's record of it and the stored admin sign-in"],
    }
    if pointing != "no":
        out["still_there"] = (
            f"{hostname} may still point at {address}, an address you no longer hold. "
            + (
                "Only Bowtie can remove it; ask Bowtie support."
                if dep.get("naming") == "bowtie_direct"
                else "Delete that DNS record, and stop using the name."
            )
        )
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
            }
        )
    return out
