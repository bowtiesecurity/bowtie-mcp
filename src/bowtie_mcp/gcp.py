"""Google Cloud side of a deployment: one instance, one static address, one
firewall rule, and optionally one DNS record. Uses the caller's own Google
credentials and plain REST calls.

Everything is named bowtie-<deployment> so it can be found and removed again
even if the local state file is lost.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import time

import httpx

from . import validate

BOWTIE_PROJECT = "bowtie-works"
IMAGE_FAMILY = "bowtie-controller"
DEFAULT_TYPE = "e2-medium"
DISK_GB = 50
DNS_SERVICE = "Cloud DNS"
ACCOUNT_OPTION = "gcp_project"
LABEL = "bowtie-mcp-deployment"
# A random value made when a deployment is planned. It is part of every
# resource name and is checked before a resource is reused or removed.
ID_LABEL = "bowtie-mcp-id"

COMPUTE = "https://compute.googleapis.com/compute/v1"
DNS = "https://dns.googleapis.com/dns/v1"

# List prices in US regions, dollars per hour. Shown as an estimate only.
_HOURLY = {"e2-medium": 0.0335, "e2-standard-2": 0.067, "e2-standard-4": 0.134, "n2-standard-2": 0.097}
_ADDRESS_HOURLY = 0.005
_DISK_GB_MONTH = 0.10


class GcpError(Exception):
    pass


class Gcp:
    """A signed-in connection to one project and region."""

    def __init__(self, project: str, region: str, token: str, signed_in_as: str):
        # Both go into request paths, so each must be a plain name.
        if not re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", str(project or "")):
            raise GcpError("That is not a Google Cloud project id.")
        if not re.fullmatch(r"[a-z]+-[a-z]+[0-9]+", str(region or "")):
            raise GcpError("That is not a Google Cloud region, such as us-west1.")
        self.project, self.region, self.signed_in_as = project, region, signed_in_as
        self.http = httpx.Client(
            timeout=60, headers={"Authorization": f"Bearer {token}", "User-Agent": "bowtie-mcp"}
        )

    def call(self, method: str, url: str, body: dict | None = None, ok_missing: bool = False):
        resp = self.http.request(method, url, json=body)
        if resp.status_code == 404 and ok_missing:
            return None
        if resp.status_code >= 400:
            try:
                message = resp.json()["error"]["message"]
            except Exception:
                message = resp.text[:300]
            raise GcpError(f"Google Cloud refused {method} {url.split('/v1/', 1)[-1]}: {message}")
        return resp.json() if resp.content else None

    def wait(self, operation: dict | None) -> None:
        """Block until a Compute operation finishes."""
        if not operation or "selfLink" not in operation:
            return
        for _ in range(60):
            if operation.get("status") == "DONE":
                error = operation.get("error", {}).get("errors")
                if error:
                    raise GcpError(f"Google Cloud operation failed: {error[0].get('message')}")
                return
            operation = self.call("POST", operation["selfLink"] + "/wait")
        raise GcpError("A Google Cloud operation did not finish in time.")

    @property
    def base(self) -> str:
        return f"{COMPUTE}/projects/{self.project}"


def _credentials(project: str | None) -> tuple[str, str, str]:
    """(token, project, who). Application default credentials first, then the gcloud CLI."""
    try:
        import google.auth
        from google.auth.transport.requests import Request

        creds, default_project = google.auth.default(
            scopes=["https://www.googleapis.com/auth/cloud-platform"]
        )
        creds.refresh(Request())
        who = getattr(creds, "service_account_email", None) or "application default credentials"
        if creds.token and (project or default_project):
            return creds.token, project or default_project, who
    except Exception:
        pass
    if shutil.which("gcloud"):
        def run(*args: str) -> str:
            done = subprocess.run(["gcloud", *args], capture_output=True, text=True, timeout=60)
            return done.stdout.strip() if done.returncode == 0 else ""

        token = run("auth", "print-access-token")
        project = project or run("config", "get-value", "project")
        who = run("config", "get-value", "account") or "gcloud"
        if token and project:
            return token, project, who
    raise GcpError(
        "Google Cloud credentials are not usable. Run `gcloud auth login` (and set a project), "
        "or `gcloud auth application-default login`."
    )


def connect(region: str | None, project: str | None = None) -> Gcp:
    if not region:
        raise GcpError("No Google Cloud region given. Pass a region such as us-west1.")
    token, project, who = _credentials(project)
    return Gcp(project, region, token, who)


def identity(gcp: Gcp) -> dict:
    found = gcp.call("GET", f"{gcp.base}/regions/{gcp.region}", ok_missing=True)
    if not found:
        raise GcpError(f"Region {gcp.region} is not available in project {gcp.project}.")
    return {"account": gcp.project, "signed_in_as": gcp.signed_in_as, "region": gcp.region}


def latest_image(gcp: Gcp) -> dict:
    """Newest released controller image, read from Google itself. Bowtie's
    images are usable by any signed-in Google account."""
    image = gcp.call(
        "GET", f"{COMPUTE}/projects/{BOWTIE_PROJECT}/global/images/family/{IMAGE_FAMILY}", ok_missing=True
    )
    if not image:
        raise GcpError("Bowtie's controller image family is not visible to this account.")
    version = (image.get("labels") or {}).get("version", "").replace("-", ".").replace("_", ".")
    return {"id": image["selfLink"], "name": image["name"], "version": version or image["name"]}


def image_for_version(gcp: Gcp, version: str) -> dict:
    """Bowtie's image of one exact release, for a Controller that must match
    the cluster it joins."""
    if not re.fullmatch(r"\d{2}\.\d{2}\.\d{3}", str(version)):
        raise GcpError(f"Release {validate.display(version, 40)} has no published image; only released versions do.")
    name = "bowtie-controller-gce-" + str(version).replace(".", "-")
    image = gcp.call("GET", f"{COMPUTE}/projects/{BOWTIE_PROJECT}/global/images/{name}", ok_missing=True)
    if not image or (image.get("deprecated") or {}).get("state") in ("DEPRECATED", "OBSOLETE", "DELETED"):
        raise GcpError(
            f"Bowtie's image for release {version} is not available, so a Controller matching the "
            "cluster cannot be started."
        )
    return {"id": image["selfLink"], "name": image["name"], "version": version}


def network(gcp: Gcp, subnet: str | None = None) -> dict:
    subnet = subnet or "default"
    if not _NAME.fullmatch(subnet):
        raise GcpError("Give the subnetwork by its name, such as default.")
    found = gcp.call("GET", f"{gcp.base}/regions/{gcp.region}/subnetworks/{subnet}", ok_missing=True)
    if not found:
        raise GcpError(
            f"Project {gcp.project} has no subnetwork '{subnet}' in {gcp.region}. "
            "Pass the name of a subnetwork to use."
        )
    region = gcp.call("GET", f"{gcp.base}/regions/{gcp.region}")
    zones = sorted(url.rsplit("/", 1)[-1] for url in region.get("zones", []))
    if not zones:
        raise GcpError(f"Region {gcp.region} has no zones available.")
    return {
        "network": found["network"],
        "subnet": found["selfLink"],
        "cidr": found["ipCidrRange"],
        "zone": zones[0],
    }


def find_zone(gcp: Gcp, hostname: str) -> dict | None:
    """The public Cloud DNS zone in this project that holds `hostname`, if any."""
    host = hostname.rstrip(".").lower()
    best = None
    try:
        zones = (gcp.call("GET", f"{DNS}/projects/{gcp.project}/managedZones") or {}).get("managedZones", [])
    except GcpError:
        return None  # Cloud DNS not enabled or no permission: treat as "not hosted here"
    for zone in zones:
        if zone.get("visibility", "public") != "public":
            continue
        name = zone["dnsName"].rstrip(".").lower()
        if host == name or host.endswith("." + name):
            if best is None or len(name) > len(best["name"]):
                best = {"id": zone["name"], "name": name}
    return best


def estimate(instance_type: str) -> str:
    hourly = _HOURLY.get(instance_type)
    if hourly is None:
        return f"{instance_type}: no price on file; check Google Cloud pricing."
    total = hourly + _ADDRESS_HOURLY
    monthly = total * 730 + DISK_GB * _DISK_GB_MONTH
    return f"about ${total:.2f} an hour (roughly ${monthly:.0f} a month) at US list prices"


def plan_lines(dep: dict) -> list[str]:
    return [
        f"1 Compute Engine instance ({dep['instance_type']}, {DISK_GB} GB disk) from Bowtie's shared "
        f"image {dep['image']['name']} in {dep['network']['zone']}",
        "1 static external IP address",
        "1 firewall rule open to the internet on TCP 443 and TCP 80, and on UDP 443 (the tunnel) once "
        "the controller's access rules are set, for this instance only",
    ]


# Names Google Cloud gives resources, zones and regions. Anything else never reaches a request path.
_NAME = re.compile(r"[a-z]([-a-z0-9]{0,61}[a-z0-9])?")

# How long resolvers may keep answering with a record after it is removed.
RECORD_TTL = 60
# Cloud DNS reports a change done when it has been sent to its name servers,
# and says they may not have it yet. It offers nothing that says when they
# do, so a removal made here is never known to be complete.
CONFIRMS_REMOVAL = False
# In both setup-mode launches tested, the image's setup wizard answered plain
# HTTP on 443 instead of offering its temporary certificate, so nothing that
# must stay secret can be sent to it there. Controllers start unattended.
WIZARD_OVER_TLS = False


def _id(dep_id: str | None) -> str:
    """A resource is this deployment's only by its random id. A name is never
    enough: two computers can pick the same one."""
    if not dep_id or not re.fullmatch(r"[0-9a-f]{32}", dep_id):
        raise GcpError("This deployment has no id of its own, so nothing was looked up, created or removed.")
    return dep_id


def _resource(name: str, dep_id: str | None = None) -> str:
    return f"bowtie-{name}-{_id(dep_id)[:8]}"


def _mark(name: str, dep_id: str | None) -> str:
    return f"Bowtie controller {name} [{ID_LABEL}={_id(dep_id)}]"


def _ours(resource: dict, name: str, dep_id: str | None) -> bool:
    """True if this resource was made for this deployment."""
    if "labels" in resource or resource.get("kind", "").endswith("#instance"):
        return (resource.get("labels") or {}).get(ID_LABEL) == _id(dep_id)
    return str(resource.get("description", "")).startswith(_mark(name, dep_id))


def ensure_firewall(gcp: Gcp, name: str, net: dict, dep_id: str | None = None) -> str:
    rule = _resource(name, dep_id)
    url = f"{gcp.base}/global/firewalls"
    found = gcp.call("GET", f"{url}/{rule}", ok_missing=True)
    if found and not _ours(found, name, dep_id):
        raise GcpError(f"A firewall rule named {rule} already exists and was not made by this deployment.")
    if not found:
        gcp.wait(
            gcp.call(
                "POST",
                url,
                {
                    "name": rule,
                    "description": _mark(name, dep_id) + ": HTTPS, tunnel and certificate checks",
                    "network": net["network"],
                    "direction": "INGRESS",
                    "sourceRanges": ["0.0.0.0/0"],
                    "targetTags": [rule],
                    "allowed": [{"IPProtocol": "tcp", "ports": ["80", "443"]}],
                },
            )
        )
    return rule


def open_tunnel(gcp: Gcp, name: str, rule: str, dep_id: str | None = None) -> None:
    """Let tunnel traffic in. Done only once the controller's access rules are
    set, so no tunnel can carry anything before then."""
    url = f"{gcp.base}/global/firewalls/{_resource(name, dep_id)}"
    found = gcp.call("GET", url, ok_missing=True)
    if not found or not _ours(found, name, dep_id):
        raise GcpError("The firewall rule is no longer this deployment's, so the tunnel port was not opened.")
    wanted = [{"IPProtocol": "tcp", "ports": ["80", "443"]}, {"IPProtocol": "udp", "ports": ["443"]}]
    if found.get("allowed") != wanted:
        gcp.wait(gcp.call("PATCH", url, {"allowed": wanted}))


def ensure_address(gcp: Gcp, name: str, dep_id: str | None = None) -> dict:
    url = f"{gcp.base}/regions/{gcp.region}/addresses"
    resource = _resource(name, dep_id)
    found = gcp.call("GET", f"{url}/{resource}", ok_missing=True)
    if found and not _ours(found, name, dep_id):
        raise GcpError(f"An address named {resource} already exists and was not made by this deployment.")
    if not found:
        gcp.wait(gcp.call("POST", url, {"name": resource, "description": _mark(name, dep_id)}))
        found = gcp.call("GET", f"{url}/{resource}")
    return {"id": found["name"], "ip": found["address"]}


def _rrsets(gcp: Gcp, zone_id: str, hostname: str) -> list[dict]:
    fqdn = hostname.rstrip(".") + "."
    found = gcp.call(
        "GET", f"{DNS}/projects/{gcp.project}/managedZones/{zone_id}/rrsets?name={fqdn}&type=A"
    ) or {}
    return list(found.get("rrsets", []))


def _ordinary(sets: list[dict]) -> dict | None:
    """The one ordinary record among `sets`, if that is all there is. A
    record with a routing policy answers differently for different askers,
    and these tools do not interpret it."""
    if len(sets) != 1:
        return None
    record = sets[0]
    if record.get("rrdatas") and not record.get("routingPolicy") and isinstance(record.get("ttl"), int):
        return record
    return None


def record_state(gcp: Gcp, zone_id: str, hostname: str) -> dict:
    """What the zone holds for the name. {"layout": "none"} when it has no A
    record; {"layout": "plain", "values": [...], "ttl": seconds} for one
    ordinary record; {"layout": "other"} for anything else, which is not
    interpreted."""
    sets = _rrsets(gcp, zone_id, hostname)
    if not sets:
        return {"layout": "none"}
    record = _ordinary(sets)
    if not record:
        return {"layout": "other"}
    return {"layout": "plain", "values": list(record["rrdatas"]), "ttl": record["ttl"]}


def create_record(gcp: Gcp, zone_id: str, hostname: str, ip: str) -> bool:
    """Add the A record. An existing record is never replaced. Returns True
    only when this call created the record."""
    fqdn = hostname.rstrip(".") + "."
    existing = record_state(gcp, zone_id, hostname)
    if existing["layout"] != "none":
        if existing["layout"] == "plain" and existing["values"] == [ip]:
            return False
        raise GcpError(
            f"{hostname} already has an A record in this zone, pointing somewhere else. It was "
            "left alone. Remove that record or choose another hostname, then apply again."
        )
    # An addition with no deletion is refused by Cloud DNS if a record appeared in the meantime.
    change = {"additions": [{"name": fqdn, "type": "A", "ttl": RECORD_TTL, "rrdatas": [ip]}]}
    gcp.call("POST", f"{DNS}/projects/{gcp.project}/managedZones/{zone_id}/changes", change)
    return True


def delete_record(gcp: Gcp, zone_id: str, hostname: str, ip: str) -> dict | None:
    """Remove the record only if it is still one ordinary record pointing at
    our address. Returns Cloud DNS's reference for the removal and the
    lifetime the record had, which is how long a resolver may go on answering
    with it. None when nothing was removed."""
    record = _ordinary(_rrsets(gcp, zone_id, hostname))
    if not record or record["rrdatas"] != [ip]:
        return None
    change = gcp.call(
        "POST", f"{DNS}/projects/{gcp.project}/managedZones/{zone_id}/changes", {"deletions": [record]}
    ) or {}
    return {"change_id": str(change.get("id") or ""), "ttl": record["ttl"]}


def change_done(gcp: Gcp, zone_id: str, change_id: str, wait_seconds: float = 90) -> bool:
    """True once Cloud DNS reports the change done. That means it has been
    sent to the name servers, not that each of them has it yet (see
    CONFIRMS_REMOVAL)."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", change_id):
        raise GcpError("The reference for the DNS change is not in the form Cloud DNS gives.")
    deadline = time.monotonic() + wait_seconds
    while True:
        change = gcp.call("GET", f"{DNS}/projects/{gcp.project}/managedZones/{zone_id}/changes/{change_id}") or {}
        if change.get("status") == "done":
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(5)


def _find_instance(gcp: Gcp, name: str, dep_id: str | None = None, zone: str | None = None) -> dict | None:
    """The deployment's own instance: in the zone it was planned for, under
    its own name, and labelled as this deployment's."""
    resource = _resource(name, dep_id)
    if zone:
        instance = gcp.call("GET", f"{gcp.base}/zones/{zone}/instances/{resource}", ok_missing=True)
        return instance if instance and _ours(instance, name, dep_id) else None
    listing = gcp.call("GET", f"{gcp.base}/aggregated/instances?filter=name%3D{resource}") or {}
    for scope in (listing.get("items") or {}).values():
        for instance in scope.get("instances", []):
            if _ours(instance, name, dep_id):
                return instance
    return None


def launch(
    gcp: Gcp,
    name: str,
    image: dict,
    net: dict,
    firewall_id: str,
    address: dict,
    instance_type: str,
    user_data: str,
    dep_id: str | None = None,
) -> str:
    """Start the controller on its reserved address. Safe to call again."""
    zone = net["zone"]
    if not _NAME.fullmatch(str(zone)) or not re.fullmatch(r"[a-z0-9-]{1,63}", str(instance_type)):
        raise GcpError("The zone or machine type is not a name Google Cloud uses.")
    resource = _resource(name, dep_id)
    if _find_instance(gcp, name, dep_id, zone):
        return resource
    gcp.wait(
        gcp.call(
            "POST",
            f"{gcp.base}/zones/{zone}/instances",
            {
                "name": resource,
                "machineType": f"zones/{zone}/machineTypes/{instance_type}",
                "labels": {LABEL: name, ID_LABEL: _id(dep_id)},
                "tags": {"items": [firewall_id]},
                "disks": [
                    {
                        "boot": True,
                        "autoDelete": True,
                        "initializeParams": {
                            "sourceImage": image["id"],
                            "diskSizeGb": str(DISK_GB),
                            "diskType": f"zones/{zone}/diskTypes/pd-balanced",
                        },
                    }
                ],
                "networkInterfaces": [
                    {
                        "subnetwork": net["subnet"],
                        "accessConfigs": [
                            {"name": "External NAT", "type": "ONE_TO_ONE_NAT", "natIP": address["ip"]}
                        ],
                    }
                ],
                "metadata": {"items": [{"key": "user-data", "value": user_data}]},
            },
        )
    )
    return resource


def console_output(gcp: Gcp, name: str, instance_id: str, dep_id: str | None = None, zone: str | None = None) -> str:
    """What the instance has written to its serial console so far."""
    instance = _find_instance(gcp, name, dep_id, zone)
    if not instance:
        return ""
    out = gcp.call("GET", instance["selfLink"] + "/serialPort?port=1", ok_missing=True) or {}
    return out.get("contents", "")


def leftovers(gcp: Gcp, dep: dict) -> list[str]:
    """Which of the exact resources named in a deployment record still exist.
    Only looks."""
    left = []
    zone = (dep.get("network") or {}).get("zone")
    instance = dep.get("instance_id")
    if instance and zone and _NAME.fullmatch(str(instance)) and _NAME.fullmatch(str(zone)):
        if gcp.call("GET", f"{gcp.base}/zones/{zone}/instances/{instance}", ok_missing=True):
            left.append(f"instance {instance} in {zone}")
    address = (dep.get("address") or {}).get("id")
    if address and _NAME.fullmatch(str(address)):
        if gcp.call("GET", f"{gcp.base}/regions/{gcp.region}/addresses/{address}", ok_missing=True):
            left.append(f"address {address}")
    firewall = dep.get("firewall")
    if firewall and _NAME.fullmatch(str(firewall)):
        if gcp.call("GET", f"{gcp.base}/global/firewalls/{firewall}", ok_missing=True):
            left.append(f"firewall rule {firewall}")
    return left


def destroy(
    gcp: Gcp, name: str, dep_id: str | None = None, zone: str | None = None, before_release=None,
    keep_address: bool = False,
) -> list[str]:
    """Remove what this deployment created, after checking each resource is
    its own. `before_release` is called just before the address is given up.
    With `keep_address` everything else goes and the address stays reserved
    to this project."""
    removed: list[str] = []
    resource = _resource(name, dep_id)
    address_url = f"{gcp.base}/regions/{gcp.region}/addresses/{resource}"
    address = gcp.call("GET", address_url, ok_missing=True)
    if address and not _ours(address, name, dep_id):
        address = None

    instance = _find_instance(gcp, name, dep_id, zone)
    if instance:
        gcp.wait(gcp.call("DELETE", instance["selfLink"]))
        removed.append(f"instance {instance['name']}")

    if address and not keep_address:
        if before_release:
            before_release()
        for attempt in range(12):
            try:
                gcp.wait(gcp.call("DELETE", address_url))
                break
            except GcpError:
                if attempt == 11:
                    raise
                time.sleep(5)  # still attached for a moment after the instance goes
        removed.append(f"address {address['address']}")

    firewall_url = f"{gcp.base}/global/firewalls/{resource}"
    firewall = gcp.call("GET", firewall_url, ok_missing=True)
    if firewall and _ours(firewall, name, dep_id):
        gcp.wait(gcp.call("DELETE", firewall_url))
        removed.append(f"firewall rule {resource}")
    return removed
