"""Google Cloud side of a deployment: one instance, one static address, one
firewall rule, and optionally one DNS record. Uses the caller's own Google
credentials and plain REST calls.

Everything is named bowtie-<deployment> so it can be found and removed again
even if the local state file is lost.
"""

from __future__ import annotations

import shutil
import subprocess
import time

import httpx

BOWTIE_PROJECT = "bowtie-works"
IMAGE_FAMILY = "bowtie-controller"
DEFAULT_TYPE = "e2-medium"
DISK_GB = 50
DNS_SERVICE = "Cloud DNS"
ACCOUNT_OPTION = "gcp_project"
LABEL = "bowtie-mcp-deployment"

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


def network(gcp: Gcp, subnet: str | None = None) -> dict:
    subnet = subnet or "default"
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
        "1 firewall rule open to the internet on TCP 443, UDP 443 and TCP 80, for this instance only",
    ]


def _resource(name: str) -> str:
    return f"bowtie-{name}"


def ensure_firewall(gcp: Gcp, name: str, net: dict) -> str:
    rule = _resource(name)
    url = f"{gcp.base}/global/firewalls"
    if not gcp.call("GET", f"{url}/{rule}", ok_missing=True):
        gcp.wait(
            gcp.call(
                "POST",
                url,
                {
                    "name": rule,
                    "description": f"Bowtie controller {name}: HTTPS, tunnel and certificate checks",
                    "network": net["network"],
                    "direction": "INGRESS",
                    "sourceRanges": ["0.0.0.0/0"],
                    "targetTags": [rule],
                    "allowed": [
                        {"IPProtocol": "tcp", "ports": ["80", "443"]},
                        {"IPProtocol": "udp", "ports": ["443"]},
                    ],
                },
            )
        )
    return rule


def ensure_address(gcp: Gcp, name: str) -> dict:
    url = f"{gcp.base}/regions/{gcp.region}/addresses"
    found = gcp.call("GET", f"{url}/{_resource(name)}", ok_missing=True)
    if not found:
        gcp.wait(gcp.call("POST", url, {"name": _resource(name), "description": f"Bowtie controller {name}"}))
        found = gcp.call("GET", f"{url}/{_resource(name)}")
    return {"id": found["name"], "ip": found["address"]}


def _rrset(gcp: Gcp, zone_id: str, hostname: str) -> dict | None:
    fqdn = hostname.rstrip(".") + "."
    found = gcp.call(
        "GET", f"{DNS}/projects/{gcp.project}/managedZones/{zone_id}/rrsets?name={fqdn}&type=A"
    ) or {}
    sets = found.get("rrsets", [])
    return sets[0] if sets else None


def upsert_record(gcp: Gcp, zone_id: str, hostname: str, ip: str) -> None:
    fqdn = hostname.rstrip(".") + "."
    change: dict = {"additions": [{"name": fqdn, "type": "A", "ttl": 60, "rrdatas": [ip]}]}
    existing = _rrset(gcp, zone_id, hostname)
    if existing:
        if existing.get("rrdatas") == [ip]:
            return
        change["deletions"] = [existing]
    gcp.call("POST", f"{DNS}/projects/{gcp.project}/managedZones/{zone_id}/changes", change)


def delete_record(gcp: Gcp, zone_id: str, hostname: str, ip: str) -> bool:
    """Remove the record only if it still points at our address."""
    existing = _rrset(gcp, zone_id, hostname)
    if existing and existing.get("rrdatas") == [ip]:
        gcp.call(
            "POST", f"{DNS}/projects/{gcp.project}/managedZones/{zone_id}/changes", {"deletions": [existing]}
        )
        return True
    return False


def _find_instance(gcp: Gcp, name: str) -> dict | None:
    """The deployment's instance, whichever zone of the region it is in."""
    listing = gcp.call(
        "GET", f"{gcp.base}/aggregated/instances?filter=name%3D{_resource(name)}"
    ) or {}
    for scope in (listing.get("items") or {}).values():
        for instance in scope.get("instances", []):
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
) -> str:
    """Start the controller on its reserved address. Safe to call again."""
    if _find_instance(gcp, name):
        return _resource(name)
    zone = net["zone"]
    gcp.wait(
        gcp.call(
            "POST",
            f"{gcp.base}/zones/{zone}/instances",
            {
                "name": _resource(name),
                "machineType": f"zones/{zone}/machineTypes/{instance_type}",
                "labels": {LABEL: name},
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
    return _resource(name)


def console_output(gcp: Gcp, name: str, instance_id: str) -> str:
    """What the instance has written to its serial console so far."""
    instance = _find_instance(gcp, name)
    if not instance:
        return ""
    out = gcp.call("GET", instance["selfLink"] + "/serialPort?port=1", ok_missing=True) or {}
    return out.get("contents", "")


def destroy(gcp: Gcp, name: str, dns: dict | None = None) -> list[str]:
    """Remove everything named for this deployment. Returns what was removed."""
    removed: list[str] = []
    instance = _find_instance(gcp, name)
    if instance:
        gcp.wait(gcp.call("DELETE", instance["selfLink"]))
        removed.append(f"instance {instance['name']}")

    address_url = f"{gcp.base}/regions/{gcp.region}/addresses/{_resource(name)}"
    address = gcp.call("GET", address_url, ok_missing=True)
    if address:
        if dns and dns.get("zone_id") and delete_record(gcp, dns["zone_id"], dns["hostname"], address["address"]):
            removed.append(f"DNS record {dns['hostname']}")
        for attempt in range(12):
            try:
                gcp.wait(gcp.call("DELETE", address_url))
                break
            except GcpError:
                if attempt == 11:
                    raise
                time.sleep(5)  # still attached for a moment after the instance goes
        removed.append(f"address {address['address']}")

    firewall_url = f"{gcp.base}/global/firewalls/{_resource(name)}"
    if gcp.call("GET", firewall_url, ok_missing=True):
        gcp.wait(gcp.call("DELETE", firewall_url))
        removed.append(f"firewall rule {_resource(name)}")
    return removed
