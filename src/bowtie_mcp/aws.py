"""AWS side of a deployment: one instance, one address, one security group,
and optionally one DNS record. Uses the caller's own AWS credentials.

Every resource is tagged so a deployment can be found and removed again even
if the local state file is lost.
"""

from __future__ import annotations

import base64
import datetime as dt
import re
import time

import boto3
from botocore.exceptions import ClientError

from .validate import display

BOWTIE_ACCOUNT = "055761336000"
TAG_KEY = "bowtie-mcp:deployment"
# Set to a random value made when a deployment is planned and kept only in its
# local record. Resources are found and removed by this tag, never by name
# alone, so two deployments with the same name cannot touch each other.
ID_TAG = "bowtie-mcp:id"
IMAGE_NAME = re.compile(r"^bowtie-controller-amazon-(\d{2})\.(\d{2})\.(\d{3})$")
DEFAULT_TYPE = "t3.medium"
DISK_GB = 50

# List prices in US regions, dollars per hour. Shown as an estimate only.
_HOURLY = {"t3.medium": 0.0416, "t3.large": 0.0832, "t3.xlarge": 0.1664, "m6i.large": 0.096}
_ADDRESS_HOURLY = 0.005
_DISK_GB_MONTH = 0.08


class AwsError(Exception):
    pass


DNS_SERVICE = "Route 53"
ACCOUNT_OPTION = "aws_profile"


def connect(region: str | None, profile: str | None = None) -> boto3.Session:
    sess = boto3.Session(profile_name=profile or None, region_name=region or None)
    if not sess.region_name:
        raise AwsError("No AWS region given and none configured. Pass a region such as us-west-2.")
    return sess


def identity(sess: boto3.Session) -> dict:
    try:
        who = sess.client("sts").get_caller_identity()
    except Exception as exc:  # no credentials, expired session, ...
        raise AwsError(f"AWS credentials are not usable: {exc}") from exc
    return {"account": who["Account"], "signed_in_as": who["Arn"], "region": sess.region_name}


def latest_image(sess: boto3.Session) -> dict:
    """Newest released controller image. Read from AWS itself; no call to Bowtie."""
    images = sess.client("ec2").describe_images(
        Owners=[BOWTIE_ACCOUNT],
        Filters=[
            {"Name": "name", "Values": ["bowtie-controller-amazon-*"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )["Images"]
    now = dt.datetime.now(dt.timezone.utc).isoformat()
    released = []
    for image in images:
        match = IMAGE_NAME.match(image["Name"])
        if not match or image.get("DeprecationTime", "9999") < now:
            continue
        released.append((tuple(int(part) for part in match.groups()), image))
    if not released:
        raise AwsError(
            f"No released Bowtie controller image is visible in {sess.region_name}. "
            "Try another region."
        )
    version, image = max(released, key=lambda item: item[0])
    return {
        "id": image["ImageId"],
        "name": image["Name"],
        "version": "%02d.%02d.%03d" % version,
        "root_device": image.get("RootDeviceName", "/dev/xvda"),
    }


def network(sess: boto3.Session, subnet_id: str | None = None) -> dict:
    ec2 = sess.client("ec2")
    if subnet_id:
        subnets = ec2.describe_subnets(SubnetIds=[subnet_id])["Subnets"]
    else:
        vpcs = ec2.describe_vpcs(Filters=[{"Name": "is-default", "Values": ["true"]}])["Vpcs"]
        if not vpcs:
            raise AwsError(
                f"{sess.region_name} has no default VPC. Pass the id of a public subnet to use."
            )
        subnets = ec2.describe_subnets(
            Filters=[
                {"Name": "vpc-id", "Values": [vpcs[0]["VpcId"]]},
                {"Name": "default-for-az", "Values": ["true"]},
            ]
        )["Subnets"]
        subnets.sort(key=lambda s: s["AvailabilityZone"])
    if not subnets:
        raise AwsError("No usable subnet found.")
    subnet = subnets[0]
    vpc = ec2.describe_vpcs(VpcIds=[subnet["VpcId"]])["Vpcs"][0]
    if not reaches_internet(ec2, subnet):
        raise AwsError(
            f"Subnet {subnet['SubnetId']} in {sess.region_name} has no working route to an internet gateway, "
            "so a Controller there could not be reached or get its certificate. Nothing was created. Pass "
            "a public subnet, or fix that subnet's route table."
        )
    return {
        "vpc_id": subnet["VpcId"],
        "cidr": vpc["CidrBlock"],
        "subnet": subnet["SubnetId"],
        "zone": subnet["AvailabilityZone"],
    }


def reaches_internet(ec2, subnet: dict) -> bool:
    """Whether the subnet sends internet traffic to an internet gateway that
    is there. A Controller needs that to be reached on its public address."""
    tables = ec2.describe_route_tables(
        Filters=[{"Name": "association.subnet-id", "Values": [subnet["SubnetId"]]}]
    )["RouteTables"]
    if not tables:  # no table of its own: the VPC's main table applies
        tables = ec2.describe_route_tables(
            Filters=[{"Name": "vpc-id", "Values": [subnet["VpcId"]]}, {"Name": "association.main", "Values": ["true"]}]
        )["RouteTables"]
    for table in tables[:1]:
        for route in table.get("Routes", []):
            if route.get("DestinationCidrBlock") == "0.0.0.0/0":
                return str(route.get("GatewayId", "")).startswith("igw-") and route.get("State") == "active"
    return False


def find_zone(sess: boto3.Session, hostname: str) -> dict | None:
    """The public Route 53 zone in this account that holds `hostname`, if any."""
    host = hostname.rstrip(".").lower()
    best = None
    try:
        pages = sess.client("route53").get_paginator("list_hosted_zones").paginate()
        for page in pages:
            for zone in page["HostedZones"]:
                if zone["Config"].get("PrivateZone"):
                    continue
                name = zone["Name"].rstrip(".").lower()
                if host == name or host.endswith("." + name):
                    if best is None or len(name) > len(best["name"]):
                        best = {"id": zone["Id"].split("/")[-1], "name": name}
    except ClientError:
        return None  # no Route 53 permission: treat as "not hosted here"
    return best


def estimate(instance_type: str) -> str:
    hourly = _HOURLY.get(instance_type)
    if hourly is None:
        return f"{instance_type}: no price on file; check AWS pricing."
    total = hourly + _ADDRESS_HOURLY
    monthly = total * 730 + DISK_GB * _DISK_GB_MONTH
    return f"about ${total:.2f} an hour (roughly ${monthly:.0f} a month) at US list prices"


# How long resolvers may keep answering with a record after it is removed.
RECORD_TTL = 60
# Route 53 says when a change has reached all of its name servers (see
# change_done), so a removal made here can be known to be complete.
CONFIRMS_REMOVAL = True
# The image's setup wizard offers its temporary certificate on its bare
# address, so a Controller can be set up through it (see wizard.py).
WIZARD_OVER_TLS = True


def _id(dep_id: str | None) -> str:
    """A resource is this deployment's only by its random id. A name is never
    enough: two computers can pick the same one."""
    if not dep_id or not re.fullmatch(r"[0-9a-f]{32}", dep_id):
        raise AwsError("This deployment has no id of its own, so nothing was looked up, created or removed.")
    return dep_id


def _tags(name: str, kind: str, dep_id: str | None) -> list[dict]:
    tags = [
        {"Key": TAG_KEY, "Value": name},
        {"Key": "Name", "Value": f"bowtie-{name}"},
        {"Key": ID_TAG, "Value": _id(dep_id)},
    ]
    return [{"ResourceType": kind, "Tags": tags}]


def _tag_filter(name: str, dep_id: str | None) -> dict:
    return {"Name": f"tag:{ID_TAG}", "Values": [_id(dep_id)]}


def _ours(resource: dict, name: str, dep_id: str | None) -> bool:
    tags = {t["Key"]: t["Value"] for t in resource.get("Tags") or resource.get("TagSet") or []}
    return tags.get(ID_TAG) == _id(dep_id)


def plan_lines(dep: dict) -> list[str]:
    return [
        f"1 EC2 instance ({dep['instance_type']}, {DISK_GB} GB encrypted disk) from Bowtie's public "
        f"image {dep['image']['name']} in {dep['region']}, subnet {dep['network']['subnet']}",
        "1 Elastic IP address",
        "1 security group open to the internet on TCP 443 and TCP 80, and on UDP 443 (the tunnel) "
        "once the controller's access rules are set",
    ]


def image_for_version(sess: boto3.Session, version: str) -> dict:
    """Bowtie's image of one exact release, for a Controller that must match
    the cluster it joins."""
    if not re.fullmatch(r"\d{2}\.\d{2}\.\d{3}", str(version)):
        raise AwsError(f"Release {display(version, 40)} has no published image; only released versions do.")
    images = sess.client("ec2").describe_images(
        Owners=[BOWTIE_ACCOUNT],
        Filters=[
            {"Name": "name", "Values": [f"bowtie-controller-amazon-{version}"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )["Images"]
    if len(images) != 1:
        raise AwsError(
            f"Bowtie's image for release {version} is not available in {sess.region_name}, so a Controller "
            "matching the cluster cannot be started there."
        )
    return {"id": images[0]["ImageId"], "name": images[0]["Name"], "version": version,
            "root_device": images[0].get("RootDeviceName", "/dev/xvda")}


def ensure_firewall(sess: boto3.Session, name: str, net: dict, dep_id: str | None = None) -> str:
    vpc_id = net["vpc_id"]
    ec2 = sess.client("ec2")
    found = ec2.describe_security_groups(Filters=[_tag_filter(name, dep_id)])["SecurityGroups"]
    if found:
        group_id = found[0]["GroupId"]
    else:
        group_id = ec2.create_security_group(
            GroupName=f"bowtie-{name}-{_id(dep_id)[:8]}",
            Description=f"Bowtie controller {name}: HTTPS, tunnel and certificate checks",
            VpcId=vpc_id,
            TagSpecifications=_tags(name, "security-group", dep_id),
        )["GroupId"]
    # A group found here was made by an earlier attempt that may have stopped
    # before its rules were added, so each rule is asked for again. One that
    # is already there is left as it is.
    everyone = [{"CidrIp": "0.0.0.0/0"}]
    for port in (443, 80):
        try:
            ec2.authorize_security_group_ingress(
                GroupId=group_id,
                IpPermissions=[{"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": everyone}],
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidPermission.Duplicate":
                raise
    return group_id


def open_tunnel(sess: boto3.Session, name: str, group_id: str, dep_id: str | None = None) -> None:
    """Let tunnel traffic in. Done only once the controller's access rules are
    set, so no tunnel can carry anything before then."""
    ec2 = sess.client("ec2")
    groups = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"]
    if not groups or not _ours(groups[0], name, dep_id):
        raise AwsError("The security group is no longer this deployment's, so the tunnel port was not opened.")
    try:
        ec2.authorize_security_group_ingress(
            GroupId=group_id,
            IpPermissions=[{"IpProtocol": "udp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidPermission.Duplicate":
            raise


def ensure_address(sess: boto3.Session, name: str, dep_id: str | None = None) -> dict:
    ec2 = sess.client("ec2")
    found = ec2.describe_addresses(Filters=[_tag_filter(name, dep_id)])["Addresses"]
    if found:
        return {"id": found[0]["AllocationId"], "ip": found[0]["PublicIp"]}
    made = ec2.allocate_address(Domain="vpc", TagSpecifications=_tags(name, "elastic-ip", dep_id))
    return {"id": made["AllocationId"], "ip": made["PublicIp"]}


# The fields of an ordinary record: one name, one type, a lifetime and its
# values. Route 53 also lets several record sets share a name (weighted,
# latency, failover and the like) and lets a record be an alias. Those carry
# other fields, and these tools do not interpret them.
_ORDINARY = {"Name", "Type", "TTL", "ResourceRecords"}


def _records(r53, zone_id: str, hostname: str) -> list[dict]:
    """Every A record set the zone holds under the name."""
    fqdn = hostname.rstrip(".") + "."
    found: list[dict] = []
    start = {"StartRecordName": fqdn, "StartRecordType": "A"}
    for _page in range(20):
        page = r53.list_resource_record_sets(HostedZoneId=zone_id, MaxItems="100", **start)
        for record in page["ResourceRecordSets"]:
            # The listing is in order of name, then type, so the first record
            # that is not an A record for this name ends it.
            if record["Name"] != fqdn or record["Type"] != "A":
                return found
            found.append(record)
        if not page.get("IsTruncated"):
            return found
        start = {"StartRecordName": page["NextRecordName"], "StartRecordType": page["NextRecordType"]}
        if page.get("NextRecordIdentifier"):
            start["StartRecordIdentifier"] = page["NextRecordIdentifier"]
    raise AwsError(f"{hostname} has more record sets than these tools will read.")


def _ordinary(records: list[dict]) -> dict | None:
    """The one ordinary record among `records`, if that is all there is."""
    if len(records) != 1:
        return None
    record = records[0]
    if set(record) <= _ORDINARY and isinstance(record.get("TTL"), int) and record.get("ResourceRecords"):
        return record
    return None


def record_state(sess: boto3.Session, zone_id: str, hostname: str) -> dict:
    """What the zone holds for the name. {"layout": "none"} when it has no A
    record; {"layout": "plain", "values": [...], "ttl": seconds} for one
    ordinary record; {"layout": "other"} for anything else, which is not
    interpreted. The zone lists a change as soon as it is accepted, before
    every name server has it (see change_done)."""
    records = _records(sess.client("route53"), zone_id, hostname)
    if not records:
        return {"layout": "none"}
    record = _ordinary(records)
    if not record:
        return {"layout": "other"}
    return {"layout": "plain", "values": [r["Value"] for r in record["ResourceRecords"]], "ttl": record["TTL"]}


def create_record(sess: boto3.Session, zone_id: str, hostname: str, ip: str) -> bool:
    """Add the A record. An existing record is never replaced: if one already
    points at this address it is left as the user's own, and if it points
    anywhere else the deployment stops. Returns True only when this call
    created the record."""
    r53 = sess.client("route53")
    existing = record_state(sess, zone_id, hostname)
    if existing["layout"] != "none":
        if existing["layout"] == "plain" and existing["values"] == [ip]:
            return False
        raise AwsError(
            f"{hostname} already has an A record in this zone, pointing somewhere else. It was "
            "left alone. Remove that record or choose another hostname, then apply again."
        )
    try:
        change = r53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={
                "Comment": "Bowtie controller endpoint (bowtie-mcp)",
                "Changes": [
                    {
                        # CREATE fails if a record appeared in the meantime.
                        "Action": "CREATE",
                        "ResourceRecordSet": {
                            "Name": hostname,
                            "Type": "A",
                            "TTL": RECORD_TTL,
                            "ResourceRecords": [{"Value": ip}],
                        },
                    }
                ],
            },
        )["ChangeInfo"]
    except ClientError as exc:
        raise AwsError(f"The A record for {hostname} could not be created: {exc.response['Error']['Code']}.") from None
    r53.get_waiter("resource_record_sets_changed").wait(
        Id=change["Id"], WaiterConfig={"Delay": 5, "MaxAttempts": 24}
    )
    return True


def delete_record(sess: boto3.Session, zone_id: str, hostname: str, ip: str) -> dict | None:
    """Remove the record only if it is still one ordinary record pointing at
    our address. Returns Route 53's reference for the removal and the
    lifetime the record had, which is how long a resolver may go on answering
    with it. None when nothing was removed."""
    r53 = sess.client("route53")
    record = _ordinary(_records(r53, zone_id, hostname))
    if not record or [r["Value"] for r in record["ResourceRecords"]] != [ip]:
        return None
    change = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": record}]},
    )["ChangeInfo"]
    return {"change_id": change["Id"], "ttl": record["TTL"]}


def change_done(sess: boto3.Session, zone_id: str, change_id: str, wait_seconds: float = 90) -> bool:
    """True once Route 53 reports the change on all of its name servers for
    the zone (INSYNC). Until then some of them may still answer with what was
    removed, whatever the zone's own listing says."""
    r53 = sess.client("route53")
    deadline = time.monotonic() + wait_seconds
    while True:
        if r53.get_change(Id=change_id)["ChangeInfo"]["Status"] == "INSYNC":
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(5)


def find_instance(sess: boto3.Session, name: str, dep_id: str | None = None) -> dict | None:
    found = sess.client("ec2").describe_instances(
        Filters=[
            _tag_filter(name, dep_id),
            {"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]},
        ]
    )["Reservations"]
    instances = [inst for res in found for inst in res["Instances"]]
    return instances[0] if instances else None


def launch(
    sess: boto3.Session,
    name: str,
    image: dict,
    net: dict,
    firewall_id: str,
    address: dict,
    instance_type: str,
    user_data: str,
    dep_id: str | None = None,
) -> str:
    """Start the controller on its reserved address. Safe to call again.

    The address is attached to a network interface before the instance
    exists, so the controller has its final public address from its first
    outbound packet. The bowtie.direct option registers whatever address the
    controller first sees itself coming from, and never corrects it."""
    ec2 = sess.client("ec2")
    existing = find_instance(sess, name, dep_id)
    if existing:
        instance_id = existing["InstanceId"]
    else:
        interface_id = _ensure_interface(sess, name, net["subnet"], firewall_id, dep_id)
        # The address is ours and not yet in use; it is never taken from
        # something else it is attached to.
        ec2.associate_address(
            AllocationId=address["id"], NetworkInterfaceId=interface_id, AllowReassociation=False
        )
        instance_id = ec2.run_instances(
            ImageId=image["id"],
            InstanceType=instance_type,
            MinCount=1,
            MaxCount=1,
            NetworkInterfaces=[{"NetworkInterfaceId": interface_id, "DeviceIndex": 0}],
            UserData=user_data,
            # The same token always names the same instance, so asking twice
            # cannot start two.
            ClientToken=f"bowtie-{_id(dep_id)}",
            BlockDeviceMappings=[
                {
                    "DeviceName": image["root_device"],
                    "Ebs": {"VolumeSize": DISK_GB, "VolumeType": "gp3", "Encrypted": True},
                }
            ],
            TagSpecifications=_tags(name, "instance", dep_id) + _tags(name, "volume", dep_id),
        )["Instances"][0]["InstanceId"]
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 3, "MaxAttempts": 40}
    )
    return instance_id


def _ensure_interface(sess: boto3.Session, name: str, subnet_id: str, group_id: str, dep_id: str | None) -> str:
    ec2 = sess.client("ec2")
    found = ec2.describe_network_interfaces(Filters=[_tag_filter(name, dep_id)])["NetworkInterfaces"]
    if found:
        return found[0]["NetworkInterfaceId"]
    return ec2.create_network_interface(
        SubnetId=subnet_id,
        Groups=[group_id],
        Description=f"Bowtie controller {name}",
        TagSpecifications=_tags(name, "network-interface", dep_id),
    )["NetworkInterface"]["NetworkInterfaceId"]


def console_output(
    sess: boto3.Session, name: str, instance_id: str, dep_id: str | None = None, zone: str | None = None
) -> str:
    """What the instance has written to its serial console so far."""
    out = sess.client("ec2").get_console_output(InstanceId=instance_id, Latest=True)
    raw = out.get("Output") or ""
    try:
        return base64.b64decode(raw).decode("utf-8", "replace")
    except Exception:
        return raw


def _exists(call, **wanted) -> bool:
    try:
        found = call(**wanted)
    except ClientError as exc:
        if "NotFound" in exc.response["Error"]["Code"]:
            return False
        raise
    return any(found.get(key) for key in ("Reservations", "Addresses", "SecurityGroups"))


def leftovers(sess: boto3.Session, dep: dict) -> list[str]:
    """Which of the exact resources named in a deployment record still exist.
    Only looks."""
    ec2 = sess.client("ec2")
    left = []
    instance_id = dep.get("instance_id")
    if instance_id and _exists(
        ec2.describe_instances, InstanceIds=[instance_id],
        Filters=[{"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]}],
    ):
        left.append(f"instance {instance_id}")
    address = dep.get("address") or {}
    if address.get("id") and _exists(ec2.describe_addresses, AllocationIds=[address["id"]]):
        left.append(f"address {address.get('ip')} ({address['id']})")
    if dep.get("firewall") and _exists(ec2.describe_security_groups, GroupIds=[dep["firewall"]]):
        left.append(f"security group {dep['firewall']}")
    return left


def destroy(
    sess: boto3.Session, name: str, dep_id: str | None = None, zone: str | None = None, before_release=None,
    keep_address: bool = False,
) -> list[str]:
    """Remove what this deployment created: the resources carrying its own
    id. `before_release` is called just before the address is given up. With
    `keep_address` everything else goes and the address stays reserved to
    this account, attached to nothing."""
    ec2 = sess.client("ec2")
    removed: list[str] = []
    addresses = ec2.describe_addresses(Filters=[_tag_filter(name, dep_id)])["Addresses"]

    instance = find_instance(sess, name, dep_id)
    if instance:
        ec2.terminate_instances(InstanceIds=[instance["InstanceId"]])
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=[instance["InstanceId"]], WaiterConfig={"Delay": 5, "MaxAttempts": 60}
        )
        removed.append(f"instance {instance['InstanceId']}")

    for address in addresses:
        if not _ours(address, name, dep_id):
            continue
        if before_release and not keep_address:
            before_release()
        if address.get("AssociationId"):
            ec2.disassociate_address(AssociationId=address["AssociationId"])
        if keep_address:
            continue
        ec2.release_address(AllocationId=address["AllocationId"])
        removed.append(f"address {address['PublicIp']}")

    # The interface was made before the instance, so it outlives it.
    for interface in ec2.describe_network_interfaces(Filters=[_tag_filter(name, dep_id)])["NetworkInterfaces"]:
        if not _ours(interface, name, dep_id):
            continue
        for attempt in range(12):
            try:
                ec2.delete_network_interface(NetworkInterfaceId=interface["NetworkInterfaceId"])
                break
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 11:
                    raise
                time.sleep(5)  # still detaching from the terminated instance

    for group in ec2.describe_security_groups(Filters=[_tag_filter(name, dep_id)])["SecurityGroups"]:
        if not _ours(group, name, dep_id):
            continue
        for attempt in range(12):
            try:
                ec2.delete_security_group(GroupId=group["GroupId"])
                removed.append(f"security group {group['GroupId']}")
                break
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 11:
                    raise
                time.sleep(5)
    return removed
