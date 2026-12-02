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

BOWTIE_ACCOUNT = "055761336000"
TAG_KEY = "bowtie-mcp:deployment"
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
    return {
        "vpc_id": subnet["VpcId"],
        "cidr": vpc["CidrBlock"],
        "subnet": subnet["SubnetId"],
        "zone": subnet["AvailabilityZone"],
    }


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


def _tags(name: str, kind: str) -> list[dict]:
    return [
        {
            "ResourceType": kind,
            "Tags": [
                {"Key": TAG_KEY, "Value": name},
                {"Key": "Name", "Value": f"bowtie-{name}"},
            ],
        }
    ]


def _tag_filter(name: str) -> dict:
    return {"Name": f"tag:{TAG_KEY}", "Values": [name]}


def plan_lines(dep: dict) -> list[str]:
    return [
        f"1 EC2 instance ({dep['instance_type']}, {DISK_GB} GB encrypted disk) from Bowtie's public "
        f"image {dep['image']['name']} in {dep['region']}, subnet {dep['network']['subnet']}",
        "1 Elastic IP address",
        "1 security group open to the internet on TCP 443, UDP 443 and TCP 80",
    ]


def ensure_firewall(sess: boto3.Session, name: str, net: dict) -> str:
    vpc_id = net["vpc_id"]
    ec2 = sess.client("ec2")
    found = ec2.describe_security_groups(Filters=[_tag_filter(name)])["SecurityGroups"]
    if found:
        return found[0]["GroupId"]
    group_id = ec2.create_security_group(
        GroupName=f"bowtie-{name}",
        Description=f"Bowtie controller {name}: HTTPS, tunnel and certificate checks",
        VpcId=vpc_id,
        TagSpecifications=_tags(name, "security-group"),
    )["GroupId"]
    everyone = [{"CidrIp": "0.0.0.0/0"}]
    ec2.authorize_security_group_ingress(
        GroupId=group_id,
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": everyone},
            {"IpProtocol": "udp", "FromPort": 443, "ToPort": 443, "IpRanges": everyone},
            {"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "IpRanges": everyone},
        ],
    )
    return group_id


def ensure_address(sess: boto3.Session, name: str) -> dict:
    ec2 = sess.client("ec2")
    found = ec2.describe_addresses(Filters=[_tag_filter(name)])["Addresses"]
    if found:
        return {"id": found[0]["AllocationId"], "ip": found[0]["PublicIp"]}
    made = ec2.allocate_address(Domain="vpc", TagSpecifications=_tags(name, "elastic-ip"))
    return {"id": made["AllocationId"], "ip": made["PublicIp"]}


def upsert_record(sess: boto3.Session, zone_id: str, hostname: str, ip: str) -> None:
    r53 = sess.client("route53")
    change = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={
            "Comment": "Bowtie controller endpoint (bowtie-mcp)",
            "Changes": [
                {
                    "Action": "UPSERT",
                    "ResourceRecordSet": {
                        "Name": hostname,
                        "Type": "A",
                        "TTL": 60,
                        "ResourceRecords": [{"Value": ip}],
                    },
                }
            ],
        },
    )["ChangeInfo"]
    r53.get_waiter("resource_record_sets_changed").wait(
        Id=change["Id"], WaiterConfig={"Delay": 5, "MaxAttempts": 24}
    )


def delete_record(sess: boto3.Session, zone_id: str, hostname: str, ip: str) -> bool:
    """Remove the record only if it still points at our address."""
    r53 = sess.client("route53")
    fqdn = hostname.rstrip(".") + "."
    found = r53.list_resource_record_sets(
        HostedZoneId=zone_id, StartRecordName=fqdn, StartRecordType="A", MaxItems="1"
    )["ResourceRecordSets"]
    for record in found:
        values = [r["Value"] for r in record.get("ResourceRecords", [])]
        if record["Name"] == fqdn and record["Type"] == "A" and values == [ip]:
            r53.change_resource_record_sets(
                HostedZoneId=zone_id,
                ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": record}]},
            )
            return True
    return False


def find_instance(sess: boto3.Session, name: str) -> dict | None:
    found = sess.client("ec2").describe_instances(
        Filters=[
            _tag_filter(name),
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
) -> str:
    """Start the controller on its reserved address. Safe to call again.

    The address is attached to a network interface before the instance
    exists, so the controller has its final public address from its first
    outbound packet. The bowtie.direct option registers whatever address the
    controller first sees itself coming from, and never corrects it."""
    ec2 = sess.client("ec2")
    existing = find_instance(sess, name)
    if existing:
        instance_id = existing["InstanceId"]
    else:
        interface_id = _ensure_interface(sess, name, net["subnet"], firewall_id)
        ec2.associate_address(
            AllocationId=address["id"], NetworkInterfaceId=interface_id, AllowReassociation=True
        )
        instance_id = ec2.run_instances(
            ImageId=image["id"],
            InstanceType=instance_type,
            MinCount=1,
            MaxCount=1,
            NetworkInterfaces=[{"NetworkInterfaceId": interface_id, "DeviceIndex": 0}],
            UserData=user_data,
            BlockDeviceMappings=[
                {
                    "DeviceName": image["root_device"],
                    "Ebs": {"VolumeSize": DISK_GB, "VolumeType": "gp3", "Encrypted": True},
                }
            ],
            TagSpecifications=_tags(name, "instance") + _tags(name, "volume"),
        )["Instances"][0]["InstanceId"]
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 3, "MaxAttempts": 40}
    )
    return instance_id


def _ensure_interface(sess: boto3.Session, name: str, subnet_id: str, group_id: str) -> str:
    ec2 = sess.client("ec2")
    found = ec2.describe_network_interfaces(Filters=[_tag_filter(name)])["NetworkInterfaces"]
    if found:
        return found[0]["NetworkInterfaceId"]
    return ec2.create_network_interface(
        SubnetId=subnet_id,
        Groups=[group_id],
        Description=f"Bowtie controller {name}",
        TagSpecifications=_tags(name, "network-interface"),
    )["NetworkInterface"]["NetworkInterfaceId"]


def console_output(sess: boto3.Session, name: str, instance_id: str) -> str:
    """What the instance has written to its serial console so far."""
    out = sess.client("ec2").get_console_output(InstanceId=instance_id, Latest=True)
    raw = out.get("Output") or ""
    try:
        return base64.b64decode(raw).decode("utf-8", "replace")
    except Exception:
        return raw


def destroy(sess: boto3.Session, name: str, dns: dict | None = None) -> list[str]:
    """Remove everything tagged for this deployment. Returns what was removed."""
    ec2 = sess.client("ec2")
    removed: list[str] = []

    instance = find_instance(sess, name)
    if instance:
        ec2.terminate_instances(InstanceIds=[instance["InstanceId"]])
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=[instance["InstanceId"]], WaiterConfig={"Delay": 5, "MaxAttempts": 60}
        )
        removed.append(f"instance {instance['InstanceId']}")

    addresses = ec2.describe_addresses(Filters=[_tag_filter(name)])["Addresses"]
    for address in addresses:
        if dns and dns.get("zone_id"):
            if delete_record(sess, dns["zone_id"], dns["hostname"], address["PublicIp"]):
                removed.append(f"DNS record {dns['hostname']}")
        if address.get("AssociationId"):
            ec2.disassociate_address(AssociationId=address["AssociationId"])
        ec2.release_address(AllocationId=address["AllocationId"])
        removed.append(f"address {address['PublicIp']}")

    # The interface was made before the instance, so it outlives it.
    for interface in ec2.describe_network_interfaces(Filters=[_tag_filter(name)])["NetworkInterfaces"]:
        for attempt in range(12):
            try:
                ec2.delete_network_interface(NetworkInterfaceId=interface["NetworkInterfaceId"])
                break
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 11:
                    raise
                time.sleep(5)  # still detaching from the terminated instance

    for group in ec2.describe_security_groups(Filters=[_tag_filter(name)])["SecurityGroups"]:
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
