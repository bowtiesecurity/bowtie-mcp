"""What is asked of AWS when a deployment is made again after stopping part-way."""

import pytest
from botocore.exceptions import ClientError

from bowtie_mcp import aws

DEP_ID = "0123456789abcdef0123456789abcdef"


class Ec2:
    def __init__(self, groups=(), present=()):
        self.groups, self.present, self.asked, self.made = list(groups), set(present), [], 0

    def describe_security_groups(self, Filters):
        return {"SecurityGroups": self.groups}

    def create_security_group(self, **kwargs):
        self.made += 1
        return {"GroupId": "sg-new"}

    def authorize_security_group_ingress(self, GroupId, IpPermissions):
        (rule,) = IpPermissions
        port = rule["FromPort"]
        self.asked.append((GroupId, rule["IpProtocol"], port))
        if port in self.present:
            raise ClientError({"Error": {"Code": "InvalidPermission.Duplicate", "Message": "exists"}}, "Authorize")
        if port == "denied":
            raise ClientError({"Error": {"Code": "UnauthorizedOperation", "Message": "no"}}, "Authorize")
        self.present.add(port)


class Session:
    def __init__(self, ec2):
        self.ec2 = ec2

    def client(self, service):
        assert service == "ec2"
        return self.ec2


def test_a_new_firewall_group_gets_its_web_rules_and_not_the_tunnel():
    ec2 = Ec2()
    assert aws.ensure_firewall(Session(ec2), "acme", {"vpc_id": "vpc-1"}, DEP_ID) == "sg-new"
    assert ec2.asked == [("sg-new", "tcp", 443), ("sg-new", "tcp", 80)]


@pytest.mark.parametrize("present", [set(), {443}, {443, 80}])
def test_a_group_left_by_an_attempt_that_stopped_early_is_given_the_rules_it_lacks(present):
    ec2 = Ec2(groups=[{"GroupId": "sg-old"}], present=present)
    assert aws.ensure_firewall(Session(ec2), "acme", {"vpc_id": "vpc-1"}, DEP_ID) == "sg-old"
    assert ec2.made == 0 and ec2.present == {443, 80}
    assert not [asked for asked in ec2.asked if asked[1] == "udp"]  # the tunnel still opens only later


def test_a_rule_that_cannot_be_added_stops_the_deployment():
    ec2 = Ec2(groups=[{"GroupId": "sg-old"}])
    ec2.authorize_security_group_ingress = lambda **kwargs: (_ for _ in ()).throw(
        ClientError({"Error": {"Code": "UnauthorizedOperation", "Message": "no"}}, "Authorize"))
    with pytest.raises(ClientError):
        aws.ensure_firewall(Session(ec2), "acme", {"vpc_id": "vpc-1"}, DEP_ID)


# -- removing everything but the address ---------------------------------------------------


class Teardown:
    """What a deployment left in the account: an address attached to an interface, and a security group."""

    def __init__(self):
        tags = [{"Key": aws.ID_TAG, "Value": DEP_ID}]
        self.addresses = [{"AllocationId": "eipalloc-1", "PublicIp": "203.0.113.10", "AssociationId": "eipassoc-1", "Tags": tags}]
        self.interfaces = [{"NetworkInterfaceId": "eni-1", "TagSet": tags}]
        self.groups = [{"GroupId": "sg-1", "Tags": tags}]
        self.did = []

    def describe_addresses(self, Filters):
        return {"Addresses": self.addresses}

    def describe_instances(self, Filters):
        return {"Reservations": []}

    def disassociate_address(self, AssociationId):
        self.did.append(("detach", AssociationId))
        self.addresses[0].pop("AssociationId")

    def release_address(self, AllocationId):
        self.did.append(("release", AllocationId))
        self.addresses.clear()

    def describe_network_interfaces(self, Filters):
        return {"NetworkInterfaces": self.interfaces}

    def delete_network_interface(self, NetworkInterfaceId):
        self.did.append(("interface", NetworkInterfaceId))
        self.interfaces.clear()

    def describe_security_groups(self, Filters):
        return {"SecurityGroups": self.groups}

    def delete_security_group(self, GroupId):
        self.did.append(("group", GroupId))
        self.groups.clear()


def test_everything_but_the_address_can_be_removed_and_the_address_released_later():
    ec2 = Teardown()
    waited = []
    removed = aws.destroy(Session(ec2), "acme", DEP_ID, keep_address=True, before_release=lambda: waited.append(True))
    assert removed == ["security group sg-1"]
    assert ("release", "eipalloc-1") not in ec2.did and ec2.addresses  # still reserved to this account
    assert ec2.did == [("detach", "eipassoc-1"), ("interface", "eni-1"), ("group", "sg-1")] and waited == []
    # later, when the name can no longer lead to it
    removed = aws.destroy(Session(ec2), "acme", DEP_ID, before_release=lambda: waited.append(True))
    assert removed == ["address 203.0.113.10"] and ec2.did[-1] == ("release", "eipalloc-1") and waited == [True]


# -- a subnet a Controller can be reached in ---------------------------------------------------


class Routes:
    def __init__(self, own=None, main=None):
        self.own, self.main = own, main

    def describe_route_tables(self, Filters):
        names = {f["Name"] for f in Filters}
        table = self.own if "association.subnet-id" in names else self.main
        return {"RouteTables": [{"Routes": table}] if table is not None else []}


SUBNET = {"SubnetId": "subnet-1", "VpcId": "vpc-1"}
LOCAL = {"DestinationCidrBlock": "172.31.0.0/16", "GatewayId": "local", "State": "active"}


@pytest.mark.parametrize("own, main, reaches", [
    (None, [LOCAL, {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-1", "State": "active"}], True),
    ([LOCAL, {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-1", "State": "active"}], [LOCAL], True),
    # What the lab account's default network in us-east-2 had: its NAT gateway deleted, the route left behind.
    (None, [LOCAL, {"DestinationCidrBlock": "0.0.0.0/0", "NatGatewayId": "nat-1", "State": "blackhole"}], False),
    (None, [LOCAL, {"DestinationCidrBlock": "0.0.0.0/0", "NatGatewayId": "nat-1", "State": "active"}], False),
    (None, [LOCAL, {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-1", "State": "blackhole"}], False),
    ([LOCAL], [LOCAL, {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-1", "State": "active"}], False),
    (None, [LOCAL], False),
])
def test_a_controller_is_placed_only_where_the_internet_can_reach_it(own, main, reaches):
    assert aws.reaches_internet(Routes(own, main), SUBNET) is reaches
