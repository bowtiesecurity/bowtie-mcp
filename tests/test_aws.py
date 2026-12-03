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
