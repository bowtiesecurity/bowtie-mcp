"""The DNS record a deployment makes, as Route 53 and Cloud DNS hold it:
what counts as an ordinary record, and what removing one reports back."""

import pytest

from bowtie_mcp import aws, gcp

NAME, IP = "bowtie.example.com", "203.0.113.10"


def _a(values=(IP,), ttl=60, **extra):
    return {"Name": NAME + ".", "Type": "A", "TTL": ttl, "ResourceRecords": [{"Value": v} for v in values], **extra}


class Route53:
    """The zone's records in the order Route 53 lists them, a page at a time."""

    def __init__(self, records, page=100):
        self.records, self.page, self.asked, self.changes, self.status = list(records), page, [], [], ["INSYNC"]

    def list_resource_record_sets(self, HostedZoneId, MaxItems, StartRecordName, StartRecordType, StartRecordIdentifier=None):
        self.asked.append((StartRecordName, StartRecordType, StartRecordIdentifier))
        start = 0
        if StartRecordIdentifier is not None:
            start = next(i for i, r in enumerate(self.records) if r.get("SetIdentifier") == StartRecordIdentifier)
        elif self.asked[:-1]:
            start = next(i for i, r in enumerate(self.records) if (r["Name"], r["Type"]) == (StartRecordName, StartRecordType))
        rows = self.records[start:start + self.page]
        more = self.records[start + self.page:start + self.page + 1]
        answer = {"ResourceRecordSets": rows, "IsTruncated": bool(more)}
        if more:
            answer.update(NextRecordName=more[0]["Name"], NextRecordType=more[0]["Type"])
            if "SetIdentifier" in more[0]:
                answer["NextRecordIdentifier"] = more[0]["SetIdentifier"]
        return answer

    def change_resource_record_sets(self, HostedZoneId, ChangeBatch):
        self.changes.append(ChangeBatch)
        return {"ChangeInfo": {"Id": "/change/C123", "Status": "PENDING"}}

    def get_change(self, Id):
        self.asked.append(("change", Id))
        return {"ChangeInfo": {"Id": Id, "Status": self.status.pop(0) if len(self.status) > 1 else self.status[0]}}


class Session:
    def __init__(self, r53):
        self.r53 = r53

    def client(self, service):
        assert service == "route53"
        return self.r53


OTHER_NAME = {"Name": "zzz.example.com.", "Type": "A", "TTL": 300, "ResourceRecords": [{"Value": "198.51.100.1"}]}
AAAA = {"Name": NAME + ".", "Type": "AAAA", "TTL": 60, "ResourceRecords": [{"Value": "2001:db8::1"}]}


@pytest.mark.parametrize("records, expected", [
    ([], {"layout": "none"}),
    ([OTHER_NAME], {"layout": "none"}),
    ([AAAA, OTHER_NAME], {"layout": "none"}),
    ([_a(), AAAA, OTHER_NAME], {"layout": "plain", "values": [IP], "ttl": 60}),
    ([_a(ttl=86400)], {"layout": "plain", "values": [IP], "ttl": 86400}),
    ([_a((IP, "198.51.100.7"))], {"layout": "plain", "values": [IP, "198.51.100.7"], "ttl": 60}),
    # Several record sets under the one name: Route 53 answers with one or another of them.
    ([_a(SetIdentifier="blue", Weight=1), _a(("198.51.100.7",), SetIdentifier="green", Weight=1)], {"layout": "other"}),
    ([_a(SetIdentifier="only", Weight=1)], {"layout": "other"}),
    ([_a(SetIdentifier="eu", Region="eu-west-1")], {"layout": "other"}),
    ([_a(SetIdentifier="primary", Failover="PRIMARY", HealthCheckId="abc")], {"layout": "other"}),
    # An alias has no values and no lifetime of its own.
    ([{"Name": NAME + ".", "Type": "A", "AliasTarget": {"DNSName": "x.elb.amazonaws.com.", "HostedZoneId": "Z", "EvaluateTargetHealth": False}}],
     {"layout": "other"}),
])
def test_what_route_53_holds_for_the_name(records, expected):
    assert aws.record_state(Session(Route53(records)), "Z1", NAME) == expected


def test_record_sets_that_share_the_name_are_all_read_however_the_listing_is_paged():
    weighted = [_a((f"198.51.100.{n}",), SetIdentifier=f"set-{n}", Weight=1) for n in range(5)]
    r53 = Route53([*weighted, AAAA, OTHER_NAME], page=2)
    assert len(aws._records(r53, "Z1", NAME)) == 5
    assert r53.asked[0] == (NAME + ".", "A", None) and r53.asked[1][2] == "set-2"   # carried on from where the page ended


def test_removing_the_record_reports_route_53s_reference_and_the_lifetime_it_had():
    r53 = Route53([_a(ttl=900)])
    assert aws.delete_record(Session(r53), "Z1", NAME, IP) == {"change_id": "/change/C123", "ttl": 900}
    assert r53.changes == [{"Changes": [{"Action": "DELETE", "ResourceRecordSet": _a(ttl=900)}]}]


@pytest.mark.parametrize("records", [
    [],
    [_a(("198.51.100.7",))],                    # points somewhere else now
    [_a((IP, "198.51.100.7"))],                 # ours and another: someone edited it
    [_a(SetIdentifier="only", Weight=1)],       # no longer an ordinary record
    [_a(SetIdentifier="a", Weight=1), _a(SetIdentifier="b", Weight=1)],
])
def test_a_record_that_is_no_longer_exactly_ours_is_left_alone(records):
    r53 = Route53(records)
    assert aws.delete_record(Session(r53), "Z1", NAME, IP) is None and r53.changes == []


def test_a_new_record_is_refused_when_the_name_is_already_taken_in_any_form():
    for taken in ([_a(("198.51.100.7",))], [_a(SetIdentifier="only", Weight=1)]):
        r53 = Route53(taken)
        with pytest.raises(aws.AwsError, match="already has an A record"):
            aws.create_record(Session(r53), "Z1", NAME, IP)
        assert r53.changes == []
    assert aws.create_record(Session(Route53([_a()])), "Z1", NAME, IP) is False   # already the user's own, pointing here


def test_a_removal_counts_only_when_route_53_reports_it_on_all_its_servers(monkeypatch):
    monkeypatch.setattr(aws.time, "sleep", lambda seconds: None)
    r53 = Route53([])
    r53.status = ["PENDING", "PENDING", "INSYNC"]
    assert aws.change_done(Session(r53), "Z1", "/change/C123") is True
    assert r53.asked == [("change", "/change/C123")] * 3
    r53.status = ["PENDING"]
    assert aws.change_done(Session(r53), "Z1", "/change/C123", wait_seconds=0) is False


# -- Cloud DNS ---------------------------------------------------------------------------


class Project:
    project = "acme-prod"

    def __init__(self, sets=(), status=("done",)):
        self.sets, self.status, self.calls = list(sets), list(status), []

    def call(self, method, url, body=None, ok_missing=False):
        self.calls.append((method, url, body))
        if "/rrsets" in url:
            return {"rrsets": self.sets}
        if method == "POST" and url.endswith("/changes"):
            return {"id": "17", "status": "pending"}
        if "/changes/" in url:
            return {"id": url.rsplit("/", 1)[1], "status": self.status.pop(0) if len(self.status) > 1 else self.status[0]}
        raise AssertionError(url)


def _rr(values=(IP,), ttl=60, **extra):
    return {"name": NAME + ".", "type": "A", "ttl": ttl, "rrdatas": list(values), **extra}


@pytest.mark.parametrize("sets, expected", [
    ([], {"layout": "none"}),
    ([_rr()], {"layout": "plain", "values": [IP], "ttl": 60}),
    ([_rr(ttl=7200)], {"layout": "plain", "values": [IP], "ttl": 7200}),
    ([{"name": NAME + ".", "type": "A", "ttl": 60, "routingPolicy": {"wrr": {"items": []}}}], {"layout": "other"}),
    ([_rr(routingPolicy={"geo": {"items": []}})], {"layout": "other"}),
    ([_rr(), _rr(("198.51.100.7",))], {"layout": "other"}),
])
def test_what_cloud_dns_holds_for_the_name(sets, expected):
    assert gcp.record_state(Project(sets), "zone-1", NAME) == expected


def test_removing_the_record_reports_cloud_dns_reference_and_the_lifetime_it_had():
    project = Project([_rr(ttl=600)])
    assert gcp.delete_record(project, "zone-1", NAME, IP) == {"change_id": "17", "ttl": 600}
    assert project.calls[-1][2] == {"deletions": [_rr(ttl=600)]}
    for changed in ([_rr(("198.51.100.7",))], [_rr(routingPolicy={"wrr": {}})], []):
        project = Project(changed)
        assert gcp.delete_record(project, "zone-1", NAME, IP) is None
        assert not [call for call in project.calls if call[0] == "POST"]


def test_cloud_dns_is_asked_about_the_change_by_its_reference(monkeypatch):
    monkeypatch.setattr(gcp.time, "sleep", lambda seconds: None)
    project = Project(status=["pending", "done"])
    assert gcp.change_done(project, "zone-1", "17") is True
    assert project.calls[0][1].endswith("/projects/acme-prod/managedZones/zone-1/changes/17")
    assert gcp.change_done(Project(status=["pending"]), "zone-1", "17", wait_seconds=0) is False
    with pytest.raises(gcp.GcpError, match="not in the form"):
        gcp.change_done(Project(), "zone-1", "17/../../x")
    # "done" there means sent, not served everywhere: only Route 53 says when a removal is complete
    assert gcp.CONFIRMS_REMOVAL is False and aws.CONFIRMS_REMOVAL is True
