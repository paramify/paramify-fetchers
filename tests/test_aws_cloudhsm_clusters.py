"""aws_cloudhsm_clusters records each CloudHSM cluster, its HSMs and its latest backups.

The cluster ids must stay exactly as AWS returns them, because a validator joins
them to cloud_hsm_cluster_id in the aws_kms_key_rotation evidence. A region
without CloudHSM is "unsupported", which is not a failure, and a call that fails
leaves its field null and fails the run. Each test runs the real fetcher against
the fake AWS in aws_fake.py.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_fake import FakeAws, on  # noqa: E402

REGION = "us-gov-west-1"
CLUSTERS, BACKUPS = ("cloudhsmv2", "describe_clusters"), ("cloudhsmv2", "describe_backups")
NO_ENDPOINT = 'Could not connect to the endpoint URL: "https://{}"'
CERTIFICATE = "-----BEGIN CERTIFICATE-----EXAMPLE-----END CERTIFICATE-----"
PRECO_PASSWORD = "example-preco-password"


def _hsm(hsm_id: str, az: str, subnet: str) -> dict:
    return {"AvailabilityZone": az, "ClusterId": "ignored", "SubnetId": subnet, "EniId": f"eni-{hsm_id}",
            "EniIp": "10.0.0.10", "HsmId": hsm_id, "State": "ACTIVE", "StateMessage": "HSM created."}


def _cluster(cluster_id: str, hsms: list[dict], **extra) -> dict:
    return {
        "ClusterId": cluster_id, "State": "ACTIVE", "StateMessage": "Cluster is active.",
        "HsmType": "hsm2m.medium", "Mode": "FIPS", "VpcId": "vpc-0example",
        "SubnetMapping": {f"{REGION}a": "subnet-0a", f"{REGION}b": "subnet-0b"},
        "SecurityGroup": "sg-0example", "NetworkType": "IPV4",
        "CreateTimestamp": "2026-01-02T03:04:05.123000-07:00",
        "BackupPolicy": "DEFAULT", "BackupRetentionPolicy": {"Type": "DAYS", "Value": "90"},
        "PreCoPassword": PRECO_PASSWORD,
        "Certificates": {"ClusterCsr": CERTIFICATE, "HsmCertificate": CERTIFICATE,
                         "AwsHardwareCertificate": CERTIFICATE, "ManufacturerHardwareCertificate": CERTIFICATE,
                         "ClusterCertificate": ""},
        "Hsms": hsms, **extra,
    }


MULTI_AZ = _cluster("cluster-1a23b4cdefg", [_hsm("hsm-aaaaaaaaaaa", f"{REGION}a", "subnet-0a"),
                                            _hsm("hsm-bbbbbbbbbbb", f"{REGION}b", "subnet-0b")])
SINGLE_AZ = _cluster("cluster-2z98y7xwvut", [_hsm("hsm-ccccccccccc", f"{REGION}a", "subnet-0a")],
                     SourceBackupId="backup-0example0000")
del SINGLE_AZ["Mode"]
NO_HSMS = _cluster("cluster-3noh5msyet0", [], State="UNINITIALIZED")
del NO_HSMS["Certificates"]


def _backup(backup_id: str, cluster_id: str, created: str, state: str = "READY", **extra) -> dict:
    return {"BackupId": backup_id, "BackupArn": f"arn:aws-us-gov:cloudhsm:{REGION}:111111111111:backup/{backup_id}",
            "BackupState": state, "ClusterId": cluster_id, "CreateTimestamp": created, "NeverExpires": False,
            "TagList": [], **extra}


# Twelve backups of MULTI_AZ, one hour apart. Every other one is printed with
# the offset -07:00, so a sort on the text would put them in the wrong order.
_START = datetime(2026, 12, 12, tzinfo=timezone.utc)
_MST = timezone(timedelta(hours=-7))
MULTI_AZ_BACKUPS = [
    _backup(f"backup-{n:011d}", MULTI_AZ["ClusterId"],
            (_START + timedelta(hours=n)).astimezone(_MST).isoformat() if n % 2
            else (_START + timedelta(hours=n, milliseconds=500)).isoformat(timespec="milliseconds"))
    for n in range(1, 13)
]
SINGLE_AZ_BACKUPS = [
    _backup("backup-single00001", SINGLE_AZ["ClusterId"], "2026-11-01T00:00:00+00:00",
            state="PENDING_DELETION", DeleteTimestamp="2026-12-01T00:00:00+00:00"),
    _backup("backup-single00002", SINGLE_AZ["ClusterId"], "2026-11-02T00:00:00+00:00", NeverExpires=True),
]


@pytest.fixture
def sent(monkeypatch):
    """Every request sent, each page of a list too: [operation, parameters]."""
    requests: list = []
    answer = FakeAws.answer

    def spy(fake, client, name, params):
        requests.append([name, dict(params)])
        return answer(fake, client, name, params)

    monkeypatch.setattr(FakeAws, "answer", spy)
    return requests


class Run:
    """One fetcher run, with the evidence it wrote."""

    def __init__(self, outcome: dict) -> None:
        self.exit, self.stderr, self.status = outcome["exit"], outcome["stderr"], outcome["failure"]
        self.requests = outcome["requests"]
        ((self.name, self.evidence),) = outcome["files"].items()
        self.metadata, self.summary = self.evidence["metadata"], self.evidence["summary"]

    def called(self, operation: str) -> bool:
        return any(request[1] == operation for request in self.requests)


def _run(tmp_path, *, cluster_pages=None, backup_pages=None, first=None, region=REGION, env=None) -> Run:
    cluster_pages = [[MULTI_AZ, SINGLE_AZ, NO_HSMS]] if cluster_pages is None else cluster_pages
    backup_pages = [MULTI_AZ_BACKUPS + SINGLE_AZ_BACKUPS] if backup_pages is None else backup_pages
    rules = [*(first or []), on(*CLUSTERS, *({"Clusters": page} for page in cluster_pages)),
             on(*BACKUPS, *({"Backups": page} for page in backup_pages))]
    return Run(aws_parity.run_python("cloudhsm_clusters", aws_parity.case(*rules, region=region, env=env), tmp_path))


def _by_id(run) -> dict:
    return {c["cluster_id"]: c for c in run.evidence["results"]}


def test_each_cluster_and_hsm_is_recorded_without_the_certificates(tmp_path, assert_summary_documented):
    run = _run(tmp_path)
    assert run.exit == 0, run.stderr
    assert run.name == f"aws_cloudhsm_clusters_ambient_{REGION}.json"
    assert run.evidence["service_status"] == "available"
    assert run.evidence["service_status_detail"] is None
    assert run.metadata["partial_failure"] is False and run.metadata["api_failures"] == []
    # Sorted by id, and each id exactly as AWS returns it.
    assert [c["cluster_id"] for c in run.evidence["results"]] == [
        "cluster-1a23b4cdefg", "cluster-2z98y7xwvut", "cluster-3noh5msyet0"]

    multi = _by_id(run)["cluster-1a23b4cdefg"]
    assert {k: v for k, v in multi.items() if k not in ("hsms", "backups")} == {
        "cluster_id": "cluster-1a23b4cdefg", "state": "ACTIVE", "state_message": "Cluster is active.",
        "hsm_type": "hsm2m.medium", "mode": "FIPS", "vpc_id": "vpc-0example",
        "subnet_mapping": {f"{REGION}a": "subnet-0a", f"{REGION}b": "subnet-0b"},
        "security_group": "sg-0example", "network_type": "IPV4",
        "create_timestamp": "2026-01-02T03:04:05.123000-07:00", "backup_policy": "DEFAULT",
        "backup_retention_policy": {"type": "DAYS", "value": "90"}, "source_backup_id": None,
        "certificates_present": {"cluster_csr": True, "hsm_certificate": True, "aws_hardware_certificate": True,
                                 "manufacturer_hardware_certificate": True, "cluster_certificate": False},
        "hsm_availability_zones": [f"{REGION}a", f"{REGION}b"],
    }
    assert multi["hsms"][0] == {
        "hsm_id": "hsm-aaaaaaaaaaa", "availability_zone": f"{REGION}a", "subnet_id": "subnet-0a",
        "eni_id": "eni-hsm-aaaaaaaaaaa", "eni_ip": "10.0.0.10", "eni_ipv6": None, "state": "ACTIVE",
        "state_message": "HSM created."}

    single = _by_id(run)["cluster-2z98y7xwvut"]
    assert single["mode"] is None
    assert single["source_backup_id"] == "backup-0example0000"
    empty = _by_id(run)["cluster-3noh5msyet0"]
    assert empty["hsms"] == [] and empty["hsm_availability_zones"] == []
    assert set(empty["certificates_present"].values()) == {False}

    written = json.dumps(run.evidence) + run.stderr
    assert "CERTIFICATE" not in written and PRECO_PASSWORD not in written

    assert run.summary == {"clusters": 3, "hsms": 3, "clusters_with_hsms_in_multiple_azs": 1}
    assert_summary_documented("aws/cloudhsm_clusters", run.summary)


@pytest.mark.parametrize("state", ["CREATE_IN_PROGRESS", "DEGRADED", "DELETE_IN_PROGRESS", "DELETED"])
def test_only_active_hsms_count_for_the_availability_zones(tmp_path, state):
    # The second HSM, the only one in zone b, does not work. The cluster then
    # has one working zone, but the evidence still lists both HSMs.
    down = _hsm("hsm-bbbbbbbbbbb", f"{REGION}b", "subnet-0b") | {"State": state, "StateMessage": "HSM is down."}
    cluster = _cluster("cluster-1a23b4cdefg", [_hsm("hsm-aaaaaaaaaaa", f"{REGION}a", "subnet-0a"), down])
    run = _run(tmp_path, cluster_pages=[[cluster]], backup_pages=[MULTI_AZ_BACKUPS])
    assert run.exit == 0, run.stderr
    (result,) = run.evidence["results"]
    assert [(h["hsm_id"], h["state"]) for h in result["hsms"]] == [
        ("hsm-aaaaaaaaaaa", "ACTIVE"), ("hsm-bbbbbbbbbbb", state)]
    assert result["hsm_availability_zones"] == [f"{REGION}a"]
    assert run.summary == {"clusters": 1, "hsms": 2, "clusters_with_hsms_in_multiple_azs": 0}


def test_backups_are_counted_and_the_newest_ten_are_kept(tmp_path, sent):
    run = _run(tmp_path)
    clusters = _by_id(run)
    backups = clusters["cluster-1a23b4cdefg"]["backups"]
    assert run.evidence["backups_per_cluster_limit"] == 10
    assert (backups["total"], backups["ready"]) == (12, 12)
    assert [b["backup_id"] for b in backups["latest"]] == [f"backup-{n:011d}" for n in range(12, 2, -1)]
    assert backups["latest"][0] == {"backup_id": "backup-00000000012", "backup_state": "READY",
                                    "create_timestamp": "2026-12-12T12:00:00.500000+00:00", "never_expires": False,
                                    "delete_timestamp": None}
    assert backups["latest"][1]["create_timestamp"] == "2026-12-12T04:00:00-07:00"

    single = clusters["cluster-2z98y7xwvut"]["backups"]
    assert (single["total"], single["ready"]) == (2, 1)
    assert [(b["backup_id"], b["never_expires"], b["delete_timestamp"]) for b in single["latest"]] == [
        ("backup-single00002", True, None), ("backup-single00001", False, "2026-12-01T00:00:00+00:00")]
    assert clusters["cluster-3noh5msyet0"]["backups"] == {"total": 0, "ready": 0, "latest": []}

    # One call for the backups of all clusters, filtered to the clusters found.
    (call,) = [parameters for name, parameters in sent if name == "DescribeBackups"]
    assert call["Filters"] == {
        "clusterIds": ["cluster-1a23b4cdefg", "cluster-2z98y7xwvut", "cluster-3noh5msyet0"]}


def test_no_clusters_is_an_empty_list_and_not_a_failure(tmp_path):
    run = _run(tmp_path, cluster_pages=[[]])
    assert run.exit == 0, run.stderr
    assert run.evidence["service_status"] == "available"
    assert run.evidence["results"] == []
    assert run.summary == {"clusters": 0, "hsms": 0, "clusters_with_hsms_in_multiple_azs": 0}
    assert not run.called("describe_backups")
    assert run.status is None


def test_every_page_of_clusters_and_backups_is_read(tmp_path, sent):
    run = _run(tmp_path, cluster_pages=[[MULTI_AZ], [SINGLE_AZ], [NO_HSMS]],
               backup_pages=[MULTI_AZ_BACKUPS[:5], MULTI_AZ_BACKUPS[5:], SINGLE_AZ_BACKUPS])
    assert run.exit == 0, run.stderr
    assert run.summary["clusters"] == 3
    assert _by_id(run)["cluster-1a23b4cdefg"]["backups"]["total"] == 12
    assert _by_id(run)["cluster-2z98y7xwvut"]["backups"]["total"] == 2
    assert [name for name, _ in sent].count("DescribeClusters") == 3
    assert [name for name, _ in sent].count("DescribeBackups") == 3


def test_denied_clusters_are_null_and_fail_the_run(tmp_path):
    run = _run(tmp_path, first=[on(*CLUSTERS, error="AccessDeniedException")])
    assert run.exit == 1
    assert run.evidence["service_status"] == "read_failed"
    assert run.evidence["results"] is None
    assert run.summary == {"clusters": None, "hsms": None, "clusters_with_hsms_in_multiple_azs": None}
    assert run.metadata["partial_failure"] is True
    (failure,) = run.metadata["api_failures"]
    assert (failure["operation"], failure["type"]) == ("cloudhsm:DescribeClusters", "not_authorized")
    assert run.status["code"] == "not_authorized"
    assert not run.called("describe_backups")


def test_a_failed_later_page_leaves_the_clusters_unread_not_short(tmp_path):
    run = _run(tmp_path, first=[on(*CLUSTERS, {"Clusters": [MULTI_AZ]}, error="ThrottlingException", on_page=1)])
    assert run.exit == 1
    assert run.evidence["results"] is None
    assert run.summary["clusters"] is None
    assert run.status["code"] == "rate_limited"


def test_a_repeated_page_token_fails_the_run(tmp_path, monkeypatch):
    answer = FakeAws.answer

    def loop(fake, client, name, params):
        body = answer(fake, client, name, {k: v for k, v in params.items() if k != "NextToken"})
        return body | {"NextToken": "tok1"} if name == "DescribeClusters" else body

    monkeypatch.setattr(FakeAws, "answer", loop)
    run = _run(tmp_path, cluster_pages=[[MULTI_AZ]])
    assert run.exit == 1
    assert run.evidence["results"] is None
    assert "same next token" in run.metadata["api_failures"][0]["message"]


def test_denied_backups_are_null_and_fail_the_run_but_keep_the_clusters(tmp_path):
    run = _run(tmp_path, first=[on(*BACKUPS, error="AccessDeniedException")])
    assert run.exit == 1
    assert run.evidence["service_status"] == "available"
    assert {c["cluster_id"]: c["backups"] for c in run.evidence["results"]} == {
        "cluster-1a23b4cdefg": None, "cluster-2z98y7xwvut": None, "cluster-3noh5msyet0": None}
    assert run.summary == {"clusters": 3, "hsms": 3, "clusters_with_hsms_in_multiple_azs": 1}
    (failure,) = run.metadata["api_failures"]
    assert (failure["operation"], failure["type"]) == ("cloudhsm:DescribeBackups", "not_authorized")
    assert run.status["code"] == "not_authorized"


OFFERED = ["us-gov-west-1", "us-gov-east-1", "us-east-1"]
NO_HSM_REGION = "ap-southeast-4"


def _offered(name: str, regions) -> dict:
    """The answer of the public SSM parameter that lists the regions that offer a service."""
    path = {"Path": f"/aws/service/global-infrastructure/services/{name}/regions"}
    if isinstance(regions, str):
        return on("ssm", "get_parameters_by_path", error=regions, when=path)
    return on("ssm", "get_parameters_by_path", {"Parameters": [{"Value": region} for region in regions]}, when=path)


@pytest.mark.parametrize("lists", [
    [_offered("cloudhsmv2", OFFERED), _offered("cloudhsm", [])],
    [_offered("cloudhsmv2", []), _offered("cloudhsm", OFFERED)],
    [_offered("cloudhsmv2", "AccessDeniedException"), _offered("cloudhsm", OFFERED)],
], ids=["listed-as-cloudhsmv2", "listed-as-cloudhsm", "one-list-unreadable"])
def test_a_region_without_cloudhsm_is_unsupported_and_not_a_failure(tmp_path, lists):
    run = _run(tmp_path, region=NO_HSM_REGION, first=[
        on(*CLUSTERS, error="EndpointConnectionError"), *lists])
    assert run.exit == 0, run.stderr
    assert run.evidence["service_status"] == "unsupported"
    assert run.evidence["service_status_detail"] == NO_ENDPOINT.format(f"cloudhsmv2.{NO_HSM_REGION}.amazonaws.com")
    assert run.evidence["results"] == []
    assert run.summary == {"clusters": 0, "hsms": 0, "clusters_with_hsms_in_multiple_azs": 0}
    assert run.metadata["partial_failure"] is False and run.metadata["api_failures"] == []
    assert run.status is None


@pytest.mark.parametrize("host, settings", [
    ("cloudhsmv2-fips.{}.amazonaws.com", ["FIPS"]), ("cloudhsmv2.{}.api.aws", ["DUALSTACK"]),
    ("cloudhsmv2-fips.{}.api.aws", ["FIPS", "DUALSTACK"]),
], ids=["fips", "dual-stack", "fips-dual-stack"])
def test_a_fips_or_dual_stack_endpoint_in_a_region_without_cloudhsm_is_unsupported(tmp_path, host, settings):
    run = _run(tmp_path, region=NO_HSM_REGION, first=[
        on(*CLUSTERS, error="EndpointConnectionError"), _offered("cloudhsmv2", OFFERED), _offered("cloudhsm", [])],
        env={f"AWS_USE_{setting}_ENDPOINT": "true" for setting in settings})
    assert run.exit == 0, run.stderr
    assert run.evidence["service_status"] == "unsupported"
    assert run.evidence["service_status_detail"] == NO_ENDPOINT.format(host.format(NO_HSM_REGION))
    assert run.evidence["results"] == []
    assert run.status is None


@pytest.mark.parametrize("first", [
    # AWS lists the region, so the endpoint should be there: the network is the cause.
    [on(*CLUSTERS, error="EndpointConnectionError"),
     _offered("cloudhsmv2", OFFERED), _offered("cloudhsm", [])],
    # The availability could not be read, so "not offered" is not confirmed.
    [on(*CLUSTERS, error="EndpointConnectionError"),
     _offered("cloudhsmv2", "AccessDeniedException"),
     _offered("cloudhsm", "AccessDeniedException")],
    # No list names the service at all.
    [on(*CLUSTERS, error="EndpointConnectionError"),
     _offered("cloudhsmv2", []), _offered("cloudhsm", [])],
    # The endpoint exists but did not answer in time.
    [on(*CLUSTERS, error="ConnectTimeout",
        message='Connect timeout on endpoint URL: "https://cloudhsmv2.us-gov-west-1.amazonaws.com/"')],
], ids=["region-is-listed", "availability-unreadable", "no-list", "connect-timeout"])
def test_an_unreachable_endpoint_is_a_failure_unless_aws_says_the_region_has_no_cloudhsm(tmp_path, first):
    run = _run(tmp_path, first=first)
    assert run.exit == 1
    assert run.evidence["service_status"] == "read_failed"
    assert run.evidence["results"] is None
    (failure,) = run.metadata["api_failures"]
    assert failure["operation"] == "cloudhsm:DescribeClusters"
    assert "endpoint URL" in failure["message"]
    # The availability lookup is not what failed, so it does not name the cause.
    assert run.status["code"] != "not_authorized"
