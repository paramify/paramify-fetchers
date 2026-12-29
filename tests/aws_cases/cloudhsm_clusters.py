from tests.aws_parity import case, on

CLUSTERS, BACKUPS = ("cloudhsmv2", "describe_clusters"), ("cloudhsmv2", "describe_backups")
ZONE = "us-gov-west-1"
CERTIFICATE = "-----BEGIN CERTIFICATE-----EXAMPLE"


def hsm(ident: str, zone: str = "", state: str = "ACTIVE", **extra) -> dict:
    return {"HsmId": ident, "State": state, **({"AvailabilityZone": ZONE + zone} if zone else {}), **extra}


def cluster(ident: str, **extra) -> dict:
    return {"ClusterId": ident, **extra}


def backup(ident: str, cluster_id: str, created: str = "", state: str = "READY", **extra) -> dict:
    return {"BackupId": ident, "ClusterId": cluster_id, "BackupState": state,
            **({"CreateTimestamp": created} if created else {}), **extra}


FULL = cluster(
    "cluster-b", State="ACTIVE", StateMessage="Cluster is active.", HsmType="hsm2m.medium", Mode="FIPS", VpcId="vpc-1",
    SubnetMapping={ZONE + "b": "subnet-b", ZONE + "a": "subnet-a"}, SecurityGroup="sg-1", NetworkType="DUALSTACK",
    CreateTimestamp="2026-01-02T03:04:05.123000-07:00", BackupPolicy="DEFAULT",
    BackupRetentionPolicy={"Type": "DAYS", "Value": "90"}, SourceBackupId="backup-0", PreCoPassword="example-password",
    Certificates={"ClusterCsr": CERTIFICATE, "HsmCertificate": "", "AwsHardwareCertificate": CERTIFICATE},
    TagList=[{"Key": "env", "Value": "prod"}],
    Hsms=[hsm("hsm-1", "b", EniId="eni-1", EniIp="10.0.0.1", EniIpV6="2001:db8::1", SubnetId="subnet-b", StateMessage="Up"),
          hsm("hsm-2", "a"), hsm("hsm-3", "a"), hsm("hsm-4", "c", "DEGRADED"), hsm("hsm-5")])
ONE_ZONE = cluster("cluster-a", State="DEGRADED", Hsms=[hsm("hsm-6", "a"), hsm("hsm-7", "b", "DELETED")],
                   Certificates={"ManufacturerHardwareCertificate": CERTIFICATE, "ClusterCertificate": CERTIFICATE})
BARE = cluster("cluster-c", BackupRetentionPolicy={"Type": "DAYS"})
# Newest first is by instant: -07:00 reads earlier than it is. Equal times fall back
# to the ID, and a backup without a time is the oldest.
MANY = [backup(f"backup-{n:02d}", "cluster-b", f"2026-11-{n:02d}T12:00:00+00:00", NeverExpires=False) for n in range(1, 10)]
LATE = [backup("backup-mst", "cluster-b", "2026-11-09T20:00:00-07:00", "PENDING_DELETION", NeverExpires=True,
               DeleteTimestamp="2026-12-05T00:00:00+00:00"),
        backup("backup-tie-a", "cluster-b", "2026-11-10T02:00:00.900000+00:00"),
        backup("backup-tie-b", "cluster-b", "2026-11-10T02:00:00.100000+00:00"), backup("backup-undated", "cluster-b")]
ALL_BACKUPS = on(*BACKUPS, {"Backups": [*MANY[4:], *LATE]}, {"Backups": [*MANY[:4], backup("backup-x", "cluster-a", state="DELETED"),
                                                                       backup("backup-other", "cluster-zz")]},
                 when={"Filters": {"clusterIds": ["cluster-a", "cluster-b", "cluster-c"]}})
ALL_CLUSTERS = on(*CLUSTERS, {"Clusters": [FULL, BARE]}, {"Clusters": [ONE_ZONE]})
UNREACHABLE = on(*CLUSTERS, error="EndpointConnectionError")


def offered(name: str, *pages: list, **extra) -> dict:
    path = f"/aws/service/global-infrastructure/services/{name}/regions"
    return on("ssm", "get_parameters_by_path", *({"Parameters": [{"Name": f"{path}/{r}", "Value": r} for r in page]} for page in pages),
              when={"Path": path}, **extra)


CASES = {
    "empty": case(on(*CLUSTERS, {"Clusters": []})),
    # An answer without the list is not an empty list.
    "no_clusters_key": case(on(*CLUSTERS, {})),
    "no_backups_key": case(ALL_CLUSTERS, on(*BACKUPS, {})),
    "populated": case(ALL_CLUSTERS, ALL_BACKUPS),
    "no_backups": case(on(*CLUSTERS, {"Clusters": [BARE]}), on(*BACKUPS, {"Backups": []})),
    "clusters_denied": case(on(*CLUSTERS, error="AccessDeniedException")),
    "clusters_second_page_fails": case(on(*CLUSTERS, {"Clusters": [FULL]}, error="ThrottlingException", on_page=1)),
    "backups_denied": case(ALL_CLUSTERS, on(*BACKUPS, error="AccessDeniedException")),
    "backups_second_page_fails": case(ALL_CLUSTERS, on(*BACKUPS, {"Backups": MANY}, error="ThrottlingException", on_page=1)),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*CLUSTERS, error="ExpiredToken")),
    # AWS does not offer CloudHSM in the region: evidence, not a failure.
    "unsupported": case(UNREACHABLE, offered("cloudhsmv2", ["us-east-1"], ["eu-west-1"]), offered("cloudhsm", [])),
    "unsupported_listed_as_cloudhsm": case(UNREACHABLE, offered("cloudhsmv2", [], error="AccessDeniedException"),
                                           offered("cloudhsm", ["us-east-1"])),
    # The endpoint's failure is not the cause of the other failure.
    "unsupported_and_no_identity": case(on("sts", "get_caller_identity", error="InvalidInput"), UNREACHABLE,
                                        offered("cloudhsmv2", ["us-east-1"]), offered("cloudhsm", [], error="AccessDeniedException")),
    "unreachable_but_offered": case(UNREACHABLE, offered("cloudhsmv2", ["us-east-1", ZONE])),
    "unreachable_but_offered_as_cloudhsm": case(UNREACHABLE, offered("cloudhsmv2", ["us-east-1"]), offered("cloudhsm", [ZONE])),
    "unreachable_and_no_list": case(UNREACHABLE, offered("cloudhsmv2", []), offered("cloudhsm", [])),
    # The lookup's own error is not the cause either.
    "unreachable_and_lists_denied": case(UNREACHABLE, offered("cloudhsmv2", [], error="AccessDeniedException"),
                                         offered("cloudhsm", [], error="AccessDeniedException")),
    "no_region": case(region=""),
}
