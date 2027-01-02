import json

from tests.aws_parity import case, on

SINCE_BASH = "the support status is read as AWS sends it; what was not read is null, not empty"

CLUSTERS, CLUSTER, CALENDAR = ("eks", "list_clusters"), ("eks", "describe_cluster"), ("eks", "describe_cluster_versions")


def cluster(name: str, version: str = "", **extra) -> dict:
    return on(*CLUSTER, {"cluster": {"name": name, **({"version": version} if version else {}), **extra}}, when={"name": name})


def entry(version: str, status: str = "STANDARD_SUPPORT", ends: str = "2027-06-01", **extra) -> dict:
    return {"clusterVersion": version, "status": status, "endOfStandardSupportDate": f"{ends}T00:00:00+00:00",
            "endOfExtendedSupportDate": "2028-06-01T00:00:00+00:00", "releaseDate": "2026-01-10T18:00:00+00:00", **extra}


RULES = [
    on(*CLUSTERS, {"clusters": ["newest", "zeta", "behind"]},
       {"clusters": ["soon", "edge", "ended", "unknown", "dateless", "extended", "bare"]}),
    cluster("newest", "1.32", platformVersion="eks.12", status="ACTIVE"), cluster("zeta", "1.31", status="UPDATING"),
    cluster("behind", "1.31"), cluster("soon", "1.30"), cluster("edge", "1.27"), cluster("ended", "1.26"), cluster("unknown", "1.99"),
    cluster("dateless", "1.29"), cluster("extended", "1.28"), cluster("bare"),
]
VERSIONS = on(*CALENDAR, {"clusterVersions": [
    entry("1.9"), entry("1.32", releaseDate="2026-11-01T12:00:01+00:00"), entry("1.31", ends="2027-03-01")]}, {"clusterVersions": [
        # 59 days and 23 hours, exactly 60 days, and a date gone by.
        {**entry("1.30"), "endOfStandardSupportDate": "2027-01-30T11:00:00+00:00"},
        {**entry("1.27"), "endOfStandardSupportDate": "2027-01-30T12:00:00.250000+00:00"}, entry("1.26", ends="2026-11-01"),
        {"clusterVersion": "1.29", "status": "STANDARD_SUPPORT"}, entry("1.28", "EXTENDED_SUPPORT"), {"clusterVersion": "1.33"}]})
# What the API sends: `status` in lower case, the STANDARD_SUPPORT form in versionStatus.
AS_AWS_SENDS = on(*CALENDAR, {"clusterVersions": [
    entry("1.31", "standard-support", versionStatus="STANDARD_SUPPORT"), entry("1.32", "standard-support", versionStatus="STANDARD_SUPPORT")]})
NO_CALENDAR = on(*CALENDAR, error="UnknownOperationException")
CONFIG = {
    "1.31": {"status": "STANDARD_SUPPORT", "end_of_standard_support": "2027-03-01", "end_of_extended_support": "2028-03-01"},
    "1.32": {"status": "STANDARD_SUPPORT", "end_of_standard_support": "2027-06-01T00:00:00Z", "release_date": "2026-10-01"},
    # Dates with an offset, and dates that cannot be read.
    "1.30": {"status": "STANDARD_SUPPORT", "end_of_standard_support": "2027-01-30T20:59:00+09:00"},
    "1.27": {"status": "STANDARD_SUPPORT", "end_of_standard_support": "2027-01-30T07:00:00-05:00"},
    "1.26": {"status": "STANDARD_SUPPORT", "end_of_standard_support": "2028-01-01T00:00:00"}, "1.29": {"status": False}, "1.99": None,
    "1.28": {"status": "STANDARD_SUPPORT", "end_of_standard_support": "", "release_date": "soon"},
}
CASES = {
    "empty": case(on(*CLUSTERS, {"clusters": []}), VERSIONS),
    "populated": case(*RULES, VERSIONS),
    "as_aws_sends_it": case(*RULES, AS_AWS_SENDS),
    "empty_calendar": case(*RULES, on(*CALENDAR, {"clusterVersions": []})),
    # The same version twice: the later entry counts, also as the newest.
    "version_listed_twice": case(*RULES, on(*CALENDAR, {"clusterVersions": [
        entry("1.32", ends="2026-12-05"), entry("1.32", releaseDate="2026-11-20T00:00:00+00:00")]})),
    "margin_of_zero": case(*RULES, VERSIONS, env={"EKS_MIN_DAYS_BEFORE_EOS": "0"}),
    "wide_margin": case(*RULES, VERSIONS, env={"EKS_MIN_DAYS_BEFORE_EOS": "0120"}),
    "empty_margin_is_the_default": case(*RULES, VERSIONS, env={"EKS_MIN_DAYS_BEFORE_EOS": ""}),
    "bad_margin": case(env={"EKS_MIN_DAYS_BEFORE_EOS": "60d"}),
    "bad_calendar": case(env={"EKS_SUPPORT_CALENDAR": "1.31,1.32"}),
    "calendar_is_a_list": case(env={"EKS_SUPPORT_CALENDAR": "[]"}),
    "blank_calendar": case(env={"EKS_SUPPORT_CALENDAR": " "}),
    "configured_calendar": case(*RULES, NO_CALENDAR, env={"EKS_SUPPORT_CALENDAR": json.dumps(CONFIG)}),
    "configured_calendar_is_empty": case(*RULES, NO_CALENDAR, env={"EKS_SUPPORT_CALENDAR": "{}"}),
    "configured_calendar_not_needed": case(*RULES, VERSIONS, env={"EKS_SUPPORT_CALENDAR": json.dumps(CONFIG)}),
    "no_calendar": case(*RULES, NO_CALENDAR),
    "clusters_denied": case(on(*CLUSTERS, error="AccessDenied"), VERSIONS),
    # The denied calendar is not a failure of its own, but its text takes part in the failure code.
    "one_cluster_throttled": case(on(*CLUSTER, when={"name": "zeta"}, error="Throttling"), *RULES, on(*CALENDAR, error="AccessDenied"),
                                  env={"EKS_SUPPORT_CALENDAR": json.dumps(CONFIG)}),
    "no_region": case(region=""),
}
