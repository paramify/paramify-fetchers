from tests.aws_parity import case, on

SINCE_BASH = "health_status is HEALTHY only when every detector was read and is enabled"

LIST, GET = ("guardduty", "list_detectors"), ("guardduty", "get_detector")
ROLE = "arn:aws:iam::111122223333:role/aws-service-role/guardduty.amazonaws.com/AWSServiceRoleForAmazonGuardDuty"
SOURCES = {"CloudTrail": {"Status": "ENABLED"}, "DNSLogs": {"Status": "ENABLED"}, "FlowLogs": {"Status": "DISABLED"},
           "S3Logs": {"Status": "ENABLED"}}
KUBERNETES = {"Kubernetes": {"AuditLogs": {"Status": "ENABLED"}}}


def detector(ident: str, status: str = "ENABLED", **extra) -> dict:
    return on(*GET, {"ServiceRole": ROLE, "Status": status, **extra}, when={"DetectorId": ident})


FULL = {"CreatedAt": "2026-01-01T00:00:00.000Z", "UpdatedAt": "2026-02-01T00:00:00.000Z",
        "FindingPublishingFrequency": "SIX_HOURS", "Tags": {"env": "é"},
        "Features": [{"Name": "RUNTIME_MONITORING", "Status": "DISABLED"}]}
CASES = {
    "empty": case(on(*LIST, {"DetectorIds": []})),
    "populated": case(on(*LIST, {"DetectorIds": ["d2"]}, {"DetectorIds": ["d1", "d3"]}),
                      detector("d2", **FULL, DataSources=SOURCES | KUBERNETES),
                      detector("d1", **FULL, DataSources=SOURCES),
                      # AWS now reports features and may leave the data sources out.
                      detector("d3")),
    "one_disabled": case(on(*LIST, {"DetectorIds": ["d1", "d2"]}), detector("d1", "DISABLED", **FULL),
                         detector("d2", **FULL, DataSources=SOURCES | KUBERNETES)),
    "one_disabled_one_denied": case(on(*LIST, {"DetectorIds": ["d1", "d2"]}), detector("d1", "DISABLED", **FULL),
                                    on(*GET, error="AccessDenied", when={"DetectorId": "d2"})),
    "kubernetes_disabled": case(on(*LIST, {"DetectorIds": ["d1"]}), detector(
        "d1", DataSources=SOURCES | {"Kubernetes": {"AuditLogs": {"Status": "DISABLED"}}})),
    "not_subscribed": case(on(*LIST, error="SubscriptionRequiredException")),
    "list_denied": case(on(*LIST, error="AccessDenied")),
    "second_page_fails": case(on(*LIST, {"DetectorIds": ["d1"]}, error="ThrottlingException", on_page=1)),
    # The data sources of the summary are the first detector's that could be read.
    "one_detector_denied": case(on(*LIST, {"DetectorIds": ["d1", "d2"]}), on(*GET, error="AccessDenied", when={"DetectorId": "d1"}),
                                detector("d2", **FULL, DataSources=SOURCES)),
    "every_detector_denied": case(on(*LIST, {"DetectorIds": ["d1", "d2", "d3", "d4"]}), on(*GET, error="AccessDenied")),
    "no_identity": case(on("sts", "get_caller_identity", error="AccessDenied"), on(*LIST, {"DetectorIds": []})),
    "no_region": case(region=""),
}
