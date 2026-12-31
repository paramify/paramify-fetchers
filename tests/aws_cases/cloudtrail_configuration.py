from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null or UNKNOWN"

LIST, SELECTORS, TRAIL, STATUS = (("cloudtrail", "list_trails"), ("cloudtrail", "get_event_selectors"),
                                  ("cloudtrail", "get_trail"), ("cloudtrail", "get_trail_status"))


def arn(name: str, region: str = "us-gov-west-1") -> str:
    return f"arn:aws-us-gov:cloudtrail:{region}:111122223333:trail/{name}"


def info(name: str, region: str = "us-gov-west-1") -> dict:
    return {"Name": name, "TrailARN": arn(name, region), "HomeRegion": region}


def listed(*pages: list[dict]) -> dict:
    return on(*LIST, *({"Trails": page} for page in pages))


def basic(**extra) -> dict:
    return {"ReadWriteType": "All", "IncludeManagementEvents": True, "DataResources": [], "ExcludeManagementEventSources": [], **extra}


def advanced(category: str, *fields: dict) -> dict:
    return {"Name": category, "FieldSelectors": [{"Field": "eventCategory", "Equals": [category]}, *fields]}


def read_only(*values: str) -> dict:
    return {"Field": "readOnly", "Equals": list(values)}


def selectors(basics: list | None = None, advanceds: list | None = None, **when) -> dict:
    return on(*SELECTORS, {"TrailARN": "arn", **({} if basics is None else {"EventSelectors": basics}),
                           **({} if advanceds is None else {"AdvancedEventSelectors": advanceds})}, when=when)


def one(basics: list | None = None, advanceds: list | None = None) -> dict:
    """A trail with these event selectors."""
    return case(listed([info("main")]), selectors(basics, advanceds), on(*TRAIL, {"Trail": info("main")}), on(*STATUS, {"IsLogging": True}))


S3, TABLE = ({"Type": kind, "Values": ["arn:aws:s3"]} for kind in ("AWS::S3::Object", "AWS::DynamoDB::Table"))
FULL = {"S3BucketName": "logs-é", "IncludeGlobalServiceEvents": True, "IsMultiRegionTrail": True, "LogFileValidationEnabled": True,
        "CloudWatchLogsLogGroupArn": "arn:logs", "KmsKeyId": "arn:kms", "IsOrganizationTrail": True, "HasCustomEventSelectors": True}
OFF = {"S3BucketName": "", "IncludeGlobalServiceEvents": False, "IsMultiRegionTrail": False, "LogFileValidationEnabled": False,
       "CloudWatchLogsLogGroupArn": "", "KmsKeyId": "", "IsOrganizationTrail": False}
LOGGING = {"IsLogging": True, "LatestDeliveryTime": "2026-11-30T00:00:00.123000+00:00", "StartLoggingTime": "2026-01-01T00:00:00+00:00"}
TWO = listed([info("b"), info("a")])
CASES = {
    "empty": case(listed([])),
    "answer_without_trails": case(on(*LIST)),
    # Every optional field given, given as false or "", and left out.
    "populated": case(listed([info("b"), info("a", "us-gov-east-1")], [info("c")]), selectors([basic()]),
                      on(*TRAIL, {"Trail": info("b") | FULL}, when={"Name": arn("b")}),
                      on(*TRAIL, {"Trail": info("a", "us-gov-east-1") | OFF}, when={"Name": arn("a", "us-gov-east-1")}),
                      on(*TRAIL, {"Trail": info("c")}, when={"Name": arn("c")}),
                      on(*STATUS, LOGGING, when={"Name": arn("b")}), on(*STATUS, {"IsLogging": False}, when={"Name": arn("a", "us-gov-east-1")}),
                      on(*STATUS, {"LatestDeliveryError": "AccessDenied"})),
    # The later trail of the same name takes the place of the first in all but the selectors.
    "same_name_in_two_regions": case(listed([info("main"), info("z"), info("main", "us-gov-east-1")]), selectors([basic()]),
                                     on(*TRAIL, {"Trail": info("main", "us-gov-east-1") | FULL}, when={"Name": arn("main", "us-gov-east-1")}),
                                     on(*TRAIL, {"Trail": info("main") | OFF}), on(*STATUS, {"IsLogging": True})),
    "none_logging": case(TWO, selectors([basic()]), on(*TRAIL, {"Trail": info("a") | FULL}), on(*STATUS, {"IsLogging": False})),
    "no_selectors": one(),
    "basic_read_and_write": one([basic(ReadWriteType="WriteOnly", DataResources=[TABLE, S3], ExcludeManagementEventSources=["kms.amazonaws.com"]),
                                 basic(ReadWriteType="ReadOnly", DataResources=[S3], ExcludeManagementEventSources=["a.amazonaws.com", "kms.amazonaws.com"])]),
    "basic_write_twice": one([basic(ReadWriteType="WriteOnly"), basic(ReadWriteType="WriteOnly")]),
    "basic_data_only": one([basic(IncludeManagementEvents=False, DataResources=[S3], ExcludeManagementEventSources=["kms.amazonaws.com"])]),
    "basic_data_then_read": one([basic(IncludeManagementEvents=False), basic(ReadWriteType="ReadOnly")]),
    "basic_bare": one([{}]),
    "advanced": one(None, [advanced("Management", read_only("false"), {"Field": "eventSource", "NotEquals": ["rds", "kms", "rds"]}),
                           advanced("Data", {"Field": "resources.type", "Equals": ["AWS::S3::Object", "AWS::DynamoDB::Table"]},
                                    read_only("true"), {"Field": "eventSource", "NotEquals": ["data-only"]}),
                           advanced("NetworkActivity", {"Field": "resources.type", "Equals": ["network-only"]})]),
    "advanced_read": one(None, [advanced("Management", read_only("true"))]),
    "advanced_read_and_write": one(None, [advanced("Management", read_only("true", "false"))]),
    "advanced_all": one([], [advanced("Management", {"Field": "readOnly", "NotEquals": ["true"]})]),
    "advanced_data_only": one(None, [advanced("Data", {"Field": "resources.type", "Equals": ["AWS::S3::Object"]}), {"FieldSelectors": []}]),
    "list_denied": case(on(*LIST, error="AccessDenied")),
    "second_page_fails": case(on(*LIST, {"Trails": [info("a")]}, error="ThrottlingException", on_page=1)),
    "selectors_denied": case(TWO, on(*SELECTORS, error="AccessDenied", when={"TrailName": arn("b")}), selectors([basic()]),
                             on(*TRAIL, {"Trail": info("a") | FULL}), on(*STATUS, {"IsLogging": True})),
    # A trail whose configuration or status was not read is in neither, and is not asked for its status.
    "trail_denied": case(TWO, selectors([basic()]), on(*TRAIL, error="TrailNotFoundException", when={"Name": arn("b")}),
                         on(*TRAIL, {"Trail": info("a")}), on(*STATUS, {"IsLogging": True}, when={"Name": arn("a")})),
    "status_denied": case(TWO, selectors([basic()]), on(*TRAIL, {"Trail": info("a")}), on(*STATUS, error="AccessDenied")),
    "everything_denied": case(TWO, on(*SELECTORS, error="AccessDenied"), on(*TRAIL, error="AccessDenied")),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), listed([])),
}
