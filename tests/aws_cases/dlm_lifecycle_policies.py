from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

LIST = ("dlm", "get_lifecycle_policies")


def summary(ident: str, **extra) -> dict:
    return {"PolicyId": ident, **extra}


def detail(ident: str, **policy) -> dict:
    return on("dlm", "get_lifecycle_policy", {"Policy": {"PolicyId": ident, **policy}}, when={"PolicyId": ident})


TAGS = [{"Key": "Backup", "Value": "é"}]
SCHEDULES = [{"Name": "daily", "CopyTags": False, "CreateRule": {"Interval": 24, "IntervalUnit": "HOURS", "Times": ["03:00"]},
              "RetainRule": {"Count": 0}}, {"Name": "weekly", "RetainRule": {"Interval": 7, "IntervalUnit": "DAYS"}}]
CASES = {
    "empty": case(on(*LIST, {"Policies": []})),
    "list_left_out": case(on(*LIST, {})),
    "populated": case(
        on(*LIST, {"Policies": [summary("policy-2", State="ENABLED", PolicyType="EBS_SNAPSHOT_MANAGEMENT", Description="short",
                                        Tags={"env": "prod"}, DefaultPolicy=False),
                                summary("policy-1", State="DISABLED", PolicyType="IMAGE_MANAGEMENT", Tags={})]}),
        # The detail disagrees with the summary: the summary's state, type and tags are kept.
        detail("policy-2", State="ERROR", Description="long", Tags={"env": "other"},
               DateCreated="2026-01-01T00:00:00.123000+00:00", PolicyDetails={
                   "PolicyType": "OTHER", "ResourceTypes": ["VOLUME"], "TargetTags": TAGS, "Schedules": SCHEDULES}),
        detail("policy-1", Description="", Tags={"env": "other"}, PolicyDetails={"ResourceTypes": [], "TargetTags": [], "Schedules": []})),
    "from_the_detail": case(
        on(*LIST, {"Policies": [summary("policy-1"), summary("policy-2", State="", PolicyType="")]}),
        detail("policy-1", State="ENABLED", Tags={"env": "prod"}, PolicyDetails={"PolicyType": "EVENT_BASED_POLICY"}),
        detail("policy-2", State="ENABLED", PolicyDetails={"PolicyType": "EVENT_BASED_POLICY"})),
    "nothing_anywhere": case(on(*LIST, {"Policies": [summary("policy-1"), summary("policy-2")]}), detail("policy-1"),
                             on("dlm", "get_lifecycle_policy", {}, when={"PolicyId": "policy-2"})),
    # A summary without an id has no detail to read and leaves no record.
    "blank_id": case(on(*LIST, {"Policies": [summary("policy-1"), summary("", State="ENABLED"), summary("policy-2")]}),
                     detail("policy-1", Description="one"), detail("policy-2", Description="two")),
    "list_denied": case(on(*LIST, error="AccessDeniedException")),
    "detail_denied": case(on(*LIST, {"Policies": [summary("policy-1", State="ENABLED", Tags={"a": "b"}), summary("policy-2")]}),
                          on("dlm", "get_lifecycle_policy", when={"PolicyId": "policy-1"}, error="AccessDeniedException"),
                          detail("policy-2", Description="two")),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*LIST, error="ExpiredToken")),
    "no_region": case(region=""),
}
