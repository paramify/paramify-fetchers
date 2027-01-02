import json

from tests.aws_parity import case, on

SINCE_BASH = "AWS Internal is not a public address, and 010 is ten days; what was not read is null, not empty"

LOOKUP = ("cloudtrail", "lookup_events")
NAMES = ["UpdateClusterVersion", "UpdateNodegroupVersion", "UpdateNodegroupConfig", "CreateAddon", "UpdateAddon", "DeleteAddon"]


def lookup(name: str, *pages: list[dict], **failure) -> dict:
    return on(*LOOKUP, *({"Events": page} for page in pages), **failure,
              when={"LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": name}]})


def event(ident: str, name: str, time: str = "2026-11-20T01:02:03Z", /, source: str | None = "203.0.113.10",
          identity: object = None, **params) -> dict:
    detail = {"eventID": ident, "eventTime": time, "eventName": name, "requestParameters": params or None,
              "userIdentity": identity, **({} if source is None else {"sourceIPAddress": source})}
    return {"EventId": ident, "EventName": name, "EventTime": "2026-11-20T09:09:09+00:00", "CloudTrailEvent": json.dumps(detail)}


def role(session: str = "arn:aws-us-gov:sts::111122223333:assumed-role/deploy/ci-1", name: object = "deploy") -> dict:
    return {"type": "AssumedRole", "arn": session, "sessionContext": {"sessionIssuer": {"userName": name}}}


USER = "arn:aws-us-gov:iam::111122223333:user/ops/alice"
RULES = [
    lookup("UpdateClusterVersion", [
        event("c-1", NAMES[0], "2026-11-02T00:00:00Z", identity=role(), name="prod", version="1.31"),
        event("c-2", NAMES[0], "2026-11-25T00:00:00Z", source="eks.amazonaws.com", identity=role(session=""), name="dev", version="1.32")]),
    lookup("UpdateNodegroupVersion", [
        event("n-1", NAMES[1], identity={"type": "IAMUser", "userName": "alice", "arn": USER}, clusterName="prod", nodegroupName="ng",
              version="1.31", releaseVersion="1.31.0-20261101"),
        event("n-2", NAMES[1], identity={"type": "Root", "arn": USER}, clusterName="prod", nodegroupName="ng",
              releaseVersion="1.31.0-20261102")]),
    lookup("UpdateNodegroupConfig", [
        event("g-1", NAMES[2], source="amazonaws.com", identity={"type": "AWSService", "arn": "ends-in-a-slash/"}, clusterName="dev"),
        event("g-2", NAMES[2], source="", identity={}, clusterName="dev"),
        event("g-3", NAMES[2], source=None, identity=role("no-slashes", name=""), nodegroupName="orphan"),
        event("g-4", NAMES[2], source="AWS Internal", identity=role("", name=""), name="by-name", clusterName="by-cluster-name")]),
    lookup("CreateAddon", [
        event("a-1", NAMES[3], source="x.amazonaws.com.example.org", identity={"userName": "", "arn": USER}, clusterName="prod",
              addonName="coredns", addonVersion="v1"),
        # No JSON, no detail at all, and fields only the detail has.
        {"EventId": "a-2", "EventName": NAMES[3], "EventTime": "2026-11-21T00:00:00+00:00", "CloudTrailEvent": "not JSON"},
        {"EventId": "a-3", "EventName": NAMES[3], "EventTime": "2026-11-22T00:00:00+00:00", "CloudTrailEvent": "null"},
        {"EventName": NAMES[3]}, {"EventName": NAMES[3], "CloudTrailEvent": json.dumps({"eventID": "from-detail"})}]),
    # The name CloudTrail gives, not the one that was asked for, is counted.
    lookup("UpdateAddon", [event("u-1", "SomethingElse", clusterName="prod"), event("u-2", NAMES[4], clusterName="prod")]),
    # Two names and ids in one event: the envelope's count, but the time is the detail's.
    lookup("DeleteAddon", [{**event("inner", "InnerName", "2026-11-03T00:00:00Z", clusterName="prod"),
                            "EventId": "outer", "EventName": "DeleteAddon"}]),
]
QUIET = on(*LOOKUP, {"Events": []})


def many(count: int, prefix: str) -> list[dict]:
    return [event(f"{prefix}-{i}", NAMES[4], f"2026-11-{10 + i % 9}T00:00:00Z", clusterName="prod") for i in range(count)]


# A page is 50 events, however AWS cuts its own answers.
FULL_PAGES = lookup("UpdateAddon", many(50, "p1"), many(50, "p2"), many(3, "p3"))
SHORT_PAGES = lookup("UpdateAddon", many(30, "p1"), many(30, "p2"), many(30, "p3"), many(20, "p4"))
CASES = {
    "empty": case(QUIET),
    "populated": case(*RULES),
    "cluster_filter": case(*RULES, env={"EKS_EVENTS_CLUSTER_NAMES": " prod ,,by-name"}),
    "paged": case(FULL_PAGES, QUIET),
    "paged_in_short_answers": case(SHORT_PAGES, QUIET),
    "page_cap": case(FULL_PAGES, lookup("CreateAddon", many(50, "c1"), many(1, "c2")), QUIET, env={"EKS_EVENTS_MAX_PAGES": "2"}),
    # The cap is reached only when more is left to read.
    "page_cap_of_one_not_reached": case(lookup("UpdateAddon", many(50, "p1")), QUIET, env={"EKS_EVENTS_MAX_PAGES": "1"}),
    "page_cap_of_zero": case(lookup("DeleteAddon", many(50, "p1"), many(1, "p2")), FULL_PAGES, QUIET, env={"EKS_EVENTS_MAX_PAGES": "00"}),
    "page_cap_in_short_answers": case(SHORT_PAGES, QUIET, env={"EKS_EVENTS_MAX_PAGES": "1"}),
    "bad_page_cap": case(env={"EKS_EVENTS_MAX_PAGES": "many"}),
    "window_of_one_day": case(*RULES, env={"EKS_EVENTS_LOOKBACK_DAYS": "1"}),
    "window_of_ninety_days": case(QUIET, env={"EKS_EVENTS_LOOKBACK_DAYS": "90"}),
    # A leading 0 changes nothing: ten days.
    "window_with_a_leading_zero": case(QUIET, env={"EKS_EVENTS_LOOKBACK_DAYS": "010"}),
    "empty_settings_are_the_defaults": case(QUIET, env={"EKS_EVENTS_LOOKBACK_DAYS": "", "EKS_EVENTS_MAX_PAGES": ""}),
    "window_of_no_days": case(env={"EKS_EVENTS_LOOKBACK_DAYS": "0"}),
    "window_too_long": case(env={"EKS_EVENTS_LOOKBACK_DAYS": "91"}),
    "bad_window": case(env={"EKS_EVENTS_LOOKBACK_DAYS": "a month", "EKS_EVENTS_MAX_PAGES": "many"}),
    "one_name_denied": case(lookup("UpdateClusterVersion", error="AccessDenied"), *RULES),
    "second_page_throttled": case(lookup("UpdateAddon", many(50, "p1"), many(50, "p2"), error="ThrottlingException", on_page=1), *RULES),
    "all_denied": case(on(*LOOKUP, error="AccessDenied")),
    "no_region": case(region=""),
}
