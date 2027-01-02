from tests.aws_parity import case, on

SINCE_BASH = "every page of findings is read, and a look-back of 010 is 10 days; what was not read is null, not empty"

DETECTORS, LIST, GET = (("guardduty", "list_detectors"), ("guardduty", "list_findings"), ("guardduty", "get_findings"))
DAYS = "GUARD_DUTY_FINDINGS_LOOKBACK_DAYS"


def finding(ident: str, severity: float, kind: str = "Recon:EC2/PortProbe", **service) -> dict:
    return {"Id": ident, "AccountId": "111122223333", "Arn": f"arn:aws:guardduty:us-gov-west-1:111122223333:finding/{ident}",
            "CreatedAt": "2026-11-28T00:00:00.000Z", "UpdatedAt": "2026-11-29T00:00:00.000Z", "Region": "us-gov-west-1",
            "Resource": {"ResourceType": "Instance"}, "SchemaVersion": "2.0", "Severity": severity, "Type": kind,
            "Title": "é", **({"Service": service} if service else {})}


def ids(*names: str) -> dict:
    return {"FindingIds": list(names)}


ONE = on(*DETECTORS, {"DetectorIds": ["d1"]})
NONE = on(*LIST, ids())
D1, D2 = {"DetectorId": "d1"}, {"DetectorId": "d2"}
MANY = [f"f{i:03}" for i in range(101)]
CASES = {
    "no_detectors": case(on(*DETECTORS, {"DetectorIds": []})),
    "empty": case(ONE, NONE),
    # Both sides of each severity limit, and archived true, false and not given.
    "populated": case(
        on(*DETECTORS, {"DetectorIds": ["d2"]}, {"DetectorIds": ["d1"]}),
        on(*LIST, ids("f1", "f2"), ids("f3"), when=D2), on(*LIST, ids("f4", "f5"), when=D1),
        on(*GET, {"Findings": [finding("f1", 7, Archived=False), finding("f2", 6.9, "Trojan:EC2/A", Archived=True),
                               finding("f3", 3.9)]}, when={**D2, "FindingIds": ["f1", "f2", "f3"]}),
        on(*GET, {"Findings": [finding("f4", 4, "Backdoor:EC2/B", Count=2), finding("f5", 8.9, Archived=True)]},
           when={**D1, "FindingIds": ["f4", "f5"]})),
    "chunks_of_50": case(
        ONE, on(*LIST, ids(*MANY[:50]), ids(*MANY[50:100]), ids(*MANY[100:])),
        on(*GET, {"Findings": [finding("a", 1)]}, when={"FindingIds": MANY[:50]}),
        on(*GET, error="InternalServerErrorException", when={"FindingIds": MANY[50:100]}),
        on(*GET, {"Findings": [finding("c", 5)]}, when={"FindingIds": MANY[100:]})),
    # The bash version stopped after 49 pages.
    "many_pages": case(ONE, on(*LIST, *(ids(f"f{i}") for i in range(52))), on(*GET, {"Findings": []})),
    "one_day": case(ONE, NONE, env={DAYS: "1"}),
    "zero_days": case(ONE, NONE, env={DAYS: "0"}),
    "days_not_a_number": case(ONE, NONE, env={DAYS: "-3"}),
    "days_empty": case(ONE, NONE, env={DAYS: ""}),
    "days_with_a_zero": case(ONE, NONE, env={DAYS: "010"}),
    "not_subscribed": case(on(*DETECTORS, error="SubscriptionRequiredException")),
    "detectors_denied": case(on(*DETECTORS, error="AccessDenied")),
    # What the pages before the failed one listed is still expanded.
    "second_page_fails": case(on(*DETECTORS, {"DetectorIds": ["d1", "d2"]}),
                              on(*LIST, ids("f1"), error="ThrottlingException", on_page=1, when=D1),
                              on(*LIST, ids("f2"), when=D2),
                              on(*GET, {"Findings": [finding("f", 2)]})),
    "findings_denied": case(ONE, on(*LIST, error="AccessDenied")),
    "details_denied": case(ONE, on(*LIST, ids("f1")), on(*GET, error="AccessDenied")),
}
