from tests.aws_parity import case, on

SINCE_BASH = "the items are read for each resource, and a list that was not read is null"

TYPES, RESOURCES, ITEMS = (("ssm", "list_compliance_summaries"), ("ssm", "list_resource_compliance_summaries"),
                           ("ssm", "list_compliance_items"))
NO_TYPES, NO_RESOURCES = on(*TYPES, {"ComplianceSummaryItems": []}), on(*RESOURCES, {"ResourceComplianceSummaryItems": []})
SEVERITY = {"CriticalCount": 0, "HighCount": 1, "MediumCount": 0, "LowCount": 0, "InformationalCount": 0, "UnspecifiedCount": 0}


def resource(ident: str, status: str, kind: str = "Patch") -> dict:
    return {"ComplianceType": kind, "ResourceType": "ManagedInstance", "ResourceId": ident, "Status": status,
            "OverallSeverity": "HIGH", "ExecutionSummary": {"ExecutionTime": "2026-01-01T00:00:00+00:00"}}


def item(ident: str, **extra) -> dict:
    return {"ComplianceType": "Patch", "ResourceType": "ManagedInstance", "ResourceId": "i-1", "Id": ident, "Title": f"{ident} é",
            "Status": "NON_COMPLIANT", "Severity": "CRITICAL", "Details": {"PatchState": "Missing"}, **extra}


def of(ident: str, *pages: list, **extra) -> dict:
    """The items of one resource. AWS answers no request without a resource."""
    return on(*ITEMS, *({"ComplianceItems": page} for page in pages), when={"ResourceIds": [ident], "ResourceTypes": ["ManagedInstance"]},
              **extra)


# i-1 is in two types and fails one; i-2 passes both; i-3 fails both.
ROWS = [resource("i-2", "COMPLIANT"), resource("i-1", "COMPLIANT"), resource("i-3", "NON_COMPLIANT"),
        resource("i-1", "NON_COMPLIANT", "Association"), resource("i-2", "COMPLIANT", "Association"),
        resource("i-3", "NON_COMPLIANT", "Association")]
CASES = {
    "empty": case(NO_TYPES, NO_RESOURCES),
    "populated": case(
        on(*TYPES, {"ComplianceSummaryItems": [
            {"ComplianceType": "Patch", "CompliantSummary": {"CompliantCount": 2, "SeveritySummary": SEVERITY},
             "NonCompliantSummary": {"NonCompliantCount": 0, "SeveritySummary": SEVERITY}}]},
           {"ComplianceSummaryItems": [{"ComplianceType": "Association"}]}),
        on(*RESOURCES, {"ResourceComplianceSummaryItems": ROWS[:2]}, {"ResourceComplianceSummaryItems": ROWS[2:]}),
        of("i-1", [item("KB2")], [item("KB1", Details={})]), of("i-3", [{"ResourceId": "i-3"}])),
    # A row without an id counts as one resource.
    "resource_without_id": case(NO_TYPES, on(*RESOURCES, {"ResourceComplianceSummaryItems": [
        resource("i-1", "COMPLIANT"), {"Status": "NON_COMPLIANT"}, {"Status": "NON_COMPLIANT"}]})),
    "summaries_denied": case(on(*TYPES, error="AccessDeniedException"), on(*RESOURCES, {"ResourceComplianceSummaryItems": ROWS}),
                             of("i-1", [item("KB1")]), of("i-3", [])),
    "resources_denied": case(NO_TYPES, on(*RESOURCES, error="AccessDeniedException")),
    "items_second_page_fails": case(NO_TYPES, on(*RESOURCES, {"ResourceComplianceSummaryItems": ROWS}),
                                    of("i-1", [item("KB1")], error="ThrottlingException", on_page=1), of("i-3", [item("KB3")])),
}
