from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

INSTANCES, PATCH = ("ssm", "describe_instance_information"), ("ssm", "list_resource_compliance_summaries")


def instance(ident: str, **extra) -> dict:
    return {"InstanceId": ident, "PingStatus": "Online", "PlatformName": "Amazon Linux", "PlatformVersion": "2023",
            "ResourceType": "EC2Instance", "IPAddress": "10.0.0.1", **extra}


def resource(ident: str, status: str, **extra) -> dict:
    return {"ComplianceType": "Patch", "ResourceType": "ManagedInstance", "ResourceId": ident, "Status": status,
            "OverallSeverity": "UNSPECIFIED", **extra}


CASES = {
    "empty": case(on(*INSTANCES, {"InstanceInformationList": []}), on(*PATCH, {"ResourceComplianceSummaryItems": []})),
    "populated": case(
        on(*INSTANCES, {"InstanceInformationList": [instance("i-2"), {"InstanceId": "mi-1"}]},
           {"InstanceInformationList": [instance("i-1", PingStatus="ConnectionLost", PlatformName="é")]}),
        on(*PATCH, {"ResourceComplianceSummaryItems": [resource("i-2", "NON_COMPLIANT", OverallSeverity="CRITICAL"),
                                                       resource("i-1", "COMPLIANT")]},
           {"ResourceComplianceSummaryItems": [resource("mi-1", "COMPLIANT"), {"ResourceId": "i-0"}]})),
    "instances_denied": case(on(*INSTANCES, error="AccessDeniedException"),
                             on(*PATCH, {"ResourceComplianceSummaryItems": [resource("i-1", "NON_COMPLIANT")]})),
    "compliance_second_page_fails": case(
        on(*INSTANCES, {"InstanceInformationList": [instance("i-1")]}),
        on(*PATCH, {"ResourceComplianceSummaryItems": [resource("i-1", "COMPLIANT")]}, error="ThrottlingException", on_page=1)),
}
