from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

VPCS, LOGS = ("ec2", "describe_vpcs"), ("ec2", "describe_flow_logs")


def vpc(ident: str, *tags: tuple, default: bool = False) -> dict:
    return {"VpcId": ident, "IsDefault": default, "CidrBlock": "10.0.0.0/16", "State": "available",
            "Tags": [{"Key": k, "Value": v} for k, v in tags]}


def log(resource: str, **extra) -> dict:
    return {"FlowLogId": f"fl-{resource}", "ResourceId": resource, "LogDestinationType": "s3",
            "LogDestination": "arn:aws:s3:::logs", "TrafficType": "ALL", "FlowLogStatus": "ACTIVE", **extra}


TWO_VPCS = on(*VPCS, {"Vpcs": [vpc("vpc-b", ("Env", "x"), ("Name", "prod é"), ("Name", "second")), vpc("vpc-a", default=True)]})
CASES = {
    # No VPC: the flow logs are not asked for.
    "empty": case(on(*VPCS, {"Vpcs": []})),
    "populated": case(
        on(*VPCS, {"Vpcs": [vpc("vpc-b", ("Env", "x"), ("Name", "prod é")), vpc("vpc-a", default=True)]},
           {"Vpcs": [vpc("vpc-c", ("Name", ""))]}),
        on(*LOGS, {"FlowLogs": [log("vpc-c"), log("subnet-1"), log("vpc-b", TrafficType="REJECT")]},
           {"FlowLogs": [log("vpc-b", LogDestinationType="cloud-watch-logs"), log("vpc-gone")]})),
    "missing_fields": case(
        on(*VPCS, {"Vpcs": [{"VpcId": "vpc-1"}, {"VpcId": "vpc-2", "Tags": [{"Key": "Name"}, {"Key": "Name", "Value": "b"}]}]}),
        on(*LOGS, {"FlowLogs": [{"ResourceId": "vpc-1"}, {"FlowLogId": "fl-1"}]})),
    "no_flow_logs": case(TWO_VPCS, on(*LOGS, {"FlowLogs": []})),
    "vpcs_denied": case(on(*VPCS, error="UnauthorizedOperation")),
    "flow_logs_denied": case(TWO_VPCS, on(*LOGS, error="UnauthorizedOperation")),
    "flow_logs_second_page_fails": case(TWO_VPCS, on(*LOGS, {"FlowLogs": [log("vpc-a")]}, error="Throttling", on_page=1)),
}
