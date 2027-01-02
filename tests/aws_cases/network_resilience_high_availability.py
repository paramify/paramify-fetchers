from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

SUBNETS, GATEWAYS = ("ec2", "describe_subnets"), ("ec2", "describe_nat_gateways")


def subnet(ident: str, zone: str, **extra) -> dict:
    return {"SubnetId": ident, "AvailabilityZone": zone, "VpcId": "vpc-1", "CidrBlock": "10.0.0.0/24",
            "AvailableIpAddressCount": 0, "MapPublicIpOnLaunch": False, "DefaultForAz": True, **extra}


def gateway(ident: str, **extra) -> dict:
    return {"NatGatewayId": ident, "SubnetId": "subnet-1", "State": "available", "VpcId": "vpc-1",
            "CreateTime": "2026-01-01T00:00:00+00:00", **extra}


CASES = {
    "empty": case(on(*SUBNETS, {"Subnets": []}), on(*GATEWAYS, {"NatGateways": []})),
    "populated": case(
        on(*SUBNETS, {"Subnets": [subnet("subnet-2", "us-gov-west-1b", Tags=[{"Key": "Name", "Value": "é"}]),
                                  subnet("subnet-1", "us-gov-west-1a", Tags=[])]},
           {"Subnets": [subnet("subnet-3", "us-gov-west-1c")]}),
        on(*GATEWAYS, {"NatGateways": [gateway("nat-2", State="deleted"), gateway("nat-1", NatGatewayAddresses=[])]},
           {"NatGateways": [gateway("nat-3", ConnectivityType="private")]})),
    "lists_left_out": case(on(*SUBNETS, {}), on(*GATEWAYS, {})),
    "subnets_denied": case(on(*SUBNETS, error="UnauthorizedOperation"), on(*GATEWAYS, {"NatGateways": [gateway("nat-1")]})),
    "gateways_denied": case(on(*SUBNETS, {"Subnets": [subnet("subnet-1", "us-gov-west-1a")]}),
                            on(*GATEWAYS, error="UnauthorizedOperation")),
    "second_page_fails": case(
        on(*SUBNETS, {"Subnets": [subnet("subnet-1", "us-gov-west-1a")]}, error="RequestLimitExceeded", on_page=1),
        on(*GATEWAYS, {"NatGateways": [gateway("nat-1")]}, error="RequestLimitExceeded", on_page=1)),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*SUBNETS, error="ExpiredToken"),
                        on(*GATEWAYS, error="ExpiredToken")),
    "no_region": case(region=""),
}
