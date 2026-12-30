from tests.aws_parity import case, on

SINCE_BASH = "a list that was not read is null"

LIST = ("elbv2", "describe_load_balancers")


def arn(name: str) -> str:
    return f"arn:aws-us-gov:elasticloadbalancing:us-gov-west-1:111122223333:loadbalancer/app/{name}/1"


def lb(name: str, **extra) -> dict:
    return {"LoadBalancerArn": arn(name), "LoadBalancerName": name, "CreatedTime": "2026-01-01T00:00:00.123000+00:00",
            "Scheme": "internal", "Type": "application", **extra}


def groups(name: str, *pages: list, **kwargs) -> dict:
    return on("elbv2", "describe_target_groups", *({"TargetGroups": page} for page in pages),
              when={"LoadBalancerArn": arn(name)}, **kwargs)


def attributes(name: str, *rows: dict, **kwargs) -> dict:
    return on("elbv2", "describe_load_balancer_attributes", {"Attributes": list(rows)}, when={"LoadBalancerArn": arn(name)}, **kwargs)


def group(name: str, **extra) -> dict:
    return {"TargetGroupName": name, "Port": 443, "HealthCheckEnabled": False, **extra}


CROSS_ZONE = {"Key": "load_balancing.cross_zone.enabled", "Value": "false"}
ZONES = [{"ZoneName": "us-gov-west-1b", "SubnetId": "subnet-2", "LoadBalancerAddresses": []},
         {"ZoneName": "us-gov-west-1a", "SubnetId": "subnet-1",
          "LoadBalancerAddresses": [{"IpAddress": "10.0.0.1", "AllocationId": "é \"quoted\""}, {}]}]
CASES = {
    "empty": case(on(*LIST, {"LoadBalancers": []})),
    "populated": case(
        on(*LIST, {"LoadBalancers": [lb("web", AvailabilityZones=ZONES, SecurityGroups=[]), lb("api", AvailabilityZones=[])]},
           {"LoadBalancers": [lb("net", AvailabilityZones=ZONES[:1], Type="network"), lb("gone")]}),
        groups("web", [group("z")], [group("a", TargetType="ip")]), attributes("web", CROSS_ZONE, {"Key": "k", "Value": ""}),
        groups("api", []), attributes("api"), groups("net", [group("n")]), attributes("net", CROSS_ZONE),
        groups("gone", []), attributes("gone")),
    "list_left_out": case(on(*LIST, {})),
    # Null, not [].
    "details_left_out": case(on(*LIST, {"LoadBalancers": [lb("web")]}), on("elbv2", "describe_target_groups", {}),
                             on("elbv2", "describe_load_balancer_attributes", {})),
    "list_denied": case(on(*LIST, error="AccessDenied")),
    "groups_denied": case(on(*LIST, {"LoadBalancers": [lb("web"), lb("api")]}), groups("web", error="AccessDenied"),
                          attributes("web", CROSS_ZONE), groups("api", [group("a")]), attributes("api")),
    "attributes_denied": case(on(*LIST, {"LoadBalancers": [lb("web"), lb("api")]}), groups("web", [group("a")]),
                              attributes("web", error="AccessDenied"), groups("api", []), attributes("api", CROSS_ZONE)),
    "every_detail_denied": case(on(*LIST, {"LoadBalancers": [lb("web"), lb("api")]}),
                                on("elbv2", "describe_target_groups", error="Throttling"),
                                on("elbv2", "describe_load_balancer_attributes", error="Throttling")),
    "second_page_fails": case(on(*LIST, {"LoadBalancers": [lb("web")]}, error="Throttling", on_page=1)),
    "second_page_of_groups_fails": case(on(*LIST, {"LoadBalancers": [lb("web")]}), attributes("web"),
                                        groups("web", [group("a")], error="Throttling", on_page=1)),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*LIST, error="ExpiredToken")),
    "no_region": case(region=""),
}
