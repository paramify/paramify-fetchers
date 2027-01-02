from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

GROUPS, INSTANCES = ("autoscaling", "describe_auto_scaling_groups"), ("autoscaling", "describe_auto_scaling_instances")


def group(name: str, **extra) -> dict:
    return {"AutoScalingGroupName": name, "MinSize": 0, "MaxSize": 3, "DesiredCapacity": 2, "DefaultCooldown": 300,
            "AvailabilityZones": ["us-gov-west-1a", "us-gov-west-1b"], "HealthCheckType": "EC2",
            "CreatedTime": "2026-01-01T00:00:00.123000+00:00", **extra}


def instance(ident: str, name: str, **extra) -> dict:
    return {"InstanceId": ident, "AutoScalingGroupName": name, "AvailabilityZone": "us-gov-west-1a",
            "LifecycleState": "InService", "HealthStatus": "HEALTHY", "ProtectedFromScaleIn": False, **extra}


CASES = {
    "empty": case(on(*GROUPS, {"AutoScalingGroups": []})),
    "populated": case(
        on(*GROUPS, {"AutoScalingGroups": [group("web", Tags=[], NewInstancesProtectedFromScaleIn=False), group("idle")]},
           {"AutoScalingGroups": [group("api-é", Instances=[])]}),
        # Interleaved, over two pages, with an instance of a group the first list did not have.
        on(*INSTANCES, {"AutoScalingInstances": [instance("i-3", "web"), instance("i-1", "api-é")]},
           {"AutoScalingInstances": [instance("i-2", "web", ProtectedFromScaleIn=True), instance("i-4", "gone")]})),
    "no_instances": case(on(*GROUPS, {"AutoScalingGroups": [group("web")]}), on(*INSTANCES, {"AutoScalingInstances": []})),
    "lists_left_out": case(on(*GROUPS, {})),
    "instance_list_left_out": case(on(*GROUPS, {"AutoScalingGroups": [group("web")]}), on(*INSTANCES, {})),
    "groups_denied": case(on(*GROUPS, error="AccessDenied")),
    "instances_denied": case(on(*GROUPS, {"AutoScalingGroups": [group("web"), group("api")]}),
                             on(*INSTANCES, error="AccessDenied")),
    "second_page_of_groups_fails": case(on(*GROUPS, {"AutoScalingGroups": [group("web")]}, error="Throttling", on_page=1)),
    "second_page_of_instances_fails": case(
        on(*GROUPS, {"AutoScalingGroups": [group("web")]}),
        on(*INSTANCES, {"AutoScalingInstances": [instance("i-1", "web")]}, error="Throttling", on_page=1)),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*GROUPS, error="ExpiredToken")),
    "no_region": case(region=""),
}
