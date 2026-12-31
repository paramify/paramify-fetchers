from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

POLICIES, ALARMS = ("autoscaling", "describe_policies"), ("cloudwatch", "describe_alarms")


def policy(name: str, **extra) -> dict:
    return {"AutoScalingGroupName": "web", "PolicyName": name, "PolicyType": "TargetTrackingScaling",
            "PolicyARN": f"arn:aws-us-gov:autoscaling:us-gov-west-1:111122223333:policy/{name}", "Enabled": True, **extra}


def alarm(name: str, **extra) -> dict:
    return {"AlarmName": name, "ActionsEnabled": False, "StateValue": "OK", "AlarmActions": [], "Period": 60,
            "Threshold": 80.5, "StateUpdatedTimestamp": "2026-01-01T00:00:00.123000+00:00", **extra}


CASES = {
    "empty": case(on(*POLICIES, {"ScalingPolicies": []}), on(*ALARMS, {"MetricAlarms": [], "CompositeAlarms": []})),
    "populated": case(
        on(*POLICIES, {"ScalingPolicies": [policy("cpu", TargetTrackingConfiguration={
            "TargetValue": 50.0, "DisableScaleIn": False}), policy("b", Enabled=False)]},
           {"ScalingPolicies": [policy("a-é", ScalingAdjustment=0, Alarms=[])]}),
        # Composite alarms are not part of this evidence.
        on(*ALARMS, {"MetricAlarms": [alarm("z", Threshold=0.0), alarm("a", ActionsEnabled=True)],
                     "CompositeAlarms": [{"AlarmName": "both"}]},
           {"MetricAlarms": [alarm("m", Dimensions=[{"Name": "n", "Value": "v"}])], "CompositeAlarms": []})),
    "lists_left_out": case(on(*POLICIES, {}), on(*ALARMS, {})),
    "policies_denied": case(on(*POLICIES, error="AccessDenied"), on(*ALARMS, {"MetricAlarms": [alarm("a")]})),
    "alarms_denied": case(on(*POLICIES, {"ScalingPolicies": [policy("cpu")]}), on(*ALARMS, error="AccessDenied")),
    "both_denied": case(on(*POLICIES, error="Throttling"), on(*ALARMS, error="AccessDenied")),
    "second_page_fails": case(on(*POLICIES, {"ScalingPolicies": [policy("cpu")]}, error="Throttling", on_page=1),
                              on(*ALARMS, {"MetricAlarms": [alarm("a")]}, error="Throttling", on_page=1)),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*POLICIES, error="ExpiredToken"),
                        on(*ALARMS, error="ExpiredToken")),
    "no_region": case(region=""),
}
