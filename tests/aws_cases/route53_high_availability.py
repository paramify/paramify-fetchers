from tests.aws_parity import ambient_cases, case, on

SINCE_BASH = "what was not read is null, not empty"

LIST = ("route53", "list_health_checks")


def check(ident: str, **config) -> dict:
    return {"Id": ident, "CallerReference": ident, "HealthCheckVersion": 1,
            "HealthCheckConfig": {"Type": "HTTPS", "Inverted": False, "FailureThreshold": 3, **config}}


def status(ident: str, *observations: dict, **kwargs) -> dict:
    return on("route53", "get_health_check_status", {"HealthCheckObservations": list(observations)},
              when={"HealthCheckId": ident}, **kwargs)


def observation(region: str, text: str) -> dict:
    return {"Region": region, "IPAddress": "192.0.2.1",
            "StatusReport": {"Status": text, "CheckedTime": "2026-01-01T00:00:00.123000+00:00"}}


CASES = {
    "empty": case(on(*LIST, {"HealthChecks": []})),
    "populated": case(
        on(*LIST, {"HealthChecks": [check("hc-2", Disabled=False), check("hc-1", SearchString="é")]},
           {"HealthChecks": [check("hc-3", Type="CALCULATED")]}),
        status("hc-1", observation("us-west-1", "Success"), observation("eu-west-1", "Failure")),
        status("hc-2", observation("us-east-1", "Success")), status("hc-3")),
    "list_left_out": case(on(*LIST, {})),
    # Null, not [].
    "observations_left_out": case(on(*LIST, {"HealthChecks": [check("hc-1")]}), on("route53", "get_health_check_status", {})),
    "list_denied": case(on(*LIST, error="AccessDenied")),
    "status_denied": case(on(*LIST, {"HealthChecks": [check("hc-1"), check("hc-2"), check("hc-3")]}),
                          status("hc-1", observation("us-west-1", "Success")), status("hc-2", error="AccessDenied"),
                          status("hc-3", observation("us-west-1", "Failure"))),
    "second_page_fails": case(on(*LIST, {"HealthChecks": [check("hc-1")]}, error="Throttling", on_page=1)),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*LIST, error="ExpiredToken")),
    # us-east-1 is then used and recorded.
    "no_region": case(on(*LIST, {"HealthChecks": []}), region=""),
}
CASES |= ambient_cases(CASES["no_region"])
