from tests.aws_parity import ambient_cases, case, on

SINCE_BASH = "a failed identity call fails the run, also when the service is not in use; what was not read is null, not empty or false"

STATE, PROTECTIONS, ATTACKS = ("shield", "get_subscription_state"), ("shield", "list_protections"), ("shield", "list_attacks")
ACTIVE = on(*STATE, {"SubscriptionState": "ACTIVE"})
ARN = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/{}/1"


def protection(name: str, **extra) -> dict:
    return {"Id": f"id-{name}", "Name": name, "ResourceArn": ARN.format(name), **extra}


def attack(name: str, **extra) -> dict:
    return {"AttackId": name, "ResourceArn": ARN.format("web"), "StartTime": "2026-11-01T10:00:00+00:00", **extra}


VECTORS = [{"VectorType": "SYN_FLOOD"}, {"VectorType": "UDP_TRAFFIC"}]
ENDED = attack("ended", EndTime="2026-11-01T10:30:00.500000+00:00", AttackVectors=VECTORS)
PROTECTED = on(*PROTECTIONS, {"Protections": [protection("web", ProtectionArn="arn:aws:shield::111122223333:protection/1",
                                                         HealthCheckIds=["h"])]}, {"Protections": [protection("api"), {}]})
ATTACKED = on(*ATTACKS, {"AttackSummaries": [ENDED, attack("ongoing")]}, {"AttackSummaries": [attack("later", AttackVectors=[]), {}]})
QUIET = [on(*PROTECTIONS, {"Protections": []}), on(*ATTACKS, {"AttackSummaries": []})]


def lookback(value: str) -> dict:
    return case(ACTIVE, *QUIET, env={"SHIELD_ATTACK_LOOKBACK_DAYS": value})


CASES = {
    "empty": case(ACTIVE, *QUIET),
    # An answer without its list: no protections, but not "no attacks".
    "no_list_keys": case(ACTIVE, on(*PROTECTIONS, {}), on(*ATTACKS, {})),
    "populated": case(ACTIVE, PROTECTED, ATTACKED),
    "inactive": case(on(*STATE, {"SubscriptionState": "INACTIVE"})),
    "never_subscribed": case(on(*STATE, error="SubscriptionRequiredException")),
    "not_found_reads_as_not_subscribed": case(on(*STATE, error="ResourceNotFoundException")),
    # The run then succeeds although the account is unknown.
    "never_subscribed_and_no_identity": case(on("sts", "get_caller_identity", error="AccessDenied"),
                                             on(*STATE, error="SubscriptionRequiredException")),
    "inactive_and_no_identity": case(on("sts", "get_caller_identity", error="AccessDenied"), on(*STATE, {"SubscriptionState": "INACTIVE"})),
    "state_missing": case(on(*STATE, {})),
    "state_denied": case(on(*STATE, error="AccessDeniedException")),
    "protections_denied": case(ACTIVE, on(*PROTECTIONS, error="AccessDeniedException"), ATTACKED),
    "protections_second_page_fails": case(ACTIVE, on(*PROTECTIONS, {"Protections": [protection("web")]}, error="ThrottlingException", on_page=1),
                                          ATTACKED),
    "attacks_denied": case(ACTIVE, PROTECTED, on(*ATTACKS, error="AccessDeniedException")),
    "attacks_second_page_fails": case(ACTIVE, PROTECTED, on(*ATTACKS, {"AttackSummaries": [ENDED]}, error="ThrottlingException", on_page=1)),
    "no_region": case(ACTIVE, *QUIET, region=""),
    "lookback_30": lookback("30"),
    "lookback_blank_is_the_default": lookback(""),
    "lookback_leading_zero_is_decimal": lookback("0365"),
    "lookback_08": lookback("08"),
    "lookback_smallest": lookback("1"),
    "lookback_largest": lookback("3650"),
    "lookback_zero": lookback("0"),
    "lookback_zeros": lookback("0000"),
    "lookback_too_long": lookback("00000"),
    "lookback_too_large": lookback("3651"),
    "lookback_negative": lookback("-5"),
    "lookback_not_a_number": lookback("1.5"),
    "bad_lookback_and_no_identity": case(on("sts", "get_caller_identity", error="AccessDenied"), env={"SHIELD_ATTACK_LOOKBACK_DAYS": "x"}),
}
CASES |= ambient_cases(CASES["no_region"])
