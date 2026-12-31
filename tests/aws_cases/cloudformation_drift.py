from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

OP = ("cloudformation", "describe_stacks")


def stack(name: str, **extra) -> dict:
    return {"StackName": name, "StackId": f"arn:aws-us-gov:cloudformation:us-gov-west-1:111122223333:stack/{name}/1",
            "CreationTime": "2026-01-01T00:00:00+00:00", "StackStatus": "CREATE_COMPLETE",
            "DriftInformation": {"StackDriftStatus": "NOT_CHECKED"}, **extra}


def detail(name: str, **extra) -> dict:
    return on(*OP, {"Stacks": [stack(name, **extra)]}, when={"StackName": name})


CHECKED = {"StackDriftStatus": "DRIFTED", "LastCheckTimestamp": "2026-11-30T08:15:30.123000+00:00"}
UNKNOWN = stack("no-drift-info")
del UNKNOWN["DriftInformation"]
CASES = {
    "empty": case(on(*OP, {"Stacks": []})),
    "no_stacks_key": case(on(*OP, {})),
    # Protection is on, off and absent; the list's own value for it is not used.
    "populated": case(
        detail("web", EnableTerminationProtection=True), detail("app", EnableTerminationProtection=False),
        detail("no-drift-info"), detail("nested", EnableTerminationProtection=True),
        on(*OP, {"Stacks": [stack("web", DriftInformation=CHECKED), stack("app", EnableTerminationProtection=True)]},
           {"Stacks": [UNKNOWN, stack("nested", StackStatus="ROLLBACK_COMPLETE", DriftInformation={
               "StackDriftStatus": "IN_SYNC", "LastCheckTimestamp": "2026-11-29T00:00:00+00:00"})]})),
    "detail_without_a_stack": case(on(*OP, {"Stacks": []}, when={"StackName": "gone"}),
                                   on(*OP, {"Stacks": [stack("gone")]})),
    "list_denied": case(on(*OP, error="AccessDenied")),
    "second_page_fails": case(on(*OP, {"Stacks": [stack("web")]}, error="Throttling", on_page=1)),
    # The stack keeps its row, and the stacks after it keep their own protection.
    "details_denied": case(
        *(on(*OP, when={"StackName": n}, error="AccessDenied") for n in ("a", "c", "d", "e")),
        detail("b", EnableTerminationProtection=True), detail("f", EnableTerminationProtection=False),
        on(*OP, {"Stacks": [stack(n) for n in "abcdef"]})),
    "no_identity": case(on("sts", "get_caller_identity", error="AccessDenied"), on(*OP, {"Stacks": []})),
    "no_region": case(region=""),
}
