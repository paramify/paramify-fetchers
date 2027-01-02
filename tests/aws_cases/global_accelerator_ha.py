from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

LIST, LISTENERS, GROUPS = (("globalaccelerator", o) for o in ("list_accelerators", "list_listeners", "list_endpoint_groups"))


def accelerator(name: str, **extra) -> dict:
    return {"AcceleratorArn": f"arn:acc/{name}", "Name": name, "Enabled": False, "Status": "DEPLOYED",
            "CreatedTime": "2026-01-01T00:00:00+00:00", **extra}


def listener(name: str, **extra) -> dict:
    return {"ListenerArn": f"arn:lis/{name}", "PortRanges": [{"FromPort": 443, "ToPort": 443}], "Protocol": "TCP", **extra}


def group(name: str, **extra) -> dict:
    return {"EndpointGroupArn": f"arn:grp/{name}", "EndpointGroupRegion": "us-east-1", "TrafficDialPercentage": 0.0,
            "EndpointDescriptions": [], **extra}


def listeners(name: str, *pages: list, **kwargs) -> dict:
    return on(*LISTENERS, *({"Listeners": page} for page in pages), when={"AcceleratorArn": f"arn:acc/{name}"}, **kwargs)


def groups(name: str, *pages: list, **kwargs) -> dict:
    return on(*GROUPS, *({"EndpointGroups": page} for page in pages), when={"ListenerArn": f"arn:lis/{name}"}, **kwargs)


TWO = on(*LIST, {"Accelerators": [accelerator("b"), accelerator("a")]})
CASES = {
    "empty": case(on(*LIST, {"Accelerators": []})),
    "populated": case(
        on(*LIST, {"Accelerators": [accelerator("b", IpSets=[]), accelerator("a-é", Enabled=True)]},
           {"Accelerators": [accelerator("c")]}),
        listeners("b", [listener("2", ClientAffinity="NONE")], [listener("1")]), listeners("a-é", []), listeners("c", [listener("3")]),
        groups("2", [group("y", TrafficDialPercentage=100.0)], [group("x")]), groups("1", []), groups("3", [group("z")])),
    "lists_left_out": case(on(*LIST, {})),
    "listeners_left_out": case(TWO, on(*LISTENERS, {})),
    # Null, not [].
    "groups_left_out": case(TWO, listeners("b", [listener("1")]), listeners("a", []), on(*GROUPS, {})),
    "not_subscribed": case(on(*LIST, error="SubscriptionRequiredException")),
    "not_enabled": case(on(*LIST, error="AccessDeniedException", message="Global Accelerator is not enabled")),
    "not_subscribed_without_identity": case(on("sts", "get_caller_identity", error="AccessDenied"),
                                            on(*LIST, error="SubscriptionRequiredException")),
    "list_denied": case(on(*LIST, error="AccessDenied")),
    # The same error further on is a failed call, not a service out of use.
    "listeners_denied": case(TWO, listeners("b", error="ResourceNotFoundException"), listeners("a", [listener("1")]),
                             groups("1", [group("x")])),
    "groups_denied": case(TWO, listeners("b", [listener("1"), listener("2")]), listeners("a", []),
                          groups("1", error="AccessDenied"), groups("2", [group("x")])),
    "second_page_fails": case(on(*LIST, {"Accelerators": [accelerator("a")]}, error="ThrottlingException", on_page=1)),
    "second_page_of_details_fails": case(TWO, listeners("b", [listener("1")], error="ThrottlingException", on_page=1),
                                         listeners("a", [listener("2")]),
                                         groups("2", [group("x")], error="ThrottlingException", on_page=1)),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*LIST, error="ExpiredToken")),
    "no_region": case(on(*LIST, {"Accelerators": []}), region=""),
}
