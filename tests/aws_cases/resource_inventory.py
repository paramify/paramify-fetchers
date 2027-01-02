from tests.aws_parity import case, on

SINCE_BASH = "a failed identity call, and a denied default view or count, fail the run; the resources are counted with an index too, and resource_count_complete says if that is all; what was not read is null, not empty"

INDEXES, VIEWS, VIEW, DEFAULT, SEARCH = (("resource-explorer-2", o) for o in (
    "list_indexes", "list_views", "get_view", "get_default_view", "search"))


def index(region: str, **extra) -> dict:
    return {"Arn": f"arn:index/{region}", "Region": region, "Type": "LOCAL", **extra}


def view(name: str, **extra) -> dict:
    return on(*VIEW, {"View": {"ViewArn": name, "Owner": "111122223333", "Scope": "arn:root",
                               "LastUpdatedAt": "2026-01-01T00:00:00+00:00", **extra}}, when={"ViewArn": name})


def count(total: int) -> dict:
    return on(*SEARCH, {"Count": {"Complete": False, "TotalResources": total}, "Resources": [], "ViewArn": "v"})


ON = on(*INDEXES, {"Indexes": [index("us-gov-west-1", Type="AGGREGATOR")]})
NO_VIEWS, NO_DEFAULT = on(*VIEWS, {"Views": []}), on(*DEFAULT, {})
CASES = {
    "empty": case(on(*INDEXES, {"Indexes": []}), NO_VIEWS, NO_DEFAULT, count(12)),
    "count_of_zero": case(on(*INDEXES, {"Indexes": []}), NO_VIEWS, NO_DEFAULT, count(0)),
    "count_left_out": case(on(*INDEXES, {"Indexes": []}), NO_VIEWS, NO_DEFAULT, on(*SEARCH, {})),
    "count_without_total": case(on(*INDEXES, {"Indexes": []}), NO_VIEWS, NO_DEFAULT, on(*SEARCH, {"Count": {"Complete": False}})),
    # Only the first page of the search is read.
    "count_has_more_pages": case(on(*INDEXES, {"Indexes": []}), NO_VIEWS, NO_DEFAULT,
                                 on(*SEARCH, {"Count": {"TotalResources": 7}}, {"Count": {"TotalResources": 9}})),
    "later_count_page_fails": case(on(*INDEXES, {"Indexes": []}), NO_VIEWS, NO_DEFAULT,
                                   on(*SEARCH, {"Count": {"TotalResources": 7}}, error="ThrottlingException", on_page=1)),
    "populated": case(
        on(*INDEXES, {"Indexes": [index("us-gov-west-1", Type="AGGREGATOR"), index("us-gov-east-1")]}, {"Indexes": [{"Arn": "a"}]}),
        on(*VIEWS, {"Views": ["v-é", "v-1"]}, {"Views": ["v-2"]}),
        view("v-é", Filters={"FilterString": ""}, IncludedProperties=[{"Name": "tags"}]), view("v-1"),
        view("v-2", IncludedProperties=[]), on(*DEFAULT, {"ViewArn": "v-1"}), count(1000)),
    "lists_left_out": case(on(*INDEXES, {}), on(*VIEWS, {}), NO_DEFAULT, count(3)),
    # With an index and no default view, there is no search.
    "view_left_out": case(ON, on(*VIEWS, {"Views": ["v-1"]}), on(*VIEW, {}), on(*DEFAULT, {"ViewArn": ""})),
    "not_in_use": case(on(*INDEXES, error="ResourceNotFoundException")),
    "not_enabled": case(on(*INDEXES, error="AccessDeniedException", message="Resource Explorer is not enabled")),
    "not_in_use_without_identity": case(on("sts", "get_caller_identity", error="AccessDenied"),
                                        on(*INDEXES, error="ResourceNotFoundException")),
    "indexes_denied": case(on(*INDEXES, error="AccessDeniedException"), on(*VIEWS, {"Views": ["v-1"]}), view("v-1"),
                           on(*DEFAULT, {"ViewArn": "v-1"}), count(5)),
    "views_denied": case(ON, on(*VIEWS, error="AccessDeniedException"), on(*DEFAULT, {"ViewArn": "v-1"}), count(2)),
    "view_denied": case(ON, on(*VIEWS, {"Views": ["v-1", "v-2"]}), on(*VIEW, when={"ViewArn": "v-1"}, error="AccessDeniedException"),
                        view("v-2"), on(*DEFAULT, {"ViewArn": "v-2"}), count(2)),
    # AWS then searches with a view of its own.
    "no_index_in_this_region": case(ON, NO_VIEWS, on(*DEFAULT, error="ResourceNotFoundException"), count(8)),
    "count_denied": case(ON, NO_VIEWS, on(*DEFAULT, {"ViewArn": "v-1"}), on(*SEARCH, error="AccessDeniedException")),
    "default_and_count_denied": case(on(*INDEXES, {"Indexes": []}), NO_VIEWS, on(*DEFAULT, error="AccessDeniedException"),
                                     on(*SEARCH, error="AccessDeniedException")),
    "default_denied_with_a_failure": case(ON, on(*VIEWS, error="ThrottlingException"), on(*DEFAULT, error="AccessDeniedException"), count(2)),
    "second_page_fails": case(on(*INDEXES, {"Indexes": [index("us-gov-west-1")]}, error="ThrottlingException", on_page=1),
                              on(*VIEWS, {"Views": ["v-1"]}, error="ThrottlingException", on_page=1), NO_DEFAULT, count(1)),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*INDEXES, error="ExpiredToken"),
                        on(*VIEWS, error="ExpiredToken"), on(*DEFAULT, error="ExpiredToken"), on(*SEARCH, error="ExpiredToken")),
    "no_region": case(region=""),
}
