import json

from tests.aws_parity import ambient_cases, case, on

SINCE_BASH = "a failed identity call fails the run, also when the service is not in use"

(ORG, ROOTS, LIST, POLICY, TARGETS, PARENTS, ACCOUNTS, ACCOUNTS_UNDER, UNITS_UNDER, ATTACHED) = (("organizations", op) for op in (
    "describe_organization", "list_roots", "list_policies", "describe_policy", "list_targets_for_policy", "list_parents",
    "list_accounts", "list_accounts_for_parent", "list_organizational_units_for_parent", "list_policies_for_target"))
SCP, SETTING = "SERVICE_CONTROL_POLICY", "SCP_EFFECTIVE_ACCOUNTS"
MANAGEMENT, PROD, DEV, TEST = "111111111111", "333333333333", "444444444444", "555555555555"
DOCUMENT = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "é"}]}
IN_USE = on(*ORG, {"Organization": {"Id": "o-abc", "Arn": "arn:o", "FeatureSet": "ALL", "MasterAccountId": MANAGEMENT}})
ROOT = on(*ROOTS, {"Roots": [{"Id": "r-root", "Arn": "arn:r", "Name": "Root", "PolicyTypes": [
    {"Type": "TAG_POLICY", "Status": "ENABLED"}, {"Type": SCP, "Status": "ENABLED"}]}]})


def summary(ident: str, name: str, managed: bool = False) -> dict:
    return {"Id": ident, "Arn": f"arn:{ident}", "Name": name, "Type": SCP, "AwsManaged": managed}


def policy(ident: str, body: dict, **extra) -> dict:
    return on(*POLICY, {"Policy": body}, when={"PolicyId": ident}, **extra)


def targets(ident: str, *pages: list, **extra) -> dict:
    return on(*TARGETS, *({"Targets": page} for page in pages), when={"PolicyId": ident}, **extra)


def target(ident: str, kind: str) -> dict:
    return {"TargetId": ident, "Arn": f"arn:{ident}", "Name": ident, "Type": kind}


def parent(child: str, ident: str = "", kind: str = "ORGANIZATIONAL_UNIT", **extra) -> dict:
    return on(*PARENTS, {"Parents": [{"Id": ident, "Type": kind}] if ident else []}, when={"ChildId": child}, **extra)


def under(ident: str, accounts: list, units: list) -> list[dict]:
    """What is directly under a root or OU, one entry on each page."""
    where = {"when": {"ParentId": ident}}
    return [on(*ACCOUNTS_UNDER, *([{"Accounts": [{"Id": a}]} for a in accounts] or [{"Accounts": []}]), **where),
            on(*UNITS_UNDER, *([{"OrganizationalUnits": [{"Id": u}]} for u in units] or [{"OrganizationalUnits": []}]), **where)]


FULL_ACCESS, DENY = summary("p-full", "FullAWSAccess", managed=True), summary("p-deny", "DenyLeave")
LISTED = on(*LIST, {"Policies": [FULL_ACCESS]}, {"Policies": [DENY]}, when={"Filter": SCP})
DOCUMENTS = [policy("p-full", {"PolicySummary": FULL_ACCESS, "Content": json.dumps(DOCUMENT)}),
             policy("p-deny", {"PolicySummary": DENY, "Content": '{"Statement": [], "x": [1, 1.5, false, null]}'})]
FULL_TARGETS = targets("p-full", [target("r-root", "ROOT")], [target(PROD, "ACCOUNT")])
DENY_TARGETS = targets("p-deny", [target("ou-a", "ORGANIZATIONAL_UNIT"), target(PROD, "ACCOUNT")])
READ = [IN_USE, ROOT, LISTED, *DOCUMENTS, FULL_TARGETS, DENY_TARGETS]
# root -> ou-a -> ou-b -> PROD, DEV under ou-a, MANAGEMENT and TEST under the root.
WALK = [parent(PROD, "ou-b"), parent(DEV, "ou-a"), parent("ou-b", "ou-a"), parent("ou-a", "r-root", "ROOT"),
        parent(MANAGEMENT, "r-root", "ROOT")]
TREE = [*under("r-root", [MANAGEMENT, TEST], ["ou-a", "ou-c"]), *under("ou-a", [DEV], ["ou-b"]), *under("ou-b", [PROD], []),
        *under("ou-c", [], [])]
EVERYONE = on(*ACCOUNTS, {"Accounts": [{"Id": PROD}, {"Id": MANAGEMENT}]}, {"Accounts": [{"Id": DEV}, {"Id": TEST}]})
DENIED_LEVELS = [on(*ATTACHED, {"Policies": []}, when={"TargetId": DEV}),
                 on(*ATTACHED, {"Policies": [DENY]}, {"Policies": [FULL_ACCESS]}, when={"TargetId": "ou-a"}),
                 on(*ATTACHED, {"Policies": [FULL_ACCESS]}, when={"TargetId": "r-root"})]
NOT_IN_USE = on(*ORG, error="AWSOrganizationsNotInUseException", message="Your account is not a member of an organization.")
DEEP = [parent(PROD, "ou-0"), *(parent(f"ou-{n}", f"ou-{n + 1}") for n in range(12))]


def effective(accounts: str, *rules: dict) -> dict:
    return case(*rules, env={SETTING: accounts})


CASES = {
    "empty": case(IN_USE, on(*ROOTS, {"Roots": []}), on(*LIST, {"Policies": []})),
    "populated": case(*READ, region="us-gov-west-1"),
    "scps_not_enabled": case(
        IN_USE, on(*ROOTS, {"Roots": [{"Id": "r-1", "PolicyTypes": [{"Type": SCP, "Status": "PENDING_ENABLE"},
                                                                  {"Type": "TAG_POLICY", "Status": "ENABLED"}]}]},
                   {"Roots": [{"Id": "r-2"}, {"Id": "r-3", "PolicyTypes": []}]}), on(*LIST, {"Policies": []})),
    "second_root_enabled": case(IN_USE, on(*ROOTS, {"Roots": [{"Id": "r-1"}]}, {"Roots": [
        {"Id": "r-2", "PolicyTypes": [{"Type": SCP, "Status": "ENABLED"}]}]}), on(*LIST, {"Policies": []})),
    # What describe-policy leaves out comes from the list; content that does not parse is null.
    "policy_details_missing": case(
        IN_USE, ROOT, on(*LIST, {"Policies": [FULL_ACCESS, DENY, {"Id": "p-bare"}, summary("p-text", "Text"), summary("p-renamed", "Old", True)]}),
        policy("p-full", {}), policy("p-deny", {"PolicySummary": {}, "Content": ""}), policy("p-bare", {"PolicySummary": {}}),
        policy("p-text", {"PolicySummary": summary("p-text", "Text"), "Content": "{not json"}),
        policy("p-renamed", {"PolicySummary": summary("p-new", "New"), "Content": "[]"}),
        on(*TARGETS, {"Targets": []})),
    "one_policy_denied": case(IN_USE, ROOT, LISTED, DOCUMENTS[0], policy("p-deny", {}, error="AccessDeniedException"),
                              targets("p-full", [], error="ThrottlingException"), DENY_TARGETS),
    "targets_second_page_fails": case(IN_USE, ROOT, LISTED, *DOCUMENTS, FULL_TARGETS,
                                      targets("p-deny", [target("ou-a", "ORGANIZATIONAL_UNIT")], error="ServiceException", on_page=1)),
    "member_account": case(IN_USE, on(*ROOTS, error="AccessDeniedException"), on(*LIST, error="AccessDeniedException")),
    "list_denied": case(IN_USE, ROOT, on(*LIST, error="AccessDeniedException")),
    "roots_throttled": case(IN_USE, on(*ROOTS, error="TooManyRequestsException"), LISTED, *DOCUMENTS, FULL_TARGETS, DENY_TARGETS),
    "organization_denied": case(on(*ORG, error="AccessDeniedException"), ROOT, LISTED, *DOCUMENTS, FULL_TARGETS, DENY_TARGETS),
    "everything_expired": case(on("sts", "get_caller_identity", error="ExpiredTokenException"), *(
        on(*op, error="ExpiredTokenException") for op in (ORG, ROOTS, LIST))),
    "not_in_use": case(NOT_IN_USE),
    "not_in_use_effective": effective("all", NOT_IN_USE),
    "not_in_use_no_identity": case(on("sts", "get_caller_identity", error="AccessDenied"), NOT_IN_USE),
    "no_region": case(NOT_IN_USE, region=""),
    "effective_named": effective(f" {PROD}, {DEV},\t{PROD},,{MANAGEMENT}", *READ, *WALK),
    "effective_blank": effective("  ", *READ),
    "effective_only_commas": effective(",", *READ),
    "effective_all": effective("All", *READ, EVERYONE, *TREE),
    "effective_all_no_roots": effective("all", IN_USE, on(*ROOTS, error="AccessDeniedException"), *READ[2:], EVERYONE, *WALK,
                                        parent(TEST, "r-root", "ROOT")),
    # The accounts and OUs under a branch that failed are asked for their parent.
    "effective_all_branch_fails": effective(
        "all", *READ, EVERYONE, TREE[0], TREE[1], on(*ACCOUNTS_UNDER, error="TooManyRequestsException", when={"ParentId": "ou-a"}),
        on(*UNITS_UNDER, error="AccessDeniedException", when={"ParentId": "ou-a"}), *TREE[4:], *WALK),
    "effective_tree_with_a_cycle": effective("all", *READ, on(*ACCOUNTS, {"Accounts": [{"Id": PROD}]}), *under("r-root", [], ["ou-a"]),
                                             *under("ou-a", [], ["ou-b"]), *under("ou-b", [PROD], ["ou-a"])),
    "effective_accounts_denied": effective("all", *READ, on(*ACCOUNTS, error="AccessDeniedException")),
    "effective_asks_each_level": effective(DEV, IN_USE, ROOT, LISTED, *DOCUMENTS, FULL_TARGETS,
                                           targets("p-deny", [], error="AccessDeniedException"), *WALK, *DENIED_LEVELS),
    "effective_list_denied": effective(f"{DEV},{MANAGEMENT}", IN_USE, ROOT, on(*LIST, error="AccessDeniedException"), *WALK, *DENIED_LEVELS,
                                       on(*ATTACHED, error="TooManyRequestsException", when={"TargetId": MANAGEMENT})),
    "effective_level_denied": effective(f"{DEV},{PROD}", IN_USE, ROOT, on(*LIST, error="AccessDeniedException"), *WALK, DENIED_LEVELS[0],
                                        on(*ATTACHED, error="AccessDeniedException")),
    "effective_describe_policy_failed": effective(DEV, IN_USE, ROOT, LISTED, DOCUMENTS[0], policy("p-deny", {}, error="ServiceException"),
                                                  FULL_TARGETS, DENY_TARGETS, *WALK),
    "effective_one_account_fails": effective(f"{PROD},{DEV},nope,{TEST}", *READ, on(*PARENTS, error="AccessDeniedException", when={"ChildId": DEV}),
                                             parent(TEST), *WALK),
    "effective_bad_ids": effective("12345,1234567890123,*", *READ),
    "effective_no_root_in_reach": effective(PROD, *READ, *DEEP),
    "effective_deepest": effective(PROD, *READ, parent(PROD, "ou-0"), *(parent(f"ou-{n}", f"ou-{n + 1}") for n in range(8)),
                                   parent("ou-8", "r-root", "ROOT")),
    "effective_organization_denied": effective(MANAGEMENT, on(*ORG, error="AccessDeniedException"), *READ[1:], *WALK),
}
CASES |= ambient_cases(CASES["no_region"])
