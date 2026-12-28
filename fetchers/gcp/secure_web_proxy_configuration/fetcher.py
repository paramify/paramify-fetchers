#!/usr/bin/env python3
"""Secure Web Proxy gateways in one project, with the policies, rules and URL lists that decide what they let out."""

import logging
import os
import re
import sys
from pathlib import Path

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from gcp_common import (  # noqa: E402
    CLOUD_PLATFORM_SCOPE,
    Collector,
    basename,
    build_payload,
    credentials,
    first,
    list_all,
    location_ids,
    resolve_project,
    rest_service,
    sanitize_for_filename,
    service_disabled,
    write_evidence,
    report_failure,
)

logger = logging.getLogger("gcp_secure_web_proxy_configuration")

# Network Services and Network Security list methods accept cloud-platform only.
SCOPES = [CLOUD_PLATFORM_SCOPE]

SWP_GATEWAY_TYPE = "SECURE_WEB_GATEWAY"
# Entries of one URL list written to the evidence; entry_count always holds the real number.
MAX_URL_LIST_ENTRIES = 500


class _Unparsed(Exception):
    """The expression is outside the forms this fetcher reads."""


# --- pure transforms: the session matcher ---

_TOKEN = re.compile(
    r"""\s*(?:
        (?P<str>'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*")
      | (?P<op>&&|\|\||==|!=|<=|>=|[!(),.<>+\[\]])
      | (?P<word>[A-Za-z_][A-Za-z0-9_]*|\d+)
    )""",
    re.VERBOSE,
)


def _tokens(expression: str) -> list[tuple[str, str]]:
    """(kind, text) tokens of a CEL expression; anything outside the small set read here is _Unparsed."""
    found, pos, text = [], 0, expression.rstrip()
    while pos < len(text):
        match = _TOKEN.match(text, pos)
        if not match:
            raise _Unparsed
        kind = match.lastgroup
        value = match.group(kind)
        # A word right before a string is a raw or bytes literal (r'..', b'..'), whose escapes read differently.
        if kind == "str" and found and found[-1][0] == "word":
            raise _Unparsed
        found.append((kind, value))
        pos = match.end()
    return found


def _unquote(literal: str) -> str:
    if "\\" in literal:
        raise _Unparsed
    return literal[1:-1]


def _closing(tokens, start: int) -> int:
    """Index of the ')' that closes the '(' at `start`."""
    depth = 0
    for i in range(start, len(tokens)):
        if tokens[i] == ("op", "("):
            depth += 1
        elif tokens[i] == ("op", ")"):
            depth -= 1
            if depth == 0:
                return i
    raise _Unparsed


_BOOLEAN_END = (("op", "&&"), ("op", "||"), ("op", ")"))


def _atom(tokens) -> tuple:
    """One comparison or call: a source term this fetcher knows, or a term that says nothing about the source."""
    if not tokens:
        raise _Unparsed
    texts = [t for _k, t in tokens]
    kinds = [k for k, _t in tokens]
    if texts == ["true"] or texts == ["false"]:
        return ("literal", texts[0])
    if texts[:4] == ["source", ".", "matchServiceAccount", "("] and kinds[4:] == ["str", "op"] and texts[5:] == [")"]:
        return ("service_account", _unquote(texts[4]))
    if texts[:4] == ["source", ".", "matchTag", "("] and kinds[4:] == ["str", "op"] and texts[5:] == [")"]:
        return ("secure_tag", _unquote(texts[4]))
    if texts[:6] == ["inIpRange", "(", "source", ".", "ip", ","] and kinds[6:] == ["str", "op"] and texts[7:] == [")"]:
        return ("ip_range", _unquote(texts[6]))
    if texts[:4] == ["source", ".", "ip", "=="] and kinds[4:] == ["str"]:
        return ("ip_range", _unquote(texts[4]))
    if kinds[:1] == ["str"] and texts[1:] == ["==", "source", ".", "ip"]:
        return ("ip_range", _unquote(texts[0]))
    if ("word", "source") in tokens:
        raise _Unparsed  # a source term in a form not read here
    return ("other", " ".join(texts))


def _parse(tokens) -> tuple:
    """A tree of ("or", [..]), ("and", [..]), ("not", x) and atoms."""

    def parse_or(pos):
        node, pos = parse_and(pos)
        parts = [node]
        while pos < len(tokens) and tokens[pos] == ("op", "||"):
            node, pos = parse_and(pos + 1)
            parts.append(node)
        return (parts[0] if len(parts) == 1 else ("or", parts)), pos

    def parse_and(pos):
        node, pos = parse_unary(pos)
        parts = [node]
        while pos < len(tokens) and tokens[pos] == ("op", "&&"):
            node, pos = parse_unary(pos + 1)
            parts.append(node)
        return (parts[0] if len(parts) == 1 else ("and", parts)), pos

    def parse_unary(pos):
        if pos < len(tokens) and tokens[pos] == ("op", "!"):
            node, pos = parse_unary(pos + 1)
            return ("not", node), pos
        if pos < len(tokens) and tokens[pos] == ("op", "("):
            close = _closing(tokens, pos)
            if close + 1 == len(tokens) or tokens[close + 1] in _BOOLEAN_END:
                node, end = parse_or(pos + 1)
                if end != close:
                    raise _Unparsed
                return node, close + 1
        end, depth = pos, 0
        while end < len(tokens):
            if tokens[end] == ("op", "("):
                depth += 1
            elif tokens[end] == ("op", ")"):
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0 and tokens[end] in _BOOLEAN_END:
                break
            end += 1
        return _atom(tokens[pos:end]), end

    node, pos = parse_or(0)
    if pos != len(tokens):
        raise _Unparsed
    return node


def _source_terms(node) -> list[tuple]:
    if node[0] in ("or", "and"):
        return [term for child in node[1] for term in _source_terms(child)]
    if node[0] == "not":
        return _source_terms(node[1])
    return [node] if node[0] in ("service_account", "secure_tag", "ip_range") else []


def _needs(node) -> tuple[bool, bool]:
    """(every match names a service account or tag, every match names some source)."""
    kind = node[0]
    if kind in ("service_account", "secure_tag"):
        return True, True
    if kind == "ip_range":
        # A /0 range holds every address, so it narrows nothing.
        return False, not node[1].endswith("/0")
    if kind == "and":
        needs = [_needs(child) for child in node[1]]
        return any(n[0] for n in needs), any(n[1] for n in needs)
    if kind == "or":
        needs = [_needs(child) for child in node[1]]
        return all(n[0] for n in needs), all(n[1] for n in needs)
    if kind == "not" and _source_terms(node[1]):
        raise _Unparsed  # "not this identity" matches everyone else
    return False, False


def source_match(session_matcher) -> dict:
    """Which source a session matcher needs, read only from the forms Google documents for it."""
    unparsed = {
        "source_restriction": "unparsed",
        "source_service_accounts": [],
        "source_secure_tags": [],
        "source_ip_ranges": [],
        "matches_every_session": None,
    }
    if not isinstance(session_matcher, str) or not session_matcher.strip():
        return unparsed
    try:
        tree = _parse(_tokens(session_matcher))
        workload, any_source = _needs(tree)
    except _Unparsed:
        return unparsed
    terms = _source_terms(tree)
    return {
        "source_restriction": "workload_identity" if workload else "ip_range" if any_source else "none",
        "source_service_accounts": sorted({v for k, v in terms if k == "service_account"}),
        "source_secure_tags": sorted({v for k, v in terms if k == "secure_tag"}),
        "source_ip_ranges": sorted({v for k, v in terms if k == "ip_range"}),
        "matches_every_session": tree == ("literal", "true"),
    }


_URL_LIST_REFERENCE = re.compile(r"""inUrlList\s*\([^()]*(?:\([^()]*\)[^()]*)*,\s*['"]([^'"]+)['"]\s*\)""")


def url_lists_referenced(*matchers) -> list[str]:
    return sorted({name for m in matchers if isinstance(m, str) for name in _URL_LIST_REFERENCE.findall(m)})


# --- pure transforms: records ---

def relative_name(reference) -> str | None:
    """`projects/...` part of a resource reference, which may arrive as a full URL."""
    text = str(reference or "")
    start = text.find("projects/")
    return text[start:] if start >= 0 else (text or None)


def location_of(name) -> str | None:
    parts = str(name or "").split("/")
    return parts[parts.index("locations") + 1] if "locations" in parts[:-1] else None


def _in_location(reference) -> str | None:
    """`locations/<location>/<collection>/<id>` of a reference: what two spellings of one resource share when one
    names the project by id and the other by number."""
    parts = (relative_name(reference) or "").split("/")
    return "/".join(parts[parts.index("locations"):]) if "locations" in parts else None


def _project_of(reference) -> str | None:
    parts = (relative_name(reference) or "").split("/")
    return parts[1] if len(parts) > 1 and parts[0] == "projects" else None


def same_resource(one, other) -> bool:
    """True when two references name one resource: the same location, collection and id, in the same project.

    The project parts are equal, or one is a project number and the other a project id, which Google uses for the
    same project in different places. Two different ids, or two different numbers, are two projects.
    """
    tail = _in_location(one)
    if tail is None or tail != _in_location(other):
        return False
    a, b = _project_of(one), _project_of(other)
    return a == b or (bool(a) and bool(b) and a.isdigit() != b.isdigit())


def gateway_record(gateway: dict) -> dict:
    name = first(gateway, "name")
    return {
        "name": basename(name),
        "resource_name": name,
        "location": location_of(name),
        "addresses": sorted(first(gateway, "addresses") or []),
        "ports": sorted(first(gateway, "ports") or []),
        "all_ports": bool(first(gateway, "allPorts")),
        "network": relative_name(first(gateway, "network")),
        "subnetwork": relative_name(first(gateway, "subnetwork")),
        "routing_mode": first(gateway, "routingMode"),
        "scope": first(gateway, "scope"),
        "allow_global_access": bool(first(gateway, "allowGlobalAccess")),
        "gateway_security_policy": relative_name(first(gateway, "gatewaySecurityPolicy")),
        "certificate_urls": sorted(first(gateway, "certificateUrls") or []),
        "update_time": first(gateway, "updateTime"),
    }


def policy_record(policy: dict) -> dict:
    name = first(policy, "name")
    return {
        "name": basename(name),
        "resource_name": name,
        "location": location_of(name),
        "description": first(policy, "description"),
        "tls_inspection_policy": relative_name(first(policy, "tlsInspectionPolicy")),
        "update_time": first(policy, "updateTime"),
    }


def rule_record(rule: dict, policy_name: str | None = None) -> dict:
    """Normalize one rule. `policy_name` is the policy whose list returned it; without it the rule's own name is cut."""
    name = first(rule, "name")
    session = first(rule, "sessionMatcher")
    application = first(rule, "applicationMatcher")
    source = source_match(session)
    no_application_test = application is None or application.strip() in ("", "true")
    return {
        "name": basename(name),
        "resource_name": name,
        "policy_resource_name": policy_name or (name.rsplit("/rules/", 1)[0] if name and "/rules/" in name else None),
        "location": location_of(name),
        # The API leaves out a number that is 0 and a flag that is false.
        "priority": first(rule, "priority") or 0,
        "enabled": bool(first(rule, "enabled")),
        "action": first(rule, "basicProfile"),
        "session_matcher": session,
        "application_matcher": application,
        "tls_inspection_enabled": bool(first(rule, "tlsInspectionEnabled")),
        "description": first(rule, "description"),
        **{k: v for k, v in source.items() if k != "matches_every_session"},
        "catch_all": None if source["matches_every_session"] is None
        else bool(source["matches_every_session"] and no_application_test),
        "url_lists_referenced": url_lists_referenced(session, application),
    }


def url_list_record(url_list: dict) -> dict:
    name = first(url_list, "name")
    values = sorted(first(url_list, "values") or [])
    return {
        "name": basename(name),
        "resource_name": name,
        "location": location_of(name),
        "description": first(url_list, "description"),
        "entry_count": len(values),
        "entries": values[:MAX_URL_LIST_ENTRIES],
        "entries_truncated": len(values) > MAX_URL_LIST_ENTRIES,
        "update_time": first(url_list, "updateTime"),
    }


def _string_matches(matches) -> list[str]:
    """`<how>=<value>` for each StringMatch, e.g. exact=sa@p.iam.gserviceaccount.com."""
    found = []
    for match in matches:
        for how in ("exact", "prefix", "suffix", "contains"):
            if isinstance(match, dict) and match.get(how) is not None:
                found.append(f"{how}={match[how]}")
    return found


def _names_a_source(source: dict) -> bool:
    """True when a request source holds a service account, a tag value, a certificate principal or an IP block
    narrower than /0. An empty source, and a block of length 0, match every caller."""
    resources = source.get("resources") or []
    return bool(
        any(res.get("iamServiceAccount") or (res.get("tagValueIdSet") or {}).get("ids") for res in resources)
        or source.get("principals")
        or any(block.get("length") for block in source.get("ipBlocks") or [])
    )


def _rule_names_its_source(rule: dict) -> bool:
    """A rule matches when any of its sources or notSources matches, so every source must name something, and a
    notSources entry (everyone but these) leaves the rule open to the rest."""
    origin = rule.get("from") or {}
    sources = origin.get("sources") or []
    return bool(sources) and not origin.get("notSources") and all(_names_a_source(s) for s in sources)


def authz_policy_record(policy: dict) -> dict:
    """An authorization policy: the other kind of policy a Secure Web Proxy gateway can be the target of."""
    name = first(policy, "name")
    rules = (first(policy, "httpRules") or []) + (first(policy, "networkRules") or [])
    sources = [s for r in rules for s in (r.get("from") or {}).get("sources") or []]
    resources = [res for s in sources for res in s.get("resources") or []]
    return {
        "name": basename(name),
        "resource_name": name,
        "location": location_of(name),
        "action": first(policy, "action"),
        "policy_profile": first(policy, "policyProfile"),
        "targets": sorted(relative_name(t) for t in (first(policy, "target") or {}).get("resources") or [] if t),
        "rule_count": len(rules),
        "rules_without_source": sum(1 for r in rules if not _rule_names_its_source(r)),
        "source_service_accounts": sorted(set(_string_matches(
            [res["iamServiceAccount"] for res in resources if res.get("iamServiceAccount")]))),
        "source_tag_value_ids": sorted(
            {i for res in resources for i in (res.get("tagValueIdSet") or {}).get("ids") or []}),
        "source_ip_blocks": sorted(
            {f"{b.get('prefix')}/{b.get('length', 0)}" for s in sources for b in s.get("ipBlocks") or []}),
        "source_principals": sorted(set(_string_matches(
            [p.get("principal") for s in sources for p in s.get("principals") or []]))),
        "update_time": first(policy, "updateTime"),
    }


def targeting(authz_policies: list[dict], gateways: list[dict]) -> list[dict]:
    """The authorization policies that name one of `gateways` as a target; the others guard load balancers."""
    return [a for a in authz_policies
            if any(same_resource(t, g["resource_name"]) for t in a["targets"] for g in gateways)]


def join_records(gateways: list[dict], policies: list[dict], rules: list[dict], authz_policies: list[dict],
                 *, policies_read: bool = True) -> None:
    """Tie each gateway to its policies, in place. A policy is matched on its location and id, and on its project
    unless one side names it by number and the other by id."""
    for policy in policies:
        policy["attached_gateways"] = []
        policy["rule_count"] = sum(1 for r in rules if r["policy_resource_name"] == policy["resource_name"])
    for rule in rules:
        rule["policy_attached"] = False
    for gateway in gateways:
        reference = gateway["gateway_security_policy"]
        policy = next((p for p in policies if same_resource(reference, p["resource_name"])), None)
        gateway["gateway_security_policy_found"] = None if not reference or not policies_read else policy is not None
        gateway["tls_inspection_policy"] = policy["tls_inspection_policy"] if policy else None
        gateway["authz_policies"] = sorted(
            a["resource_name"] for a in authz_policies
            if any(same_resource(t, gateway["resource_name"]) for t in a["targets"])
        )
        if policy:
            policy["attached_gateways"].append(gateway["resource_name"])
            for rule in rules:
                if rule["policy_resource_name"] == policy["resource_name"]:
                    rule["policy_attached"] = True
    for policy in policies:
        policy["attached_gateways"].sort()


def summarize(gateways: list[dict], policies: list[dict], rules: list[dict], url_lists: list[dict],
              authz_policies: list[dict], *, gateways_readable: bool | None = True,
              policies_readable: bool | None = True, locations_checked: int = 0) -> dict:
    """`gateways_readable` is None when the Network Services API is not enabled on the project."""
    enforced = [r for r in rules if r.get("policy_attached") and r["enabled"]]
    allow = [r for r in enforced if r["action"] == "ALLOW"]
    in_use = None if gateways_readable is False else bool(gateways)
    with_enabled_rule = {r["policy_resource_name"] for r in enforced}
    return {
        "network_services_api_readable": bool(gateways_readable),
        "policies_readable": policies_readable if gateways else None,
        "locations_checked": locations_checked,
        "secure_web_proxy_in_use": in_use,
        "total_proxies": len(gateways),
        "proxy_locations": sorted({g["location"] for g in gateways if g["location"]}),
        "proxies_with_gateway_security_policy": sum(1 for g in gateways if g.get("gateway_security_policy_found")),
        "proxies_with_policy_not_found": sum(1 for g in gateways if g.get("gateway_security_policy_found") is False),
        "proxies_with_authz_policy": sum(1 for g in gateways if g.get("authz_policies")),
        "proxies_without_policy": sum(
            1 for g in gateways if not g["gateway_security_policy"] and not g.get("authz_policies")),
        "proxies_with_tls_inspection_policy": sum(1 for g in gateways if g.get("tls_inspection_policy")),
        "proxies_without_enforced_rules": sum(
            len(p.get("attached_gateways") or []) for p in policies if p["resource_name"] not in with_enabled_rule),
        "total_gateway_security_policies": len(policies),
        "attached_gateway_security_policies": sum(1 for p in policies if p.get("attached_gateways")),
        "enforced_rules": len(enforced),
        "enforced_allow_rules": len(allow),
        "enforced_deny_rules": sum(1 for r in enforced if r["action"] == "DENY"),
        "disabled_rules": sum(1 for r in rules if r.get("policy_attached") and not r["enabled"]),
        "allow_rules_with_workload_identity": sum(1 for r in allow if r["source_restriction"] == "workload_identity"),
        "allow_rules_with_ip_range_only": sum(1 for r in allow if r["source_restriction"] == "ip_range"),
        "allow_rules_without_source_identity": sum(1 for r in allow if r["source_restriction"] == "none"),
        "allow_rules_unparsed": sum(1 for r in allow if r["source_restriction"] == "unparsed"),
        "catch_all_allow_rules": sum(1 for r in allow if r["catch_all"]),
        "source_service_accounts": sorted({s for r in allow for s in r["source_service_accounts"]}),
        "source_secure_tags": sorted({t for r in allow for t in r["source_secure_tags"]}),
        "rules_with_tls_inspection": sum(1 for r in enforced if r["tls_inspection_enabled"]),
        "total_url_lists": len(url_lists),
        "url_list_entries": sum(u["entry_count"] for u in url_lists),
        "url_lists_truncated": sum(1 for u in url_lists if u["entries_truncated"]),
        "total_authz_policies": len(authz_policies),
        "authz_allow_rules_without_source": sum(
            a["rules_without_source"] for a in authz_policies if a["action"] == "ALLOW"),
    }


# --- collection ---

def _list(method, items_key: str, parent: str) -> list[dict]:
    """Every item under `parent`. list_all raises when a page names locations it could not reach, so a short list
    never reads as the whole one."""
    return list_all(lambda token: method.list(parent=parent, pageToken=token), items_key)


def collect_gateways(project, creds, collector: Collector) -> tuple[list[dict] | None, int, bool]:
    """(Secure Web Proxy gateways or None when unread, locations checked, True when the API is not enabled)."""
    skipped_before = len(collector.skipped)
    locations = None

    def _locations():
        nonlocal locations
        locations = rest_service("networkservices", "v1", creds).projects().locations()
        return location_ids(locations, project)

    def _gateways(ids):
        found = [g for loc in ids for g in _list(locations.gateways(), "gateways", f"projects/{project}/locations/{loc}")]
        return [gateway_record(g) for g in found if g.get("type") == SWP_GATEWAY_TYPE]

    ids = collector.guard("networkservices.projects.locations.list", _locations, tolerate=service_disabled)
    records = None
    if ids is not None:
        records = collector.guard("networkservices.projects.locations.gateways.list", lambda: _gateways(ids),
                                  tolerate=service_disabled)
    if records is None:
        return None, 0, len(collector.skipped) > skipped_before
    return sorted(records, key=lambda g: g["resource_name"] or ""), len(ids), False


def collect_policies(project, creds, locations: list[str], collector: Collector, *,
                     api_may_be_off: bool = True) -> dict | None:
    """Policies, rules, URL lists and authorization policies of the locations that hold a proxy, or None when unread.

    `api_may_be_off` is False when a proxy names a gateway security policy: that policy lives in the Network Security
    API, so an answer that the API is not enabled is then a failure and not a finding.
    """
    api = None

    def _service():
        nonlocal api
        api = api or rest_service("networksecurity", "v1", creds).projects().locations()
        return api

    def _each(collection: str, items_key: str):
        return [item for loc in locations
                for item in _list(getattr(_service(), collection)(), items_key, f"projects/{project}/locations/{loc}")]

    def _rules(policies):
        # Each rule with the policy whose list returned it, whatever form its own name takes.
        return [(p["name"], rule) for p in policies
                for rule in _list(_service().gatewaySecurityPolicies().rules(), "gatewaySecurityPolicyRules", p["name"])]

    prefix = "networksecurity.projects.locations"
    raw_policies = collector.guard(f"{prefix}.gatewaySecurityPolicies.list",
                                   lambda: _each("gatewaySecurityPolicies", "gatewaySecurityPolicies"),
                                   tolerate=service_disabled if api_may_be_off else None)
    if raw_policies is None:
        return None
    raw_rules = collector.guard(f"{prefix}.gatewaySecurityPolicies.rules.list", lambda: _rules(raw_policies))
    raw_url_lists = collector.guard(f"{prefix}.urlLists.list", lambda: _each("urlLists", "urlLists"))
    raw_authz = collector.guard(f"{prefix}.authzPolicies.list", lambda: _each("authzPolicies", "authzPolicies"))
    if raw_rules is None or raw_url_lists is None or raw_authz is None:
        return None

    def by_name(records):
        return sorted(records, key=lambda r: r["resource_name"] or "")

    # Guarded too: an answer of a shape the record functions do not expect fails the run instead of ending it.
    return collector.guard(f"{prefix} (read the answers)", lambda: {
        "policies": by_name(policy_record(p) for p in raw_policies),
        "rules": sorted((rule_record(r, policy) for policy, r in raw_rules),
                        key=lambda r: (r["policy_resource_name"] or "", r["priority"], r["resource_name"] or "")),
        "url_lists": by_name(url_list_record(u) for u in raw_url_lists),
        "authz_policies": by_name(authz_policy_record(a) for a in raw_authz),
    })


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    collector = Collector(logger)

    proj = resolve_project(collector)
    project = proj["project"]
    creds = collector.guard("google.auth.default (credentials)", lambda: credentials(SCOPES))

    gateways: list[dict] | None = None
    locations_checked, api_off = 0, False
    found: dict | None = None
    if project and creds is not None:
        gateways, locations_checked, api_off = collect_gateways(project, creds, collector)
        if gateways:
            found = collect_policies(
                project, creds, sorted({g["location"] for g in gateways if g["location"]}), collector,
                api_may_be_off=not any(g["gateway_security_policy"] for g in gateways))
    elif not project:
        collector.record(
            "resolve_project",
            RuntimeError("no project id (set GOOGLE_CLOUD_PROJECT or configure ADC)"),
        )

    results = {"gateways": gateways or [], "gateway_security_policies": [], "rules": [], "url_lists": [],
               "authz_policies": []}
    if found:
        results.update(gateway_security_policies=found["policies"], rules=found["rules"],
                       url_lists=found["url_lists"],
                       authz_policies=targeting(found["authz_policies"], results["gateways"]))
    join_records(results["gateways"], results["gateway_security_policies"], results["rules"],
                 results["authz_policies"], policies_read=found is not None)

    evidence = build_payload(
        project=project,
        project_source=proj["project_source"],
        collector=collector,
        results=results,
        summary=summarize(
            results["gateways"], results["gateway_security_policies"], results["rules"], results["url_lists"],
            results["authz_policies"],
            gateways_readable=None if api_off else gateways is not None,
            policies_readable=found is not None,
            locations_checked=locations_checked,
        ),
    )

    filename = f"gcp_secure_web_proxy_configuration_{sanitize_for_filename(project or 'unknown')}.json"
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        reason, code = collector.failure_report()
        report_failure(reason, code)
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
