#!/usr/bin/env python3
"""Cloud Armor security policies in one project: their rules, what is enforced, and the backends each one protects."""

import ipaddress
import logging
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from gcp_common import (  # noqa: E402
    Collector,
    IncompleteList,
    basename,
    build_payload,
    credentials,
    execute,
    first,
    resolve_project,
    rest_service,
    sanitize_for_filename,
    service_disabled,
    write_evidence,
    report_failure,
)

logger = logging.getLogger("gcp_cloud_armor_security_policies")

SCOPES = ["https://www.googleapis.com/auth/compute.readonly"]

DEFAULT_RULE_PRIORITY = 2147483647
POLICY_TYPES = {
    "CLOUD_ARMOR": "backend",
    "CLOUD_ARMOR_EDGE": "edge",
    "CLOUD_ARMOR_NETWORK": "network",
    "CLOUD_ARMOR_INTERNAL_SERVICE": "internal_service",
}
# Schemes and protocols that are known not to be an internet-facing HTTP backend. Anything else counts as one, so a
# value this fetcher does not know shows up as a backend to look at and is not left out.
INTERNAL_SCHEMES = {"INTERNAL", "INTERNAL_MANAGED", "INTERNAL_SELF_MANAGED"}
PASSTHROUGH_SCHEMES = {"EXTERNAL_PASSTHROUGH"}
NON_HTTP_PROTOCOLS = {"TCP", "UDP", "SSL", "UNSPECIFIED"}
# Warnings with which an aggregated list says its answer is not the whole one.
PARTIAL_LIST_WARNINGS = {"UNREACHABLE", "PARTIAL_SUCCESS", "LIST_OVERHEAD_QUOTA_EXCEED"}

# Request headers whose compared value is no secret. A rule can also check a shared secret that a CDN sends in a
# header of its own, so a value compared with any other header, or a cookie, is left out of the evidence.
PUBLIC_HEADERS = {
    ":authority", ":method", ":scheme", "accept", "accept-encoding", "accept-language", "cache-control",
    "connection", "content-encoding", "content-length", "content-type", "host", "method", "origin", "te",
    "transfer-encoding", "upgrade", "user-agent", "via", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto",
}
REDACTED = "[REDACTED]"


# --- pure transforms: rule expressions ---

# A CEL string literal: raw (no escapes) or not, bytes or not, in one or three quotes of either kind.
_STRING = r"""(?<![\w])(?:
    (?:[bB]?[rR][bB]?)(?:'''.*?'''|\"\"\".*?\"\"\"|'[^'\n]*'|"[^"\n]*")
  | [bB]?(?:'''(?:\\.|[^\\])*?'''|\"\"\"(?:\\.|[^\\])*?\"\"\"|'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*")
)"""
_FLAGS = re.DOTALL | re.VERBOSE
_LITERAL = re.compile(_STRING, _FLAGS)
_PIECE = re.compile(rf"(?P<str>{_STRING})|(?P<other>(?:(?!{_STRING})[^'\"])+)", _FLAGS)
_HEADER = re.compile(rf"\bheaders\s*\[\s*({_STRING})\s*\]", _FLAGS)
_FIELD_KEY = re.compile(r"\b(headers|cookies|params)\s*\[\s*$")
# Parts of a request whose compared value can be a credential, and text that looks like a credential wherever it is.
_PRIVATE_FIELD = re.compile(r"\b(cookies|params|query|body)\b|\brequest\s*\[")
_CREDENTIAL = re.compile(r"(?i)(token|key|secret|passw?|pwd|sig|auth|credential|session)[\w.\-]*(=|%3d)")
_WAF_CALL = re.compile(r"\b(evaluatePreconfiguredWaf|evaluatePreconfiguredExpr|evaluateManagedRules)\s*\(")
_EVERY_IP_RANGE = re.compile(
    r"""inIpRange\(\s*origin\.(?:user_)?ip\s*,\s*[rR]?['"](?:\*|(?:\d+\.){3}\d+/0)['"]\s*\)""")


def _content(literal: str) -> str:
    """The text between the quotes of a string literal."""
    text = literal.lstrip("bBrR")
    quotes = 3 if text[:3] in ("'''", '"""') and len(text) >= 6 else 1
    return text[quotes:-quotes]


def _pieces(expression: str) -> list[tuple[str, str]] | None:
    """The expression as string literals and the text between; None when a quote is never closed."""
    found, pos = [], 0
    while pos < len(expression):
        match = _PIECE.match(expression, pos)
        if not match:
            return None
        found.append((str(match.lastgroup), match.group()))
        pos = match.end()
    return found


def redact_expression(expression) -> tuple[str | None, bool]:
    """(expression, True when a value was left out of it).

    An expression that reads a private header, a cookie, a query, a parameter or the body anywhere, or that holds text
    in the form of a credential, loses all its strings and numbers: which of them is compared with what is not worked
    out. The names of headers, cookies and parameters stay. None when it cannot be read.
    """
    if not isinstance(expression, str):
        return None, False
    pieces = _pieces(expression)
    code = "".join(value for kind, value in pieces or [] if kind != "str")
    if pieces is None or "//" in code:  # an open quote, or a comment, which can say anything
        return None, True
    headers = [_content(m.group(1)).strip().lower() for m in _HEADER.finditer(expression)]
    private = (any(h not in PUBLIC_HEADERS for h in headers)
               or len(re.findall(r"\bheaders\b", code)) > len(headers)  # a header read in a form not known here
               or bool(_PRIVATE_FIELD.search(code)) or bool(_CREDENTIAL.search(expression)))
    if not private:
        return expression, False
    out, before = [], ""
    for kind, value in pieces:
        if kind == "str":
            out.append(value if _FIELD_KEY.search(before) else f"'{REDACTED}'")
        else:
            out.append(re.sub(r"(?<![\w.])\d[\w.]*", REDACTED, value))
        before = value if kind == "other" else ""
    text = "".join(out)
    return text, text != expression


def _call_end(expression: str, start: int) -> int | None:
    """Index after the ')' that closes the '(' at `start`, reading over string literals."""
    depth, pos = 0, start
    while pos < len(expression):
        literal = _LITERAL.match(expression, pos)
        if literal:
            pos = literal.end()
            continue
        if expression[pos] == "(":
            depth += 1
        elif expression[pos] == ")":
            depth -= 1
            if depth == 0:
                return pos + 1
        pos += 1
    return None


def _id_list(arguments: str, key: str) -> list[str]:
    match = re.search(rf"""['"]{key}['"]\s*:\s*\[([^\]]*)\]""", arguments)
    return sorted(re.findall(r"""['"]([^'"]+)['"]""", match.group(1))) if match else []


def rule_set_family(name: str) -> str:
    """`sqli` for sqli-v33-stable, sqli-stable and google:sqli:stable."""
    if name.startswith("google:"):
        return name.split(":")[1] if name.count(":") >= 1 else name
    return re.sub(r"(-v\d+)?-(stable|canary)$", "", name)


def waf_calls(expression) -> tuple[list[dict], str | None]:
    """(the preconfigured WAF rule sets an expression evaluates, how much traffic they see).

    The second value is `every_request` when the expression is nothing but such calls joined by ||, and `unclear` when
    anything else is in it (a path test joined by &&, a negation), because the call may then not run or not decide.
    It is None when there is no call.
    """
    if not isinstance(expression, str):
        return [], None
    # Blank out the literals first, so a function name inside a string is not a call.
    blanked = _LITERAL.sub(lambda m: "'" + "_" * (len(m.group()) - 2) + "'", expression)
    calls, rest, pos = [], "", 0
    for match in _WAF_CALL.finditer(blanked):
        if match.start() < pos:
            continue
        end = _call_end(expression, match.end() - 1)
        if end is None:
            return calls, "unclear" if calls else None
        arguments = expression[match.end():end - 1]
        named = _LITERAL.match(arguments.lstrip())
        name = _content(named.group()) if named else None
        rest += expression[pos:match.start()]
        pos = end
        if name and name.startswith("sourceiplist-"):  # a named list of IP addresses, not WAF signatures
            rest += "iplist"
            continue
        rest += "W"
        sensitivity = re.search(r"""['"]sensitivity['"]+\s*:\s*(\d+)""", arguments)
        opted_in = _id_list(arguments, "opt_in_rule_ids")
        opted_out = _id_list(arguments, "opt_out_rule_ids")
        if match.group(1) == "evaluatePreconfiguredExpr":  # its second argument is the list of signatures left out
            tail = re.search(r"\[([^\]]*)\]", arguments)
            opted_out = sorted(re.findall(r"""['"]([^'"]+)['"]""", tail.group(1))) if tail else []
        level = int(sensitivity.group(1)) if sensitivity else None
        calls.append({
            "function": match.group(1),
            "rule_set": name,
            "family": rule_set_family(name) if name else None,
            "sensitivity": level,
            "opt_out_rule_ids": opted_out,
            "opt_in_rule_ids": opted_in,
            # Sensitivity 0 turns every signature off but the ones opted in.
            "evaluates_signatures": bool(name) and not (level == 0 and not opted_in),
        })
    if not calls:
        return [], None
    rest = re.sub(r"[\s()]", "", rest + expression[pos:])
    return calls, "every_request" if re.fullmatch(r"W(\|\|W)*", rest) else "unclear"


# --- pure transforms: records ---

def scope_in(reference) -> str:
    """`global`, or the region a Compute resource URL names."""
    parts = str(reference or "").split("/")
    return parts[parts.index("regions") + 1] if "regions" in parts[:-1] else "global"


def project_in(reference) -> str | None:
    parts = str(reference or "").split("/")
    return parts[parts.index("projects") + 1] if "projects" in parts[:-1] else None


def effect_of(action) -> str:
    text = str(action or "").lower()
    if text == "allow":
        return "allow"
    if text.startswith("deny"):
        return "deny"
    if text in ("throttle", "rate_based_ban", "fairshare"):
        return "rate_limit"
    return "redirect" if text == "redirect" else "other"


def _redirect(options) -> dict | None:
    if not options:
        return None
    # The target can carry a token in its query string: only the host is written.
    return {"type": first(options, "type"), "target_host": urlsplit(first(options, "target") or "").hostname}


def _rate_limit(options) -> dict | None:
    if not options:
        return None
    threshold = first(options, "rateLimitThreshold") or {}
    ban = first(options, "banThreshold") or {}
    keys = first(options, "enforceOnKeyConfigs") or []
    return {
        "threshold_count": first(threshold, "count"),
        "threshold_interval_sec": first(threshold, "intervalSec"),
        "ban_threshold_count": first(ban, "count"),
        "ban_threshold_interval_sec": first(ban, "intervalSec"),
        "ban_duration_sec": first(options, "banDurationSec"),
        "conform_action": first(options, "conformAction"),
        "exceed_action": first(options, "exceedAction"),
        "exceed_redirect": _redirect(first(options, "exceedRedirectOptions")),
        "keys": [k.get("enforceOnKeyType") for k in keys] or [first(options, "enforceOnKey") or "ALL"],
        "key_names": sorted(
            {n for n in [first(options, "enforceOnKeyName"), *(k.get("enforceOnKeyName") for k in keys)] if n}),
    }


def _field_name(value) -> str | None:
    """The field or URI an exclusion names. A URI is cut where its query, parameters or fragment start."""
    text = re.split(r"[?;#]|%3[fF]|%3[bB]|%23", str(value or ""))[0]
    return REDACTED if _CREDENTIAL.search(text) else text or None


def _exclusions(config) -> list[dict]:
    """WAF exclusions of a rule: the rule set, the signatures, and how many request fields of each kind it skips."""
    found = []
    for item in first(config, "exclusions") or []:
        found.append({
            "rule_set": first(item, "targetRuleSet"),
            "rule_ids": sorted(first(item, "targetRuleIds") or []),
            "every_signature": not first(item, "targetRuleIds"),
            "excluded_fields": {
                label: [{"op": p.get("op"), "value": _field_name(p.get("val"))}
                        for p in first(item, key) or []]
                for label, key in (
                    ("request_headers", "requestHeadersToExclude"), ("request_cookies", "requestCookiesToExclude"),
                    ("request_query_params", "requestQueryParamsToExclude"), ("request_uris", "requestUrisToExclude"),
                    ("request_bodies", "requestBodiesToExclude"))
                if first(item, key)
            },
        })
    return found


def _covers_every_ipv4(ranges) -> bool:
    if "*" in ranges:
        return True
    networks = []
    for text in ranges:
        try:
            network = ipaddress.ip_network(str(text), strict=False)
        except ValueError:
            continue
        if network.version == 4:
            networks.append(network)
    # Two halves are the whole.
    return any(n.prefixlen == 0 for n in ipaddress.collapse_addresses(networks))


def _matches_every_address(priority, ranges, expression, network) -> bool:
    """True when the condition holds for every IPv4 address, as far as its form shows. An expression that is always
    true in another way, such as a path that starts with /, is not recognized."""
    if priority == DEFAULT_RULE_PRIORITY:
        return True
    if ranges:
        return _covers_every_ipv4(ranges)
    if isinstance(expression, str):
        text = expression.strip()
        while text.startswith("(") and _call_end(text, 0) == len(text):
            text = text[1:-1].strip()
        return text == "true" or bool(_EVERY_IP_RANGE.fullmatch(text))
    if network is not None:
        return all(not value or value == ["*"] for value in network.values())
    return False


def _skips_a_field(calls, exclusions) -> bool:
    """True when an exclusion takes every value of a kind of field away from every signature of a rule set in use."""
    return any(
        e["every_signature"] and e["rule_set"] in (None, "*", *(c["rule_set"] for c in calls))
        # Every URI starts with, and so contains, a slash.
        and any(f["op"] == "EQUALS_ANY" or f["op"] in ("STARTS_WITH", "CONTAINS") and f["value"] in (None, "/")
                for fields in e["excluded_fields"].values() for f in fields)
        for e in exclusions)


def rule_record(rule: dict) -> dict:
    # The API leaves out a number that is 0 and a flag that is false.
    priority = first(rule, "priority") or 0
    match = first(rule, "match") or {}
    network = first(rule, "networkMatch")
    ranges = sorted(first(first(match, "config"), "srcIpRanges") or [])
    raw_expression = first(first(match, "expr"), "expression")
    expression, redacted = redact_expression(raw_expression)
    calls, applies_to = waf_calls(raw_expression)
    exclusions = _exclusions(first(rule, "preconfiguredWafConfig"))
    if applies_to and _skips_a_field(calls, exclusions):
        applies_to = "unclear"
    action = first(rule, "action")
    return {
        "priority": priority,
        "default_rule": priority == DEFAULT_RULE_PRIORITY,
        "description": first(rule, "description"),
        "action": action,
        "effect": effect_of(action),
        "preview": bool(first(rule, "preview")),
        "enforced": not first(rule, "preview"),
        "source_ip_ranges": ranges,
        "expression": expression,
        "expression_redacted": redacted,
        "network_match": network,
        "matches_every_address": _matches_every_address(priority, ranges, raw_expression, network),
        "waf_rule_sets": calls,
        "waf_applies_to": applies_to,
        "waf_exclusions": exclusions,
        "rate_limit": _rate_limit(first(rule, "rateLimitOptions")),
        "redirect": _redirect(first(rule, "redirectOptions")),
        # Names only: a header added for the backend can hold a shared secret.
        "request_headers_added": sorted(
            h.get("headerName") for h in first(first(rule, "headerAction"), "requestHeadersToAdds") or []
            if h.get("headerName")),
    }


def order_rules(rules: list[dict]) -> list[dict]:
    """Rules in the order Cloud Armor evaluates them, each with whether a request can get to it.

    The first enforced rule that matches decides, so nothing after an enforced rule for every address is reached. A
    rule in preview decides nothing.
    """
    ordered, open_to_requests = sorted(rules, key=lambda r: r["priority"]), True
    for rule in ordered:
        rule["reachable"] = open_to_requests
        denies_by_waf = (rule["enforced"] and rule["reachable"] and rule["effect"] == "deny"
                         and any(c["evaluates_signatures"] for c in rule["waf_rule_sets"]))
        rule["waf_blocks"] = denies_by_waf and rule["waf_applies_to"] == "every_request"
        rule["waf_blocks_some_requests"] = denies_by_waf and rule["waf_applies_to"] == "unclear"
        if rule["enforced"] and rule["matches_every_address"]:
            open_to_requests = False
    return ordered


def _families(rules) -> list[str]:
    return sorted({c["family"] for r in rules for c in r["waf_rule_sets"] if c["evaluates_signatures"]})


def policy_record(policy: dict, region: str | None = None) -> dict:
    """`region` is the one the policy was listed in, for an answer that leaves it out."""
    rules = order_rules([rule_record(r) for r in first(policy, "rules") or []])
    blocking = [r for r in rules if r["waf_blocks"]]
    last_waf = max((r["priority"] for r in rules if r["enforced"] and r["effect"] == "deny"
                    and any(c["evaluates_signatures"] for c in r["waf_rule_sets"])), default=-1)
    default = next((r for r in rules if r["default_rule"]), None)
    kind = first(policy, "type") or "CLOUD_ARMOR"
    advanced = first(policy, "advancedOptionsConfig") or {}
    layer7 = first(first(policy, "adaptiveProtectionConfig"), "layer7DdosDefenseConfig") or {}
    ddos = first(policy, "ddosProtectionConfig") or {}
    return {
        "name": first(policy, "name"),
        "id": first(policy, "id"),
        "project": project_in(first(policy, "selfLink")),
        "scope": basename(first(policy, "region")) or region or "global",
        "type": kind,
        "kind": POLICY_TYPES.get(kind, "other"),
        "description": first(policy, "description"),
        "default_rule_action": default["action"] if default else None,
        "default_rule_effect": default["effect"] if default and default["enforced"] else None,
        "rule_count": len(rules),
        "rules": rules,
        "waf_blocks": bool(blocking),
        "waf_families_blocking": _families(blocking),
        # An allow or a rate limit ends the evaluation, so the requests it matches skip every WAF rule after it. An
        # action this fetcher does not know is counted too.
        "rules_that_skip_the_waf": [
            r["priority"] for r in rules
            if r["enforced"] and r["effect"] in ("allow", "rate_limit", "other") and r["priority"] < last_waf],
        "adaptive_protection_enabled": bool(first(layer7, "enable")),
        "json_parsing": first(advanced, "jsonParsing"),
        "log_level": first(advanced, "logLevel"),
        "request_body_inspection_size": first(advanced, "requestBodyInspectionSize"),
        "user_ip_request_headers": first(advanced, "userIpRequestHeaders") or [],
        "network_ddos_protection": first(ddos, "ddosProtection"),
        "creation_timestamp": first(policy, "creationTimestamp"),
    }


def _reference(url) -> dict | None:
    return {"name": basename(url), "scope": scope_in(url), "project": project_in(url)} if url else None


def backend_service_record(service: dict) -> dict:
    scheme, protocol = first(service, "loadBalancingScheme"), first(service, "protocol")
    external = scheme not in INTERNAL_SCHEMES
    return {
        "name": first(service, "name"),
        "scope": basename(first(service, "region")) or "global",
        "load_balancing_scheme": scheme,
        "protocol": protocol,
        "external": external,
        "external_http": external and scheme not in PASSTHROUGH_SCHEMES and protocol not in NON_HTTP_PROTOCOLS,
        "security_policy": _reference(first(service, "securityPolicy")),
        "edge_security_policy": _reference(first(service, "edgeSecurityPolicy")),
    }


def backend_bucket_record(bucket: dict) -> dict:
    return {
        "name": first(bucket, "name"),
        "scope": basename(first(bucket, "region")) or "global",
        "load_balancing_scheme": first(bucket, "loadBalancingScheme"),
        "bucket_name": first(bucket, "bucketName"),
        "cdn_enabled": bool(first(bucket, "enableCdn")),
        "edge_security_policy": _reference(first(bucket, "edgeSecurityPolicy")),
    }


def join_records(policies: list[dict] | None, services: list[dict] | None, buckets: list[dict] | None) -> None:
    """Tie each backend to the policies it names, in place. A field is None when the list it depends on was not read."""
    by_key = {(p["scope"], p["name"]): p for p in policies or []}
    for policy in policies or []:
        policy["attached_backend_services"] = None if services is None else []
        policy["attached_backend_buckets"] = None if buckets is None else []

    def found(reference):
        policy = by_key.get((reference["scope"], reference["name"])) if reference else None
        named, own = (reference or {}).get("project"), (policy or {}).get("project")
        return None if named and own and named != own else policy

    for record, attached, keys in (
            [(s, "attached_backend_services", ("security_policy", "edge_security_policy")) for s in services or []]
            + [(b, "attached_backend_buckets", ("edge_security_policy",)) for b in buckets or []]):
        for key in keys:
            policy = found(record[key])
            record[f"{key}_found"] = None if not record[key] or policies is None else policy is not None
            if policy:
                policy[attached].append(f"{record['scope']}/{record['name']}")
        if "security_policy" in keys:
            policy = found(record["security_policy"])
            # No policy is a plain no. A policy that was named and not found is unknown.
            record["waf_blocks"] = (policy["waf_blocks"] and policy["kind"] == "backend" if policy
                                    else None if record["security_policy"] else False)
            record["rules_that_skip_the_waf"] = (policy["rules_that_skip_the_waf"] if policy
                                                 else None if record["security_policy"] else [])
    for policy in policies or []:
        lists = [policy["attached_backend_services"], policy["attached_backend_buckets"]]
        # Network and service mesh policies attach to resources this fetcher does not read.
        elsewhere = policy["kind"] not in ("backend", "edge")
        policy["attached"] = True if any(lists) else None if None in lists or elsewhere else False


def _names(records) -> list[str]:
    return sorted(f"{r['scope']}/{r['name']}" for r in records)


def summarize(policies: list[dict] | None, services: list[dict] | None, buckets: list[dict] | None) -> dict:
    """Numbers that depend on a list that was not read are None, never 0."""
    held = policies or []
    # A policy that filters HTTP requests; a network policy filters packets and is counted on its own.
    in_force = [p for p in held if p["attached"] and p["kind"] != "network"]
    rules = [r for p in in_force for r in p["rules"]]
    enforced = [r for r in rules if r["enforced"]]
    waf = [r for r in rules if r["waf_rule_sets"]]
    http = [s for s in services or [] if s["external_http"]]
    know_policies, know_services = policies is not None, services is not None
    know_attached = know_policies and know_services and buckets is not None

    def when(known, value):
        return value if known else None

    return {
        "security_policies_readable": know_policies,
        "backend_services_readable": know_services,
        "backend_buckets_readable": buckets is not None,
        "cloud_armor_in_use": when(know_attached, bool(in_force)),
        "total_security_policies": when(know_policies, len(held)),
        "backend_policies": when(know_policies, sum(1 for p in held if p["kind"] == "backend")),
        "edge_policies": when(know_policies, sum(1 for p in held if p["kind"] == "edge")),
        "network_policies": when(know_policies, sum(1 for p in held if p["kind"] == "network")),
        "other_policies": when(know_policies, sum(1 for p in held if p["kind"] in ("internal_service", "other"))),
        "attached_policies": when(know_attached, len(in_force)),
        "unattached_policies": when(know_attached, _names(p for p in held if p["attached"] is False)),
        "external_http_backend_services": when(know_services, len(http)),
        "external_http_backends_with_policy": when(
            know_policies and know_services, sum(1 for s in http if s["security_policy_found"])),
        "external_http_backends_without_policy": when(know_services, _names(s for s in http if not s["security_policy"])),
        "external_http_backends_with_policy_not_found": when(
            know_policies and know_services, _names(s for s in http if s["security_policy_found"] is False)),
        "external_http_backends_with_blocking_waf": when(
            know_policies and know_services, sum(1 for s in http if s["waf_blocks"])),
        "external_http_backends_without_blocking_waf": when(
            know_policies and know_services, _names(s for s in http if not s["waf_blocks"])),
        "external_http_backends_where_rules_skip_the_waf": when(
            know_policies and know_services, _names(s for s in http if s["rules_that_skip_the_waf"])),
        "backend_buckets": when(buckets is not None, len(buckets or [])),
        "backend_buckets_without_edge_policy": when(
            buckets is not None, _names(b for b in buckets or [] if not b["edge_security_policy"])),
        "enforced_rules": when(know_attached, len(enforced)),
        "preview_rules": when(know_attached, len(rules) - len(enforced)),
        "unreachable_rules": when(know_attached, sum(1 for r in enforced if not r["reachable"])),
        "deny_rules": when(know_attached, sum(1 for r in enforced if r["effect"] == "deny")),
        "rate_limit_rules": when(know_attached, sum(1 for r in enforced if r["effect"] == "rate_limit")),
        "policies_denying_by_default": when(know_attached, sum(1 for p in in_force if p["default_rule_effect"] == "deny")),
        "policies_allowing_by_default": when(
            know_attached, sum(1 for p in in_force if p["default_rule_effect"] == "allow")),
        "waf_rules": when(know_attached, len(waf)),
        "waf_rules_blocking": when(know_attached, sum(1 for r in waf if r["waf_blocks"])),
        "waf_rules_blocking_some_requests": when(know_attached, sum(1 for r in waf if r["waf_blocks_some_requests"])),
        "waf_rules_in_preview": when(know_attached, sum(1 for r in waf if r["preview"])),
        "waf_rules_with_exclusions": when(
            know_attached,
            sum(1 for r in waf if r["waf_exclusions"] or any(c["opt_out_rule_ids"] for c in r["waf_rule_sets"]))),
        "waf_families_blocking": when(know_attached, sorted({f for p in in_force for f in p["waf_families_blocking"]})),
        "policies_with_rules_that_skip_the_waf": when(
            know_attached, _names(p for p in in_force if p["rules_that_skip_the_waf"])),
        "policies_with_adaptive_protection": when(
            know_attached, sum(1 for p in in_force if p["adaptive_protection_enabled"])),
    }


# --- collection ---

def aggregated_items(request_for_page, items_key: str) -> list[dict]:
    """Every item of a Compute aggregatedList, whose pages hold a map of scope to items in place of a list."""
    items: list[dict] = []
    token, seen = None, set()
    while True:
        response = execute(request_for_page(token)) or {}
        scoped_lists = response.get("items") or {}
        left_out = list(response.get("unreachables") or [])
        left_out += [scope for scope, scoped in scoped_lists.items()
                     if (scoped.get("warning") or {}).get("code") in PARTIAL_LIST_WARNINGS]
        if (response.get("warning") or {}).get("code") in PARTIAL_LIST_WARNINGS:
            left_out.append(response["warning"]["code"])
        if left_out:
            raise IncompleteList(f"the list left out unreachable locations: {', '.join(sorted(map(str, left_out)))}")
        for _scope, scoped in sorted(scoped_lists.items()):
            items.extend(scoped.get(items_key) or [])
        token = response.get("nextPageToken")
        if not token:
            return items
        if token in seen:
            raise IncompleteList(f"the list answered page token {token!r} twice, so its end cannot be reached")
        seen.add(token)


def _checked(item, what: str) -> dict:
    """The item, or an error for an answer that is not a named resource: it must not pass for one."""
    if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]:
        raise IncompleteList(f"the list of {what} holds an item with no name")
    return item


def _checked_policy(policy, name: str) -> dict:
    """The policy, or an error when its rules are not the whole set: every policy has a default rule."""
    rules = _checked(policy, "security policies").get("rules")
    if not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules):
        raise IncompleteList(f"security policy {name!r} was answered without its rules")
    if not isinstance(policy.get("type", ""), str):
        raise IncompleteList(f"security policy {name!r} was answered without a type that can be read")
    priorities = [r.get("priority", 0) for r in rules]
    if any(type(p) is not int for p in priorities) or DEFAULT_RULE_PRIORITY not in priorities:
        raise IncompleteList(f"security policy {name!r} was answered without its default rule")
    return policy


def _by_name(records) -> list[dict]:
    return sorted(records, key=lambda r: (r["scope"], r["name"] or ""))


def collect_policies(compute, project, collector: Collector) -> list[dict] | None:
    """Every security policy with its rules, or None when any of them could not be read."""

    def _read():
        listed = aggregated_items(
            lambda token: compute.securityPolicies().aggregatedList(project=project, pageToken=token), "securityPolicies")
        full = []
        for policy in listed:
            region, name = basename(first(_checked(policy, "security policies"), "region")), policy["name"]
            full.append(policy_record(_checked_policy(execute(
                compute.regionSecurityPolicies().get(project=project, region=region, securityPolicy=name) if region
                else compute.securityPolicies().get(project=project, securityPolicy=name)), name), region))
        return _by_name(full)

    return collector.guard("compute.securityPolicies (aggregatedList, get)", _read, tolerate=service_disabled)


def collect_backends(compute, project, collector: Collector, resource: str, record) -> list[dict] | None:
    def _read():
        method = getattr(compute, resource)()
        return _by_name(record(_checked(i, resource)) for i in aggregated_items(
            lambda token: method.aggregatedList(project=project, pageToken=token), resource))

    return collector.guard(f"compute.{resource}.aggregatedList", _read, tolerate=service_disabled)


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

    policies = services = buckets = None
    if project and creds is not None:
        compute = collector.guard("compute (build client)", lambda: rest_service("compute", "v1", creds))
        if compute is not None:
            policies = collect_policies(compute, project, collector)
            services = collect_backends(compute, project, collector, "backendServices", backend_service_record)
            buckets = collect_backends(compute, project, collector, "backendBuckets", backend_bucket_record)
    elif not project:
        collector.record(
            "resolve_project",
            RuntimeError("no project id (set GOOGLE_CLOUD_PROJECT or configure ADC)"),
        )

    join_records(policies, services, buckets)
    evidence = build_payload(
        project=project,
        project_source=proj["project_source"],
        collector=collector,
        results={"security_policies": policies or [], "backend_services": services or [], "backend_buckets": buckets or []},
        summary=summarize(policies, services, buckets),
    )

    filename = f"gcp_cloud_armor_security_policies_{sanitize_for_filename(project or 'unknown')}.json"
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        reason, code = collector.failure_report()
        report_failure(reason, code)
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
