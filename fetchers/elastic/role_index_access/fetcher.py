#!/usr/bin/env python3
"""Who can read or delete Elasticsearch logs: users, roles, role mappings and API keys."""

import re
import sys
from fnmatch import fnmatchcase
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))
from elastic_client import count, iso, names, now_ms, pattern_list, run  # noqa: E402

NAME = "elastic_role_index_access"
LOG_PATTERNS = ["logs-*", "filebeat-*", "auditbeat-*", "winlogbeat-*", "packetbeat-*", "logstash-*"]
CONFIG = {"log_patterns": ("ELASTIC_LOG_PATTERNS", LOG_PATTERNS, pattern_list)}

READ = {"all", "read"}
DELETE = {"all", "manage", "write", "delete", "delete_index", "manage_data_stream_lifecycle"}
READ_ACTIONS = ("indices:data/read/search",)
DELETE_ACTIONS = ("indices:admin/delete", "indices:data/write/delete", "indices:admin/data_stream/lifecycle/put")
MANAGE_SECURITY = {"all", "manage_security"}  # the holder can give any access to itself
MANAGE_SECURITY_ACTIONS = tuple(f"cluster:admin/xpack/security/{a}" for a in ("user/put", "user/change_password", "role/put", "role_mapping/put"))
AUDIT_LICENSES, NO_AUDIT_LICENSES = {"gold", "platinum", "enterprise", "trial"}, {"basic", "standard"}
# User names, email addresses and distinguished names that have little in common.
UNLIKE_VALUES = (("zoe", "k47x", "maria7"), ("zoe@a1.com", "k47x@b.org"), ("cn=zoe,dc=a1", "UID=k47x,OU=b,O=c"))
LUCENE_ONLY = set('~&<>@"#')  # operators of Elasticsearch's regular expressions that Python reads differently
BUILT_IN_REALMS = {"native", "file"}


class NotEvaluated(Exception):
    """An index pattern whose meaning this fetcher cannot work out."""


def complement(regex):
    """X when the whole expression is ~(X), Elasticsearch's "anything but X"; its built-in viewer role uses it."""
    if not (regex.startswith("~(") and regex.endswith(")")):
        return None
    depth = 0
    for i, c in enumerate(regex):
        depth += (c == "(") - (c == ")")
        if depth == 0 and 0 < i < len(regex) - 1:
            return None
    return regex[2:-1]


def intersected(regex):
    """The expressions that "&" joins outside brackets. A name must match all; the built-in kibana_system role uses it."""
    parts, depth, start, bare_or = [], 0, 0, False
    for token in re.finditer(r"\\.|\[(?:\\.|[^\]\\])*\]|[()&|]", regex):
        depth += (token[0] == "(") - (token[0] == ")")
        bare_or |= depth == 0 and token[0] == "|"
        if depth == 0 and token[0] == "&":
            parts.append(regex[start:token.start()])
            start = token.end()
    if parts and bare_or:
        raise NotEvaluated(regex)
    return [*parts, regex[start:]]


def matcher(pattern):
    if len(pattern) > 1 and pattern.startswith("/") and pattern.endswith("/"):
        regex = pattern[1:-1]
        parts = intersected(regex)
        if len(parts) > 1:
            tests = [matcher(f"/{part}/") for part in parts]
            return lambda name: all(t(name) for t in tests)
        excluded = complement(regex)
        wanted = regex if excluded is None else excluded
        if LUCENE_ONLY & set(wanted):
            raise NotEvaluated(pattern)
        try:
            compiled = re.compile(wanted, re.DOTALL)
        except re.error:
            raise NotEvaluated(pattern) from None
        return compiled.fullmatch if excluded is None else lambda name: not compiled.fullmatch(name)
    text = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.compile(text, re.DOTALL).fullmatch


def log_sources(cluster, patterns):
    """{log source: every name a role can reach it by}: its own, its backing indices and its aliases."""
    indices, streams = cluster
    sources, backing = {}, set()
    for name, stream in streams.items():
        behind = [i["index_name"] for i in stream.get("indices") or []]
        backing.update(behind)
        sources[name] = {name, *behind, *(stream.get("aliases") or [])}
    sources.update({n: {n, *(i.get("aliases") or [])} for n, i in indices.items() if n not in backing})
    wanted = [matcher(p) for p in patterns]
    return {n: reach for n, reach in sources.items() if any(w(n) for w in wanted)}


def grants(privileges, named, actions):
    """Whether a named privilege, or an action name, which Elasticsearch reads as the start of a name, is among them."""
    return any(p in named or (":" in p and any(fnmatchcase(a, p + "*") for a in actions)) for p in map(str.lower, privileges))


def access(roles, sources):
    """What a set of role definitions allows on the log sources. The sets are None when a pattern can't be evaluated."""
    result = {"read": set(), "delete": set(), "limited": False, "cluster": set(), "run_as": set(), "not_evaluated": []}
    for role in roles:
        result["cluster"].update(c for c in role.get("cluster") or [] if isinstance(c, str))
        result["run_as"].update(role.get("run_as") or [])
        for entry in role.get("indices") or []:
            reads = grants(entry["privileges"], READ, READ_ACTIONS)
            deletes = grants(entry["privileges"], DELETE, DELETE_ACTIONS)
            if not (reads or deletes):
                continue
            try:
                wanted = [matcher(p) for p in entry["names"]]
            except NotEvaluated as pattern:
                result["not_evaluated"].append(str(pattern))
                continue
            reached = {n for n, reach in sources.items() if any(w(r) for w in wanted for r in reach)}
            if reads:
                result["read"] |= reached
                result["limited"] |= bool(reached and (entry.get("query") or entry.get("field_security")))
            if deletes:
                result["delete"] |= reached
    if result["not_evaluated"]:
        result["read"] = result["delete"] = None
    return result


def manages_security(found):
    return grants(found["cluster"], MANAGE_SECURITY, MANAGE_SECURITY_ACTIONS)


def access_fields(found, total, complete=True):
    """With a role that is not known, `complete` is False: what the other roles give is shown, and the rest is None."""
    read, delete, nothing = found["read"], found["delete"], None if not complete else 0
    no = None if not complete else False
    return {
        "log_sources_can_read": None if read is None else len(read) or nothing,
        "can_read_all_logs": None if read is None else (bool(total) and len(read) == total) or no,
        "log_sources_can_delete_from": None if delete is None else len(delete) or nothing,
        "document_or_field_limits": found["limited"],
        "can_manage_security": manages_security(found) or no,
    }


def role_row(name, role, sources):
    found = access([role], sources)
    return {
        "name": name,
        "built_in": bool((role.get("metadata") or {}).get("_reserved")),
        "active": (role.get("transient_metadata") or {}).get("enabled", True),
        **access_fields(found, len(sources)),
        "run_as": sorted(found["run_as"]),
        "cluster_privileges": sorted(found["cluster"]),
        "index_privileges": [{"names": sorted(e["names"]), "privileges": sorted(e["privileges"])}
                             for e in role.get("indices") or []],
        "patterns_not_evaluated": found["not_evaluated"],
    }


def holder(role_names, roles, sources, templates=False):
    """Access through roles by name. A name that no role has is a role kept in a file, or a role that is gone."""
    held = [roles[r] for r in role_names if r in roles and (roles[r].get("transient_metadata") or {}).get("enabled", True)]
    found, unlisted = access(held, sources), sorted(set(role_names) - set(roles))
    complete = not (unlisted or templates)
    return {**access_fields(found, len(sources), complete),
            "can_run_as_others": True if found["run_as"] else False if complete else None,
            "superuser": "superuser" in role_names, "roles_not_listed": unlisted}


def user_row(user, roles, sources):
    return {
        "name": user["username"],
        "built_in": bool((user.get("metadata") or {}).get("_reserved")),
        "enabled": user["enabled"],
        "roles": sorted(user["roles"]),
        **holder(user["roles"], roles, sources),
    }


def rule_parts(rule):
    """The rule and every rule inside it. A rule below "except" excludes users, so it is left out."""
    yield rule
    for key in ("any", "all"):
        for part in rule.get(key) or []:
            yield from rule_parts(part)


def rule_fields(rule):
    """Every (field, values) pair of a mapping rule."""
    for part in rule_parts(rule):
        for field, value in (part.get("field") or {}).items():
            yield field, value if isinstance(value, list) else [value]


def matches_anyone(rule):
    """Whether a condition of the rule is met by any value. None when one can't be evaluated and no other is met by any."""
    if "except" in rule or any("all" in p and all("except" in x for x in p["all"]) for p in rule_parts(rule)):
        return True  # it only names who is left out
    unknown = False
    for _, values in rule_fields(rule):
        tests = []
        for value in values:
            try:
                if value is None:  # met by each user who does not have the field
                    raise NotEvaluated
                if isinstance(value, str) and ("*" in value or value.startswith("/")):
                    tests.append(matcher(value))
            except NotEvaluated:
                unknown = True
        if any(all(any(t(v) for t in tests) for v in group) for group in UNLIKE_VALUES):
            return True
    return None if unknown else False


def mapping_row(name, mapping, roles, sources):
    fields = list(rule_fields(mapping.get("rules") or {}))
    return {
        "name": name,
        "enabled": mapping["enabled"],
        "roles": sorted(mapping.get("roles") or []),
        "uses_role_templates": bool(mapping.get("role_templates")),
        "match_fields": sorted({f for f, _ in fields}),
        # Values of username, dn and metadata fields can name a person, so only these two are copied.
        "groups": sorted({str(v) for f, values in fields if f == "groups" for v in values}),
        "realms": sorted({str(v) for f, values in fields if f == "realm.name" for v in values}),
        "matches_any_value": matches_anyone(mapping.get("rules") or {}),
        **holder(mapping.get("roles") or [], roles, sources, bool(mapping.get("role_templates"))),
    }


def key_row(key, sources, now):
    own, owner = key.get("role_descriptors") or {}, key.get("limited_by")
    expires = key.get("expiration")
    state = "invalidated" if key.get("invalidated") else "expired" if expires and expires <= now else "active"
    # A key can do what its own roles and its owner's roles at creation both allow; with no roles of its own, the latter.
    parts = [access(own.values(), sources)] if own else []
    parts += [access(d.values(), sources) for d in owner or []]
    known = bool(own or owner) and not any(p["not_evaluated"] for p in parts)
    read = set.intersection(*(p["read"] for p in parts)) if known else None
    delete = set.intersection(*(p["delete"] for p in parts)) if known else None
    return {
        "id": key["id"],
        "name": key.get("name"),
        "owner": key.get("username"),
        "realm": key.get("realm"),
        "type": key.get("type"),
        "marked_managed": bool((key.get("metadata") or {}).get("managed")),
        "state": state,
        "created_at": iso(key.get("creation")),
        "expires_at": iso(expires),
        "never_expires": not expires,
        "inherits_owner_access": not own,
        "log_sources_can_read": None if read is None else len(read),
        "can_read_all_logs": None if read is None else bool(sources) and len(read) == len(sources),
        "log_sources_can_delete_from": None if delete is None else len(delete),
        "can_manage_security": all(manages_security(p) for p in parts) if own or owner else None,
    }


def pick(rows, test, field, key="name"):
    """Names of the rows whose `field` is set, among those that pass `test`; None if it is unknown for one of them."""
    chosen = None if rows is None else [r for r in rows if test(r)]
    return None if chosen is None or any(r[field] is None for r in chosen) else [r[key] for r in chosen if r[field]]


def pick_known(rows, test, field):
    """As pick, without the rows whose access is not known because of a role that is not listed. They have their own lists."""
    def known(row):
        return test(row) and not (row[field] is None and (row["roles_not_listed"] or row.get("uses_role_templates")))
    return pick(rows, known, field)


def audit_logging(security, license_):
    """Whether audit logs are written. The usage report repeats the setting, also when the license does not allow them."""
    setting = ((security or {}).get("audit") or {}).get("enabled")
    if setting is not True:
        return setting
    type_, status = (license_ or {}).get("type"), (license_ or {}).get("status")
    if type_ in NO_AUDIT_LICENSES or status in ("expired", "invalid"):
        return False
    return True if type_ in AUDIT_LICENSES and status == "active" else None


def summarize(sources, users, roles, mappings, keys, security, license_):
    def on(row):
        return row["enabled"]

    def custom(row):
        return not row["built_in"]

    def active(row):
        return row["state"] == "active"

    def marked(row):  # the creator of a key writes this mark, so marked keys get lists of their own and are never dropped
        return active(row) and row["marked_managed"]

    def unmarked(row):
        return active(row) and not row["marked_managed"]

    realms = None if security is None else sorted(t for t, r in (security.get("realms") or {}).items() if r.get("enabled"))
    return {
        "log_sources_total": count(sources),
        "users_total": count(users),
        "users_enabled": count(users, on),
        "superusers": names(users, lambda u: on(u) and u["superuser"]),
        "users_can_manage_security": pick_known(users, on, "can_manage_security"),
        "users_can_read_all_logs": pick_known(users, on, "can_read_all_logs"),
        "users_can_read_any_logs": pick_known(users, on, "log_sources_can_read"),
        "users_can_delete_logs": pick_known(users, on, "log_sources_can_delete_from"),
        "users_can_run_as_others": pick_known(users, on, "can_run_as_others"),
        "users_with_roles_not_listed": pick(users, on, "roles_not_listed"),
        "custom_roles_total": count(roles, custom),
        "custom_roles_can_read_all_logs": pick(roles, custom, "can_read_all_logs"),
        "custom_roles_can_delete_logs": pick(roles, custom, "log_sources_can_delete_from"),
        "realms_enabled": realms,
        "realms_outside_user_list": None if realms is None else [r for r in realms if r != "native"],
        "role_mappings_total": count(mappings),
        "role_mappings_enabled": count(mappings, on),
        "role_mappings_can_read_logs": pick_known(mappings, on, "log_sources_can_read"),
        "role_mappings_can_manage_security": pick_known(mappings, on, "can_manage_security"),
        "role_mappings_match_any_value": pick(mappings, on, "matches_any_value"),
        "role_mappings_not_evaluated": names(mappings, lambda m: on(m) and m["matches_any_value"] is None),
        "role_mappings_with_unknown_roles": names(
            mappings, lambda m: on(m) and (m["uses_role_templates"] or m["roles_not_listed"])),
        "api_keys_active": count(keys, active),
        "api_keys_active_without_expiry": pick(keys, unmarked, "never_expires"),
        "api_keys_active_can_read_logs": pick(keys, unmarked, "log_sources_can_read"),
        "api_keys_active_can_manage_security": pick(keys, unmarked, "can_manage_security"),
        "api_keys_active_inheriting_owner_access": pick(keys, unmarked, "inherits_owner_access"),
        "marked_api_keys_active": count(keys, marked),
        "marked_api_keys_without_expiry": pick(keys, marked, "never_expires"),
        "marked_api_keys_can_read_logs": pick(keys, marked, "log_sources_can_read"),
        "marked_api_keys_can_manage_security": pick(keys, marked, "can_manage_security"),
        "marked_api_keys_inheriting_owner_access": pick(keys, marked, "inherits_owner_access"),
        "anonymous_access_enabled": None if security is None else (security.get("anonymous") or {}).get("enabled"),
        "audit_logging_enabled": audit_logging(security, license_),
        "license_type": (license_ or {}).get("type"),
    }


def size(security, *path):
    """A count from the usage report, which a list must not fall below. None when the version does not give it."""
    value = security
    for part in path:
        value = value.get(part) if isinstance(value, dict) else None
    value = value[0] if isinstance(value, list) and value else value
    return value if isinstance(value, int) else None


def at_least(client, what, rows, expected):
    """The rows, or None when the usage report counts more of them than were listed."""
    if rows is None or expected is None or len(rows[0]) >= expected:
        return None if rows is None else rows[1]
    client.fail(f"count {what}", "IncompleteCollection",
                f"listed {len(rows[0])} {what}, the usage report counts {expected}", "partial_failure")
    return None


def collect(client, config):
    cluster = security = license_ = None
    if client.serverless:
        client.fail("collect", "Unsupported", "Elastic Cloud Serverless keeps its users in Elastic Cloud, which this "
                    "fetcher does not read", "bad_config")
    else:
        cluster = client.cluster_names()
        security = (client.get("/_xpack/usage", filter_path="security") or {}).get("security")
        license_ = (client.get("/_license") or {}).get("license")
    fetched = {} if client.serverless else {
        "roles": client.get("/_security/role"),
        "users": client.get("/_security/user"),
        "mappings": client.get("/_security/role_mapping"),
        "keys": (client.get("/_security/api_key", with_limited_by="true") or {}).get("api_keys"),
    }
    sources = None if cluster is None else log_sources(cluster, config["log_patterns"])
    roles, users, mappings, keys = (fetched.get(k) for k in ("roles", "users", "mappings", "keys"))
    role_rows = user_rows = mapping_rows = key_rows = None
    if sources is not None:
        now = now_ms()
        if roles is not None:
            role_rows = [role_row(n, r, sources) for n, r in sorted(roles.items())]
            custom = [r for r in role_rows if not r["built_in"]]
            role_rows = at_least(client, "native roles", (custom, role_rows), size(security, "roles", "native", "size"))
            for row in role_rows or []:
                if row["patterns_not_evaluated"]:
                    client.fail(f"evaluate role {row['name']}", "UnsupportedPattern",
                                f"cannot work out the index pattern {row['patterns_not_evaluated'][0]}", "partial_failure")
        if role_rows is not None and users is not None:
            user_rows = [user_row(u, roles, sources) for _, u in sorted(users.items())]
            native = [u for u in user_rows if not u["built_in"]]
            user_rows = at_least(client, "native users", (native, user_rows), size(security, "realms", "native", "size"))
        if role_rows is not None and mappings is not None:
            mapping_rows = [mapping_row(n, m, roles, sources) for n, m in sorted(mappings.items())]
            mapping_rows = at_least(client, "role mappings", (mapping_rows, mapping_rows),
                                    size(security, "role_mapping", "native", "size"))
        if keys is not None:
            key_rows = [key_row(k, sources, now) for k in sorted(keys, key=lambda k: (str(k.get("name")), k["id"]))]
            active = [k for k in key_rows if k["state"] == "active"]
            key_rows = at_least(client, "active API keys", (active, key_rows),
                                size(security, "api_key_service", "api_keys", "active"))
    realm_rows = None if security is None else [
        {"type": t, "names": r.get("name") or [], "users": size(r, "size") if t in BUILT_IN_REALMS else None}
        for t, r in sorted((security.get("realms") or {}).items()) if r.get("enabled")]
    return {
        "metadata": {"not_shown": "Users from any realm other than native are not in the user list. They get access "
                                  "through role mappings, or through a role mapping file or roles file that no API returns. "
                                  "Service account tokens are not listed either."},
        "summary": summarize(sources, user_rows, role_rows, mapping_rows, key_rows, security, license_),
        "users": user_rows, "roles": role_rows, "role_mappings": mapping_rows, "api_keys": key_rows,
        "realms": realm_rows, "log_sources": None if sources is None else sorted(sources),
    }


if __name__ == "__main__":
    sys.exit(run(NAME, collect, CONFIG))
