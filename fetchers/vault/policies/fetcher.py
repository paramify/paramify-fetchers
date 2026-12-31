#!/usr/bin/env python3
"""Vault ACL policies: the paths and capabilities each one grants, the broad grants, and the auth roles that use it."""

import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))
from vault_client import count, read_auth_methods, run  # noqa: E402

NAME = "vault_policies"
STANZA_KEYS = {"allowed_parameters", "capabilities", "comment", "control_group", "denied_parameters",
               "max_wrapping_ttl", "mfa_methods", "min_wrapping_ttl", "policy", "required_parameters",
               "subscribe_event_types"}
# The older `policy = "..."` form of a rule, and what Vault turns it into.
SHORTHAND = {"deny": ["deny"], "read": ["read", "list"], "write": ["create", "read", "update", "delete", "list"],
             "sudo": ["create", "read", "update", "delete", "list", "sudo"]}
TOKENS = re.compile(r"""(?P<skip>\s+|\#[^\n]*|//[^\n]*|/\*.*?\*/)|(?P<string>"(?:[^"\\\n]|\\.)*")|(?P<number>-?\d+(?:\.\d+)?(?![\w.]))"""
                    r"""|(?P<word>[A-Za-z_][\w.-]*)|(?P<mark>[{}\[\]=,])""", re.S)


class Unparsed(ValueError):
    """The policy uses something this reader does not know, so what it grants is unknown."""


# --- reading a policy: the part of HCL that Vault policies use, or JSON ---

def tokens(text):
    out, at = [], 0
    while at < len(text):
        m = TOKENS.match(text, at)
        if not m:
            raise Unparsed(f"unexpected character at offset {at}")
        at = m.end()
        if m.lastgroup == "string":
            try:
                out.append(("string", json.loads(m.group())))  # HCL and JSON share these escapes; others are refused
            except ValueError:
                raise Unparsed("unknown escape in a string") from None
        elif m.lastgroup != "skip":
            out.append((m.lastgroup, m.group()))
    return out + [("end", "")]


class Hcl:
    """body() returns [(key, label or None, value)]: `path "x" { ... }` is ("path", "x", [...])."""

    def __init__(self, text):
        self.tokens, self.at = tokens(text), 0

    def next(self):
        self.at += 1
        return self.tokens[self.at - 1]

    def take(self, mark):
        found = self.tokens[self.at] == ("mark", mark)
        self.at += found
        return found

    def body(self, closing):
        items = []
        while self.tokens[self.at] != closing:
            kind, key = self.next()
            if kind not in ("word", "string"):
                raise Unparsed(f"unexpected {key or 'end'!r}")
            if self.take("="):
                items.append((key, None, self.value()))
            else:
                label = self.next()[1] if self.tokens[self.at][0] in ("word", "string") else None
                if not self.take("{"):
                    raise Unparsed(f"no block after {key!r}")
                items.append((key, label, self.body(("mark", "}"))))
            self.take(",")
        self.at += 1
        return items

    def value(self):
        if self.take("{"):
            return self.body(("mark", "}"))
        if self.take("["):
            values = []
            while not self.take("]"):
                values.append(self.value())
                if not self.take(",") and self.tokens[self.at] != ("mark", "]"):
                    raise Unparsed("no comma in a list")
            return values
        kind, value = self.next()
        if kind not in ("string", "number", "word"):
            raise Unparsed(f"unexpected {value or 'end'!r}")
        return value


def _pairs(pairs):
    if len({k for k, _ in pairs}) != len(pairs):
        raise Unparsed("a key is repeated")
    return dict(pairs)


def _json_body(text):
    document = json.loads(text, object_pairs_hook=_pairs)
    items = []
    for key, value in document.items():
        if key != "path":
            items.append((key, None, value))
        elif isinstance(value, dict) and all(isinstance(rule, dict) for rule in value.values()):
            items += [("path", path, [(k, None, v) for k, v in rule.items()]) for path, rule in value.items()]
        else:
            raise Unparsed("unknown form of path")
    return items


def parse_policy(text):
    """{path: sorted capabilities}, with rules for the same path joined the way Vault does: deny wins."""
    if text.lstrip().startswith("{"):
        try:
            items = _json_body(text)
        except json.JSONDecodeError:
            raise Unparsed("not valid JSON") from None
    else:
        items = Hcl(text).body(("end", ""))
    rules = {}
    for key, path, body in items:
        if key == "name" and path is None:
            continue
        if key != "path" or path is None:
            raise Unparsed(f"unknown block {key!r}")
        names = [k for k, _, _ in body]
        if set(names) - STANZA_KEYS or len(set(names) & {"capabilities"}) != names.count("capabilities") or names.count("policy") > 1:
            raise Unparsed("unknown or repeated setting in a path rule")
        settings = {k: v for k, _, v in body}
        capabilities = settings.get("capabilities", [])
        shorthand = settings.get("policy")
        if (not isinstance(capabilities, list) or not all(isinstance(c, str) for c in capabilities)
                or not (shorthand is None or isinstance(shorthand, str) and shorthand in SHORTHAND)):
            raise Unparsed("capabilities are not a list of names")
        path = path[1:] if path.startswith("/") else path  # Vault drops one leading slash
        rules.setdefault(path, set()).update(capabilities, SHORTHAND.get(shorthand, []))
    return {p: ["deny"] if "deny" in c else sorted(c) for p, c in sorted(rules.items())}


# --- judging what it grants ---

def is_wildcard(path):
    """`*` works only as the last character, and `+` only as a whole path segment; elsewhere they are plain text."""
    return path.endswith("*") or "+" in path.split("/")


def covers_every_mount(path):
    """`*`, or a path whose first segment is `+`, such as `+/*` or `+/config`: it names no mount, so it is for all."""
    return path == "*" or path.split("/")[0] == "+"


def policy_row(name, text, used_by):
    """`text` is None when the policy could not be read; `used_by` is None when the auth roles could not be read."""
    row = {"name": name, "builtin_root": name == "root", "read": text is not None, "parsed": None, "parse_problem": None,
           "rules": None, "grants_every_mount": None, "sudo_on_wildcard": None, "sudo": None, "templated": None,
           "used_by_roles": used_by}
    if name == "root" or text is None:  # root has no text: Vault itself lets it do everything
        return row
    try:
        rules = parse_policy(text)
    except (Unparsed, RecursionError) as exc:
        return {**row, "parsed": False, "parse_problem": str(exc)[:200]}
    granted = {p: c for p, c in rules.items() if c and c != ["deny"]}
    return {
        **row,
        "parsed": True,
        "rules": [{"path": p, "capabilities": c, "wildcard": is_wildcard(p), "templated": "{{" in p} for p, c in rules.items()],
        "grants_every_mount": any(covers_every_mount(p) for p in granted),
        "sudo_on_wildcard": any("sudo" in c and is_wildcard(p) for p, c in granted.items()),
        "sudo": any("sudo" in c for c in granted.values()),
        "templated": any("{{" in p for p in rules),
    }


def users_of(methods):
    """{policy: ["<auth path>role/<name>"]} for the role types this reads; None when there is no such method, or one is unread."""
    if not any(m["roles_supported"] for m in methods or []) or any(m["roles"] is None or None in m["roles"].values() for m in methods):
        return None
    users = {}
    for m in methods:
        for name, role in m["roles"].items():
            held = set(role.get("token_policies") or []) | (set() if role.get("token_no_default_policy") else {"default"})
            for policy in held:
                users.setdefault(policy, []).append(f"auth/{m['path']}role/{name}")
    return users


def build(texts, methods, enterprise=None):
    """`texts` is {policy name: text or None}, or None when the list could not be read."""
    users = users_of(methods)
    rows = custom = broad = None
    if texts is not None:
        rows = [policy_row(n, t, None if users is None else sorted(users.get(n, []))) for n, t in sorted(texts.items())]
        custom = [r for r in rows if not r["builtin_root"]]
        if all(r["parsed"] for r in custom):
            broad = [r for r in custom if r["grants_every_mount"] or r["sudo_on_wildcard"]]
    return {
        "summary": {
            "one_namespace_only": None if rows is None else enterprise,
            "policies_total": None if rows is None else len(rows),
            "policies_unread": count(custom, "read", False),
            "policies_parsed": None if custom is None else sum(r["parsed"] is True for r in custom),
            "policies_unparsed": count(custom, "parsed", False),
            "policies_granting_every_mount": count(custom, "grants_every_mount"),
            "policies_with_sudo_on_wildcard": count(custom, "sudo_on_wildcard"),
            "policies_with_sudo": count(custom, "sudo"),
            "policies_templated": count(custom, "templated"),
            "roles_using_broad_policies": None if broad is None or users is None else len({u for r in broad for u in r["used_by_roles"]}),
            "auth_methods_roles_not_read": None if methods is None else [m["path"] for m in methods if not m["roles_supported"] or m["roles"] is None],
        },
        "policies": rows,
    }


def collect(client, _settings):
    names = client.list("sys/policies/acl")
    texts = None
    if names is not None:
        texts = {}
        for name in names:
            policy = "" if name == "root" else (client.get(f"sys/policies/acl/{name}") or {}).get("policy")
            texts[name] = policy if isinstance(policy, str) else None
    return build(texts, read_auth_methods(client), client.enterprise)


if __name__ == "__main__":
    sys.exit(run(NAME, collect, lambda _settings: build(None, None)))
