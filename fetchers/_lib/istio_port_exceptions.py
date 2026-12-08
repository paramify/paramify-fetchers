"""Exact Istio port exceptions shared by the configuration fetchers."""

import re


def labels(value):
    return isinstance(value, dict) and bool(value) and all(
        isinstance(key, str) and bool(key) and isinstance(item, str)
        for key, item in value.items()
    )


def has_fields(entry, required):
    return (isinstance(entry, dict) and required <= entry.keys()
            and not (entry.keys() - required - {"reason"})
            and ("reason" not in entry or (isinstance(entry["reason"], str) and bool(entry["reason"].strip()))))


def parse_ports(entries):
    if not isinstance(entries, list):
        raise ValueError("port_exceptions must be a list")
    ports = {}
    for entry in entries:
        if (not has_fields(entry, {"namespace", "policy", "port", "selector"})
                or not all(isinstance(entry[key], str) and re.fullmatch(r"[a-z0-9][a-z0-9.-]*", entry[key])
                           for key in ("namespace", "policy"))
                or type(entry["port"]) is not int or not 1 <= entry["port"] <= 65535
                or not labels(entry["selector"])):
            raise ValueError("Each port exception needs an exact namespace, policy, port and selector")
        identity = (entry["namespace"], entry["policy"], str(entry["port"]))
        if identity in ports:
            raise ValueError("Duplicate port exception")
        ports[identity] = entry
    return ports


def matches_port(spec, port, exception):
    return (spec.get("mtls") == {"mode": "STRICT"}
            and spec.get("selector") == {"matchLabels": exception["selector"]}
            and (spec.get("portLevelMtls") or {}).get(port) == {"mode": "PERMISSIVE"})
