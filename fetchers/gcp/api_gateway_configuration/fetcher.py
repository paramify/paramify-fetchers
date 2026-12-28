#!/usr/bin/env python3
"""API Gateway gateways, APIs and API configs in one project, with the credential each operation requires and the backends it calls."""

import base64
import binascii
import hashlib
import json
import logging
import os
import re
import sys
from pathlib import Path

import yaml
from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from gcp_common import (  # noqa: E402
    CLOUD_PLATFORM_SCOPE,
    Collector,
    basename,
    build_payload,
    credentials,
    dig,
    execute,
    first,
    list_all,
    resolve_project,
    rest_service,
    sanitize_for_filename,
    service_disabled,
    write_evidence,
    report_failure,
)

logger = logging.getLogger("gcp_api_gateway_configuration")

# Every API Gateway method accepts only cloud-platform.
SCOPES = [CLOUD_PLATFORM_SCOPE]

HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
# The keys of a path item that hold a setting and not an operation; a key that starts with x- is an extension.
PATH_ITEM_SETTINGS = ("parameters", "summary", "description", "servers")
# The credential kinds API Gateway checks before a call reaches a backend.
ENFORCED_KINDS = ("api_key", "jwt")
# Where Google reads an API key (in, name). It ignores an API key definition that names another place.
API_KEY_PLACES = (("query", "key"), ("query", "api_key"), ("header", "x-api-key"))
NOT_IN_USE = "no gateway serves this API config"
DUPLICATE_KEY = "the document has a duplicate key, so which value applies cannot be told"
_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*)://")
_MERGE_TAG = "tag:yaml.org,2002:merge"


class NotAnalyzed(Exception):
    """A document this fetcher does not read; the message is the reason written to evidence."""


class _UniqueKeyLoader(getattr(yaml, "CSafeLoader", yaml.SafeLoader)):
    """The safe YAML loader, refusing a mapping that writes one key twice: parsers disagree on which value wins."""

    def construct_mapping(self, node, deep=False):
        if isinstance(node, yaml.MappingNode):
            seen = set()
            for key_node, _value in node.value:
                if not isinstance(key_node, yaml.ScalarNode) or key_node.tag == _MERGE_TAG:
                    continue
                key = (key_node.tag, key_node.value)
                if key in seen:
                    raise NotAnalyzed(DUPLICATE_KEY)
                seen.add(key)
        return super().construct_mapping(node, deep=deep)


def _unique_pairs(pairs: list) -> dict:
    """A JSON object as a dict, refusing one that writes a key twice."""
    found = dict(pairs)
    if len(found) != len(pairs):
        raise NotAnalyzed(DUPLICATE_KEY)
    return found


# --- pure transforms: resources ---

def _resource_parts(name) -> dict:
    """The ids in a `projects/*/locations/*/<collection>/*[/configs/*]` name, by collection."""
    parts = str(name or "").split("/")
    return dict(zip(parts[0::2], parts[1::2]))


def gateway_record(gateway: dict) -> dict:
    """Normalize one Gateway resource."""
    name = first(gateway, "name")
    config = first(gateway, "apiConfig")
    return {
        "name": basename(name),
        "resource_name": name,
        "location": _resource_parts(name).get("locations"),
        "display_name": first(gateway, "displayName"),
        "state": first(gateway, "state"),
        "default_hostname": first(gateway, "defaultHostname"),
        "api_config": config,
        "api": _resource_parts(config).get("apis"),
        "create_time": first(gateway, "createTime"),
        "update_time": first(gateway, "updateTime"),
        "labels": first(gateway, "labels") or {},
    }


def api_record(api: dict) -> dict:
    """Normalize one Api resource."""
    name = first(api, "name")
    return {
        "name": basename(name),
        "resource_name": name,
        "display_name": first(api, "displayName"),
        "state": first(api, "state"),
        "managed_service": first(api, "managedService"),
        "create_time": first(api, "createTime"),
        "update_time": first(api, "updateTime"),
        "labels": first(api, "labels") or {},
    }


def api_config_record(config: dict) -> dict:
    """Normalize one ApiConfig resource. The source files it may carry are never copied."""
    name = first(config, "name")
    return {
        "name": basename(name),
        "resource_name": name,
        "api": _resource_parts(name).get("apis"),
        "display_name": first(config, "displayName"),
        "state": first(config, "state"),
        "gateway_service_account": first(config, "gatewayServiceAccount"),
        "service_config_id": first(config, "serviceConfigId"),
        "create_time": first(config, "createTime"),
        "update_time": first(config, "updateTime"),
        "labels": first(config, "labels") or {},
    }


# --- pure transforms: the OpenAPI document ---

def decode_contents(contents) -> bytes:
    """The bytes of a File's base64 `contents`."""
    if not isinstance(contents, str) or not contents:
        raise NotAnalyzed("the document contents were not returned")
    text = contents.strip().replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
    except (binascii.Error, ValueError):
        raise NotAnalyzed("the document contents are not valid base64") from None


def parse_document(raw: bytes) -> dict:
    """The document as a mapping. A parser's message can quote the document, so only its type is kept."""
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise NotAnalyzed("the document is not UTF-8 text") from None
    try:
        # JSON first: YAML reads most JSON, but not all of it (a tab between tokens, for one).
        document = json.loads(text, object_pairs_hook=_unique_pairs)
    except ValueError:
        try:
            document = yaml.load(text, Loader=_UniqueKeyLoader)  # noqa: S506 — a safe loader
        except (ValueError, yaml.YAMLError, RecursionError) as exc:
            raise NotAnalyzed(f"the document could not be parsed ({type(exc).__name__})") from None
    if not isinstance(document, dict):
        raise NotAnalyzed("the document is not a mapping")
    return document


def _text(value) -> str | None:
    """A document value as text when it is a string or a number, else None.

    Only such values are copied to evidence. A mapping or a list where a name belongs is dropped: it could hold
    anything, and a YAML alias can make it expand without end when it is written out.
    """
    if isinstance(value, (str, int, float)) and not isinstance(value, bool):
        return str(value)
    return None


def spec_version(document: dict) -> str | None:
    """`2.0` for a Swagger document, the `openapi` value for OpenAPI 3.x, else None."""
    swagger = _text(document.get("swagger")) or ""
    if swagger.startswith("2"):
        return "2.0"
    openapi = _text(document.get("openapi")) or ""
    return openapi if openapi.startswith("3.") else None


def backend_address_parts(address) -> dict:
    """Scheme and address of a backend URL, without the user info and query string a URL can carry secrets in."""
    text = (_text(address) or "").strip()
    match = _SCHEME.match(text)
    scheme = match.group(1).lower() if match else None
    rest = text[match.end():] if match else text
    without_query = re.split(r"[?#]", rest, maxsplit=1)[0]
    authority, slash, path = without_query.partition("/")
    host = authority.rsplit("@", 1)[-1]
    clean = (f"{scheme}://" if scheme else "") + host + slash + path
    return {
        "address": clean or None,
        "scheme": scheme,
        "address_redacted": without_query != rest or host != authority,
    }


def _is_true(value) -> bool:
    """True for a YAML true and for the quoted "true" some documents carry."""
    return value is True or (isinstance(value, str) and value.strip().lower() == "true")


def _as_list(value) -> list:
    return value if isinstance(value, list) else []


def _as_dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _jwt_locations(locations, prefix_key: str) -> list[str]:
    found = []
    for location in _as_list(locations):
        for where in ("header", "query"):
            name = _text(_as_dict(location).get(where))
            if name:
                prefix = (_text(_as_dict(location).get(prefix_key)) or "").strip()
                found.append(f"{where}:{name}" + (f" (prefix {prefix})" if prefix else ""))
    return sorted(found)


def _api_key_is_read(location, parameter) -> bool:
    """True when an API key definition names a place Google reads the key from. A header name matches in any case."""
    if location == "header":
        parameter = (parameter or "").lower()
    return (location, parameter) in API_KEY_PLACES


def security_definitions(document: dict, version: str) -> list[dict]:
    """Each security definition with the kind of credential it stands for.

    api_key and jwt are checked by the gateway. api_key_unsupported_location (an API key definition that names a
    place Google does not read the key from, which Google ignores) and other are not.
    """
    if version == "2.0":
        definitions = _as_dict(document.get("securityDefinitions"))
    else:
        definitions = _as_dict(_as_dict(document.get("components")).get("securitySchemes"))
    records = []
    for name, raw in definitions.items():
        definition = _as_dict(raw)
        if version == "2.0":
            issuer = _text(definition.get("x-google-issuer"))
            jwks_uri = definition.get("x-google-jwks_uri")
            audiences = [a for a in (_text(definition.get("x-google-audiences")) or "").split(",") if a]
            locations = _jwt_locations(definition.get("x-google-jwt-locations"), "value_prefix")
        else:
            auth = _as_dict(definition.get("x-google-auth"))
            issuer = _text(auth.get("issuer"))
            jwks_uri = auth.get("jwksUri")
            audiences = [a for a in map(_text, _as_list(auth.get("audiences"))) if a]
            locations = _jwt_locations(auth.get("jwtLocations"), "valuePrefix")
        scheme_type = _text(definition.get("type"))
        is_key = scheme_type == "apiKey"
        location, parameter = _text(definition.get("in")), _text(definition.get("name"))
        if is_key:
            kind = "api_key" if _api_key_is_read(location, parameter) else "api_key_unsupported_location"
        else:
            kind = "jwt" if (issuer or "").strip() else "other"
        records.append({
            "name": str(name),
            "type": scheme_type,
            "kind": kind,
            "api_key_location": location if is_key else None,
            "api_key_parameter": parameter if is_key else None,
            "jwt_issuer": issuer if kind == "jwt" else None,
            # Without user info and query string: for a symmetric key this address is the key file, and may be signed.
            "jwt_jwks_uri": backend_address_parts(jwks_uri)["address"] if kind == "jwt" else None,
            "jwt_audiences": sorted(audiences) if kind == "jwt" else [],
            "jwt_locations": locations if kind == "jwt" else [],
        })
    return sorted(records, key=lambda r: r["name"])


def security_verdict(requirements, kinds: dict) -> dict:
    """What a security requirement list demands. The list holds alternatives; one alternative needs every scheme it names.

    A credential is required when there is at least one alternative and each alternative names an API key or JWT scheme.
    Google supports alternatives with an API key only when every alternative names one, so a list where each
    alternative names a credential but only some name an API key is not counted: what the gateway does with it is
    not documented.
    """
    alternatives = [sorted(str(name) for name in _as_dict(alternative)) for alternative in _as_list(requirements)]
    alternative_kinds = [sorted({kinds.get(name, "undefined") for name in names}) for names in alternatives]
    enforced = [[kind for kind in names if kind in ENFORCED_KINDS] for names in alternative_kinds]
    each_names_a_credential = bool(enforced) and all(enforced)
    with_key = ["api_key" in names for names in enforced]
    unsupported = each_names_a_credential and any(with_key) and not all(with_key)
    requires = each_names_a_credential and not unsupported
    requires_jwt = requires and all("jwt" in names for names in enforced)
    return {
        "security_requirements": sorted(alternatives),
        "credential_kinds": sorted("+".join(names) or "none" for names in enforced),
        "unsupported_alternatives": unsupported,
        "requires_credential": requires,
        "requires_jwt": requires_jwt,
        "api_key_alone_accepted": requires and not requires_jwt,
    }


def _backend_definitions(document: dict, version: str) -> dict:
    """OpenAPI 3.x names its backends once under x-google-api-management; operations refer to them by name."""
    if version == "2.0":
        return {}
    return _as_dict(_as_dict(document.get("x-google-api-management")).get("backends"))


def _router_backends(document: dict, router_name) -> list:
    routers = dig(document, "x-google-api-management", "ai", "models", "routing", "routers")
    router = _as_dict(_as_dict(routers).get(router_name))
    names = [_as_dict(router.get("defaultModel")).get("backend")]
    names += [_as_dict(rule).get("backend") for rule in _as_list(router.get("rules"))]
    return [name for name in names if name]


def _backend_uses(node: dict, document: dict, version: str) -> list[dict] | None:
    """The backends one level (the document or an operation) sets, or None when it sets none."""
    if version == "2.0":
        raw = node.get("x-google-backend")
        return [_as_dict(raw)] if raw is not None else None
    definitions = _backend_definitions(document, version)
    if node.get("x-google-backend") is not None:
        names = [node["x-google-backend"]]
    elif node.get("x-google-model-router") is not None:
        names = _router_backends(document, node["x-google-model-router"])
    else:
        return None
    return [_as_dict(definitions.get(name)) if isinstance(name, str) else {} for name in names]


def _backend_facts(raw: dict, version: str) -> dict:
    keys = ("disable_auth", "jwt_audience") if version == "2.0" else ("disableAuth", "jwtAudience")
    return {
        **backend_address_parts(raw.get("address")),
        "gateway_identity_token_disabled": _is_true(raw.get(keys[0])),
        "jwt_audience": _text(raw.get(keys[1])),
        "protocol": _text(raw.get("protocol")),
    }


def analyze_document(document: dict) -> dict:
    """Operations, security definitions and backends of one OpenAPI 2.0 or 3.x document."""
    version = spec_version(document)
    if version is None:
        raise NotAnalyzed("the document is not OpenAPI 2.0 or 3.x")
    definitions = security_definitions(document, version)
    kinds = {d["name"]: d["kind"] for d in definitions}
    document_backends = _backend_uses(document, document, version)
    management = _as_dict(document.get("x-google-api-management"))

    operations, backends = [], {}

    def use(found: list[dict], source: str, counted: bool) -> list[str | None]:
        addresses = []
        for raw in found:
            facts = _backend_facts(raw, version)
            addresses.append(facts["address"])
            if facts["address"] is None:
                continue
            entry = backends.setdefault(facts["address"], {
                "address": facts["address"], "scheme": facts["scheme"], "https": facts["scheme"] == "https",
                "address_redacted": False, "gateway_identity_token_disabled": False,
                "jwt_audiences": set(), "protocols": set(), "set_at": set(), "operation_count": 0,
            })
            entry["address_redacted"] |= facts["address_redacted"]
            entry["gateway_identity_token_disabled"] |= facts["gateway_identity_token_disabled"]
            entry["jwt_audiences"] |= {facts["jwt_audience"]} if facts["jwt_audience"] else set()
            entry["protocols"] |= {facts["protocol"]} if facts["protocol"] else set()
            entry["set_at"].add(source)
            entry["operation_count"] += 1 if counted else 0
        return addresses

    if document_backends is not None:
        use(document_backends, "document", counted=False)

    paths = document.get("paths")
    if paths is not None and not isinstance(paths, dict):
        raise NotAnalyzed("the document's paths are not a mapping")
    for path, item in (paths or {}).items():
        if str(path).startswith("x-"):
            continue
        if not isinstance(item, dict):
            raise NotAnalyzed("a path item is not a mapping")
        if "$ref" in item:
            raise NotAnalyzed("a path item is a $ref, which is not followed")
        for method, operation in item.items():
            if str(method).startswith("x-") or method in PATH_ITEM_SETTINGS:
                continue
            if method not in HTTP_METHODS:
                # GET in capitals, or a method a later OpenAPI version adds: skipping it could hide an open operation.
                raise NotAnalyzed("a path item has a key that is not a known HTTP method or setting, "
                                  "so it may hold an operation that was not read")
            if not isinstance(operation, dict):
                raise NotAnalyzed("an operation is not a mapping")
            if "security" in operation:
                source, requirements = "operation", operation.get("security")
            elif "security" in document:
                source, requirements = "document", document.get("security")
            else:
                source, requirements = "none", []
            own_backends = _backend_uses(operation, document, version)
            if own_backends is not None:
                backend_source, addresses = "operation", use(own_backends, "operation", counted=True)
            elif document_backends is not None:
                backend_source, addresses = "document", use(document_backends, "document", counted=True)
            else:
                backend_source, addresses = "none", []
            operations.append({
                "path": str(path),
                "method": method.upper(),
                "operation_id": _text(operation.get("operationId")),
                "security_set_at": source,
                **security_verdict(requirements, kinds),
                "backend_set_at": backend_source,
                "backend_addresses": sorted({a for a in addresses if a}),
                "has_backend": any(addresses),
            })

    if version == "2.0":
        allow = (_text(document.get("x-google-allow")) or "configured").strip().lower()
        endpoints = _as_list(document.get("x-google-endpoints"))
        allow_cors = any(_is_true(_as_dict(e).get("allowCors")) for e in endpoints)
        base_path = _text(document.get("basePath"))
        mcp_enabled, mcp_list_protected = False, None
    else:
        allow = "configured"  # x-google-allow is not supported in OpenAPI 3.x
        servers = _as_list(document.get("servers"))
        allow_cors = any(_is_true(_as_dict(_as_dict(s).get("x-google-endpoint")).get("allowCors")) for s in servers)
        base_path = None
        mcp = management.get("mcp")
        mcp_enabled = _is_true(mcp) or isinstance(mcp, dict)
        tools_list = _as_dict(_as_dict(mcp).get("tools-list")).get("security")
        entries = tools_list if isinstance(tools_list, list) else [tools_list]
        named = [kinds.get(str(name)) for entry in entries for name in _as_dict(entry)]
        mcp_list_protected = (bool(named) and all(kind in ENFORCED_KINDS for kind in named)) if mcp_enabled else None

    return {
        "spec_version": version,
        "base_path": base_path,
        "security_definitions": definitions,
        "document_security": security_verdict(document.get("security"), kinds)["security_requirements"],
        "allows_undeclared_paths": allow == "all",
        "cors_passthrough": allow_cors,
        "mcp_enabled": mcp_enabled,
        "mcp_tool_list_requires_credential": mcp_list_protected,
        "operations": sorted(operations, key=lambda o: (o["path"], o["method"])),
        "backends": [
            {**entry, "jwt_audiences": sorted(entry["jwt_audiences"]), "protocols": sorted(entry["protocols"]),
             "set_at": sorted(entry["set_at"])}
            for _address, entry in sorted(backends.items())
        ],
    }


def document_analysis(file: dict | None) -> dict:
    """One source file: its path, a SHA-256 of its bytes and what was derived from it. The contents are not kept."""
    file = file or {}
    result = {"path": first(file, "path"), "sha256": None, "spec_version": None, "base_path": None,
              "document_security_requirements": [], "analyzed": False, "not_analyzed_reason": None}
    try:
        raw = decode_contents(first(file, "contents"))
        result["sha256"] = hashlib.sha256(raw).hexdigest()
        document = parse_document(raw)
        result["spec_version"] = spec_version(document)
        analysis = analyze_document(document)
        result.update(analysis=analysis, analyzed=True, base_path=analysis["base_path"],
                      document_security_requirements=analysis["document_security"])
    except NotAnalyzed as exc:
        result["not_analyzed_reason"] = str(exc)
    except Exception as exc:  # noqa: BLE001 — a document no rule above foresaw is reported as not analyzed, not as a crash
        result["not_analyzed_reason"] = f"the document structure was not understood ({type(exc).__name__})"
    return result


def _unanalyzed(record: dict, reason: str, *, source_type=None) -> dict:
    return {
        **record,
        "source_type": source_type,
        "analyzed": False,
        "not_analyzed_reason": reason,
        "documents": [],
        "spec_versions": [],
        "security_definitions": [],
        "allows_undeclared_paths": None,
        "cors_passthrough": None,
        "mcp_enabled": None,
        "mcp_tool_list_requires_credential": None,
        "operation_count": 0,
        "operations_without_credential": 0,
        "operations_without_backend": 0,
        "backend_count": 0,
        "every_call_requires_credential": None,
    }


def config_verdict(analyzed: bool, allows_undeclared: bool, mcp_list_protected, operations: list[dict]):
    """True when every call to the config needs an API key or JWT; None when that cannot be told."""
    if not analyzed:
        return None
    if allows_undeclared or mcp_list_protected is False or any(not o["requires_credential"] for o in operations):
        return False
    return True if operations else None


def analyze_config(config: dict) -> tuple[dict, list[dict], list[dict]]:
    """An ApiConfig read with its source files -> (config record, operation records, backend records)."""
    record = api_config_record(config)
    if first(config, "grpcServices"):
        reason = "it is a gRPC service definition; only OpenAPI documents are analyzed"
        return _unanalyzed(record, reason, source_type="grpc"), [], []
    files = [first(d, "document") for d in first(config, "openapiDocuments") or []]
    if not files:
        return _unanalyzed(record, "no OpenAPI document was returned for it"), [], []

    documents = [document_analysis(f) for f in files]
    listed = [{k: v for k, v in d.items() if k != "analysis"} for d in documents]
    failed = [d for d in documents if not d["analyzed"]]
    if failed:
        unread = _unanalyzed(record, failed[0]["not_analyzed_reason"], source_type="openapi")
        versions = sorted({d["spec_version"] for d in listed if d["spec_version"]})
        return {**unread, "documents": listed, "spec_versions": versions}, [], []

    key = {"api_config": record["resource_name"], "api": record["api"]}
    operations, definitions, by_address = [], [], {}
    for document in documents:
        analysis = document["analysis"]
        definitions += [{"document_path": document["path"], **d} for d in analysis["security_definitions"]]
        operations += [{**key, "document_path": document["path"], **o} for o in analysis["operations"]]
        for backend in analysis["backends"]:
            by_address.setdefault(backend["address"], []).append(backend)
    backend_records = [
        {
            **key,
            "address": address,
            "scheme": same[0]["scheme"],
            "https": same[0]["https"],
            "address_redacted": any(b["address_redacted"] for b in same),
            "gateway_identity_token_disabled": any(b["gateway_identity_token_disabled"] for b in same),
            "jwt_audiences": sorted({a for b in same for a in b["jwt_audiences"]}),
            "protocols": sorted({p for b in same for p in b["protocols"]}),
            "set_at": sorted({s for b in same for s in b["set_at"]}),
            "operation_count": sum(b["operation_count"] for b in same),
        }
        for address, same in sorted(by_address.items())
    ]

    analyses = [d["analysis"] for d in documents]
    allows_undeclared = any(a["allows_undeclared_paths"] for a in analyses)
    mcp_enabled = any(a["mcp_enabled"] for a in analyses)
    mcp_states = [a["mcp_tool_list_requires_credential"] for a in analyses if a["mcp_enabled"]]
    mcp_list_protected = all(mcp_states) if mcp_states else None
    operations.sort(key=lambda o: (o["path"], o["method"], o["document_path"] or ""))
    return {
        **record,
        "source_type": "openapi",
        "analyzed": True,
        "not_analyzed_reason": None,
        "documents": listed,
        "spec_versions": sorted({a["spec_version"] for a in analyses}),
        "security_definitions": sorted(definitions, key=lambda d: (d["name"], d["document_path"] or "")),
        "allows_undeclared_paths": allows_undeclared,
        "cors_passthrough": any(a["cors_passthrough"] for a in analyses),
        "mcp_enabled": mcp_enabled,
        "mcp_tool_list_requires_credential": mcp_list_protected,
        "operation_count": len(operations),
        "operations_without_credential": sum(1 for o in operations if not o["requires_credential"]),
        "operations_without_backend": sum(1 for o in operations if not o["has_backend"]),
        "backend_count": len(backend_records),
        "every_call_requires_credential": config_verdict(True, allows_undeclared, mcp_list_protected, operations),
    }, operations, backend_records


def same_api_config(one, other) -> bool:
    """True when two API config names are one config.

    A gateway may name its config with the project number where a list names it with the project id, so two names
    with the same API and config ids also match when one project part is a number and the other is not.
    """
    if not one or not other:
        return False
    if one == other:
        return True
    a, b = _resource_parts(one), _resource_parts(other)
    if not a.get("configs") or (a.get("apis"), a.get("configs")) != (b.get("apis"), b.get("configs")):
        return False
    return str(a.get("projects") or "").isdigit() != str(b.get("projects") or "").isdigit()


def with_usage(config_record: dict, gateways: list[dict]) -> dict:
    """Add the gateways that serve an API config."""
    serving = sorted(g["resource_name"] or "" for g in gateways
                     if same_api_config(g["api_config"], config_record["resource_name"]))
    return {**config_record, "in_use": bool(serving), "gateways": serving}


def _all_or_unknown(values: list):
    """False if any value is False, else None if any is None or there are none, else True."""
    if any(v is False for v in values):
        return False
    return True if values and all(v is True for v in values) else None


def summarize(gateways: list[dict], apis: list[dict], api_configs: list[dict], operations: list[dict],
              backends: list[dict], *, api_readable: bool = True) -> dict:
    in_use = [c for c in api_configs if c["in_use"]]
    analyzed = [c for c in in_use if c["analyzed"]]
    open_configs = sorted(c["resource_name"] for c in analyzed if c["operations_without_credential"])
    https = sum(1 for b in backends if b["scheme"] == "https")
    http = sum(1 for b in backends if b["scheme"] == "http")
    other = len(backends) - https - http
    without_backend = sum(1 for o in operations if not o["has_backend"])
    all_analyzed = bool(in_use) and len(analyzed) == len(in_use)
    if http:
        every_https = False
    elif not all_analyzed or other or without_backend or not backends:
        every_https = None
    else:
        every_https = True
    return {
        "api_gateway_api_readable": api_readable,
        "total_gateways": len(gateways),
        "gateways_not_active": sorted(g["resource_name"] for g in gateways if g["state"] != "ACTIVE"),
        "gateway_locations": sorted({g["location"] for g in gateways if g["location"]}),
        "total_apis": len(apis),
        "total_api_configs": len(api_configs),
        "api_configs_in_use": len(in_use),
        "api_configs_analyzed": len(analyzed),
        "api_configs_not_analyzed": sorted(c["resource_name"] for c in in_use if not c["analyzed"]),
        "total_operations": len(operations),
        "operations_requiring_credential": sum(1 for o in operations if o["requires_credential"]),
        "operations_without_credential": sum(1 for o in operations if not o["requires_credential"]),
        "operations_accepting_api_key_alone": sum(1 for o in operations if o["api_key_alone_accepted"]),
        "api_configs_with_operations_without_credential": len(open_configs),
        "api_config_names_with_operations_without_credential": open_configs,
        "api_configs_allowing_undeclared_paths": sorted(c["resource_name"] for c in analyzed if c["allows_undeclared_paths"]),
        "api_configs_with_cors_passthrough": sorted(c["resource_name"] for c in analyzed if c["cors_passthrough"]),
        "api_configs_with_open_mcp_tool_list": sorted(
            c["resource_name"] for c in analyzed if c["mcp_tool_list_requires_credential"] is False),
        "jwt_issuers": sorted({str(d["jwt_issuer"]) for c in analyzed for d in c["security_definitions"] if d["jwt_issuer"]}),
        "every_call_requires_credential": _all_or_unknown([c["every_call_requires_credential"] for c in in_use]),
        "total_backends": len(backends),
        "backends_https": https,
        "backends_http": http,
        "backends_other_scheme": other,
        "backend_addresses_not_https": sorted({b["address"] for b in backends if b["scheme"] != "https"}),
        "operations_without_backend": without_backend,
        "every_backend_uses_https": every_https,
    }


# --- collection ---

def collect(project, creds, collector: Collector) -> dict | None:
    """Gateways, APIs, API configs, operations and backends, or None when the inventory could not be listed in full."""
    locations = collector.guard("apigateway (client)", lambda: rest_service("apigateway", "v1", creds).projects().locations())
    if locations is None:
        return None
    missing = object()

    # `-` lists every location; APIs and API configs exist only in `global`.
    # list_all raises when a page names locations it could not reach, so a shorter list never reads as the whole one.
    raw_gateways = collector.guard(
        "apigateway.projects.locations.gateways.list",
        lambda: list_all(
            lambda token: locations.gateways().list(parent=f"projects/{project}/locations/-", pageToken=token), "gateways"),
        default=missing, tolerate=service_disabled,
    )
    if raw_gateways is missing:
        return None
    raw_apis = collector.guard(
        "apigateway.projects.locations.apis.list",
        lambda: list_all(
            lambda token: locations.apis().list(parent=f"projects/{project}/locations/global", pageToken=token), "apis"),
        default=missing,
    )
    if raw_apis is missing:
        return None

    gateways = sorted((gateway_record(g) for g in raw_gateways), key=lambda r: r["resource_name"] or "")
    apis = sorted((api_record(a) for a in raw_apis), key=lambda r: r["resource_name"] or "")
    listed: dict[str, dict] = {}
    for api in apis:
        parent = api["resource_name"]
        raw_configs = collector.guard(
            f"apigateway.projects.locations.apis.configs.list ({api['name']})",
            lambda parent=parent: list_all(
                lambda token: locations.apis().configs().list(parent=parent, pageToken=token), "apiConfigs"),
            default=missing,
        )
        if raw_configs is missing:
            return None
        listed.update({c["name"]: api_config_record(c) for c in raw_configs if c.get("name")})

    # A config is in use because a gateway names it, so it is read by the name the gateway gives, once.
    served: list[str] = []
    for name in sorted({g["api_config"] for g in gateways if g["api_config"]}):
        if not any(same_api_config(name, other) for other in served):
            served.append(name)

    api_configs = [with_usage(_unanalyzed(record, NOT_IN_USE), gateways) for name, record in listed.items()
                   if not any(same_api_config(name, other) for other in served)]
    operations, backends = [], []
    for name in served:
        full = collector.guard(
            f"apigateway.projects.locations.apis.configs.get ({'/'.join(name.split('/')[-3:])})",
            lambda name=name: execute(locations.apis().configs().get(name=name, view="FULL")),
        )
        if not isinstance(full, dict):
            known = next((record for listed_name, record in listed.items() if same_api_config(listed_name, name)), None)
            unread = _unanalyzed(known or api_config_record({"name": name}), "the API config could not be read")
            api_configs.append(with_usage(unread, gateways))
            continue
        record, config_operations, config_backends = analyze_config({**full, "name": first(full, "name") or name})
        api_configs.append(with_usage(record, gateways))
        operations += config_operations
        backends += config_backends

    api_configs.sort(key=lambda c: c["resource_name"] or "")
    operations.sort(key=lambda o: (o["api_config"] or "", o["path"], o["method"], o["document_path"] or ""))
    backends.sort(key=lambda b: (b["api_config"] or "", b["address"]))
    return {"gateways": gateways, "apis": apis, "api_configs": api_configs, "operations": operations, "backends": backends}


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

    found: dict | None = None
    if project and creds is not None:
        # Guarded as a whole too: an answer of a shape the record functions do not expect fails the run instead of ending it.
        found = collector.guard("apigateway (read the answers)", lambda: collect(project, creds, collector))
    elif not project:
        collector.record(
            "resolve_project",
            RuntimeError("no project id (set GOOGLE_CLOUD_PROJECT or configure ADC)"),
        )

    results = found or {"gateways": [], "apis": [], "api_configs": [], "operations": [], "backends": []}
    evidence = build_payload(
        project=project,
        project_source=proj["project_source"],
        collector=collector,
        results=results,
        summary=summarize(
            results["gateways"], results["apis"], results["api_configs"], results["operations"], results["backends"],
            api_readable=found is not None,
        ),
    )

    filename = f"gcp_api_gateway_configuration_{sanitize_for_filename(project or 'unknown')}.json"
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        reason, code = collector.failure_report()
        report_failure(reason, code)
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
