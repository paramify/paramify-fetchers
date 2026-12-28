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
import gcp_common  # noqa: E402
from gcp_common import (  # noqa: E402
    CLOUD_PLATFORM_SCOPE,
    Collector,
    basename,
    build_payload,
    credentials,
    dig,
    first,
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
# The credential kinds API Gateway checks before a call reaches a backend.
ENFORCED_KINDS = ("api_key", "jwt")
NOT_IN_USE = "no gateway serves this API config"
_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*)://")
_YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


class NotAnalyzed(Exception):
    """A document this fetcher does not read; the message is the reason written to evidence."""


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
        document = json.loads(text)
    except ValueError:
        try:
            document = yaml.load(text, Loader=_YAML_LOADER)  # noqa: S506 — a safe loader
        except (ValueError, yaml.YAMLError, RecursionError) as exc:
            raise NotAnalyzed(f"the document could not be parsed ({type(exc).__name__})") from None
    if not isinstance(document, dict):
        raise NotAnalyzed("the document is not a mapping")
    return document


def spec_version(document: dict) -> str | None:
    """`2.0` for a Swagger document, the `openapi` value for OpenAPI 3.x, else None."""
    swagger = str(document.get("swagger") or "")
    if swagger.startswith("2"):
        return "2.0"
    openapi = str(document.get("openapi") or "")
    return openapi if openapi.startswith("3.") else None


def backend_address_parts(address) -> dict:
    """Scheme and address of a backend URL, without the user info and query string a URL can carry secrets in."""
    text = str(address or "").strip()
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
    return value is True or str(value).strip().lower() == "true"


def _as_list(value) -> list:
    return value if isinstance(value, list) else []


def _as_dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _jwt_locations(locations, prefix_key: str) -> list[str]:
    found = []
    for location in _as_list(locations):
        for where in ("header", "query"):
            if isinstance(location, dict) and location.get(where):
                prefix = location.get(prefix_key)
                found.append(f"{where}:{location[where]}" + (f" (prefix {str(prefix).strip()})" if prefix else ""))
    return sorted(found)


def security_definitions(document: dict, version: str) -> list[dict]:
    """Each security definition with the kind of credential it stands for: api_key, jwt, or other (not checked by the gateway)."""
    if version == "2.0":
        definitions = _as_dict(document.get("securityDefinitions"))
    else:
        definitions = _as_dict(_as_dict(document.get("components")).get("securitySchemes"))
    records = []
    for name, raw in definitions.items():
        definition = _as_dict(raw)
        if version == "2.0":
            issuer = definition.get("x-google-issuer")
            jwks_uri = definition.get("x-google-jwks_uri")
            audiences = [a for a in str(definition.get("x-google-audiences") or "").split(",") if a]
            locations = _jwt_locations(definition.get("x-google-jwt-locations"), "value_prefix")
        else:
            auth = _as_dict(definition.get("x-google-auth"))
            issuer = auth.get("issuer")
            jwks_uri = auth.get("jwksUri")
            audiences = [str(a) for a in _as_list(auth.get("audiences"))]
            locations = _jwt_locations(auth.get("jwtLocations"), "valuePrefix")
        scheme_type = definition.get("type")
        kind = "api_key" if scheme_type == "apiKey" else "jwt" if issuer else "other"
        records.append({
            "name": str(name),
            "type": scheme_type,
            "kind": kind,
            "api_key_location": definition.get("in") if kind == "api_key" else None,
            "api_key_parameter": definition.get("name") if kind == "api_key" else None,
            "jwt_issuer": issuer if kind == "jwt" else None,
            "jwt_jwks_uri": jwks_uri if kind == "jwt" else None,
            "jwt_audiences": sorted(audiences) if kind == "jwt" else [],
            "jwt_locations": locations if kind == "jwt" else [],
        })
    return sorted(records, key=lambda r: r["name"])


def security_verdict(requirements, kinds: dict) -> dict:
    """What a security requirement list demands. The list holds alternatives; one alternative needs every scheme it names.

    A credential is required when there is at least one alternative and each alternative names an API key or JWT scheme.
    """
    alternatives = [sorted(str(name) for name in _as_dict(alternative)) for alternative in _as_list(requirements)]
    alternative_kinds = [sorted({kinds.get(name, "undefined") for name in names}) for names in alternatives]
    enforced = [[kind for kind in names if kind in ENFORCED_KINDS] for names in alternative_kinds]
    requires = bool(enforced) and all(enforced)
    requires_jwt = requires and all("jwt" in names for names in enforced)
    return {
        "security_requirements": sorted(alternatives),
        "credential_kinds": sorted("+".join(names) or "none" for names in enforced),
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
        "jwt_audience": raw.get(keys[1]),
        "protocol": raw.get("protocol"),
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
            entry["jwt_audiences"] |= {str(facts["jwt_audience"])} if facts["jwt_audience"] else set()
            entry["protocols"] |= {str(facts["protocol"])} if facts["protocol"] else set()
            entry["set_at"].add(source)
            entry["operation_count"] += 1 if counted else 0
        return addresses

    if document_backends is not None:
        use(document_backends, "document", counted=False)

    paths = document.get("paths")
    if paths is not None and not isinstance(paths, dict):
        raise NotAnalyzed("the document's paths are not a mapping")
    for path, item in (paths or {}).items():
        if not isinstance(item, dict):
            raise NotAnalyzed("a path item is not a mapping")
        if "$ref" in item:
            raise NotAnalyzed("a path item is a $ref, which is not followed")
        for method in HTTP_METHODS:
            operation = item.get(method)
            if not isinstance(operation, dict):
                continue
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
                "operation_id": operation.get("operationId"),
                "security_set_at": source,
                **security_verdict(requirements, kinds),
                "backend_set_at": backend_source,
                "backend_addresses": sorted({a for a in addresses if a}),
                "has_backend": any(addresses),
            })

    if version == "2.0":
        allow = str(document.get("x-google-allow") or "configured").lower()
        endpoints = _as_list(document.get("x-google-endpoints"))
        allow_cors = any(_is_true(_as_dict(e).get("allowCors")) for e in endpoints)
        base_path = document.get("basePath")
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


def with_usage(config_record: dict, gateways: list[dict]) -> dict:
    """Add the gateways that serve an API config."""
    serving = sorted(g["resource_name"] for g in gateways if g["api_config"] == config_record["resource_name"])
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

def _list_complete(request_for_page, items_key: str) -> list[dict]:
    """Every item of a list method. API Gateway returns what it could reach, so an unreachable location is an error here."""
    items, token = [], None
    while True:
        response = request_for_page(token).execute(num_retries=gcp_common.API_RETRIES) or {}
        unreachable = response.get("unreachableLocations") or []
        if unreachable:
            raise RuntimeError(f"locations could not be reached: {', '.join(sorted(unreachable))}")
        items.extend(response.get(items_key) or [])
        token = response.get("nextPageToken")
        if not token:
            return items


def collect(project, creds, collector: Collector) -> dict | None:
    """Gateways, APIs, API configs, operations and backends, or None when the inventory could not be listed in full."""
    locations = collector.guard("apigateway (client)", lambda: rest_service("apigateway", "v1", creds).projects().locations())
    if locations is None:
        return None
    missing = object()

    # `-` lists every location; APIs and API configs exist only in `global`.
    raw_gateways = collector.guard(
        "apigateway.projects.locations.gateways.list",
        lambda: _list_complete(
            lambda token: locations.gateways().list(parent=f"projects/{project}/locations/-", pageToken=token), "gateways"),
        default=missing, tolerate=service_disabled,
    )
    if raw_gateways is missing:
        return None
    raw_apis = collector.guard(
        "apigateway.projects.locations.apis.list",
        lambda: _list_complete(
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
            lambda parent=parent: _list_complete(
                lambda token: locations.apis().configs().list(parent=parent, pageToken=token), "apiConfigs"),
            default=missing,
        )
        if raw_configs is missing:
            return None
        listed.update({c.get("name"): api_config_record(c) for c in raw_configs})

    api_configs, operations, backends = [], [], []
    served = {g["api_config"] for g in gateways if g["api_config"]}
    for name in sorted(set(listed) | served):
        if name not in served:
            api_configs.append(with_usage(_unanalyzed(listed[name], NOT_IN_USE), gateways))
            continue
        full = collector.guard(
            f"apigateway.projects.locations.apis.configs.get ({'/'.join(name.split('/')[-3:])})",
            lambda name=name: locations.apis().configs().get(name=name, view="FULL").execute(
                num_retries=gcp_common.API_RETRIES),
        )
        if full is None:
            known = listed.get(name) or api_config_record({"name": name})
            api_configs.append(with_usage(_unanalyzed(known, "the API config could not be read"), gateways))
            continue
        record, config_operations, config_backends = analyze_config(full)
        api_configs.append(with_usage(record, gateways))
        operations += config_operations
        backends += config_backends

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
        found = collect(project, creds, collector)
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
