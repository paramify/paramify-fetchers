"""gcp_api_gateway_configuration: credential and backend verdicts from OpenAPI documents, and main() against a fake API Gateway API."""

from __future__ import annotations

import base64
import hashlib
import json

from tests.gcp_fake import (
    gcp_fake_fixture,  # noqa: F401
    load_fetcher,
    permission_denied,
    service_disabled,
    unknown_fields,
)

fetcher = load_fetcher("api_gateway_configuration")

SECRET = "s3cr3t-backend-token"
API = "projects/proj-a/locations/global/apis/orders"
CONFIG_V2 = f"{API}/configs/v2"
CONFIG_V1 = f"{API}/configs/v1"
PUBLIC_CONFIG = "projects/proj-a/locations/global/apis/public/configs/open"

OPENAPI2 = f"""
swagger: "2.0"
info: {{title: orders, version: "1.0", description: "internal note {SECRET}"}}
host: orders.apigateway.proj-a.cloud.goog
basePath: /v1
x-google-backend:
  address: https://orders-abc123-uk.a.run.app
  jwt_audience: https://orders-abc123-uk.a.run.app
securityDefinitions:
  api_key: {{type: apiKey, name: x-api-key, in: header}}
  customer_idp:
    type: oauth2
    flow: implicit
    authorizationUrl: ""
    x-google-issuer: https://login.customer.example
    x-google-jwks_uri: https://login.customer.example/keys
    x-google-audiences: "orders-web,orders-api"
    x-google-jwt-locations:
      - header: Authorization
        value_prefix: "Bearer "
  legacy_basic: {{type: basic}}
security:
  - customer_idp: []
paths:
  /orders:
    get:
      operationId: listOrders
      responses: {{"200": {{description: ok}}}}
    post:
      operationId: createOrder
      security:
        - api_key: []
          customer_idp: []
      responses: {{"200": {{description: ok}}}}
  /keyed:
    get:
      operationId: keyed
      security:
        - api_key: []
      responses: {{"200": {{description: ok}}}}
  /optional-key:
    get:
      operationId: optionalKey
      security:
        - api_key: []
        - {{}}
      responses: {{"200": {{description: ok}}}}
  /basic-only:
    get:
      operationId: basicOnly
      security:
        - legacy_basic: []
      responses: {{"200": {{description: ok}}}}
  /health:
    get:
      operationId: health
      security: []
      x-google-backend:
        address: http://user:{SECRET}@10.0.0.5:8080/health?token={SECRET}
        disable_auth: true
        protocol: http/1.1
      responses: {{"200": {{description: ok}}}}
"""

OPENAPI2_ALLOW_ALL = """
swagger: "2.0"
info: {title: public, version: "1.0"}
x-google-allow: all
x-google-endpoints:
  - name: public.apigateway.proj-a.cloud.goog
    allowCors: True
securityDefinitions:
  google_id_token:
    type: oauth2
    flow: implicit
    authorizationUrl: ""
    x-google-issuer: https://accounts.google.com
    x-google-jwks_uri: https://www.googleapis.com/oauth2/v3/certs
security:
  - google_id_token: []
x-google-backend: {address: https://public-abc.a.run.app}
paths:
  /things:
    get: {operationId: things, responses: {"200": {description: ok}}}
"""

OPENAPI3 = """
openapi: 3.0.4
info: {title: models, version: "1.0"}
servers:
  - url: https://models.apigateway.proj-a.cloud.goog/v1
    x-google-endpoint: {allowCors: true}
x-google-api-management:
  backends:
    run_backend: {address: "https://models-abc.a.run.app", pathTranslation: APPEND_PATH_TO_ADDRESS, protocol: h2}
    bare_backend: {address: models-internal.run.app, disableAuth: true}
    gemini: {address: "https://aiplatform.googleapis.com/v1/projects/p", jwtAudience: "https://aiplatform.googleapis.com"}
  ai:
    models:
      routing:
        routers:
          chat_router:
            defaultModel: {backend: gemini, targetModel: google/gemini}
            rules:
              - {model: small, backend: run_backend, targetModel: small}
  mcp:
    tools-list:
      security:
        tenant_jwt: []
x-google-backend: run_backend
components:
  securitySchemes:
    google_api_key: {type: apiKey, name: x-api-key, in: header}
    tenant_jwt:
      type: oauth2
      flows: {implicit: {authorizationUrl: "", scopes: {}}}
      x-google-auth:
        issuer: https://securetoken.google.com/proj-a
        jwksUri: https://www.googleapis.com/service_accounts/v1/metadata/x509/securetoken@system.gserviceaccount.com
        audiences: [proj-a]
        jwtLocations:
          - {header: Authorization, valuePrefix: "Bearer "}
    plain_bearer: {type: http, scheme: bearer}
security:
  - tenant_jwt: []
paths:
  /chat:
    post:
      operationId: chat
      x-google-model-router: chat_router
      responses: {"200": {description: ok}}
  /bare:
    get:
      operationId: bare
      x-google-backend: bare_backend
      security:
        - plain_bearer: []
      responses: {"200": {description: ok}}
  /items:
    get:
      operationId: items
      responses: {"200": {description: ok}}
"""


def b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def config(name: str, *documents: str, **extra) -> dict:
    """An ApiConfig as configs.get returns it with the FULL view."""
    return {
        "name": name,
        "displayName": name.rsplit("/", 1)[-1],
        "state": "ACTIVE",
        "gatewayServiceAccount": "projects/-/serviceAccounts/gateway@proj-a.iam.gserviceaccount.com",
        "serviceConfigId": "orders-cfg-1a2b",
        "createTime": "2026-11-01T10:00:00Z",
        "updateTime": "2026-11-01T10:05:00Z",
        "labels": {"team": "platform"},
        "openapiDocuments": [{"document": {"path": f"openapi-{i}.yaml", "contents": b64(d)}} for i, d in enumerate(documents)],
        **extra,
    }


def basic(full: dict) -> dict:
    """The same ApiConfig as a list returns it: no source files."""
    return {k: v for k, v in full.items() if k not in ("openapiDocuments", "grpcServices", "managedServiceConfigs")}


GATEWAY_EAST = {
    "name": "projects/proj-a/locations/us-east4/gateways/orders-gw",
    "displayName": "Orders",
    "state": "ACTIVE",
    "defaultHostname": "orders-gw-1a2b3c.ue.gateway.dev",
    "apiConfig": CONFIG_V2,
    "createTime": "2026-11-01T11:00:00Z",
    "updateTime": "2026-11-02T11:00:00Z",
    "labels": {"env": "prod"},
}
GATEWAY_CENTRAL = {
    "name": "projects/proj-a/locations/us-central1/gateways/public-gw",
    "state": "UPDATING",
    "defaultHostname": "public-gw-9z8y7x.uc.gateway.dev",
    "apiConfig": PUBLIC_CONFIG,
}
API_ORDERS = {
    "name": API,
    "displayName": "Orders API",
    "state": "ACTIVE",
    "managedService": "orders-1a2b3c.apigateway.proj-a.cloud.goog",
    "createTime": "2026-10-01T10:00:00Z",
    "updateTime": "2026-10-01T10:00:00Z",
    "labels": {"team": "platform"},
}
API_PUBLIC = {"name": "projects/proj-a/locations/global/apis/public", "state": "ACTIVE"}
FULL_V2 = config(CONFIG_V2, OPENAPI2)
FULL_V1 = config(CONFIG_V1, OPENAPI2)
FULL_PUBLIC = config(PUBLIC_CONFIG, OPENAPI2_ALLOW_ALL)


def analyzed(full: dict):
    return fetcher.analyze_config(full)


def by_operation(operations: list[dict]) -> dict:
    return {(o["method"], o["path"]): o for o in operations}


# --- pure transforms (no SDK) ---

def test_gateway_api_and_config_records_are_flat_and_carry_no_source_file():
    gateway = fetcher.gateway_record(GATEWAY_EAST)
    assert (gateway["name"], gateway["location"], gateway["state"]) == ("orders-gw", "us-east4", "ACTIVE")
    assert (gateway["api_config"], gateway["api"]) == (CONFIG_V2, "orders")
    assert gateway["default_hostname"] == "orders-gw-1a2b3c.ue.gateway.dev" and gateway["labels"] == {"env": "prod"}
    sparse = fetcher.gateway_record(GATEWAY_CENTRAL)
    assert sparse["display_name"] is None and sparse["labels"] == {} and sparse["api"] == "public"

    api = fetcher.api_record(API_ORDERS)
    assert (api["name"], api["managed_service"]) == ("orders", "orders-1a2b3c.apigateway.proj-a.cloud.goog")

    record = fetcher.api_config_record(FULL_V2)
    assert (record["name"], record["api"], record["state"]) == ("v2", "orders", "ACTIVE")
    assert record["gateway_service_account"].endswith("gateway@proj-a.iam.gserviceaccount.com")
    assert record["service_config_id"] == "orders-cfg-1a2b"
    assert "openapiDocuments" not in record and b64(OPENAPI2) not in json.dumps(record)


def test_an_operation_requires_a_credential_only_when_every_alternative_names_an_api_key_or_jwt():
    record, operations, _backends = analyzed(FULL_V2)
    assert record["analyzed"] is True and record["spec_versions"] == ["2.0"] and record["source_type"] == "openapi"
    ops = by_operation(operations)

    inherited = ops[("GET", "/orders")]
    assert inherited["security_set_at"] == "document" and inherited["security_requirements"] == [["customer_idp"]]
    assert (inherited["requires_credential"], inherited["requires_jwt"], inherited["credential_kinds"]) == (True, True, ["jwt"])

    both = ops[("POST", "/orders")]
    assert both["security_set_at"] == "operation" and both["security_requirements"] == [["api_key", "customer_idp"]]
    assert both["credential_kinds"] == ["api_key+jwt"] and both["requires_jwt"] is True
    assert both["api_key_alone_accepted"] is False

    keyed = ops[("GET", "/keyed")]
    assert (keyed["requires_credential"], keyed["requires_jwt"], keyed["api_key_alone_accepted"]) == (True, False, True)

    optional = ops[("GET", "/optional-key")]
    assert optional["security_requirements"] == [[], ["api_key"]] and optional["credential_kinds"] == ["api_key", "none"]
    assert optional["requires_credential"] is False

    basic_only = ops[("GET", "/basic-only")]
    assert basic_only["credential_kinds"] == ["none"] and basic_only["requires_credential"] is False

    health = ops[("GET", "/health")]
    assert health["security_set_at"] == "operation" and health["security_requirements"] == []
    assert health["requires_credential"] is False and health["operation_id"] == "health"

    assert record["operation_count"] == 6 and record["operations_without_credential"] == 3
    assert record["every_call_requires_credential"] is False
    assert all(o["api_config"] == CONFIG_V2 and o["api"] == "orders" for o in operations)


def test_security_definitions_are_classified_by_the_credential_they_stand_for():
    record, _operations, _backends = analyzed(FULL_V2)
    definitions = {d["name"]: d for d in record["security_definitions"]}
    assert definitions["api_key"]["kind"] == "api_key"
    assert (definitions["api_key"]["api_key_location"], definitions["api_key"]["api_key_parameter"]) == ("header", "x-api-key")
    jwt = definitions["customer_idp"]
    assert (jwt["kind"], jwt["type"], jwt["jwt_issuer"]) == ("jwt", "oauth2", "https://login.customer.example")
    assert jwt["jwt_jwks_uri"] == "https://login.customer.example/keys"
    assert jwt["jwt_audiences"] == ["orders-api", "orders-web"]
    assert jwt["jwt_locations"] == ["header:Authorization (prefix Bearer)"]
    assert definitions["legacy_basic"]["kind"] == "other" and definitions["legacy_basic"]["jwt_issuer"] is None
    assert record["documents"][0]["document_security_requirements"] == [["customer_idp"]]
    assert record["documents"][0]["base_path"] == "/v1"


def test_a_requirement_that_names_an_undefined_scheme_does_not_count_as_a_credential():
    verdict = fetcher.security_verdict([{"ghost": []}], {"api_key": "api_key"})
    assert verdict["requires_credential"] is False and verdict["credential_kinds"] == ["none"]
    assert fetcher.security_verdict(None, {})["requires_credential"] is False
    assert fetcher.security_verdict("api_key", {"api_key": "api_key"})["requires_credential"] is False
    assert fetcher.security_verdict([{"a": []}, {"b": []}], {"a": "jwt", "b": "jwt"})["requires_jwt"] is True


def test_backends_report_their_scheme_and_never_the_secrets_a_url_can_carry():
    record, operations, backends = analyzed(FULL_V2)
    by_address = {b["address"]: b for b in backends}
    assert sorted(by_address) == ["http://10.0.0.5:8080/health", "https://orders-abc123-uk.a.run.app"]

    run = by_address["https://orders-abc123-uk.a.run.app"]
    assert (run["scheme"], run["https"], run["address_redacted"]) == ("https", True, False)
    assert run["set_at"] == ["document"] and run["operation_count"] == 5
    assert run["jwt_audiences"] == ["https://orders-abc123-uk.a.run.app"]
    assert run["gateway_identity_token_disabled"] is False

    plain = by_address["http://10.0.0.5:8080/health"]
    assert (plain["scheme"], plain["https"], plain["address_redacted"]) == ("http", False, True)
    assert plain["gateway_identity_token_disabled"] is True and plain["protocols"] == ["http/1.1"]
    assert plain["set_at"] == ["operation"] and plain["operation_count"] == 1

    health = by_operation(operations)[("GET", "/health")]
    assert health["backend_set_at"] == "operation" and health["backend_addresses"] == ["http://10.0.0.5:8080/health"]
    assert by_operation(operations)[("GET", "/orders")]["backend_set_at"] == "document"
    assert record["backend_count"] == 2 and record["operations_without_backend"] == 0
    assert SECRET not in json.dumps([record, operations, backends])


def test_backend_address_parts_handle_missing_schemes_ports_and_user_info():
    parts = fetcher.backend_address_parts
    assert parts("https://a.run.app/x") == {"address": "https://a.run.app/x", "scheme": "https", "address_redacted": False}
    assert parts("HTTP://a.example:8080") == {"address": "http://a.example:8080", "scheme": "http", "address_redacted": False}
    assert parts("a.run.app:8443/x") == {"address": "a.run.app:8443/x", "scheme": None, "address_redacted": False}
    assert parts("grpcs://a.example") ["scheme"] == "grpcs"
    assert parts("https://a.example/x#frag")["address_redacted"] is True
    assert parts("https://u:p@a.example/x") == {"address": "https://a.example/x", "scheme": "https", "address_redacted": True}
    assert parts(None) == {"address": None, "scheme": None, "address_redacted": False}


def test_the_document_is_hashed_and_its_text_never_reaches_the_evidence():
    record, operations, backends = analyzed(FULL_V2)
    document = record["documents"][0]
    assert document["path"] == "openapi-0.yaml" and document["analyzed"] is True
    assert document["sha256"] == hashlib.sha256(OPENAPI2.encode()).hexdigest()
    dumped = json.dumps([record, operations, backends])
    assert "internal note" not in dumped and b64(OPENAPI2) not in dumped and "contents" not in dumped


def test_allowing_undeclared_paths_fails_the_config_even_when_every_operation_needs_a_jwt():
    record, operations, _backends = analyzed(FULL_PUBLIC)
    assert [o["requires_credential"] for o in operations] == [True]
    assert record["allows_undeclared_paths"] is True and record["cors_passthrough"] is True
    assert record["operations_without_credential"] == 0 and record["every_call_requires_credential"] is False
    assert record["security_definitions"][0]["jwt_issuer"] == "https://accounts.google.com"


def test_an_openapi_3_document_reads_backends_by_name_and_the_mcp_tool_list():
    record, operations, backends = analyzed(config(CONFIG_V2, OPENAPI3))
    assert record["analyzed"] is True and record["spec_versions"] == ["3.0.4"]
    assert record["allows_undeclared_paths"] is False and record["cors_passthrough"] is True
    assert (record["mcp_enabled"], record["mcp_tool_list_requires_credential"]) == (True, True)
    kinds = {d["name"]: d["kind"] for d in record["security_definitions"]}
    assert kinds == {"google_api_key": "api_key", "plain_bearer": "other", "tenant_jwt": "jwt"}
    jwt = next(d for d in record["security_definitions"] if d["name"] == "tenant_jwt")
    assert jwt["jwt_issuer"] == "https://securetoken.google.com/proj-a" and jwt["jwt_audiences"] == ["proj-a"]
    assert jwt["jwt_locations"] == ["header:Authorization (prefix Bearer)"]

    ops = by_operation(operations)
    chat = ops[("POST", "/chat")]
    assert chat["backend_set_at"] == "operation"
    assert chat["backend_addresses"] == ["https://aiplatform.googleapis.com/v1/projects/p", "https://models-abc.a.run.app"]
    assert chat["requires_jwt"] is True
    bare = ops[("GET", "/bare")]
    assert bare["backend_addresses"] == ["models-internal.run.app"] and bare["requires_credential"] is False
    assert ops[("GET", "/items")]["backend_addresses"] == ["https://models-abc.a.run.app"]

    by_address = {b["address"]: b for b in backends}
    assert by_address["models-internal.run.app"]["scheme"] is None and by_address["models-internal.run.app"]["https"] is False
    assert by_address["models-internal.run.app"]["gateway_identity_token_disabled"] is True
    assert by_address["https://models-abc.a.run.app"]["protocols"] == ["h2"]
    assert by_address["https://models-abc.a.run.app"]["operation_count"] == 2
    assert by_address["https://aiplatform.googleapis.com/v1/projects/p"]["jwt_audiences"] == ["https://aiplatform.googleapis.com"]
    assert record["every_call_requires_credential"] is False


def test_an_mcp_endpoint_without_a_credential_on_its_tool_list_fails_the_config():
    open_list = OPENAPI3.replace("  mcp:\n    tools-list:\n      security:\n        tenant_jwt: []\n", "  mcp: true\n")
    assert "mcp: true" in open_list
    record, _operations, _backends = analyzed(config(CONFIG_V2, open_list))
    assert (record["mcp_enabled"], record["mcp_tool_list_requires_credential"]) == (True, False)
    empty_object, _o, _b = analyzed(config(CONFIG_V2, OPENAPI3.replace("  mcp:\n    tools-list:\n      security:\n        tenant_jwt: []\n", "  mcp: {}\n")))
    assert (empty_object["mcp_enabled"], empty_object["mcp_tool_list_requires_credential"]) == (True, False)
    switched_off, _o, _b = analyzed(config(CONFIG_V2, OPENAPI3.replace("  mcp:\n    tools-list:\n      security:\n        tenant_jwt: []\n", "  mcp: false\n")))
    assert (switched_off["mcp_enabled"], switched_off["mcp_tool_list_requires_credential"]) == (False, None)
    no_mcp, _o, _b = analyzed(FULL_V2)
    assert (no_mcp["mcp_enabled"], no_mcp["mcp_tool_list_requires_credential"]) == (False, None)


def test_a_document_that_cannot_be_read_is_reported_and_never_crashes_the_run():
    def reason(full):
        record, operations, backends = analyzed(full)
        assert record["analyzed"] is False and (operations, backends) == ([], [])
        assert record["every_call_requires_credential"] is None and record["operation_count"] == 0
        return record["not_analyzed_reason"]

    broken_yaml = config(CONFIG_V2, f"swagger: '2.0'\npaths: [unclosed\n  token: {SECRET}")
    assert reason(broken_yaml) in ("the document could not be parsed (ParserError)", "the document could not be parsed (ScannerError)")
    assert SECRET not in json.dumps(analyzed(broken_yaml))
    assert reason(config(CONFIG_V2, "{not json")).startswith("the document could not be parsed (")
    assert reason(config(CONFIG_V2, "- just\n- a list")) == "the document is not a mapping"
    assert reason(config(CONFIG_V2, "asyncapi: 2.6.0\ninfo: {}")) == "the document is not OpenAPI 2.0 or 3.x"
    assert reason(config(CONFIG_V2, "swagger: '2.0'\npaths: [a, b]")) == "the document's paths are not a mapping"
    assert reason(config(CONFIG_V2, "swagger: '2.0'\npaths: {/a: {$ref: '#/x'}}")) == "a path item is a $ref, which is not followed"
    assert reason(config(CONFIG_V2, "swagger: '2.0'\npaths: {/a: 7}")) == "a path item is not a mapping"

    bad_base64 = config(CONFIG_V2, OPENAPI2)
    bad_base64["openapiDocuments"][0]["document"]["contents"] = "%%% not base64 %%%"
    assert reason(bad_base64) == "the document contents are not valid base64"
    binary = config(CONFIG_V2, OPENAPI2)
    binary["openapiDocuments"][0]["document"]["contents"] = base64.b64encode(b"\xff\xfe\x00\x01").decode()
    assert reason(binary) == "the document is not UTF-8 text"
    no_contents = config(CONFIG_V2, OPENAPI2)
    del no_contents["openapiDocuments"][0]["document"]["contents"]
    assert reason(no_contents) == "the document contents were not returned"
    assert reason(basic(FULL_V2)) == "no OpenAPI document was returned for it"

    grpc = {**basic(FULL_V2), "grpcServices": [{"source": [{"path": "orders.proto", "contents": b64("syntax = 'proto3';")}]}],
            "managedServiceConfigs": [{"path": "api_config.yaml", "contents": b64("type: google.api.Service")}]}
    record, _o, _b = analyzed(grpc)
    assert record["source_type"] == "grpc" and record["not_analyzed_reason"].startswith("it is a gRPC service definition")

    one_good_one_bad = config(CONFIG_V2, OPENAPI2, "asyncapi: 2.6.0")
    record, operations, _b = analyzed(one_good_one_bad)
    assert record["analyzed"] is False and operations == []
    assert [d["analyzed"] for d in record["documents"]] == [True, False] and record["spec_versions"] == ["2.0"]


def test_a_json_document_and_url_safe_base64_are_read_too():
    as_json = json.dumps({
        "swagger": "2.0", "securityDefinitions": {"k": {"type": "apiKey", "name": "key", "in": "query"}},
        "security": [{"k": []}], "x-google-backend": {"address": "https://b.run.app?x=>>>"},
        "paths": {"/a": {"get": {"operationId": "a"}, "parameters": []}},
    })
    full = config(CONFIG_V2, as_json)
    full["openapiDocuments"][0]["document"]["contents"] = base64.urlsafe_b64encode(as_json.encode()).decode().rstrip("=")
    record, operations, backends = analyzed(full)
    assert record["analyzed"] is True and [o["path"] for o in operations] == ["/a"]
    assert operations[0]["api_key_alone_accepted"] is True and record["every_call_requires_credential"] is True
    assert backends[0]["address"] == "https://b.run.app" and backends[0]["address_redacted"] is True
    flow_yaml = config(CONFIG_V2, "{swagger: '2.0', paths: {/a: {get: {operationId: a}}}}")
    assert analyzed(flow_yaml)[0]["analyzed"] is True
    tabbed_json = config(CONFIG_V2, '{"swagger":\t"2.0",\t"paths": {"/a": {"get": {}}}}')
    assert analyzed(tabbed_json)[0]["operation_count"] == 1


def test_documents_of_one_config_are_merged():
    second = "swagger: '2.0'\nx-google-backend: {address: 'https://orders-abc123-uk.a.run.app'}\npaths:\n  /extra:\n    get: {operationId: extra}\n"
    record, operations, backends = analyzed(config(CONFIG_V2, OPENAPI2, second))
    assert record["operation_count"] == 7 and len(record["documents"]) == 2
    extra = by_operation(operations)[("GET", "/extra")]
    assert extra["document_path"] == "openapi-1.yaml" and extra["security_set_at"] == "none"
    assert extra["requires_credential"] is False
    assert {b["address"]: b["operation_count"] for b in backends}["https://orders-abc123-uk.a.run.app"] == 6


def test_quoted_booleans_are_read_as_booleans():
    quoted = "swagger: '2.0'\nx-google-endpoints: [{name: a, allowCors: 'True'}]\nx-google-backend: {address: 'https://b', disable_auth: 'true'}\npaths: {/a: {get: {}}}\n"
    record, _operations, backends = analyzed(config(CONFIG_V2, quoted))
    assert record["cors_passthrough"] is True and backends[0]["gateway_identity_token_disabled"] is True
    plain = "swagger: '2.0'\nx-google-endpoints: [{name: a}]\nx-google-backend: {address: 'https://b', disable_auth: false}\npaths: {/a: {get: {}}}\n"
    record, _operations, backends = analyzed(config(CONFIG_V2, plain))
    assert record["cors_passthrough"] is False and backends[0]["gateway_identity_token_disabled"] is False


def test_an_operation_with_no_backend_is_counted():
    record, operations, backends = analyzed(config(CONFIG_V2, "swagger: '2.0'\npaths:\n  /a:\n    get: {x-google-backend: {deadline: 5}}\n  /b:\n    get: {}\n"))
    assert backends == [] and record["operations_without_backend"] == 2
    assert [o["backend_set_at"] for o in operations] == ["operation", "none"]
    assert [o["has_backend"] for o in operations] == [False, False]


def _evidence(*fulls, gateways=(GATEWAY_EAST, GATEWAY_CENTRAL), unused=()):
    gateway_records = [fetcher.gateway_record(g) for g in gateways]
    configs, operations, backends = [], [], []
    for full in fulls:
        record, ops, found = fetcher.analyze_config(full)
        configs.append(fetcher.with_usage(record, gateway_records))
        operations += ops
        backends += found
    for full in unused:
        configs.append(fetcher.with_usage(fetcher._unanalyzed(fetcher.api_config_record(full), fetcher.NOT_IN_USE), gateway_records))
    return gateway_records, configs, operations, backends


def test_summary_counts_and_is_documented(assert_summary_documented):
    gateways, configs, operations, backends = _evidence(FULL_V2, FULL_PUBLIC, unused=[FULL_V1])
    apis = [fetcher.api_record(a) for a in (API_ORDERS, API_PUBLIC)]
    summary = fetcher.summarize(gateways, apis, configs, operations, backends)
    assert summary == {
        "api_gateway_api_readable": True,
        "total_gateways": 2,
        "gateways_not_active": ["projects/proj-a/locations/us-central1/gateways/public-gw"],
        "gateway_locations": ["us-central1", "us-east4"],
        "total_apis": 2,
        "total_api_configs": 3,
        "api_configs_in_use": 2,
        "api_configs_analyzed": 2,
        "api_configs_not_analyzed": [],
        "total_operations": 7,
        "operations_requiring_credential": 4,
        "operations_without_credential": 3,
        "operations_accepting_api_key_alone": 1,
        "api_configs_with_operations_without_credential": 1,
        "api_config_names_with_operations_without_credential": [CONFIG_V2],
        "api_configs_allowing_undeclared_paths": [PUBLIC_CONFIG],
        "api_configs_with_cors_passthrough": [PUBLIC_CONFIG],
        "api_configs_with_open_mcp_tool_list": [],
        "jwt_issuers": ["https://accounts.google.com", "https://login.customer.example"],
        "every_call_requires_credential": False,
        "total_backends": 3,
        "backends_https": 2,
        "backends_http": 1,
        "backends_other_scheme": 0,
        "backend_addresses_not_https": ["http://10.0.0.5:8080/health"],
        "operations_without_backend": 0,
        "every_backend_uses_https": False,
    }
    assert_summary_documented("gcp/api_gateway_configuration", summary)


SECURE = """
swagger: "2.0"
securityDefinitions: {jwt: {type: oauth2, flow: implicit, authorizationUrl: "", x-google-issuer: iss, x-google-jwks_uri: "https://k"}}
security: [{jwt: []}]
x-google-backend: {address: "https://b.run.app"}
paths: {/a: {get: {operationId: a}, post: {operationId: b}}}
"""


def test_the_verdicts_are_true_only_when_everything_in_use_was_analyzed_and_passes():
    gateways, configs, operations, backends = _evidence(config(CONFIG_V2, SECURE), gateways=[GATEWAY_EAST])
    summary = fetcher.summarize(gateways, [], configs, operations, backends)
    assert (summary["every_call_requires_credential"], summary["every_backend_uses_https"]) == (True, True)
    assert summary["operations_without_credential"] == 0 and summary["backend_addresses_not_https"] == []

    unread = fetcher.with_usage(
        fetcher._unanalyzed(fetcher.api_config_record(basic(FULL_PUBLIC)), "the API config could not be read"),
        [fetcher.gateway_record(g) for g in (GATEWAY_EAST, GATEWAY_CENTRAL)])
    summary = fetcher.summarize(gateways, [], configs + [unread], operations, backends)
    assert (summary["every_call_requires_credential"], summary["every_backend_uses_https"]) == (None, None)
    assert summary["api_configs_not_analyzed"] == [PUBLIC_CONFIG] and summary["api_configs_analyzed"] == 1

    empty = fetcher.summarize([], [], [], [], [])
    assert (empty["every_call_requires_credential"], empty["every_backend_uses_https"]) == (None, None)
    assert empty["api_configs_in_use"] == 0

    not_served = fetcher.summarize([], [], _evidence(unused=[FULL_V1], gateways=[])[1], [], [])
    assert not_served["total_api_configs"] == 1 and not_served["api_configs_in_use"] == 0
    assert not_served["api_configs_not_analyzed"] == []


def test_a_backend_without_a_scheme_leaves_the_https_verdict_unknown():
    gateways, configs, operations, backends = _evidence(config(CONFIG_V2, OPENAPI3), gateways=[GATEWAY_EAST])
    summary = fetcher.summarize(gateways, [], configs, operations, backends)
    assert (summary["backends_https"], summary["backends_http"], summary["backends_other_scheme"]) == (2, 0, 1)
    assert summary["backend_addresses_not_https"] == ["models-internal.run.app"]
    assert summary["every_backend_uses_https"] is None


# --- main() through the discovery client (needs the gcp extra) ---

def test_fixtures_use_fields_the_api_defines(gcp_fake):
    for gateway in (GATEWAY_EAST, GATEWAY_CENTRAL):
        assert unknown_fields("apigateway", "v1", "ApigatewayGateway", gateway) == []
    for api in (API_ORDERS, API_PUBLIC):
        assert unknown_fields("apigateway", "v1", "ApigatewayApi", api) == []
    for full in (FULL_V2, FULL_V1, FULL_PUBLIC):
        assert unknown_fields("apigateway", "v1", "ApigatewayApiConfig", full) == []
        assert unknown_fields("apigateway", "v1", "ApigatewayApiConfig", basic(full)) == []
    grpc = {"name": CONFIG_V2, "grpcServices": [{"source": [{"path": "a.proto", "contents": ""}]}],
            "managedServiceConfigs": [{"path": "a.yaml", "contents": ""}]}
    assert unknown_fields("apigateway", "v1", "ApigatewayApiConfig", grpc) == []
    page = {"gateways": [GATEWAY_EAST], "nextPageToken": "t", "unreachableLocations": ["us-west2"]}
    assert unknown_fields("apigateway", "v1", "ApigatewayListGatewaysResponse", page) == []
    assert unknown_fields("apigateway", "v1", "ApigatewayListApisResponse", {"apis": [API_ORDERS]}) == []
    assert unknown_fields("apigateway", "v1", "ApigatewayListApiConfigsResponse", {"apiConfigs": [basic(FULL_V2)]}) == []


def _routes(gcp_fake, *, v2=FULL_V2, public=FULL_PUBLIC):
    gcp_fake.on(r"/apis/orders/configs/v2\?", v2)
    gcp_fake.on(r"/apis/public/configs/open\?", public)
    gcp_fake.on(r"/apis/orders/configs\?", {"apiConfigs": [basic(FULL_V2)], "nextPageToken": "c2"},
                {"apiConfigs": [basic(FULL_V1)]})
    gcp_fake.on(r"/apis/public/configs\?", {"apiConfigs": [basic(FULL_PUBLIC)]})
    gcp_fake.on(r"/locations/global/apis\?", {"apis": [API_PUBLIC, API_ORDERS]})
    gcp_fake.on(r"/locations/-/gateways\?", {"gateways": [GATEWAY_EAST], "nextPageToken": "g2"}, {"gateways": [GATEWAY_CENTRAL]})
    return gcp_fake


def test_main_reads_every_page_and_writes_sorted_evidence(gcp_fake, monkeypatch, tmp_path, assert_summary_documented):
    _routes(gcp_fake)
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path, environment="prod")
    assert (code, status) == (0, None)
    assert gcp_fake.method_ids == [
        "apigateway.projects.locations.gateways.list", "apigateway.projects.locations.gateways.list",
        "apigateway.projects.locations.apis.list",
        "apigateway.projects.locations.apis.configs.list", "apigateway.projects.locations.apis.configs.list",
        "apigateway.projects.locations.apis.configs.list",
        "apigateway.projects.locations.apis.configs.get", "apigateway.projects.locations.apis.configs.get",
    ]
    assert "pageToken=g2" in gcp_fake.calls[1] and "pageToken=c2" in gcp_fake.calls[4]
    gets = [c for c in gcp_fake.calls if "/configs/" in c]
    assert len(gets) == 2 and all("view=FULL" in c for c in gets) and not any("/configs/v1" in c for c in gets)

    results = evidence["results"]
    assert [g["name"] for g in results["gateways"]] == ["public-gw", "orders-gw"]
    assert [a["name"] for a in results["apis"]] == ["orders", "public"]
    configs = {c["resource_name"]: c for c in results["api_configs"]}
    assert list(configs) == [CONFIG_V1, CONFIG_V2, PUBLIC_CONFIG]
    assert configs[CONFIG_V1]["in_use"] is False and configs[CONFIG_V1]["not_analyzed_reason"] == fetcher.NOT_IN_USE
    assert configs[CONFIG_V2]["in_use"] is True and configs[CONFIG_V2]["analyzed"] is True
    assert configs[CONFIG_V2]["gateways"] == ["projects/proj-a/locations/us-east4/gateways/orders-gw"]
    assert len(results["operations"]) == 7 and len(results["backends"]) == 3
    assert [o["api_config"] for o in results["operations"]] == [CONFIG_V2] * 6 + [PUBLIC_CONFIG]

    summary = evidence["summary"]
    assert summary["api_gateway_api_readable"] is True and summary["total_api_configs"] == 3
    assert (summary["api_configs_in_use"], summary["api_configs_analyzed"]) == (2, 2)
    assert summary["api_config_names_with_operations_without_credential"] == [CONFIG_V2]
    assert summary["backends_http"] == 1 and summary["every_backend_uses_https"] is False
    assert_summary_documented("gcp/api_gateway_configuration", summary)

    metadata = evidence["metadata"]
    assert (metadata["project"], metadata["environment"]) == ("proj-a", "prod")
    assert metadata["partial_failure"] is False and metadata["api_failures"] == []
    assert "skipped_calls" not in metadata
    text = (tmp_path / "evidence" / "gcp_api_gateway_configuration_proj-a.json").read_text()
    assert SECRET not in text and b64(OPENAPI2) not in text and "internal note" not in text
    gcp_fake.assert_clean()


def test_an_api_that_was_never_enabled_is_evidence_not_a_failure(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/gateways", service_disabled("apigateway.googleapis.com"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    assert evidence["summary"]["api_gateway_api_readable"] is False and evidence["summary"]["total_gateways"] == 0
    assert evidence["summary"]["every_call_requires_credential"] is None
    assert evidence["metadata"]["partial_failure"] is False
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == ["apigateway.projects.locations.gateways.list"]
    assert len(gcp_fake.calls) == 1
    gcp_fake.assert_clean()


def test_a_denied_list_fails_the_run_and_says_why(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/gateways", permission_denied("apigateway.gateways.list"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert status["code"] == "not_authorized" and "apigateway.projects.locations.gateways.list" in status["error"]
    assert evidence["metadata"]["partial_failure"] is True
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["apigateway.projects.locations.gateways.list"]
    assert evidence["summary"]["api_gateway_api_readable"] is False


def test_a_gateway_page_that_fails_part_way_keeps_no_partial_list(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/gateways", {"gateways": [GATEWAY_EAST], "nextPageToken": "g2"}, permission_denied("apigateway.gateways.list"))
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert evidence["results"]["gateways"] == [] and evidence["summary"]["api_gateway_api_readable"] is False


def test_a_config_list_that_fails_for_one_api_reports_nothing_as_complete(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/apis/public/configs\?", permission_denied("apigateway.apiconfigs.list"))
    _routes(gcp_fake)
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [
        "apigateway.projects.locations.apis.configs.list (public)"]
    assert evidence["results"] == {"gateways": [], "apis": [], "api_configs": [], "operations": [], "backends": []}
    assert evidence["summary"]["api_gateway_api_readable"] is False and evidence["summary"]["total_api_configs"] == 0
    assert evidence["summary"]["every_call_requires_credential"] is None


def test_a_config_that_cannot_be_read_is_listed_as_not_analyzed_and_fails_the_run(gcp_fake, monkeypatch, tmp_path):
    _routes(gcp_fake, public=permission_denied("apigateway.apiconfigs.get"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [
        "apigateway.projects.locations.apis.configs.get (public/configs/open)"]
    configs = {c["resource_name"]: c for c in evidence["results"]["api_configs"]}
    assert configs[PUBLIC_CONFIG]["in_use"] is True and configs[PUBLIC_CONFIG]["analyzed"] is False
    assert configs[PUBLIC_CONFIG]["not_analyzed_reason"] == "the API config could not be read"
    assert configs[CONFIG_V2]["analyzed"] is True
    summary = evidence["summary"]
    assert summary["api_gateway_api_readable"] is True and summary["api_configs_not_analyzed"] == [PUBLIC_CONFIG]
    assert (summary["api_configs_in_use"], summary["api_configs_analyzed"]) == (2, 1)
    assert summary["every_call_requires_credential"] is False  # the config that was read already breaks the rule
    assert summary["every_backend_uses_https"] is False


def test_an_unreadable_secure_looking_setup_never_reads_as_passing(gcp_fake, monkeypatch, tmp_path):
    _routes(gcp_fake, v2=config(CONFIG_V2, SECURE), public=permission_denied("apigateway.apiconfigs.get"))
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    summary = evidence["summary"]
    assert (summary["every_call_requires_credential"], summary["every_backend_uses_https"]) == (None, None)


def test_an_unreachable_location_is_a_failure_not_a_shorter_list(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/gateways", {"gateways": [GATEWAY_EAST], "unreachableLocations": ["projects/proj-a/locations/us-west2"]})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and "us-west2" in status["error"]
    assert evidence["results"]["gateways"] == [] and evidence["summary"]["api_gateway_api_readable"] is False


def test_a_gateway_serving_a_config_the_lists_did_not_return_is_still_analyzed(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/apis/orders/configs/v2\?", FULL_V2)
    gcp_fake.on(r"/locations/global/apis\?", {})
    gcp_fake.on(r"/locations/-/gateways\?", {"gateways": [GATEWAY_EAST]})
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0
    assert [c["resource_name"] for c in evidence["results"]["api_configs"]] == [CONFIG_V2]
    assert evidence["results"]["api_configs"][0]["analyzed"] is True and evidence["summary"]["total_apis"] == 0
    gcp_fake.assert_clean()
