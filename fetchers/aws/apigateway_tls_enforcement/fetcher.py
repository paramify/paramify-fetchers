#!/usr/bin/env python3
"""AWS API Gateway TLS enforcement.

Each REST API with its endpoint type and its stages' security settings (client
certificate, WAF, logging, tracing, cache encryption), then each custom domain
name with its minimum TLS version (securityPolicy). Maps to KSI-SVC-SIN.

Output: $EVIDENCE_DIR/aws_apigateway_tls_enforcement_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def stage_record(stage: Dict[str, Any]) -> Dict[str, Any]:
    methods = (stage.get("methodSettings") or {}).values()
    return {
        "name": stage.get("stageName"),
        "client_certificate": stage.get("clientCertificateId") is not None,
        "waf_acl_arn": stage.get("webAclArn"),
        "tracing_enabled": stage.get("tracingEnabled") is True,
        "cache_enabled": stage.get("cacheClusterEnabled") is True,
        "logging_enabled": any(m.get("loggingLevel", "OFF") != "OFF" for m in methods),
        "cache_data_encrypted": any(m.get("cacheDataEncrypted") is True for m in methods),
    }


def api_record(api: Dict[str, Any], stages: List[Dict[str, Any]]) -> Dict[str, Any]:
    endpoint_types = (api.get("endpointConfiguration") or {}).get("types") or []
    return {
        "id": api.get("id"),
        "name": api.get("name"),
        "endpoint_types": endpoint_types,
        "public_endpoint": endpoint_types != ["PRIVATE"],
        "disable_execute_api_endpoint": api.get("disableExecuteApiEndpoint", False),
        "stages": [stage_record(stage) for stage in stages],
    }


def domain_record(domain: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "domain_name": domain.get("domainName"),
        "security_policy": domain.get("securityPolicy"),
        "endpoint_types": (domain.get("endpointConfiguration") or {}).get("types"),
        "domain_name_status": domain.get("domainNameStatus"),
    }


def collect(run: aws.Run) -> None:
    apis = run.call("apigateway", "get_rest_apis") or {}
    for api in apis.get("items") or []:
        stages = run.call("apigateway", "get_stages", restApiId=api["id"],
                          label=f"aws apigateway get-stages failed for {api['id']}")
        if stages is None:
            stages = {"item": []}
        # An API whose answer has no stage list at all is left out, as this evidence always has.
        if "item" in stages:
            run.results["rest_apis"].append(api_record(api, stages["item"]))

    domains = run.call("apigateway", "get_domain_names")
    if domains is not None:
        # null, not [], when the answer has no list.
        run.results["custom_domain_names"] = (
            [domain_record(domain) for domain in domains["items"]] if "items" in domains else None)


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_apigateway_tls_enforcement", collect,
                             results={"rest_apis": [], "custom_domain_names": []}))
