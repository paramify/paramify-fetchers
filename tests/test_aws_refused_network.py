"""The AWS network fetchers: what AWS refused to show is null, not [] or 0."""
from __future__ import annotations

import pytest

from tests import aws_parity

FETCHERS = (
    "acm_certificate_status", "client_vpn_tls", "cloudfront_distribution_security", "global_accelerator_ha",
    "load_balancer_encryption_status", "load_balancer_high_availability", "network_acls",
    "network_resilience_high_availability", "route53_high_availability", "route53_resolver_dns_security",
    "security_groups", "transit_gateway_routes", "vpc_flow_logs", "waf_all_rules", "waf_dos_rules",
)


@pytest.mark.parametrize("fetcher", FETCHERS)
def test_nothing_reads_as_none_when_every_call_is_denied(fetcher, tmp_path):
    run = aws_parity.refused(fetcher, tmp_path)
    (evidence,) = run["files"].values()
    assert run["exit"] == 1
    assert aws_parity.reads_as_none({k: v for k, v in evidence.items() if k != "metadata"}) == []


@pytest.mark.parametrize("fetcher, call, found, expected", [
    ("global_accelerator_ha", ("globalaccelerator", "list_listeners"), lambda r: {str(row["Listeners"]) for row in r}, {"None"}),
    ("global_accelerator_ha", ("globalaccelerator", "list_endpoint_groups"),
     lambda r: {str(listener["EndpointGroups"]) for row in r for listener in row["Listeners"]}, {"None"}),
    ("route53_high_availability", ("route53", "get_health_check_status"), lambda r: {str(row["Status"]) for row in r}, {"None"}),
    # The list that was read stays.
    ("network_resilience_high_availability", ("ec2", "describe_subnets"), lambda r: {row["Type"] for row in r}, {"NAT_Gateway"}),
    ("transit_gateway_routes", ("ec2", "describe_transit_gateway_route_tables"),
     lambda r: [{str(g["route_tables"]) for g in r["transit_gateways"]}, r["summary"]["total_route_tables"], r["summary"]["total_routes"],
                r["summary"]["total_attachments"] is None], [{"None"}, None, None, False]),
    ("transit_gateway_routes", ("ec2", "search_transit_gateway_routes"),
     lambda r: [{(t["routes"], t["routes_truncated"], *list(t["summary"].values())[1:]) for g in r["transit_gateways"] for t in g["route_tables"]},
                r["summary"]["total_routes"], bool(r["summary"]["total_route_tables"])], [{(None,) * 6}, None, True]),
    # Each listed resource keeps its record.
    ("acm_certificate_status", ("acm", "describe_certificate"),
     lambda r: [all(c["certificate_arn"] for c in r), {(c["in_use"], c["in_use_by"]) for c in r}], [True, {(None, None)}]),
    ("vpc_flow_logs", ("ec2", "describe_flow_logs"),
     lambda r: [all(v["Id"] for v in r), {(v["FlowLogsEnabled"], v["FlowLogs"]) for v in r}], [True, {(None, None)}]),
    *((fetcher, ("wafv2", "get_web_acl"), lambda r: [all(a["Name"] and a["Id"] for a in r), {str(a["Rules"]) for a in r}], [True, {"None"}])
      for fetcher in ("waf_all_rules", "waf_dos_rules")),
])
def test_one_denied_call_leaves_null_and_not_none(fetcher, call, found, expected, tmp_path):
    run = aws_parity.refused(fetcher, tmp_path, call)
    (evidence,) = run["files"].values()
    assert run["exit"] == 1
    assert found(evidence["results"]) == expected
