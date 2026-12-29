#!/usr/bin/env python3
"""AWS Client VPN endpoints.

For each endpoint in the account and region: split tunnel, the VPC and subnets
it attaches to, the authorization rules and the routes it pushes, with a summary
of the destinations they open. Active client sessions are not read.

A list whose call failed reads null, not empty, and so does a count over it.

Output: $EVIDENCE_DIR/aws_client_vpn_endpoints_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

Items = List[Dict[str, Any]]


def code(item: Dict[str, Any]) -> Optional[str]:
    return (item.get("Status") or {}).get("Code")


def authentication_record(option: Dict[str, Any]) -> Dict[str, Any]:
    federated = option.get("FederatedAuthentication") or {}
    return {
        "Type": option.get("Type"),
        "DirectoryId": (option.get("ActiveDirectory") or {}).get("DirectoryId"),
        "ClientRootCertificateChain": (option.get("MutualAuthentication") or {}).get("ClientRootCertificateChain"),
        "SamlProviderArn": federated.get("SamlProviderArn"),
        "SelfServiceSamlProviderArn": federated.get("SelfServiceSamlProviderArn"),
    }


def endpoint_record(endpoint: Dict[str, Any]) -> Dict[str, Any]:
    name = next((tag.get("Value") for tag in endpoint.get("Tags") or [] if tag.get("Key") == "Name"), None)
    options = endpoint.get("AuthenticationOptions")
    logging = endpoint.get("ConnectionLogOptions") or {}
    return {
        "Id": endpoint["ClientVpnEndpointId"],
        "Name": name or "",
        "Description": endpoint.get("Description"),
        "Status": code(endpoint),
        "StatusMessage": (endpoint.get("Status") or {}).get("Message"),
        "SplitTunnel": endpoint.get("SplitTunnel"),
        "VpnProtocol": endpoint.get("VpnProtocol"),
        "TransportProtocol": endpoint.get("TransportProtocol"),
        "VpnPort": endpoint.get("VpnPort"),
        "ClientCidrBlock": endpoint.get("ClientCidrBlock"),
        "DnsServers": endpoint.get("DnsServers"),
        "DnsName": endpoint.get("DnsName"),
        "VpcId": endpoint.get("VpcId"),
        "SecurityGroupIds": endpoint.get("SecurityGroupIds"),
        "ServerCertificateArn": endpoint.get("ServerCertificateArn"),
        "Authentication": None if options is None else [authentication_record(option) for option in options],
        "ConnectionLogging": {
            "Enabled": logging.get("Enabled"),
            "LogGroup": logging.get("CloudwatchLogGroup"),
            "LogStream": logging.get("CloudwatchLogStream"),
        },
        "SessionTimeoutHours": endpoint.get("SessionTimeoutHours"),
        "SelfServicePortalUrl": endpoint.get("SelfServicePortalUrl"),
        "ClientConnectEnabled": (endpoint.get("ClientConnectOptions") or {}).get("Enabled"),
        "RouteEnforcement": (endpoint.get("ClientRouteEnforcementOptions") or {}).get("Enforced"),
        "DisconnectOnSessionTimeout": endpoint.get("DisconnectOnSessionTimeout"),
    }


def network_record(network: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "AssociationId": network.get("AssociationId"),
        "VpcId": network.get("VpcId"),
        "SubnetId": network.get("TargetNetworkId"),
        "Status": code(network),
        "SecurityGroupIds": network.get("SecurityGroups"),
    }


def rule_record(rule: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "DestinationCidr": rule.get("DestinationCidr"),
        "AuthorizeAllGroups": rule.get("AccessAll"),
        "AccessGroupId": rule.get("GroupId"),
        "Description": rule.get("Description"),
        "Status": code(rule),
    }


def route_record(route: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "DestinationCidr": route.get("DestinationCidr"),
        "TargetSubnet": route.get("TargetSubnet"),
        "Origin": route.get("Origin"),
        "Type": route.get("Type"),
        "Status": code(route),
        "Description": route.get("Description"),
    }


def to_any_destination(item: Dict[str, Any]) -> bool:
    return item["DestinationCidr"] in ("0.0.0.0/0", "::/0")


def count(lists: List[Optional[Items]], matches: Callable[[Dict[str, Any]], bool]) -> Optional[int]:
    """The matches across all the lists; None when any of them was not read."""
    if None in lists:
        return None
    return sum(matches(item) for items in lists for item in items or [])


def summarize(endpoints: Items) -> Dict[str, Optional[int]]:
    rules = [e["AuthorizationRules"] for e in endpoints]
    routes = [e["Routes"] for e in endpoints]
    return {
        "total_endpoints": len(endpoints),
        "split_tunnel_endpoints": sum(e["SplitTunnel"] is True for e in endpoints),
        "total_authorization_rules": count(rules, lambda rule: True),
        "rules_to_any_destination": count(rules, to_any_destination),
        "rules_authorizing_all_groups": count(rules, lambda rule: rule["AuthorizeAllGroups"] is True),
        "endpoints_without_authorization_rules": None if None in rules else rules.count([]),
        "total_routes": count(routes, lambda route: True),
        "routes_to_any_destination": count(routes, to_any_destination),
        "endpoints_with_unread_lists": sum(
            None in (e["TargetNetworks"], e["AuthorizationRules"], e["Routes"]) for e in endpoints),
    }


def collect(run: aws.Run) -> None:
    listed = run.call("ec2", "describe_client_vpn_endpoints")
    if listed is None:
        # Null, not []: an unread list must not look like an account with no VPN.
        run.results = {"client_vpn_endpoints": None, "summary": dict.fromkeys(summarize([]))}
        return

    def children(ident: str, operation: str, key: str, record: Callable[[Dict[str, Any]], Dict[str, Any]]
                 ) -> Optional[Items]:
        answer = run.call("ec2", operation, ClientVpnEndpointId=ident,
                          label=f"aws ec2 {operation.replace('_', '-')} ({ident}) failed")
        return None if answer is None else [record(item) for item in answer.get(key) or []]

    endpoints = []
    for endpoint in listed.get("ClientVpnEndpoints") or []:
        ident = endpoint["ClientVpnEndpointId"]
        endpoints.append({
            **endpoint_record(endpoint),
            "TargetNetworks": children(ident, "describe_client_vpn_target_networks", "ClientVpnTargetNetworks",
                                       network_record),
            "AuthorizationRules": children(ident, "describe_client_vpn_authorization_rules", "AuthorizationRules",
                                           rule_record),
            "Routes": children(ident, "describe_client_vpn_routes", "Routes", route_record),
        })
    run.results = {"client_vpn_endpoints": endpoints, "summary": summarize(endpoints)}


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_client_vpn_endpoints", collect,
                             results={"client_vpn_endpoints": None, "summary": None}))
