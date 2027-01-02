#!/usr/bin/env python3
"""AWS Client VPN TLS configuration.

Each Client VPN endpoint in the account and region with its server certificate,
authentication options, connection logging, split tunnel and protocols, to confirm
that admin VPN access enforces strong encryption.

Output: $EVIDENCE_DIR/aws_client_vpn_tls_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

# TLS is always on for Client VPN (OpenVPN only), so the fields that tell endpoints
# apart are the authentication type, connection logging and split tunnel.
FIELDS = ("ClientVpnEndpointId", "Description", "Status", "ServerCertificateArn", "AuthenticationOptions",
          "ConnectionLogOptions", "SplitTunnel", "TransportProtocol", "VpnProtocol", "DnsName", "CreationTime")


def collect(run: aws.Run) -> None:
    listed = aws.listed(run.call("ec2", "describe_client_vpn_endpoints"), "ClientVpnEndpoints")
    endpoints = [{field: endpoint.get(field) for field in FIELDS} for endpoint in listed or []]
    # Every option counts: an endpoint with two types is in both counts.
    auth_types = [option.get("Type") for endpoint in endpoints for option in endpoint["AuthenticationOptions"] or []]
    summary = {
        "total_endpoints": len(endpoints),
        "certificate_auth_endpoints": auth_types.count("certificate-authentication"),
        "saml_auth_endpoints": auth_types.count("federated-authentication"),
        "ad_auth_endpoints": auth_types.count("directory-service-authentication"),
        "connection_logging_enabled": sum(
            (endpoint["ConnectionLogOptions"] or {}).get("Enabled") is True for endpoint in endpoints),
        "split_tunnel_enabled": sum(endpoint["SplitTunnel"] is True for endpoint in endpoints),
    }
    run.results = {
        "client_vpn_endpoints": None if listed is None else endpoints,
        "summary": dict.fromkeys(summary) if listed is None else summary,
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_client_vpn_tls", collect, results={"client_vpn_endpoints": [], "summary": {}}))
