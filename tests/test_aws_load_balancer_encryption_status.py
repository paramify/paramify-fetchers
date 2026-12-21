"""aws_load_balancer_encryption_status reports the TLS listener's policy.

ssl_policy used to be the first listener in API order, so HTTP:80 listed first
read "none" while encrypted was true. The test runs the real fetcher against a
fake aws on PATH. Listener bodies are the shape --query already projected.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "aws" / "load_balancer_encryption_status" / "fetcher.sh"

pytestmark = pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)

FAKE_AWS = r"""#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
key = " ".join(args[:2])
if "--load-balancer-arn" in args:
    key += " " + args[args.index("--load-balancer-arn") + 1]
responses = json.load(open(os.environ["FAKE_AWS_RESPONSES"]))
if key not in responses:
    sys.stderr.write("fake aws: no response for " + key + "\n")
    sys.exit(254)
r = responses[key]
print(r if isinstance(r, str) else json.dumps(r))
"""

FIPS = "ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04"
TLS13 = "ELBSecurityPolicy-TLS13-1-2-2021-06"
OLD = "ELBSecurityPolicy-2016-08"


def _arn(name: str) -> str:
    return f"arn:aws:elasticloadbalancing:us-gov-west-1:111122223333:loadbalancer/app/{name}/abc"


def test_ssl_policy_is_the_tls_listener_not_the_first(tmp_path):
    https_first_http = _arn("trust")
    tls_not_443 = _arn("alt")
    old_policy = _arn("legacy")
    unread = _arn("down")
    plain_nlb, quic_nlb, tcp_quic_nlb = (
        f"arn:aws:elasticloadbalancing:us-gov-west-1:111122223333:loadbalancer/net/{n}/abc"
        for n in ("plain", "quic", "tcpquic")
    )
    responses = {
        "sts get-caller-identity": {"Account": "111122223333", "Arn": "arn:aws:iam::111122223333:role/test"},
        "elbv2 describe-load-balancers": {"LoadBalancers": [
            {"LoadBalancerArn": https_first_http, "Type": "application"},
            {"LoadBalancerArn": tls_not_443, "Type": "application"},
            {"LoadBalancerArn": old_policy, "Type": "application"},
            {"LoadBalancerArn": unread, "Type": "application"},
            {"LoadBalancerArn": plain_nlb, "Type": "network"},
            {"LoadBalancerArn": quic_nlb, "Type": "network"},
            {"LoadBalancerArn": tcp_quic_nlb, "Type": "network"},
        ]},
        f"elbv2 describe-listeners {https_first_http}": [
            {"Port": 80, "Protocol": "HTTP", "SslPolicy": None, "Action": "redirect", "RedirectProto": "HTTPS"},
            {"Port": 443, "Protocol": "HTTPS", "SslPolicy": FIPS, "Action": "forward", "RedirectProto": None},
            {"Port": 8443, "Protocol": "HTTPS", "SslPolicy": TLS13, "Action": "forward", "RedirectProto": None},
        ],
        f"elbv2 describe-listeners {tls_not_443}": [
            {"Port": 80, "Protocol": "HTTP", "SslPolicy": None, "Action": "forward", "RedirectProto": None},
            {"Port": 8443, "Protocol": "HTTPS", "SslPolicy": TLS13, "Action": "forward", "RedirectProto": None},
        ],
        f"elbv2 describe-listeners {old_policy}": [
            {"Port": 443, "Protocol": "HTTPS", "SslPolicy": OLD, "Action": "forward", "RedirectProto": None},
        ],
        # Printed as-is. The fetcher treats a JSON null listener body as a
        # failed read without the AWS CLI itself exiting non-zero.
        f"elbv2 describe-listeners {unread}": "null",
        # AWS allows one QUIC or TCP_QUIC listener per NLB, and none beside UDP or
        # TCP_UDP, so they get NLBs of their own. QUIC has TLS 1.3 built in, so it is
        # not plaintext; TCP_QUIC's TCP half is pass-through TCP, like TCP.
        **{
            f"elbv2 describe-listeners {arn}": [
                {"Port": p, "Protocol": proto, "SslPolicy": None, "Action": "forward", "RedirectProto": None}
                for p, proto in listeners
            ]
            for arn, listeners in [
                (plain_nlb, [(22, "TCP"), (53, "UDP"), (5060, "TCP_UDP")]),
                (quic_nlb, [(443, "QUIC")]),
                (tcp_quic_nlb, [(8443, "TCP_QUIC")]),
            ]
        },
    }
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    exe = bin_dir / "aws"
    exe.write_text(FAKE_AWS)
    exe.chmod(0o755)
    resp_file = tmp_path / "responses.json"
    resp_file.write_text(json.dumps(responses))
    evidence = tmp_path / "evidence"
    env = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")} | {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "FAKE_AWS_RESPONSES": str(resp_file),
        "EVIDENCE_DIR": str(evidence),
        "AWS_DEFAULT_REGION": "us-gov-west-1",
    }
    r = subprocess.run(["bash", str(FETCHER)], cwd=tmp_path, env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    (out,) = evidence.glob("*.json")
    body = json.loads(out.read_text())
    details = {d["arn"]: d for d in body["results"]["load_balancers"]["alb"]["details"]}

    trust = details[https_first_http]
    assert trust["encrypted"] is True
    assert trust["ssl_policy"] == FIPS
    assert trust["all_tls_policies"] == [TLS13, FIPS] or trust["all_tls_policies"] == [FIPS, TLS13]
    assert trust["plaintext_listeners_not_redirecting"] == []
    assert trust["listeners"][0]["redirects_to_https"] is True
    assert list(trust) == [
        "arn", "encrypted", "ssl_policy", "listeners",
        "all_tls_policies", "plaintext_listeners_not_redirecting",
    ]

    alt = details[tls_not_443]
    assert alt["encrypted"] is True
    assert alt["ssl_policy"] == TLS13
    assert alt["plaintext_listeners_not_redirecting"] == [80]

    legacy = details[old_policy]
    assert legacy["encrypted"] is False
    assert legacy["ssl_policy"] == OLD

    down = details[unread]
    assert down["encrypted"] is False
    assert down["ssl_policy"] == ""
    assert down["listeners"] is None
    assert down["all_tls_policies"] is None
    assert down["plaintext_listeners_not_redirecting"] is None

    nlbs = {d["arn"]: d for d in body["results"]["load_balancers"]["nlb"]["details"]}
    assert nlbs[plain_nlb]["plaintext_listeners_not_redirecting"] == [22, 53, 5060]
    assert nlbs[quic_nlb]["plaintext_listeners_not_redirecting"] == []
    assert nlbs[tcp_quic_nlb]["plaintext_listeners_not_redirecting"] == [8443]
    assert not any(d["encrypted"] or d["all_tls_policies"] for d in nlbs.values())

    assert body["summary"]["alb_total"] == 4
    assert body["summary"]["alb_encrypted"] == 2
    assert body["summary"]["nlb_total"] == 3
    assert body["summary"]["nlb_encrypted"] == 0
