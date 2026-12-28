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
        # Printed as-is, with exit 0: a null body is an unread load balancer
        # and a recorded failure, the same as a non-zero exit.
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
    assert r.returncode == 1, r.stderr
    assert f"describe-listeners ({unread}) returned no listener list" in r.stderr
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
    assert down["encrypted"] is None
    assert down["ssl_policy"] is None
    assert down["listeners"] is None
    assert down["all_tls_policies"] is None
    assert down["plaintext_listeners_not_redirecting"] is None

    nlbs = {d["arn"]: d for d in body["results"]["load_balancers"]["nlb"]["details"]}
    assert nlbs[plain_nlb]["plaintext_listeners_not_redirecting"] == [22, 53, 5060]
    assert nlbs[quic_nlb]["plaintext_listeners_not_redirecting"] == []
    assert nlbs[tcp_quic_nlb]["plaintext_listeners_not_redirecting"] == [8443]
    assert not any(d["encrypted"] or d["all_tls_policies"] for d in nlbs.values())

    # The unread ALB is not counted as unencrypted: the ALB count is unknown.
    assert body["summary"] == {
        "alb_total": 4, "alb_encrypted": None, "nlb_total": 3, "nlb_encrypted": 0,
        "formatted_summary": "ALB: unknown/4 (1 unread), NLB: 0/3",
    }
    assert body["results"]["load_balancers"]["alb"]["encrypted"] is None
    assert body["results"]["load_balancers"]["nlb"]["encrypted"] == 0


CERT = "arn:aws:acm:us-gov-west-1:111122223333:certificate/example-cert"
CERT_NLB = "arn:aws:acm:us-gov-west-1:111122223333:certificate/example-nlb-cert"

RECORDING_AWS = r"""#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
if "--query" in args:
    with open(os.environ["FAKE_AWS_QUERIES"], "a") as f:
        f.write(args[args.index("--query") + 1] + "\n")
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


def _nlb_arn(name: str) -> str:
    return f"arn:aws:elasticloadbalancing:us-gov-west-1:111122223333:loadbalancer/net/{name}/abc"


def _run(tmp_path, responses):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    exe = bin_dir / "aws"
    exe.write_text(RECORDING_AWS)
    exe.chmod(0o755)
    resp_file = tmp_path / "responses.json"
    resp_file.write_text(json.dumps(responses))
    queries = tmp_path / "queries.txt"
    evidence = tmp_path / "evidence"
    env = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")} | {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "FAKE_AWS_RESPONSES": str(resp_file),
        "FAKE_AWS_QUERIES": str(queries),
        "FETCHER_STATUS_FILE": str(tmp_path / "status.json"),
        "EVIDENCE_DIR": str(evidence),
        "AWS_DEFAULT_REGION": "us-gov-west-1",
    }
    r = subprocess.run(["bash", str(FETCHER)], cwd=tmp_path, env=env, capture_output=True, text=True)
    (out,) = evidence.glob("*.json")
    return r, json.loads(out.read_text()), queries.read_text() if queries.exists() else ""


def _listener(port, protocol, policy=None, action="forward", redirect=None, cert=None, actions=None):
    """One listener in the shape the fetcher's --query projects."""
    return {
        "Port": port, "Protocol": protocol, "SslPolicy": policy,
        "Action": action, "RedirectProto": redirect,
        "CertificateArn": cert,
        "Actions": actions if actions is not None else [{"Type": action, "Order": 1}],
    }


def test_listeners_carry_certificate_and_default_actions(tmp_path, assert_summary_documented):
    web = _arn("web")
    auth = _arn("auth")
    nlb = _nlb_arn("tls")
    down = _arn("down")
    responses = {
        "sts get-caller-identity": {"Account": "111122223333", "Arn": "arn:aws:iam::111122223333:role/test"},
        "elbv2 describe-load-balancers": {"LoadBalancers": [
            {"LoadBalancerArn": web, "Type": "application"},
            {"LoadBalancerArn": auth, "Type": "application"},
            {"LoadBalancerArn": nlb, "Type": "network"},
            {"LoadBalancerArn": down, "Type": "application"},
        ]},
        f"elbv2 describe-listeners {web}": [
            _listener(80, "HTTP", action="redirect", redirect="HTTPS"),
            _listener(443, "HTTPS", FIPS, cert=CERT),
        ],
        # The API does not promise the actions come back in run order;
        # the fetcher sorts them by Order.
        f"elbv2 describe-listeners {auth}": [
            _listener(443, "HTTPS", FIPS, action="authenticate-oidc", cert=CERT, actions=[
                {"Type": "forward", "Order": 2},
                {"Type": "authenticate-oidc", "Order": 1},
            ]),
        ],
        f"elbv2 describe-listeners {nlb}": [
            _listener(443, "TLS", TLS13, cert=CERT_NLB),
            _listener(22, "TCP"),
            # A listener whose projection has no Actions key at all.
            {"Port": 53, "Protocol": "UDP", "SslPolicy": None, "Action": None, "RedirectProto": None,
             "CertificateArn": None, "Actions": None},
        ],
        # No response for {down}: the fake exits 254, as a denied call would.
    }
    r, body, queries = _run(tmp_path, responses)
    assert r.returncode == 1, r.stderr  # the failed describe-listeners call is a recorded failure

    # The fetcher asks the API for the default certificate and every default
    # action with its order (the fake returns the projected shape as-is).
    assert "CertificateArn:Certificates[0].CertificateArn" in queries
    assert "Actions:DefaultActions[*].{Type:Type,Order:Order}" in queries

    alb = {d["arn"]: d for d in body["results"]["load_balancers"]["alb"]["details"]}
    nlbs = {d["arn"]: d for d in body["results"]["load_balancers"]["nlb"]["details"]}

    http, https = alb[web]["listeners"]
    assert list(https) == [
        "port", "protocol", "ssl_policy", "redirects_to_https", "certificate_arn", "default_actions",
    ]
    assert https["certificate_arn"] == CERT
    assert https["default_actions"] == ["forward"]
    assert http["certificate_arn"] is None
    assert http["default_actions"] == ["redirect"]
    assert http["redirects_to_https"] is True

    (oidc,) = alb[auth]["listeners"]
    assert oidc["default_actions"] == ["authenticate-oidc", "forward"]

    tls, tcp, udp = nlbs[nlb]["listeners"]
    assert tls["certificate_arn"] == CERT_NLB
    assert tls["default_actions"] == ["forward"]
    assert tcp["certificate_arn"] is None
    assert udp["default_actions"] is None

    # A failed read leaves the whole list null, so the new fields are absent, not empty.
    assert alb[down]["listeners"] is None
    assert body["summary"]["alb_total"] == 3
    assert body["summary"]["nlb_total"] == 1
    # Every summary field is listed under "Summary fields:" in the instructions, and no other.
    assert_summary_documented("aws/load_balancer_encryption_status", body["summary"])


IDENTITY = {"Account": "111122223333", "Arn": "arn:aws:iam::111122223333:role/test"}


def test_fully_read_run_succeeds_with_counts(tmp_path):
    web, legacy, nlb = _arn("web"), _arn("legacy"), _nlb_arn("tls")
    r, body, _ = _run(tmp_path, {
        "sts get-caller-identity": IDENTITY,
        "elbv2 describe-load-balancers": {"LoadBalancers": [
            {"LoadBalancerArn": web, "Type": "application"},
            {"LoadBalancerArn": legacy, "Type": "application"},
            {"LoadBalancerArn": nlb, "Type": "network"},
        ]},
        f"elbv2 describe-listeners {web}": [_listener(443, "HTTPS", FIPS, cert=CERT)],
        f"elbv2 describe-listeners {legacy}": [_listener(443, "HTTPS", OLD, cert=CERT)],
        f"elbv2 describe-listeners {nlb}": [_listener(443, "TLS", TLS13, cert=CERT_NLB)],
    })
    assert r.returncode == 0, r.stderr
    assert not (tmp_path / "status.json").exists()
    assert body["summary"] == {
        "alb_total": 2, "alb_encrypted": 1, "nlb_total": 1, "nlb_encrypted": 1,
        "formatted_summary": "ALB: 1/2, NLB: 1/1",
    }
    alb = {d["arn"]: d for d in body["results"]["load_balancers"]["alb"]["details"]}
    assert alb[legacy]["encrypted"] is False and alb[legacy]["ssl_policy"] == OLD


# Each body is printed with exit 0. None of them is a list of listeners.
@pytest.mark.parametrize("listener_body", ["null", "", '{"Listeners": []}', "[1]", "not json", "[] []"])
def test_listener_body_that_is_not_a_list_fails_the_run(tmp_path, listener_body):
    web, down = _arn("web"), _nlb_arn("down")
    r, body, _ = _run(tmp_path, {
        "sts get-caller-identity": IDENTITY,
        "elbv2 describe-load-balancers": {"LoadBalancers": [
            {"LoadBalancerArn": web, "Type": "application"},
            {"LoadBalancerArn": down, "Type": "network"},
        ]},
        f"elbv2 describe-listeners {web}": [_listener(443, "HTTPS", FIPS, cert=CERT)],
        f"elbv2 describe-listeners {down}": listener_body,
    })
    assert r.returncode == 1, r.stderr
    status = json.loads((tmp_path / "status.json").read_text())
    assert status["code"] == "partial_failure"
    assert f"describe-listeners ({down}) returned no listener list" in status["error"]

    (unread,) = body["results"]["load_balancers"]["nlb"]["details"]
    assert unread == {
        "arn": down, "encrypted": None, "ssl_policy": None, "listeners": None,
        "all_tls_policies": None, "plaintext_listeners_not_redirecting": None,
    }
    # The read ALB keeps its count; the unread NLB makes the NLB count unknown.
    assert body["summary"] == {
        "alb_total": 1, "alb_encrypted": 1, "nlb_total": 1, "nlb_encrypted": None,
        "formatted_summary": "ALB: 1/1, NLB: unknown/1 (1 unread)",
    }


@pytest.mark.parametrize("lb_body", ["null", '{"LoadBalancers": null}', "[]"])
def test_load_balancer_body_that_is_not_a_list_fails_the_run(tmp_path, lb_body):
    r, body, _ = _run(tmp_path, {
        "sts get-caller-identity": IDENTITY,
        "elbv2 describe-load-balancers": lb_body,
    })
    assert r.returncode == 1, r.stderr
    status = json.loads((tmp_path / "status.json").read_text())
    assert "describe-load-balancers returned no load balancer list" in status["error"]
    assert body["summary"]["alb_total"] == 0 and body["summary"]["nlb_total"] == 0


def test_evidence_that_cannot_be_rendered_fails_the_run(tmp_path):
    web = _arn("web")
    r, body, _ = _run(tmp_path, {
        "sts get-caller-identity": IDENTITY,
        "elbv2 describe-load-balancers": {"LoadBalancers": [{"LoadBalancerArn": web, "Type": "application"}]},
        # A list of listener objects, but default_actions cannot be sorted from a string.
        f"elbv2 describe-listeners {web}": [_listener(443, "HTTPS", FIPS, actions="forward")],
    })
    assert r.returncode == 1, r.stderr
    assert json.loads((tmp_path / "status.json").read_text())["code"] == "internal_error"
    assert body["summary"] == {}
