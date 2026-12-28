"""aws_load_balancer_encryption_status reports the TLS listener's policy.

ssl_policy used to be the first listener in API order, so HTTP:80 listed first
read "none" while encrypted was true. The tests run the real fetcher against a
fake AWS that answers as the API does.
"""
from __future__ import annotations

import pytest

pytest.importorskip("boto3")

from tests import aws_fake, aws_parity  # noqa: E402
from tests.aws_fake import on  # noqa: E402

FIPS = "ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04"
TLS13 = "ELBSecurityPolicy-TLS13-1-2-2021-06"
OLD = "ELBSecurityPolicy-2016-08"


def _arn(name: str) -> str:
    return f"arn:aws:elasticloadbalancing:us-gov-west-1:111122223333:loadbalancer/app/{name}/abc"


def _nlb_arn(name: str) -> str:
    return f"arn:aws:elasticloadbalancing:us-gov-west-1:111122223333:loadbalancer/net/{name}/abc"


def _balancers(*items: tuple[str, str]) -> dict:
    return {"LoadBalancers": [{"LoadBalancerArn": arn, "Type": kind} for arn, kind in items]}


def _run(tmp_path, balancers, listeners=()):
    """`listeners` maps a load balancer to its listeners, or to a whole raw answer. One
    that is not in it is denied."""
    listeners = dict(listeners)
    rules = [on("elbv2", "describe_listeners", body if isinstance(body, dict) else {"Listeners": body},
                when={"LoadBalancerArn": arn}) for arn, body in listeners.items()]
    run = aws_parity.run_python("load_balancer_encryption_status", aws_parity.case(
        on("elbv2", "describe_load_balancers", balancers), *rules), tmp_path)
    (body,) = run["files"].values()
    return run, body


def _listener(port, protocol, policy=None, action="forward", redirect=None, certs=(), actions=None):
    """One listener as describe-listeners answers it: an unset field is left out."""
    first = {"Type": action, "Order": 1}
    if redirect:
        first["RedirectConfig"] = {"Protocol": redirect, "StatusCode": "HTTP_301"}
    listener = {"Port": port, "Protocol": protocol, "DefaultActions": [first] if actions is None else actions}
    if policy:
        listener["SslPolicy"] = policy
    if certs:
        listener["Certificates"] = [{"CertificateArn": c} for c in certs]
    return listener


def test_ssl_policy_is_the_tls_listener_not_the_first(tmp_path):
    https_first_http = _arn("trust")
    tls_not_443 = _arn("alt")
    old_policy = _arn("legacy")
    unread = _arn("down")
    plain_nlb, quic_nlb, tcp_quic_nlb = (_nlb_arn(n) for n in ("plain", "quic", "tcpquic"))
    r, body = _run(tmp_path, _balancers(
        (https_first_http, "application"), (tls_not_443, "application"), (old_policy, "application"),
        (unread, "application"), (plain_nlb, "network"), (quic_nlb, "network"), (tcp_quic_nlb, "network"),
    ), {
        https_first_http: [
            _listener(80, "HTTP", action="redirect", redirect="HTTPS"),
            _listener(443, "HTTPS", FIPS),
            _listener(8443, "HTTPS", TLS13),
        ],
        tls_not_443: [_listener(80, "HTTP"), _listener(8443, "HTTPS", TLS13)],
        old_policy: [_listener(443, "HTTPS", OLD)],
        # A successful answer without a list of listeners is an unread load balancer
        # and a recorded failure, the same as a failed call.
        unread: {},
        # AWS allows one QUIC or TCP_QUIC listener per NLB, and none beside UDP or
        # TCP_UDP, so they get NLBs of their own. QUIC has TLS 1.3 built in, so it is
        # not plaintext; TCP_QUIC's TCP half is pass-through TCP, like TCP.
        plain_nlb: [_listener(22, "TCP"), _listener(53, "UDP"), _listener(5060, "TCP_UDP")],
        quic_nlb: [_listener(443, "QUIC")],
        tcp_quic_nlb: [_listener(8443, "TCP_QUIC")],
    })
    assert r["exit"] == 1, r["stderr"]
    assert f"describe-listeners ({unread}) returned no listener list" in r["failure"]["error"]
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


def test_listeners_carry_certificate_and_default_actions(tmp_path, assert_summary_documented):
    web = _arn("web")
    auth = _arn("auth")
    nlb = _nlb_arn("tls")
    down = _arn("down")
    r, body = _run(tmp_path, _balancers(
        (web, "application"), (auth, "application"), (nlb, "network"), (down, "application"),
    ), {
        web: [
            _listener(80, "HTTP", action="redirect", redirect="HTTPS"),
            # The first certificate is the default one, and the one reported.
            _listener(443, "HTTPS", FIPS, certs=[CERT, CERT + "-other"]),
        ],
        # The API does not promise the actions come back in run order;
        # the fetcher sorts them by Order.
        auth: [
            _listener(443, "HTTPS", FIPS, certs=[CERT], actions=[
                {"Type": "forward", "Order": 2},
                {"Type": "authenticate-oidc", "Order": 1},
            ]),
        ],
        nlb: [
            _listener(443, "TLS", TLS13, certs=[CERT_NLB]),
            _listener(22, "TCP"),
            # A listener with no DefaultActions key at all.
            {"Port": 53, "Protocol": "UDP"},
        ],
        # No answer for {down}: the call is denied.
    })
    assert r["exit"] == 1, r["stderr"]  # the failed describe-listeners call is a recorded failure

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


def test_fully_read_run_succeeds_with_counts(tmp_path):
    web, legacy, nlb = _arn("web"), _arn("legacy"), _nlb_arn("tls")
    r, body = _run(tmp_path, _balancers((web, "application"), (legacy, "application"), (nlb, "network")), {
        web: [_listener(443, "HTTPS", FIPS, certs=[CERT])],
        legacy: [_listener(443, "HTTPS", OLD, certs=[CERT])],
        nlb: [_listener(443, "TLS", TLS13, certs=[CERT_NLB])],
    })
    assert r["exit"] == 0, r["stderr"]
    assert r["failure"] is None
    assert body["summary"] == {
        "alb_total": 2, "alb_encrypted": 1, "nlb_total": 1, "nlb_encrypted": 1,
        "formatted_summary": "ALB: 1/2, NLB: 1/1",
    }
    alb = {d["arn"]: d for d in body["results"]["load_balancers"]["alb"]["details"]}
    assert alb[legacy]["encrypted"] is False and alb[legacy]["ssl_policy"] == OLD


def test_listener_answer_without_a_list_fails_the_run(tmp_path):
    web, down = _arn("web"), _nlb_arn("down")
    r, body = _run(tmp_path, _balancers((web, "application"), (down, "network")), {
        web: [_listener(443, "HTTPS", FIPS, certs=[CERT])],
        down: {},
    })
    assert r["exit"] == 1, r["stderr"]
    assert r["failure"]["code"] == "partial_failure"
    assert f"describe-listeners ({down}) returned no listener list" in r["failure"]["error"]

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


def test_load_balancer_answer_without_a_list_fails_the_run(tmp_path):
    r, body = _run(tmp_path, {})
    assert r["exit"] == 1, r["stderr"]
    assert "describe-load-balancers returned no load balancer list" in r["failure"]["error"]
    assert body["summary"]["alb_total"] == 0 and body["summary"]["nlb_total"] == 0


def test_evidence_that_cannot_be_rendered_fails_the_run(tmp_path, monkeypatch):
    # The fake checks each answer against the API's model; this one is wrong on purpose.
    monkeypatch.setattr(aws_fake, "_typed", lambda shape, value, path: value)
    web = _arn("web")
    r, body = _run(tmp_path, _balancers((web, "application")),
                   {web: [_listener(443, "HTTPS", FIPS, actions="forward")]})
    assert r["exit"] == 1, r["stderr"]
    assert r["failure"]["code"] == "internal_error"
    assert body["summary"] == {}
