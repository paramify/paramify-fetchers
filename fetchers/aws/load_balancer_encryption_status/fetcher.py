#!/usr/bin/env python3
"""AWS load balancer encryption in transit.

For each application and network load balancer in the account and region: its
listeners with their TLS policies, certificates and default actions, and whether
it encrypts traffic in transit. A load balancer whose listeners could not be read
is unread: its fields are null, and so is the encrypted count of its type.

Output: $EVIDENCE_DIR/aws_load_balancer_encryption_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

# TCP_QUIC's TCP half is pass-through TCP. QUIC is left out: it has TLS 1.3 built in.
PLAINTEXT = ("HTTP", "TCP", "UDP", "TCP_UDP", "TCP_QUIC")


def listener_record(listener: Dict[str, Any]) -> Dict[str, Any]:
    actions = listener.get("DefaultActions")
    first = (actions or [{}])[0]
    # describe-listeners returns only the listener's default certificate.
    certificate = (listener.get("Certificates") or [{}])[0]
    return {
        "port": listener.get("Port"),
        "protocol": listener.get("Protocol"),
        "ssl_policy": listener.get("SslPolicy", "none"),
        "redirects_to_https": first.get("Type") == "redirect"
        and (first.get("RedirectConfig") or {}).get("Protocol") == "HTTPS",
        "certificate_arn": certificate.get("CertificateArn"),
        # In the order they run, which the API does not promise.
        "default_actions": None if actions is None else [
            a.get("Type") for a in sorted(actions, key=lambda a: a.get("Order") or 0)],
    }


def balancer_record(arn: str, listeners: Optional[List[Dict[str, Any]]]) -> Dict[str, Any]:
    """`listeners` is None when they could not be read."""
    if listeners is None:
        return {"arn": arn, "encrypted": None, "ssl_policy": None, "listeners": None, "all_tls_policies": None,
                "plaintext_listeners_not_redirecting": None}
    tls = [x for x in listeners if x.get("Protocol") in ("HTTPS", "TLS")]
    policies = [x["SslPolicy"] for x in tls if "SslPolicy" in x]
    # The TLS listener on port 443 speaks for the load balancer, else the first one.
    # Never an HTTP listener: listed first, it would read "none" beside working TLS.
    chosen = next((x for x in tls if x.get("Port") == 443), tls[0] if tls else {})
    records = [listener_record(x) for x in listeners]
    return {
        "arn": arn,
        "encrypted": any(re.search("FIPS|TLS13|TLS-1-2", p) for p in policies),
        "ssl_policy": chosen.get("SslPolicy", "none"),
        "listeners": records,
        "all_tls_policies": sorted(set(policies)),
        "plaintext_listeners_not_redirecting": [
            r["port"] for r in records if r["protocol"] in PLAINTEXT and not r["redirects_to_https"]],
    }


def read_listeners(run: aws.Run, arn: str) -> Optional[List[Dict[str, Any]]]:
    answer = run.call("elbv2", "describe_listeners", LoadBalancerArn=arn, label=f"aws elbv2 describe-listeners ({arn}) failed")
    if answer is not None and answer.get("Listeners") is None:
        run.fail(f"aws elbv2 describe-listeners ({arn}) returned no listener list")
    return (answer or {}).get("Listeners")


def group(details: Optional[List[Dict[str, Any]]]) -> Dict[str, Any]:
    if details is None:  # The load balancers were not listed.
        return {"total": None, "encrypted": None, "details": None}
    # One unread load balancer makes the count unknown, not lower.
    unread = any(d["listeners"] is None for d in details)
    return {"total": len(details), "encrypted": None if unread else sum(d["encrypted"] for d in details), "details": details}


def line(label: str, balancers: Dict[str, Any]) -> str:
    if balancers["details"] is None:
        return f"{label}: unknown"
    unread = sum(d["listeners"] is None for d in balancers["details"])
    count = "unknown" if unread else balancers["encrypted"]
    return f"{label}: {count}/{balancers['total']}" + (f" ({unread} unread)" if unread else "")


def collect(run: aws.Run) -> None:
    run.evidence = {"metadata": run.metadata, "results": {"load_balancers": {"alb": group(None), "nlb": group(None)}},
                    "summary": {}}
    listed = run.call("elbv2", "describe_load_balancers")
    if listed is not None and listed.get("LoadBalancers") is None:
        run.fail("aws elbv2 describe-load-balancers returned no load balancer list")
    balancers = (listed or {}).get("LoadBalancers")
    details: Dict[str, List[Dict[str, Any]]] = {"application": [], "network": []}
    for balancer in balancers or []:
        if balancer.get("Type") in details:
            arn = balancer["LoadBalancerArn"]
            details[balancer["Type"]].append(balancer_record(arn, read_listeners(run, arn)))

    alb, nlb = (group(None if balancers is None else details[kind]) for kind in ("application", "network"))
    text = f"{line('ALB', alb)}, {line('NLB', nlb)}"
    run.logger.info(text)
    run.evidence["results"]["load_balancers"] = {"alb": alb, "nlb": nlb}
    run.evidence["summary"] = {
        "alb_total": alb["total"],
        "alb_encrypted": alb["encrypted"],
        "nlb_total": nlb["total"],
        "nlb_encrypted": nlb["encrypted"],
        "formatted_summary": text,
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_load_balancer_encryption_status", collect, results={}))
