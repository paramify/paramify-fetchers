from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

LIST, LISTENERS = ("elbv2", "describe_load_balancers"), ("elbv2", "describe_listeners")
FIPS, TLS13, TLS12, OLD = ("ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04", "ELBSecurityPolicy-TLS13-1-2-2021-06",
                           "ELBSecurityPolicy-TLS-1-2-2017-01", "ELBSecurityPolicy-2016-08")
CERT = "arn:aws-us-gov:acm:us-gov-west-1:111122223333:certificate/example"


def arn(name: str) -> str:
    return f"arn:aws-us-gov:elasticloadbalancing:us-gov-west-1:111122223333:loadbalancer/{name}"


def balancer(name: str, kind: str = "application") -> dict:
    return {"LoadBalancerArn": arn(name), "LoadBalancerName": name, "Type": kind}


def listener(port: int, protocol: str, policy: str = "", certificates=(), actions=({"Type": "forward", "Order": 1},), **extra) -> dict:
    return {"Port": port, "Protocol": protocol, "DefaultActions": list(actions), **({"SslPolicy": policy} if policy else {}),
            **({"Certificates": [{"CertificateArn": c} for c in certificates]} if certificates else {}), **extra}


def listeners(name: str, *pages: list, **extra) -> dict:
    return on(*LISTENERS, *({"Listeners": page} for page in pages), when={"LoadBalancerArn": arn(name)}, **extra)


def redirect(protocol: str | None = "HTTPS") -> dict:
    return {"Type": "redirect", "Order": 1,
            "RedirectConfig": {"StatusCode": "HTTP_301"} | ({"Protocol": protocol} if protocol else {})}


CASES = {
    "empty": case(on(*LIST, {"LoadBalancers": []})),
    "populated": case(
        on(*LIST, {"LoadBalancers": [balancer("web"), balancer("net", "network"), balancer("gw", "gateway")]},
           {"LoadBalancers": [balancer("old"), balancer("bare")]}),
        listeners("web", [listener(80, "HTTP", actions=[redirect()]), listener(8443, "HTTPS", TLS13, [CERT, CERT + "-2"])],
                  [listener(443, "HTTPS", FIPS, [CERT])]),
        listeners("net", [listener(443, "TLS", TLS12, [CERT]), listener(22, "TCP")]),
        listeners("old", [listener(443, "HTTPS", OLD, [CERT])]), listeners("bare", [])),
    "protocols": case(
        on(*LIST, {"LoadBalancers": [balancer("net", "network")]}),
        listeners("net", [listener(9000 + i, p) for i, p in enumerate(("HTTP", "TCP", "UDP", "TCP_UDP", "TCP_QUIC", "QUIC", "TLS",
                                                                     "HTTPS", "GENEVE"))])),
    "tls_policies": case(
        on(*LIST, {"LoadBalancers": [balancer(n) for n in ("first", "443-bare", "same", "tls12")]}),
        listeners("first", [listener(9443, "HTTPS", OLD), listener(8443, "HTTPS", TLS13)]),
        # Port 443 decides, although it has no policy.
        listeners("443-bare", [listener(8443, "HTTPS", TLS13), listener(443, "HTTPS")]),
        listeners("same", [listener(8443, "HTTPS", TLS13), listener(8444, "HTTPS", FIPS), listener(8445, "HTTPS", TLS13)]),
        listeners("tls12", [listener(443, "HTTPS", TLS12)])),
    "actions": case(
        on(*LIST, {"LoadBalancers": [balancer("web")]}),
        listeners("web", [
            listener(81, "HTTP", actions=[redirect("HTTP")]), listener(82, "HTTP", actions=[redirect(None)]),
            listener(83, "HTTP", actions=[{"Type": "redirect", "Order": 1}]), listener(84, "HTTP", actions=[]),
            {"Port": 85, "Protocol": "HTTP"},
            # The first listed action decides the redirect; the types are in run order.
            listener(86, "HTTP", actions=[{"Type": "forward", "Order": 2}, redirect()]),
            listener(87, "HTTP", actions=[redirect() | {"Order": 3}, {"Type": "forward", "Order": 2}, {"Type": "fixed-response"}]),
            listener(88, "HTTP", actions=[{"Type": "forward", "RedirectConfig": {"Protocol": "HTTPS", "StatusCode": "HTTP_301"}}]),
            listener(443, "HTTPS", FIPS, Certificates=[]), listener(444, "HTTPS", FIPS, Certificates=[{"IsDefault": True}]),
            {"Protocol": "HTTP"}, {"Port": 90}])),
    "listeners_denied": case(
        on(*LIST, {"LoadBalancers": [balancer("a"), balancer("b"), balancer("c", "network"), balancer("d", "network")]}),
        listeners("a", [listener(443, "HTTPS", FIPS)]), listeners("b", error="AccessDenied"),
        listeners("c", [listener(443, "TLS", FIPS)]), listeners("d", [listener(443, "TLS", FIPS)])),
    "network_listeners_denied": case(
        on(*LIST, {"LoadBalancers": [balancer("a"), balancer("c", "network"), balancer("d", "network")]}),
        listeners("a", [listener(443, "HTTPS", FIPS)]), listeners("c", error="AccessDenied"), listeners("d", error="AccessDenied")),
    "listeners_second_page_fails": case(on(*LIST, {"LoadBalancers": [balancer("a")]}),
                                        listeners("a", [listener(443, "HTTPS", FIPS)], error="Throttling", on_page=1)),
    "no_listener_list": case(on(*LIST, {"LoadBalancers": [balancer("a"), balancer("b")]}), listeners("b", []),
                             on(*LISTENERS, {}, when={"LoadBalancerArn": arn("a")})),
    "no_balancer_list": case(on(*LIST, {})),
    "denied": case(on(*LIST, error="AccessDenied")),
}
