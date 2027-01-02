from tests.aws_parity import case, on

SINCE_BASH = "an empty answer is a failure; what was not read is null, not empty"

LIST, DESCRIBE = ("acm", "list_certificates"), ("acm", "describe_certificate")


def arn(ident: str) -> str:
    return f"arn:aws-us-gov:acm:us-gov-west-1:111122223333:certificate/{ident}"


def listed(*idents: str) -> dict:
    return {"CertificateSummaryList": [{"CertificateArn": arn(i), "DomainName": f"{i}.example.com"} for i in idents]}


def cert(ident: str, **extra) -> dict:
    return on(*DESCRIBE, {"Certificate": {"CertificateArn": arn(ident), "DomainName": f"{ident}.example.com", **extra}},
              when={"CertificateArn": arn(ident)})


FULL = {"Type": "AMAZON_ISSUED", "Status": "ISSUED", "KeyAlgorithm": "RSA-2048", "NotAfter": "2027-03-01T23:59:59+00:00",
        "RenewalEligibility": "ELIGIBLE"}
LB = "arn:aws-us-gov:elasticloadbalancing:us-gov-west-1:111122223333:loadbalancer/app/web/1"
CASES = {
    "empty": case(on(*LIST, {"CertificateSummaryList": []})),
    "populated": case(
        on(*LIST, listed("web", "idle"), listed("imported", "bare")),
        cert("web", **FULL, InUseBy=[LB, LB + "2"]), cert("idle", **FULL, InUseBy=[]),
        cert("imported", Type="IMPORTED", Status="EXPIRED", KeyAlgorithm="RSA_4096",
             NotAfter="2026-01-01T00:00:00.500000+00:00", RenewalEligibility="INELIGIBLE", InUseBy=[LB]),
        cert("bare")),
    # An answer without anything is a failure; a summary without an ARN is not read.
    "empty_details": case(on(*LIST, {"CertificateSummaryList": [{"DomainName": "x"}, *listed("a", "b")["CertificateSummaryList"]]}),
                          on(*DESCRIBE, {}, when={"CertificateArn": arn("a")}), cert("b", **FULL)),
    "list_denied": case(on(*LIST, error="AccessDenied")),
    "list_second_page_fails": case(on(*LIST, listed("a"), error="ThrottlingException", on_page=1)),
    "one_certificate_denied": case(on(*LIST, listed("a", "b", "c")), cert("a", **FULL),
                                   on(*DESCRIBE, error="AccessDenied", when={"CertificateArn": arn("b")}), cert("c", **FULL)),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*LIST, error="ExpiredToken")),
}
