from tests.aws_parity import case, on

SINCE_BASH = "false is false; what was not read is null, not empty"


def dist(ident: str, certificate: dict | None = None, policy: str = "redirect-to-https", **extra) -> dict:
    return {"Id": ident, "ARN": f"arn:aws:cloudfront::111122223333:distribution/{ident}", "DomainName": f"{ident}.example",
            "Enabled": True, "DefaultCacheBehavior": {"TargetOriginId": "o", "ViewerProtocolPolicy": policy},
            **({"ViewerCertificate": certificate} if certificate is not None else {}), **extra}


def page(*items: dict) -> dict:
    return {"DistributionList": {"Quantity": len(items), "MaxItems": 100, "Marker": "",
                                 **({"Items": list(items)} if items else {})}}


def config(ident: str, **rule) -> dict:
    return on("cloudfront", "get_distribution_config", *([] if "error" in rule else [{"DistributionConfig": {
        "CallerReference": ident, "Comment": "", **rule.pop("body", {})}}]), when={"Id": ident}, **rule)


def logging(enabled: bool) -> dict:
    return {"body": {"Logging": {"Enabled": enabled, "IncludeCookies": False, "Bucket": "", "Prefix": ""}}}


LIST = ("cloudfront", "list_distributions")
CASES = {
    "empty": case(on(*LIST, page())),
    "populated": case(
        on(*LIST, page(dist("E1", {"MinimumProtocolVersion": "TLSv1.2_2021", "CloudFrontDefaultCertificate": False},
                            WebACLId="arn:aws:wafv2:us-east-1:111122223333:global/webacl/x/1"),
                       dist("E2", {"CloudFrontDefaultCertificate": True}, "allow-all", WebACLId="")),
           page(dist("E3", Enabled=False), dist("E4", {"MinimumProtocolVersion": "TLSv1"}))),
        config("E1", **logging(True)), config("E2", **logging(False)), config("E3"), config("E4", **logging(True))),
    "list_denied": case(on(*LIST, error="AccessDenied")),
    "one_config_denied": case(on(*LIST, page(dist("E1"), dist("E2"), dist("E3"))),
                              config("E1", **logging(True)), config("E2", error="AccessDenied"),
                              config("E3", **logging(True))),
    "four_configs_fail": case(on(*LIST, page(*(dist(f"E{i}") for i in range(4)))),
                              on("cloudfront", "get_distribution_config", error="Throttling")),
}
