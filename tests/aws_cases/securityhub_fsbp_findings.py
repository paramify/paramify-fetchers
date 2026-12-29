from tests.aws_parity import case, on

OP = ("securityhub", "get_findings")


def finding(control: str, severity: str = "HIGH", compliance: str = "FAILED", **extra) -> dict:
    return {"SchemaVersion": "2018-10-08", "Id": control, "ProductArn": "arn:aws:securityhub:::product/aws/securityhub",
            "GeneratorId": f"aws-foundational-security-best-practices/v/1.0.0/{control}", "AwsAccountId": "111122223333",
            "CreatedAt": "2026-01-01T00:00:00Z", "UpdatedAt": "2026-01-01T00:00:00Z", "Title": "t", "Description": "d",
            "Resources": [], **({"Severity": {"Label": severity}} if severity else {}),
            **({"Compliance": {"Status": compliance}} if compliance else {}), **extra}


MIXED = [finding("S3.1", "CRITICAL"), finding("S3.1", "CRITICAL", "PASSED"), finding("S3.2", "CRITICAL", "WARNING"),
         finding("EC2.1", "HIGH", "PASSED"), finding("EC2.1", "HIGH", "PASSED"), finding("EC2.2", "HIGH", ""),
         finding("EC2.3", "HIGH", "NOT_AVAILABLE"), finding("EC2.4", "", "FAILED"), finding("EC2.4", "MEDIUM", "PASSED")]
CASES = {
    "empty": case(on(*OP, {"Findings": []})),
    # RDS.1 fails most, over both pages. S3.1, S3.9 and EC2.4 fail once each: ties are in order of generator id.
    "populated": case(on(*OP, {"Findings": [finding("S3.9"), finding("RDS.1"), *MIXED]},
                         {"Findings": [finding("RDS.1", "CRITICAL"), finding("S3.9é", GeneratorId="security-control")]})),
    "more_than_20_controls": case(on(*OP, {"Findings": [finding(f"C.{i}") for i in range(23)] + [finding("C.7")]})),
    "not_enabled": case(on(*OP, error="InvalidAccessException", message="Account is not subscribed to AWS Security Hub")),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*OP, {"Findings": [finding("S3.1")]})),
}
