from tests.aws_parity import case, on

LIST, DNSSEC = ("route53", "list_hosted_zones"), ("route53", "get_dnssec")


def zone(ident: str, name: str, private: bool | None = False, **extra) -> dict:
    """private=None leaves the zone's Config out."""
    config = {} if private is None else {"Config": {"PrivateZone": private}}
    return {"Id": f"/hostedzone/{ident}", "Name": name, "CallerReference": "c", **config, "ResourceRecordSetCount": 4, **extra}


def dnssec(ident: str, status: dict, *keys: dict) -> dict:
    return on(*DNSSEC, {"Status": status, "KeySigningKeys": list(keys)}, when={"HostedZoneId": ident})


KSK = {"Name": "ksk", "KmsArn": "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/k", "Flag": 257,
       "SigningAlgorithmMnemonic": "ECDSAP256SHA256", "SigningAlgorithmType": 13, "DigestAlgorithmMnemonic": "SHA-256",
       "DigestAlgorithmType": 2, "KeyTag": 0, "DigestValue": "AB", "PublicKey": "KEY", "DSRecord": "1 13 2 AB",
       "DNSKEYRecord": "257 3 13 KEY", "Status": "ACTIVE", "StatusMessage": "", "CreatedDate": "2026-11-01T10:20:30.500000+00:00",
       "LastModifiedDate": "2026-11-02T00:00:00+00:00"}
SIGNING, NOT_SIGNING = {"ServeSignature": "SIGNING"}, {"ServeSignature": "NOT_SIGNING", "StatusMessage": ""}
ONE = on(*LIST, {"HostedZones": [zone("Z1", "a.example.")]})
CASES = {
    "empty": case(on(*LIST, {"HostedZones": []})),
    "populated": case(
        on(*LIST, {"HostedZones": [zone("Z9", "b.example."), zone("Z2", "a.example.", ResourceRecordSetCount=0), zone("Z8", "p.", True)]},
           {"HostedZones": [zone("Z1", "a.example.", None), zone("Z3", "B.example."), zone("Z7", "q.", True)]}),
        dnssec("Z9", SIGNING, KSK, {"Name": "ksk-2", "Status": "INACTIVE"}), dnssec("Z2", NOT_SIGNING),
        dnssec("Z1", {"ServeSignature": "ACTION_NEEDED", "StatusMessage": "The key was deleted"}, KSK),
        on(*DNSSEC, {"Status": {}, "KeySigningKeys": []}, when={"HostedZoneId": "Z3"})),
    "private_zones_only": case(on(*LIST, {"HostedZones": [zone("Z8", "p.", True)]})),
    "no_keys_in_answer": case(ONE, on(*DNSSEC, {"Status": SIGNING})),
    # More than the 100 that the bash asked for at a time.
    "over_100_zones": case(on(*LIST, {"HostedZones": [zone(f"P{i}", "p.", True) for i in range(99)] + [zone("Z1", "a.")]},
                              {"HostedZones": [zone("Z2", "b."), zone("P100", "p.", True)]}),
                           on(*DNSSEC, {"Status": NOT_SIGNING, "KeySigningKeys": []})),
    "list_denied": case(on(*LIST, error="AccessDenied")),
    "second_page_fails": case(on(*LIST, {"HostedZones": [zone("Z1", "a.example.")]}, error="Throttling", on_page=1)),
    "dnssec_denied": case(on(*LIST, {"HostedZones": [zone("Z2", "b."), zone("Z1", "a.")]}), dnssec("Z1", SIGNING, KSK),
                          on(*DNSSEC, error="AccessDenied")),
    "two_kinds_of_failure": case(on(*LIST, {"HostedZones": [zone("Z2", "b."), zone("Z1", "a.")]}),
                                 on(*DNSSEC, error="Throttling", when={"HostedZoneId": "Z2"}), on(*DNSSEC, error="AccessDenied")),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), ONE, dnssec("Z1", SIGNING)),
    "no_region": case(ONE, dnssec("Z1", SIGNING), region=""),
    "aws_region_only": case(ONE, dnssec("Z1", SIGNING), region="", env={"AWS_REGION": "us-gov-west-1"}),
}
