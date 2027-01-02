from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

OP = ("ec2", "describe_network_acls")


def acl(ident: str, *entries: dict, **extra) -> dict:
    return {"NetworkAclId": ident, "VpcId": "vpc-1", "IsDefault": False, "Entries": list(entries),
            "Associations": [{"NetworkAclId": ident, "SubnetId": "subnet-1"}], "Tags": [],
            "OwnerId": "111122223333", **extra}


ALLOW_ALL_OUT = {"RuleNumber": 100, "Egress": True, "Protocol": "-1", "RuleAction": "allow", "CidrBlock": "0.0.0.0/0"}
SSH_IN = {"RuleNumber": 90, "Egress": False, "Protocol": "6", "RuleAction": "deny", "CidrBlock": "10.0.0.0/8",
          "PortRange": {"From": 22, "To": 23}}
IPV6_IN = {"RuleNumber": 101, "Egress": False, "Protocol": "17", "RuleAction": "allow", "Ipv6CidrBlock": "::/0",
           "PortRange": {"From": 0, "To": 0}}
ICMP_IN = {"RuleNumber": 0, "Protocol": "1", "RuleAction": "allow", "CidrBlock": "", "Ipv6CidrBlock": "2001:db8::/32",
           "IcmpTypeCode": {"Type": -1, "Code": -1}, "PortRange": {}}
CASES = {
    "empty": case(on(*OP, {"NetworkAcls": []})),
    "populated": case(on(*OP, {"NetworkAcls": [acl("acl-b", ALLOW_ALL_OUT, SSH_IN, IsDefault=True), acl("acl-none")]},
                         {"NetworkAcls": [acl("acl-a", IPV6_IN, ICMP_IN, {}, VpcId="vpc-2é")]})),
    "missing_fields": case(on(*OP, {"NetworkAcls": [{"NetworkAclId": "acl-1", "Entries": [{"RuleNumber": 5}]},
                                                    {"Entries": []}]})),
    "denied": case(on(*OP, error="UnauthorizedOperation")),
    "second_page_fails": case(on(*OP, {"NetworkAcls": [acl("acl-1", SSH_IN)]}, error="RequestLimitExceeded", on_page=1)),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*OP, {"NetworkAcls": [acl("a", SSH_IN)]})),
}
