from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

OP = ("ec2", "describe_security_groups")
ANYWHERE, ANYWHERE_6 = [{"CidrIp": "0.0.0.0/0", "Description": "all"}], [{"CidrIpv6": "::/0"}]


def tcp(port: int, **sources) -> dict:
    return {"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": [], "Ipv6Ranges": [],
            "PrefixListIds": [], "UserIdGroupPairs": [], **sources}


def group(ident: str, inbound: list, outbound: list, **extra) -> dict:
    return {"GroupId": ident, "GroupName": f"name-{ident}", "VpcId": "vpc-1", "Description": "d",
            "OwnerId": "111122223333", "IpPermissions": inbound, "IpPermissionsEgress": outbound, **extra}


ALL_TRAFFIC = {"IpProtocol": "-1", "IpRanges": ANYWHERE}
PEERS = [{"GroupId": "sg-app", "UserId": "111122223333"}, {"GroupId": "sg-peer", "UserId": "444455556666"},
         {"GroupId": "sg-self"}, {"GroupName": "classic", "UserId": "444455556666"}]
CASES = {
    "empty": case(on(*OP, {"SecurityGroups": []})),
    "populated": case(on(*OP, {"SecurityGroups": [
        group("sg-2", [tcp(443, IpRanges=[{"CidrIp": "10.0.0.0/8"}, *ANYWHERE],
                           Ipv6Ranges=[{"CidrIpv6": "2001:db8::/32"}, *ANYWHERE_6]),
                       tcp(0), ALL_TRAFFIC], [ALL_TRAFFIC]),
        group("sg-1", [], [])]}, {"SecurityGroups": [
            group("sg-3é", [tcp(5432, UserIdGroupPairs=PEERS), {"IpProtocol": "icmp", "FromPort": -1, "ToPort": -1}],
                  [tcp(443, PrefixListIds=[{"PrefixListId": "pl-s3"}, {"Description": "x"}, {"PrefixListId": "pl-b"}])])]})),
    "missing_fields": case(on(*OP, {"SecurityGroups": [
        {"GroupId": "sg-1"}, {"GroupId": "sg-2", "IpPermissions": [{}, {"IpProtocol": "", "IpRanges": [{"Description": "x"}],
                                                                        "Ipv6Ranges": [{"Description": "x"}]}]}, {}]})),
    "denied": case(on(*OP, error="UnauthorizedOperation")),
    "second_page_fails": case(on(*OP, {"SecurityGroups": [group("a", [], [])]}, error="RequestLimitExceeded", on_page=1)),
    # The account is unknown, so every referenced group is written with its account.
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"),
                        on(*OP, {"SecurityGroups": [group("sg-1", [tcp(22, UserIdGroupPairs=PEERS)], [])]})),
}
