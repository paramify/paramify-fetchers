from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

LIST, DESCRIBE = ("transfer", "list_servers"), ("transfer", "describe_server")
ARN = "arn:aws-us-gov:transfer:us-gov-west-1:111122223333:server/"


def server_id(number: int) -> str:
    return f"s-0123456789abcdef{number}"


def servers(*idents: str) -> dict:
    return {"Servers": [{"Arn": ARN + i, "ServerId": i} for i in idents]}


def server(ident: str, **extra) -> dict:
    return on(*DESCRIBE, {"Server": {"Arn": ARN + ident, "ServerId": ident, **extra}}, when={"ServerId": ident})


def denied(ident: str) -> dict:
    return on(*DESCRIBE, error="AccessDeniedException", when={"ServerId": ident})


CASES = {
    "empty": case(on(*LIST, servers())),
    "no_list": case(on(*LIST, {})),
    "populated": case(
        on(*LIST, servers(server_id(2), server_id(1)), servers(server_id(3))),
        server(server_id(1), Protocols=["SFTP"], SecurityPolicyName="TransferSecurityPolicy-FIPS-2024-01", EndpointType="PUBLIC", State="ONLINE"),
        server(server_id(2), Protocols=["FTPS", "AS2", "FTP"], SecurityPolicyName="TransferSecurityPolicy-2018-11", EndpointType="VPC",
               State="OFFLINE", Domain="S3"),
        server(server_id(3), Protocols=[], SecurityPolicyName="", EndpointType="VPC_ENDPOINT", State="STARTING")),
    "missing_fields": case(on(*LIST, servers(server_id(1))), server(server_id(1))),
    "server_denied": case(on(*LIST, servers(server_id(1), server_id(2), server_id(3))), server(server_id(1), State="ONLINE"), denied(server_id(2)),
                          server(server_id(3), State="ONLINE")),
    "every_server_denied": case(on(*LIST, servers(server_id(1), server_id(2), server_id(3), server_id(4))), *(denied(server_id(i)) for i in range(1, 5))),
    "list_denied": case(on(*LIST, error="AccessDeniedException")),
    "list_second_page_fails": case(on(*LIST, servers(server_id(1)), error="ThrottlingException", on_page=1)),
}
