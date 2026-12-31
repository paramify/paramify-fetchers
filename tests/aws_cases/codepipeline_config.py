from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

LIST, GET = ("codepipeline", "list_pipelines"), ("codepipeline", "get_pipeline")
KEY = {"id": "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/example", "type": "KMS"}


def summary(*names: str) -> dict:
    return {"pipelines": [{"name": n, "version": 1, "pipelineType": "V2"} for n in names]}


def action(name: str, category: str, provider: str, owner: str = "AWS") -> dict:
    return {"name": name, "actionTypeId": {"category": category, "owner": owner, "provider": provider, "version": "1"},
            "runOrder": 1, "configuration": {"Branch": "main"}}


def get(name: str, stages: list, **extra) -> dict:
    return on(*GET, {"pipeline": {"name": name, "roleArn": "arn:aws-us-gov:iam::111122223333:role/pipe",
                                  "stages": stages, "version": 3, **extra},
                     "metadata": {"pipelineArn": "a"}}, when={"name": name})


SOURCE = {"name": "Source", "actions": [action("App", "Source", "CodeStarSourceConnection"),
                                        action("Lib", "Source", "GitHub", "ThirdParty")]}
BUILD = {"name": "Build", "actions": [action("Compile", "Build", "CodeBuild"),
                                      action("Approve", "Approval", "Manual")]}
CASES = {
    "empty": case(on(*LIST, {"pipelines": []})),
    "no_pipelines_key": case(on(*LIST, {})),
    # One store with and one without its own key, stores for each region, and no store at all.
    "populated": case(
        on(*LIST, summary("web", "app"), summary("regions", "bare")),
        get("web", [SOURCE, BUILD], pipelineType="V2",
            artifactStore={"type": "S3", "location": "artifacts", "encryptionKey": KEY}),
        get("app", [BUILD, {"name": "Later", "actions": [action("S3", "Source", "S3")]}, {"name": "Idle", "actions": []}],
            pipelineType="V1", artifactStore={"type": "S3", "location": "artifacts"}),
        get("regions", [SOURCE], artifactStores={
            "us-gov-west-1": {"type": "S3", "location": "west", "encryptionKey": KEY},
            "us-gov-east-1": {"type": "S3", "location": "east"}}),
        get("bare", [])),
    "list_denied": case(on(*LIST, error="AccessDenied")),
    "second_page_fails": case(on(*LIST, summary("web"), error="Throttling", on_page=1)),
    "one_pipeline_denied": case(on(*LIST, summary("web", "app")), on(*GET, when={"name": "web"}, error="AccessDenied"),
                                get("app", [SOURCE])),
    "every_pipeline_denied": case(on(*LIST, summary("a", "b", "c", "d")), on(*GET, error="AccessDenied")),
}
