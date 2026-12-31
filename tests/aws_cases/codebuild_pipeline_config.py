from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty; a project that AWS did not return keeps its row and fails the run"

LIST, GET = ("codebuild", "list_projects"), ("codebuild", "batch_get_projects")
KEY = "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/example"


def project(name: str, **extra) -> dict:
    return {"name": name, "arn": f"arn:aws-us-gov:codebuild:us-gov-west-1:111122223333:project/{name}", **extra}


FULL = project(
    "full", description="not kept", serviceRole="arn:aws-us-gov:iam::111122223333:role/build", projectVisibility="PRIVATE",
    source={"type": "GITHUB", "location": "https://github.com/example/app", "buildspec": "version: 0.2\n",
            "gitCloneDepth": 1, "insecureSsl": False},
    environment={"type": "LINUX_CONTAINER", "image": "aws/codebuild/standard:7.0", "computeType": "BUILD_GENERAL1_SMALL",
                 "privilegedMode": True, "imagePullCredentialsType": "CODEBUILD", "environmentVariables": []},
    artifacts={"type": "S3", "location": "artifacts", "encryptionDisabled": True}, encryptionKey=KEY,
    logsConfig={"cloudWatchLogs": {"status": "ENABLED", "groupName": "/build", "streamName": "app"},
                "s3Logs": {"status": "ENABLED", "location": "logs/app", "encryptionDisabled": True}})
OFF = project(
    "off", source={"type": "NO_SOURCE", "buildspec": "", "gitCloneDepth": 0},
    environment={"type": "ARM_CONTAINER", "image": "img", "computeType": "BUILD_GENERAL1_LARGE", "privilegedMode": False},
    artifacts={"type": "NO_ARTIFACTS", "encryptionDisabled": False},
    logsConfig={"cloudWatchLogs": {"status": "DISABLED"}, "s3Logs": {"status": "DISABLED", "encryptionDisabled": False}})
MANY = [f"p-{n:03d}" for n in range(201)]
CASES = {
    "empty": case(on(*LIST, {"projects": []})),
    "no_projects_key": case(on(*LIST, {})),
    # The rows follow the list, not the order of the batch; `bare` has none of the optional parts.
    "populated": case(on(*LIST, {"projects": ["full", "bare"]}, {"projects": ["off", "logs"]}),
                      on(*GET, {"projects": [OFF, project("logs", logsConfig={"cloudWatchLogs": {"status": "ENABLED"}}),
                                             project("bare"), FULL]})),
    "project_gone": case(on(*LIST, {"projects": ["gone", "full"]}),
                         on(*GET, {"projects": [FULL], "projectsNotFound": ["gone"]})),
    "none_found": case(on(*LIST, {"projects": ["gone"]}), on(*GET, {"projectsNotFound": ["gone"]})),
    "list_denied": case(on(*LIST, error="AccessDenied")),
    "second_page_fails": case(on(*LIST, {"projects": ["full"]}, error="Throttling", on_page=1)),
    "batch_denied": case(on(*LIST, {"projects": ["full", "off"]}), on(*GET, error="AccessDenied")),
    # 100 names to a call; the projects of a failed batch are null.
    "three_batches_one_fails": case(
        on(*LIST, {"projects": MANY[:150]}, {"projects": MANY[150:]}),
        on(*GET, when={"names": MANY[100:200]}, error="Throttling"),
        on(*GET, {"projects": [project(MANY[200])]}, when={"names": MANY[200:]}),
        on(*GET, {"projects": [project(n) for n in reversed(MANY[:100])]})),
}
