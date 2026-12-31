#!/usr/bin/env python3
"""AWS CodeBuild project configuration.

Each CodeBuild project's source, build environment, artifact encryption and
logging configuration, for change-management evidence (KSI-CMT-VTD). What could not
be read is null.

Output: $EVIDENCE_DIR/aws_codebuild_pipeline_config_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

# batch-get-projects takes at most 100 names in one call.
BATCH = 100


def project_record(project: Dict[str, Any]) -> Dict[str, Any]:
    source = project.get("source") or {}
    environment = project.get("environment") or {}
    artifacts = project.get("artifacts") or {}
    logs = project.get("logsConfig") or {}
    cloudwatch, s3 = logs.get("cloudWatchLogs") or {}, logs.get("s3Logs") or {}
    return {
        "name": project["name"],
        "arn": project.get("arn"),
        "serviceRole": project.get("serviceRole"),
        "projectVisibility": project.get("projectVisibility"),
        "source": {key: source.get(key) for key in ("type", "location", "buildspec", "gitCloneDepth")},
        "environment": {key: environment.get(key) for key in (
            "type", "image", "computeType", "privilegedMode", "imagePullCredentialsType")},
        "artifacts": {key: artifacts.get(key) for key in ("type", "location", "encryptionDisabled")},
        "encryptionKey": project.get("encryptionKey"),
        "logsConfig": {
            "cloudWatchLogs": {
                "status": cloudwatch.get("status", "DISABLED"),
                "groupName": cloudwatch.get("groupName"),
                "streamName": cloudwatch.get("streamName"),
            },
            "s3Logs": {
                "status": s3.get("status", "DISABLED"),
                "location": s3.get("location"),
                "encryptionDisabled": s3.get("encryptionDisabled"),
            },
        },
    }


def collect(run: aws.Run) -> None:
    listed = run.call("codebuild", "list_projects")
    if listed is None:
        run.results = None
        return
    names = listed.get("projects") or []
    found: Dict[str, Dict[str, Any]] = {}
    for start in range(0, len(names), BATCH):
        batch = names[start:start + BATCH]
        answer = run.call("codebuild", "batch_get_projects", names=batch,
                          label=f"aws codebuild batch-get-projects ({' '.join(batch)}) failed")
        if answer is None:
            continue
        found.update((project["name"], project) for project in answer.get("projects") or [])
        if missing := [name for name in batch if name not in found]:
            run.fail(f"aws codebuild batch-get-projects did not return {' '.join(missing)}")
    # In list order, whatever order a batch came back in.
    run.results += [project_record(found[name]) if name in found
                    else {**dict.fromkeys(project_record({"name": name})), "name": name} for name in names]


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_codebuild_pipeline_config", collect, results=[]))
