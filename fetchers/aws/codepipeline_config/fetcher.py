#!/usr/bin/env python3
"""AWS CodePipeline configuration.

Each pipeline's stages and actions, its source providers and the KMS encryption
of its artifact stores, for change-management evidence. What could not be read is null.

Output: $EVIDENCE_DIR/aws_codepipeline_config_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def action_record(action: Dict[str, Any]) -> Dict[str, Any]:
    kind = action.get("actionTypeId") or {}
    return {"name": action.get("name"), "category": kind.get("category"),
            "provider": kind.get("provider"), "owner": kind.get("owner")}


def pipeline_record(pipeline: Dict[str, Any]) -> Dict[str, Any]:
    stages = [{"name": stage.get("name"), "actions": [action_record(a) for a in stage.get("actions") or []]}
              for stage in pipeline.get("stages") or []]
    # A pipeline has one artifact store, or one for each region it acts in.
    store, stores = pipeline.get("artifactStore"), pipeline.get("artifactStores")
    return {
        "name": pipeline.get("name"),
        "pipelineType": pipeline.get("pipelineType"),
        "stages": stages,
        "source_providers": [action["provider"] for stage in stages for action in stage["actions"]
                             if action["category"] == "Source"],
        "artifactStore": store,
        "artifactStores": stores,
        "encryption": {
            "artifactStore": (store or {}).get("encryptionKey"),
            "artifactStores": [{"region": region, "encryptionKey": regional.get("encryptionKey")}
                               for region, regional in (stores or {}).items()],
        },
    }


def collect(run: aws.Run) -> None:
    listed = run.call("codepipeline", "list_pipelines",
                      label="aws codepipeline list-pipelines (list) failed")
    if listed is None:
        run.results = None
        return
    # The list has only names, versions and types, so each definition is its own call.
    for name in [pipeline["name"] for pipeline in listed.get("pipelines") or []]:
        answer = run.call("codepipeline", "get_pipeline", name=name,
                          label=f"aws codepipeline get-pipeline ({name}) failed")
        run.results.append(pipeline_record(answer.get("pipeline") or {}) if answer is not None
                           else {**dict.fromkeys(pipeline_record({})), "name": name})


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_codepipeline_config", collect, results=[]))
