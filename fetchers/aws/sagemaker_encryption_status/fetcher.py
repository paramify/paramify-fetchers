#!/usr/bin/env python3
"""AWS SageMaker encryption.

For each SageMaker notebook instance, training job and endpoint config in the
account and region: the KMS key of its volume and, for training jobs, whether
traffic between containers is encrypted.

Output: $EVIDENCE_DIR/aws_sagemaker_encryption_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def described(run: aws.Run, kind: str, listed_in: str, name_key: str) -> List[Dict[str, Any]]:
    """The details of every resource of one kind. One that cannot be read is a failure and is left out."""
    label = kind.replace("_", "-")
    listed = run.call("sagemaker", f"list_{kind}s", label=f"aws sagemaker list-{label}s (list) failed") or {}
    found = []
    for name in [item[name_key] for item in listed.get(listed_in) or []]:
        details = run.call("sagemaker", f"describe_{kind}", label=False, **{name_key: name})
        if details:
            found.append(details)
        else:
            run.fail(f"aws sagemaker describe-{label} ({name}) failed")
    return found


def key_or_none(key: Any) -> Any:
    return "None" if key is None else key


def notebook_record(notebook: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "name": notebook.get("NotebookInstanceName"),
        "type": "notebook_instance",
        "arn": notebook.get("NotebookInstanceArn"),
        "kms_key_id": key_or_none(notebook.get("KmsKeyId")),
        "volume_encrypted": notebook.get("KmsKeyId") is not None,
    }


def job_record(job: Dict[str, Any]) -> Dict[str, Any]:
    key = (job.get("ResourceConfig") or {}).get("VolumeKmsKeyId")
    return {
        "name": job.get("TrainingJobName"),
        "type": "training_job",
        "arn": job.get("TrainingJobArn"),
        "volume_kms_key_id": key_or_none(key),
        "volume_encrypted": key is not None,
        "inter_container_encryption": job.get("EnableInterContainerTrafficEncryption") or False,
    }


def config_record(config: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "name": config.get("EndpointConfigName"),
        "type": "endpoint_config",
        "arn": config.get("EndpointConfigArn"),
        "kms_key_id": key_or_none(config.get("KmsKeyId")),
        "volume_encrypted": config.get("KmsKeyId") is not None,
    }


def collect(run: aws.Run) -> None:
    run.results = {
        "notebook_instances": [notebook_record(n) for n in described(
            run, "notebook_instance", "NotebookInstances", "NotebookInstanceName")],
        "training_jobs": [job_record(j) for j in described(
            run, "training_job", "TrainingJobSummaries", "TrainingJobName")],
        "endpoint_configs": [config_record(c) for c in described(
            run, "endpoint_config", "EndpointConfigs", "EndpointConfigName")],
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_sagemaker_encryption_status", collect, results={
        "notebook_instances": [], "training_jobs": [], "endpoint_configs": []}))
