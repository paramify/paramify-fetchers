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
from typing import Any, Callable, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def records(run: aws.Run, kind: str, listed_in: str, name_key: str,
            record: Callable[[Dict[str, Any]], Dict[str, Any]]) -> Optional[List[Dict[str, Any]]]:
    """The record of every resource of one kind, None when they could not be listed. One that
    could not be described is a failure: it has null for all that the list does not say."""
    label = kind.replace("_", "-")
    listed = run.call("sagemaker", f"list_{kind}s", label=f"aws sagemaker list-{label}s (list) failed")
    if listed is None:
        return None
    found = []
    for item in listed.get(listed_in) or []:
        details = run.call("sagemaker", f"describe_{kind}", label=False, **{name_key: item[name_key]})
        if details:
            found.append(record(details))
        else:
            run.fail(f"aws sagemaker describe-{label} ({item[name_key]}) failed")
            found.append({key: value if key in ("name", "type", "arn") else None for key, value in record(item).items()})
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
        "notebook_instances": records(run, "notebook_instance", "NotebookInstances", "NotebookInstanceName", notebook_record),
        "training_jobs": records(run, "training_job", "TrainingJobSummaries", "TrainingJobName", job_record),
        "endpoint_configs": records(run, "endpoint_config", "EndpointConfigs", "EndpointConfigName", config_record),
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_sagemaker_encryption_status", collect, results={
        "notebook_instances": [], "training_jobs": [], "endpoint_configs": []}))
