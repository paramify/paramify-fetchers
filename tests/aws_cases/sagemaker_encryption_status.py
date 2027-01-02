from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

ARN = "arn:aws-us-gov:sagemaker:us-gov-west-1:111122223333:"
KEY = "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/example"


def listed(operation: str, key: str, name_key: str, *pages: list, **extra) -> dict:
    return on("sagemaker", operation, *({key: [{name_key: n} for n in page]} for page in pages), **extra)


def notebooks(*pages: list, **extra) -> dict:
    return listed("list_notebook_instances", "NotebookInstances", "NotebookInstanceName", *pages, **extra)


def jobs(*pages: list, **extra) -> dict:
    return listed("list_training_jobs", "TrainingJobSummaries", "TrainingJobName", *pages, **extra)


def configs(*pages: list, **extra) -> dict:
    return listed("list_endpoint_configs", "EndpointConfigs", "EndpointConfigName", *pages, **extra)


def notebook(name: str, **extra) -> dict:
    return on("sagemaker", "describe_notebook_instance", when={"NotebookInstanceName": name}, *[
        {"NotebookInstanceName": name, "NotebookInstanceArn": ARN + "notebook-instance/" + name, **extra}])


def job(name: str, **extra) -> dict:
    return on("sagemaker", "describe_training_job", when={"TrainingJobName": name}, *[
        {"TrainingJobName": name, "TrainingJobArn": ARN + "training-job/" + name, **extra}])


def config(name: str, **extra) -> dict:
    return on("sagemaker", "describe_endpoint_config", when={"EndpointConfigName": name}, *[
        {"EndpointConfigName": name, "EndpointConfigArn": ARN + "endpoint-config/" + name, **extra}])


def volume(**extra) -> dict:
    return {"ResourceConfig": {"InstanceType": "ml.m5.large", "InstanceCount": 1, "VolumeSizeInGB": 50, **extra}}


def denied(operation: str, **when) -> dict:
    return on("sagemaker", operation, error="AccessDenied", when=when)


CASES = {
    "empty": case(notebooks([]), jobs([]), configs([])),
    "no_lists": case(*(on("sagemaker", o, {}) for o in ("list_notebook_instances", "list_training_jobs", "list_endpoint_configs"))),
    "populated": case(
        notebooks(["nb-2", "nb-1"], ["nb-3"]), jobs(["job-1", "job-2"], ["job-0", "job-3"]), configs(["ec-1"], ["ec-0", "ec-2"]),
        notebook("nb-1"), notebook("nb-2", KmsKeyId=KEY), notebook("nb-3", KmsKeyId=""),
        job("job-0", **volume(VolumeKmsKeyId=KEY), EnableInterContainerTrafficEncryption=False),
        job("job-1", **volume(VolumeKmsKeyId=KEY), EnableInterContainerTrafficEncryption=True),
        job("job-2", **volume()), job("job-3", **volume(VolumeKmsKeyId="")),
        config("ec-0"), config("ec-1", KmsKeyId=KEY), config("ec-2", KmsKeyId="")),
    "missing_fields": case(notebooks([]), jobs(["bare"]), configs([]), job("bare")),
    "items_denied": case(
        notebooks(["nb-1", "nb-2"]), jobs(["job-1", "job-2"]), configs(["ec-1", "ec-2"]),
        denied("describe_notebook_instance", NotebookInstanceName="nb-1"), notebook("nb-2", KmsKeyId=KEY),
        job("job-1"), denied("describe_training_job", TrainingJobName="job-2"),
        denied("describe_endpoint_config", EndpointConfigName="ec-1"), config("ec-2")),
    # An empty answer is a failure too.
    "item_answers_nothing": case(notebooks(["nb"]), jobs(["job"]), configs(["ec"]),
                                 *(on("sagemaker", o, {}) for o in ("describe_notebook_instance", "describe_training_job",
                                                                    "describe_endpoint_config"))),
    "lists_denied": case(notebooks(error="AccessDenied"), jobs(error="AccessDenied"), configs(error="AccessDenied")),
    "jobs_second_page_fails": case(notebooks([]), jobs(["job-1"], error="ThrottlingException", on_page=1), configs(["ec"]),
                                   config("ec")),
}
