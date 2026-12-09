#!/usr/bin/env python3
"""KSI-SVC-VRI: S3 and ECR integrity configuration.

Checks Amazon ECR repositories for SHA-256 image digest usage and tag
immutability, and Amazon S3 buckets for versioning, Object Lock, and event
notification configuration as evidence of Splunk telemetry forwarding.

Output: $EVIDENCE_DIR/aws_s3_ecr_integrity_<profile|ambient>[_<region>].json
Optional env (else the boto3 ambient identity/region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
from fetcher_status import report_failure  # noqa: E402

NAME = "aws_s3_ecr_integrity"
BUCKET_WORKERS = 8
REPO_WORKERS = 8

ERROR_CODES = (
    (r"ExpiredToken|InvalidClientTokenId|UnrecognizedClientException|SignatureDoesNotMatch|Unable to locate credentials"
     r"|The security token included in the request is (expired|invalid)|NoCredentialProviders|NoCredentialsError"
     r"|sso session .* is expired|Your session has expired|Token has expired", "auth_failed"),
    (r"AccessDenied|UnauthorizedOperation|not authorized to perform|AuthorizationError|explicit deny|\(403\)",
     "not_authorized"),
    (r"Throttling|ThrottlingException|TooManyRequests|RequestLimitExceeded|SlowDown|Rate exceeded|\(429\)",
     "rate_limited"),
    (r"Could not connect to the endpoint URL|EndpointConnectionError|ConnectTimeoutError|ReadTimeoutError"
     r"|Connection was closed|Name or service not known|[Tt]emporary failure in name resolution|\(50[34]\)",
     "target_unreachable"),
    (r"InvalidParameterValue|ValidationError|ValidationException|Invalid region|Invalid( |-)?ARN|InvalidInput"
     r"|NoRegionError|ProfileNotFound", "bad_config"),
)


def classify(errors):
    text = "\n".join(errors)
    for pattern, code in ERROR_CODES:
        if re.search(pattern, text, re.I):
            return code
    return "partial_failure"


def plain(value):
    """Recursively convert boto3 values to JSON-safe types."""
    if isinstance(value, dict):
        return {k: plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [plain(v) for v in value]
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return value


def describe(exc):
    return " ".join(f"{type(exc).__name__}: {exc}".split())[:500]


def error_code(exc):
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        return (response.get("Error") or {}).get("Code") or ""
    return ""


class Collector:
    def __init__(self, ecr, s3):
        self.ecr = ecr
        self.s3 = s3
        self.failures = []

    def fail(self, label, exc=None, into=None):
        (self.failures if into is None else into).append(
            (label, describe(exc) if exc is not None else "")
        )

    # --- ECR ---

    def ecr_repositories(self):
        try:
            repos = []
            paginator = self.ecr.get_paginator("describe_repositories")
            for page in paginator.paginate(PaginationConfig={"MaxResults": 1000}):
                repos.extend(page.get("repositories") or [])
            return repos
        except Exception as exc:
            self.fail("aws ecr describe-repositories failed", exc)
            return None

    def ecr_latest_image(self, repo_name, failures):
        """Return the most recently pushed image as a plain dict, or None if empty."""
        try:
            latest = None
            paginator = self.ecr.get_paginator("describe_images")
            for page in paginator.paginate(
                repositoryName=repo_name, PaginationConfig={"MaxResults": 1000}
            ):
                for image in page.get("imageDetails") or []:
                    pushed_at = image.get("imagePushedAt")
                    if latest is None or (
                        pushed_at is not None
                        and (
                            latest.get("imagePushedAt") is None
                            or pushed_at >= latest["imagePushedAt"]
                        )
                    ):
                        latest = image
            return plain(latest) if latest else None
        except Exception as exc:
            self.fail(f"aws ecr describe-images ({repo_name}) failed", exc, into=failures)
            return "error"

    def collect_ecr_repo(self, repo):
        name = repo.get("repositoryName")
        failures = []
        record = {
            "name": name,
            "arn": repo.get("repositoryArn"),
            "registry_id": repo.get("registryId"),
            "tag_immutability": repo.get("imageTagMutability"),
            "immutable_tags_compliant": repo.get("imageTagMutability") == "IMMUTABLE",
            "latest_image": None,
            "collection_status": "empty_repository",
        }
        image = self.ecr_latest_image(name, failures)
        if image == "error":
            record["collection_status"] = "error"
            self.failures.extend(failures)
            return record
        if image is None:
            return record
        digest = image.get("imageDigest") or ""
        algorithm = digest.split(":")[0] if ":" in digest else "unknown"
        record["latest_image"] = {
            "digest": digest,
            "digest_algorithm": algorithm,
            "sha256_compliant": algorithm == "sha256",
            "pushed_at": image.get("imagePushedAt"),
            "image_tags": image.get("imageTags") or [],
        }
        record["collection_status"] = "collected"
        self.failures.extend(failures)
        return record

    def collect_ecr(self):
        repos = self.ecr_repositories()
        if repos is None:
            return {"repositories": None}
        if not repos:
            return {"repositories": []}
        with ThreadPoolExecutor(max_workers=min(REPO_WORKERS, len(repos))) as pool:
            results = list(pool.map(self.collect_ecr_repo, repos))
        return {"repositories": results}

    # --- S3 ---

    def collect_s3_bucket(self, bucket_name):
        record = {
            "name": bucket_name,
            "region": None,
            "versioning_status": None,
            "object_lock_enabled": None,
            "object_lock_configuration": None,
            "event_notifications": None,
            "collection_status": "collected",
        }

        try:
            loc = self.s3.get_bucket_location(Bucket=bucket_name)
            record["region"] = loc.get("LocationConstraint") or "us-east-1"
        except Exception as exc:
            self.fail(f"aws s3api get-bucket-location ({bucket_name}) failed", exc)
            record["collection_status"] = "partial"

        try:
            v = self.s3.get_bucket_versioning(Bucket=bucket_name)
            record["versioning_status"] = v.get("Status") or "Disabled"
        except Exception as exc:
            self.fail(f"aws s3api get-bucket-versioning ({bucket_name}) failed", exc)
            record["collection_status"] = "partial"

        try:
            lock = self.s3.get_object_lock_configuration(Bucket=bucket_name)
            config = lock.get("ObjectLockConfiguration") or {}
            rule = (config.get("Rule") or {}).get("DefaultRetention") or {}
            record["object_lock_enabled"] = config.get("ObjectLockEnabled") == "Enabled"
            record["object_lock_configuration"] = {
                "mode": rule.get("Mode"),
                "days": rule.get("Days"),
                "years": rule.get("Years"),
            }
        except Exception as exc:
            if error_code(exc) == "ObjectLockConfigurationNotFoundError":
                record["object_lock_enabled"] = False
            else:
                self.fail(
                    f"aws s3api get-object-lock-configuration ({bucket_name}) failed", exc
                )
                record["collection_status"] = "partial"

        try:
            notif = self.s3.get_bucket_notification_configuration(Bucket=bucket_name)
            topics = notif.get("TopicConfigurations") or []
            queues = notif.get("QueueConfigurations") or []
            lambdas = notif.get("LambdaFunctionConfigurations") or []
            eventbridge = bool(notif.get("EventBridgeConfiguration"))
            record["event_notifications"] = {
                "configured": bool(topics or queues or lambdas or eventbridge),
                "topic_configurations": plain(topics),
                "queue_configurations": plain(queues),
                "lambda_function_configurations": plain(lambdas),
                "event_bridge_enabled": eventbridge,
            }
        except Exception as exc:
            self.fail(
                f"aws s3api get-bucket-notification-configuration ({bucket_name}) failed", exc
            )
            record["collection_status"] = "partial"

        return record

    def collect_s3(self):
        try:
            response = self.s3.list_buckets()
            buckets = [b["Name"] for b in (response.get("Buckets") or [])]
        except Exception as exc:
            self.fail("aws s3api list-buckets failed", exc)
            return {"buckets": None}
        if not buckets:
            return {"buckets": []}
        with ThreadPoolExecutor(max_workers=min(BUCKET_WORKERS, len(buckets))) as pool:
            results = list(pool.map(self.collect_s3_bucket, buckets))
        return {"buckets": results}

    def collect(self):
        return {
            "ecr": self.collect_ecr(),
            "s3": self.collect_s3(),
        }


def target_id(profile, region):
    target = profile or "ambient"
    if region:
        target = f"{target}_{region}"
    return re.sub(r"[^A-Za-z0-9._-]", "_", target)


class CollectionError(Exception):
    def __init__(self, message, code="partial_failure"):
        super().__init__(message)
        self.code = code


def session_and_clients():
    try:
        import boto3
        from botocore.config import Config
    except ImportError as exc:
        raise CollectionError(
            "boto3 is required for aws_s3_ecr_integrity (pip install -r requirements.txt)",
            "bad_config",
        ) from exc

    session = boto3.Session(profile_name=os.environ.get("AWS_PROFILE") or None)
    region = (
        os.environ.get("AWS_DEFAULT_REGION")
        or os.environ.get("AWS_REGION")
        or session.region_name
    )
    base_config = Config(
        region_name=region,
        retries={"mode": "standard", "max_attempts": 8},
        connect_timeout=30,
        read_timeout=120,
        max_pool_connections=max(BUCKET_WORKERS, REPO_WORKERS) + 2,
    )
    sts = session.client("sts", config=base_config)
    ecr = session.client("ecr", config=base_config)
    # S3 is global; signature_version=s3v4 avoids redirect errors for most regions.
    s3_config = Config(
        region_name=region,
        retries={"mode": "standard", "max_attempts": 8},
        connect_timeout=30,
        read_timeout=120,
        max_pool_connections=BUCKET_WORKERS + 2,
        signature_version="s3v4",
    )
    s3 = session.client("s3", config=s3_config)
    return sts, ecr, s3


def main():
    logging.basicConfig(
        level=logging.INFO,
        format=f"%(asctime)s %(levelname)s {NAME} %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    logging.Formatter.converter = time.gmtime
    load_dotenv()

    profile = os.environ.get("AWS_PROFILE", "")
    region = os.environ.get("AWS_DEFAULT_REGION", "")
    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_dir.mkdir(parents=True, exist_ok=True)
    output = output_dir / f"{NAME}_{target_id(profile, region)}.json"

    try:
        sts, ecr, s3 = session_and_clients()
    except CollectionError as exc:
        report_failure(str(exc), exc.code)
        return 1
    except Exception as exc:
        report_failure(f"AWS session: {describe(exc)}", classify([describe(exc)]))
        return 1

    collector = Collector(ecr, s3)
    account_id, arn = "unknown", "unknown"
    try:
        identity = sts.get_caller_identity()
        account_id = identity.get("Account") or "unknown"
        arn = identity.get("Arn") or "unknown"
        if not re.fullmatch(r"[0-9]{12}", str(identity.get("Account"))):
            collector.fail("aws sts get-caller-identity returned invalid identity")
    except Exception as exc:
        collector.fail("aws sts get-caller-identity failed", exc)

    evidence = {
        "metadata": {
            "profile": profile,
            "region": region,
            "datetime": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "account_id": account_id,
            "arn": arn,
        },
    }

    try:
        evidence["results"] = collector.collect()
    except Exception as exc:
        report_failure(f"Collection failed: {describe(exc)}", "internal_error")
        return 1

    output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")

    if collector.failures:
        labels = [label for label, _ in collector.failures]
        errors = [error for _, error in collector.failures if error]
        reasons = "; ".join(labels[:3]) + (
            f" (+{len(labels) - 3} more)" if len(labels) > 3 else ""
        )
        detail = f" -- {' | '.join(errors[:3])}" if errors else ""
        report_failure(
            f"{len(labels)} AWS API failure(s); first: {reasons}{detail}",
            classify(errors),
        )
        return 1

    logging.info("Evidence saved to %s", output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
