"""Shared helpers for the Python AWS fetchers (boto3): the Python twin of aws.sh.

    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
    import aws_common as aws  # noqa: E402

    def collect(run: aws.Run) -> None:
        page = run.call("efs", "describe_file_systems", label="aws efs describe-file-systems (list) failed")
        run.results["file_systems"] = [... for fs in (page or {}).get("FileSystems") or []]

    if __name__ == "__main__":
        sys.exit(aws.run_fetcher("aws_efs_encryption_status", collect, results={"file_systems": [], "summary": {}}))

The evidence is `{"metadata": {profile, region, datetime, account_id, arn}, "results": ...}`.
`Run.call` answers what `aws <service> <operation> --output json` prints: every page
merged, timestamps as ISO 8601 text. A failed call is recorded, returns None and
fails the run at the end, after the evidence is written.

Credentials and region come from boto3's own provider chain. The runner sets
AWS_PROFILE / AWS_DEFAULT_REGION from a manifest target; when a target omits them
the ambient identity and region are used ("collect where deployed").
"""

from __future__ import annotations

import importlib.util
import json
import logging
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Literal, Optional, Union

from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from aws_json import plain  # noqa: E402
from fetcher_run import dotenv_path, log_level  # noqa: E402
from fetcher_status import report_failure  # noqa: E402

#: The first try plus four retries, for throttling and transient 5xx answers.
RETRIES = {"mode": "standard", "total_max_attempts": 5}

# Most specific first, over the text of every failed call: an expired credential
# is not reported as a partial failure because a later call was also denied.
# Kept equal to aws_classify_code in aws.sh while both exist.
_CODES = (
    ("auth_failed", r"ExpiredToken|InvalidClientTokenId|UnrecognizedClientException|SignatureDoesNotMatch|"
                    r"Unable to locate credentials|The security token included in the request is (expired|invalid)|"
                    r"NoCredentialProviders|sso session .* is expired|Your session has expired|"
                    r"Token has expired and refresh failed|Error when retrieving token from sso"),
    ("not_authorized", r"AccessDenied|UnauthorizedOperation|not authorized to perform|AuthorizationError|"
                       r"explicit deny|\(403\)"),
    ("rate_limited", r"Throttling|ThrottlingException|TooManyRequests|RequestLimitExceeded|SlowDown|"
                     r"Rate exceeded|\(429\)"),
    ("target_unreachable", r"Could not connect to the endpoint URL|EndpointConnectionError|ConnectTimeoutError|"
                           r"ReadTimeoutError|Connect timeout on endpoint URL|Read timeout on endpoint URL|"
                           r"Connection was closed|Name or service not known|"
                           r"temporary failure in name resolution|\(50[34]\)"),
    ("bad_config", r"InvalidParameterValue|ValidationError|ValidationException|MalformedPolicyDocument|"
                   r"Invalid region|Invalid( |-)?ARN|InvalidInput"),
)

# The service is not in use for this account: evidence, not a collection failure.
_SERVICE_UNAVAILABLE = re.compile(
    r"SubscriptionRequiredException|OptInRequired|needs a subscription for the service|InvalidAccessException|"
    r"AWSOrganizationsNotInUseException|not a member of an organization|is not enabled|ResourceNotFoundException",
    re.IGNORECASE)


def utc_now() -> datetime:
    """The collection clock. Fetchers read the time here only, so a test can fix it."""
    return datetime.now(timezone.utc)


def classify(errors: List[str]) -> str:
    """The contract `code` for the text of a run's failed calls."""
    text = "\n".join(errors)
    for code, pattern in _CODES:
        if re.search(pattern, text, re.IGNORECASE):
            return code
    return "partial_failure"


class Run:
    """One fetcher run: its clients, its results and every call that failed."""

    def __init__(self, name: str, results: Any, regional: bool, default_region: str) -> None:
        self.logger = logging.getLogger(name)
        self.results = results
        self.profile = os.environ.get("AWS_PROFILE", "")
        #: Recorded in the metadata and the file name. "" is valid: the ambient region.
        self.region = os.environ.get("AWS_DEFAULT_REGION", "") or default_region
        ident = self.profile or "ambient"
        if regional and self.region:
            ident = f"{ident}_{self.region}"
        self.target_id = re.sub(r"[^A-Za-z0-9._-]", "_", ident)
        self.now = utc_now()
        self.account_id = self.arn = "unknown"
        #: What failed, in the fetcher's words. Any entry fails the run.
        self.failures: List[str] = []
        #: The AWS text of every failed call, also those the fetcher took as an answer.
        self.errors: List[str] = []
        #: The AWS text of the latest call, "" when it succeeded.
        self.error = ""
        self._session: Any = None
        self._clients: Dict[Any, Any] = {}

    @property
    def datetime(self) -> str:
        return self.now.strftime("%Y-%m-%dT%H:%M:%SZ")

    def client(self, service: str, region: Optional[str] = None) -> Any:
        """The run's client for `service`, one per region."""
        if (service, region) not in self._clients:
            import boto3
            from botocore.config import Config

            if self._session is None:
                # The target's region arrives as AWS_DEFAULT_REGION: an ambient
                # AWS_REGION must not override it.
                self._session = boto3.Session(
                    profile_name=self.profile or None,
                    region_name=self.region or os.environ.get("AWS_REGION") or None)
            self._clients[service, region] = self._session.client(
                service, region_name=region, config=Config(retries=dict(RETRIES)))
        return self._clients[service, region]

    def fail(self, label: str) -> None:
        """Record a failure: the run still writes its evidence, then exits 1."""
        self.failures.append(label)

    def call(self, service: str, operation: str, *, label: Union[str, None, Literal[False]] = None,
             region: Optional[str] = None, paginate: bool = True, **params: Any) -> Optional[Dict[str, Any]]:
        """The whole answer to one read, every page merged, or None when it failed.

        A failure on any page fails the call: part of a list is not the list. It is
        recorded as `label`, by default "aws <service> <operation> failed". Pass
        label=False when the caller decides whether the error is a failure (see
        `service_unavailable` and `error`). Pass paginate=False for a call that
        wants the first page only.
        """
        self.error = ""
        try:
            client = self.client(service, region)
            if paginate and client.can_paginate(operation):
                response = client.get_paginator(operation).paginate(**params).build_full_result()
            else:
                response = dict(getattr(client, operation)(**params))
        except Exception as exc:  # noqa: BLE001 -- recorded: one failed call never loses the rest
            self.error = " ".join(str(exc).split())[:500] or type(exc).__name__
            self.errors.append(self.error)
            if label is not False:
                self.fail(label or f"aws {service} {operation.replace('_', '-')} failed")
            return None
        response.pop("ResponseMetadata", None)
        return plain(response)

    @property
    def service_unavailable(self) -> bool:
        """The latest call failed because the service is not in use in this account (not
        subscribed, not enabled, no organization). Ask it only at a fetcher's first or
        enablement call, and record a not-enabled result instead of a failure."""
        return bool(_SERVICE_UNAVAILABLE.search(self.error))

    def failure_reason(self) -> str:
        more = f"(+{len(self.failures) - 3} more)" if len(self.failures) > 3 else ""
        detail = " -- " + " | ".join(self.errors[:3]) if self.errors else ""
        return f"{len(self.failures)} AWS API failure(s); first: {'; '.join(self.failures[:3])}{more}{detail}"


def write_json(path: Path, payload: Any) -> None:
    """Write whole or not at all: a reader never sees half a file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def run_fetcher(name: str, collect: Callable[[Run], None], *, results: Any,
                regional: bool = True, default_region: str = "") -> int:
    """Everything an AWS fetcher does around `collect`; returns the exit code.

    `results` is the evidence body before anything is read; `collect` fills or
    replaces `run.results`. A global service passes regional=False, which keeps
    the region out of the file name.
    """
    env_file = dotenv_path()
    if env_file:
        load_dotenv(env_file)
    logging.basicConfig(level=log_level(), format="%(asctime)s %(levelname)s %(name)s %(message)s")
    for noisy in ("boto3", "botocore", "urllib3"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    if importlib.util.find_spec("boto3") is None:
        report_failure("boto3 is not installed: run pip install -e '.[aws]' in the clone", "bad_config")
        return 1

    run = Run(name, results, regional, default_region)
    crashed = ""
    identity = run.call("sts", "get_caller_identity")
    if identity:
        run.account_id, run.arn = identity.get("Account") or "unknown", identity.get("Arn") or "unknown"
    try:
        collect(run)
    except Exception as exc:  # noqa: BLE001 -- a fault in the fetcher still leaves evidence and a reason
        run.logger.exception("the evidence could not be built")
        crashed = f"the evidence could not be built from the AWS responses: {type(exc).__name__}"

    path = Path(os.environ.get("EVIDENCE_DIR", "./evidence")) / f"{name}_{run.target_id}.json"
    try:
        write_json(path, {
            "metadata": {"profile": run.profile, "region": run.region, "datetime": run.datetime,
                         "account_id": run.account_id, "arn": run.arn},
            "results": run.results,
        })
    except OSError as exc:
        report_failure(f"could not write the evidence file: {type(exc).__name__}: {exc}", "internal_error")
        return 1
    if crashed:
        report_failure(crashed, "internal_error")
        return 1
    if run.failures:
        report_failure(run.failure_reason(), classify(run.errors))
        return 1
    run.logger.info("Evidence saved to %s", path)
    return 0
