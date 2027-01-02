"""Shared helpers for the Python AWS fetchers (boto3): the Python twin of aws.sh.

    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
    import aws_common as aws  # noqa: E402

    def collect(run: aws.Run) -> None:
        page = run.call("efs", "describe_file_systems", label="aws efs describe-file-systems (list) failed")
        run.results["file_systems"] = [... for fs in (page or {}).get("FileSystems") or []]

    if __name__ == "__main__":
        sys.exit(aws.run_fetcher("aws_efs_encryption_status", collect, results={"file_systems": [], "summary": {}}))

The evidence is `{"metadata": {profile, region, datetime, account_id, arn}, "results": ...}`;
a fetcher with another layout sets `run.evidence` to the whole document.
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

#: Kept equal to credential_env in fetchers/_categories/aws.yaml.
_STATIC_KEYS = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")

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
                           r"ReadTimeoutError|(Read|Connect) timeout on endpoint URL|Connection was closed|Name or service not known|"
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


def epoch(text: Any) -> Optional[int]:
    """The Unix time of an AWS timestamp, fractions dropped; None when it is not one."""
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?(Z|[+-]\d\d:?\d\d)?", str(text or ""))
    if match is None:
        return None
    try:
        return int(datetime.strptime(match[1] + (match[2] or "Z"), "%Y-%m-%dT%H:%M:%S%z").timestamp())
    except ValueError:
        return None


class Stop(Exception):
    """End the run now with this reason. By default no evidence is written and the
    reason is the operator's to fix (a setting, a target that does not exist).
    code="" classifies the failed calls; keep_evidence=True writes what there is."""

    def __init__(self, reason: str, code: str = "bad_config", keep_evidence: bool = False) -> None:
        super().__init__(reason)
        self.reason, self.code, self.keep_evidence = reason, code, keep_evidence


def classify(errors: List[str]) -> str:
    """The contract `code` for the text of a run's failed calls."""
    text = "\n".join(errors)
    for code, pattern in _CODES:
        if re.search(pattern, text, re.IGNORECASE):
            return code
    return "partial_failure"


def api_name(service: str, operation: str) -> str:
    """An operation as IAM names it, "kms:ListKeys" for kms list_keys, without a client."""
    import botocore.session
    from botocore import xform_name

    try:
        names = botocore.session.get_session().get_service_model(service).operation_names
    except Exception:  # noqa: BLE001 -- only a label: the call's own error is what gets reported
        names = []
    return f"{service}:{next((n for n in names if xform_name(n) == operation), operation)}"


def every_page(method: Callable[..., Dict[str, Any]], params: Dict[str, Any]) -> Dict[str, Any]:
    """The answer of a call that boto3 has no paginator for, with its lists whole."""
    whole = dict(method(**params))
    page, seen = whole, set()
    while key := next((k for k in ("NextToken", "nextToken", "NextMarker") if page.get(k)), None):
        token = page.pop(key)
        if token in seen:
            raise ValueError("the same page token came back twice")
        seen.add(token)
        page = dict(method(**params, **{key: token}))
        for name, rows in page.items():
            if isinstance(rows, list):
                whole[name] = [*(whole.get(name) or []), *rows]
    return whole


def listed(answer: Optional[Dict[str, Any]], key: str) -> Optional[List[Any]]:
    """The list in an answer of Run.call: [] when AWS has none, None when the call failed."""
    return None if answer is None else answer.get(key) or []


def joined(*lists: Optional[List[Any]]) -> Optional[List[Any]]:
    """One list from more than one read. What was read stays; None when that is nothing and a read failed."""
    rows = [row for part in lists for row in part or []]
    return None if not rows and any(part is None for part in lists) else rows


def mask_external_id(value: Any) -> Any:
    """An external ID with # for all but its last 4 characters, or for all of it when it
    is shorter than 16. A list has each of its values masked. An external ID cannot have
    a # in it. The wildcards * and ? stay: they say that more than one ID is accepted."""
    if isinstance(value, list):
        return [mask_external_id(item) for item in value]
    # IAM lets a policy write a number, such as an account ID, without quotation marks.
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return value
    text = str(value)
    hidden = len(text) - 4 if len(text) >= 16 else len(text)
    return re.sub(r"[^*?]", "#", text[:hidden]) + text[hidden:]


def mask_external_ids(node: Any) -> Any:
    """A copy of a policy, or of a record that holds policies, with the value of every
    sts:ExternalId condition masked. The condition itself stays in the evidence."""
    if isinstance(node, list):
        return [mask_external_ids(item) for item in node]
    if not isinstance(node, dict):
        return node
    return {key: _mask_condition(value) if key == "Condition" and isinstance(value, dict) else mask_external_ids(value)
            for key, value in node.items()}


def _mask_condition(condition: Dict[str, Any]) -> Dict[str, Any]:
    # IAM ignores the case of a condition key. The Null operator asks whether an
    # external ID was sent, so its value is true or false and not an ID.
    return {operator: tests if operator.lower() == "null" or not isinstance(tests, dict) else
            {key: mask_external_id(value) if key.lower() == "sts:externalid" else value for key, value in tests.items()}
            for operator, tests in condition.items()}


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
        #: The whole document, for a fetcher whose layout is not metadata + results.
        self.evidence: Optional[Dict[str, Any]] = None
        #: What failed, in the fetcher's words. Any entry fails the run.
        self.failures: List[str] = []
        #: The same failures as evidence: {operation, type, message}. See `failed_calls`.
        self.api_failures: List[Dict[str, str]] = []
        #: The AWS text of every failed call, also those the fetcher took as an answer.
        self.errors: List[str] = []
        #: The AWS text of the latest call, "" when it succeeded.
        self.error = ""
        #: The latest call as IAM names it, "rds:DescribeDBInstances".
        self.operation = ""
        self._session: Any = None
        self._clients: Dict[Any, Any] = {}

    @property
    def datetime(self) -> str:
        return self.now.strftime("%Y-%m-%dT%H:%M:%SZ")

    @property
    def metadata(self) -> Dict[str, Any]:
        """The metadata block. A new dict each time: add a fetcher's own keys to it."""
        return {"profile": self.profile, "region": self.region, "datetime": self.datetime,
                "account_id": self.account_id, "arn": self.arn}

    def failed_calls(self) -> Dict[str, Any]:
        """The failures so far, for fetchers that keep them in their metadata."""
        return {"partial_failure": bool(self.api_failures), "api_failures": list(self.api_failures)}

    def client(self, service: str, region: Optional[str] = None) -> Any:
        """The run's client for `service`, one per region."""
        if (service, region) not in self._clients:
            import boto3
            from botocore.config import Config

            if self._session is None:
                # The target's region arrives as AWS_DEFAULT_REGION: an ambient
                # AWS_REGION must not override it, but it does override the fetcher's default.
                # botocore reads AWS_PROFILE by itself. Passed as profile_name it would
                # also hide static keys, which the AWS CLI prefers to the variable.
                # But botocore reads AWS_DEFAULT_PROFILE first and the CLI reads it last:
                # left in place, it would collect from another account than the target's.
                if os.environ.get("AWS_PROFILE"):
                    os.environ.pop("AWS_DEFAULT_PROFILE", None)
                self._session = boto3.Session(
                    region_name=os.environ.get("AWS_DEFAULT_REGION") or os.environ.get("AWS_REGION")
                    or self.region or None)
            self._clients[service, region] = self._session.client(
                service, region_name=region, config=Config(retries=dict(RETRIES)))
        return self._clients[service, region]

    def fail(self, label: str, *, operation: str = "", kind: str = "", message: str = "") -> None:
        """Record a failure: the run still writes its evidence, then exits 1. What
        `api_failures` says of it comes from the latest call unless given here."""
        self.failures.append(label)
        self.api_failures.append({"operation": operation or self.operation,
                                  "type": kind or classify([self.error]),
                                  "message": message or self.error or label})

    def call(self, service: str, operation: str, *, label: Union[str, None, Literal[False]] = None,
             region: Optional[str] = None, paginate: bool = True, named: str = "", absent: str = "",
             **params: Any) -> Optional[Dict[str, Any]]:
        """The whole answer to one read, every page merged, or None when it failed.

        A failure on any page fails the call: part of a list is not the list. It is
        recorded as `label`, by default "aws <service> <operation> failed". Pass
        label=False when the caller decides whether the error is a failure (see
        `service_unavailable` and `error`). Pass paginate=False for a call that
        wants the first page only. `named` is the call's name in `api_failures`, when
        it is not "<service>:<Operation>". `absent` is the error code by which AWS says
        that the setting does not exist: that is an answer, {}, and not a failure.
        """
        self.error = ""
        self.operation = named
        try:
            client = self.client(service, region)
            self.operation = named or f"{service}:{client.meta.method_to_api_mapping[operation]}"
            if paginate and client.can_paginate(operation):
                response = client.get_paginator(operation).paginate(**params).build_full_result()
            elif paginate:
                response = every_page(getattr(client, operation), params)
            else:
                response = dict(getattr(client, operation)(**params))
        except Exception as exc:  # noqa: BLE001 -- recorded: one failed call never loses the rest
            if absent and (getattr(exc, "response", None) or {}).get("Error", {}).get("Code") == absent:
                return {}
            self.error = " ".join(str(exc).split())[:500] or type(exc).__name__
            self.errors.append(self.error)
            self.operation = self.operation or api_name(service, operation)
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


def load_env_file(path: Path) -> None:
    """Load .env. A profile set before it, as a target's is, keeps out the static keys the
    file has: they would sign in its place, and the runner removed them for that reason."""
    absent = [key for key in _STATIC_KEYS if key not in os.environ] if os.environ.get("AWS_PROFILE") else []
    load_dotenv(path)
    for key in absent:
        os.environ.pop(key, None)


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
                regional: bool = True, default_region: Union[str, Callable[[], str]] = "",
                check: Optional[Callable[[], Any]] = None) -> int:
    """Everything an AWS fetcher does around `collect`; returns the exit code.

    `results` is the evidence body before anything is read; `collect` fills or
    replaces `run.results`. A global service passes regional=False, which keeps
    the region out of the file name. `default_region` applies without AWS_DEFAULT_REGION;
    a function is called once .env is loaded. `check` runs before any AWS call and raises Stop
    when a setting the fetcher cannot run without is missing or wrong.
    """
    env_file = dotenv_path()
    if env_file:
        load_env_file(env_file)
    logging.basicConfig(level=log_level(), format="%(asctime)s %(levelname)s %(name)s %(message)s")
    for noisy in ("boto3", "botocore", "urllib3"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    if check:
        try:
            check()
        except Stop as stop:
            report_failure(stop.reason, stop.code)
            return 1
    if importlib.util.find_spec("boto3") is None:
        report_failure("boto3 is not installed: run pip install -e '.[aws]' in the clone", "bad_config")
        return 1

    run = Run(name, results, regional, default_region() if callable(default_region) else default_region)
    crashed = ""
    stopped: Optional[Stop] = None
    identity = run.call("sts", "get_caller_identity")
    if identity:
        run.account_id, run.arn = identity.get("Account") or "unknown", identity.get("Arn") or "unknown"
    try:
        collect(run)
    except Stop as stop:
        stopped = stop
        if not stop.keep_evidence:
            report_failure(stop.reason, stop.code or classify(run.errors))
            return 1
    except Exception as exc:  # noqa: BLE001 -- a fault in the fetcher still leaves evidence and a reason
        run.logger.exception("the evidence could not be built")
        crashed = f"the evidence could not be built from the AWS responses: {type(exc).__name__}"

    path = Path(os.environ.get("EVIDENCE_DIR", "./evidence")) / f"{name}_{run.target_id}.json"
    try:
        write_json(path, run.evidence if run.evidence is not None
                   else {"metadata": run.metadata, "results": run.results})
    except OSError as exc:
        report_failure(f"could not write the evidence file: {type(exc).__name__}: {exc}", "internal_error")
        return 1
    if crashed:
        report_failure(crashed, "internal_error")
        return 1
    if stopped:
        report_failure(stopped.reason, stopped.code or classify(run.errors))
        return 1
    if run.failures:
        report_failure(run.failure_reason(), classify(run.errors))
        return 1
    run.logger.info("Evidence saved to %s", path)
    return 0
