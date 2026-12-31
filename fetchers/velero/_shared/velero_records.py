"""Velero's own records in a Kubernetes cluster, LISTed page by page, and the values read from them."""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from typing import Any, Callable, Dict, Iterable, List, Optional

GROUP = "velero.io"
TIMEOUT = (10, 60)  # seconds to connect and to read; the client has no default
PAGE = 500
CODES = {401: "auth_failed", 403: "not_authorized", 404: "bad_config", 429: "rate_limited"}
SCHEDULE_LABEL = f"{GROUP}/schedule-name"
# Velero cuts a name label at 63 characters, so a copy of volume data is matched by the uid of its backup or restore.
BACKUP_LABEL, RESTORE_LABEL = f"{GROUP}/backup-uid", f"{GROUP}/restore-uid"
# Both are still running, but an error is already on record and they can only end as PartiallyFailed.
RUNNING_WITH_ERRORS = ("WaitingForPluginOperationsPartiallyFailed", "FinalizingPartiallyFailed")
FAILURES = {"PartiallyFailed": "partially_failed", **dict.fromkeys(RUNNING_WITH_ERRORS, "partially_failed"),
            "Failed": "failed", "FailedValidation": "refused"}
# Velero adds these exclusions itself: snapshot objects to every backup, and the rest to every restore.
SNAPSHOT_KINDS = {"volumesnapshots.snapshot.storage.k8s.io", "volumesnapshotcontents.snapshot.storage.k8s.io"}
NEVER_RESTORED = {"nodes", "events", "events.events.k8s.io", "backups.velero.io", "restores.velero.io",
                  "resticrepositories.velero.io", "csinodes.storage.k8s.io", "volumeattachments.storage.k8s.io",
                  "backuprepositories.velero.io"}
CLOCK_SKEW_HOURS = 5 / 60  # the cluster's clock may run this far ahead of ours
URL_LOGIN = re.compile(r"(\w+://)[^\s\"']*@")  # to the last @: a password can hold a slash or a ?
URL_QUERY = re.compile(r"(\w+://[^\s\"'?]*)\?[^\s\"']*")  # a signed URL holds its key here
Records = Optional[List[Dict[str, Any]]]


# --- settings ---

def velero_namespace() -> str:
    return os.environ.get("VELERO_NAMESPACE", "").strip() or "velero"


def limit_setting(reader: ClusterReader, env: str, field: str) -> Optional[int]:
    """A whole number above 0, or None when unset; anything else is recorded as a failure."""
    raw = os.environ.get(env, "").strip()
    if raw and not (raw.isdigit() and int(raw) > 0):
        reader.record("read settings", ValueError(f"{field} {raw!r} is not a whole number above 0"))
        return None
    return int(raw) if raw else None


# --- reading the cluster ---

class ClusterReader:
    """LIST calls, every page; a failure is recorded and leaves its read None."""

    def __init__(self, core: Any, custom: Any, namespace: str = "velero"):
        self.core, self.custom, self.namespace = core, custom, namespace
        self.api_failures: List[Dict[str, str]] = []
        self.codes: List[str] = []

    def record(self, operation: str, exc: Exception, needs: str = "") -> None:
        status = getattr(exc, "status", None)
        message = {403: f"needs: list {needs}", 404: f"{needs} not found: is Velero installed in this cluster?",
                   410: "the page token expired before the last page; run again"}.get(status or 0)
        self.api_failures.append({"operation": operation, "type": f"HTTP {status}" if status else type(exc).__name__,
                                  "message": message or str(getattr(exc, "reason", None) or exc)[:300]})
        if status:
            self.codes.append(CODES.get(int(status), "partial_failure"))
        else:
            settings = ("kubernetes config", "read settings", "find Velero")
            self.codes.append("bad_config" if operation in settings else "target_unreachable")

    def _pages(self, operation: str, needs: str, call: Callable[..., Any], missing_is_empty: bool = False) -> Records:
        items: List[Dict[str, Any]] = []
        token = None
        while True:
            try:
                page = self.core.api_client.sanitize_for_serialization(
                    call(limit=PAGE, _continue=token, _request_timeout=TIMEOUT))
            except Exception as exc:  # noqa: BLE001 - boundary: record, don't crash the run
                if missing_is_empty and getattr(exc, "status", None) == 404:
                    return []
                self.record(operation, exc, needs)
                return None
            items.extend(page.get("items") or [])
            token = (page.get("metadata") or {}).get("continue")
            if not token:
                return items

    def namespaces(self) -> Records:
        return self._pages("list namespaces", "namespaces", self.core.list_namespace)

    def claims(self) -> Records:
        return self._pages("list persistentvolumeclaims", "persistentvolumeclaims",
                           self.core.list_persistent_volume_claim_for_all_namespaces)

    def velero(self, plural: str) -> Records:
        """Velero's records of one kind. The data mover's kinds do not exist before Velero 1.12: none on record."""
        mover = plural in ("datauploads", "datadownloads")
        return self._pages(f"list {plural}", f"{plural}.{GROUP} in namespace {self.namespace}",
                           lambda **kw: self.custom.list_namespaced_custom_object(
                               GROUP, "v2alpha1" if mover else "v1", self.namespace, plural, **kw), mover)

    def locations(self) -> Records:
        """The backup storage locations. None at all means this is not Velero's namespace, so no zero can be trusted."""
        found = self.velero("backupstoragelocations") if self.core else None
        if found == []:
            self.record("find Velero", ValueError(f"namespace {self.namespace!r} has no backup storage location: "
                                                  "is it the namespace that Velero runs in?"))
            return None
        return found

    def evidence(self, now: datetime, summary: Dict[str, Any], results: Dict[str, Any], **metadata: Any) -> Dict[str, Any]:
        """The payload, with the status, message and error_code that run_fetcher turns into the exit code."""
        outcome: Dict[str, Any] = {"status": "success"}
        if self.api_failures:
            first = self.api_failures[0]
            outcome = {"status": "error", "error_code": self.codes[0],
                       "message": f"{first['operation']} failed: {first['type']}: {first['message']}"}
        return {**outcome,
                "metadata": {"datetime": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "velero_namespace": self.namespace, **metadata,
                             "partial_failure": bool(self.api_failures), "api_failures": self.api_failures},
                "summary": summary, "results": results}


def connect() -> ClusterReader:
    """A reader from the kubeconfig (KUBECONFIG, or ~/.kube/config) or the in-cluster service account. A config that
    does not load is recorded on the reader, whose clients are then None."""
    reader = ClusterReader(None, None, velero_namespace())
    try:
        from kubernetes import (  # lazy: keeps tests and discovery free of cluster access
            client,
            config,
        )
        from kubernetes.client import rest

        context = os.environ.get("VELERO_KUBE_CONTEXT") or None
        try:
            config.load_kube_config(context=context)
        except config.ConfigException:
            if context:
                raise
            config.load_incluster_config()
        settings = client.Configuration.get_default_copy()
        # redirect=0: the token never follows a redirect to another host.
        settings.retries = rest.urllib3.Retry(total=3, redirect=0, backoff_factor=1, raise_on_status=False,
                                         raise_on_redirect=False, status_forcelist=[429, 500, 502, 503, 504])
        api = client.ApiClient(settings)
        reader.core, reader.custom = client.CoreV1Api(api), client.CustomObjectsApi(api)
    except Exception as exc:  # noqa: BLE001 - no kubeconfig, a missing context, or not in a cluster
        reader.record("kubernetes config", exc)
    return reader


# --- values ---

def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def meta(item: Dict[str, Any], field: str) -> Any:
    return (item.get("metadata") or {}).get(field)


def spec(item: Dict[str, Any], field: str) -> Any:
    return (item.get("spec") or {}).get(field)


def status(item: Dict[str, Any], field: str) -> Any:
    return (item.get("status") or {}).get(field)


def count(item: Dict[str, Any], field: str) -> int:
    """A counter in the status; Velero leaves out a zero."""
    return int(status(item, field) or 0)


def label(item: Dict[str, Any], name: str) -> Optional[str]:
    return (meta(item, "labels") or {}).get(name)


def when(value: Any) -> Optional[datetime]:
    try:
        then = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return then if then.tzinfo else None


def hours_between(start: Any, end: Any) -> Optional[float]:
    first, last = when(start), when(end)
    return round((last - first).total_seconds() / 3600, 2) if first and last else None


def exact_hours_since(value: Any, now: datetime) -> Optional[float]:
    """None for a time in the future: a wrong clock says nothing about age."""
    then = when(value)
    hours = (now - then).total_seconds() / 3600 if then else None
    return None if hours is None or hours < -CLOCK_SKEW_HOURS else max(0.0, hours)


def hours_since(value: Any, now: datetime) -> Optional[float]:
    """For display. Compare exact_hours_since with a limit, so that rounding never moves an age inside it."""
    hours = exact_hours_since(value, now)
    return None if hours is None else round(hours, 1)


def within(value: Any, limit_hours: float, now: datetime) -> bool:
    hours = exact_hours_since(value, now)
    return hours is not None and hours <= limit_hours


def minutes_taken(item: Dict[str, Any]) -> Optional[float]:
    start, end = when(status(item, "startTimestamp")), when(status(item, "completionTimestamp"))
    return round((end - start).total_seconds() / 60, 1) if start and end else None


def duration_hours(value: Any) -> Optional[float]:
    """A Go duration such as 720h0m0s, in hours; None when it is unset or 0, which is Velero's default."""
    parts = re.findall(r"([\d.]+)(h|m|s)(?![a-z])", str(value or ""))
    return round(sum(float(n) * {"h": 1, "m": 1 / 60, "s": 1 / 3600}[u] for n, u in parts), 2) or None


def largest(values: List[Optional[float]]) -> Optional[float]:
    """None when there are none, or when one is unknown."""
    known = [v for v in values if v is not None]
    return max(known) if known and len(known) == len(values) else None


def messages(item: Dict[str, Any]) -> List[str]:
    """Why Velero refused or failed the record, without a login or signature that a URL may hold."""
    found = [*(status(item, "validationErrors") or []), status(item, "failureReason"), status(item, "message")]
    return [URL_QUERY.sub(r"\1", URL_LOGIN.sub(r"\1", str(m)))[:300] for m in found if m]


# --- what a backup holds ---

def synced(backup: Dict[str, Any]) -> bool:
    """The record was made after the backup ended: Velero copied it from storage, where another cluster may have
    written it. A backup that this cluster took has its record first."""
    created, ended = when(meta(backup, "creationTimestamp")), when(status(backup, "completionTimestamp"))
    return bool(created and ended and created > ended)


def usable(backup: Dict[str, Any], now: datetime) -> bool:
    """Completed, taken by this cluster, and not past its expiration."""
    expires = when(status(backup, "expiration"))
    return status(backup, "phase") == "Completed" and not synced(backup) and not (expires and expires <= now)


def selects(backup_spec: Dict[str, Any], namespace: str) -> bool:
    """Velero's own rule: exclusions win, no inclusion list means every namespace, and names may be patterns."""
    def listed(field: str) -> bool:
        return any(fnmatchcase(namespace, pattern) for pattern in backup_spec.get(field) or [])
    return not listed("excludedNamespaces") and (not backup_spec.get("includedNamespaces") or listed("includedNamespaces"))


def filters(backup_spec: Dict[str, Any], always_out: Iterable[str] = ()) -> List[str]:
    """The settings of a backup or restore that can leave a selected namespace out, in part or whole. Two records with the
    same list have the same filters. `always_out` are the kinds that Velero excludes itself."""
    found = []
    selectors = [backup_spec.get("labelSelector"), *(backup_spec.get("orLabelSelectors") or [])]
    chosen = [s for s in selectors if s and (s.get("matchLabels") or s.get("matchExpressions"))]
    if chosen:
        found.append(f"label selector {json.dumps(chosen, sort_keys=True)}")
    for field in ("includedResources", "includedNamespaceScopedResources"):
        kinds = backup_spec.get(field) or []
        if kinds and "*" not in kinds:
            found.append(f"only {', '.join(kinds)}")
    for field in ("excludedResources", "excludedNamespaceScopedResources"):
        kinds = [k for k in backup_spec.get(field) or [] if k not in SNAPSHOT_KINDS.union(always_out)]
        if kinds:
            found.append(f"not {', '.join(kinds)}")
    if backup_spec.get("resourcePolicy"):
        found.append(f"resource policy {backup_spec['resourcePolicy'].get('name')}")
    if backup_spec.get("restorePVs") is False:
        found.append("no volumes from snapshots")
    return found


def newest(items: List[Dict[str, Any]], field: str = "startTimestamp") -> Optional[Dict[str, Any]]:
    dated = [i for i in items if when(status(i, field))]
    return max(dated, key=lambda i: when(status(i, field)), default=None)  # type: ignore[arg-type,return-value]
