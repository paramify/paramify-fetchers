"""Trivy Operator's reports and the containers they belong to, LISTed through the Kubernetes API."""

from __future__ import annotations

import math
import os
import re
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

GROUP, VERSION = "aquasecurity.github.io", "v1alpha1"
DEFAULT_EXCLUDED = "kube-system,kube-public,kube-node-lease"
CLOCK_SKEW = 300  # seconds the cluster may be ahead of this computer
TIMEOUT = (10, 60)  # seconds to connect and to read; the client has no default
POD_PAGE, REPORT_PAGE = 500, 50  # one vulnerability report can hold a megabyte
SEVERITIES = ("critical", "high", "medium", "low", "unknown")
CODES = {401: "auth_failed", 403: "not_authorized", 404: "bad_config", 429: "rate_limited"}
# Trivy Operator hangs a pod's reports on its controller when it is one of these, else on the pod itself.
BUILT_IN = {"ReplicaSet", "ReplicationController", "StatefulSet", "DaemonSet", "Job"}
CONTAINER_KINDS = (("initContainers", "initContainerStatuses", "init"), ("containers", "containerStatuses", "app"),
                   ("ephemeralContainers", "ephemeralContainerStatuses", "ephemeral"))
REPO_DIGEST = re.compile(r"@(sha256:[a-f0-9]{64})")


# --- settings ---

def excluded_namespaces() -> Set[str]:
    raw = os.environ.get("TRIVY_EXCLUDED_NAMESPACES")
    return {n.strip() for n in (DEFAULT_EXCLUDED if raw is None else raw).split(",") if n.strip()}


def max_age_hours(reader: ClusterReader) -> Optional[int]:
    """The age limit, or None when unset; a value that is not a limit is recorded as a failure."""
    raw = os.environ.get("TRIVY_MAX_REPORT_AGE_HOURS", "").strip()
    if raw and not (raw.isdigit() and int(raw) > 0):
        reader.record("read settings", ValueError(f"max_report_age_hours {raw!r} is not a whole number above 0"))
        return None
    return int(raw) if raw else None


# --- reading the cluster ---

class ClusterReader:
    """LIST calls, every page; a failure is recorded and leaves its read None."""

    def __init__(self, core: Any, batch: Any, custom: Any):
        self.core, self.batch, self.custom = core, batch, custom
        self.api_failures: List[Dict[str, str]] = []
        self.codes: List[str] = []

    def record(self, operation: str, exc: Exception, needs: str = "") -> None:
        status = getattr(exc, "status", None)
        message = {403: f"needs: list {needs}", 410: "the page token expired before the last page; run again",
                   404: f"{needs} not found: is Trivy Operator installed in this cluster?"}.get(status or 0)
        self.api_failures.append({"operation": operation, "type": f"HTTP {status}" if status else type(exc).__name__,
                                  "message": message or str(getattr(exc, "reason", None) or exc)[:300]})
        if status:
            self.codes.append(CODES.get(int(status), "partial_failure"))
        else:
            self.codes.append("bad_config" if operation in ("kubernetes config", "read settings") else "target_unreachable")

    def _pages(self, operation: str, needs: str, limit: int, call: Callable[..., Any]) -> Optional[List[Dict[str, Any]]]:
        items: List[Dict[str, Any]] = []
        token = None
        while True:
            try:
                page = self.core.api_client.sanitize_for_serialization(
                    call(limit=limit, _continue=token, _request_timeout=TIMEOUT))
            except Exception as exc:  # noqa: BLE001 - boundary: record, don't crash the run
                self.record(operation, exc, needs)
                return None
            items.extend(page.get("items") or [])
            token = (page.get("metadata") or {}).get("continue")
            if not token:
                return items

    def pods(self) -> Optional[List[Dict[str, Any]]]:
        return self._pages("list pods", "pods", POD_PAGE, self.core.list_pod_for_all_namespaces)

    def jobs(self) -> Optional[List[Dict[str, Any]]]:
        return self._pages("list jobs", "jobs.batch", POD_PAGE, self.batch.list_job_for_all_namespaces)

    def cronjobs(self) -> Optional[List[Dict[str, Any]]]:
        return self._pages("list cronjobs", "cronjobs.batch", POD_PAGE, self.batch.list_cron_job_for_all_namespaces)

    def reports(self, plural: str) -> Optional[List[Dict[str, Any]]]:
        return self._pages(f"list {plural}", f"{plural}.{GROUP}", REPORT_PAGE,
                           lambda **kw: self.custom.list_cluster_custom_object(GROUP, VERSION, plural, **kw))

    def failure(self) -> Dict[str, Any]:
        """The status, message and error_code that run_fetcher turns into the exit code and status file."""
        if not self.api_failures:
            return {"status": "success"}
        first = self.api_failures[0]
        return {"status": "error", "error_code": self.codes[0],
                "message": f"{first['operation']} failed: {first['type']}: {first['message']}"}


def connect() -> ClusterReader:
    """A reader from the kubeconfig (KUBECONFIG, or ~/.kube/config) or the in-cluster service account. A config that
    does not load is recorded on the reader, whose clients are then None."""
    reader = ClusterReader(None, None, None)
    try:
        from kubernetes import (  # lazy: keeps tests and discovery free of cluster access
            client,
            config,
        )
        from kubernetes.client import rest

        context = os.environ.get("TRIVY_KUBE_CONTEXT") or None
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
        reader.core, reader.batch, reader.custom = client.CoreV1Api(api), client.BatchV1Api(api), client.CustomObjectsApi(api)
    except Exception as exc:  # noqa: BLE001 - no kubeconfig, a missing context, or not in a cluster
        reader.record("kubernetes config", exc)
    return reader


# --- containers in scope ---

def parse_image(ref: str) -> Tuple[str, Optional[str], Optional[str]]:
    """(registry/repository, tag, digest) of an image reference, with Docker's defaults filled in."""
    name, _, digest = ref.strip().partition("@")
    first, slash, rest = name.partition("/")
    registry, path = (first.lower(), rest) if slash and ("." in first or ":" in first or first == "localhost") \
        else ("docker.io", name)
    path, colon, tag = path.rpartition(":") if ":" in path.rpartition("/")[2] else (path, "", "")
    if registry in ("docker.io", "index.docker.io"):
        registry, path = "docker.io", path if "/" in path else f"library/{path}"
    return f"{registry}/{path}", (tag if colon else None if digest else "latest"), digest or None


def _controller(obj: Dict[str, Any]) -> Dict[str, Any]:
    owners = (obj.get("metadata") or {}).get("ownerReferences") or []
    return next((o for o in owners if o.get("controller")), {})


def is_trivy_scan(pod: Dict[str, Any]) -> bool:
    """A pod of the operator's own short-lived jobs: an image scan, or the node collector."""
    labels = (pod.get("metadata") or {}).get("labels") or {}
    ours = labels.get("app.kubernetes.io/managed-by") == "trivy-operator" or labels.get("app") == "node-collector"
    return _controller(pod).get("kind") == "Job" and ours


def in_scope(pods: List[Dict[str, Any]], excluded: Set[str]) -> List[Dict[str, Any]]:
    """Pods that have not finished, outside the excluded namespaces."""
    return [p for p in pods if (p.get("metadata") or {}).get("namespace") not in excluded
            and (p.get("status") or {}).get("phase") not in ("Succeeded", "Failed")]


def needs_jobs(pods: List[Dict[str, Any]]) -> bool:
    return any(_controller(p).get("kind") == "Job" for p in pods)


def _owner(pod: Dict[str, Any], cronjobs: Dict[Any, Dict[str, Any]]) -> Tuple[str, str, Optional[str]]:
    """(kind, name, uid) of the workload: the name a person knows it by, and the uid its reports hang on."""
    meta, ref = pod.get("metadata") or {}, _controller(pod)
    kind, name, uid = ref.get("kind"), str(ref.get("name")), ref.get("uid")
    if kind not in BUILT_IN:
        return "Pod", str(meta.get("name")), meta.get("uid")
    if uid in cronjobs:
        return "CronJob", str(cronjobs[uid].get("name")), cronjobs[uid].get("uid")
    for label, parent in (("pod-template-hash", "Deployment"), ("rollouts-pod-template-hash", "Rollout")):
        suffix = f"-{(meta.get('labels') or {}).get(label)}"
        if kind == "ReplicaSet" and name.endswith(suffix):
            return parent, name[:-len(suffix)], uid
    return str(kind), name, uid


def containers_in_scope(pods: List[Dict[str, Any]], jobs: List[Dict[str, Any]],
                        cronjobs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One record per container of a workload and image it runs; a workload's identical pods are one record. A CronJob
    counts between its runs too, from its template: `pods` is then 0, and only a pinned image has a digest."""
    parents = {(j.get("metadata") or {}).get("uid"): _controller(j) for j in jobs
                if _controller(j).get("kind") == "CronJob"}
    found: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
    for pod in pods:
        spec, status = pod.get("spec") or {}, pod.get("status") or {}
        kind, name, uid = _owner(pod, parents)
        for spec_key, status_key, role in CONTAINER_KINDS:
            statuses = {s.get("name"): s for s in status.get(status_key) or []}
            for c in spec.get(spec_key) or []:
                state = statuses.get(c.get("name")) or {}
                if role == "ephemeral" and (state.get("state") or {}).get("running") is None:
                    continue
                image, tag, pinned = parse_image(c.get("image") or "")
                # An image ID without a repository is a local config hash, not a registry digest.
                pulled = REPO_DIGEST.search(state.get("imageID") or "")
                digest = pulled.group(1) if pulled else pinned
                record = found.setdefault((uid, role, c.get("name"), image, tag, digest), {
                    "namespace": (pod.get("metadata") or {}).get("namespace"), "workload": f"{kind}/{name}",
                    "owner_uid": uid, "container": c.get("name"), "container_kind": role, "image": image, "tag": tag,
                    "digest": digest, "pods": 0})
                record["pods"] += 1
    seen = {(uid, role, name, image, tag) for uid, role, name, image, tag, _ in found}
    for cronjob in cronjobs:
        meta = cronjob.get("metadata") or {}
        spec = cronjob["spec"]["jobTemplate"]["spec"]["template"]["spec"]
        for spec_key, _, role in CONTAINER_KINDS:
            for c in spec.get(spec_key) or []:
                image, tag, digest = parse_image(c.get("image") or "")
                key = (meta.get("uid"), role, c.get("name"), image, tag)
                if key not in seen:
                    found[(*key, digest)] = {
                        "namespace": meta.get("namespace"), "workload": f"CronJob/{meta.get('name')}",
                        "owner_uid": meta.get("uid"), "container": c.get("name"), "container_kind": role, "image": image,
                        "tag": tag, "digest": digest, "pods": 0}
    return sorted(found.values(), key=lambda r: tuple(str(r[k]) for k in ("namespace", "workload", "container", "tag",
                                                                         "digest")))


# --- matching reports to what runs ---

def owner_uid(report: Dict[str, Any]) -> Optional[str]:
    return _controller(report).get("uid")


def matched_by(container: Dict[str, Any], report: Dict[str, Any]) -> Optional[str]:
    """How the report's image is the running one: "digest", "tag" when either side has no digest, or None."""
    body = report.get("report") or {}
    artifact, server = body.get("artifact") or {}, (body.get("registry") or {}).get("server") or "docker.io"
    digest = artifact.get("digest")
    if container["digest"] and digest:
        return "digest" if container["digest"] == digest else None
    same = parse_image(f"{server}/{artifact.get('repository')}:{artifact.get('tag')}")[:2]
    return "tag" if artifact.get("tag") and same == (container["image"], container["tag"]) else None


def attach(containers: List[Dict[str, Any]], reports: List[Dict[str, Any]]) -> List[Tuple[Dict[str, Any],
                                                                                          Optional[Dict[str, Any]], str]]:
    """(container, its report, status) for each container: `scanned`, `other_image` (its only report is for an image
    it no longer runs) or `no_report`."""
    by_container: Dict[Tuple[Any, Any], List[Dict[str, Any]]] = {}
    for r in sorted(reports, key=lambda r: str((r.get("report") or {}).get("updateTimestamp")), reverse=True):
        labels = (r.get("metadata") or {}).get("labels") or {}
        by_container.setdefault((owner_uid(r), labels.get("trivy-operator.container.name")), []).append(r)
    out = []
    for c in containers:
        candidates = by_container.get((c["owner_uid"], c["container"])) or [] if c["owner_uid"] else []
        match = next((r for r in candidates if matched_by(c, r)), None)
        out.append((c, match or (candidates[0] if candidates else None),
                    "scanned" if match else "other_image" if candidates else "no_report"))
    return out


# --- values ---

def parse_time(timestamp: Any) -> Optional[datetime]:
    try:
        then = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
    except ValueError:
        return None
    return None if then.tzinfo is None or then.year < 2000 else then  # Go writes an unset time as year 1


def hours_since(timestamp: Any, now: datetime) -> Optional[float]:
    """Rounded up, so an age just over a limit stays over it; None for a time in the future, past a small clock skew."""
    then = parse_time(timestamp)
    if then is None or (then - now).total_seconds() > CLOCK_SKEW:
        return None
    return math.ceil(max(0.0, (now - then).total_seconds()) / 360) / 10


def oldest(ages: List[Optional[float]]) -> Optional[float]:
    """The largest age, or None when there is none or one could not be read."""
    known = [a for a in ages if a is not None]
    return max(known) if known and len(known) == len(ages) else None


def older_than(ages: List[Optional[float]], limit: Optional[int]) -> Optional[int]:
    """How many ages are over the limit; None with no limit, no ages, or an unknown age."""
    if limit is None or not ages or None in ages:
        return None
    return sum(1 for a in ages if a is not None and a > limit)


def severity_counts(summary: Optional[Dict[str, Any]]) -> Dict[str, Optional[int]]:
    return {s: (summary or {}).get(f"{s}Count") for s in SEVERITIES}


def add_counts(counts: List[Dict[str, Optional[int]]], keys: Tuple[str, ...] = SEVERITIES) -> Dict[str, Optional[int]]:
    """Totals per severity; None with no reports, or when one does not give that severity."""
    out: Dict[str, Optional[int]] = {}
    for key in keys:
        values = [c[key] for c in counts]
        out[key] = None if not values or None in values else sum(v for v in values if v is not None)
    return out


def percentage(part: int, whole: int) -> Optional[float]:
    """Rounded down, so 100 means all."""
    return math.floor(part * 10000 / whole) / 100 if whole else None


def utc_now() -> datetime:
    return datetime.now(timezone.utc)
