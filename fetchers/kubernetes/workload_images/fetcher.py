"""Kubernetes workload images: every container image running in the cluster's pods, where it comes from, the digest
the node actually pulled, and whether its source is on a configured approved list. LIST pods through the Kubernetes
API only.

An image's source is its registry and repository, with the tag and digest removed and Docker's defaults filled in
(`nginx` is `docker.io/library/nginx`). A registry mirror that rewrites image references usually keeps the original
path under the mirror's host, so approved sources are glob patterns over the whole source (`*/hardened.example/*`). With no approved sources configured, every approval field
is null: the evidence lists the images but makes no claim about them.

Collection-failure convention (docs/authoring_fetcher_guide.md, step 3): a refused or failed call is recorded in
`api_failures` and leaves the fields that depend on it null; the run exits non-zero when `api_failures` is non-empty.
"""

import json
import logging
import os
import re
import sys
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
from fetcher_status import report_failure  # noqa: E402

NAME = "kubernetes_workload_images"
OUTPUT = "kubernetes_workload_images.json"
PAGE = 500
TIMEOUT = (10, 60)  # seconds to connect and to read; the client has no default, so a silent API server would hang the run
DEFAULT_EXCLUDED = "kube-system,kube-public,kube-node-lease"
DOCKER_HUB = "docker.io"
CODES = {401: "auth_failed", 403: "not_authorized"}
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
CONTAINER_KINDS = (("initContainers", "initContainerStatuses", "init"), ("containers", "containerStatuses", "app"),
                   ("ephemeralContainers", "ephemeralContainerStatuses", "ephemeral"))

logger = logging.getLogger(NAME)


# --- pure transforms ---

def parse_image(ref: str) -> Dict[str, Optional[str]]:
    """An image reference as source (registry/repository), tag and digest, with Docker's defaults filled in."""
    name, _, digest = ref.strip().partition("@")
    first, slash, rest = name.partition("/")
    if slash and ("." in first or ":" in first or first == "localhost"):
        registry, path = first, rest
    else:
        registry, path = DOCKER_HUB, name
    if registry == DOCKER_HUB and "/" not in path:
        path = f"library/{path}"
    repository, colon, tag = path.rpartition(":") if ":" in path.rpartition("/")[2] else (path, "", "")
    return {"source": f"{registry.lower()}/{repository}", "registry": registry.lower(), "tag": tag if colon else None,
            "digest": digest or None}


def running_digest(image_id: Optional[str], spec_digest: Optional[str]) -> Optional[str]:
    """The digest the node pulled, from the container status's imageID; else the one pinned in the spec."""
    found = DIGEST.search(image_id or "")
    return found.group(0) if found else spec_digest


def approval(source: str, patterns: Optional[List[str]]) -> Optional[str]:
    """The first approved pattern the source matches, "" when none does, or None when no patterns are set."""
    if patterns is None:
        return None
    return next((p for p in patterns if fnmatchcase(source, p)), "")


def owner(pod: Dict[str, Any]) -> str:
    meta = pod.get("metadata") or {}
    controller = next((o for o in meta.get("ownerReferences") or [] if o.get("controller")), None)
    who = f"{controller.get('kind')}/{controller.get('name')}" if controller else f"Pod/{meta.get('name')}"
    return f"{meta.get('namespace')}/{who}"


def container_records(pods: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One record per container (init, app and ephemeral) in the given pods."""
    out = []
    for pod in pods:
        spec, status = pod.get("spec") or {}, pod.get("status") or {}
        for spec_key, status_key, kind in CONTAINER_KINDS:
            statuses = {s.get("name"): s for s in status.get(status_key) or []}
            for c in spec.get(spec_key) or []:
                ref = c.get("image") or ""
                parsed = parse_image(ref) if ref else {"source": None, "registry": None, "tag": None, "digest": None}
                out.append({"workload": owner(pod), "container": c.get("name"), "kind": kind, "image": ref or None,
                            **parsed,
                            "running_digest": running_digest((statuses.get(c.get("name")) or {}).get("imageID"),
                                                             parsed["digest"])})
    return out


def image_records(containers: List[Dict[str, Any]], patterns: Optional[List[str]]) -> List[Dict[str, Any]]:
    """One record per image source: the tags and digests seen, where it runs, and whether its source is approved."""
    by_source: Dict[str, Dict[str, Any]] = {}
    for c in containers:
        key = c["source"] or "(no image)"
        rec = by_source.setdefault(key, {"source": c["source"], "registry": c["registry"], "tags": set(),
                                         "digests": set(), "workloads": set(), "container_count": 0})
        rec["container_count"] += 1
        rec["workloads"].add(c["workload"])
        if c["tag"]:
            rec["tags"].add(c["tag"])
        if c["running_digest"]:
            rec["digests"].add(c["running_digest"])
    out = []
    for key in sorted(by_source):
        rec = by_source[key]
        matched = approval(rec["source"], patterns) if rec["source"] else ("" if patterns is not None else None)
        out.append({**rec, "tags": sorted(rec["tags"]), "digests": sorted(rec["digests"]),
                    "workloads": sorted(rec["workloads"]),
                    "approved": None if matched is None else bool(matched), "approved_by": matched or None})
    return out


def summarize(pods: Optional[List[Dict[str, Any]]], containers: Optional[List[Dict[str, Any]]],
              images: Optional[List[Dict[str, Any]]], patterns: Optional[List[str]]) -> Dict[str, Any]:
    """Counts over the in-scope pods; null when the pods could not be read, and approval fields null with no patterns."""
    read, judged = pods is not None, pods is not None and patterns is not None
    unapproved = {i["source"] or "(no image)" for i in images or [] if i["approved"] is False}
    registries: Dict[str, int] = {}
    for i in images or []:
        registries[i["registry"] or "(none)"] = registries.get(i["registry"] or "(none)", 0) + 1
    return {
        "pods": len(pods) if read else None,
        "containers": len(containers or []) if read else None,
        "images": len(images or []) if read else None,
        "images_by_registry": registries if read else None,
        "containers_without_digest": sum(1 for c in containers or [] if not c["running_digest"]) if read else None,
        "approved_image_sources_set": patterns is not None,
        "containers_from_unapproved_source": sum(1 for c in containers or []
                                                 if (c["source"] or "(no image)") in unapproved) if judged else None,
        "unapproved_images": sorted(unapproved) if judged else None,
    }


def parse_patterns(raw: Optional[str]) -> Optional[List[str]]:
    patterns = [p.strip() for p in (raw or "").split(",") if p.strip()]
    return patterns or None


# --- collection ---

class ClusterReader:
    """LIST through the Kubernetes API, page by page; a failure is recorded and leaves its read None."""

    def __init__(self, core: Any):
        self.core = core
        self.api_failures: List[Dict[str, Any]] = []
        self.codes: List[str] = []

    def pages(self, operation: str, call: Callable[..., Any], ser: Callable[[Any], Any]) -> Optional[List[Dict[str, Any]]]:
        items: List[Dict[str, Any]] = []
        token = None
        while True:
            try:
                page = ser(call(limit=PAGE, _continue=token, _request_timeout=TIMEOUT))
            except Exception as exc:  # noqa: BLE001 - boundary: record, don't crash the run
                status = getattr(exc, "status", None)
                detail = "needs: list pods (cluster-wide)" if status == 403 else str(getattr(exc, "reason", None) or exc)[:300]
                self.api_failures.append({"operation": operation, "type": f"HTTP {status}" if status else type(exc).__name__,
                                          "message": str(detail)})
                self.codes.append(CODES.get(int(status), "partial_failure") if status else "target_unreachable")
                logger.error("%s failed: %s", operation, status or type(exc).__name__)
                return None
            items.extend(page.get("items") or [])
            token = (page.get("metadata") or {}).get("continue")
            if not token:
                return items


def collect(reader: ClusterReader, excluded: Set[str], patterns: Optional[List[str]]) -> Dict[str, Any]:
    pods = reader.pages("pods", reader.core.list_pod_for_all_namespaces, reader.core.api_client.sanitize_for_serialization)
    in_scope = None if pods is None else [p for p in pods if (p.get("metadata") or {}).get("namespace") not in excluded]
    containers = None if in_scope is None else container_records(in_scope)
    images = None if containers is None else image_records(containers, patterns)
    return {"results": {"images": images, "excluded_namespaces": sorted(excluded), "approved_image_sources": patterns},
            "summary": summarize(in_scope, containers, images, patterns)}


def clients(context: Optional[str]) -> Any:
    """The core API client from the kubeconfig (KUBECONFIG, or ~/.kube/config), or the in-cluster service account."""
    from kubernetes import (  # lazy: keeps tests and discovery free of cluster access
        client,
        config,
    )

    try:
        config.load_kube_config(context=context or None)
    except config.ConfigException:
        if context:
            raise
        config.load_incluster_config()
    return client.CoreV1Api()


def main() -> int:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s %(message)s")
    load_dotenv()
    out_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    out_dir.mkdir(parents=True, exist_ok=True)
    raw = os.environ.get("KUBERNETES_EXCLUDED_NAMESPACES")
    excluded = {n.strip() for n in (DEFAULT_EXCLUDED if raw is None else raw).split(",") if n.strip()}
    patterns = parse_patterns(os.environ.get("KUBERNETES_APPROVED_IMAGE_SOURCES"))
    metadata: Dict[str, Any] = {"datetime": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "api_failures": []}
    evidence: Dict[str, Any] = {"results": {}, "summary": summarize(None, None, None, patterns)}
    code = None
    try:
        reader = ClusterReader(clients(os.environ.get("KUBERNETES_CONTEXT")))
    except Exception as exc:  # noqa: BLE001 - no kubeconfig, a missing context, or not in a cluster
        metadata["api_failures"] = [{"operation": "kubernetes config", "type": type(exc).__name__, "message": str(exc)[:300]}]
        code = "bad_config"
    else:
        evidence = collect(reader, excluded, patterns)
        metadata["api_failures"] = reader.api_failures
        code = reader.codes[0] if reader.codes else None
    metadata["partial_failure"] = bool(metadata["api_failures"])
    path = out_dir / OUTPUT
    path.write_text(json.dumps({"metadata": metadata, **evidence}, indent=2, sort_keys=True))
    logger.info("Evidence saved to %s", path)
    if metadata["api_failures"]:
        first = metadata["api_failures"][0]
        report_failure(f"Kubernetes {first['operation']} failed: {first['type']}", code)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
