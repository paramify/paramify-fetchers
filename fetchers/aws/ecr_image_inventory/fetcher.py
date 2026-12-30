#!/usr/bin/env python3
"""Every container image in a private ECR registry, one inventory record per image in a repository."""

from __future__ import annotations

import json
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402
from inspector_ecr import INDEX_MEDIA_TYPES, index_images  # noqa: E402

NAME = "aws_ecr_image_inventory"
ASSET_TYPE = "container_image"
# The API maximums. The default page has 100.
PAGE = {"PageSize": 1000}
MANIFEST_BATCH = 100
IMAGE_CONFIGS = ("application/vnd.docker.container.image.v1+json", "application/vnd.oci.image.config.v1+json",
                 # Old Docker clients and registries wrote these, and Docker still runs such an image.
                 "application/octet-stream", "application/json", "text/html")
# cosign gives what it attaches an image's media types, so only the tag tells.
COSIGN_TAG = re.compile(r"sha256-[0-9a-f]{64}\.(sig|att|sbom)")
COSIGN_KINDS = {"sig": "signature", "att": "attestation", "sbom": "sbom"}
LEFT_OUT_KINDS = ("index", "attestation", "signature", "sbom", "artifact")


class Deleted(Exception):
    """The repository was deleted after it was listed."""


class Unread(Exception):
    """A read failed. The failure is recorded, and the run withholds its records."""


def fail(run: aws.Run, repository: str, label: str, message: str, kind: str = "") -> Unread:
    """Record a repository that could not be read. The reason names only the first three, so the message names it too."""
    run.fail(f"{label} in repository {repository}", message=f"repository {repository}: {message}", kind=kind)
    return Unread()


def read(run: aws.Run, operation: str, repository: str, **params: Any) -> Dict[str, Any]:
    answer = run.call("ecr", operation, label=False, **params)
    if answer is None:
        if "RepositoryNotFoundException" in run.error:
            # Not a failure: the reason for one quotes run.errors.
            run.errors.pop()
            raise Deleted
        raise fail(run, repository, f"aws ecr {operation.replace('_', '-')} failed", run.error)
    return answer


def utc(timestamp: Optional[str]) -> Optional[str]:
    """boto3 answers in the runner's own time zone, which would change the record with the runner."""
    return timestamp and datetime.fromisoformat(timestamp).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_indexes(run: aws.Run, repository: str, digests: List[str]) -> Optional[Dict[str, Dict[str, Any]]]:
    """The manifest of each index, or None when one was deleted after it was listed."""
    manifests: Dict[str, Dict[str, Any]] = {}
    for start in range(0, len(digests), MANIFEST_BATCH):
        batch = digests[start:start + MANIFEST_BATCH]
        answer = read(run, "batch_get_image", repository, repositoryName=repository,
                      imageIds=[{"imageDigest": digest} for digest in batch], acceptedMediaTypes=sorted(INDEX_MEDIA_TYPES))
        failures = answer.get("failures") or []
        if any(failure.get("failureCode") == "ImageNotFound" for failure in failures):
            return None
        try:
            manifests.update((image["imageId"]["imageDigest"], json.loads(image["imageManifest"]))
                             for image in answer.get("images") or [])
        except (KeyError, ValueError):
            failures = [*failures, {"failureCode": "a manifest that is not JSON"}]
        missing = sorted(set(batch) - set(manifests))
        if failures or missing:
            reasons = ", ".join(sorted({str(f.get("failureCode")) for f in failures})) or "no manifest returned"
            raise fail(run, repository, "aws ecr batch-get-image could not read an image index",
                       f"{reasons}: {', '.join(missing or batch)[:300]}", kind="partial_failure")
    return manifests


class Indexes:
    """What the image indexes of one repository say about the images they point to."""

    def __init__(self, images: Dict[str, Dict[str, Any]], manifests: Dict[str, Dict[str, Any]]) -> None:
        self.parents: Dict[str, Set[str]] = {}
        self.tags: Dict[str, Set[str]] = {}
        self.platforms: Dict[str, Set[str]] = {}
        self.attestations: Set[str] = set()
        for index, manifest in manifests.items():
            runnable = set(index_images(manifest))
            for entry in manifest.get("manifests") or []:
                digest = entry.get("digest")
                if digest not in runnable:
                    self.attestations.add(digest)
                    continue
                self.parents.setdefault(digest, set()).add(index)
                self.tags.setdefault(digest, set()).update(images[index].get("imageTags") or [])
                platform = entry.get("platform") or {}
                text = "/".join(filter(None, map(platform.get, ("os", "architecture", "variant"))))
                self.platforms.setdefault(digest, set()).update([text] if text else [])


def left_out_kind(image: Dict[str, Any], indexes: Indexes) -> Optional[str]:
    """Why this digest gets no record, or None for an image."""
    if image.get("imageManifestMediaType") in INDEX_MEDIA_TYPES:
        return "index"
    if image["imageDigest"] in indexes.attestations:
        return "attestation"
    cosign = [COSIGN_TAG.fullmatch(tag) for tag in image.get("imageTags") or []]
    if cosign and all(cosign):
        return COSIGN_KINDS[cosign[0][1]]
    if image.get("subjectManifestDigest") or image.get("artifactMediaType", IMAGE_CONFIGS[0]) not in IMAGE_CONFIGS:
        return "artifact"
    return None


def record(repository: Dict[str, Any], tags: Dict[str, str], image: Dict[str, Any], indexes: Indexes) -> Dict[str, Any]:
    name, arn, digest = repository["repositoryName"], repository["repositoryArn"], image["imageDigest"]
    region, account = arn.split(":")[3:5]
    own, inherited = set(image.get("imageTags") or []), indexes.tags.get(digest, set())
    return {
        # Equal to the Asset ID column of aws_inspector_ecr_report.
        "unique_asset_identifier": f"{account}/{region}/{name}@{digest}",
        "asset_type": ASSET_TYPE,
        "name": f"{name}@{digest[:19]}",
        "account_id": account,
        "region": region,
        "repository": name,
        "repository_arn": arn,
        "repository_tags": tags,
        "image_digest": digest,
        "image_uri": f"{repository['repositoryUri']}@{digest}",
        "image_arn": f"{arn}/{digest}",
        "image_tags": sorted(own),
        "index_tags": sorted(inherited),
        "pull_tags": ", ".join(sorted(own | inherited)) or None,
        "index_digests": sorted(indexes.parents.get(digest, ())),
        "platform": ", ".join(sorted(indexes.platforms.get(digest, ()))) or None,
        "media_type": image.get("imageManifestMediaType"),
        "size_bytes": image.get("imageSizeInBytes"),
        "pushed_at": utc(image.get("imagePushedAt")),
        "last_pulled_at": utc(image.get("lastRecordedPullTime")),
        "image_status": image.get("imageStatus"),
    }


def readable(index: Dict[str, Any]) -> bool:
    """ECR refuses to read an image that is in the archive or on its way out of it."""
    return index.get("imageStatus", "ACTIVE") == "ACTIVE"


def read_repository(run: aws.Run, repository: Dict[str, Any]) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """One repository's records, and the digests that get none."""
    name = repository["repositoryName"]
    listed = read(run, "list_tags_for_resource", name, resourceArn=repository["repositoryArn"])
    tags = {tag["Key"]: tag.get("Value") or "" for tag in sorted(listed.get("tags") or [], key=lambda tag: tag["Key"])}
    for _ in range(2):
        # Without the filter, ECR leaves out archived images.
        page = read(run, "describe_images", name, repositoryName=name, filter={"imageStatus": "ANY"}, PaginationConfig=PAGE)
        images = {image["imageDigest"]: image for image in page.get("imageDetails") or []}
        manifests = read_indexes(run, name, sorted(
            digest for digest, image in images.items()
            if image.get("imageManifestMediaType") in INDEX_MEDIA_TYPES and readable(image)))
        if manifests is not None:
            break
    else:
        raise fail(run, name, "the image indexes changed while they were read",
                   "an image index was deleted during each of two reads; run again", kind="partial_failure")

    indexes = Indexes(images, manifests)
    records, left_out = [], []
    for digest, image in images.items():
        kind = left_out_kind(image, indexes)
        if kind is None:
            records.append(record(repository, tags, image, indexes))
        else:
            left_out.append({"repository": name, "image_digest": digest, "kind": kind,
                             "image_tags": sorted(image.get("imageTags") or []),
                             "artifact_media_type": image.get("artifactMediaType"),
                             "image_status": image.get("imageStatus")})
    return records, left_out


def payload(run: aws.Run, records: List[Dict[str, Any]], left_out: List[Dict[str, Any]],
            summary: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """The file. A failed run has the count of what it read, and no records."""
    complete = summary is not None and not run.failures
    return {
        "collected_at": run.datetime,
        "metadata": {**run.metadata, **run.failed_calls()},
        "record_count": len(records),
        "records_included": complete,
        "summary": summary if complete else None,
        "data": sorted(records, key=lambda r: r["unique_asset_identifier"]) if complete else [],
        "left_out": sorted(left_out, key=lambda r: (r["repository"], r["image_digest"])) if complete else [],
    }


def collect(run: aws.Run) -> None:
    run.evidence = payload(run, [], [], None)
    listed = run.call("ecr", "describe_repositories", label="aws ecr describe-repositories (list) failed", PaginationConfig=PAGE)
    records: List[Dict[str, Any]] = []
    left_out: List[Dict[str, Any]] = []
    deleted: List[str] = []
    repositories = {r["repositoryArn"]: r for r in (listed or {}).get("repositories") or []}
    for repository in repositories.values():
        try:
            images, others = read_repository(run, repository)
        except Deleted:
            deleted.append(repository["repositoryName"])
        except Unread:
            # The other repositories are still read, so that one run names every one that failed.
            continue
        else:
            records += images
            left_out += others
    kinds = Counter(other["kind"] for other in left_out)
    run.evidence = payload(run, records, left_out, {
        "repositories": len(repositories) - len(deleted),
        "repositories_with_images": len({r["repository"] for r in records}),
        "repositories_deleted_during_run": sorted(deleted),
        "images": len(records),
        "images_without_tag": sum(r["pull_tags"] is None for r in records),
        "images_archived": sum(r["image_status"] == "ARCHIVED" for r in records),
        "left_out": {kind: kinds[kind] for kind in LEFT_OUT_KINDS},
        "indexes_not_read": sum(other["kind"] == "index" and other["image_status"] in ("ARCHIVED", "ACTIVATING")
                                for other in left_out),
    })
    if not records and not run.failures:
        run.logger.warning("the registry has no images in this Region; the uploader does not send an empty inventory")


if __name__ == "__main__":
    sys.exit(aws.run_fetcher(NAME, collect, results=None))
