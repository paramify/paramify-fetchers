"""aws_ecr_image_inventory: every image in the registry, or no records and a reason.

Every test runs the real fetcher against the fake AWS of tests/aws_fake.py. All data is made up.
"""
from __future__ import annotations

import importlib
import json
from pathlib import Path
from unittest import mock

import pytest

from framework import api, inventory
from tests import aws_parity
from tests.aws_fake import FakeAws, on

ACCOUNT, REGION = "111122223333", "us-gov-west-1"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
INDEX = "application/vnd.oci.image.index.v1+json"
CONFIG = "application/vnd.oci.image.config.v1+json"


def sha(char: str) -> str:
    return "sha256:" + char * 64


def repository(name: str) -> dict:
    return {"repositoryName": name, "registryId": ACCOUNT,
            "repositoryArn": f"arn:aws-us-gov:ecr:{REGION}:{ACCOUNT}:repository/{name}",
            "repositoryUri": f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/{name}"}


def image(char: str, *tags: str, **extra) -> dict:
    return {"registryId": ACCOUNT, "imageDigest": sha(char), "imageSizeInBytes": 1000, "imageStatus": "ACTIVE",
            "imagePushedAt": "2026-11-01T02:00:00+02:00", "imageManifestMediaType": MANIFEST, "artifactMediaType": CONFIG,
            **({"imageTags": list(tags)} if tags else {}), **extra}


def index(char: str, *tags: str, **extra) -> dict:
    listed = image(char, *tags, imageManifestMediaType=INDEX, **extra)
    del listed["artifactMediaType"]
    return listed


def manifest(char: str, *entries: dict) -> dict:
    return {"imageId": {"imageDigest": sha(char)}, "imageManifestMediaType": INDEX,
            "imageManifest": json.dumps({"schemaVersion": 2, "mediaType": INDEX, "manifests": list(entries)})}


def child(char: str, os: str = "linux", architecture: str = "amd64", **extra) -> dict:
    return {"mediaType": MANIFEST, "digest": sha(char), "size": 1, "platform": {"os": os, "architecture": architecture, **extra}}


ATTESTATION = {**child("d", "unknown", "unknown"), "annotations": {
    "vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": sha("b")}}


def repositories(*pages: list[str], **extra) -> dict:
    return on("ecr", "describe_repositories", *({"repositories": [repository(n) for n in page]} for page in pages), **extra)


def tags(name: str, **values: str) -> dict:
    return on("ecr", "list_tags_for_resource", {"tags": [{"Key": k, "Value": v} for k, v in values.items()]},
              when={"resourceArn": repository(name)["repositoryArn"]})


def images(name: str, *pages: list[dict], **extra) -> dict:
    # Only a read that also asks for archived images is answered.
    return on("ecr", "describe_images", *({"imageDetails": page} for page in pages),
              when={"repositoryName": name, "filter": {"imageStatus": "ANY"}}, **extra)


def manifests(name: str, *found: dict, failures: list[dict] | None = None, **extra) -> dict:
    return on("ecr", "batch_get_image", {"images": list(found), "failures": failures or []},
              when={"repositoryName": name}, **extra)


def full() -> list[dict]:
    return [
        repositories(["app", "tools/base"], ["charts", "empty"]),
        tags("app", team="web", env="prod"), tags("tools/base"), tags("charts"), tags("empty"),
        images("app",
               [index("a", "2.0", "latest"), image("b", lastRecordedPullTime="2026-11-20T12:00:00+00:00"), image("c")],
               [image("d"), image("e", "1.9"), image("f"), image("1", f"sha256-{'b' * 64}.sig")]),
        manifests("app", manifest("a", child("b"), child("c", architecture="arm64", variant="v8"), ATTESTATION)),
        images("tools/base", [image("e", "stable", imageStatus="ARCHIVED"), index("9", imageStatus="ARCHIVED")]),
        images("charts", [image("2", "0.3.0", artifactMediaType="application/vnd.cncf.helm.config.v1+json"),
                          image("3", subjectManifestDigest=sha("e")),
                          image("4", f"sha256-{'e' * 64}.sbom"), image("5", f"sha256-{'e' * 64}.att")]),
        images("empty", []),
    ]


def run(tmp_path: Path, *rules: dict) -> tuple[dict, dict]:
    result = aws_parity.run_python("ecr_image_inventory", aws_parity.case(*rules), tmp_path)
    assert not result["unexpected"], result["unexpected"]
    ((name, payload),) = result["files"].items()
    assert name == f"aws_ecr_image_inventory_ambient_{REGION}.json"
    return result, payload


def withheld(result: dict, payload: dict) -> str:
    """The reason of a run that must not reach the pipeline."""
    assert result["exit"] == 1
    assert (payload["records_included"], payload["data"], payload["left_out"], payload["summary"]) == (False, [], [], None)
    assert payload["metadata"]["partial_failure"] is True
    assert inventory.check(payload, 1)["complete"] is False
    return result["failure"]["error"]


def test_every_image_has_one_record(tmp_path, assert_summary_documented):
    result, payload = run(tmp_path, *full())
    assert result["exit"] == 0, result["stderr"]
    assert inventory.check(payload, 0) == {
        "records": 5, "records_included": True, "by_asset_type": {"container_image": 5}, "complete": True}
    assert payload["record_count"] == 5
    prefix = f"{ACCOUNT}/{REGION}"
    records = {r["unique_asset_identifier"]: r for r in payload["data"]}
    assert list(records) == [f"{prefix}/app@{sha('b')}", f"{prefix}/app@{sha('c')}", f"{prefix}/app@{sha('e')}",
                             f"{prefix}/app@{sha('f')}", f"{prefix}/tools/base@{sha('e')}"]
    assert records[f"{prefix}/app@{sha('b')}"] == {
        "unique_asset_identifier": f"{prefix}/app@{sha('b')}",
        "asset_type": "container_image",
        "name": "app@sha256:bbbbbbbbbbbb",
        "account_id": ACCOUNT,
        "region": REGION,
        "repository": "app",
        "repository_arn": f"arn:aws-us-gov:ecr:{REGION}:{ACCOUNT}:repository/app",
        "repository_tags": {"env": "prod", "team": "web"},
        "image_digest": sha("b"),
        "image_uri": f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/app@{sha('b')}",
        "image_arn": f"arn:aws-us-gov:ecr:{REGION}:{ACCOUNT}:repository/app/{sha('b')}",
        "image_tags": [],
        "index_tags": ["2.0", "latest"],
        "pull_tags": "2.0, latest",
        "index_digests": [sha("a")],
        "platform": "linux/amd64",
        "media_type": MANIFEST,
        "size_bytes": 1000,
        "pushed_at": "2026-11-01T00:00:00Z",
        "last_pulled_at": "2026-11-20T12:00:00Z",
        "image_status": "ACTIVE",
    }
    assert records[f"{prefix}/app@{sha('c')}"]["platform"] == "linux/arm64/v8"
    assert_summary_documented("aws/ecr_image_inventory", payload["summary"])


def test_an_untagged_image_is_an_asset(tmp_path):
    _, payload = run(tmp_path, *full())
    (untagged,) = [r for r in payload["data"] if r["pull_tags"] is None]
    assert (untagged["image_digest"], untagged["image_tags"], untagged["platform"]) == (sha("f"), [], None)
    assert payload["summary"]["images_without_tag"] == 1


def test_one_digest_in_two_repositories_is_two_assets(tmp_path):
    _, payload = run(tmp_path, *full())
    same = {r["repository"]: (r["image_tags"], r["image_status"]) for r in payload["data"] if r["image_digest"] == sha("e")}
    assert same == {"app": (["1.9"], "ACTIVE"), "tools/base": (["stable"], "ARCHIVED")}


def test_a_digest_that_two_pages_repeat_is_one_asset(tmp_path):
    _, payload = run(tmp_path, repositories(["app"]), tags("app"), images("app", [image("b")], [image("b", "1.0")]))
    assert [(r["image_digest"], r["image_tags"]) for r in payload["data"]] == [(sha("b"), ["1.0"])]


def test_what_is_not_an_image_is_listed_apart(tmp_path):
    _, payload = run(tmp_path, *full())
    assert {(r["repository"], r["image_digest"][7]): r["kind"] for r in payload["left_out"]} == {
        ("app", "a"): "index", ("app", "d"): "attestation", ("app", "1"): "signature", ("tools/base", "9"): "index",
        ("charts", "2"): "artifact", ("charts", "3"): "artifact", ("charts", "4"): "sbom", ("charts", "5"): "attestation"}
    assert payload["summary"] == {
        "repositories": 4, "repositories_with_images": 2, "repositories_deleted_during_run": [], "images": 5,
        "images_without_tag": 1, "images_archived": 1, "indexes_not_read": 1,
        "left_out": {"index": 2, "attestation": 2, "signature": 1, "sbom": 1, "artifact": 1 + 1}}


def test_an_image_with_a_cosign_like_tag_and_a_normal_one_stays(tmp_path):
    rules = [repositories(["app"]), tags("app"), images("app", [image("b", "1.0", f"sha256-{'c' * 64}.sig")])]
    assert len(run(tmp_path, *rules)[1]["data"]) == 1


def test_a_platform_image_of_two_indexes_has_the_tags_of_both(tmp_path):
    _, payload = run(tmp_path, repositories(["app"]), tags("app"),
                     images("app", [index("a", "2.0"), index("9", "1.0"), image("b", "amd64")]),
                     manifests("app", manifest("a", child("b")), manifest("9", child("b"))))
    (only,) = payload["data"]
    assert (only["image_tags"], only["index_tags"], only["pull_tags"]) == (["amd64"], ["1.0", "2.0"], "1.0, 2.0, amd64")
    assert only["index_digests"] == [sha("9"), sha("a")]


@pytest.mark.parametrize("first, second, expected", [
    ({"architecture": "arm64", "variant": "v8"}, {"architecture": "arm64"}, "linux/arm64, linux/arm64/v8"),
    ({"architecture": "arm64", "variant": "v8"}, None, "linux/arm64/v8"),
    (None, None, None),
], ids=["differ", "one_without", "none"])
def test_the_platform_does_not_depend_on_which_index_comes_first(tmp_path, first, second, expected):
    def entry(platform: dict | None) -> dict:
        made = child("b", **platform or {})
        return made if platform else {k: v for k, v in made.items() if k != "platform"}

    found = [manifest("a", entry(first)), manifest("9", entry(second))]
    for n, answer in enumerate([found, found[::-1]]):
        (tmp_path / str(n)).mkdir()
        _, payload = run(tmp_path / str(n), repositories(["app"]), tags("app"),
                         images("app", [index("a", "2.0"), index("9", "1.0"), image("b")]), manifests("app", *answer))
        assert [r["platform"] for r in payload["data"]] == [expected]


def test_one_index_can_list_an_image_for_two_platforms(tmp_path):
    entries = [child("b", architecture="arm", variant=variant) for variant in ("v7", "v6")]
    _, payload = run(tmp_path, repositories(["app"]), tags("app"), images("app", [index("a", "1.0"), image("b")]),
                     manifests("app", manifest("a", *entries)))
    assert [r["platform"] for r in payload["data"]] == ["linux/arm/v6, linux/arm/v7"]


@pytest.mark.parametrize("config", ["application/octet-stream", "application/json", "text/html"])
def test_an_image_with_an_old_docker_config_type_is_an_asset(tmp_path, config):
    _, payload = run(tmp_path, repositories(["app"]), tags("app"), images("app", [image("b", "1.0", artifactMediaType=config)]))
    assert len(payload["data"]) == 1 and payload["left_out"] == []


def test_indexes_are_read_100_at_a_time(tmp_path):
    digests = ["sha256:" + f"{n:064x}" for n in range(101)]
    listed = [{**index("a"), "imageDigest": digest} for digest in digests]
    found = [{**manifest("a"), "imageId": {"imageDigest": digest}} for digest in digests]

    def batch(part: slice) -> dict:
        rule = manifests("app", *found[part])
        rule["when"]["imageIds"] = [{"imageDigest": digest} for digest in digests[part]]
        return rule

    result, payload = run(tmp_path, repositories(["app"]), tags("app"), images("app", listed),
                          batch(slice(0, 100)), batch(slice(100, 101)))
    assert result["exit"] == 0, result["stderr"]
    assert payload["summary"]["left_out"]["index"] == 101


def test_the_answer_order_does_not_change_the_records(tmp_path):
    first = full()
    second = full()
    for rule in second:
        for page in rule["pages"]:
            for value in page.values():
                value.reverse()
                for item in value:
                    item.get("imageTags", []).reverse()
        rule["pages"].reverse()
    (tmp_path / "1").mkdir()
    (tmp_path / "2").mkdir()
    one, two = run(tmp_path / "1", *first)[1], run(tmp_path / "2", *second)[1]
    assert json.dumps([one["data"], one["left_out"], one["summary"]]) == json.dumps([two["data"], two["left_out"], two["summary"]])


@pytest.mark.parametrize("operation", ["list_tags_for_resource", "describe_images", "batch_get_image"])
def test_a_403_on_one_repository_fails_the_run_and_names_it(tmp_path, operation):
    key = {"list_tags_for_resource": ("resourceArn", repository("app")["repositoryArn"])}.get(operation, ("repositoryName", "app"))
    denied = on("ecr", operation, error="AccessDeniedException", message="User is not authorized to perform this", when=dict([key]))
    result, payload = run(tmp_path, denied, *full())
    reason = withheld(result, payload)
    assert f"aws ecr {operation.replace('_', '-')} failed in repository app" in reason
    assert result["failure"]["code"] == "not_authorized"
    assert len(payload["metadata"]["api_failures"]) == 1
    # The other repositories are still read, and the count says how far it got.
    assert payload["record_count"] == 1


@pytest.mark.parametrize("rules", [
    [repositories(["app"], ["b"], error="AccessDeniedException", on_page=1)],
    [repositories(["app"]), tags("app"), images("app", [image("b")], [image("c")], error="ThrottlingException", on_page=1)],
], ids=["repositories", "images"])
def test_a_failed_later_page_fails_the_run(tmp_path, rules):
    withheld(*run(tmp_path, *rules))


@pytest.mark.parametrize("operation", ["describe_images", "batch_get_image"])
def test_every_failed_repository_is_named_in_the_file(tmp_path, operation):
    names = [f"r{n}" for n in range(1, 6)]
    throttled = {"describe_images": [on("ecr", "describe_images", error="ThrottlingException", message="Rate exceeded")],
                 "batch_get_image": [on("ecr", "batch_get_image", {"images": [], "failures": []})]}[operation]
    result, payload = run(tmp_path, repositories(names), *map(tags, names), *throttled,
                          *(images(name, [index("a", "1.0")]) for name in names))
    withheld(result, payload)
    assert [f["message"].split(":")[0] for f in payload["metadata"]["api_failures"]] == [f"repository {n}" for n in names]


@pytest.mark.parametrize("answer", [
    {"failures": [{"imageId": {"imageDigest": sha("a")}, "failureCode": "KmsError", "failureReason": "no key"}]},
    {},
    {"found": {"imageId": {"imageDigest": sha("a")}, "imageManifest": "not JSON"}},
], ids=["refused", "absent", "unreadable"])
def test_an_index_that_cannot_be_read_fails_the_run(tmp_path, answer):
    found = [answer["found"]] if "found" in answer else []
    reason = withheld(*run(tmp_path, repositories(["app"]), tags("app"), images("app", [index("a", "1.0"), image("b")]),
                           manifests("app", *found, failures=answer.get("failures"))))
    assert "could not read an image index in repository app" in reason


@pytest.mark.parametrize("operation", ["list_tags_for_resource", "describe_images", "batch_get_image"])
def test_a_repository_deleted_during_the_run_is_gone_not_failed(tmp_path, operation):
    key = {"list_tags_for_resource": ("resourceArn", repository("app")["repositoryArn"])}.get(operation, ("repositoryName", "app"))
    gone = on("ecr", operation, error="RepositoryNotFoundException", when=dict([key]))
    result, payload = run(tmp_path, gone, *full())
    assert result["exit"] == 0, result["stderr"]
    assert {r["repository"] for r in payload["data"]} == {"tools/base"}
    assert payload["summary"]["repositories_deleted_during_run"] == ["app"]
    assert payload["summary"]["repositories"] == 3


def test_a_deleted_repository_is_not_in_the_reason_for_another_one_that_failed(tmp_path):
    gone = on("ecr", "describe_images", error="RepositoryNotFoundException", when={"repositoryName": "retired"},
              message="The repository with name 'retired' does not exist in the registry")
    denied = on("ecr", "describe_images", error="AccessDeniedException", when={"repositoryName": "app"},
                message="User is not authorized to perform this")
    result, payload = run(tmp_path, repositories(["retired", "app"]), tags("retired"), tags("app"), gone, denied)
    withheld(result, payload)
    # The whole reason: run_python leaves AWS's own text out of the failure it returns.
    reason = result["stderr"].strip().splitlines()[-1]
    assert "in repository app" in reason and "AccessDeniedException" in reason
    assert "retired" not in reason and "RepositoryNotFoundException" not in reason


NOT_FOUND = [{"imageId": {"imageDigest": sha("a")}, "failureCode": "ImageNotFound", "failureReason": "gone"}]


def test_an_index_deleted_during_the_run_is_read_again(tmp_path):
    class Changing(FakeAws):
        """The index is listed once, then it is gone."""

        def answer(self, client, name, params):
            answer = super().answer(client, name, params)
            if name == "DescribeImages" and [c[1] for c in self.calls].count("describe_images") > 1:
                answer["imageDetails"] = [i for i in answer["imageDetails"] if i["imageDigest"] != sha("a")]
            return answer

    with mock.patch.object(aws_parity, "FakeAws", Changing):
        result, payload = run(tmp_path, repositories(["app"]), tags("app"), images("app", [index("a", "1.0"), image("b")]),
                              manifests("app", failures=NOT_FOUND))
    assert result["exit"] == 0, result["stderr"]
    assert [r["image_digest"] for r in payload["data"]] == [sha("b")] and payload["left_out"] == []


def test_indexes_that_keep_disappearing_fail_the_run(tmp_path):
    reason = withheld(*run(tmp_path, repositories(["app"]), tags("app"), images("app", [index("a", "1.0"), image("b")]),
                           manifests("app", failures=NOT_FOUND)))
    assert "changed while they were read in repository app" in reason


@pytest.mark.parametrize("rules", [[repositories([])], [repositories(["app"]), tags("app"), images("app", [])]],
                         ids=["no_repositories", "no_images"])
def test_an_empty_registry_succeeds_and_is_not_sent(tmp_path, rules):
    result, payload = run(tmp_path, *rules)
    assert result["exit"] == 0
    assert (payload["records_included"], payload["data"]) == (True, [])
    assert "no images in this Region" in result["stderr"]
    assert inventory.check(payload, 0)["incomplete_because"] == ["it holds no records"]


def test_the_id_is_the_asset_id_of_the_inspector_report(tmp_path, monkeypatch):
    _, payload = run(tmp_path, *full())
    monkeypatch.syspath_prepend(str(aws_parity.SHARED))
    report = importlib.import_module("inspector_ecr")
    finding = {"findingArn": "arn:example", "status": "ACTIVE", "packageVulnerabilityDetails": {"vulnerabilityId": "CVE-2026-0001"},
               "resources": [{"details": {"awsEcrContainerImage": {"repositoryName": "tools/base", "imageHash": sha("e")}}}]}
    (row,) = report.csv_rows({"metadata": payload["metadata"], "results": {
        "vulnerabilities": {}, "findings": [finding],
        "images": [{"repository": "tools/base", "repository_arn": repository("tools/base")["repositoryArn"]}]}})
    assert row["Asset ID"] in {r["unique_asset_identifier"] for r in payload["data"]}


def test_the_preset_links_the_inventory_and_the_inspector_report(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(aws_parity.SHARED))
    sheet = api.preset_sheet(aws_parity.REPO_ROOT, "aws_ecr_image_inventory", tmp_path)
    assert sheet["linked"] == ["aws_inspector_ecr_report"]
    report = api.preset_sheet(aws_parity.REPO_ROOT, "aws_inspector_ecr_report", tmp_path)
    assert report["asset_id_field"] in importlib.import_module("inspector_ecr").CSV_COLUMNS
