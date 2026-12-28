"""gitlab_project_summary records which build inputs are pinned, and keeps no other file content.

FakeGitLab stands in for requests.get: the paged repository tree, and each file by blob id.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
from urllib.parse import unquote, urlparse

import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "gitlab" / "project_summary" / "fetcher.py"
SECRET = "hunter2-do-not-keep"
DIGEST = "sha256:" + "a" * 64


def _module():
    spec = importlib.util.spec_from_file_location("gitlab_project_summary_under_test", FETCHER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ps = _module()


def blob_id(text):
    return hashlib.sha1(text.encode()).hexdigest()


class FakeGitLab:
    """files: path -> text. `answers`: path -> (status, body[, headers]) or an exception, or a list of those, used one
    per call before the file itself is served."""

    def __init__(self, files, answers=None):
        self.files, self.calls = files, []
        self.answers = {k: list(v) if isinstance(v, list) else v for k, v in (answers or {}).items()}

    def get(self, url, headers=None, params=None, timeout=None, stream=False):
        path = unquote(urlparse(url).path).split("/api/v4/projects/example-group/app/repository/", 1)[1]
        self.calls.append(path)
        if path == "tree":
            answer = self.answers.get("tree")
            if isinstance(answer, list):
                answer = answer.pop(0) if answer else None
            if answer:
                return self.response(*answer)
            directories = sorted({p.rsplit("/", 1)[0] for p in self.files if "/" in p})
            tree = [{"id": "d", "name": d.split("/")[-1], "type": "tree", "path": d, "mode": "040000"} for d in directories]
            tree += [{"id": blob_id(t), "name": p.split("/")[-1], "type": "blob", "path": p, "mode": "100644"}
                     for p, t in self.files.items()]
            page, per_page = int(params["page"]), int(params["per_page"])
            more = page * per_page < len(tree)
            return self.response(200, tree[(page - 1) * per_page: page * per_page],
                                 {"X-Next-Page": str(page + 1) if more else ""})
        name = next(p for p, t in self.files.items() if path == f"blobs/{blob_id(t)}/raw")
        answer = self.answers.get(name)
        if isinstance(answer, list):
            answer = answer.pop(0) if answer else None
        if isinstance(answer, Exception):
            raise answer
        return self.response(*answer) if answer else self.response(200, self.files[name])

    @staticmethod
    def response(status, body, headers=None):
        response = requests.Response()
        response.status_code, response._content_consumed = status, True
        response._content = (body if isinstance(body, str) else json.dumps(body)).encode()
        response.headers.update(headers or {})
        return response


@pytest.fixture
def run(monkeypatch, tmp_path):
    def _run(files, answers=None, env=None):
        fake = FakeGitLab(files, answers)
        for name in ("GITLAB_MAX_CONTENT_FILES", "GITLAB_FILE_PATTERNS"):
            monkeypatch.delenv(name, raising=False)
        for name, value in {
            "GITLAB_URL": "https://gitlab.example.com", "GITLAB_API_TOKEN": "fake",
            "GITLAB_PROJECT_ID": "example-group/app", "EVIDENCE_DIR": str(tmp_path),
            "FETCHER_STATUS_FILE": str(tmp_path / "status" / "s"), **(env or {}),
        }.items():
            monkeypatch.setenv(name, value)
        monkeypatch.setattr(ps, "load_dotenv", lambda: None)
        monkeypatch.setattr(ps.requests, "get", fake.get)
        code = ps.main()
        found = list(tmp_path.glob("*.json"))
        return code, json.loads(found[0].read_text()) if found else None, fake
    return _run


def status_file(tmp_path):
    return json.loads((tmp_path / "status" / "s").read_text())


DOCKERFILE = f"""# syntax=docker/dockerfile:1
ARG BASE_TAG=3.20
ARG UNUSED={SECRET}
FROM --platform=$BUILDPLATFORM golang:1.22@{DIGEST} AS build
ARG LATER={SECRET}
ENV TOKEN={SECRET}
RUN cat <<EOF > x
FROM not-an-image:1
EOF
FROM alpine:${{BASE_TAG}} as Runtime
COPY --from=build /app /app
FROM runtime
COPY --chown=1 --from=nginx:1.27 /etc/{SECRET} /x
RUN --mount=type=bind,from=tools@{DIGEST},target=/t --mount=type=secret,id={SECRET} \\
  curl -H "{SECRET}" --from=not-a-flag:1
from scratch
"""

TERRAFORM = f"""
# required_version = "commented"
terraform {{
  required_version = ">= 1.6, < 2.0" // why
  backend "s3" {{
    secret_key = "{SECRET}"
    required_version = "not this one"
  }}
  required_providers {{
    aws = {{
      source  = "hashicorp/aws"
      version = "~> 5.40"
      configuration_aliases = [aws.east]
    }}
    random = "3.6.0"
    local = {{ source = "hashicorp/local" }}
  }}
}}
variable "password" {{ default = "{SECRET}" }}
resource "x" "terraform" {{
  text = <<-EOT
    terraform {{ required_version = "in a heredoc" }}
  EOT
  name = "${{format("}} %s", "{SECRET}")}}"
}}
"""


def test_pinned_inputs(run):
    files = {
        "Dockerfile": DOCKERFILE, "infra/versions.tf": TERRAFORM, "infra/main.tf": f'locals {{ p = "{SECRET}" }}\n',
        "infra/.terraform.lock.hcl": SECRET, "modules/net/main.tf": "# none\n",
        "package.json": "{}", "package-lock.json": "{}", "web/package.json": "{}", "svc/go.mod": "m", "api/uv.lock": "x",
        "api/pyproject.toml": "x", "requirements-dev.txt": "x", "node_modules/a/package.json": "{ }",
    }
    code, evidence, fake = run(files)
    assert code == 0 and evidence["metadata"]["partial_failure"] is False
    assert SECRET not in json.dumps(evidence)
    pinned = evidence["pinned_inputs"]
    assert pinned["contents_status"] == "read"
    (dockerfile,) = pinned["dockerfiles"]
    assert dockerfile["args"] == [{"line": 2, "name": "BASE_TAG", "default": "3.20"}]
    golang, alpine, stage, scratch = dockerfile["from"]
    assert golang == {
        "line": 4, "reference": f"golang:1.22@{DIGEST}", "source": "image", "image": "golang", "tag": "1.22",
        "digest": DIGEST, "pinned_by_digest": True, "platform": "$BUILDPLATFORM", "stage_name": "build",
        "build_args": [], "resolved_from_arg_default": False}
    assert (alpine["image"], alpine["tag"], alpine["pinned_by_digest"]) == ("alpine", "3.20", False)
    assert alpine["resolved_from_arg_default"] is True
    assert alpine["build_args"] == ["BASE_TAG"] and alpine["line"] == 10
    assert (stage["source"], stage["image"], stage["pinned_by_digest"]) == ("stage", None, None)
    assert (scratch["source"], scratch["pinned_by_digest"]) == ("scratch", None)
    assert dockerfile["copy_from"] == [
        {"line": 11, "instruction": "COPY", "reference": "build", "source": "stage", "image": None, "tag": None,
         "digest": None, "pinned_by_digest": None},
        {"line": 13, "instruction": "COPY", "reference": "nginx:1.27", "source": "image", "image": "nginx",
         "tag": "1.27", "digest": None, "pinned_by_digest": False},
        {"line": 14, "instruction": "RUN", "reference": f"tools@{DIGEST}", "source": "image", "image": "tools",
         "tag": None, "digest": DIGEST, "pinned_by_digest": True}]
    assert pinned["external_images"] == {
        "all_dockerfiles_read": True, "references_count": 4, "pinned_count": 2, "not_pinned_count": 2,
        "unknown_count": 0, "not_pinned": [
            {"path": "Dockerfile", "line": 10, "instruction": "FROM", "reference": "alpine:${BASE_TAG}"},
            {"path": "Dockerfile", "line": 13, "instruction": "COPY", "reference": "nginx:1.27"}]}
    assert pinned["dependency_locks"] == {
        "lock_files": {"npm": ["package-lock.json"], "python": ["api/uv.lock"]},
        "manifests_without_lock_file": [
            {"ecosystem": "go", "path": "svc/go.mod", "lock_file_in_parent": None},
            {"ecosystem": "npm", "path": "web/package.json", "lock_file_in_parent": "package-lock.json"}],
        "requirements_files": ["requirements-dev.txt"]}
    infra, net = pinned["terraform"]
    assert infra == {
        "directory": "infra", "files_count": 2, "files_not_read_count": 0, "required_version": [">= 1.6, < 2.0"],
        "required_providers": [
            {"name": "aws", "source": "hashicorp/aws", "version": "~> 5.40"},
            {"name": "random", "source": None, "version": "3.6.0"},
            {"name": "local", "source": "hashicorp/local", "version": None}],
        "lock_file_exists": True}
    # Read, and it has no constraint: an empty list, not null.
    assert net["required_version"] == [] and net["required_providers"] == [] and net["lock_file_exists"] is False
    assert len(fake.calls) == 1 + 4  # the tree, one Dockerfile and three .tf files


@pytest.mark.parametrize("text, expected", [
    ("FROM registry.example.com:5000/team/app", ("registry.example.com:5000/team/app", None, None, False)),
    ("FROM registry.example.com:5000/team/app:2", ("registry.example.com:5000/team/app", "2", None, False)),
    (f"FROM app@{DIGEST}", ("app", None, DIGEST, True)),
    ("ARG IMAGE\nFROM $IMAGE", ("$IMAGE", None, None, None)),  # only the build knows it
    (f"ARG REG\nFROM ${{REG}}/app@{DIGEST}", ("${REG}/app", None, DIGEST, True)),
    ("ARG IMAGE=a:1\nFROM ${IMAGE:?set it}", (None, None, None, None)),  # a form that is not expanded
    ("ARG TAG\nFROM app:${TAG:-9}", ("app", "9", None, False)),
    (f"ARG V=1\nARG IMG=app:$V@{DIGEST}\nFROM $IMG", ("app", "1", DIGEST, True)),
    ("FROM \\\n  # a comment\n  app:3 \\\n  AS x", ("app", "3", None, False)),
    ("# escape=`\nFROM `\n  app:4", ("app", "4", None, False)),
])
def test_image_references(text, expected):
    (record,) = ps.parse_dockerfile(text)["from"]
    assert (record["image"], record["tag"], record["digest"], record["pinned_by_digest"]) == expected


@pytest.mark.parametrize("line, expected", [
    ("COPY --from=0 /a /b", [("0", "stage", None)]),
    ("COPY --from=BUILD /a /b", [("BUILD", "stage", None)]),
    ("COPY --from=later /a /b", [("later", "stage", None)]),  # BuildKit refuses it, but never pulls it as an image
    ("COPY --from=scratch /a /b", [("scratch", "scratch", None)]),
    ("COPY --from=config /a /b", [("config", "image", False)]),  # perhaps a named context: the file can't say
    ("COPY --from=registry.example.com:5000/x /a /b", [("registry.example.com:5000/x", "image", False)]),
    (f"COPY --from=x:1@{DIGEST} /a /b", [(f"x:1@{DIGEST}", "image", True)]),
    ("COPY --from=x:$TAG /a /b", [("x:$TAG", "image", None)]),
    (f"COPY --from=$X@{DIGEST} /a /b", [(f"$X@{DIGEST}", "image", None)]),
    ("COPY --link --from='x:1' [\"/a\", \"/b\"]", [("x:1", "image", False)]),
    ("COPY \\\n  # why\n  --from=x:1 \\\n  /a /b", [("x:1", "image", False)]),
    ("COPY /a --from=x:1", []),
    ("copy --chmod=755 /a /b", []),
    ("ADD --from=x:1 /a /b", []),  # ADD has no --from
    ("ONBUILD COPY --from=x:1 /a /b", []),
    ("RUN --mount=type=cache,target=/c,FROM=x:1 --mount=from=build,target=/d make",
     [("x:1", "image", False), ("build", "stage", None)]),
    ('RUN --network=none --mount="type=bind,from=x:1,target=/a b" make', [("x:1", "image", False)]),
    ("RUN --mount=type=bind,target=/a,source=from=x:1 make", []),
    ("RUN --mount=from=0,target=/a make", [("0", "image", False)]),  # a mount takes a stage's name, not its index
    ("RUN make --mount=from=x:1", []),
    ("RUN <<EOF\nCOPY --from=x:1 /a /b\nEOF", []),
])
def test_copy_and_mount_sources(line, expected):
    parsed = ps.parse_dockerfile(f"FROM a:1 AS build\n{line}\nFROM b:1 AS later")
    assert [(r["reference"], r["source"], r["pinned_by_digest"]) for r in parsed["copy_from"]] == expected
    assert len(parsed["from"]) == 2


@pytest.mark.parametrize("line", ['RUN cat <<<"hello"', "RUN echo $((1 << N))", "RUN cat << EOF"])
def test_a_here_string_or_a_shift_is_not_a_heredoc(line):
    parsed = ps.parse_dockerfile(f"FROM node:18 AS build\n{line}\nhello\nN\nEOF\nFROM nginx:1.25\nCOPY --from=build /a /b")
    assert [r["reference"] for r in parsed["from"]] == ["node:18", "nginx:1.25"]
    assert [r["source"] for r in parsed["copy_from"]] == ["stage"]


@pytest.mark.parametrize("marker", ["<<EOF", "<<-EOF", '<<"EOF"', "<<'EOF'"])
def test_a_heredoc_is_still_skipped(marker):
    parsed = ps.parse_dockerfile(f"FROM a:1\nRUN cat {marker}\nFROM not-an-image:1\nEOF\nFROM b:2")
    assert [r["reference"] for r in parsed["from"]] == ["a:1", "b:2"]


def test_a_tab_after_the_keyword():
    assert [r["reference"] for r in ps.parse_dockerfile("FROM\talpine:3\nCOPY\t--from=x:1 /a /b")["from"]] == ["alpine:3"]
    assert [r["reference"] for r in ps.parse_dockerfile("FROM\talpine:3\nCOPY\t--from=x:1 /a /b")["copy_from"]] == ["x:1"]


@pytest.mark.parametrize("digest, pinned", [
    ("sha256:" + "a" * 64, True), ("sha256:" + "a" * 40, False), ("sha256:" + "a" * 65, False),
    ("sha512:" + "b" * 128, True), ("md5:" + "c" * 32, False)])
def test_only_a_full_digest_pins(digest, pinned):
    (record,) = ps.parse_dockerfile(f"FROM app@{digest}")["from"]
    assert record["pinned_by_digest"] is pinned


def test_a_quoted_arg_value_is_one_word():
    parsed = ps.parse_dockerfile('ARG A="x y" B=C:\\p#q\nFROM app:$B')
    assert [(a["name"], a["default"]) for a in parsed["args"]] == [("B", "C:\\p#q")]
    assert ps.arg_words('A="x y" B') == ["A=x y", "B"]


@pytest.mark.parametrize("text, from_default", [
    (f"ARG IMG=alpine@{DIGEST}\nFROM $IMG", True), ("ARG TAG=3\nFROM app:${TAG}", True),
    ("ARG IMG\nFROM $IMG", False), ("FROM app:3", False)])
def test_an_image_from_an_arg_default_is_marked(text, from_default):
    (record,) = ps.parse_dockerfile(text)["from"]
    assert record["resolved_from_arg_default"] is from_default


def test_vendored_manifests_are_ignored(run):
    _, evidence, _ = run({"composer.json": "{}", "composer.lock": "{}", "vendor/acme/lib/composer.json": "{}"})
    assert evidence["pinned_inputs"]["dependency_locks"]["manifests_without_lock_file"] == []


def test_a_variable_in_a_copy_source_counts_as_unknown(run):
    _, evidence, _ = run({"Dockerfile": f"FROM a@{DIGEST}\nCOPY --from=x:$TAG /a /b\n"})
    images = evidence["pinned_inputs"]["external_images"]
    assert (images["references_count"], images["pinned_count"], images["unknown_count"]) == (2, 1, 1)
    assert images["not_pinned"] == []


def test_a_stage_is_only_known_after_it_is_named():
    first, second = ps.parse_dockerfile("FROM base\nFROM alpine:3 AS base")["from"]
    assert first["source"] == "image" and first["pinned_by_digest"] is False and second["source"] == "image"


def test_an_arg_behind_another_arg_is_kept():
    parsed = ps.parse_dockerfile("ARG V=1\nARG IMG=app:$V\nARG OTHER=x\nFROM $IMG")
    assert [a["name"] for a in parsed["args"]] == ["V", "IMG"]


@pytest.mark.parametrize("name, matches", [
    ("Dockerfile", True), ("Dockerfile.dev", True), ("api.Dockerfile", True), ("Containerfile", True),
    ("Dockerfile.dockerignore", False), ("dockerfile_lint.py", False),
    ("Dockerfile-dev", True), ("Dockerfile_prod", True), ("web-dockerfile", True), ("Containerfile-ci", True),
    ("Dockerfile-notes.md", False)])
def test_dockerfile_names(run, name, matches):
    _, evidence, _ = run({name: "FROM a:1\n"})
    assert [d["path"] for d in evidence["pinned_inputs"]["dockerfiles"]] == ([name] if matches else [])


def test_a_project_with_none_of_these_is_not_a_failure(run):
    code, evidence, _ = run({"README.md": "x"})
    pinned = evidence["pinned_inputs"]
    assert code == 0 and pinned["contents_status"] == "read"
    assert pinned["dockerfiles"] == [] and pinned["terraform"] == [] and pinned["external_images"]["references_count"] == 0
    assert pinned["dependency_locks"]["manifests_without_lock_file"] == []


@pytest.mark.parametrize("answer, kind", [
    ((403, {"message": "403 Forbidden"}), "HTTPError"), (requests.exceptions.ReadTimeout("slow"), "ReadTimeout")])
def test_unreadable_files_are_null_and_recorded(run, tmp_path, answer, kind):
    files = {"Dockerfile": "FROM a:1\n", "ok/Dockerfile": "FROM b:1\n", "main.tf": TERRAFORM}
    code, evidence, _ = run(files, {"Dockerfile": answer, "main.tf": answer})
    assert code == 1 and status_file(tmp_path)["code"] == "partial_failure"
    assert evidence["status"] == "success" and evidence["total_files"] == 3  # the old evidence is complete
    assert [f["type"] for f in evidence["metadata"]["api_failures"]] == [kind, kind]
    pinned = evidence["pinned_inputs"]
    assert pinned["contents_status"] == "incomplete" and pinned["content_limits"]["files_failed"] == 2
    bad, good = pinned["dockerfiles"]
    assert (bad["read_status"], bad["from"], bad["args"], bad["copy_from"]) == ("failed", None, None, None)
    assert good["from"] and good["copy_from"] == []
    assert pinned["external_images"]["not_pinned_count"] is None  # one file is unknown
    assert [i["path"] for i in pinned["external_images"]["not_pinned"]] == ["ok/Dockerfile"]
    assert pinned["terraform"][0]["required_version"] is None and pinned["terraform"][0]["required_providers"] is None
    assert pinned["terraform"][0]["lock_file_exists"] is False  # known from the file list


def test_a_file_nested_too_deeply_keeps_the_old_evidence(run):
    code, evidence, _ = run({"main.tf": '"${' * 3000})
    assert code == 1 and evidence["status"] == "success" and evidence["total_files"] == 1
    assert evidence["metadata"]["api_failures"][0]["type"] == "RecursionError"
    assert evidence["pinned_inputs"]["terraform"][0]["required_version"] is None
    assert evidence["pinned_inputs"]["content_limits"]["files_failed"] == 1


def test_file_limit_is_recorded_and_is_not_a_failure(run):
    files = {"a/Dockerfile": "FROM a:1\n", "b/Dockerfile": "FROM b:1\n", "c/Dockerfile": "FROM a:1\n", "main.tf": "#"}
    code, evidence, fake = run(files, env={"GITLAB_MAX_CONTENT_FILES": "1"})
    pinned = evidence["pinned_inputs"]
    assert code == 0 and pinned["contents_status"] == "incomplete" and len(fake.calls) == 2
    # c is the same blob as a, so it costs no call.
    assert [d["read_status"] for d in pinned["dockerfiles"]] == ["read", "limit_reached", "read"]
    limits = pinned["content_limits"]
    assert limits["limit_reached"] is True and limits["files_found"] == 4 and limits["files_over_the_limit"] == 2
    assert pinned["external_images"]["references_count"] is None and pinned["terraform"][0]["required_version"] is None


def test_a_file_over_the_size_limit_is_not_parsed(run, monkeypatch):
    monkeypatch.setattr(ps, "MAX_FILE_BYTES", 20)
    code, evidence, _ = run({"Dockerfile": "FROM a:1\n" + "#" * 50})
    pinned = evidence["pinned_inputs"]
    assert code == 0 and pinned["dockerfiles"][0]["read_status"] == "too_large"
    assert pinned["content_limits"]["files_too_large"] == 1 and pinned["content_limits"]["limit_reached"] is True


def test_every_tree_page_is_used(run):
    files = {f"f{i}.md": str(i) for i in range(120)} | {"zz/Dockerfile": "FROM a:1\n"}
    _, evidence, fake = run(files)
    assert fake.calls.count("tree") == 2 and len(evidence["pinned_inputs"]["dockerfiles"]) == 1


def test_rate_limit_waits_for_retry_after(run, monkeypatch):
    waits = []
    monkeypatch.setattr(ps.time, "sleep", waits.append)
    code, evidence, _ = run({"Dockerfile": "FROM a:1\n"}, {"Dockerfile": [(429, {"m": "x"}, {"Retry-After": "6"})]})
    assert code == 0 and waits == [6.0] and evidence["pinned_inputs"]["dockerfiles"][0]["read_status"] == "read"


def test_rate_limit_on_the_tree_waits_and_retries(run, monkeypatch):
    waits = []
    monkeypatch.setattr(ps.time, "sleep", waits.append)
    code, evidence, fake = run({"Dockerfile": "FROM a:1\n"}, {"tree": [(429, {"m": "x"}, {"Retry-After": "4"})]})
    assert code == 0 and waits == [4.0] and fake.calls.count("tree") == 2
    assert evidence["pinned_inputs"]["dockerfiles"][0]["read_status"] == "read"


def test_rate_limit_on_the_tree_gives_up_after_the_retries(run, monkeypatch):
    monkeypatch.setattr(ps.time, "sleep", lambda _: None)
    code, _, fake = run({"Dockerfile": "FROM a:1\n"}, {"tree": [(429, {"m": "x"}, {"Retry-After": "1"})] * 5})
    assert code == 1 and fake.calls.count("tree") == ps.RATE_LIMIT_RETRIES + 1


def test_time_budget_is_one_ledger_entry(run, monkeypatch):
    monkeypatch.setattr(ps, "COLLECTION_BUDGET_SECONDS", 0)
    code, evidence, fake = run({"Dockerfile": "FROM a:1\n", "main.tf": "#"})
    assert code == 1 and fake.calls == ["tree"]
    assert [f["type"] for f in evidence["metadata"]["api_failures"]] == ["TimeBudgetExceeded"]


def test_zero_files_turns_contents_off(run):
    code, evidence, fake = run({"Dockerfile": "FROM a:1\n", "main.tf": "#", "go.mod": "m"},
                               env={"GITLAB_MAX_CONTENT_FILES": "0"})
    pinned = evidence["pinned_inputs"]
    assert code == 0 and fake.calls == ["tree"] and pinned["contents_status"] == "not_collected"
    assert pinned["dockerfiles"] is None and pinned["external_images"] is None
    assert pinned["terraform"][0]["required_version"] is None
    assert pinned["dependency_locks"]["manifests_without_lock_file"][0]["path"] == "go.mod"


def test_unusable_setting_is_bad_config(run, tmp_path):
    code, evidence, fake = run({}, env={"GITLAB_MAX_CONTENT_FILES": "many"})
    assert code == 1 and evidence is None and fake.calls == [] and status_file(tmp_path)["code"] == "bad_config"


@pytest.mark.parametrize("text, source, user, root", [
    ("FROM a\nUSER app", "user_instruction", "app", False),
    ("FROM a\nUSER root\nRUN x\nUSER 1000:1000", "user_instruction", "1000:1000", False),  # the last one counts
    ("FROM a\nUSER app\nUSER root", "user_instruction", "root", True),
    ("FROM a\nUSER 0:1000", "user_instruction", "0:1000", True),
    ("FROM a\nUSER ROOT", "user_instruction", "ROOT", True),
    ('FROM a\nUSER "app"', "user_instruction", "app", False),
    ("FROM a\nuser app", "user_instruction", "app", False),
    ("FROM a", "base_image", None, None),  # the file does not say
    ("FROM scratch", "scratch", None, True),
    # Only the last stage is the image. A USER in a stage it does not build on says nothing about it.
    ("FROM a AS build\nUSER app\nFROM b\nCOPY --from=build /x /x", "base_image", None, None),
    ("FROM a AS base\nUSER app\nFROM base", "earlier_stage", "app", False),
    ("FROM a AS base\nUSER app\nFROM Base AS mid\nFROM mid\nUSER 0", "user_instruction", "0", True),
    ("FROM scratch AS base\nFROM base", "scratch", None, True),
    ("ARG B=base\nFROM a AS base\nUSER app\nFROM $B", "earlier_stage", "app", False),
    # Variables: an ENV or an ARG default is known, an ARG with no default is not.
    ("FROM a\nENV APP_UID=1654\nUSER $APP_UID", "user_instruction", "1654", False),
    ("FROM a\nENV U root\nUSER ${U}", "user_instruction", "root", True),
    ("FROM a\nARG U=app\nUSER $U", "user_instruction", "app", False),
    ("FROM a\nARG U\nUSER $U", "user_instruction", None, None),
    ("FROM a\nUSER ${U:-app}", "user_instruction", "app", False),
    ("FROM a\nUSER $FROM_THE_BASE_IMAGE", "user_instruction", None, None),
    ("ARG U=app\nFROM a\nUSER $U", "user_instruction", None, None),  # a global ARG is not visible in a stage
    ("ARG U=app\nFROM a\nARG U\nUSER $U", "user_instruction", "app", False),  # until the stage declares it
    ("FROM a AS base\nENV U=app\nFROM base\nUSER $U", "user_instruction", "app", False),
    ("FROM a AS base\nARG U=root\nFROM base\nUSER ${U:-app}", "user_instruction", "root", True),  # ARG carries over
    ("FROM a\nENV U=app\nARG U=root\nUSER $U", "user_instruction", None, None),  # the docs and BuildKit disagree
    ("FROM a\nENV U=app\nARG U=root\nUSER ${U:-app}", "user_instruction", None, None),
    ("FROM a\nENV U=app\nARG U\nUSER $U", "user_instruction", "app", False),
    ("FROM a\nARG U=root\nARG U\nUSER ${U:-app}", "user_instruction", "root", True),  # keeps its first value
    ("FROM a\nRUN cat <<EOF\nUSER root\nEOF\nUSER app", "user_instruction", "app", False),
    ("FROM a\n# USER root\nONBUILD USER root", "base_image", None, None),
])
def test_the_user_of_the_last_stage(text, source, user, root):
    found = ps.final_user(text)
    assert (found["source"], found["user"], found["runs_as_root"]) == (source, user, root)


def test_a_user_from_an_arg_default_is_marked():
    assert ps.final_user("FROM a\nARG U=app\nUSER $U")["resolved_from_arg_default"] is True
    assert ps.final_user("FROM a\nARG U=x\nENV U=app\nUSER $U")["resolved_from_arg_default"] is False  # ENV wins
    assert ps.final_user("FROM a\nARG U=app\nENV RUN_AS=$U\nUSER $RUN_AS")["resolved_from_arg_default"] is True
    assert ps.final_user("FROM a AS b\nARG U=app\nENV R=$U\nFROM b\nUSER $R")["resolved_from_arg_default"] is True


def test_container_users_name_the_images_that_run_as_root(run):
    files = {"api/Dockerfile": f"FROM a\nENV TOKEN={SECRET}\nUSER app", "web/Dockerfile": "FROM b\nUSER root",
             "job/Dockerfile": "FROM c"}
    code, evidence, fake = run(files)
    users = evidence["container_users"]
    assert code == 0 and SECRET not in json.dumps(evidence)
    assert users.pop("dockerfiles")[0] == {
        "path": "api/Dockerfile", "read_status": "read", "source": "user_instruction", "line": 3, "reference": "app",
        "user": "app", "runs_as_root": False, "resolved_from_arg_default": False}
    assert users == {
        "all_dockerfiles_read": True, "dockerfiles_count": 3, "non_root_count": 1, "root_count": 1,
        "user_not_known_count": 1, "root": ["web/Dockerfile"], "user_not_known": ["job/Dockerfile"]}
    assert "container_users" not in evidence["pinned_inputs"]
    assert len(fake.calls) == 1 + 3  # no file is read twice


def test_an_unread_dockerfile_leaves_the_user_counts_unknown(run):
    code, evidence, _ = run({"a/Dockerfile": "FROM a\nUSER root", "b/Dockerfile": "FROM b\nUSER app"},
                            {"b/Dockerfile": (403, {"message": "403 Forbidden"})})
    users = evidence["container_users"]
    assert code == 1 and users["all_dockerfiles_read"] is False
    assert (users["root_count"], users["non_root_count"], users["user_not_known_count"]) == (None, None, None)
    assert users["root"] == ["a/Dockerfile"] and users["user_not_known"] is None
    assert users["dockerfiles"][1]["runs_as_root"] is None


def test_container_users_without_file_contents_are_null(run):
    _, evidence, _ = run({"Dockerfile": "FROM a"}, env={"GITLAB_MAX_CONTENT_FILES": "0"})
    assert evidence["container_users"] is None


@pytest.mark.parametrize("hides", [
    'RUN echo "<<EOF" > /x', "RUN echo $((1<<N))", "RUN cat <<<EOF", "RUN bash -c 'cat <<EOF > /x \\\nfoo \\\nEOF'",
    "RUN <<END-SCRIPT\nx\nEND-SCRIPT", "RUN <<EOF.sh\nx\nEOF.sh", "RUN cat <<EOF\nno end line",
    "RUN <<EOF\ncat <<X\n  EOF\nUSER app\nEOF", "RUN <<-EOF\n\tUSER app\n\tEOF", "ONBUILD COPY <<EOF /x\nUSER app\nEOF",
    "WORKDIR C:\\\\",
])
def test_a_later_user_root_is_never_hidden(hides):
    # Compared with BuildKit 0.26.3. Each of these made a root image read as non-root.
    assert ps.final_user(f"FROM a\nUSER app\n{hides}\nUSER root")["runs_as_root"] is True


def test_a_comment_that_is_no_directive_ends_the_directives():
    assert ps.final_user("# v=1\n# escape=`\nFROM a\nUSER app\nRUN x `\nUSER root")["runs_as_root"] is True


@pytest.mark.parametrize("line, root", [
    ("USER :1000", True), ("USER +0", True), ('USER ro"ot"', True), ("USER r\\oot", True), ("USER ro\\\not", True),
    ('ARG U=0\nARG G=0\nUSER "${U}":"${G}"', True), ("ENV U=\nUSER ${U}:1000", True),
    ("ARG U=0\nUSER ${U:-${D}}", None), ("USER {{ app_user }}", None), ("USER @APP_USER@", None),
    ("USER root # switch back", None), ("USER app-1.x$", None), ("USER my_app.user-1", False), ("USER 65532:65532", False),
])
def test_only_a_plain_account_name_is_non_root(line, root):
    assert ps.final_user(f"FROM a\n{line}")["runs_as_root"] is root


def test_an_onbuild_user_makes_the_next_stage_unknown():
    text = "FROM a AS base\nUSER app\nONBUILD USER root\nFROM base"
    assert (ps.final_user(text)["source"], ps.final_user(text)["runs_as_root"]) == ("earlier_stage", None)
    assert ps.final_user(text + "\nUSER app")["runs_as_root"] is False


def test_a_base_stage_chosen_by_an_arg_is_marked():
    found = ps.final_user("ARG B=hard\nFROM a AS hard\nUSER app\nFROM ${B}")
    assert found["runs_as_root"] is False and found["resolved_from_arg_default"] is True


def test_no_dockerfile_is_not_read_as_all_non_root(run):
    _, evidence, _ = run({"main.tf": "# none"})
    assert evidence["container_users"]["dockerfiles_count"] == 0 and evidence["container_users"]["non_root_count"] == 0
