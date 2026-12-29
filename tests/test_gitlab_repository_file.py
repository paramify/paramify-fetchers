"""Tests for fetchers/gitlab/repository_file/fetcher.py."""

from __future__ import annotations

import base64
import importlib.util
import json
from pathlib import Path

import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER_PATH = REPO_ROOT / "fetchers" / "gitlab" / "repository_file" / "fetcher.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("gitlab_repository_file", FETCHER_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _FakeResponse:
    def __init__(self, status_code: int, body=None, text: str = ""):
        self.status_code = status_code
        self._body = body
        self.text = text

    def json(self):
        return self._body


def _gitlab_file_response(file_path: str, content: str, ref: str = "main") -> _FakeResponse:
    encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
    return _FakeResponse(
        200,
        {
            "file_name": Path(file_path).name,
            "file_path": file_path,
            "ref": ref,
            "commit_id": "abc123",
            "last_commit_id": "def456",
            "blob_id": "blob789",
            "content_sha256": "deadbeef",
            "content": encoded,
        },
    )


def test_main_fetches_yaml_and_documents_summary(monkeypatch, tmp_path, assert_summary_documented):
    mod = _load_module()
    yaml_body = (
        "app:\n"
        "  containers:\n"
        "    app:\n"
        "      env:\n"
        "      - name: ALLOWED_REGISTRIES\n"
        '        value: "registry.example.com,ghcr.io"\n'
    )
    seen = {}

    def fake_get(url, headers=None, params=None, timeout=None):
        seen["url"] = url
        seen["headers"] = headers
        seen["params"] = params
        return _gitlab_file_response("prod/values.yaml", yaml_body)

    monkeypatch.setattr(mod.requests, "get", fake_get)
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("GITLAB_TARGET_NAME", "registry-allowlist")
    monkeypatch.setenv("GITLAB_URL", "https://gitlab.example.com")
    monkeypatch.setenv("GITLAB_API_TOKEN", "secret-token")
    monkeypatch.setenv("GITLAB_PROJECT_ID", "group/project")
    monkeypatch.setenv("GITLAB_FILE_PATH", "/prod/values.yaml")
    monkeypatch.setenv("GITLAB_BRANCH", "main")
    monkeypatch.delenv("GITLAB_REDACT_KEYS", raising=False)

    assert mod.main() == 0
    assert seen["url"] == (
        "https://gitlab.example.com/api/v4/projects/group%2Fproject"
        "/repository/files/prod%2Fvalues.yaml"
    )
    assert seen["headers"]["PRIVATE-TOKEN"] == "secret-token"
    assert seen["params"] == {"ref": "main"}

    out_file = tmp_path / "gitlab_repository_file_registry-allowlist_prod_values_yaml.json"
    evidence = json.loads(out_file.read_text())
    assert evidence["file_path"] == "prod/values.yaml"
    assert evidence["last_commit_id"] == "def456"
    assert evidence["content_parsed"]["app"]["containers"]["app"]["env"][0]["value"] == (
        "registry.example.com,ghcr.io"
    )
    assert evidence["summary"] == {
        "file_found": True,
        "size_bytes": len(yaml_body.encode("utf-8")),
        "line_count": 6,
        "parsed_format": "yaml",
        "parse_succeeded": True,
        "redacted_fields": 0,
    }
    assert evidence["metadata"] == {"partial_failure": False, "api_failures": []}
    assert evidence["content_raw"] == yaml_body
    assert "content_raw_status" not in evidence
    assert_summary_documented("gitlab/repository_file", evidence["summary"])


def test_redact_keys_scrubs_parsed_values_and_withholds_raw(monkeypatch, tmp_path):
    mod = _load_module()
    yaml_body = (
        "configmaps:\n"
        "  service:\n"
        "    data:\n"
        "      MAIL_HOST: smtp.example.com\n"
        "      MAIL_USER: mail-user-example\n"
        "secrets:\n"
        "  service:\n"
        "    data:\n"
        "      APP_CLIENT_SECRET: super-secret-app\n"
        "      SIGNING_KEY: |\n"
        "        -----" + "BEGIN " + "PRIVATE KEY" + "-----\n"
        "        SUPERSECRETKEYLINE\n"
        "        -----" + "END " + "PRIVATE KEY" + "-----\n"
        "app:\n"
        "  env:\n"
        "  - name: ALLOWED_REGISTRIES\n"
        '    value: "registry.example.com,ghcr.io"\n'
        "  - name: APP_API_TOKEN\n"
        '    value: "tok-secret-999"\n'
        "service:\n"
        "  database:\n"
        "    username: pgadmin_real\n"
        "    password: pg_password_real\n"
    )
    monkeypatch.setattr(
        mod.requests,
        "get",
        lambda *a, **kw: _gitlab_file_response("prod/values.yaml", yaml_body),
    )
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("GITLAB_TARGET_NAME", "registry-allowlist")
    monkeypatch.setenv("GITLAB_URL", "https://gitlab.example.com")
    monkeypatch.setenv("GITLAB_API_TOKEN", "secret-token")
    monkeypatch.setenv("GITLAB_PROJECT_ID", "group/project")
    monkeypatch.setenv("GITLAB_FILE_PATH", "prod/values.yaml")
    monkeypatch.setenv("GITLAB_REDACT_KEYS", "MAIL_USER,secrets,password,username,*_SECRET,*_TOKEN,*_KEY")

    assert mod.main() == 0
    out_file = tmp_path / "gitlab_repository_file_registry-allowlist_prod_values_yaml.json"
    serialized = out_file.read_text()

    for leaked in (
        "mail-user-example",
        "super-secret-app",
        "SUPERSECRETKEYLINE",
        "tok-secret-999",
        "pgadmin_real",
        "pg_password_real",
    ):
        assert leaked not in serialized

    evidence = json.loads(serialized)
    assert evidence["content_parsed"]["configmaps"]["service"]["data"]["MAIL_HOST"] == (
        "smtp.example.com"
    )
    assert evidence["content_parsed"]["configmaps"]["service"]["data"]["MAIL_USER"] == "[REDACTED]"
    assert evidence["content_parsed"]["secrets"]["service"]["data"]["APP_CLIENT_SECRET"] == "[REDACTED]"
    assert evidence["content_parsed"]["secrets"]["service"]["data"]["SIGNING_KEY"] == "[REDACTED]"
    assert evidence["content_parsed"]["app"]["env"][0]["value"] == "registry.example.com,ghcr.io"
    assert evidence["content_parsed"]["app"]["env"][1]["value"] == "[REDACTED]"
    assert evidence["content_parsed"]["service"]["database"]["username"] == "[REDACTED]"
    assert evidence["content_parsed"]["service"]["database"]["password"] == "[REDACTED]"
    assert evidence["summary"]["redacted_fields"] == 6
    assert "MAIL_USER" in evidence["redacted_keys"]
    assert evidence["content_raw"] is None
    assert evidence["content_raw_status"] == "withheld_by_setting"
    assert evidence["unmatched_redact_keys"] == []


def test_parse_content_handles_multidoc_yaml_json_and_text():
    mod = _load_module()

    fmt, parsed, ok, err = mod.parse_content("k8s/netpol.yaml", "kind: NetworkPolicy\n---\nkind: NetworkPolicy\n")
    assert (fmt, ok, err) == ("yaml", True, None)
    assert len(parsed) == 2

    fmt, parsed, ok, err = mod.parse_content("policy.json", '{"Version": "2012-10-17"}')
    assert (fmt, parsed, ok, err) == ("json", {"Version": "2012-10-17"}, True, None)

    fmt, parsed, ok, err = mod.parse_content("prod/iam.tf", 'resource "aws_iam_role" "r" {}\n')
    assert (fmt, parsed, ok, err) == ("text", None, None, None)

    fmt, parsed, ok, err = mod.parse_content("bad.yaml", "a: [unclosed")
    assert (fmt, parsed, ok) == ("yaml", None, False)
    assert err


def test_404_writes_evidence_and_reports_bad_config(monkeypatch, tmp_path):
    mod = _load_module()
    status_file = tmp_path / "status.json"

    monkeypatch.setattr(mod.requests, "get", lambda *a, **kw: _FakeResponse(404, text='{"message":"404 File Not Found"}'))
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(status_file))
    monkeypatch.setenv("GITLAB_TARGET_NAME", "missing-file")
    monkeypatch.setenv("GITLAB_URL", "https://gitlab.example.com")
    monkeypatch.setenv("GITLAB_API_TOKEN", "secret-token")
    monkeypatch.setenv("GITLAB_PROJECT_ID", "group/project")
    monkeypatch.setenv("GITLAB_FILE_PATH", "nope.yaml")

    assert mod.main() == 1
    evidence = json.loads((tmp_path / "gitlab_repository_file_missing-file_nope_yaml.json").read_text())
    assert evidence["summary"]["file_found"] is False
    assert evidence["metadata"]["partial_failure"] is True
    assert evidence["metadata"]["api_failures"][0]["type"] == "HTTP404"

    status = json.loads(status_file.read_text())
    assert status["code"] == "bad_config"
    assert "nope.yaml" in status["error"]


def test_network_error_writes_evidence_and_reports_unreachable(monkeypatch, tmp_path):
    mod = _load_module()
    status_file = tmp_path / "status.json"

    def boom(*a, **kw):
        raise requests.ConnectionError("dns failure")

    monkeypatch.setattr(mod.requests, "get", boom)
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(status_file))
    monkeypatch.setenv("GITLAB_TARGET_NAME", "unreachable")
    monkeypatch.setenv("GITLAB_URL", "https://gitlab.invalid")
    monkeypatch.setenv("GITLAB_API_TOKEN", "fake")
    monkeypatch.setenv("GITLAB_PROJECT_ID", "group/project")
    monkeypatch.setenv("GITLAB_FILE_PATH", "prod/values.yaml")

    assert mod.main() == 1
    status = json.loads(status_file.read_text())
    assert status["code"] == "target_unreachable"
    assert "dns failure" in status["error"]


def _fetch(monkeypatch, mod, path, body, patterns):
    monkeypatch.setattr(mod.requests, "get", lambda *a, **kw: _gitlab_file_response(path, body))
    payload, code = mod.fetch_repository_file(
        "https://gitlab.example.com", "token", "group/project", path, "main", patterns
    )
    assert code is None
    return payload


def test_redaction_covers_inline_json_and_yaml_lists(monkeypatch):
    mod = _load_module()
    payload = _fetch(monkeypatch, mod, "app.json", '{"password": "inline-secret", "host": "db"}', ["password"])
    assert "inline-secret" not in json.dumps(payload)
    assert payload["content_parsed"]["host"] == "db"

    body = "secrets:\n- first-secret\n- second-secret\nhost: db\n"
    payload = _fetch(monkeypatch, mod, "app.yaml", body, ["secrets"])
    assert "first-secret" not in json.dumps(payload)
    assert "second-secret" not in json.dumps(payload)
    assert payload["content_parsed"]["host"] == "db"

    body = "kind: A\n---\nconfig: {password: flow-secret}\n"
    payload = _fetch(monkeypatch, mod, "app.yaml", body, ["password"])
    assert "flow-secret" not in json.dumps(payload)
    assert len(payload["content_parsed"]) == 2


def test_parse_error_does_not_quote_a_redacted_file(monkeypatch):
    mod = _load_module()
    payload = _fetch(monkeypatch, mod, "app.yaml", "password: hidden-value: oops\n", ["password"])
    assert payload["summary"]["parse_succeeded"] is False
    assert "hidden-value" not in json.dumps(payload)


def test_additional_files_share_one_evidence_file(monkeypatch, tmp_path, assert_summary_documented):
    mod = _load_module()
    seen = []

    def fake_get(url, headers=None, params=None, timeout=None):
        seen.append(url.rsplit("/", 1)[1])
        if url.endswith("missing.yaml"):
            return _FakeResponse(404, text="missing")
        return _gitlab_file_response(seen[-1], "a: 1\n")

    monkeypatch.setattr(mod.requests, "get", fake_get)
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("GITLAB_TARGET_NAME", "bundle")
    monkeypatch.setenv("GITLAB_URL", "https://gitlab.example.com")
    monkeypatch.setenv("GITLAB_API_TOKEN", "token")
    monkeypatch.setenv("GITLAB_PROJECT_ID", "group/project")
    monkeypatch.setenv("GITLAB_FILE_PATH", "one.yaml")
    monkeypatch.setenv("GITLAB_ADDITIONAL_FILE_PATHS", "two.yaml")
    monkeypatch.delenv("GITLAB_REDACT_KEYS", raising=False)

    assert mod.main() == 0
    assert seen == ["one.yaml", "two.yaml"]
    out = tmp_path / "gitlab_repository_file_bundle_one_yaml.json"
    evidence = json.loads(out.read_text())
    assert [item["file_path"] for item in evidence["files"]] == ["one.yaml", "two.yaml"]
    assert evidence["summary"]["line_count"] == 2
    assert_summary_documented("gitlab/repository_file", evidence["summary"])

    monkeypatch.setenv("GITLAB_ADDITIONAL_FILE_PATHS", "missing.yaml")
    assert mod.main() == 1
    evidence = json.loads(out.read_text())
    assert evidence["summary"]["file_found"] is False
    assert evidence["metadata"]["partial_failure"] is True


PATTERNS = ["*password*", "*secret*", "*token*", "*_key"]


@pytest.mark.parametrize("text", [
    "DB_PASSWORD=hidden-one",
    "db.host=example\ndb.password=hidden-one\n",
    "export DB_PASSWORD=hidden-one",
    "ENV DB_PASSWORD=hidden-one",
    "# password: hidden-one",
    "app --password=hidden-one --port=1",
    'config = {"password": "hidden-one"}',
    '{"password": "hidden-one", "host": "db"}',
    "private_key = <<EOF\nhidden-one\nEOF\n",
    'private_key="first\nhidden-one"\n',
    "secrets:\n  inner: hidden-one\n",
    "- name: API_TOKEN\n  value: hidden-one\n",
])
def test_secrets_written_inside_strings_are_redacted(monkeypatch, text):
    mod = _load_module()
    body = json.dumps({"environment": [text], "host": "db"})
    payload = _fetch(monkeypatch, mod, "app.json", body, PATTERNS)
    assert "hidden-one" not in json.dumps(payload)
    assert payload["content_parsed"]["host"] == "db"
    assert payload["redacted_keys"] and payload["summary"]["redacted_fields"] == 1


def test_text_around_a_redacted_string_line_stays(monkeypatch):
    mod = _load_module()
    body = "data:\n  app.properties: |\n    db.host=example\n    db.password=hidden-one\n    db.port=5432\n"
    payload = _fetch(monkeypatch, mod, "app.yaml", body, PATTERNS)
    text = payload["content_parsed"]["data"]["app.properties"]
    assert "db.host=example" in text and "db.port=5432" in text and "hidden-one" not in text


def test_argument_after_a_matching_flag_is_redacted(monkeypatch):
    mod = _load_module()
    payload = _fetch(monkeypatch, mod, "app.json", json.dumps({"args": ["--password", "hidden-one"]}), PATTERNS)
    assert payload["content_parsed"]["args"] == ["--password", "[REDACTED]"]


@pytest.mark.parametrize("path, body", [
    (".env", "export DB_PASSWORD=hidden-one\n"),
    ("Dockerfile", "ENV DB_PASSWORD=hidden-one\n"),
    ("main.tf", "private_key = <<EOF\nhidden-one\nEOF\n"),
    ("app.yaml", "# password: hidden-one\nhost: db\n"),
])
def test_raw_text_is_withheld_when_redacting(monkeypatch, path, body):
    mod = _load_module()
    payload = _fetch(monkeypatch, mod, path, body, PATTERNS)
    assert "hidden-one" not in json.dumps(payload)
    assert (payload["content_raw"], payload["content_raw_status"]) == (None, "withheld_by_setting")
    assert payload["commit_id"] == "abc123" and payload["content_sha256"] == "deadbeef"
