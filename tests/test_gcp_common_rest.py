"""gcp_common's helpers for the discovery fetchers: scopes, paging, locations and the not-found test. No SDK."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fetchers" / "gcp" / "_shared"))
import gcp_common  # noqa: E402

READ_ONLY = "https://www.googleapis.com/auth/cloud-platform.read-only"


class _Request:
    def __init__(self, response, seen):
        self.response, self.seen = response, seen

    def execute(self, num_retries=0):
        self.seen.append(num_retries)
        return self.response


def _pages(*pages):
    """A `request_for_page` that serves `pages` in order, with what it was asked."""
    tokens, retries = [], []

    def request_for_page(token):
        tokens.append(token)
        return _Request(pages[len(tokens) - 1], retries)

    return request_for_page, tokens, retries


def test_scopes_default_to_read_only(monkeypatch):
    monkeypatch.delenv("GCP_AUTH_SCOPES", raising=False)
    assert gcp_common.auth_scopes() == [READ_ONLY]
    assert gcp_common.auth_scopes([gcp_common.CLOUD_PLATFORM_SCOPE]) == [gcp_common.CLOUD_PLATFORM_SCOPE]


@pytest.mark.parametrize("value, expected", [
    ("cloud-platform", ["https://www.googleapis.com/auth/cloud-platform"]),
    ("compute.readonly, https://www.googleapis.com/auth/run.readonly",
     ["https://www.googleapis.com/auth/compute.readonly", "https://www.googleapis.com/auth/run.readonly"]),
    ("  ", [READ_ONLY]),
])
def test_the_operator_can_override_every_fetchers_scopes(monkeypatch, value, expected):
    monkeypatch.setenv("GCP_AUTH_SCOPES", value)
    assert gcp_common.auth_scopes() == expected
    if value.strip():
        assert gcp_common.auth_scopes([gcp_common.CLOUD_PLATFORM_SCOPE]) == expected


def test_list_all_follows_the_page_token_to_the_end():
    request_for_page, tokens, retries = _pages(
        {"topics": [{"name": "a"}], "nextPageToken": "t2"}, {"topics": [{"name": "b"}], "nextPageToken": "t3"}, {},
    )
    assert gcp_common.list_all(request_for_page, "topics") == [{"name": "a"}, {"name": "b"}]
    assert tokens == [None, "t2", "t3"]
    assert retries == [gcp_common.API_RETRIES] * 3


def test_list_all_reads_an_empty_or_missing_list_as_no_items():
    assert gcp_common.list_all(_pages({"topics": None})[0], "topics") == []
    assert gcp_common.list_all(_pages(None)[0], "topics") == []


class _Locations:
    def __init__(self, locations):
        self.locations = locations

    def list(self, name, pageToken):
        assert name == "projects/proj-a"
        return _Request({"locations": self.locations}, [])


def test_location_ids_are_sorted_and_fall_back_to_the_name():
    locations = _Locations([{"locationId": "us-east4"}, {"name": "projects/proj-a/locations/us"}, {"locationId": "global"}])
    assert gcp_common.location_ids(locations, "proj-a") == ["global", "us", "us-east4"]


def test_a_location_with_no_id_or_name_is_not_dropped_silently():
    with pytest.raises(gcp_common.IncompleteList):
        gcp_common.location_ids(_Locations([{"locationId": "us-east4"}, {"displayName": "?"}]), "proj-a")


def test_list_all_stops_on_a_repeated_page_token_and_on_a_map_of_items():
    request_for_page, _tokens, _retries = _pages(
        {"topics": [{"name": "a"}], "nextPageToken": "t2"}, {"topics": [{"name": "a"}], "nextPageToken": "t2"},
        {"topics": [{"name": "a"}], "nextPageToken": "t2"})
    with pytest.raises(gcp_common.IncompleteList, match="twice"):
        gcp_common.list_all(request_for_page, "topics")
    with pytest.raises(TypeError, match="its own pager"):
        gcp_common.list_all(_pages({"items": {"zones/us-east4-a": {"disks": []}}})[0], "items")


SCOPE_REFUSED = '<HttpError 403 when requesting https://x returned "Request had insufficient authentication scopes.". Details: "[{\'reason\': \'ACCESS_TOKEN_SCOPE_INSUFFICIENT\'}]">'
QUOTA_PROJECT = '<HttpError 403 when requesting https://x returned "Caller does not have required permission to use project tools.". Details: "[{\'reason\': \'USER_PROJECT_DENIED\'}]">'
API_OFF = '<HttpError 403 when requesting https://x returned "Example API has not been used in project 1 before or it is disabled.". Details: "[{\'reason\': \'SERVICE_DISABLED\'}]">'
IAM_DENIED = '<HttpError 403 when requesting https://x returned "Permission \'a.b.list\' denied on resource \'organizations/1\'.". Details: "[{\'reason\': \'IAM_PERMISSION_DENIED\'}]">'


@pytest.mark.parametrize("message, expected", [
    (IAM_DENIED, True), (SCOPE_REFUSED, False), (QUOTA_PROJECT, False), (API_OFF, False),
])
def test_only_an_iam_denial_is_a_read_we_are_not_granted(message, expected):
    assert gcp_common.access_denied(_ApiError(message, status_code=403)) is expected
    assert gcp_common.access_denied(RuntimeError(message)) is expected


def test_the_failure_code_comes_from_the_status_the_api_sent():
    collector = gcp_common.Collector(__import__("logging").getLogger("test"))
    collector.record("iap.getIamPolicy", _ApiError(
        "Permission denied on resource '//iap.googleapis.com/projects/140112345678/iap_web'", status_code=403))
    assert collector.failure_report()[1] == "not_authorized"
    assert gcp_common._failure_code({"type": "HttpError", "message": "backend error for projects/840300112233"}) == "internal_error"
    assert gcp_common._failure_code({"type": "HttpError", "message": "Resource was not found"}, 404) == "bad_config"


def test_a_scope_override_is_written_into_the_evidence(monkeypatch):
    collector = gcp_common.Collector(__import__("logging").getLogger("test"))
    kwargs = dict(project="p", project_source="target", collector=collector, results={}, summary={})
    monkeypatch.delenv("GCP_AUTH_SCOPES", raising=False)
    assert "auth_scopes_override" not in gcp_common.build_payload(**kwargs)["metadata"]
    monkeypatch.setenv("GCP_AUTH_SCOPES", "cloud-platform")
    assert gcp_common.build_payload(**kwargs)["metadata"]["auth_scopes_override"] == [gcp_common.CLOUD_PLATFORM_SCOPE]


def test_list_all_refuses_a_page_that_left_locations_out():
    for key in ("unreachable", "unreachableLocations"):
        request_for_page, _tokens, _retries = _pages({"services": [{"name": "a"}], key: ["projects/p/locations/us-east4"]})
        with pytest.raises(gcp_common.IncompleteList, match="us-east4"):
            gcp_common.list_all(request_for_page, "services")
    assert gcp_common._failure_code({"type": "IncompleteList", "message": "the list left out unreachable locations: x"}) \
        == "target_unreachable"


def test_execute_uses_the_shared_retries():
    seen = []
    assert gcp_common.execute(_Request({"ok": True}, seen)) == {"ok": True}
    assert seen == [gcp_common.API_RETRIES]


class _ApiError(Exception):
    def __init__(self, message, **attrs):
        super().__init__(message)
        self.__dict__.update(attrs)


URL_WITH_NUMBERS = "https://iap.googleapis.com/v1/projects/403404429401/iap_web:getIamPolicy"


def test_a_status_in_the_request_url_is_not_read_as_the_error():
    denied = _ApiError(f'<HttpError 403 when requesting {URL_WITH_NUMBERS} returned "denied">', status_code=403)
    missing = _ApiError(f'<HttpError 404 when requesting {URL_WITH_NUMBERS} returned "missing">', status_code=404)
    broken = RuntimeError(f"<HttpError 500 when requesting {URL_WITH_NUMBERS} returned \"backend error\">")
    assert (gcp_common.access_denied(denied), gcp_common.not_found(denied)) == (True, False)
    assert (gcp_common.access_denied(missing), gcp_common.not_found(missing)) == (False, True)
    assert (gcp_common.access_denied(broken), gcp_common.not_found(broken)) == (False, False)
    assert gcp_common._failure_code({"type": "HttpError", "message": str(broken)}) == "internal_error"
    assert gcp_common._failure_code({"type": "HttpError", "message": str(denied)}) == "not_authorized"


def test_api_core_errors_are_read_by_their_code():
    assert gcp_common.not_found(_ApiError("no such key ring", code=404)) is True
    assert gcp_common.access_denied(_ApiError("404 pages were denied", code=403)) is True
    assert gcp_common.not_found(_ApiError("404 pages were denied", code=403)) is False


@pytest.mark.parametrize("exc, expected", [
    (RuntimeError('<HttpError 404 when requesting https://x returned "Resource was not found">'), True),
    (type("NotFound", (Exception,), {})("no such policy"), True),
    (RuntimeError("status: NOT_FOUND"), True),
    (RuntimeError('<HttpError 403 when requesting https://x returned "Permission denied">'), False),
])
def test_not_found(exc, expected):
    assert gcp_common.not_found(exc) is expected
