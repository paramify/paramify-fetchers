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


def test_location_ids_are_sorted_and_skip_entries_without_an_id():
    class Locations:
        def list(self, name, pageToken):
            assert name == "projects/proj-a"
            return _Request({"locations": [{"locationId": "us-east4"}, {"name": "x"}, {"locationId": "global"}]}, [])

    assert gcp_common.location_ids(Locations(), "proj-a") == ["global", "us-east4"]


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
