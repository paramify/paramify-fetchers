"""Unit tests for fetchers/zendesk/help_center_category/fetcher.py."""

import importlib.util
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

FETCHER_PATH = Path(__file__).resolve().parents[1] / "fetchers" / "zendesk" / "help_center_category" / "fetcher.py"
spec = importlib.util.spec_from_file_location("zendesk_help_center_category_fetcher", FETCHER_PATH)
mod = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(mod)


def test_resolve_category_url():
    origin, locale, cat_id = mod.resolve_category(
        "https://support.example.com/hc/en-us/categories/12345-Release-Notes", "", "",
    )
    assert (origin, locale, cat_id) == ("https://support.example.com", "en-us", "12345")


def test_resolve_category_bare_id():
    origin, locale, cat_id = mod.resolve_category("12345", "https://support.example.com", "FR")
    assert (origin, locale, cat_id) == ("https://support.example.com", "fr", "12345")


def test_resolve_category_rejects_section_url():
    with pytest.raises(mod.CollectionError) as exc:
        mod.resolve_category("https://support.example.com/hc/en-us/sections/12345-Foo", "", "")
    assert exc.value.code == "bad_config"


def test_parse_freshness_window():
    assert mod.parse_freshness_window("") == 30
    assert mod.parse_freshness_window("14") == 14
    for bad in ("0", "-5", "abc"):
        with pytest.raises(mod.CollectionError) as exc:
            mod.parse_freshness_window(bad)
        assert exc.value.code == "bad_config"


def test_collect_happy_path_and_summary_documented(assert_summary_documented):
    origin = "https://support.example.com"
    responses = {
        f"{origin}/api/v2/help_center/en-us/categories/99.json": {
            "category": {"id": 99, "name": "Release Notes", "html_url": f"{origin}/hc/en-us/categories/99"}
        },
        f"{origin}/api/v2/help_center/en-us/categories/99/sections.json?per_page=100": {
            "count": 2,
            "next_page": None,
            "sections": [
                {"id": 10, "name": "December 2026"},
                {"id": 11, "name": "November 2026"},
            ],
        },
        f"{origin}/api/v2/help_center/en-us/categories/99/articles.json?per_page=100&sort_by=created_at&sort_order=desc": {
            "count": 3,
            "next_page": None,
            "articles": [
                {
                    "id": 1, "title": "1.2.0", "html_url": f"{origin}/hc/en-us/articles/1",
                    "created_at": "2026-12-10T00:00:00Z", "updated_at": "2026-12-12T00:00:00Z",
                    "draft": False, "section_id": 10, "user_segment_id": None, "body": "<p>New release</p>",
                },
                {
                    "id": 2, "title": "1.1.0", "html_url": f"{origin}/hc/en-us/articles/2",
                    "created_at": "2026-10-01T00:00:00Z", "updated_at": "2026-12-15T00:00:00Z",
                    "draft": False, "section_id": 11, "user_segment_id": None, "body": "<p>Older</p>",
                },
                {
                    "id": 3, "title": "Draft", "html_url": f"{origin}/hc/en-us/articles/3",
                    "created_at": "2026-12-18T00:00:00Z", "updated_at": "2026-12-18T00:00:00Z",
                    "draft": True, "section_id": 10, "user_segment_id": None, "body": "<p>WIP</p>",
                },
            ],
        },
    }

    def fake_get_json(_session, url, _verify):
        return responses[url]

    record = {
        "collected_at": "2026-12-18T00:00:00Z",
        "target_name": "release-notes",
        "category_url": f"{origin}/hc/en-us/categories/99-Release-Notes",
        "help_center": origin,
        "locale": "en-us",
        "anonymous": True,
    }
    with patch.object(mod, "get_json", side_effect=fake_get_json):
        result = mod.collect(record, origin, "en-us", "99", True, 30)

    assert_summary_documented("zendesk/help_center_category", result["summary"])
    assert result["metadata"] == {"partial_failure": False, "api_failures": []}
    assert result["newest_article"]["title"] == "1.2.0"
    assert result["newest_article"]["section_name"] == "December 2026"
    s = result["summary"]
    assert s["section_count"] == 2
    assert s["article_count"] == 2  # draft excluded
    assert s["reported_count"] == 3
    assert s["articles_created_in_window"] == 1
    assert s["articles_updated_in_window"] == 2
    assert s["days_since_last_created"] == 8
    assert s["days_since_last_update"] == 3
    assert s["all_user_segments_everyone"] is True
    assert "text" not in result["articles"][0]
    assert result["articles"][0]["text_length"] == len("New release")

    articles_url = next(url for url in responses if "/articles.json" in url)
    responses[articles_url]["articles"][0]["created_at"] = "2026-12-19T00:00:00Z"
    responses[articles_url]["articles"][0]["updated_at"] = "2026-12-19T00:00:00Z"
    with patch.object(mod, "get_json", side_effect=fake_get_json):
        future = mod.collect(record, origin, "en-us", "99", True, 30, include_text=True)
    assert future["articles"][0]["text"] == "New release"
    assert future["summary"]["article_count"] == 2
    assert future["summary"]["articles_created_in_window"] == 0
    assert future["summary"]["articles_updated_in_window"] == 1
    assert future["newest_article"]["title"] == "1.1.0"
    assert future["summary"]["days_since_last_created"] == 78


def test_list_paginated_count_mismatch():
    fake_session = MagicMock()
    with patch.object(mod, "get_json", return_value={"articles": [{"id": 1}], "count": 5, "next_page": None}):
        with pytest.raises(mod.CollectionError) as exc:
            mod.list_paginated(fake_session, "https://support.example.com/a", "articles", "https://support.example.com", True)
    assert exc.value.kind == "count_mismatch"
