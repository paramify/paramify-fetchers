#!/usr/bin/env python3
"""The public articles across all sections of one Zendesk Help Center category, read anonymously."""

import hashlib
import json
import logging
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests
from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))

from fetcher_status import report_failure  # noqa: E402
from html_text import html_to_text  # noqa: E402

NAME = "zendesk_help_center_category"
VERSION = "0.1.0"
logger = logging.getLogger(NAME)

REQUEST_TIMEOUT = 30
MAX_REDIRECTS = 5
PER_PAGE = 100
MAX_PAGES = 100
DEFAULT_FRESHNESS_WINDOW_DAYS = 30
USER_AGENT = f"paramify-fetchers {NAME}/{VERSION}"
HTTP_CODES = {401: "auth_failed", 403: "not_authorized", 429: "rate_limited"}
CATEGORY_PATH = re.compile(r"^/hc/(?P<locale>[A-Za-z]{2,3}(?:-[A-Za-z0-9]+)*)/categories/(?P<id>\d+)")

CATEGORY_FIELDS = ["id", "name", "html_url", "created_at", "updated_at", "locale", "outdated"]
SECTION_FIELDS = ["id", "name", "html_url", "created_at", "updated_at", "position", "outdated"]
ARTICLE_FIELDS = [
    "id", "title", "html_url", "created_at", "updated_at", "edited_at",
    "draft", "promoted", "position", "label_names", "locale", "outdated",
    "author_id", "section_id", "user_segment_id",
]


class CollectionError(Exception):
    """A failure that ends the invocation: `kind` for the ledger, `code` for the contract."""

    def __init__(self, message: str, kind: str, code: str = "target_unreachable") -> None:
        super().__init__(message)
        self.kind = kind
        self.code = code


def current_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def env(name: str) -> str:
    return os.environ.get(name, "").strip()


def parse_freshness_window(raw: str) -> int:
    if not raw:
        return DEFAULT_FRESHNESS_WINDOW_DAYS
    try:
        value = int(raw)
    except ValueError as exc:
        raise CollectionError(
            f"ZENDESK_FRESHNESS_WINDOW_DAYS must be a positive integer; got {raw!r}",
            "bad_config", "bad_config",
        ) from exc
    if value <= 0:
        raise CollectionError(
            f"ZENDESK_FRESHNESS_WINDOW_DAYS must be a positive integer; got {value}",
            "bad_config", "bad_config",
        )
    return value


def resolve_category(category_url: str, base_url: str, locale: str) -> Tuple[str, str, str]:
    """(origin, locale, category id) from a category URL, or from a bare id plus base_url."""
    if category_url.isdigit():
        parsed = urlparse(base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise CollectionError(
                "ZENDESK_CATEGORY_URL is a bare category id, so ZENDESK_BASE_URL must be an http(s) URL; "
                f"got {base_url!r}", "bad_url", "bad_config",
            )
        return f"{parsed.scheme}://{parsed.netloc}", (locale or "en-us").lower(), category_url
    parsed = urlparse(category_url)
    match = CATEGORY_PATH.match(parsed.path)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or not match:
        raise CollectionError(
            "ZENDESK_CATEGORY_URL is not a Help Center category URL "
            "(https://<host>/hc/<locale>/categories/<id>…) or a bare category id: "
            f"{category_url!r}", "bad_url", "bad_config",
        )
    return f"{parsed.scheme}://{parsed.netloc}", match.group("locale").lower(), match.group("id")


def _session() -> requests.Session:
    session = requests.Session()
    session.max_redirects = MAX_REDIRECTS
    session.headers["User-Agent"] = USER_AGENT
    return session


def get_json(session: requests.Session, url: str, verify_ssl: bool) -> Dict[str, Any]:
    try:
        response = session.get(
            url, headers={"Accept": "application/json"}, timeout=REQUEST_TIMEOUT, verify=verify_ssl,
        )
    except requests.exceptions.RequestException as exc:
        raise CollectionError(f"GET {url} failed: {type(exc).__name__}: {exc}", "network_error") from exc
    if response.status_code != 200:
        raise CollectionError(
            f"GET {url} returned HTTP {response.status_code} (expected 200); body starts: {response.text[:200]!r}",
            "http_error", HTTP_CODES.get(response.status_code, "target_unreachable"),
        )
    try:
        document = response.json()
    except ValueError as exc:
        raise CollectionError(f"GET {url} did not return JSON", "invalid_json") from exc
    if not isinstance(document, dict):
        raise CollectionError(f"GET {url} returned JSON that is not an object", "unexpected_shape")
    return document


def list_paginated(
    session: requests.Session, url: str, list_key: str, origin: str, verify_ssl: bool,
) -> Tuple[List[Dict[str, Any]], int]:
    """Every page via next_page. Fails unless the collected count equals the API's own `count`."""
    items: List[Dict[str, Any]] = []
    reported: Optional[int] = None
    seen = set()
    next_url: Optional[str] = url
    while next_url:
        if next_url in seen or len(seen) >= MAX_PAGES:
            raise CollectionError(f"pagination did not end after {len(seen)} page(s) at {next_url}", "pagination")
        if not next_url.startswith(origin + "/"):
            raise CollectionError(f"next_page points off the help center: {next_url!r}", "pagination")
        seen.add(next_url)
        page = get_json(session, next_url, verify_ssl)
        if not isinstance(page.get(list_key), list) or not isinstance(page.get("count"), int):
            raise CollectionError(
                f"GET {next_url} has no `{list_key}` list and integer `count`", "unexpected_shape",
            )
        items.extend(page[list_key])
        reported = page["count"]
        next_url = page.get("next_page")
    if reported is None or len(items) != reported:
        raise CollectionError(
            f"collected {len(items)} {list_key} item(s) but the API reported count={reported}",
            "count_mismatch",
        )
    return items, reported


def _parse_time(value: Any) -> Optional[datetime]:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else None


def article_record(article: Dict[str, Any], section_names: Dict[Any, str], include_text: bool = False) -> Dict[str, Any]:
    body = article.get("body") or ""
    text, _ = html_to_text(body) if body else ("", None)
    record = {
        **{field: article.get(field) for field in ARTICLE_FIELDS},
        "section_name": section_names.get(article.get("section_id")),
        "text_length": len(text),
        "text_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
    }
    if include_text:
        record["text"] = text
    return record


def collect(
    record: Dict[str, Any],
    origin: str,
    locale: str,
    category_id: str,
    verify_ssl: bool,
    freshness_window_days: int,
    include_text: bool = False,
) -> Dict[str, Any]:
    session = _session()
    base = f"{origin}/api/v2/help_center/{locale}/categories/{category_id}"

    category = get_json(session, f"{base}.json", verify_ssl).get("category")
    if not isinstance(category, dict):
        raise CollectionError(f"GET {base}.json has no `category` object", "unexpected_shape")

    raw_sections, _ = list_paginated(
        session, f"{base}/sections.json?per_page={PER_PAGE}", "sections", origin, verify_ssl,
    )
    sections = [{field: s.get(field) for field in SECTION_FIELDS} for s in raw_sections]
    section_names = {s.get("id"): s.get("name") for s in raw_sections if s.get("name")}

    raw_articles, reported = list_paginated(
        session,
        f"{base}/articles.json?per_page={PER_PAGE}&sort_by=created_at&sort_order=desc",
        "articles",
        origin,
        verify_ssl,
    )
    published = [a for a in raw_articles if not a.get("draft")]
    articles = [article_record(a, section_names, include_text) for a in published]

    collected = _parse_time(record["collected_at"])
    assert collected is not None

    def dated(field: str) -> List[Tuple[Dict[str, Any], datetime]]:
        pairs = [(a, _parse_time(a[field])) for a in articles]
        # A date after the collection time says nothing about freshness.
        return [(a, dt) for a, dt in pairs if dt is not None and dt <= collected]

    created_pairs = dated("created_at")
    updated_pairs = dated("updated_at")

    newest_created_article, newest_created_dt = (
        max(created_pairs, key=lambda pair: pair[1]) if created_pairs else (None, None)
    )
    newest_updated_dt = max((dt for _, dt in updated_pairs), default=None)

    days_since_created = (
        max(0, int((collected - newest_created_dt).total_seconds() // 86400))
        if newest_created_dt
        else None
    )
    days_since_updated = (
        max(0, int((collected - newest_updated_dt).total_seconds() // 86400))
        if newest_updated_dt
        else None
    )

    window_seconds = freshness_window_days * 86400
    created_in_window = sum(
        1 for _, dt in created_pairs if (collected - dt).total_seconds() <= window_seconds
    )
    updated_in_window = sum(
        1 for _, dt in updated_pairs if (collected - dt).total_seconds() <= window_seconds
    )

    summary = {
        "freshness_window_days": freshness_window_days,
        "section_count": len(sections),
        "article_count": len(articles),
        "reported_count": reported,
        "all_user_segments_everyone": (
            all(a["user_segment_id"] is None for a in articles) if articles else None
        ),
        "articles_created_in_window": created_in_window,
        "articles_updated_in_window": updated_in_window,
        "days_since_last_created": days_since_created,
        "days_since_last_update": days_since_updated,
    }

    return {
        **record,
        "category": {field: category.get(field) for field in CATEGORY_FIELDS},
        "newest_article": (
            {
                "id": newest_created_article["id"],
                "title": newest_created_article["title"],
                "html_url": newest_created_article["html_url"],
                "section_name": newest_created_article["section_name"],
                "created_at": newest_created_article["created_at"],
                "updated_at": newest_created_article["updated_at"],
            }
            if newest_created_article
            else None
        ),
        "summary": summary,
        "sections": sections,
        "articles": articles,
        "metadata": {"partial_failure": False, "api_failures": []},
    }


def write_evidence(output_dir: Path, target_name: str, evidence: Dict[str, Any]) -> Path:
    path = output_dir / f"{NAME}_{re.sub(r'[^A-Za-z0-9_-]', '_', target_name)}.json"
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(evidence, handle, indent=2, ensure_ascii=False)
    return path


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()
    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_dir.mkdir(parents=True, exist_ok=True)

    target_name = env("ZENDESK_TARGET_NAME") or "category"
    record: Dict[str, Any] = {
        "collected_at": current_timestamp(),
        "target_name": target_name,
        "category_url": env("ZENDESK_CATEGORY_URL"),
        "help_center": None,
        "locale": None,
        "anonymous": True,
    }
    freshness_window_days: Optional[int] = DEFAULT_FRESHNESS_WINDOW_DAYS
    try:
        for required in ("ZENDESK_TARGET_NAME", "ZENDESK_CATEGORY_URL"):
            if not env(required):
                raise CollectionError(f"Missing required env var: {required}", "missing_config", "bad_config")
        freshness_window_days = parse_freshness_window(env("ZENDESK_FRESHNESS_WINDOW_DAYS"))
        origin, locale, category_id = resolve_category(
            env("ZENDESK_CATEGORY_URL"), env("ZENDESK_BASE_URL"), env("ZENDESK_LOCALE"),
        )
        record.update(help_center=origin, locale=locale)
        verify_ssl = env("ZENDESK_VERIFY_SSL").lower() not in {"0", "false", "no", "off"}
        include_text = env("ZENDESK_INCLUDE_ARTICLE_TEXT").lower() in {"1", "true", "yes", "on"}
        evidence = collect(record, origin, locale, category_id, verify_ssl, freshness_window_days, include_text)
        path = write_evidence(output_dir, target_name, evidence)
    except CollectionError as exc:
        reason, kind, code = str(exc), exc.kind, exc.code
    except Exception as exc:  # noqa: BLE001
        reason, kind, code = f"Unexpected error: {type(exc).__name__}: {exc}", "internal_error", "internal_error"
    else:
        logger.info("Evidence saved to %s", path)
        return 0

    failure = {
        **record,
        "category": None,
        "newest_article": None,
        "summary": {
            "freshness_window_days": freshness_window_days,
            "section_count": None,
            "article_count": None,
            "reported_count": None,
            "all_user_segments_everyone": None,
            "articles_created_in_window": None,
            "articles_updated_in_window": None,
            "days_since_last_created": None,
            "days_since_last_update": None,
        },
        "sections": [],
        "articles": [],
        "metadata": {
            "partial_failure": True,
            "api_failures": [
                {"operation": f"list category {record['category_url']}", "type": kind, "message": reason}
            ],
        },
    }
    try:
        write_evidence(output_dir, target_name, failure)
    except OSError as exc:
        logger.info("Could not write the failure evidence file: %s", exc)
    report_failure(reason, code)
    return 1


if __name__ == "__main__":
    sys.exit(main())
