#!/usr/bin/env python3
"""The text one public web page served, as evidence."""

import hashlib
import sys
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))
import web_page  # noqa: E402

NAME = "web_page_text"
VERSION = "0.2.0"
MAX_LINKS = 5000

FAILURE_FIELDS = {
    "verify_ssl": None, "tls": None, "title": None, "last_updated": None, "text_length": 0, "sha256": None, "text_sha256": None,
    "link_count": None, "links_truncated": False, "links": None, "text": None,
}


def collect(url: str, verify_ssl: bool, record: Dict[str, Any]) -> Dict[str, Any]:
    # Set before the request, so a failed run's file says them too.
    record["verify_ssl"] = verify_ssl
    record["tls"] = None
    body, content_type = web_page.fetch(
        url, verify_ssl, record, f"paramify-fetchers {NAME}/{VERSION}", capture_tls=True)
    page = web_page.read_content(body, content_type, url)
    # Links are read from HTML only; null for JSON and plain text, where nothing marks a link.
    links = web_page.html_links(page.markup, record["final_url"] or url) if page.markup is not None else None
    evidence = {
        **record,
        "title": page.title,
        "last_updated": web_page.find_last_updated(page.text),
        "text_length": len(page.text),
        "sha256": hashlib.sha256(body).hexdigest(),
        "text_sha256": hashlib.sha256(page.text.encode("utf-8")).hexdigest(),
        "link_count": len(links) if links is not None else None,
        "links_truncated": links is not None and len(links) > MAX_LINKS,
        "links": links[:MAX_LINKS] if links is not None else None,
    }
    if page.is_json:
        evidence["json"] = page.document
    evidence["text"] = page.text
    return evidence


if __name__ == "__main__":
    sys.exit(web_page.run(NAME, collect, FAILURE_FIELDS))
