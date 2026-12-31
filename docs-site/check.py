"""Check the built site: each link, image and anchor resolves, and each page has a description."""

from __future__ import annotations

import html
import posixpath
import re
from pathlib import Path
from urllib.parse import unquote


def check(site: Path) -> list[str]:
    pages = {str(f.relative_to(site)): f.read_text(errors="replace") for f in site.rglob("*.html")}
    ids = {page: set(re.findall(r'\b(?:id|name)="?([^"\s>]+)', text)) for page, text in pages.items()}
    problems = set()
    links = 0
    for page, text in pages.items():
        if page == "404.html":
            continue
        if "md-content" in text and not re.search(r'<meta name="?description"? content="?[^">]+', text):
            problems.add(f"{page}: no description")
        body = re.sub(r"<script\b.*?</script[^>]*>", "", text, flags=re.S | re.I)
        for tag in ("details", "div"):  # an extra or missing end tag breaks the layout of the page
            if len(re.findall(rf"<{tag}\b", body)) != body.count(f"</{tag}>"):
                problems.add(f"{page}: a <{tag}> does not have its end tag")
        for url in re.findall(r'\b(?:href|src|srcset)="([^"]*)"', body):
            url = unquote(html.unescape(url))
            if not url or re.match(r"[a-zA-Z][\w+.-]*:|//", url):
                continue
            links += 1
            path, _, anchor = url.partition("#")
            path = path.split("?")[0]
            target = posixpath.normpath(posixpath.join(posixpath.dirname(page), path)) if path else page
            if (site / target).is_dir():
                target = posixpath.normpath(posixpath.join(target, "index.html"))
            if not (site / target).exists():
                problems.add(f"{page}: {url} is missing")
            elif anchor and target in ids and anchor not in ids[target] and not anchor.startswith("__"):
                problems.add(f"{page}: {url} has no such anchor")
    print(f"checked {len(pages)} pages and {links} links: {len(problems)} problems")
    return sorted(problems)
