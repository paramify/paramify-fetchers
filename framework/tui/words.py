"""Small wording helpers every TUI screen shares, so counts and places read the same everywhere."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

from framework.contract import FREQUENCY_WORDS, SCHEDULE_FREQUENCIES
from framework.update_view import plural

__all__ = ["a_or_an", "ago", "agree", "frequency", "host", "plural", "schedule", "FREQUENCY_CHOICES"]

#: (value, words) for a select, shortest first. NOT_SET is left out: a schedule always has a cadence.
FREQUENCY_CHOICES = [(v, FREQUENCY_WORDS[v]) for v in SCHEDULE_FREQUENCIES]


def frequency(value: Optional[str]) -> str:
    """DAILY -> "daily"; an unknown value is shown as it is."""
    return FREQUENCY_WORDS.get(str(value), str(value)) if value else "—"


def schedule(block: Optional[dict]) -> str:
    """run.schedule on one line: "daily at 02:00", "weekly", or "—" when unset."""
    if not block or not block.get("every"):
        return "—"
    at = block.get("at")
    return f"{frequency(block['every'])} at {at}" if at else frequency(block["every"])


def agree(n: int, one: str, many: str) -> str:
    """The wording that agrees with a count: agree(1, "is", "are") -> "is"."""
    return one if n == 1 else many


def a_or_an(noun: str) -> str:
    """The article for a target's name: "an organization", "a URL"."""
    return "an" if noun[:1].lower() in tuple("aeio") else "a"


def host(url: Optional[str], default: str = "Paramify") -> str:
    """The host a URL points at ("app.paramify.com"), for messages; the URL itself if it has none."""
    if not url:
        return default
    return urlparse(url).netloc or url


def ago(stamp: str) -> str:
    """How long ago a time was ("3h ago"), from a run id, an ISO time or a date. Anything else is shown as it is."""
    text = re.sub(r"(?<=Z)-[0-9a-f]{4}$", "", stamp)  # run ids carry a 4-hex suffix
    for form in ("%Y-%m-%dT%H-%M-%SZ", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d"):
        try:
            then = datetime.strptime(text, form).replace(tzinfo=timezone.utc)
            break
        except ValueError:
            continue
    else:
        return stamp
    seconds = int((datetime.now(timezone.utc) - then).total_seconds())
    if seconds < 60:
        return "just now"
    if seconds < 3600:
        return f"{seconds // 60}m ago"
    return f"{seconds // 3600}h ago" if seconds < 86400 else f"{seconds // 86400}d ago"
