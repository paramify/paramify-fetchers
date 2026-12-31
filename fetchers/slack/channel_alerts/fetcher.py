#!/usr/bin/env python3
"""Alerts that monitoring tools posted in one Slack channel: when each arrived, and who sent it."""

import html
import logging
import os
import re
import sys
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
from fetcher_run import run_fetcher  # noqa: E402

logger = logging.getLogger("slack_channel_alerts")

DEFAULT_API_URL = "https://slack.com/api"
DEFAULT_LOOKBACK_DAYS = 30
PAGE_SIZE = 200
MAX_PAGES = 1000
MAX_RETRIES = 4
MAX_WAIT = 60
TIMEOUT = 30
HEADLINE_CHARS = 200
CHANNEL_ID = re.compile(r"^[CG][A-Z0-9]{6,}$")
# Any other subtype is a notice from Slack (joined, renamed, pinned), even when an app caused it.
APP_SUBTYPES = (None, "bot_message", "file_share", "thread_broadcast")
MENTION = "@someone"
# Slack puts this in `text` when an app sent only blocks and no fallback.
NO_TEXT = "This content can't be displayed"

AUTH_ERRORS = {"invalid_auth", "not_authed", "account_inactive", "token_revoked", "token_expired"}
ACCESS_ERRORS = {"missing_scope", "not_in_channel", "channel_not_found", "access_denied", "no_permission",
                 "not_allowed_token_type", "team_access_not_granted", "ekm_access_denied"}
HINTS = {
    "channel_not_found": "check the channel ID, and add the app to the channel if it is private",
    "not_in_channel": "add the app to the channel",
}


class ConfigError(ValueError):
    """A setting is missing or not usable."""


class SlackError(Exception):
    def __init__(self, operation: str, kind: str, message: str, code: str):
        super().__init__(message)
        self.operation, self.kind, self.message, self.code = operation, kind, message, code


class SlackClient:
    def __init__(self, api_url: str, token: str, session: Any = None):
        self.api_url = api_url.rstrip("/")
        self.session = session or requests.Session()
        self.headers = {"Authorization": f"Bearer {token}"}

    def call(self, method: str, **params: Any) -> Dict[str, Any]:
        """One read. Slack answers HTTP 200 for most errors and names them in `error`."""
        for attempt in range(MAX_RETRIES + 1):
            last = attempt == MAX_RETRIES
            try:
                response = self.session.get(f"{self.api_url}/{method}", params=params, headers=self.headers,
                                            timeout=TIMEOUT, allow_redirects=False)
            except requests.RequestException as exc:
                if last:
                    # The type only: the text of some errors quotes the token.
                    raise SlackError(method, type(exc).__name__, "could not reach Slack", "target_unreachable") from None
                time.sleep(2 ** attempt)
                continue
            if response.status_code == 429 or response.status_code >= 500:
                if last:
                    code = "rate_limited" if response.status_code == 429 else "target_unreachable"
                    raise SlackError(method, f"HTTP {response.status_code}", "Slack kept refusing the call", code)
                time.sleep(retry_wait(response.headers.get("Retry-After"), attempt))
                continue
            return self._body(method, response)
        raise AssertionError("unreachable")

    @staticmethod
    def _body(method: str, response: Any) -> Dict[str, Any]:
        if response.status_code != 200:
            raise SlackError(method, f"HTTP {response.status_code}", "not an answer from the Slack API; check api_url",
                             "bad_config")
        try:
            body = response.json()
        except ValueError:
            body = None
        if not isinstance(body, dict) or "ok" not in body:
            raise SlackError(method, "InvalidResponse", "not an answer from the Slack API; check api_url", "bad_config")
        if body["ok"] is not True:
            error = str(body.get("error") or "unknown_error")
            hint = HINTS.get(error)
            if error == "missing_scope" and body.get("needed"):
                hint = f"the app needs the scope {body['needed']}"
            code = ("auth_failed" if error in AUTH_ERRORS else "not_authorized" if error in ACCESS_ERRORS
                    else "rate_limited" if error in ("ratelimited", "rate_limited") else "partial_failure")
            raise SlackError(method, error, f"{error}: {hint}" if hint else error, code)
        return body


def retry_wait(header: Optional[str], attempt: int) -> int:
    seconds = int(header) if header and header.isdigit() else 2 ** attempt
    return min(max(seconds, 1), MAX_WAIT)


# --- reading a message ---

def clean(text: str) -> str:
    """Slack's markup as a person sees it: a link by its label, and entities unescaped. A mention names nobody."""
    text = re.sub(r"<@[^<>]*>", MENTION, text)
    text = re.sub(r"<([^<>|]*)\|([^<>]*)>", r"\2", text)
    text = re.sub(r"<([^<>|]+)>", r"\1", text)
    return html.unescape(text)


def block_text(node: Any) -> List[str]:
    """The text in Block Kit blocks. The parts of one rich text line are joined, so a phrase stays whole."""
    if isinstance(node, list):
        return [t for item in node for t in block_text(item)]
    if not isinstance(node, dict):
        return []
    if str(node.get("type", "")).startswith("rich_text_") and node["type"] != "rich_text_list":
        return ["".join(str(e.get("text") or e.get("url") or "") for e in node.get("elements") or []
                        if isinstance(e, dict))]
    own = [node["text"]] if isinstance(node.get("text"), str) else []
    return own + [t for key in ("text", "fields", "elements", "blocks") if not isinstance(node.get(key), str)
                  for t in block_text(node.get(key))]


def has_email_file(message: Dict[str, Any]) -> bool:
    files = [f for f in message.get("files") or [] if isinstance(f, dict)]
    return any("email" in (f.get("mode"), f.get("filetype")) for f in files) or (
        bool(files) and message.get("user") == "USLACKBOT")


def is_email(message: Dict[str, Any]) -> bool:
    """An email sent to the channel, which Slackbot posts. An email file that a person shares is that person's message."""
    return message.get("user") in (None, "", "USLACKBOT") and has_email_file(message)


def is_from_app(message: Dict[str, Any]) -> bool:
    """Posted by an app, bot or webhook, or an email sent to the channel, which Slack posts as Slackbot."""
    return message.get("subtype") in APP_SUBTYPES and (bool(message.get("bot_id")) or is_email(message))


def texts(message: Dict[str, Any]) -> List[str]:
    """Every text in the message, the one a person reads first at the front."""
    own = str(message.get("text") or "")
    found = [] if own.startswith(NO_TEXT) else [own]
    for f in message.get("files") or []:
        found += [str(f.get(k) or "") for k in ("subject", "title", "plain_text")]
    for a in message.get("attachments") or []:
        found += [str(a.get(k) or "") for k in ("pretext", "title", "text", "fallback")]
        found += [str(x.get(k) or "") for x in a.get("fields") or [] for k in ("title", "value")]
        found += block_text(a.get("blocks"))
    found += block_text(message.get("blocks"))
    return [t for t in (clean(t).strip() for t in found) if t]


def headline(found: List[str]) -> Optional[str]:
    line = found[0].splitlines()[0].strip() if found else ""
    return (line if len(line) <= HEADLINE_CHARS else line[:HEADLINE_CHARS].rstrip() + "…") or None


def source(message: Dict[str, Any]) -> str:
    """The sender's display name. For an email, only the domain: the address can be a person's."""
    if has_email_file(message):
        senders = [s.get("address") or "" for f in message["files"] for s in f.get("from") or [] if isinstance(s, dict)]
        domain = senders[0].rpartition("@")[2].strip("> ").lower() if senders and "@" in senders[0] else ""
        return f"Email from {domain}" if domain else "Email"
    profile = message.get("bot_profile") or {}
    return message.get("username") or profile.get("name") or f"App {message['bot_id']}"


def matched_words(found: List[str], words: List[str]) -> List[str]:
    text = "\n".join(found)
    return [w for w in words if re.search(rf"(?<!\w){re.escape(w)}(?!\w)", text, re.IGNORECASE)]


def iso(ts: Any) -> str:
    return datetime.fromtimestamp(float(ts), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def alert_record(message: Dict[str, Any], words: List[str], channel_url: Optional[str]) -> Dict[str, Any]:
    found = texts(message)
    return {
        "received_at": iso(message["ts"]),
        "source": source(message),
        "headline": headline(found),
        "matched_words": matched_words(found, words),
        "link": f"{channel_url}/p{str(message['ts']).replace('.', '')}" if channel_url else None,
    }


# --- collection ---

def read_history(client: SlackClient, channel: str, start: float, end: float) -> Dict[str, Any]:
    """Every message in the window, newest first, following the cursor to the last page."""
    messages: List[Dict[str, Any]] = []
    limited = False
    params: Dict[str, Any] = {"channel": channel, "oldest": f"{start:.6f}", "latest": f"{end:.6f}",
                              "inclusive": "true", "limit": PAGE_SIZE}
    seen = set()
    for _ in range(MAX_PAGES):
        body = client.call("conversations.history", **params)
        page = body.get("messages")
        if not isinstance(page, list) or not all(isinstance(m, dict) and m.get("ts") for m in page):
            raise SlackError("conversations.history", "InvalidResponse", "the answer has no list of messages",
                             "partial_failure")
        messages += page
        limited = limited or body.get("is_limited") is True
        cursor = (body.get("response_metadata") or {}).get("next_cursor")
        if not cursor and not body.get("has_more"):
            return {"messages": messages, "limited": limited}
        if not cursor or cursor in seen:
            raise SlackError("conversations.history", "InvalidResponse", "more messages but no new cursor",
                             "partial_failure")
        seen.add(cursor)
        params["cursor"] = cursor
    raise SlackError("conversations.history", "TooManyPages",
                     f"more than {MAX_PAGES * PAGE_SIZE} messages; set a shorter lookback_days", "partial_failure")


def summarize(channel_id: str, days: int, start: float, end: float, words: List[str], team: Dict[str, Any],
              channel: Dict[str, Any], history: Optional[Dict[str, Any]],
              alerts: Optional[List[Dict[str, Any]]]) -> Dict[str, Any]:
    summary: Dict[str, Any] = {
        "workspace": team.get("team"),
        "channel_id": channel_id,
        "channel_name": channel.get("name"),
        "channel_is_private": channel.get("is_private"),
        "channel_is_archived": channel.get("is_archived"),
        "channel_members": channel.get("num_members"),
        "lookback_days": days,
        "window_start": iso(start),
        "window_end": iso(end),
        "match_words": words,
    }
    if history is None or alerts is None:
        return {**summary, **dict.fromkeys((
            "alerts_received", "alerts_by_source", "newest_alert_at", "days_with_alerts", "alerts_by_word",
            "words_without_alerts", "messages_read", "app_messages_without_a_match", "other_messages",
            "history_limited"))}
    from_apps = sum(is_from_app(m) for m in history["messages"])
    by_word = {w: sum(w in a["matched_words"] for a in alerts) for w in words}
    times = [a["received_at"] for a in alerts]
    return {
        **summary,
        "alerts_received": len(alerts),
        "alerts_by_source": dict(Counter(a["source"] for a in alerts).most_common()),
        "newest_alert_at": max(times, default=None),
        "days_with_alerts": len({t[:10] for t in times}),
        "alerts_by_word": by_word,
        "words_without_alerts": [w for w, n in by_word.items() if not n],
        "messages_read": len(history["messages"]),
        "app_messages_without_a_match": from_apps - len(alerts),
        "other_messages": len(history["messages"]) - from_apps,
        "history_limited": history["limited"],
    }


def settings() -> Dict[str, Any]:
    def env(name: str) -> str:
        return os.environ.get(name, "").strip()

    if not env("SLACK_BOT_TOKEN"):
        raise ConfigError("SLACK_BOT_TOKEN is not set")
    if not CHANNEL_ID.match(env("SLACK_CHANNEL_ID")):
        raise ConfigError("channel_id must be a channel ID such as C0123456789, not a channel name")
    raw_days = env("SLACK_LOOKBACK_DAYS") or str(DEFAULT_LOOKBACK_DAYS)
    if not raw_days.isdecimal() or not 1 <= int(raw_days) <= 3650:
        raise ConfigError("lookback_days must be a whole number of days from 1 to 3650")
    api_url = env("SLACK_API_URL") or DEFAULT_API_URL
    if not api_url.startswith("https://"):
        raise ConfigError("api_url must be an https:// address")
    words: Dict[str, str] = {}
    for word in env("SLACK_MATCH_WORDS").split(","):
        if word.strip():
            words.setdefault(word.strip().lower(), word.strip())
    return {"token": env("SLACK_BOT_TOKEN"), "channel_id": env("SLACK_CHANNEL_ID"), "days": int(raw_days),
            "api_url": api_url, "words": list(words.values())}


def collect(session: Any = None, now: Optional[datetime] = None) -> Dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    result: Dict[str, Any] = {"status": "error", "metadata": {"datetime": iso(now.timestamp()),
                                                              "partial_failure": False, "api_failures": []}}
    try:
        cfg = settings()
    except ConfigError as exc:
        return {**result, "error_code": "bad_config", "message": str(exc)}
    client = SlackClient(cfg["api_url"], cfg["token"], session)
    channel_id, end = cfg["channel_id"], now.timestamp()
    start = (now - timedelta(days=cfg["days"])).timestamp()
    team: Dict[str, Any] = {}
    channel: Dict[str, Any] = {}
    history: Optional[Dict[str, Any]] = None
    errors: List[SlackError] = []
    try:
        team = client.call("auth.test")
    except SlackError as exc:
        errors.append(exc)
    if not errors:  # with no usable token, the other two would only repeat the failure
        try:
            channel = client.call("conversations.info", channel=channel_id, include_num_members="true").get("channel") or {}
        except SlackError as exc:
            errors.append(exc)
        try:
            history = read_history(client, channel_id, start, end)
        except SlackError as exc:
            errors.append(exc)

    alerts = None
    if history is not None:
        url = str(team.get("url") or "").rstrip("/")
        records = [alert_record(m, cfg["words"], f"{url}/archives/{channel_id}" if url else None)
                   for m in history["messages"] if is_from_app(m)]
        alerts = [r for r in records if r["matched_words"] or not cfg["words"]]

    result["metadata"].update(
        api_url=client.api_url, partial_failure=bool(errors),
        api_failures=[{"operation": e.operation, "type": e.kind, "message": e.message} for e in errors])
    if errors:
        result["error_code"] = errors[0].code
        result["message"] = "; ".join(f"Slack {e.operation} failed for {channel_id}: {e.message}" for e in errors)
    else:
        result["status"] = "success"
    result["summary"] = summarize(channel_id, cfg["days"], start, end, cfg["words"], team, channel, history, alerts)
    result["alerts"] = alerts
    return result


def output_name() -> str:
    channel = re.sub(r"[^A-Za-z0-9_-]", "_", os.environ.get("SLACK_CHANNEL_ID", "").strip()) or "unknown"
    return f"slack_channel_alerts_{channel}.json"


if __name__ == "__main__":
    sys.exit(run_fetcher(output_name(), collect, logger))
