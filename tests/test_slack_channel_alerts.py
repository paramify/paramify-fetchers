"""slack_channel_alerts against a scripted Slack Web API. Every message, name and ID here is invented."""

from __future__ import annotations

import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "slack_channel_alerts_under_test", REPO_ROOT / "fetchers" / "slack" / "channel_alerts" / "fetcher.py")
sl = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sl)

NOW = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
CHANNEL = "C0EXAMPLE01"
TOKEN = "xoxb-synthetic"


def ts(day: int, n: int = 0) -> str:
    return f"{int(datetime(2026, 12, day, 9, 0, tzinfo=timezone.utc).timestamp())}.{n:06d}"


MONITOR = {"type": "message", "ts": ts(29, 1), "text": "", "bot_id": "B01", "user": "U01",
           "bot_profile": {"name": "Example Monitor"},
           "attachments": [{"title": "Triggered: [Prod] CPU &gt; 90%", "text": "Investigate now", "fallback": "x"}]}
WEBHOOK = {"type": "message", "subtype": "bot_message", "ts": ts(28, 2), "bot_id": "B02",
           "text": ":bell: *Nightly job is late*\nDetails: <https://example.com/a|Open the job>"}
EMAIL = {"type": "message", "ts": ts(28, 3), "user": "USLACKBOT", "text": "",
         "files": [{"mode": "email", "filetype": "email", "title": 'ALARM: "queue depth high"',
                    "from": [{"address": "no-reply@alarms.example.com", "name": "Alarms"}]}]}
BLOCKS = {"type": "message", "ts": ts(27, 4), "bot_id": "B03", "username": "Example Checker",
          "text": "This content can't be displayed.",
          "blocks": [{"type": "header", "text": {"type": "plain_text", "text": "Check failed"}},
                     {"type": "rich_text", "elements": [{"type": "rich_text_section", "elements": [
                         {"type": "text", "text": "disk "}, {"type": "text", "text": "encryption"}]}]}]}
PERSON = {"type": "message", "ts": ts(28, 5), "user": "U09", "text": "PRIVATE-CHAT ALARM is this real?"}
JOINED = {"type": "message", "subtype": "channel_join", "ts": ts(20, 6), "user": "U01", "bot_id": "B01",
          "text": "<@U01> has joined the channel"}
MESSAGES = [MONITOR, EMAIL, WEBHOOK, PERSON, BLOCKS, JOINED]


class Response:
    def __init__(self, body, status=200, headers=None):
        self.body, self.status_code, self.headers = body, status, headers or {}

    def json(self):
        if isinstance(self.body, str):
            raise ValueError("not JSON")
        return self.body


class Slack:
    """Answers each method from a list, the last answer repeating, and records the calls."""

    def __init__(self, **answers):
        self.answers = {
            "auth.test": [{"ok": True, "team": "Example Co", "url": "https://example.slack.com/"}],
            "conversations.info": [{"ok": True, "channel": {"name": "example-channel", "is_private": True,
                                                            "is_archived": False, "num_members": 7}}],
            "conversations.history": [{"ok": True, "messages": MESSAGES, "has_more": False}],
            **{k.replace("_", "."): v for k, v in answers.items()}}
        self.calls = []

    def get(self, url, params, headers, timeout, allow_redirects):
        method = url.rsplit("/", 1)[1]
        self.calls.append((method, dict(params)))
        assert headers == {"Authorization": f"Bearer {TOKEN}"} and allow_redirects is False
        queue = self.answers[method]
        answer = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(answer, Exception):
            raise answer
        return answer if isinstance(answer, Response) else Response(answer)

    def methods(self):
        return [m for m, _ in self.calls]


@pytest.fixture(autouse=True)
def env(monkeypatch):
    for name in ("SLACK_LOOKBACK_DAYS", "SLACK_MATCH_WORDS", "SLACK_API_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SLACK_BOT_TOKEN", TOKEN)
    monkeypatch.setenv("SLACK_CHANNEL_ID", CHANNEL)
    waits = []
    monkeypatch.setattr(sl.time, "sleep", waits.append)
    return waits


def run(**answers):
    return sl.collect(Slack(**answers), NOW)


def test_app_and_email_messages_are_alerts_and_people_are_not(assert_summary_documented):
    result = run()
    summary = result["summary"]
    assert_summary_documented("slack/channel_alerts", summary)
    assert result["status"] == "success"
    assert [(a["source"], a["headline"]) for a in result["alerts"]] == [
        ("Example Monitor", "Triggered: [Prod] CPU > 90%"),
        ("Email from alarms.example.com", 'ALARM: "queue depth high"'),
        ("App B02", ":bell: *Nightly job is late*"),
        ("Example Checker", "Check failed"),
    ]
    assert (summary["messages_read"], summary["alerts_received"], summary["other_messages"]) == (6, 4, 2)
    assert summary["app_messages_without_a_match"] == 0
    assert summary["newest_alert_at"] == "2026-12-29T09:00:00Z"
    assert summary["days_with_alerts"] == 3
    assert summary["channel_name"] == "example-channel" and summary["channel_members"] == 7
    assert result["alerts"][0]["link"] == f"https://example.slack.com/archives/{CHANNEL}/p{ts(29, 1).replace('.', '')}"


def test_what_people_wrote_and_the_token_stay_out_of_the_evidence():
    text = json.dumps(run())
    assert "PRIVATE-CHAT" not in text and "U09" not in text and TOKEN not in text
    assert "no-reply@" not in text


def test_an_email_file_that_a_person_shares_is_not_an_alert():
    shared = {**EMAIL, "user": "U09", "text": "PRIVATE-CHAT look at this"}
    result = run(conversations_history=[{"ok": True, "messages": [shared], "has_more": False}])
    assert result["summary"]["alerts_received"] == 0 and result["summary"]["other_messages"] == 1
    assert "PRIVATE-CHAT" not in json.dumps(result)


@pytest.mark.parametrize("mention", ["<@U09|Jane Example>", "<@U09>"])
def test_a_mention_never_names_anyone(mention):
    form = {**WEBHOOK, "text": f"{mention} wrote: the job is late"}
    result = run(conversations_history=[{"ok": True, "messages": [form], "has_more": False}])
    assert result["alerts"][0]["headline"] == "@someone wrote: the job is late"
    assert "Jane" not in json.dumps(result) and "U09" not in json.dumps(result)


@pytest.mark.parametrize("change, sender", [
    ({"files": [{"mode": "email", "title": "x", "from": [{"address": "Jane Example"}]}]}, "Email"),
    ({"bot_id": "B04", "username": "Jane Example"}, "Email from alarms.example.com"),
])
def test_an_email_is_named_by_its_domain_only(change, sender):
    result = run(conversations_history=[{"ok": True, "messages": [{**EMAIL, **change}], "has_more": False}])
    assert result["summary"]["alerts_by_source"] == {sender: 1}


def test_match_words_are_whole_words_in_any_case(monkeypatch):
    monkeypatch.setenv("SLACK_MATCH_WORDS", "triggered, Disk Encryption, alarm, ALARM, err, never seen,")
    result = run()
    summary = result["summary"]
    assert summary["match_words"] == ["triggered", "Disk Encryption", "alarm", "err", "never seen"]
    assert summary["alerts_by_word"] == {"triggered": 1, "Disk Encryption": 1, "alarm": 1, "err": 0, "never seen": 0}
    assert summary["words_without_alerts"] == ["err", "never seen"]
    assert summary["alerts_received"] == 3 and summary["app_messages_without_a_match"] == 1
    assert result["alerts"][0]["matched_words"] == ["triggered"]


def test_a_quiet_channel_is_a_successful_run_with_zero_alerts():
    result = run(conversations_history=[{"ok": True, "messages": [PERSON], "has_more": False}])
    assert result["status"] == "success"
    assert result["summary"]["alerts_received"] == 0 and result["summary"]["newest_alert_at"] is None
    assert result["alerts"] == []


def test_every_page_is_read_in_one_fixed_window(monkeypatch):
    monkeypatch.setenv("SLACK_LOOKBACK_DAYS", "90")
    slack = Slack(conversations_history=[
        {"ok": True, "messages": [MONITOR], "has_more": True, "response_metadata": {"next_cursor": "c2"}},
        {"ok": True, "messages": [WEBHOOK], "has_more": False, "is_limited": True,
         "response_metadata": {"next_cursor": ""}}])
    summary = sl.collect(slack, NOW)["summary"]
    assert summary["alerts_received"] == 2 and summary["history_limited"] is True
    pages = [p for m, p in slack.calls if m == "conversations.history"]
    assert [p.get("cursor") for p in pages] == [None, "c2"]
    assert len({(p["oldest"], p["latest"]) for p in pages}) == 1
    assert summary["window_start"] == "2026-10-01T12:00:00Z" and summary["window_end"] == "2026-12-30T12:00:00Z"


@pytest.mark.parametrize("second", [
    {"ok": False, "error": "internal_error"},
    {"ok": True, "messages": [WEBHOOK], "has_more": True},
    {"ok": True, "messages": [WEBHOOK], "has_more": True, "response_metadata": {"next_cursor": "c2"}},
    {"ok": True, "has_more": False},
])
def test_a_page_that_fails_gives_no_counts(second):
    result = run(conversations_history=[
        {"ok": True, "messages": [MONITOR], "has_more": True, "response_metadata": {"next_cursor": "c2"}}, second])
    assert result["status"] == "error" and result["metadata"]["partial_failure"] is True
    assert result["summary"]["alerts_received"] is None and result["summary"]["messages_read"] is None
    assert result["alerts"] is None


@pytest.mark.parametrize("error, code, says", [
    ({"error": "not_in_channel"}, "not_authorized", "add the app to the channel"),
    ({"error": "channel_not_found"}, "not_authorized", "check the channel ID"),
    ({"error": "missing_scope", "needed": "groups:history"}, "not_authorized", "groups:history"),
])
def test_a_refused_channel_says_what_to_do(error, code, says):
    result = run(conversations_history=[{"ok": False, **error}])
    assert result["error_code"] == code and says in result["message"]


def test_a_bad_token_stops_after_the_first_call():
    slack = Slack(auth_test=[{"ok": False, "error": "invalid_auth"}])
    result = sl.collect(slack, NOW)
    assert result["error_code"] == "auth_failed" and slack.methods() == ["auth.test"]


def test_unread_channel_details_fail_the_run_and_keep_the_alerts():
    result = run(conversations_info=[{"ok": False, "error": "missing_scope", "needed": "groups:read"}])
    assert result["status"] == "error" and result["summary"]["channel_name"] is None
    assert result["summary"]["alerts_received"] == 4


def test_rate_limits_wait_as_long_as_slack_says(env):
    result = run(conversations_history=[Response({}, 429, {"Retry-After": "7"}),
                                        {"ok": True, "messages": MESSAGES, "has_more": False}])
    assert result["status"] == "success" and env == [7]


@pytest.mark.parametrize("answer, code", [
    (Response({}, 429), "rate_limited"), (Response({}, 503), "target_unreachable"),
    (Response("<html>", 200), "bad_config"), (Response({}, 302), "bad_config"),
    (requests.ConnectionError(f"refused {TOKEN}"), "target_unreachable"),
])
def test_an_unusable_answer_is_a_failed_run(answer, code):
    result = run(auth_test=[answer])
    assert result["error_code"] == code and TOKEN not in json.dumps(result)


@pytest.mark.parametrize("name, value", [
    ("SLACK_BOT_TOKEN", ""), ("SLACK_CHANNEL_ID", "#example-channel"), ("SLACK_LOOKBACK_DAYS", "0"),
    ("SLACK_LOOKBACK_DAYS", "ten"), ("SLACK_API_URL", "http://slack.com/api"),
])
def test_a_bad_setting_makes_no_call(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    slack = Slack()
    assert sl.collect(slack, NOW)["error_code"] == "bad_config" and slack.calls == []


def test_long_headlines_are_cut():
    assert sl.headline(["x" * 500 + "\nsecond line"]) == "x" * 200 + "…"


def test_each_channel_has_its_own_file(monkeypatch):
    assert sl.output_name() == f"slack_channel_alerts_{CHANNEL}.json"
    monkeypatch.setenv("SLACK_CHANNEL_ID", "../x")
    assert sl.output_name() == "slack_channel_alerts____x.json"
