"""datadog_records: one record that can't be read is noted without its content, and the others stay."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest

SHARED = Path(__file__).resolve().parent.parent / "fetchers" / "datadog" / "_shared"
sys.path.insert(0, str(SHARED))

from datadog_records import (  # noqa: E402
    OddRecord,
    first_present,
    in_shape,
    read_each,
    switch,
    text,
    texts,
)


def read(item: Dict[str, Any]) -> int:
    if item.get("odd"):
        raise OddRecord("it says it is odd")
    return int(item["n"])


@pytest.mark.parametrize("bad, reason", [
    (None, "AttributeError"), ({}, "KeyError"), ({"n": []}, "TypeError"), ({"n": "PRIVATE-TEXT"}, "ValueError"),
    ({"n": float("inf")}, "OverflowError"), ({"odd": True}, "it says it is odd"),
])
def test_an_odd_record_is_none_and_one_failure_that_does_not_quote_it(bad, reason):
    failures: List[Dict[str, Any]] = []
    assert read_each("Datadog list things", [{"n": 1}, bad, {"n": 3}, bad], read, failures) == [1, None, 3, None]
    [failure] = failures
    assert (failure["operation"], failure["type"]) == ("Datadog list things", "OddRecord")
    assert failure["message"] == f"2 of 4 records can't be read (record 2: {reason})"


def test_good_records_leave_no_failure():
    failures: List[Dict[str, Any]] = []
    assert read_each("Datadog list things", [{"n": 1}], read, failures) == [1]
    assert failures == []


@pytest.mark.parametrize("body", [None, [], "PRIVATE-TEXT"])
def test_a_body_in_another_shape_is_a_failed_read(body):
    with pytest.raises(ValueError, match="not in the shape Datadog documents") as caught:
        in_shape(lambda b: b["data"]["list"], body)
    assert "PRIVATE-TEXT" not in str(caught.value)


def test_a_failed_read_keeps_its_own_reason():
    def refuse(_body: Any) -> None:
        raise ValueError("the query timed out")

    with pytest.raises(ValueError, match="the query timed out"):
        in_shape(refuse, {})


def test_a_field_of_another_type_is_odd_and_an_absent_one_is_none():
    assert (text(None), text("a"), texts(None), texts([]), texts(["a"])) == (None, "a", None, [], ["a"])
    for check, value in ((text, 5), (text, ["a"]), (texts, "team:a"), (texts, ["a", None]), (texts, {"a": 1})):
        with pytest.raises(OddRecord):
            check(value)


def test_a_switch_is_on_off_or_unknown():
    assert [switch(v) for v in (True, False, None, "false", 0, 1)] == [True, False, None, None, None, None]


@pytest.mark.parametrize("record, value", [
    ({"is_enabled": False, "isEnabled": True}, False), ({"is_enabled": 0}, 0), ({"is_enabled": None, "isEnabled": True}, None),
    ({"isEnabled": True}, True), ({}, None),
])
def test_the_first_key_that_is_present_wins_even_when_it_is_false_or_null(record, value):
    assert first_present(record, "is_enabled", "isEnabled") is value
