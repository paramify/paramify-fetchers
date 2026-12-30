"""Reading Datadog records one by one, so that one odd record fails the run without losing the others.

    from datadog_records import OddRecord, first_present, in_shape, read_each, switch, text, texts  # noqa: E402

An odd record is one without the shape the API documents: null, or with a list where an object
belongs. Its failure entry names the record's position and the error's type, never its content.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Sequence, TypeVar

from datadog_paging import PagingError

T = TypeVar("T")
_WRONG_SHAPE = (AttributeError, KeyError, IndexError, OverflowError, TypeError)


class OddRecord(ValueError):
    """A record the fetcher can't use. The text goes into the evidence, so it must not quote the record."""


def text(value: Any) -> Optional[str]:
    """A name or a kind, or None when it is absent."""
    if value is not None and not isinstance(value, str):
        raise OddRecord("a field that holds text holds something else")
    return value


def texts(value: Any) -> Optional[List[str]]:
    """A list of names or tags, or None when it is absent."""
    if value is None:
        return None
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise OddRecord("a field that holds a list of text holds something else")
    return list(value)


def switch(value: Any) -> Optional[bool]:
    """On or off, or None (unknown) for anything that is neither."""
    return value if isinstance(value, bool) else None


def first_present(mapping: Dict[str, Any], *keys: str) -> Any:
    """The value of the first key that is present, so a real False or 0 is kept."""
    for key in keys:
        if key in mapping:
            return mapping[key]
    return None


def in_shape(read: Callable[[Any], T], body: Any) -> T:
    """`read(body)`. A body without the expected shape raises OddRecord, which callers take as a failed read."""
    try:
        return read(body)
    except _WRONG_SHAPE as error:
        raise OddRecord(f"the response is not in the shape Datadog documents ({type(error).__name__})") from error


def read_each(operation: str, items: Sequence[Any], read: Callable[[Any], T],
              failures: List[Dict[str, Any]]) -> List[Optional[T]]:
    """What `read` makes of each item, in order, with None for an odd one; one entry in `failures` covers them all."""
    found: List[Optional[T]] = []
    odd: List[str] = []
    for position, item in enumerate(items, 1):
        try:
            found.append(read(item))
        except (*_WRONG_SHAPE, ValueError) as error:
            found.append(None)
            odd.append(f"record {position}: {error if isinstance(error, OddRecord) else type(error).__name__}")
    if odd:
        cause = OddRecord(f"{len(odd)} of {len(items)} records can't be read ({odd[0]})")
        failures.append(PagingError(operation, "the records", 1, [], cause).api_failure())
    return found
