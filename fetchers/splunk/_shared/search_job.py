"""Runs one target's search and returns every row, or none.

`splunk_search`, `splunk_inventory` and `splunk_vulnerability_report` share this.
The search is one SPL query, so it can read an index, a lookup table
(`| inputlookup`), a saved search (`| savedsearch`), or join several of them.

A partial pull does damage: an inventory pipeline archives the assets that are
missing, and a closed cycle closes the issues that are missing. So the rows are
returned only when nothing shows that some are missing. collect_rows() fails when:

  - the rows read do not match the job's resultCount
  - the job failed, was finalized early, or reported a WARN or ERROR
  - any message says a result was truncated or a search was finalized. Splunk
    reports a subsearch cut at 50,000 rows as INFO, not as a warning.
  - the query uses `sort` without a count of 0. Splunk then keeps 10,000 rows
    and says nothing. The check reads the job's optimizedSearch, so it also sees
    inside a saved search or a macro.
  - the token cannot search an index that the query names. Splunk answers with
    zero rows and no message.
  - there are no rows, unless the target sets allow_empty
  - the row count differs from the target's own count_search, when it has one

A query that writes to Splunk (`| outputlookup`, `| collect`, `| delete` ...) is
refused before it runs. A write inside a saved search or a macro is seen only
after it ran, and then fails the target: the role must not be able to write.

What it cannot see is a limit the query asks for, such as `head 100` or `top`,
or rows a role's search filter hides. count_search is the check for those.
"""

from __future__ import annotations

import os
import re
import time
from typing import Any, Dict, List, Optional

from splunk_client import FAILING_MESSAGES, SplunkClient, as_bool, as_int, as_list

CAPABILITIES = ["search"]
CONFIG = {"max_wait_minutes": ("SPLUNK_SEARCH_MAX_WAIT_MINUTES", 15)}
JOBS = "services/search/v2/jobs"
PAGE_SIZE = 50000  # the most rows one results call returns (limits.conf maxresultrows)
POLL_SECONDS = 1
KEEP_JOB_SECONDS = 600  # how long Splunk keeps the job after each call that reads it

_QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"')
_SORT = re.compile(r"(?:^|[|\[])\s*sort\b\s*([^|\]]*)", re.IGNORECASE)
_INDEX = re.compile(r'(?<![\w.])index\s*(?:=|::)\s*"?([^\s"|)\](,]+)', re.IGNORECASE)
_INDEX_IN = re.compile(r"(?<![\w.])index\s+IN\s*\(([^)]*)\)", re.IGNORECASE)
_CUT = re.compile(r"truncat|finalized", re.IGNORECASE)
# Commands that change data, write files or act outside Splunk.
_WRITES = re.compile(r"[|\[]\s*(outputlookup|outputcsv|outputtelemetry|collect|mcollect|meventcollect|tscollect|summaryindex"
                     r"|sumindex|stash|delete|dump|sendemail|sendalert|script|run|runshellscript)\b", re.IGNORECASE)
_MAP = re.compile(r"\|\s*map\b", re.IGNORECASE)


def as_command(spl: str) -> str:
    """The query as the API needs it: the search bar implies a leading `search`, the API does not."""
    spl = spl.strip()
    return spl if re.match(r"\||search\b", spl, re.IGNORECASE) else f"search {spl}"


def limited_sorts(spl: str) -> List[str]:
    """Each `sort` in the query that keeps only some rows: any without a count of 0."""
    return [f"sort {args.strip()}".strip() for args in _SORT.findall(_QUOTED.sub('""', spl))
            if not re.match(r"(?:limit\s*=\s*)?0(?![\w.])", args)]


def writing_commands(spl: str) -> List[str]:
    """The commands in the query that do more than read. `map` runs a quoted search, so its quotes are read too."""
    found = _WRITES.findall(spl if _MAP.search(spl) else _QUOTED.sub('""', spl))
    return sorted({name.lower() for name in found})


def named_indexes(spl: str) -> List[str]:
    """The index names in the query. A wildcard pattern cannot be checked and is left out."""
    names = _INDEX.findall(spl) + [n.strip().strip('"') for inner in _INDEX_IN.findall(spl)
                                   for n in re.split(r"[,\s]+", inner)]
    return sorted({n for n in names if n and "*" not in n})


def messages(content: Dict[str, Any]) -> List[Dict[str, str]]:
    """The job's messages, which Splunk sends as a list or as {type: [text]}."""
    raw = content.get("messages") or []
    if isinstance(raw, dict):
        raw = [{"type": t, "text": text} for t, texts in raw.items() for text in as_list(texts)]
    return [{"type": str(m.get("type", "")).upper(), "text": str(m.get("text", ""))} for m in raw]


def message_problems(content: Dict[str, Any]) -> List[str]:
    """The messages, of a job or of a page of its results, that say rows can be missing."""
    return [f"{m['type']}: {m['text']}" for m in messages(content)
            if m["type"] in FAILING_MESSAGES or _CUT.search(m["text"])]


def job_problems(content: Dict[str, Any]) -> List[str]:
    """What shows that a finished job's results are not all of them."""
    problems = []
    if as_bool(content.get("isFailed")):
        problems.append("the job failed")
    if as_bool(content.get("isFinalized")):
        problems.append("Splunk finalized the job before it finished")
    problems += message_problems(content)
    problems += [f"the query runs `{name}`, which writes data; these fetchers only read"
                 for name in writing_commands(str(content.get("optimizedSearch") or ""))]
    problems += [f"`{s}` keeps only some rows; write `sort 0 ...`"
                 for s in limited_sorts(str(content.get("optimizedSearch") or ""))]
    return problems


def run_job(client: SplunkClient, spl: str, earliest: str, latest: str, max_wait_minutes: int) -> Optional[dict]:
    """{"rows", "result_count", ...} of one search job, or None with the reason recorded on the client."""
    operation = "search job"
    writes = writing_commands(spl)
    if writes:
        client.fail(operation, "BadConfig", f"the query runs `{'`, `'.join(writes)}`, which writes data; "
                    "these fetchers only read", "bad_config")
        return None
    created = client._json("POST", JOBS, operation, data={
        "search": spl, "exec_mode": "normal", "output_mode": "json",
        "earliest_time": earliest, "latest_time": latest, "timeout": KEEP_JOB_SECONDS})
    if created is None:
        return None
    sid = created.get("sid")
    if not sid:
        client.fail(operation, "NoJob", "Splunk returned no search job", "internal_error")
        return None
    try:
        return _read_job(client, sid, operation, max_wait_minutes)
    finally:
        # Best effort: a finished job counts against the role's disk quota until it expires.
        try:
            client.session.request("DELETE", f"{client.base_url}/{JOBS}/{sid}", timeout=30)
        except Exception:  # noqa: BLE001
            pass


def _read_job(client: SplunkClient, sid: str, operation: str, max_wait_minutes: int) -> Optional[dict]:
    deadline = time.monotonic() + max_wait_minutes * 60
    while True:
        path = f"{JOBS}/{sid}"
        # Splunk can answer 204, with no body, for a job that is still queued: ask again.
        body = client._json("GET", path, f"GET {path}", empty_ok=True, params={"output_mode": "json"})
        if body is None:
            return None
        content = ((body.get("entry") or [{}])[0].get("content") or {})
        if body and not content:
            client.fail(operation, "JobUnreadable", f"could not read job {sid}", "internal_error")
            return None
        if as_bool(content.get("isDone")) or as_bool(content.get("isFailed")):
            break
        if time.monotonic() > deadline:
            client.fail(operation, "JobTimeout", f"the search was still running after {max_wait_minutes} minutes",
                        "internal_error")
            return None
        time.sleep(POLL_SECONDS)

    problems = job_problems(content)
    if problems:
        client.fail(operation, "IncompleteSearch", "; ".join(problems), "partial_failure")
        return None

    expected = as_int(content.get("resultCount"))
    if expected is None:
        client.fail(operation, "NoResultCount", "the job reported no resultCount", "internal_error")
        return None
    rows: List[dict] = []
    while len(rows) < expected:
        page = client.get(f"{JOBS}/{sid}/results", count=PAGE_SIZE, offset=len(rows))
        if page is None:
            return None
        problems = message_problems(page)
        if problems:
            client.fail(operation, "IncompleteSearch", "; ".join(problems), "partial_failure")
            return None
        if not page.get("results"):
            break
        rows.extend(page["results"])
    if len(rows) != expected:
        client.expect("result rows", len(rows), expected)
        return None
    # The query as Splunk ran it, with saved searches and macros expanded.
    ran = str(content.get("optimizedSearch") or "")
    return {"rows": rows, "result_count": expected, "run_duration_seconds": content.get("runDuration"),
            "expanded_search": ran}


def collect_rows(client: SplunkClient, config: Dict[str, int]) -> Optional[dict]:
    """{"rows", "search"} for the target in the environment, or None with the reason recorded on the client."""
    query = os.environ.get("SPLUNK_SEARCH", "").strip()
    if not query:
        client.fail("target", "BadConfig", "the target has no search", "bad_config")
        return None
    spl = as_command(query)
    earliest = os.environ.get("SPLUNK_SEARCH_EARLIEST", "").strip() or "0"
    allow_empty = as_bool(os.environ.get("SPLUNK_SEARCH_ALLOW_EMPTY", "").strip() or "false") is True
    count_search = os.environ.get("SPLUNK_SEARCH_COUNT_SEARCH", "").strip()

    job = run_job(client, spl, earliest, "now", config["max_wait_minutes"])
    if job is None:
        return None
    rows = job.pop("rows")
    # Both forms: the expanded one shows the indexes inside a saved search.
    indexes = named_indexes(f"{spl}\n{job['expanded_search']}")
    if indexes and not client.require_searchable_indexes(indexes):
        return None
    if not rows and not allow_empty:
        client.fail("search job", "NoRows", "the search returned no rows; set allow_empty: true on the target "
                    "if that can be correct", "partial_failure")
        return None
    if count_search:
        counted = run_job(client, as_command(count_search), earliest, "now", config["max_wait_minutes"])
        if counted is None:
            return None
        total = as_int(counted["rows"][0].get("count")) if len(counted["rows"]) == 1 else None
        if total is None:
            client.fail("count_search", "BadConfig", "count_search must return one row with a `count` field",
                        "bad_config")
            return None
        if total != len(rows):
            client.expect("rows", len(rows), total)
            return None
    # Internal fields (_raw, _time, _bkt ...) stay: an evidence query may need them. Callers with a
    # column guide drop them.
    return {"rows": rows, "search": {"spl": spl, "earliest": earliest, "latest": "now",
                                     "count_search": count_search or None, "indexes": indexes, **job}}


def text(value: Any) -> Optional[str]:
    """One cell as text: None when empty, and several values joined with `;`."""
    if isinstance(value, (list, tuple)):
        value = ";".join(str(v).strip() for v in value if str(v).strip())
    value = "" if value is None else str(value).strip()
    return value or None


def column_problems(rows: List[dict], required: List[str], unique: str) -> List[str]:
    """Why rows (of text() cells) break a column guide: a required cell with no value, or an ID used twice."""
    problems = []
    for name in required:
        empty = sum(not r.get(name) for r in rows)
        if empty:
            problems.append(f"{name} is empty or missing in {empty} of {len(rows)} rows")
    seen: Dict[str, int] = {}
    for r in rows:
        if r.get(unique):
            seen[r[unique]] = seen.get(r[unique], 0) + 1
    twice = [v for v, n in seen.items() if n > 1]
    if twice:
        problems.append(f"{len(twice)} {unique} value(s) appear in more than one row, such as {twice[0]!r}")
    return problems
