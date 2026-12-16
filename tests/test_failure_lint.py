"""No new request-error handler ends a fetch without recording the failure.

tools/failure_lint.py finds `except` blocks around API calls that only log and
then break, continue or return nothing, so a failed call reads as "done" or
"empty". The handlers that do this today are in a frozen baseline, each to be
fixed or justified; a new one fails here.

Regenerate the baseline (and check a reviewer's copy with diff):
    python tools/failure_lint.py > tests/failure_lint_baseline.txt
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

import failure_lint  # noqa: E402

BASELINE = Path(__file__).parent / "failure_lint_baseline.txt"
BASELINE_SHA256 = "e800da90826376b8b17aed26507342f9a497a89259fdc603f3c68b4f1bff4359"


def test_no_new_silent_request_handlers() -> None:
    assert hashlib.sha256(BASELINE.read_bytes()).hexdigest() == BASELINE_SHA256, "failure_lint_baseline.txt is frozen"
    new = sorted(set(failure_lint.all_findings()) - set(BASELINE.read_text().split()))
    assert not new, "record the failure before leaving the handler (see tools/failure_lint.py):\n" + "\n".join(new)


def _found(body: str, exc: str = "requests.exceptions.RequestException", name: str = "e") -> list:
    source = (
        "def fetch(url):\n"
        "    while True:\n"
        "        try:\n"
        "            r = get(url)\n"
        f"        except {exc} as {name}:\n"
        + "".join(f"            {line}\n" for line in body.splitlines())
    )
    return list(failure_lint.findings_in(source, "f.py"))


@pytest.mark.parametrize("body", [
    "logger.warning('page failed: %s', e)\nbreak",
    "return []",
    "return {}",
    "return 0",
    "return None",
    "print('failed')\ncontinue",
    "last_error = e\nbreak",  # a local nothing reads afterwards is not a record
    "records.extend(page)\nbreak",  # named for records, but not a failure ledger
    "self.records.append(row)\nreturn []",
    "errors += 1\ncontinue",  # a count says that something failed, not what: not a record
    "seen = self.errors.get(url)\nreturn []",  # reads on a ledger don't record
    "failed_ids.copy()\ncontinue",
    "if url in self.api_failures.keys():\n    logger.info('seen')\nreturn []",
    "for k, v in api_failures.items():\n    logger.info(k)\nreturn []",
    "n = self.failures.count(url)\nbreak",
    "self.errors.pop(url, None)\nreturn []",
    "result.get('errors', []).append(str(e))\nreturn []",  # a missing key appends to a throwaway list
    "self.errors_for(url).append(str(e))\nreturn []",  # what a method returns is no ledger unless setdefault names it
    "get_state().failures.append(url)\nreturn []",  # nor what a plain function returns
    "self.state.copy().failures.append(str(e))\nreturn []",  # nor a chain through a copy or a default
    "self.errors.copy().setdefault('errors', []).append(str(e))\nreturn []",
    "result.get('meta', {}).setdefault('errors', []).append(str(e))\nreturn []",
    "self.by_url.pop(url).failures.append(str(e))\nreturn []",
])
def test_flags_a_handler_that_leaves_silently(body: str) -> None:
    assert _found(body) == ["f.py::fetch::requests.exceptions.RequestException::1"]


@pytest.mark.parametrize("body", [
    "detail = error.response.json().get('message')\nreturn []",
    "if 'timeout' in str(error).lower():\n    logger.info('timed out')\nreturn []",
    "error.errors.append(url)\nreturn []",
    "cache[str(error)] = None\nreturn []",
    "self.seen[error.response.status_code] = 1\nreturn []",
    "error.failed = True\nreturn []",
    "error['errors'].append(url)\nreturn []",
    "cache[str(error)].append(1)\nreturn []",
    "error.setdefault('errors', []).append(url)\nreturn []",
    "error.state().failures.append(url)\nreturn []",
    "vars(error)['errors'].append(url)\nreturn []",
    "str(error).failures.append(url)\nreturn []",
])
def test_flags_a_handler_that_only_reads_an_exception_named_error(body: str) -> None:
    # The exception is not a ledger, nor is what a plain function returns or what a key reads.
    assert _found(body, name="error") == ["f.py::fetch::requests.exceptions.RequestException::1"]


@pytest.mark.parametrize("body", [
    "api_failures.append({'operation': 'list', 'message': str(e)})\nbreak",
    "self.api_failures.append({'endpoint': url})\nreturn []",
    "errors.append(str(e))\nbreak",
    "result.errors.append(str(e))\nbreak",
    "self.record_failure(url, e)\nreturn []",
    "report_failure(str(e), 'target_unreachable')\nreturn 1",
    "records.error = e\nbreak",
    "result['partial_failure'] = True\nreturn []",
    "self.errors[url] = str(e)\nbreak",
    "self.failures[url].append(str(e))\nreturn []",
    "self.by_target[name].failures.append(url)\ncontinue",
    "out['failed_queries'].append(url)\ncontinue",
    "metadata['api_failures'].append({'operation': 'list', 'message': str(e)})\nreturn []",
    "result['errors'].append(str(e))\nreturn []",
    "result.setdefault('errors', []).append(str(e))\nreturn []",
    "self.state().failures.append(url)\ncontinue",
    "result.setdefault('meta', {})['errors'].append(str(e))\nreturn []",
    "self.errors.setdefault(url, []).append(str(e))\nreturn []",
    "self.state().error = str(e)\nreturn []",
    "raise",
    "return error_result(str(e), now())",
    "return {'status': 'error', 'message': str(e)}",
])
def test_passes_a_handler_that_records_or_raises(body: str) -> None:
    assert _found(body) == []


@pytest.mark.parametrize("method", sorted(failure_lint._ADDS))
def test_passes_each_method_that_adds_to_a_ledger(method: str) -> None:
    assert _found(f"self.api_failures.{method}(url)\nreturn []") == []


@pytest.mark.parametrize("body", [
    "errors.append(str(error))\nbreak",
    "self.api_failures.append({'endpoint': url, 'message': str(error)})\nreturn []",
])
def test_passes_a_ledger_when_the_exception_is_named_error(body: str) -> None:
    assert _found(body, name="error") == []


@pytest.mark.parametrize("exc", ["ValueError", "KeyError", "json.JSONDecodeError", "(OverflowError, OSError, ValueError)"])
def test_ignores_handlers_that_are_not_about_requests(exc: str) -> None:
    assert _found("return None", exc) == []


@pytest.mark.parametrize("exc", ["Exception", "(ValueError, Exception)", "HttpResponseError", "ClientError", "OSError",
                                 "BotoCoreError", "NoCredentialsError", "subprocess.CalledProcessError", "ssl.SSLError"])
def test_catch_all_and_vendor_errors_count_as_request_errors(exc: str) -> None:
    assert len(_found("return []", exc)) == 1


def test_passes_a_retry_loop_that_raises_with_the_last_error_afterwards() -> None:
    source = (
        "def send(url):\n"
        "    last_error = None\n"
        "    for attempt in range(3):\n"
        "        try:\n"
        "            return get(url)\n"
        "        except requests.RequestException as e:\n"
        "            last_error = type(e).__name__\n"
        "            if attempt < 2:\n"
        "                continue\n"
        "            break\n"
        "    raise RuntimeError(f'gave up: {last_error}')\n"
    )
    assert list(failure_lint.findings_in(source, "f.py")) == []


def test_flags_a_local_read_later_only_by_a_log_call() -> None:
    source = (
        "def fetch(urls):\n"
        "    error_msg = None\n"
        "    for url in urls:\n"
        "        try:\n"
        "            get(url)\n"
        "        except requests.RequestException as e:\n"
        "            error_msg = str(e)\n"
        "            continue\n"
        "    logger.debug('last error: %s', error_msg)\n"
        "    print(f'last error: {error_msg}')\n"
    )
    assert list(failure_lint.findings_in(source, "f.py")) == ["f.py::fetch::requests.RequestException::1"]


@pytest.mark.parametrize("wrapper", ["if True:", "try:", "with lock:"])
def test_checks_a_function_defined_inside_a_block(wrapper: str) -> None:
    tail = "except ImportError:\n    pass\n" if wrapper == "try:" else ""
    source = (
        f"{wrapper}\n"
        "    def fetch(url):\n"
        "        try:\n"
        "            return get(url)\n"
        "        except requests.RequestException:\n"
        "            return []\n"
        f"{tail}"
        "def outer():\n"
        "    if True:\n"
        "        def inner():\n"
        "            try:\n"
        "                return get(1)\n"
        "            except requests.RequestException:\n"
        "                return []\n"
    )
    assert list(failure_lint.findings_in(source, "f.py")) == [
        "f.py::fetch::requests.RequestException::1", "f.py::outer.inner::requests.RequestException::1"]


@pytest.mark.parametrize("body", ["return out", "logger.warning('skipped: %s', e)"])
def test_known_blind_spots_are_not_flagged(body: str) -> None:
    # A partial list returned as if whole, and a handler that falls through:
    # syntax can't tell these from correct code. Behaviour tests on a fake catch them.
    assert _found(body) == []
