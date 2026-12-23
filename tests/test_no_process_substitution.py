"""Shell scripts that run as fetchers must not use process substitution.

Process substitution (`done < <(cmd)`, `jq --slurpfile x <(cmd)`) needs
/dev/fd. AWS Lambda has no /dev/fd. There, the redirect fails with
"/dev/fd/63: No such file or directory", the loop body runs 0 times, and the
fetcher exits 0 with evidence that is not complete. Write the command's output
to a temp file and read that file instead. Do not use a here-string (`<<<`):
it gives one empty line when the list is empty.
"""
import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.shell_only

REPO_ROOT = Path(__file__).resolve().parent.parent

# The code that runs where a fetcher runs. install.sh and tools/ run only on a
# person's machine, so they are not checked.
ROOTS = ("fetchers", "comparators", "deploy", "run_and_upload.sh")

_PROCESS_SUBSTITUTION = re.compile(r"[<>]\(")


def _shell_scripts():
    for root in ROOTS:
        path = REPO_ROOT / root
        candidates = [path] if path.is_file() else sorted(path.rglob("*"))
        for candidate in candidates:
            if candidate.suffix in {".sh", ".bash"} and candidate.is_file():
                yield candidate


def find_process_substitution(text):
    """(line number, line) for each line outside a comment that uses <( or >(."""
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        if _PROCESS_SUBSTITUTION.search(line):
            found.append((number, line.strip()))
    return found


@pytest.mark.parametrize(
    "line",
    [
        "done < <(echo \"$clusters\" | jq -r '.[]')",
        "    done < <(jq -r '.[]?.Id' \"$_DISTS_JSON\")",
        "        --slurpfile sources <(echo \"$overall_data_sources\") \\",
        "            <(printf '%s' \"$all_results\") <(printf '%s' \"$response\"))",
        "cmd > >(tee \"$LOG\")",
    ],
)
def test_the_check_finds_process_substitution(line):
    assert find_process_substitution(line) == [(1, line.strip())]


@pytest.mark.parametrize(
    "line",
    [
        "#   done < <(echo \"$clusters\" | jq -r '.[]')",
        "done < \"$_CLUSTER_NAMES\"",
        "x=$(jq -r '.[] | select(.a < 3)' \"$f\")",
        "cat <<'EOF'",
    ],
)
def test_the_check_ignores_other_lines(line):
    assert find_process_substitution(line) == []


def test_no_fetcher_shell_script_uses_process_substitution():
    scripts = list(_shell_scripts())
    assert scripts, "no shell scripts found; ROOTS is wrong"
    offenders = [
        f"{path.relative_to(REPO_ROOT)}:{number}: {line}"
        for path in scripts
        for number, line in find_process_substitution(path.read_text(errors="ignore"))
    ]
    assert not offenders, (
        "process substitution needs /dev/fd, which AWS Lambda does not have; "
        "write the output to a temp file and read that file:\n" + "\n".join(offenders)
    )
