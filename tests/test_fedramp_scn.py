"""The significant change parser reads any description in linear time, and a malformed URI is a validation error."""

from __future__ import annotations

import signal
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "_lib"))
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "gitlab" / "_shared"))

import fedramp_scn as scn  # noqa: E402
import gitlab_sections  # noqa: E402

# About GitLab's default limit for a description. Linear parsing takes well under a second or two at this size,
# and a quadratic pattern takes minutes, so the bound does not depend on how busy the machine is.
SIZE = 1_000_000
TIME_LIMIT_SECONDS = 30
CPO_URI = "https://trust.example.com/artifacts/cpo%20(1).json"
RUN = " " * SIZE


@pytest.fixture
def time_limit():
    def stop(signum, frame):
        pytest.fail(f"parsing took more than {TIME_LIMIT_SECONDS} seconds")

    previous = signal.signal(signal.SIGALRM, stop)
    signal.setitimer(signal.ITIMER_REAL, TIME_LIMIT_SECONDS)
    yield
    signal.setitimer(signal.ITIMER_REAL, 0)
    signal.signal(signal.SIGALRM, previous)


def flagged(body):
    return f"## Significant Change\n- [x] Significant Change\n{body}\n"


def parse(description):
    """What the SCN fetchers do with one description."""
    text = scn.strip_comments(description)
    marked = [bool(p.search(text)) for p in (
        scn.MARKER_RE, scn.UNTICKED_MARKER_RE, scn.ROUTINE_RECURRING_RE, scn.EMERGENCY_RE)]
    form = scn.parse_change_request_form(text)
    section = scn.extract_section(text, "Significant Change")
    body, extras, notes = scn.build_scn(section or "", text, CPO_URI, "A title")
    errors = scn.validate_scn(scn.load_validator(), body)
    return {"marked": marked, "form": form, "scn": body, "extras": extras, "notes": notes, "errors": errors}


LONG_DESCRIPTIONS = {
    "blank lines, then a checkbox and spaces": "\n" * (SIZE // 2) + "- [x]" + " " * (SIZE // 2) + "z",
    "blank lines, then an empty checkbox and spaces": "\n" * (SIZE // 2) + "- [ ]" + " " * (SIZE // 2) + "z",
    "repeated significant": "- [x] " + "significant  " * (SIZE // 13),
    "comment openers": "<!--" * (SIZE // 4),
    "spaces in a heading": flagged(f"# a{RUN}b"),
    "spaces in a bold label": flagged(f"**{RUN}x"),
    "spaces before a lone asterisk": flagged(f"**a{RUN}*x"),
    "spaces after a bold label": flagged(f"**a**{RUN}x"),
    "bold bracket openers in a heading": flagged("# " + "**[" * (SIZE // 3)),
    "bold bracket openers before one bracket": flagged("# " + "**[" * (SIZE // 3) + "] x"),
    "bold bracket openers on a marker line": flagged("**Reason** *(`reason`)* " + "**[" * (SIZE // 3)),
    "parentheses on a marker line": flagged("**Reason** *(`reason`)* " + "(a" * (SIZE // 2)),
    "spaces in a ticked label": f"### Scope\n- [x] a{RUN}b\n",
    "dashes in a ticked label": f"### Scope\n- [x] a{'-' * SIZE}b\n",
    "link openers in a ticked label": "### Scope\n- [x] " + "[](" * (SIZE // 3) + "\n",
    "brackets in a ticked label": "### Scope\n- [x] " + "[" * SIZE + "\n",
    "link openers in a field": flagged("### Reason\n" + "[](" * (SIZE // 3)),
    "a letter and spaces in a field": flagged(f"### Reason\nn{RUN}x"),
    "spaces in a bullet": flagged(f"### Impacted Controls\n- a{RUN}b"),
    "dashes in a milestone": flagged(f"### Milestones\n- a{'-' * SIZE}b"),
    "a long word in the package URI": flagged("**Certification Package Overview URI:** " + "a" * SIZE + " b"),
    "annotated empty headings": "# (`impactAnalysis`)\n" * (SIZE // 21),
}


@pytest.mark.parametrize("description", LONG_DESCRIPTIONS.values(), ids=LONG_DESCRIPTIONS.keys())
def test_a_long_description_is_parsed_in_linear_time(description, time_limit):
    parse(description)
    gitlab_sections.read_sections(description, ["Scope", "Root cause"], 4000)


def test_long_content_is_kept_whole():
    label = "a" + "-" * 5000 + "b"
    assert parse(f"### Scope\n- [x] {label} -- \n")["form"]["scope"] == [label]
    word = "word " * 5000
    assert parse(flagged(f"### Reason\n{word}"))["scn"]["reason"] == word.strip()


@pytest.mark.parametrize("uri", ["https://[x", "https://x]/cpo.json", "https://[not-an-address]/cpo.json"])
def test_a_malformed_package_uri_is_a_validation_error(uri):
    result = parse(flagged(
        "**Change Type:** Adaptive\n\n### Reason\nTo patch.\n\n"
        f"**Certification Package Overview URI** *(`certificationPackageOverviewUri`)* `{uri}`"))
    assert result["scn"]["certificationPackageOverviewUri"] == uri
    assert "certificationPackageOverviewUri: not an absolute URI" in result["errors"]


@pytest.mark.parametrize("text, expected", [
    ("- [x] Significant Change", True),
    ("\n\n  * [X]   A **significant   change** here", True),
    ("- [x]\n\nSignificant\nchange", True),
    ("- [ ] Significant Change", False),
    ("- [x] Significant\n- [ ] change", False),
    ("text - [x] Significant Change", False),
])
def test_the_ticked_marker(text, expected):
    assert bool(scn.MARKER_RE.search(text)) is expected


@pytest.mark.parametrize("text, expected", [
    ("a<!-- b -->c<!-- d\ne -->f", "acf"),
    ("a<!-- b --> c <!-- open", "a c <!-- open"),
    ("<!--> a --> b", " b"),
    ("--> a <!--", "--> a <!--"),
])
def test_strip_comments(text, expected):
    assert scn.strip_comments(text) == expected


@pytest.mark.parametrize("text, expected", [
    ("see [docs](https://example.com) now", "see docs now"),
    ("[a] [b](c) [d](e", "[a] b [d](e"),
    ("[ABC [x](u)", "ABC [x"),
    ("[](u)[y](v)", "y"),
])
def test_link_text(text, expected):
    assert scn.link_text(text) == expected


@pytest.mark.parametrize("text, expected", [
    (r"**Change Type** **\[REQUIRED\]**", "**Change Type**  "),
    ("** [a] ** b **[c] d", "  b **[c] d"),
    ("**[a **[b]** c", "  c"),
])
def test_drop_bold_brackets(text, expected):
    assert scn.drop_bold_brackets(text) == expected


@pytest.mark.parametrize("text, expected", [
    ("at 12https://example.com/a, thanks", "https://example.com/a"),
    ("see a.b+c://host/x now", "a.b+c://host/x"),
    ("http:// none ftp://h/f", "ftp://h/f"),
    ("no address here", None),
])
def test_extract_uri_from_prose(text, expected):
    assert scn.extract_uri(text) == expected
