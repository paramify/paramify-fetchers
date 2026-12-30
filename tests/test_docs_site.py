"""The documentation site (docs-site/): links, lists and alerts convert, and the commands on each fetcher page work."""

import re
import shlex
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "docs-site"))

import fetcher_pages  # noqa: E402
import release_pages  # noqa: E402
from convert import convert_alerts, indent_lists, rewrite_links, shorten  # noqa: E402

from framework import api  # noqa: E402


def _contracts():
    out = {}
    for category in api.catalog(ROOT)["categories"]:
        shared = (category.get("platform") or {}).get("config") or []
        out |= {f["name"]: {**f, "platform_config": shared} for f in category["fetchers"]}
    return out


CONTRACTS = _contracts()


def _manifest(lines):
    """The manifest that the commands on a page make, through the functions that the CLI calls."""
    m = {"run": {"fetchers": []}}
    for line in lines:
        words = shlex.split(line, comments=True)[1:]
        if words[0] != "manifest" or words[1] == "new":
            continue
        verb, rest = words[1], words[2:words.index("-f")]
        if verb == "add":
            api.add_entry(m, rest[0], api.discover_fetchers(ROOT))
        elif verb == "set-secret":
            api.set_secret(m, *rest)
        elif verb == "set-config":
            api.set_fetcher_config(m, rest[0], *rest[1].split("=", 1))
        elif verb == "set-platform-config":
            api.set_platform_config(m, rest[0], *rest[1].split("=", 1))
        else:
            assert verb == "add-target", line
            pairs = [w.split("=", 1) for w in rest[1:] if "=" in w]
            secrets = {k: v for k, v in pairs if f"--secret {k}={v}" in line}
            api.add_target(m, rest[0], {k: v for k, v in pairs if k not in secrets}, secrets)
    return m


# One of each kind of page: a plain secret, no secret, a target with its own secret, settings of the platform, a scan
# report, and a fetcher that adds others.
@pytest.mark.parametrize("name", [
    "okta_phishing_resistant_mfa", "aws_iam_mfa_status", "gitlab_project_summary", "jira_change_requests",
    "wiz_issues_report", "rippling_vs_okta_users", "azure_change_work_items"])
def test_the_commands_on_a_fetcher_page_make_a_valid_manifest(name):
    lines = fetcher_pages.commands(CONTRACTS[name], CONTRACTS)
    errors = api.validate(_manifest(lines), ROOT)
    if CONTRACTS[name]["kind"] == "issue_report":
        assert any("assessments select" in line for line in lines)
        errors = [e for e in errors if "assessments select" not in e]  # the reader chooses the assessment in Paramify
    assert errors == []


def test_each_fetcher_has_commands():
    for name, contract in CONTRACTS.items():
        lines = fetcher_pages.commands(contract, CONTRACTS)
        assert lines[1].startswith(f"paramify manifest add {name} ")
        assert "None" not in " ".join(lines), name


def test_an_unreviewed_sample_shows_only_field_names():
    sample = {"reviewed": False, "payload": {"owner": "secret-name"},
              "collections": [{"fields": {"Name": 2, "1111-2222": 1}}]}
    text = fetcher_pages._sample(sample, "url")
    assert "`Name`" in text
    assert "secret-name" not in text and "1111-2222" not in text


def test_a_reviewed_sample_shows_the_evidence():
    assert '"owner": "user1"' in fetcher_pages._sample({"reviewed": True, "payload": {"owner": "user1"}}, "url")


@pytest.mark.parametrize("md, expected", [
    ("[a](x.md)", "[a](X)"),
    ("[`a`](x.md)", "[`a`](X)"),
    ('<img src="x.md">', '<img src="X">'),
    ("`[a](x.md)`", "`[a](x.md)`"),
    ("```\n[a](x.md)\n```", "```\n[a](x.md)\n```"),
    ("[a]: x.md", "[a]: X"),
])
def test_links_change_but_code_does_not(md, expected):
    assert rewrite_links(md, lambda url, raw: "X") == expected


@pytest.mark.parametrize("md, expected", [
    ("text\n- a\n  - b", "text\n\n- a\n    - b"),
    ("1) a\n   more", "1. a\n    more"),
    ("- a\n\n  ```\n  - x\n  ```", "- a\n\n    ```\n    - x\n    ```"),
])
def test_lists_get_the_indent_that_the_site_needs(md, expected):
    assert indent_lists(md) == expected


def test_alerts_become_admonitions():
    assert convert_alerts("> [!IMPORTANT]\n> Read this.\n\nnext") == '!!! info "Important"\n\n    Read this.\n\nnext'


def test_a_long_description_ends_at_a_sentence():
    text = "This is the first sentence, and it is long enough to stand alone as text. " + "word " * 40
    assert shorten(text) == "This is the first sentence, and it is long enough to stand alone as text."
    assert len(shorten("word " * 60)) <= 160 and re.search(r"word\.\.\.$", shorten("word " * 60))


@pytest.mark.parametrize("item, expected", [
    ("**A thing changed.** Here is why.", ("A thing changed.", "Here is why.")),
    ("**`okta_x` 0.2.0** reads all\nusers. It read one page.", ("`okta_x` 0.2.0 reads all users.", "It read one page.")),
    ("No bold text here. The rest.", ("No bold text here.", "The rest.")),
    ("**Long:** " + "word " * 60, ("Long:", "Word " + ("word " * 59).rstrip())),
])
def test_a_changelog_entry_splits_into_one_line_and_its_details(item, expected):
    assert release_pages.split_entry(item) == expected


def test_the_release_pages_have_each_changelog_entry():
    changelog = (ROOT / "CHANGELOG.md").read_text()
    releases = release_pages.load_releases(changelog, {})
    assert sum(r.count for r in releases) == len(re.findall(r"^- ", changelog, re.M))
    for release in releases:
        for lead, _ in sum(release.entries.values(), []):
            assert lead and lead.count("`") % 2 == 0, (release.version, lead)


def test_a_breaking_row_says_what_to_do_and_links_its_fetcher():
    writer = release_pages.Writer({"okta_mfa": "fetchers/okta/mfa"}, {"okta_mfa": "Okta"}, str)
    row = writer.row({"tag": "breaking", "title": "okta_mfa renames <a> field", "fix": "Read factors",
                      "fetchers": ["okta_*"]})
    assert '<a href="fetchers/okta/mfa/index.html"><code>okta_mfa</code></a> renames &lt;a&gt; field' in row
    assert "<b>What to do:</b> Read factors" in row
    assert 'data-s="okta okta_*"' in row
