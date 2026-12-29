"""The docs a customer follows: links resolve, and every platform has a page in the standard shape.

The standard shape is described in docs/platform_page_guide.md. Pages written
before it are listed in docs_page_baseline.txt. That list only gets shorter.
"""

import importlib.util
import re
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "tests" / "docs_page_baseline.txt"
GUIDE = "docs/platform_page_guide.md"

# The labels of a platform page's "On this page" line, in order. The headings
# they point to can differ, because other pages link to older headings.
SECTIONS = ("What you get", "Before you start", "Create access", "Test ", "Add it and run it", "Settings")

_spec = importlib.util.spec_from_file_location("gen_platform_reference", ROOT / "tools" / "gen_platform_reference.py")
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)
PLATFORMS = gen.platforms(ROOT)


def test_access_is_the_fetchers_own_paragraph():
    """A platform page sends its reader to this column for permissions, so it must not run on or lose text."""
    doc = {"evidence_set": {"instructions": "Script: x\n\nAccess: Reader on\nthe subscription.\n\nCommands Executed:\n- a"}}
    assert gen._access(doc) == "Reader on the subscription."
    assert gen._access({"evidence_set": {"instructions": "Access: Reader.\nCommands Executed:\n- a"}}) == "Reader."
    assert gen._access({"evidence_set": {"instructions": "Script: x"}}) == ""


def _prose(text):
    """The text with code removed, so that an example link is not checked."""
    text = re.sub(r"^( *)(```+|~~~+).*?^ *\2`*\s*?$", "", text, flags=re.S | re.M)
    return re.sub(r"(`+)(?!`).+?(?<!`)\1(?!`)", "", text)


def _anchors(path):
    """GitHub's anchor for each heading, plus any explicit id."""
    text = re.sub(r"^( *)(```+|~~~+).*?^ *\2`*\s*?$", "", path.read_text(), flags=re.S | re.M)
    out, seen = set(re.findall(r'<a (?:id|name)="([^"]+)"', text)), {}
    for heading in re.findall(r"^#+ +(.*?) *#*$", text, flags=re.M):
        plain = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading).strip().lower()
        slug = re.sub(r"[^\w\- ]", "", plain).replace(" ", "-")
        out.add(f"{slug}-{seen[slug]}" if slug in seen else slug)
        seen[slug] = seen.get(slug, 0) + 1
    return out


def _bad_links(path, text):
    bad = []
    for url in re.findall(r"\]\(<?([^)\s>]+)>?(?: \"[^\"]*\")?\)", text) + re.findall(r'(?:src|href)="([^"]+)"', text):
        if re.match(r"[a-z]+:", url):
            continue  # a website: not checked, so that CI does not depend on it
        target, _, anchor = url.partition("#")
        file = path.parent / target if target else path
        if not file.exists():
            if file.name == "REFERENCE.md" and file.resolve().parent.name in PLATFORMS:
                continue  # the release makes it, so a new platform's page can link to it first
            bad.append(f"{url} (no such file)")
        elif anchor and file.suffix == ".md" and anchor not in _anchors(file):
            bad.append(f"{url} (no such heading)")
    return bad


def _pages():
    out = subprocess.run(["git", "ls-files", "-z", "*.md"], cwd=ROOT, check=True, capture_output=True, text=True).stdout
    # CHANGELOG describes files as they were, and superpowers/ holds old plans. The release updates
    # REFERENCE.md, so it can name a fetcher that is gone: test_reference_page_renders checks a new copy.
    return [p for p in out.split("\0") if p and p != "CHANGELOG.md" and not p.startswith("docs/superpowers/")
            and not re.fullmatch(r"fetchers/[^/]+/REFERENCE\.md", p)]


def test_links_between_pages_resolve():
    bad = {}
    for page in _pages():
        path = ROOT / page
        if path.is_file() and (found := _bad_links(path, _prose(path.read_text()))):
            bad[page] = found
    assert not bad, "\n".join(f"{page}: {', '.join(found)}" for page, found in bad.items())


def test_index_lists_every_guide_and_platform():
    index = ROOT / "docs" / "README.md"
    targets = re.findall(r"\]\(([^)#\s]+)", _prose(index.read_text()))
    listed = {(index.parent / target).resolve() for target in targets}
    pages = {*(ROOT / "docs").glob("*.md"), *(ROOT / "fetchers" / p / "README.md" for p in PLATFORMS)}
    missing = sorted(str(p.relative_to(ROOT)) for p in pages - {index} if p.resolve() not in listed)
    assert not missing, f"docs/README.md does not link to: {', '.join(missing)}. Add a line for each."


def _missing(platform):
    """What the platform's page lacks, or None when it has the standard shape."""
    page = ROOT / "fetchers" / platform / "README.md"
    if not page.is_file():
        return "there is no README.md"
    line = re.search(r"^\*\*On this page:\*\*(.*)$", page.read_text(), flags=re.M)
    if not line:
        return 'there is no "**On this page:**" line'
    labels = re.findall(r"\[([^\]]+)\]\(#[^)]+\)", line[1])
    at = [next((i for i, label in enumerate(labels) if label.startswith(s)), -1) for s in SECTIONS]
    absent = [s.strip() for s, i in zip(SECTIONS, at) if i < 0]
    if absent:
        return f'"On this page" does not link to: {", ".join(absent)}'
    return None if at == sorted(at) else f'"On this page" is not in the standard order: {", ".join(SECTIONS)}'


def _baseline():
    return [x for x in BASELINE.read_text().splitlines() if x and not x.startswith("#")]


@pytest.mark.parametrize("platform", sorted(PLATFORMS))
def test_platform_page_has_the_standard_sections(platform):
    missing = _missing(platform)
    if platform in _baseline():
        assert missing, f"fetchers/{platform}/README.md has the standard shape now: remove it from {BASELINE.name}"
    else:
        assert not missing, f"fetchers/{platform}/README.md: {missing}. See {GUIDE}"


def test_baseline_names_only_platforms():
    assert _baseline() == sorted(set(_baseline()) & set(PLATFORMS))


def _rows(text):
    """Each table row, with its KSI cell: None when the table has no KSI column."""
    ksi_at = None
    lines = text.splitlines()
    dashes = re.compile(r"\|[ :|-]*-[ :|-]*\|")
    for line, after in zip(lines, [*lines[1:], ""]):
        cells = [c.strip() for c in re.split(r"(?<!\\)\|", line)]
        if dashes.fullmatch(after):  # the line above the dashes is the header
            ksi_at = next((i for i, c in enumerate(cells) if re.fullmatch(r"KSIs?", c)), None)
        elif line.startswith("|") and not dashes.fullmatch(line):
            yield line, cells[ksi_at] if ksi_at is not None and ksi_at < len(cells) else None


def _wrong_ksis(cell, real):
    """True when a KSI cell does not name exactly the fetcher's KSIs, with or without the KSI- prefix."""
    return set(re.findall(r"[A-Z]{3}-[A-Z]{3}(?![A-Z-])", cell)) != {k.removeprefix("KSI-") for k in real or []}


@pytest.mark.parametrize("cell, real, wrong", [
    ("IAM-ELP", ["KSI-IAM-ELP"], False),
    ("KSI-IAM-ELP", ["KSI-IAM-ELP"], False),
    ("IAM-ELP, KSI-IAM-AAM", ["KSI-IAM-AAM", "KSI-IAM-ELP"], False),
    ("None set", None, False),
    ("KSI-IAM-AAM", ["KSI-IAM-ELP"], True),
    ("IAM-ELP", ["KSI-IAM-ELP", "KSI-IAM-AAM"], True),
    ("None", ["KSI-IAM-ELP"], True),
    ("", ["KSI-IAM-ELP"], True),
    ("IAM-ELP", None, True),
])
def test_ksi_cells(cell, real, wrong):
    page = f"| Fetcher | KSI |\n|---|---|\n| `x_y` | {cell} |"
    assert [_wrong_ksis(found, real) for _, found in _rows(page)] == [wrong]


@pytest.mark.parametrize("platform", sorted(PLATFORMS))
def test_tables_agree_with_the_fetchers(platform):
    """A table row that names one fetcher gives that fetcher's evidence set and KSIs."""
    page = ROOT / "fetchers" / platform / "README.md"
    if not page.is_file():
        pytest.skip("no page yet; the baseline lists it")
    fetchers = {d["name"]: d for d in (yaml.safe_load(p.read_text()) for p in PLATFORMS[platform])}
    bad = []
    for row, ksis in _rows(page.read_text()):
        named = [n for n in re.findall(r"`([a-z0-9_]+)`", row) if n.startswith(f"{platform}_")]
        if len(named) != 1 or not (sets := re.findall(r"`(EVD-[^`]+)`", row)):
            continue
        if named[0] not in fetchers:
            bad.append(f"{named[0]}: no such fetcher")
            continue
        real = fetchers[named[0]]
        if sets != [real["evidence_set"]["reference_id"]]:
            bad.append(f"{named[0]}: the page says {sets}, fetcher.yaml says {real['evidence_set']['reference_id']}")
        if ksis is not None and _wrong_ksis(ksis, real.get("ksis")):
            bad.append(f"{named[0]}: the page says {ksis or 'nothing'}, fetcher.yaml says {real.get('ksis')}")
    assert not bad, f"fetchers/{platform}/README.md\n" + "\n".join(bad)


@pytest.mark.parametrize("platform", sorted(PLATFORMS))
def test_reference_page_renders(platform):
    """The generator works on today's metadata. How current the committed file is, is the release's job."""
    text = gen.render(ROOT, platform, PLATFORMS[platform])
    names = [yaml.safe_load(p.read_text())["name"] for p in PLATFORMS[platform]]
    assert all(f"[`{n}`](" in text for n in names)
    assert not _bad_links(ROOT / "fetchers" / platform / "REFERENCE.md", _prose(text))
    rows = [re.sub(r"\\\|", "", x) for x in text.splitlines()]
    for before, row in zip(rows, rows[1:]):
        if before.startswith("|") and row.startswith("|"):
            assert before.count("|") == row.count("|"), row
