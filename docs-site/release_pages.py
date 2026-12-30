"""The "What changed" page and a page for each release, from releases/*.yaml and CHANGELOG.md."""

from __future__ import annotations

import datetime
import html
import re
from collections import defaultdict
from dataclasses import dataclass, field
from fnmatch import fnmatch
from typing import Callable

from framework.release_notes import _SENTENCE_END, changelog_sections

UNRELEASED = "Unreleased"
LINE_MAX = 200
#: The groups of highlights, in the order of the page: heading, tags.
GROUPS = (
    ("Before you update", {"breaking"}),
    ("Fetchers", {"fetcher"}),
    ("CLI, TUI and Paramify", {"new", "cli", "tui"}),
    ("Improved and fixed", {"improved", "fix", "security", "deprecated"}),
)
SECTIONS = {"Breaking": "Breaking changes", "Security": "Security", "Added": "Added", "Changed": "Changed",
            "Deprecated": "Deprecated", "Removed": "Removed", "Fixed": "Fixed"}


@dataclass
class Release:
    version: str
    date: str
    intro: str
    #: section -> [(lead, details)], as Markdown
    entries: dict[str, list[tuple[str, str]]]
    highlights: list[dict] = field(default_factory=list)
    fetchers: list[dict] = field(default_factory=list)

    @property
    def released(self) -> bool:
        return self.version != UNRELEASED

    @property
    def page(self) -> str:
        return f"release-{self.version.lower()}"

    @property
    def title(self) -> str:
        return f"Version {self.version}" if self.released else "Not in a release yet"

    @property
    def count(self) -> int:
        return sum(len(e) for e in self.entries.values())

    @property
    def breaking(self) -> int:
        return sum(row["tag"] == "breaking" for row in self.highlights) or len(self.entries.get("Breaking", []))


def split_entry(item: str) -> tuple[str, str]:
    """The line that says what changed, and the rest. The line is the bold start, or the first sentence."""
    bold = re.match(r"\*\*(.+?)\*\*", item, re.S)
    if bold:
        lead, rest = bold[1], item[bold.end():]
        if re.match(r"\s*[a-z:(,;\u2014]", rest):  # the sentence goes on after the bold text
            more = re.split(r"\n\s*\n", rest, maxsplit=1)[0]
            sentence = _SENTENCE_END.split(more, maxsplit=1)[0]
            if len(lead + sentence) <= LINE_MAX:
                lead, rest = lead + sentence, rest[len(sentence):]
            else:
                rest = re.sub(r"^[\s:,;\u2014]+", "", rest)
                rest = rest[:1].upper() + rest[1:]
    else:
        paragraph = re.split(r"\n\s*\n", item, maxsplit=1)[0]
        lead = _SENTENCE_END.split(paragraph, maxsplit=1)[0]
        rest = item[len(lead):]
    lead = re.sub(r"\s+", " ", lead).strip()
    return lead, rest.strip("\n").removeprefix(" ").rstrip()


def parse_entries(body: str) -> tuple[str, dict[str, list[tuple[str, str]]]]:
    """The text before the first section, and the entries. Sections with the same name become one."""
    intro, *sections = re.split(r"^### ", body, flags=re.M)
    entries: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for section in sections:
        name, _, text = section.partition("\n")
        for item in re.split(r"^- ", text, flags=re.M)[1:]:
            entries[name.strip()].append(split_entry(re.sub(r"^  ", "", item, flags=re.M)))
    order = [*SECTIONS, *(name for name in entries if name not in SECTIONS)]
    return intro.strip(), {name: entries[name] for name in order if entries.get(name)}


def load_releases(changelog: str, notes: dict[str, dict]) -> list[Release]:
    """Newest first. `notes` is the content of releases/<version>.yaml by version; old releases have none."""
    releases = []
    for version, section in changelog_sections(changelog).items():
        intro, entries = parse_entries(section["body"])
        note = notes.get(version.lower(), {})
        day = datetime.date.fromisoformat(section["date"]) if section["date"] else None
        if entries:
            releases.append(Release(version, f"{day:%B} {day.day}, {day.year}" if day else "", intro, entries,
                                    note.get("highlights") or [], note.get("fetchers") or []))
    return releases


# --------------------------------------------------------------------------- #
# Pages
# --------------------------------------------------------------------------- #

class Writer:
    def __init__(self, paths: dict[str, str], platforms: dict[str, str], convert: Callable[[str], str]) -> None:
        self.paths = paths          # the folder of each fetcher that has a page
        self.platforms = platforms  # its platform
        self.convert = convert

    def fetcher(self, name: str) -> str:
        code = f"<code>{html.escape(name)}</code>"
        return f'<a href="{self.paths[name]}/index.html">{code}</a>' if name in self.paths else code

    def text(self, text: str) -> str:
        """Plain text as HTML, with each fetcher name as a link to its page."""
        return re.sub(r"\b[a-z0-9]+(?:_[a-z0-9]+)+\b",
                      lambda m: self.fetcher(m[0]) if m[0] in self.paths else m[0], html.escape(str(text), quote=False))

    def row(self, row: dict) -> str:
        out = [f'<strong>{self.text(row["title"])}</strong>']
        if row.get("detail"):
            out.append(f'<p>{self.text(row["detail"])}</p>')
        if row.get("fix"):
            out.append(f'<p class="pf-fix"><b>What to do:</b> {self.text(row["fix"])}</p>')
        shown = f'{row["title"]} {row.get("detail", "")} {row.get("fix", "")}'
        names = [n for n in row.get("fetchers") or [] if n not in shown]
        if names:
            out.append(folded([self.fetcher(n) for n in names]))
        # The names say which service the row is about, so the filter also finds it by them.
        matches = [n for n in self.paths if any(fnmatch(n, pattern) for pattern in row.get("fetchers") or [])]
        about = " ".join(sorted({self.platforms[n] for n in matches} | set(row.get("fetchers") or [])))
        return f'<div class="pf-change" data-s="{html.escape(about.lower())}">{"".join(out)}</div>'

    def highlights(self, release: Release, level: str) -> str:
        out = []
        for heading, tags in GROUPS:
            rows = [self.row(r) for r in release.highlights if r["tag"] in tags]
            if rows:
                out.append(group(f"{level} {heading}", '<div class="pf-changes">\n' + "\n".join(rows) + "\n</div>"))
        return "\n".join(out)

    def fetcher_notes(self, release: Release) -> str:
        by_platform = defaultdict(list)
        for f in release.fetchers:
            by_platform[self.platforms.get(f["name"], "Other")].append(f)
        out = []
        for platform in sorted(by_platform, key=lambda p: (p == "Other", p.lower())):
            by_note = defaultdict(list)  # many fetchers can have the same note: one row for all of them
            for f in by_platform[platform]:
                by_note[f["note"]].append(f'{self.fetcher(f["name"])} <small>{html.escape(str(f["version"]))}</small>')
            rows = "\n".join(
                f'<div class="pf-change" data-s="{html.escape(platform.lower())}">'
                + (f"{names[0]}<p>{self.text(note)}</p>" if len(names) == 1 else
                   f"<strong>{self.text(note)}</strong><p>" + ", ".join(names) + "</p>") + "</div>"
                for note, names in by_note.items())
            out.append(f'<details class="pf-fold"><summary>{html.escape(platform)} '
                       f'<small>{len(by_platform[platform])}</small></summary>\n{rows}\n</details>')
        return "\n".join(out)

    def entry(self, lead: str, details: str) -> str:
        if not details:
            return f'<div class="pf-change pf-entry" markdown="span">{self.convert(lead)}</div>'
        return (f'<details class="pf-change pf-entry" markdown><summary markdown="span">{self.convert(lead)}</summary>'
                f"\n\n{self.convert(details)}\n\n</details>")

    def release_page(self, release: Release) -> str:
        when = f"Released on {release.date}. " if release.released else (
            "These changes are on the `main` branch, and will be in the next release. You have them if you follow "
            "`main`. ")
        out = [front_matter(f"{release.title}: what changed",
                            f"What changed in Paramify Fetchers {release.version}: what to do before you update, "
                            "new fetchers and fixes."),
               '<p class="pf-crumb"><a href="CHANGELOG.html">What changed</a></p>\n',
               f"# {release.title}\n",
               f"{when}To update, run `paramify update`.\n",
               self.convert(release.intro) + "\n",
               FILTER]
        if release.highlights:
            out.append(self.highlights(release, "##"))
        if release.fetchers:
            out.append(group(f"## Fetcher changes by service\n\n{len(release.fetchers)} fetchers have a new version.",
                             self.fetcher_notes(release)))
        out.append("## Every change\n\nSelect a line to read the details.\n" if release.highlights else "")
        level = "###" if release.highlights else "##"
        for name, entries in release.entries.items():
            out.append(group(f"{level} {SECTIONS.get(name, name)}", "\n".join(self.entry(*e) for e in entries)))
        return "\n".join(out)

    def index_page(self, releases: list[Release], description: str) -> str:
        latest = next(r for r in releases if r.released)
        out = [front_matter("What changed", description),
               "# What changed\n",
               f"The latest release is {latest.version}, from {latest.date}. To update, run `paramify update`. "
               "[How updates work](docs/versioning_guide.md)\n",
               f"## {latest.title}\n",
               self.highlights(latest, "###"),
               f"[See all {latest.count} changes in {latest.version}]({latest.page}.md){{ .md-button }}\n"]
        pending = next((r for r in releases if not r.released), None)
        if pending:
            out.append(f"## {pending.title}\n\n[{pending.count} changes]({pending.page}.md) are on the `main` branch, "
                       "and will be in the next release.\n")
        out.append("## All releases\n\n| Version | Date | Changes | Breaking |\n|---|---|---|---|")
        out += [f"| [{r.version}]({r.page}.md) | {r.date} | {r.count} | {r.breaking or 'None'} |"
                for r in releases if r.released]
        return "\n".join(out) + "\n"


FILTER = """<form class="pf pf-only" id="pf-changes-filter"><label for="only">Show only</label>\
<input id="only" name="only" type="search" autocomplete="off" placeholder="A service or fetcher, such as Okta">\
<p id="pf-changes-count" class="pf-count" aria-live="polite"></p></form>
"""


def folded(names: list[str]) -> str:
    """The fetchers of a highlight. A long list is closed. Not for use in <details>: the site generator breaks the page."""
    text = f'<p>{", ".join(names)}</p>'
    return text if len(names) <= 6 else f"<details><summary>{len(names)} fetchers</summary>{text}</details>"


def group(heading: str, content: str) -> str:
    """A heading and its rows. The filter hides the group when it hides each row."""
    return f'<div class="pf-group" markdown>\n\n{heading}\n\n{content}\n\n</div>\n'


def front_matter(title: str, description: str) -> str:
    return f'---\ntitle: "{title}"\ndescription: "{description}"\nhide: [navigation]\n---\n'
