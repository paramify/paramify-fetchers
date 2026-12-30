#!/usr/bin/env python3
"""Build the documentation site from the Markdown and the fetcher.yaml files of this repo.

    pip install -e . -r docs-site/requirements.txt
    python docs-site/build.py
    python -m http.server -d docs-site/site        # then open http://localhost:8000

It writes content/ and mkdocs.yml, runs Zensical, and checks each link in site/. All three are ignored by git.
Set SITE_URL to build for another address.
"""

from __future__ import annotations

import fnmatch
import html
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path[:0] = [str(REPO), str(HERE)]

from check import check  # noqa: E402
from convert import (  # noqa: E402
    convert,
    demote_headings,
    plain_text,
    rewrite_links,
    shorten,
    stop_zoom,
)
from fetcher_pages import Fetcher, page, without_ksi_prefix  # noqa: E402
from release_pages import Writer, load_releases  # noqa: E402

from framework import api  # noqa: E402

CONTENT = HERE / "content"
SITE = HERE / "site"
GITHUB = "https://github.com/paramify/paramify-fetchers/"
SITE_URL = "https://paramify.github.io/paramify-fetchers/"

TOP_PAGES = ("README.md", "CONTRIBUTING.md", "CHANGELOG.md", "SECURITY.md", "validators/README.md",
             "releases/README.md")
PAGE_DIRS = ("docs/", "uploaders/", "deploy/")
# The home page replaces README.md. A link to a section that it does not have goes to the guide on that subject.
HOME_IDS = {"#how-it-works", "#supported-services", "#try-it"}
README_SECTIONS = {
    "#install": "docs/install_guide.md",
    "#get-started": "docs/getting_started.md",
    "#the-tui": "docs/tui_guide.md",
    "#using-the-cli": "docs/cli_guide.md",
}
# The menu comes from docs/README.md. These link texts do not make sense there without the text around them.
MENU_LABELS = {
    "read only one subscription": "Azure: read one subscription",
    "write its page": "Write a platform page",
    "highlights": "Release highlights",
    "reference": "Comparator reference",
    "API key and options": "Uploader: API key and options",
    "scan reports": "Uploader: scan reports",
    "fetcher scripts": "Uploader: fetcher scripts",
    "validators": "Uploader: validators",
    "Issue-report fetcher": "Write an issue-report fetcher",
    "Pipeline fetcher": "Write a pipeline fetcher",
    "Splunk fetcher": "Write a Splunk fetcher",
    "Comparator": "Write a comparator",
    "CONTRIBUTING": "How to contribute",
}
# A search engine shows the description of a page. The default is its first paragraph, which does not suit these.
DESCRIPTIONS = {
    "docs/README.md": "Guides to install Paramify Fetchers, connect your platforms, collect compliance evidence, "
                      "and send it to Paramify.",
    "docs/ksi_mapping.md": "See which fetchers collect evidence for each FedRAMP 20x Key Security Indicator (KSI), "
                           "by indicator family.",
    "docs/install_guide.md": "Install Paramify Fetchers on macOS, Linux or WSL: the install script, the manual steps, "
                             "and troubleshooting.",
    "docs/uploader_guide.md": "Upload collected compliance evidence to Paramify evidence sets with the paramify "
                              "upload command.",
    "docs/versioning_guide.md": "Update Paramify Fetchers safely: follow the main branch, or stay on one release.",
    "docs/suggest_validator_guide.md": "Write validators for your compliance evidence with an AI agent and the "
                                       "suggest-validator skill.",
    "docs/azure_read_scope.md": "Limit the Azure fetchers to one subscription.",
    "docs/platform_onboarding_guide.md": "Add a new platform to Paramify Fetchers with the onboard-platform skill.",
    "fetchers/splunk/README.md": "Collect compliance evidence about Splunk, or send assets, vulnerabilities and "
                                 "searches that Splunk holds to Paramify.",
    "fetchers/qualys/REPORTS.md": "Send Qualys scan reports to Paramify assessments with two read-only fetchers.",
    "CONTRIBUTING.md": "How to contribute to Paramify Fetchers: report a problem, ask for a fetcher, or send a pull "
                       "request.",
    "CHANGELOG.md": "What changed in each release of Paramify Fetchers: what to do before you update, new "
                    "fetchers and fixes.",
    "deploy/README.md": "Run Paramify Fetchers on a schedule in a container, and upload the compliance evidence to "
                        "Paramify.",
}
# Shown when a reader points at the term, like the name of each KSI.
TERMS = {
    "KSI": "Key Security Indicator, a FedRAMP 20x requirement",
    "KSIs": "Key Security Indicators, the FedRAMP 20x requirements",
    "TUI": "Terminal UI, the screen that opens with paramify tui",
}


def git(*args: str) -> list[str]:
    return subprocess.check_output(["git", *args], cwd=REPO, text=True).splitlines()


def matches(path: str, pattern: str) -> bool:
    return fnmatch.fnmatch(path, pattern + "*" if pattern.endswith("/") else pattern)


def destination(path: str) -> str:
    """Where a page of the repo is on the site. A README is the index of its folder."""
    return re.sub(r"(^|/)README\.md$", r"\1index.md", path)


def attr(text: object) -> str:
    return html.escape(str(text), quote=True)


class Sources:
    """The files of the repo that go on the site, and where a link between them leads."""

    def __init__(self) -> None:
        self.files = git("ls-files")
        lines = [line.strip() for line in (HERE / "exclude.txt").read_text().splitlines()]
        self.patterns = [line for line in lines if line and not line.startswith("#")]
        for pattern in self.patterns:
            if not any(matches(f, pattern) for f in self.files):
                print(f"warning: exclude.txt: no file matches {pattern}")
        kept = [f for f in self.files if not any(matches(f, p) for p in self.patterns)]
        self.pages = {f for f in kept if f.endswith(".md") and (
            f in TOP_PAGES or f.startswith(PAGE_DIRS) or re.fullmatch(r"fetchers/[^/]+/[^/]+\.md", f))}
        self.assets = {f for f in kept if re.search(r"\.(png|jpe?g|svg|gif|webp|html)$", f)
                       and f.startswith(("docs/", "fetchers/logos/"))}
        #: The page of each release, by the anchor of its heading in CHANGELOG.md on GitHub.
        self.release_pages = {
            "#" + re.sub(r"[^a-z0-9 -]", "", heading.lower()).replace(" ", "-"): f"release-{version.lower()}.md"
            for heading, version in re.findall(r"^## (\[([^\]]+)\].*)$", (REPO / "CHANGELOG.md").read_text(), re.M)}
        #: The folder of each fetcher that gets a page: its platform has one.
        self.fetcher_dirs = {
            posixpath.dirname(f) for f in kept if re.fullmatch(r"fetchers/[a-z0-9]\w*/[^/_][^/]*/fetcher\.yaml", f)
            and f"fetchers/{f.split('/')[1]}/README.md" in self.pages}

    def resolve(self, page_path: str, url: str, raw_html: bool) -> str:
        """The address on the site of a link in a page, or on GitHub for a file that the site does not have."""
        if not url or re.match(r"[A-Za-z][A-Za-z0-9+.-]*:|#|//", url):
            return url
        path, _, anchor = url.partition("#")
        anchor = f"#{anchor}" if anchor else ""
        folder = posixpath.dirname(page_path)
        target = posixpath.normpath(posixpath.join(folder, path))
        target = "" if target == "." else target
        if target == "README.md" and anchor and anchor not in HOME_IDS:
            if anchor not in README_SECTIONS:
                return f"{GITHUB}blob/main/README.md{anchor}"
            target, anchor = README_SECTIONS[anchor], ""

        site_path = self._site_path(target)
        if target == "CHANGELOG.md" and anchor in self.release_pages:
            site_path, anchor = self.release_pages[anchor], ""
        if site_path:
            relative = posixpath.relpath(site_path, folder or ".")
            return (relative[:-3] + ".html" if raw_html else relative) + anchor
        if target in self.assets or not (REPO / target).exists():
            return url  # an image, or a page that this script makes; check.py finds a link to nothing
        kind = "tree" if (REPO / target).is_dir() else "blob"
        return f"{GITHUB}{kind}/main/{target}{anchor}"

    def _site_path(self, target: str) -> str:
        fetcher = re.sub(r"/(README\.md|fetcher\.yaml)$", "", target)
        if fetcher in self.fetcher_dirs:
            return f"{fetcher}/index.md"
        for candidate in (target, posixpath.join(target, "README.md")):
            if candidate in self.pages:
                return destination(candidate)
        return ""

    def convert(self, page_path: str, md: str) -> str:
        return convert(md, lambda url, raw_html: self.resolve(page_path, url, raw_html))


def write(path: str, text: str) -> None:
    target = CONTENT / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)


# --------------------------------------------------------------------------- #
# The pages that the repo has
# --------------------------------------------------------------------------- #

def last_updated(pages: set[str]) -> dict[str, str]:
    dates: dict[str, str] = {}
    day = ""
    for line in git("log", "--format=@%cd", "--date=format:%B %e, %Y", "--name-only", "--", *sorted(pages)):
        if line.startswith("@"):
            day = re.sub(" +", " ", line[1:])
        elif line:
            dates.setdefault(line, day)
    return dates


def describe(path: str, title: str, body: str) -> str:
    """The description of a page for search engines: ours, or its first paragraph."""
    platform = re.split(r": all fetchers| fetchers?: details", title)[0]
    if path in DESCRIPTIONS:
        return DESCRIPTIONS[path]
    if path.endswith("/REFERENCE.md"):
        return (f"Every {platform} fetcher in Paramify Fetchers: the compliance evidence that it collects, "
                "and its settings.")
    if path.endswith("/DETAILS.md"):
        return f"How the {platform} evidence fetchers behave in unusual cases, and how to investigate a result."
    for paragraph in re.split(r"\n\s*\n", body):
        paragraph = paragraph.strip()
        if paragraph and not re.match(r"[<\[!#>|`*\-]|New to the", paragraph):
            return shorten(plain_text(paragraph))
    return ""


def front_matter(path: str, md: str, updated: str) -> str:
    heading = re.search(r"^# (.+)$", md, re.M)
    title = plain_text(heading[1]) if heading else path
    about = describe(path, title, md[heading.end():] if heading else md)
    lines = [f"source: {path}", f"updated: {json.dumps(updated)}", f"title: {json.dumps(title, ensure_ascii=False)}"]
    if about:
        lines.append(f"description: {json.dumps(about, ensure_ascii=False)}")
    return "---\n" + "\n".join(lines) + "\n---\n\n"


def write_home(sources: Sources) -> None:
    """The home page: home.md.tmpl, with the logos and the diagram of README.md."""
    readme = (REPO / "README.md").read_text()
    cells = re.findall(r'<td[^>]*><a href="([^"]+)">(.*?)</a><br><sub>(.*?)</sub></td>', readme)
    grid = "\n".join(f'<a href="{path}">{image}<span>{name}</span></a>'
                     for path, image, name in cells if f"{path}README.md" in sources.pages)
    diagram = re.search(r"<picture>(?:(?!</picture>).)*how-it-works.*?</picture>", readme)
    if not grid or not diagram:
        sys.exit("README.md no longer has the table of services or the how-it-works diagram that the home page uses.")
    fetchers = [f for f in sources.files if re.fullmatch(r"fetchers/(?!_)[^/]+/(?!_)[^/]+/fetcher\.yaml", f)]
    text = ((HERE / "home.md.tmpl").read_text()
            .replace("@@DIAGRAM@@", diagram[0])
            .replace("@@COUNT@@", str(len(fetchers) // 100 * 100))
            .replace("@@GRID@@", f'<div class="services">\n{grid}\n</div>'))
    # The template is already in the format of the site, so only its links change.
    write("index.md", stop_zoom(rewrite_links(text, lambda url, raw: sources.resolve("README.md", url, raw))))


def write_pages(sources: Sources) -> None:
    updated = last_updated(sources.pages)
    for asset in sources.assets:
        target = CONTENT / asset
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(REPO / asset, target)
    for path in sources.pages - {"README.md", "CHANGELOG.md"}:
        md = (REPO / path).read_text()
        text = sources.convert(path, md.replace("<details>", "<details markdown>"))
        if path == "docs/ksi_mapping.md":
            text = link_ksis_to_search(text)
        write(destination(path), front_matter(path, md, updated.get(path, "")) + text)


def link_ksis_to_search(text: str) -> str:
    return re.sub(r"(^#### `KSI-([A-Z]+-[A-Z]+)`.*?)(?=^<details|^#)",
                  r"\1[Search and filter these fetchers](../find.md?ksi=\2)\n\n", text, flags=re.S | re.M)


# --------------------------------------------------------------------------- #
# The fetchers: the search, and a page for each one
# --------------------------------------------------------------------------- #

def load_contracts() -> dict[str, dict]:
    """What each fetcher needs, as `paramify describe --json` gives it, with the settings of its platform."""
    contracts = {}
    for category in api.catalog(REPO)["categories"]:
        shared = (category.get("platform") or {}).get("config") or []
        for fetcher in category["fetchers"]:
            contracts[fetcher["name"]] = {**fetcher, "platform_config": shared}
    return contracts


def service_logos() -> dict[str, str]:
    readme = (REPO / "README.md").read_text()
    links = re.findall(r'<a href="fetchers/([^/"]+)/[^"]*">(.*?)</a>', readme)
    return {category: re.findall(r'<img src="([^"]+)"', image)[-1] for category, image in links if "/logos/" in image}


def load_fetchers(sources: Sources, contracts: dict[str, dict], ksi_names: dict[str, str]) -> list[Fetcher]:
    logos = service_logos()
    platforms = api.discover_platforms(REPO)
    fetchers = []
    for path in sorted(sources.fetcher_dirs):
        category = path.split("/")[1]
        if category not in logos:
            continue
        spec = yaml.safe_load((REPO / path / "fetcher.yaml").read_text())
        name = spec["name"]
        evidence_set = spec.get("evidence_set") or {}
        platform = (platforms[category].display_name if category in platforms else None) or category
        description = without_ksi_prefix(re.sub(r"\s+", " ", spec.get("description", "")).strip())
        if len(description) > 230:
            description = (description[:230].rsplit(". ", 1)[0].rstrip(".") + "." if ". " in description[60:230]
                           else description[:226].rsplit(" ", 1)[0] + "...")
        ksis = [k.removeprefix("KSI-") for k in spec.get("ksis") or []]
        words = [name, name.replace("_", " "), evidence_set.get("name") or "", description, platform,
                 evidence_set.get("reference_id") or "", *ksis, *(ksi_names.get(k, "") for k in ksis)]
        fetchers.append(Fetcher(
            name=name, title=evidence_set.get("name") or name.replace("_", " ").capitalize(), description=description,
            platform=platform, category=category, logo=logos[category], path=path, contract=contracts[name],
            ksis=ksis, search_text=" ".join(words).lower().replace("ksi-", "")))
    return fetchers


def related(fetcher: Fetcher, fetchers: list[Fetcher], limit: int = 5) -> list[Fetcher]:
    """The fetchers that share the most KSIs, with those of the same platform first."""
    def shared(other: Fetcher) -> int:
        return len(set(other.ksis) & set(fetcher.ksis))

    others = [f for f in fetchers if f is not fetcher and shared(f)]
    return sorted(others, key=lambda f: (f.category != fetcher.category, -shared(f)))[:limit]


def write_fetcher_pages(sources: Sources, fetchers: list[Fetcher], contracts: dict[str, dict],
                        ksi_names: dict[str, str]) -> None:
    paths = {f.name: f.path for f in fetchers}
    for f in fetchers:
        readme, sample = REPO / f.path / "README.md", REPO / f.path / "sample.json"
        body = sources.convert(f"{f.path}/README.md", demote_headings(readme.read_text())) if readme.exists() else ""
        example = json.loads(sample.read_text()) if sample.exists() else None
        write(f"{f.path}/index.md",
              page(f, contracts, ksi_names, body, example, related(f, fetchers), paths, GITHUB))


def search_row(f: Fetcher, ksi_names: dict[str, str]) -> str:
    ksis = "".join(f'<span title="{attr(ksi_names.get(k, ""))}">{k}</span>' for k in f.ksis)
    return (
        f'<div class="pf-row" data-p="{attr(f.category)}" data-k="{" ".join(f.ksis)}" data-s="{attr(f.search_text)}">'
        f'<img class="off-glb" src="{f.logo}" alt="" loading="lazy"><div>'
        f'<a class="pf-name" href="{f.path}/index.html">{attr(f.title)}</a><p>{attr(f.description)}</p>'
        f'<div class="pf-meta"><code>{f.name}</code>{ksis}'
        f'<a href="fetchers/{f.category}/index.html">Set up {attr(f.platform)}</a>'
        f'<a href="{GITHUB}tree/main/{f.path}">Source</a>'
        f'<button type="button" data-copy="paramify describe {f.name}">Copy command</button></div></div></div>')


def write_search(fetchers: list[Fetcher], ksi_names: dict[str, str]) -> None:
    index = [{"t": f.title, "p": f.platform, "l": f.logo, "s": f.search_text, "u": f"{f.path}/index.html"}
             for f in fetchers]
    write("assets/fetchers.json", json.dumps(index, ensure_ascii=False))
    services = sorted({(f.platform, f.category) for f in fetchers}, key=lambda s: s[0].lower())
    used = {k for f in fetchers for k in f.ksis}
    write("find.md", (HERE / "find.md.tmpl").read_text()
          .replace("@@SERVICES@@", "".join(f'<option value="{c}">{attr(p)}</option>' for p, c in services))
          .replace("@@KSIS@@", "".join(f'<option value="{k}">{k}: {attr(name)}</option>'
                                       for k, name in sorted(ksi_names.items()) if k in used))
          .replace("@@COUNT@@", str(len(fetchers)))
          .replace("@@ROWS@@", "\n".join(search_row(f, ksi_names) for f in fetchers)))


def write_releases(sources: Sources, fetchers: list[Fetcher]) -> None:
    notes = {p.stem: yaml.safe_load(p.read_text()) for p in (REPO / "releases").glob("*.yaml")}
    releases = load_releases((REPO / "CHANGELOG.md").read_text(), notes)
    writer = Writer({f.name: f.path for f in fetchers}, {f.name: f.platform for f in fetchers},
                    lambda md: sources.convert("CHANGELOG.md", md))
    write("CHANGELOG.md", writer.index_page(releases, DESCRIPTIONS["CHANGELOG.md"]))
    for release in releases:
        write(f"{release.page}.md", writer.release_page(release))


# --------------------------------------------------------------------------- #
# The menu and the settings
# --------------------------------------------------------------------------- #

def menu(sources: Sources) -> list[dict]:
    """The menu, from the sections of docs/README.md."""
    index = (REPO / "docs/README.md").read_text()

    def section(title: str) -> list[dict]:
        found = re.search(rf"^## {title}\n(.*?)(?=^## |\Z)", index, re.M | re.S)
        if not found:
            sys.exit(f"docs/README.md no longer has the section `{title}` that the menu uses.")
        text = re.sub(r"^\|.*$", "", found[1], flags=re.M)
        entries = {}
        for name, url in re.findall(r"\[([^\]]+)\]\(([^)#]+\.md)\)", text):
            path = posixpath.normpath(f"docs/{url}")
            if path in sources.pages and path not in entries:
                label = MENU_LABELS.get(name, name.replace("`", ""))
                entries[path] = {label[0].upper() + label[1:]: destination(path)}
        return list(entries.values())

    platforms = []
    for platform, cell in re.findall(r"^\| ([^|]+) \| (.*fetchers/.*) \|$", index, re.M):
        links = [{name: destination(url[3:])} for name, url in re.findall(r"\[([^\]]+)\]\(([^)]+)\)", cell)
                 if url[3:] in sources.pages]
        if links:
            platforms.append({platform: links})
    about = [{name: path} for name, path in (("What changed", "CHANGELOG.md"), ("Security policy", "SECURITY.md"))
             if path in sources.pages]
    entries: list[dict] = [
        {"Home": "index.md"},
        {"Find a fetcher": "find.md"},
        {"Set up and run": section("Set up and run")},
        {"Platforms": platforms},
        {"Send to Paramify": section("Send to Paramify")},
        {"Automate": section("Automate")},
        {"Contribute": [*section("Contribute"), {"Design": section("Design")}, *about]},
    ]
    return [entry for entry in entries if list(entry.values())[0]]


def write_settings(entries: list[dict]) -> None:
    release = re.search(r"^## \[(\d[^\]]*)\]", (REPO / "CHANGELOG.md").read_text(), re.M)
    (HERE / "mkdocs.yml").write_text(
        "# Made by build.py from mkdocs.base.yml. Do not edit.\n"
        + (HERE / "mkdocs.base.yml").read_text()
        .replace("@@URL@@", os.environ.get("SITE_URL", SITE_URL))
        .replace("@@RELEASE@@", f"Version {release[1]}" if release else "")
        + f"nav: {json.dumps(entries, ensure_ascii=False)}\n")


def write_tooltips(ksi_names: dict[str, str]) -> None:
    terms = {**{f"{prefix}{k}": name for k, name in ksi_names.items() for prefix in ("", "KSI-")}, **TERMS}
    (HERE / "abbr.md").write_text("".join(f"*[{term}]: {text}\n" for term, text in terms.items()))


def report_loose_pages(sources: Sources, entries: list[dict]) -> None:
    text = json.dumps(entries)
    loose = [p for p in sorted(sources.pages) if p != "README.md" and f'"{destination(p)}"' not in text
             and not p.endswith(("/REFERENCE.md", "/DETAILS.md"))]
    print("on the site, but not in the menu:", ", ".join(loose) or "none")


def main() -> int:
    if CONTENT.exists():
        shutil.rmtree(CONTENT)
    shutil.copytree(HERE / "assets", CONTENT / "assets")
    sources = Sources()
    reference = yaml.safe_load((REPO / "framework/reference/ksis.yaml").read_text())
    ksi_names = {k["id"].removeprefix("KSI-"): k["name"] for k in reference["ksis"]}
    contracts = load_contracts()
    fetchers = load_fetchers(sources, contracts, ksi_names)

    write_home(sources)
    write_pages(sources)
    write_fetcher_pages(sources, fetchers, contracts, ksi_names)
    write_search(fetchers, ksi_names)
    write_releases(sources, fetchers)
    write_tooltips(ksi_names)
    entries = menu(sources)
    write_settings(entries)
    print(f"{len(sources.pages)} pages from the repo, and {len(fetchers)} fetcher pages")
    report_loose_pages(sources, entries)

    subprocess.run(["zensical", "build", "--clean"], cwd=HERE, check=True)
    problems = check(SITE)
    print("\n".join(problems))
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
