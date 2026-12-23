"""Change records on merged pull requests: which template sections a PR filled in, and the work items it links.

The PR description is read here and never kept: a section is reported as filled, empty, left as the template's
own text, or absent, and each work item as a reference with its verification status.
"""

import base64
import re
from urllib.parse import urlparse

# Where GitHub looks for a repository's pull request template, in its own order of preference.
TEMPLATE_PATHS = (".github/pull_request_template.md", ".github/PULL_REQUEST_TEMPLATE.md",
                  "pull_request_template.md", "PULL_REQUEST_TEMPLATE.md",
                  "docs/pull_request_template.md", "docs/PULL_REQUEST_TEMPLATE.md")
COMMENT = re.compile(r"<!--.*?-->", re.S)
HEADING = re.compile(r"^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
LINEAR = re.compile(r"https?://linear\.app/[\w.-]+/issue/([A-Za-z][A-Za-z0-9]*-\d+)")
FENCE = re.compile(r"^[\s>]*(?:(?:[-*+]|\d+[.)])\s+)?(`{3,}(?=[^`]*$)|~{3,})")
INLINE_CODE = re.compile(r"(?<!`)(`+)(?!`)(?:(?!\n\s*\n).)+?(?<!`)\1(?!`)", re.S)
MAX_LOOKUPS = 2000  # work-item lookups in one run, unless the setting says otherwise


def parse_sections(value):
    """The configured headings, comma-separated. Headings keep their inner spaces ("Steps to validate")."""
    return [s.strip() for s in (value or "").split(",") if s.strip()]


def check_settings(settings):
    """A problem with the change record settings, or None. Called before any API request."""
    if settings.get("include_change_records") and not parse_sections(settings.get("change_record_sections")):
        return "GITHUB_PR_CHANGE_RECORD_SECTIONS must name at least one heading when change records are on"
    return None


def _key(heading):
    return re.sub(r"[\s:]+$", "", heading).strip().lower()


def _marked_lines(text):
    """(line, whether it is in a fenced code block) for each line. An unclosed fence runs to the end, as on GitHub."""
    fence = None
    for line in (text or "").splitlines():
        match = FENCE.match(line)
        if fence:
            yield line, True
            if match and match[1][0] == fence[0] and len(match[1]) >= len(fence) and line.rstrip().endswith(match[1]):
                fence = None
        else:
            fence = match[1] if match else None
            yield line, bool(match)


def split_sections(text, headings):
    """{heading key: section text} for each of `headings` in the text, comments removed. Text under a subheading
    counts toward the section it sits in, unless the subheading is itself one of `headings`: then it counts there
    only, so one section never fills another. A "# comment" in a code block is not a heading."""
    wanted, sections, open_headings = {_key(h) for h in headings}, {}, []
    for line, in_code in _marked_lines(COMMENT.sub("", text or "")):
        match = None if in_code else HEADING.match(line)
        if match:
            level, key = len(match[1]), _key(match[2])
            while open_headings and open_headings[-1][0] >= level:
                open_headings.pop()
            open_headings.append((level, key))
            if key in wanted:
                sections.setdefault(key, [])
            continue
        section = next((key for _, key in reversed(open_headings) if key in wanted), None)
        if section is not None:
            sections[section].append(line)
    return {k: "\n".join(v) for k, v in sections.items()}


def _lines(text):
    return {re.sub(r"\s+", " ", line).strip() for line in (text or "").splitlines() if line.strip()}


def section_states(body, template, headings):
    """{heading: filled | template | empty | absent}. A section whose every line is a line of the template's own
    section (a prompt or checklist left as it was) reads as template."""
    found = split_sections(body, headings)
    prompts = split_sections(template, headings) if template else {}
    out = {}
    for heading in headings:
        key = _key(heading)
        if key not in found:
            out[heading] = "absent"
            continue
        lines = _lines(found[key])
        if not lines:
            out[heading] = "empty"
        elif lines <= _lines(prompts.get(key)):
            out[heading] = "template"
        else:
            out[heading] = "filled"
    return out


def strip_template(body, template):
    """The description without comments, fenced code blocks and lines copied unchanged from the template, so an
    example link in a template prompt or a "#12" in pasted output is not read as the PR's own link."""
    prompts = _lines(COMMENT.sub("", template or ""))
    return "\n".join(line for line, in_code in _marked_lines(COMMENT.sub("", body or ""))
                     if not in_code and re.sub(r"\s+", " ", line).strip() not in prompts)


# Markdown links. The destination is what the link points to; the label is display text, often a bare "#553"
# that names an issue or pull request in another repository. So a link is read by its destination only. Dependabot
# writes its links as HTML, and to redirect.github.com, which is not a work-item link.
HTML_LINK = re.compile(r"<a\s(?:[^>]*?\s)?href\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s\"'>]+))[^>]*>.*?</a\s*>", re.S | re.I)
MD_INLINE_LINK = re.compile(r"!?\[(?:[^\[\]]|\[[^\]]*\])*\]\(\s*<?([^()\s<>]+)>?(?:\s+(?:\"[^\"]*\"|'[^']*'))?\s*\)")
MD_REFERENCE_LINK = re.compile(r"!?\[(?:[^\[\]]|\[[^\]]*\])*\]\[[^\]]*\]")


def link_destinations(text):
    """The text with each inline Markdown link and HTML link replaced by its destination and each reference-style
    link's label removed (its definition line, "[id]: url", stays and is read as a bare URL)."""
    text = HTML_LINK.sub(lambda m: f" {m[1] or m[2] or m[3] or ''} ", text)
    text = MD_INLINE_LINK.sub(lambda m: f" {m[1]} ", text)
    return MD_REFERENCE_LINK.sub(" ", text)


def work_item_refs(text, owner, repo, web_host):
    """References in the text, once each, full URLs before short forms; inline code is skipped, as GitHub links
    nothing in it: ("github", "owner/repo#n") for an issue link or #number, ("github_pull", "owner/repo#n") for a pull request link, and ("linear", "linear:KEY-n")."""
    host = re.escape(web_host)
    rest = r"(?:[/?#][^\s<>()\[\]]*)?"  # the URL's own path or "#fragment" goes with it
    patterns = [
        ("github", re.compile(rf"https?://{host}/([\w.-]+)/([\w.-]+)/issues/(\d+){rest}"), lambda m: f"{m[1]}/{m[2]}#{m[3]}"),
        ("github_pull", re.compile(rf"https?://{host}/([\w.-]+)/([\w.-]+)/pulls?/(\d+){rest}"),
         lambda m: f"{m[1]}/{m[2]}#{m[3]}"),
        ("github", re.compile(r"(?<![\w/.-])([\w.-]+)/([\w.-]+)#(\d+)\b"), lambda m: f"{m[1]}/{m[2]}#{m[3]}"),
        ("github", re.compile(r"(?<![\w/&#])#(\d+)\b"), lambda m: f"{owner}/{repo}#{m[1]}"),
    ]
    refs, seen = [], set()
    text = link_destinations(INLINE_CODE.sub(" ", text))
    # Full URLs first, then remove them so their path is not read again as a short reference.
    for kind, pattern, build in patterns:
        for match in pattern.finditer(text):
            ref = build(match)
            if ref not in seen:
                seen.add(ref)
                refs.append((kind, ref))
        text = pattern.sub(" ", text)
    for match in LINEAR.finditer(text):
        ref = f"linear:{match[1].upper()}"
        if ref not in seen:
            seen.add(ref)
            refs.append(("linear", ref))
    return refs


def web_host(api_url):
    """github.com for api.github.com; the server's own host for GitHub Enterprise Server."""
    host = urlparse(api_url).hostname or "github.com"
    return "github.com" if host == "api.github.com" else host


# Why a work-item link could not be verified. Each needs a different follow-up, so each is counted on its own.
UNVERIFIED_REASONS = ("linear_not_looked_up", "lookup_denied", "repository_not_readable", "lookup_failed",
                      "lookup_limit_reached")


class Verifier:
    """Looks up each GitHub reference once. The result is verified (an issue, open or closed), pull_request (the
    number is a pull request, not a work item), broken (no such issue), or unverified with a reason: the
    repository cannot be read, the lookup was denied (for example by another organization's IP allow list), the
    lookup failed, or the lookup limit was reached. A lookup that fails outright and reaching the limit are run
    failures; a denied one is not, so one unreachable link does not stop the collection."""

    def __init__(self, client, max_lookups=MAX_LOOKUPS):
        self.client, self.cache, self.repos, self.lookups = client, {}, {}, 0
        self.max_lookups, self.limit_reached = max_lookups, False

    def _over_limit(self, ref):
        """The result for a link past the limit. The first one fails the run: a merge whose only link was never
        looked up reads as having no change record, which must not pass for a finding."""
        if not self.limit_reached:
            self.limit_reached = True
            self.client.fail(f"work item lookup {ref}", "LookupLimitReached",
                             f"more work-item links than the {self.max_lookups} lookups allowed in one run; raise "
                             "max_work_item_lookups or shorten days_back", "partial_failure")
        return {"status": "unverified", "reason": "lookup_limit_reached"}

    def _repo_state(self, full):
        if full not in self.repos:
            self.lookups += 1
            self.repos[full] = self.client.probe(f"repos/{full}")[0]
        return self.repos[full]

    def check(self, ref):
        if ref in self.cache:
            return self.cache[ref]
        full, number = ref.rsplit("#", 1)
        repo = self._repo_state(full) if full in self.repos or self.lookups < self.max_lookups else None
        if repo is None:
            result = self._over_limit(ref)
        elif repo != "found":
            result = {"status": "unverified", "reason": {"not_found": "repository_not_readable",
                                                         "denied": "lookup_denied"}.get(repo, "lookup_failed")}
        elif self.lookups >= self.max_lookups:
            result = self._over_limit(ref)
        else:
            self.lookups += 1
            state, issue = self.client.probe(f"repos/{full}/issues/{number}")
            if state == "not_found":
                result = {"status": "broken", "reason": "no_such_issue"}
            elif state == "denied":
                result = {"status": "unverified", "reason": "lookup_denied"}
            elif state != "found":
                result = {"status": "unverified", "reason": "lookup_failed"}
            elif (issue or {}).get("pull_request"):
                result = {"status": "pull_request", "state": _state(issue)}
            else:
                result = {"status": "verified", "state": _state(issue)}
        self.cache[ref] = result
        return result


def _state(issue):
    return str((issue or {}).get("state") or "").upper() or None


def _template_in(client, full):
    """(path, text) of the pull request template on this repository's default branch, or (None, None)."""
    for path in TEMPLATE_PATHS:
        found, body = client.lookup(f"repos/{full}/contents/{path}")
        if found and isinstance(body, dict) and body.get("encoding") == "base64":
            try:
                return path, base64.b64decode(body.get("content") or "").decode("utf-8", "replace")
            except ValueError:
                return path, None
    return None, None


class Templates:
    """The pull request template GitHub applies to a repository: its own, else the owner's default."""

    def __init__(self, client):
        self.client, self.defaults = client, {}

    def _default(self, owner):
        """(repository, path, text) of the owner's default template, read once. GitHub applies the defaults in
        <owner>/.github only when that repository is public, or internal in an organization with managed users."""
        if owner not in self.defaults:
            full, path, text = f"{owner}/.github", None, None
            found, repo = self.client.lookup(f"repos/{full}")
            if found and not (repo.get("private") and repo.get("visibility") != "internal"):
                path, text = _template_in(self.client, full)
            self.defaults[owner] = (full if path else None, path, text)
        return self.defaults[owner]

    def read(self, owner, repo):
        """(repository that holds it, path, text), or (None, None, None) with no template in either place."""
        path, text = _template_in(self.client, f"{owner}/{repo}")
        return (f"{owner}/{repo}", path, text) if path else self._default(owner)


def change_record(body, closing_refs, template, headings, owner, repo, host, verifier):
    """The change record of one merged PR. Traceable when a work item is verified, or when every configured
    section is filled in (a standalone record). A #number or link that turns out to be a pull request is listed in
    pull_request_references, not as a work item: it is neither a work item nor a broken link."""
    sections = section_states(body, template, headings)
    complete = all(state == "filled" for state in sections.values())
    items, pulls = [], []
    for ref in closing_refs or []:
        items.append({"ref": ref, "type": "github_issue", "source": "closing", "status": "verified", "state": None})
    known = {i["ref"] for i in items}
    for kind, ref in work_item_refs(strip_template(body, template), owner, repo, host):
        if ref in known:
            continue
        known.add(ref)
        if kind == "linear":
            items.append({"ref": ref, "type": "linear", "source": "description", "status": "unverified",
                          "reason": "linear_not_looked_up"})
            continue
        if kind == "github_pull":
            # A pull request link names a pull request by its URL: no lookup is needed to know it is not an issue.
            pulls.append({"ref": ref, "source": "description", "state": None})
            continue
        result = verifier.check(ref)
        if result["status"] == "pull_request":
            pulls.append({"ref": ref, "source": "description", "state": result.get("state")})
        else:
            items.append({"ref": ref, "type": "github_issue", "source": "description", **result})
    verified = any(i["status"] == "verified" for i in items)
    return {
        "sections": sections,
        "sections_complete": complete,
        "work_items": items,
        "pull_request_references": pulls,
        "verified_work_item": verified,
        "traceable": verified or complete,
        "traceable_by": "verified_work_item" if verified else "standalone_record" if complete else None,
    }
