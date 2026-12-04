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
MAX_LOOKUPS = 2000  # work-item lookups in one run; past this, links read as unverified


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


def split_sections(text):
    """{heading key: section text} for each markdown heading, comments removed. Text before any heading is left out."""
    sections, current = {}, None
    for line in COMMENT.sub("", text or "").splitlines():
        match = HEADING.match(line)
        if match:
            current = _key(match.group(2))
            sections.setdefault(current, [])
            continue
        if current is not None:
            sections[current].append(line)
    return {k: "\n".join(v) for k, v in sections.items()}


def _lines(text):
    return {re.sub(r"\s+", " ", line).strip() for line in (text or "").splitlines() if line.strip()}


def section_states(body, template, headings):
    """{heading: filled | template | empty | absent}. A section whose every line is a line of the template's own
    section (a prompt or checklist left as it was) reads as template."""
    found = split_sections(body)
    prompts = split_sections(template) if template else {}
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
    """The description without comments and without lines copied unchanged from the template, so an example link
    in a template prompt is not read as the PR's own link."""
    keep = _lines(COMMENT.sub("", template or ""))
    return "\n".join(line for line in COMMENT.sub("", body or "").splitlines()
                     if re.sub(r"\s+", " ", line).strip() not in keep)


def work_item_refs(text, owner, repo, web_host):
    """Work-item references in the text: ("github", "owner/repo#n") and ("linear", "linear:KEY-n"), in order, once each."""
    host = re.escape(web_host)
    patterns = [
        (re.compile(rf"https?://{host}/([\w.-]+)/([\w.-]+)/issues/(\d+)"), lambda m: f"{m[1]}/{m[2]}#{m[3]}"),
        (re.compile(r"(?<![\w/.-])([\w.-]+)/([\w.-]+)#(\d+)\b"), lambda m: f"{m[1]}/{m[2]}#{m[3]}"),
        (re.compile(r"(?<![\w/&#])#(\d+)\b"), lambda m: f"{owner}/{repo}#{m[1]}"),
    ]
    refs, seen = [], set()
    # Full URLs first, then remove them so their path is not read again as a short reference.
    for pattern, build in patterns:
        for match in pattern.finditer(text):
            ref = ("github", build(match))
            if ref not in seen:
                seen.add(ref)
                refs.append(ref)
        text = pattern.sub(" ", text)
    for match in LINEAR.finditer(text):
        ref = ("linear", f"linear:{match[1].upper()}")
        if ref not in seen:
            seen.add(ref)
            refs.append(ref)
    return refs


def web_host(api_url):
    """github.com for api.github.com; the server's own host for GitHub Enterprise Server."""
    host = urlparse(api_url).hostname or "github.com"
    return "github.com" if host == "api.github.com" else host


class Verifier:
    """Looks up each GitHub reference once: verified (an issue), broken (no such issue, or a pull request),
    or unverified (the repository cannot be read, or the lookup limit was reached)."""

    def __init__(self, client):
        self.client, self.cache, self.repos, self.lookups = client, {}, {}, 0

    def _repo_readable(self, full):
        if full not in self.repos:
            self.lookups += 1
            found, _ = self.client.lookup(f"repos/{full}")
            self.repos[full] = found
        return self.repos[full]

    def check(self, ref):
        if ref in self.cache:
            return self.cache[ref]
        full, number = ref.rsplit("#", 1)
        if self.lookups >= MAX_LOOKUPS:
            result = {"status": "unverified", "reason": "lookup limit reached"}
        elif not self._repo_readable(full):
            result = {"status": "unverified", "reason": "repository not readable"}
        else:
            self.lookups += 1
            found, issue = self.client.lookup(f"repos/{full}/issues/{number}")
            if not found:
                result = {"status": "broken", "reason": "no such issue"}
            elif (issue or {}).get("pull_request"):
                result = {"status": "broken", "reason": "a pull request, not an issue"}
            else:
                result = {"status": "verified", "state": str((issue or {}).get("state") or "").upper() or None}
        self.cache[ref] = result
        return result


def read_template(client, full):
    """(path, text) of the repository's pull request template on its default branch, or (None, None)."""
    for path in TEMPLATE_PATHS:
        found, body = client.lookup(f"repos/{full}/contents/{path}")
        if found and isinstance(body, dict) and body.get("encoding") == "base64":
            try:
                return path, base64.b64decode(body.get("content") or "").decode("utf-8", "replace")
            except ValueError:
                return path, None
    return None, None


def change_record(body, closing_refs, template, headings, owner, repo, host, verifier):
    """The change record of one merged PR. Traceable when a work item is verified, or when every configured
    section is filled in (a standalone record)."""
    sections = section_states(body, template, headings)
    complete = all(state == "filled" for state in sections.values())
    items = []
    for ref in closing_refs or []:
        items.append({"ref": ref, "type": "github_issue", "source": "closing", "status": "verified", "state": None})
    known = {i["ref"] for i in items}
    for kind, ref in work_item_refs(strip_template(body, template), owner, repo, host):
        if ref in known:
            continue
        known.add(ref)
        if kind == "linear":
            items.append({"ref": ref, "type": "linear", "source": "description", "status": "unverified",
                          "reason": "Linear links are not looked up"})
        else:
            items.append({"ref": ref, "type": "github_issue", "source": "description", **verifier.check(ref)})
    verified = any(i["status"] == "verified" for i in items)
    return {
        "sections": sections,
        "sections_complete": complete,
        "work_items": items,
        "verified_work_item": verified,
        "traceable": verified or complete,
        "traceable_by": "verified_work_item" if verified else "standalone_record" if complete else None,
    }
