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
LINEAR = re.compile(r"https?://linear\.app/([\w.-]+)/issue/([A-Za-z][A-Za-z0-9]*-\d+)(?![\w-])")
MAX_LOOKUPS = 2000  # work-item lookups in one run; past this, links read as unverified


def parse_sections(value):
    """The configured headings, comma-separated. Headings keep their inner spaces ("Steps to validate")."""
    return [s.strip() for s in (value or "").split(",") if s.strip()]


def check_settings(settings):
    """A problem with the change record settings, or None. Called before any API request."""
    if settings.get("include_change_records") and not parse_sections(settings.get("change_record_sections")):
        return "GITHUB_PR_CHANGE_RECORD_SECTIONS must name at least one heading when change records are on"
    workspace = settings.get("linear_workspace", "")
    if workspace and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", workspace):
        return "GITHUB_PR_LINEAR_WORKSPACE must be the workspace slug from the Linear issue URL"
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


# Markdown links. The destination is what the link points to; the label is display text, often a bare "#553"
# that names an issue or pull request in another repository. So a link is read by its destination only.
MD_INLINE_LINK = re.compile(r"!?\[(?:[^\[\]]|\[[^\]]*\])*\]\(\s*<?([^()\s<>]+)>?(?:\s+(?:\"[^\"]*\"|'[^']*'))?\s*\)")
MD_REFERENCE_LINK = re.compile(r"!?\[(?:[^\[\]]|\[[^\]]*\])*\]\[[^\]]*\]")


def link_destinations(text):
    """The text with each inline Markdown link replaced by its destination and each reference-style link's label
    removed (its definition line, "[id]: url", stays and is read as a bare URL)."""
    text = MD_INLINE_LINK.sub(lambda m: f" {m[1]} ", text)
    return MD_REFERENCE_LINK.sub(" ", text)


def work_item_refs(text, owner, repo, web_host, *, linear_workspaces=None):
    """References in the text, once each, full URLs before short forms: ("github", "owner/repo#n") for an issue
    link or #number,
    ("github_pull", "owner/repo#n") for a pull request link, and ("linear", "linear:KEY-n")."""
    host = re.escape(web_host)
    patterns = [
        ("github", re.compile(rf"https?://{host}/([\w.-]+)/([\w.-]+)/issues/(\d+)"), lambda m: f"{m[1]}/{m[2]}#{m[3]}"),
        ("github_pull", re.compile(rf"https?://{host}/([\w.-]+)/([\w.-]+)/pulls?/(\d+)"),
         lambda m: f"{m[1]}/{m[2]}#{m[3]}"),
        ("github", re.compile(r"(?<![\w/.-])([\w.-]+)/([\w.-]+)#(\d+)\b"), lambda m: f"{m[1]}/{m[2]}#{m[3]}"),
        ("github", re.compile(r"(?<![\w/&#])#(\d+)\b"), lambda m: f"{owner}/{repo}#{m[1]}"),
    ]
    refs, seen = [], set()
    text = link_destinations(text)
    # Full URLs first, then remove them so their path is not read again as a short reference.
    for kind, pattern, build in patterns:
        for match in pattern.finditer(text):
            ref = build(match)
            if ref not in seen:
                seen.add(ref)
                refs.append((kind, ref))
        text = pattern.sub(" ", text)
    for match in LINEAR.finditer(text):
        ref = f"linear:{match[2].upper()}"
        if linear_workspaces is not None:
            linear_workspaces.setdefault(ref, set()).add(match[1].casefold())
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
    lookup failed, or the lookup limit was reached. Only a lookup that fails outright is a run failure; a denied
    one is not, so one unreachable link does not stop the collection."""

    def __init__(self, client, linear=None):
        self.client, self.cache, self.repos, self.lookups = client, {}, {}, 0
        self.linear = linear

    def _repo_state(self, full):
        if full not in self.repos:
            self.lookups += 1
            self.repos[full] = self.client.probe(f"repos/{full}")[0]
        return self.repos[full]

    def check(self, ref):
        if ref in self.cache:
            return self.cache[ref]
        full, number = ref.rsplit("#", 1)
        repo = self._repo_state(full) if full in self.repos or self.lookups < MAX_LOOKUPS else None
        if repo is None:
            result = {"status": "unverified", "reason": "lookup_limit_reached"}
        elif repo != "found":
            result = {"status": "unverified", "reason": {"not_found": "repository_not_readable",
                                                         "denied": "lookup_denied"}.get(repo, "lookup_failed")}
        elif self.lookups >= MAX_LOOKUPS:
            result = {"status": "unverified", "reason": "lookup_limit_reached"}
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


def change_record(body, closing_refs, template, headings, owner, repo, host, verifier, linear=None):
    """The change record of one merged PR. Traceable when a work item is verified, or when every configured
    section is filled in (a standalone record). A #number or link that turns out to be a pull request is listed in
    pull_request_references, not as a work item: it is neither a work item nor a broken link."""
    sections = section_states(body, template, headings)
    complete = all(state == "filled" for state in sections.values())
    items, pulls = [], []
    for ref in closing_refs or []:
        items.append({"ref": ref, "type": "github_issue", "source": "closing", "status": "verified", "state": None})
    known = {i["ref"] for i in items}
    workspaces = {} if linear is not None else None
    refs = work_item_refs(strip_template(body, template), owner, repo, host, linear_workspaces=workspaces)
    for kind, ref in refs:
        if ref in known:
            continue
        known.add(ref)
        if kind == "linear":
            result = (linear.check(ref.split(":", 1)[1], workspaces[ref]) if linear is not None else
                      {"status": "unverified", "reason": "linear_not_looked_up"})
            items.append({"ref": ref, "type": "linear", "source": "description", **result})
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
