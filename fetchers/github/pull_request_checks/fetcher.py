#!/usr/bin/env python3
"""How changes reached each default branch in a window: merged pull requests with their reviews and checks, and direct pushes."""

import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))
from github_client import iso, run, to_epoch  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _change_records as cr  # noqa: E402
from _linear_lookup import LinearLookup  # noqa: E402

NAME = "github_pull_request_checks"
CONFIG = {
    "days_back": ("GITHUB_PR_DAYS_BACK", 30),
    "max_pull_requests": ("GITHUB_PR_MAX_PER_REPOSITORY", 2000),
    "max_commits": ("GITHUB_MAX_COMMITS_PER_REPOSITORY", 5000),
    "include_titles": ("GITHUB_PR_INCLUDE_TITLES", True),
    "include_commit_messages": ("GITHUB_PR_INCLUDE_COMMIT_MESSAGES", True),
    "include_linked_issues": ("GITHUB_PR_INCLUDE_LINKED_ISSUES", False),
    "include_change_records": ("GITHUB_PR_INCLUDE_CHANGE_RECORDS", False),
    "change_record_sections": ("GITHUB_PR_CHANGE_RECORD_SECTIONS", ""),
    "linear_workspace": ("GITHUB_PR_LINEAR_WORKSPACE", ""),
}
REVIEWS_PAGE, CONTEXTS_PAGE, ASSOCIATED_PAGE, LINKED_PAGE = 50, 100, 5, 10
# Issues a merged PR closes: linked by a closing keyword or from the Development sidebar. Needs Issues: read,
# so it is only asked for with include_linked_issues; without the permission GitHub fails the whole query.
LINKED_ISSUES = """
        closingIssuesReferences(first: %d) { totalCount nodes { number repository { nameWithOwner } } }""" % LINKED_PAGE
PULL_REQUESTS = """
query($owner: String!, $name: String!, $branch: String!, $first: Int!, $after: String) {
  repository(owner: $owner, name: $name) {
    pullRequests(baseRefName: $branch, states: MERGED, orderBy: {field: UPDATED_AT, direction: DESC},
                 first: $first, after: $after) {
      pageInfo { hasNextPage endCursor }
      nodes {
        number title updatedAt mergedAt headRefOid%s
        mergeCommit { oid }
        author { login __typename }
        mergedBy { login __typename }
        labels(first: 20) { totalCount nodes { name } }
        reviews(first: %d) { totalCount nodes { state submittedAt author { login __typename } commit { oid } } }%s
        commits(last: 1) { nodes { commit { oid statusCheckRollup { contexts(first: %d) { totalCount nodes {
          __typename
          ... on CheckRun { name status conclusion startedAt completedAt }
          ... on StatusContext { context state createdAt }
        } } } } } }
      }
    }
  }
}"""
HISTORY = """
query($owner: String!, $name: String!, $ref: String!, $since: GitTimestamp!, $first: Int!, $after: String) {
  repository(owner: $owner, name: $name) {
    isEmpty
    ref(qualifiedName: $ref) { target { ... on Commit {
      history(since: $since, first: $first, after: $after) {
        pageInfo { hasNextPage endCursor }
        nodes {
          oid message committedDate
          author { name user { login } }
          signature { isValid }
          parents(first: 1) { nodes { oid } }
          associatedPullRequests(first: %d) { totalCount nodes { mergedAt baseRefName } }
        }
      }
    } } }
  }
}""" % ASSOCIATED_PAGE
FAILED = {"failure", "timed_out", "cancelled", "action_required", "startup_failure", "stale"}
PASSED = {"success", "neutral", "skipped"}


def pull_requests_query(linked_issues, bodies=False):
    """The merged pull requests query, with each PR's linked issues, and its description, when asked for."""
    return PULL_REQUESTS % (" body" if bodies else "", REVIEWS_PAGE,
                            LINKED_ISSUES if linked_issues or bodies else "", CONTEXTS_PAGE)


def linked_issue_refs(node):
    """(owner/repo#number for each issue the PR closes, their total count); (None, None) when not asked for."""
    refs = node.get("closingIssuesReferences")
    if refs is None:
        return None, None
    return [f"{(i.get('repository') or {}).get('nameWithOwner')}#{i.get('number')}"
            for i in refs.get("nodes") or [] if i], refs.get("totalCount") or 0


def actor(node):
    """A GraphQL actor as a REST user. GraphQL drops the "[bot]" REST puts on an app's login."""
    if not node or not node.get("login"):
        return None
    bot = node.get("__typename") == "Bot"
    login = node["login"] if not bot or node["login"].endswith("[bot]") else f"{node['login']}[bot]"
    return {"login": login, "type": "Bot" if bot else "User"}


def lower(value):
    return value.lower() if isinstance(value, str) else value


def rest_reviews(nodes):
    return [{"user": actor(r.get("author")), "state": r.get("state"), "submitted_at": r.get("submittedAt"),
             "commit_id": (r.get("commit") or {}).get("oid")} for r in nodes]


def rest_checks(contexts):
    """statusCheckRollup contexts as (check runs, commit statuses) in REST's lower-case vocabulary."""
    runs, statuses = [], []
    for c in contexts:
        if c.get("__typename") == "CheckRun":
            runs.append({"name": c.get("name"), "status": lower(c.get("status")), "conclusion": lower(c.get("conclusion")),
                         "started_at": c.get("startedAt"), "completed_at": c.get("completedAt")})
        elif c.get("__typename") == "StatusContext":
            # EXPECTED is a required status not yet reported; REST's combined status has no such state.
            state = lower(c.get("state"))
            statuses.append({"context": c.get("context"), "state": "pending" if state == "expected" else state,
                             "updated_at": c.get("createdAt")})
    return runs, statuses


def is_bot(user):
    return bool(user) and (user.get("type") == "Bot" or str(user.get("login", "")).endswith("[bot]"))


def approvals(reviews, author, merged_at, head_sha):
    """Reviewers whose latest decisive review before the merge is APPROVED, excluding the author."""
    latest = {}
    for review in sorted(reviews, key=lambda r: r.get("submitted_at") or ""):
        user = review.get("user") or {}
        submitted = to_epoch(review.get("submitted_at"))
        if not user.get("login") or user.get("login") == author or (merged_at and submitted and submitted > merged_at):
            continue
        if review.get("state") in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
            latest[user["login"]] = review
    approved = [r for r in latest.values() if r.get("state") == "APPROVED"]
    return [{"reviewer": r["user"]["login"], "bot": is_bot(r["user"]),
             "on_final_commit": r.get("commit_id") == head_sha} for r in approved]


def check_outcomes(runs, statuses):
    """Per check name, the conclusion of its most recent completed run; legacy commit statuses alongside."""
    by_name = {}
    for check in sorted(runs, key=lambda c: c.get("completed_at") or c.get("started_at") or ""):
        if check.get("status") == "completed":
            by_name[check.get("name")] = check.get("conclusion") or "unknown"  # conclusion is nullable
        else:
            by_name.setdefault(check.get("name"), "pending")
    for status in sorted(statuses, key=lambda s: s.get("updated_at") or ""):
        by_name[f"status:{status.get('context')}"] = {"error": "failure"}.get(status.get("state"), status.get("state"))
    return by_name


def required_checks(client, base, branch):
    """Check names the branch requires now, from enforced rules and classic protection. None when unreadable."""
    rules = client.paginate_required(f"{base}/rules/branches/{branch}")
    state, protection = client.read(f"{base}/branches/{branch}/protection")
    if rules is None or state == "failed":
        return None
    names = {c.get("context") for r in rules if r.get("type") == "required_status_checks"
             for c in (r.get("parameters") or {}).get("required_status_checks") or []}
    checks = (protection if state is None else {}).get("required_status_checks") or {}
    names |= set(checks.get("contexts") or []) | {c.get("context") for c in checks.get("checks") or []}
    return sorted(n for n in names if n)


def pr_from_graphql(node):
    """A pullRequests node as REST's pull request, with its reviews and checks when they fit the page (else None)."""
    reviews = node.get("reviews") or {}
    head = ((node.get("commits") or {}).get("nodes") or [{}])[-1].get("commit") or {}
    contexts = (head.get("statusCheckRollup") or {}).get("contexts") or {"totalCount": 0, "nodes": []}
    labels = node.get("labels") or {}
    complete = lambda conn: (conn.get("totalCount") or 0) <= len(conn.get("nodes") or [])  # noqa: E731
    checks_ok = head.get("oid") == node.get("headRefOid") and complete(contexts)
    linked, linked_count = linked_issue_refs(node)
    return {
        "number": node["number"], "title": node.get("title"), "user": actor(node.get("author")),
        "merged_by": actor(node.get("mergedBy")), "merged_at": node.get("mergedAt"),
        "updated_at": node.get("updatedAt"), "merge_commit_sha": (node.get("mergeCommit") or {}).get("oid"),
        "head": {"sha": node.get("headRefOid")},
        "labels": [{"name": n.get("name")} for n in labels.get("nodes") or []] if complete(labels) else None,
        "reviews": rest_reviews(reviews.get("nodes") or []) if complete(reviews) else None,
        "checks": rest_checks(contexts.get("nodes") or []) if checks_ok else None,
        "linked_issues": linked, "linked_issue_count": linked_count,
        **({"body": node.get("body") or ""} if "body" in node else {}),
    }


def pr_record(client, base, pr, required):
    number, author = pr["number"], (pr.get("user") or {}).get("login")
    head_sha, merged_at = pr["head"]["sha"], to_epoch(pr.get("merged_at"))
    reviews = pr.get("reviews")
    if reviews is None:
        reviews = client.paginate_required(f"{base}/pulls/{number}/reviews")
    if pr.get("checks") is not None:
        runs, statuses = pr["checks"]
    else:
        runs = client.paginate_required(f"{base}/commits/{head_sha}/check-runs", {"filter": "latest"}, key="check_runs")
        statuses = client.paginate_required(f"{base}/commits/{head_sha}/status", key="statuses")
    labels = pr.get("labels")
    if labels is None:
        labels = client.paginate_required(f"{base}/issues/{number}/labels")
    if reviews is None or runs is None or statuses is None or labels is None:
        return {"number": number, "collected": False}
    approved = approvals(reviews, author, merged_at, head_sha)
    checks = check_outcomes(runs, statuses)
    merged_by = pr.get("merged_by")
    return {
        "number": number,
        "collected": True,
        "title": pr.get("title"),
        "author": author,
        "author_is_bot": is_bot(pr.get("user")),
        "merged_at": pr.get("merged_at"),
        "merged_by": (merged_by or {}).get("login"),
        "merged_by_bot": is_bot(merged_by),
        "labels": sorted(label.get("name") for label in labels if label.get("name")),
        "merge_commit_sha": pr.get("merge_commit_sha"),
        "head_sha": head_sha,
        "approvals": approved,
        "human_approvals": len([a for a in approved if not a["bot"]]),
        "approved": bool(approved),
        "approved_by_human": any(not a["bot"] for a in approved),
        "checks": checks,
        "checks_failed": sorted(n for n, c in checks.items() if c in FAILED),
        # A required check counts only when it passed; failed, pending or unknown all leave the gate unmet.
        "required_checks_failed": None if required is None else sorted(
            n for n in required if (n in checks or f"status:{n}" in checks)
            and checks.get(n, checks.get(f"status:{n}")) not in PASSED),
        "required_checks_missing": None if required is None else sorted(
            n for n in required if n not in checks and f"status:{n}" not in checks),
        "checks_pending": sorted(n for n, c in checks.items() if c == "pending"),
        "checks_unknown": sorted(n for n, c in checks.items() if c == "unknown"),
        "had_checks": bool(checks),
        # Null when linked issues were not asked for; a PR closing more than LINKED_PAGE lists the first ones.
        "linked_issues": pr.get("linked_issues"),
        "linked_issue_count": pr.get("linked_issue_count"),
    }


def merged_pull_requests(client, owner, name, branch, since, cap, linked_issues=False, bodies=False):
    """Merged PRs into `branch` since `since`, newest first, stopping at the window. (items, truncated)"""
    # Merging updates a PR, so every PR merged in the window was updated in it; the walk stops at the first older one.
    nodes = client.graphql_nodes(f"GraphQL pullRequests repos/{owner}/{name}", pull_requests_query(linked_issues, bodies),
                                 {"owner": owner, "name": name, "branch": branch},
                                 lambda d: ((d.get("repository") or {}).get("pullRequests")),
                                 until=lambda n: (to_epoch(n.get("updatedAt")) or since) < since)
    if nodes is None:
        return None, False
    recent = [pr_from_graphql(n) for n in nodes]
    merged = [pr for pr in recent if pr.get("merged_at") and (to_epoch(pr["merged_at"]) or 0) >= since]
    merged.sort(key=lambda p: p["merged_at"], reverse=True)
    return merged[:cap], len(merged) > cap


def history(data):
    """The branch's history connection; a branch with no commits yet (an empty repository) has none."""
    repository = data.get("repository")
    if repository is not None and repository.get("isEmpty") is True:
        return {"nodes": [], "pageInfo": {"hasNextPage": False}}
    return (((repository or {}).get("ref") or {}).get("target") or {}).get("history")


def first_parent_chain(commits):
    """The commits on the branch's own line, tip first: each commit's first parent, back to the window's edge.

    A commit off this line came in through a merge commit on it, and that merge commit is the one to check.
    The walk stops at the first commit that is not in the window list, so a commit on the line with a commit
    date before the window (a wrong clock or a set date) also hides the older commits behind it (README).
    """
    by_oid = {c.get("oid"): c for c in commits}
    chain, oid = [], commits[0].get("oid") if commits else None
    while oid in by_oid:
        commit = by_oid.pop(oid)
        chain.append(commit)
        parents = (commit.get("parents") or {}).get("nodes") or []
        oid = parents[0].get("oid") if parents else None
    return chain


def direct_pushes(client, owner, name, branch, since, merge_shas, cap):
    """Commits on the branch's first-parent line in the window that no pull request into this branch merged.

    Each commit on that line is the merge or squash commit of a pull request into this branch, or a direct push.
    The commits a merged pull request brought in are off the line, so a reviewed release pull request from
    another branch does not count its commits as pushes. A branch pushed here without a pull request puts its
    commits on the line, and a pull request merged into another branch does not count for them.
    """
    seen = []
    commits = client.graphql_nodes(f"GraphQL history repos/{owner}/{name}", HISTORY,
                                   {"owner": owner, "name": name, "ref": f"refs/heads/{branch}", "since": iso(since)},
                                   history, until=lambda n: seen.append(n) or len(seen) > cap)
    if commits is None:
        return None, False
    pushed = []
    for commit in first_parent_chain(commits):
        if commit.get("oid") in merge_shas:
            continue
        associated = commit.get("associatedPullRequests") or {}
        nodes = associated.get("nodes") or []
        merged = any(p.get("mergedAt") and p.get("baseRefName") == branch for p in nodes)
        if not merged and (associated.get("totalCount") or 0) > len(nodes):
            more = client.paginate_required(f"repos/{owner}/{name}/commits/{commit.get('oid')}/pulls")
            if more is None:
                return None, False
            merged = any(p.get("merged_at") and (p.get("base") or {}).get("ref") == branch for p in more)
        if not merged:
            message = commit.get("message") or ""
            author = commit.get("author") or {}
            pushed.append({"sha": commit.get("oid"),
                           "author": (author.get("user") or {}).get("login") or author.get("name"),
                           "committed_at": commit.get("committedDate"),
                           "message": message.splitlines()[0][:120] if message else None,
                           "verified_signature": bool((commit.get("signature") or {}).get("isValid"))})
    return pushed, len(seen) > cap


def repo_record(client, org, repo, since, config, verifier=None):
    name, branch = repo["name"], repo.get("default_branch")
    base = f"repos/{org}/{name}"
    record = {"repository": name, "default_branch": branch}
    linked, changes = config["include_linked_issues"], config["include_change_records"]
    prs, prs_truncated = merged_pull_requests(client, org, name, branch, since, config["max_pull_requests"], linked,
                                              changes)
    if prs is None:
        return {**record, "collected": False}
    required = required_checks(client, base, branch)
    records = [pr_record(client, base, pr, required) for pr in prs]
    if changes:
        add_change_records(client, org, name, prs, records, config, record, verifier)
    if not linked:
        # Closing references were read for the change records only; the linked-issue fields stay off.
        for r in records:
            if r["collected"]:
                r.update(linked_issues=None, linked_issue_count=None)
    pushes, pushes_truncated = direct_pushes(client, org, name, branch, since,
                                             {p.get("merge_commit_sha") for p in prs}, config["max_commits"])
    if pushes is None:
        return {**record, "collected": False}
    for what, truncated in (("pull requests", prs_truncated), ("commits", pushes_truncated)):
        if truncated:
            client.fail(f"GET {base}", "WindowTruncated",
                        f"more {what} in the window than the configured maximum; raise it or shorten days_back",
                        "partial_failure")
    done = [r for r in records if r["collected"]]
    record.update({
        "collected": all(r["collected"] for r in records),
        "merged_pull_requests": len(records),
        "merged_without_approval": [r["number"] for r in done if not r["approved"]],
        "merged_without_human_approval": [r["number"] for r in done if not r["approved_by_human"]],
        "merged_by_bot": [r["number"] for r in done if r["merged_by_bot"]],
        "required_checks_now": required,
        "merged_with_failed_checks": [r["number"] for r in done if r["checks_failed"]],
        "merged_with_failed_required_checks": None if required is None else
        [r["number"] for r in done if r["required_checks_failed"] or r["required_checks_missing"]],
        "merged_with_pending_checks": [r["number"] for r in done if r["checks_pending"]],
        "merged_without_checks": [r["number"] for r in done if not r["had_checks"]],
        "merged_without_linked_issue": [r["number"] for r in done if not r["linked_issue_count"]] if linked else None,
        "merged_without_linked_issue_human_authored": [
            r["number"] for r in done if not r["linked_issue_count"] and not r["author_is_bot"]] if linked else None,
        **change_record_lists(done, changes),
        "direct_pushes": pushes,
        "truncated": prs_truncated or pushes_truncated,
        "pull_requests": records,
    })
    return record


def add_change_records(client, owner, name, prs, records, config, record, verifier):
    """Each collected PR's change record, from its description and closing references. The text is not kept."""
    full = f"{owner}/{name}"
    path, template = cr.read_template(client, full)
    record["pull_request_template"] = path
    headings = cr.parse_sections(config["change_record_sections"])
    host = cr.web_host(client.api_url)
    for pr, r in zip(prs, records):
        if r["collected"]:
            r["change_record"] = cr.change_record(pr.get("body"), pr.get("linked_issues"), template, headings,
                                                  owner, name, host, verifier, verifier.linear)


check_settings = cr.check_settings

CHANGE_LISTS = {
    "merged_without_change_record": lambda r: not r["change_record"]["traceable"],
    "merged_without_change_record_human_authored": lambda r: not r["change_record"]["traceable"]
    and not r["author_is_bot"],
    "merged_without_change_record_bot_authored": lambda r: not r["change_record"]["traceable"] and r["author_is_bot"],
    "merged_without_work_item_link": lambda r: not r["change_record"]["work_items"],
    "merged_with_broken_work_item_link": lambda r: any(i["status"] == "broken" for i in r["change_record"]["work_items"]),
    "merged_with_unverified_work_item_link": lambda r: any(i["status"] == "unverified"
                                                           for i in r["change_record"]["work_items"]),
    "merged_with_pull_request_reference": lambda r: bool(r["change_record"]["pull_request_references"]),
}


def unverified_by_reason(repos):
    """Unverified work-item links in the collected repositories' PRs, counted by why they could not be verified."""
    counts = dict.fromkeys(cr.UNVERIFIED_REASONS, 0)
    for pr in (p for repo in repos for p in repo.get("pull_requests") or []):
        for item in (pr.get("change_record") or {}).get("work_items") or []:
            if item["status"] == "unverified":
                counts[item["reason"]] = counts.get(item["reason"], 0) + 1
    return counts


def change_record_lists(done, changes):
    """Per repository, the PR numbers in each change record finding; null when change records are off."""
    return {key: [r["number"] for r in done if "change_record" in r and test(r)] if changes else None
            for key, test in CHANGE_LISTS.items()}


def summarize(records, linked_issues=False, change_records=False):
    done = [r for r in records if r["collected"]]

    def total(key):
        return sum(len(r[key]) for r in done)

    def linked_total(key):
        # Unknown, not zero, when linked issues were not asked for.
        return total(key) if linked_issues else None

    return {
        "repositories_total": len(records),
        "not_collected": [r["repository"] for r in records if not r["collected"]],
        "merged_pull_requests": sum(r["merged_pull_requests"] for r in done),
        "merged_without_approval": total("merged_without_approval"),
        "merged_without_human_approval": total("merged_without_human_approval"),
        "merged_with_failed_checks": total("merged_with_failed_checks"),
        "merged_with_failed_required_checks": sum(len(r["merged_with_failed_required_checks"] or [])
                                                  for r in done),
        "required_checks_unreadable": [r["repository"] for r in done if r["required_checks_now"] is None],
        "merged_without_checks": total("merged_without_checks"),
        "linked_issues_collected": bool(linked_issues),
        "merged_without_linked_issue": linked_total("merged_without_linked_issue"),
        "merged_without_linked_issue_human_authored": linked_total("merged_without_linked_issue_human_authored"),
        "repositories_with_unlinked_merges": [r["repository"] for r in done if r.get("merged_without_linked_issue")]
        if linked_issues else None,
        "change_records_collected": bool(change_records),
        **{key: sum(len(r[key] or []) for r in done) if change_records else None for key in CHANGE_LISTS},
        "unverified_work_item_links_by_reason": unverified_by_reason(done) if change_records else None,
        "repositories_with_untraceable_merges": [r["repository"] for r in done if r.get("merged_without_change_record")]
        if change_records else None,
        "repositories_without_pull_request_template": [r["repository"] for r in done
                                                       if not r.get("pull_request_template")]
        if change_records else None,
        "direct_pushes": total("direct_pushes"),
        "repositories_with_direct_pushes": [r["repository"] for r in done if r["direct_pushes"]],
        "repositories_with_unreviewed_merges": [r["repository"] for r in done if r["merged_without_approval"]],
    }


def redact(records, config):
    """Leave out PR titles and push commit messages when the settings say so.

    The key is removed rather than set to null, so a reader never takes a left-out title for an empty one;
    metadata.include_titles and metadata.include_commit_messages say what was left out. Nothing the summary or the
    approval and check findings use depends on either field.
    """
    for record in records:
        if not config["include_titles"]:
            for pr in record.get("pull_requests") or []:
                pr.pop("title", None)
        if not config["include_commit_messages"]:
            for push in record.get("direct_pushes") or []:
                push.pop("message", None)


def collect(client, org, repos, config):
    since_dt = datetime.now(timezone.utc) - timedelta(days=config["days_back"])
    since = since_dt.timestamp()
    verifier = None
    if config["include_change_records"]:
        workspace = config.get("linear_workspace")
        linear = LinearLookup(workspace, os.environ.get("LINEAR_ACCESS_TOKEN", "").strip()) if workspace else None
        verifier = cr.Verifier(client, linear)
    records = [repo_record(client, org["login"], repo, since, config, verifier) for repo in repos]
    redact(records, config)
    return {
        "metadata": {"window_start": iso(since)},
        "summary": summarize(records, config["include_linked_issues"], config["include_change_records"]),
        "repositories": records,
    }


if __name__ == "__main__":
    sys.exit(run(NAME, collect, CONFIG, check=check_settings))
