"""GitHub fetchers, driven without GitHub.

FakeGitHub stands in for requests.Session and serves one small organization
whose responses copy shapes measured against a live org and public
repositories (fetchers/github/README.md, "What the client guards against").
Shape tests hold every fetcher to the category's pattern; client tests pin
paging, rate limiting and the 403/404 states that are not failures; fetcher
tests pin each verdict.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs, quote, urlencode, urlparse

import pytest
import requests
import yaml
from requests.structures import CaseInsensitiveDict

REPO_ROOT = Path(__file__).resolve().parent.parent
GITHUB = REPO_ROOT / "fetchers" / "github"
FETCHERS = sorted(p.parent.name for p in GITHUB.glob("*/fetcher.py") if not p.parent.name.startswith("_"))


def _load(name):
    spec = importlib.util.spec_from_file_location(f"github_{name}_under_test", GITHUB / name / "fetcher.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODS = {name: _load(name) for name in FETCHERS}
cr = sys.modules["_change_records"]  # loaded by the pull_request_checks fetcher
gc = sys.modules["github_client"]
API = "https://api.github.test"
ORG = "acme"


# --- the fake ------------------------------------------------------------------

def response(status, body=None, headers=None, url=""):
    resp = requests.Response()
    resp.status_code = status
    resp._content = b"" if body is None else json.dumps(body).encode()
    resp.headers = CaseInsensitiveDict({"Content-Type": "application/json", "X-RateLimit-Limit": "5000",
                                        "X-RateLimit-Remaining": "4999", "X-RateLimit-Reset": "0", **(headers or {})})
    resp.url = url
    resp.reason = {200: "OK", 204: "No Content", 403: "Forbidden", 404: "Not Found"}.get(status, "")
    return resp


class FakeGitHub:
    """routes: path -> list (paged), dict (object), or (status, body[, headers])."""

    def __init__(self, routes):
        self.routes = routes
        self.headers = {}
        self.calls = []
        self.queries = []

    def get(self, url, params=None, timeout=None):
        parsed = urlparse(url)
        query = {k: v[0] for k, v in parse_qs(parsed.query).items()}
        query.update({k: str(v) for k, v in (params or {}).items()})
        path = parsed.path.removeprefix("/")
        self.calls.append((path, query))
        route = self.routes.get(path)
        if callable(route):
            route = route(query)
        if route is None:
            return response(404, {"message": "Not Found"}, url=url)
        if isinstance(route, tuple):
            return response(route[0], route[1], route[2] if len(route) > 2 else None, url=url)
        if isinstance(route, list):
            per_page, page = int(query.get("per_page", 30)), int(query.get("page", 1))
            chunk = route[(page - 1) * per_page: page * per_page]
            headers = {}
            if page * per_page < len(route):
                nxt = {k: v for k, v in query.items()} | {"page": page + 1}
                headers["Link"] = f'<{API}/{path}?{urlencode(nxt)}>; rel="next"'
            return response(200, chunk, headers, url=url)
        return response(200, route, url=url)

    def post(self, url, json=None, timeout=None):
        assert urlparse(url).path.endswith("/graphql") and "mutation" not in json["query"]
        self.calls.append(("graphql", json["variables"]))
        self.queries.append(json["query"])
        route = self.routes.get("graphql")
        if callable(route):
            route = route(json["query"], json["variables"])
        if route is None:
            route = graphql_from_rest(self.routes, json["query"], json["variables"])
        return response(route[0], route[1], route[2] if len(route) > 2 else {"X-RateLimit-Resource": "graphql"},
                        url=url)


# GraphQL is served from the same REST-shaped routes: the fixtures stay in one vocabulary, and the fetcher's
# GraphQL-to-REST conversion is exercised by every test.

def gql_actor(user):
    if not user:
        return None
    bot = user.get("type") == "Bot"
    return {"login": user["login"].removesuffix("[bot]") if bot else user["login"], "__typename": "Bot" if bot else "User"}


def gql_page(items, variables):
    start = int(variables.get("after") or 0)
    chunk = items[start:start + variables["first"]]
    more = start + variables["first"] < len(items)
    return {"pageInfo": {"hasNextPage": more, "endCursor": str(start + variables["first"]) if more else None},
            "nodes": chunk}


def _get(routes, path, query=None):
    route = routes.get(path)
    return route(query or {}) if callable(route) else route


def gql_pr(routes, base, p):
    reviews = _get(routes, f"{base}/pulls/{p['number']}/reviews") or []
    runs = (_get(routes, f"{base}/commits/{p['head']['sha']}/check-runs") or (200, {"check_runs": []}))[1]["check_runs"]
    statuses = (_get(routes, f"{base}/commits/{p['head']['sha']}/status") or {}).get("statuses") or []
    for part in (reviews,):
        if isinstance(part, tuple):
            return part
    contexts = [{"__typename": "CheckRun", "name": c.get("name"), "status": (c.get("status") or "").upper() or None,
                 "conclusion": c["conclusion"].upper() if c.get("conclusion") else None,
                 "startedAt": c.get("started_at"), "completedAt": c.get("completed_at")} for c in runs]
    contexts += [{"__typename": "StatusContext", "context": st.get("context"), "state": (st.get("state") or "").upper(),
                  "createdAt": st.get("updated_at")} for st in statuses]
    labels = p.get("labels") or []
    return {"number": p["number"], "title": p.get("title"), "updatedAt": p.get("updated_at"), "mergedAt": p.get("merged_at"),
            "headRefOid": p["head"]["sha"], "mergeCommit": {"oid": p.get("merge_commit_sha")},
            "author": gql_actor(p.get("user")), "mergedBy": gql_actor(p.get("merged_by")),
            "labels": {"totalCount": len(labels), "nodes": labels},
            "reviews": {"totalCount": len(reviews), "nodes": [
                {"state": r.get("state"), "submittedAt": r.get("submitted_at"), "author": gql_actor(r.get("user")),
                 "commit": {"oid": r.get("commit_id")}} for r in reviews]},
            "commits": {"nodes": [{"commit": {"oid": p["head"]["sha"], "statusCheckRollup": {
                "contexts": {"totalCount": len(contexts), "nodes": contexts}} if contexts else None}}]}}


def gql_repos(routes, query, variables):
    """Aliased repository batches: each repository's fields from its REST-shaped fixture routes."""
    out = {}
    for key, name in variables.items():
        if not key.startswith("n"):
            continue
        base = f"repos/{variables['owner']}/{name}"
        node = {}
        if ".github/workflows" in query:
            files = _get(routes, f"{base}/.workflows")
            if isinstance(files, tuple):
                return files
            node["object"] = None if files is None else {"entries": [
                {"name": f, "type": "tree" if text is None else "blob",
                 "object": None if text is None else {"text": text, "isBinary": False, "isTruncated": False}}
                for f, text in files.items()]}
        if "isSecurityPolicyEnabled" in query:
            node.update(_get(routes, f"{base}/.policy") or {"isSecurityPolicyEnabled": False, "securityPolicyUrl": None})
        out[f"r{key[1:]}"] = node
    return 200, {"data": out}


def graphql_from_rest(routes, query, variables):
    if "$n0" in query:
        return gql_repos(routes, query, variables)
    base = f"repos/{variables['owner']}/{variables['name']}"
    if "pullRequests(" in query:
        pulls = _get(routes, f"{base}/pulls")
        if isinstance(pulls, tuple):
            return pulls
        merged = sorted((p for p in pulls or [] if p.get("merged_at")), key=lambda p: p["updated_at"], reverse=True)
        page = gql_page(merged, variables)
        nodes = [gql_pr(routes, base, p) for p in page["nodes"]]
        for n in nodes:
            if isinstance(n, tuple):
                return n
        if " body" in query:
            for n, p in zip(nodes, page["nodes"]):
                n["body"] = p.get("body")
        if "closingIssuesReferences" in query:
            for n, p in zip(nodes, page["nodes"]):
                refs = [r.rsplit("#", 1) for r in p.get("linked_issues") or []]
                n["closingIssuesReferences"] = {"totalCount": p.get("linked_total", len(refs)), "nodes": [
                    {"number": int(num), "repository": {"nameWithOwner": repo_}} for repo_, num in refs]}
        return 200, {"data": {"repository": {"pullRequests": {**page, "nodes": nodes}}}}
    commits = _get(routes, f"{base}/commits")
    if isinstance(commits, tuple):
        return commits
    nodes = []
    commits = commits or []
    for i, c in enumerate(commits):
        info = c.get("commit") or {}
        # REST lists parents first-parent first; without them, the history is a line in list order.
        parents = c["parents"] if "parents" in c else [{"sha": n["sha"]} for n in commits[i + 1:i + 2]]
        associated = _get(routes, f"{base}/commits/{c['sha']}/pulls") or []
        nodes.append({"oid": c["sha"], "message": info.get("message"),
                      "committedDate": (info.get("committer") or {}).get("date"),
                      "author": {"name": (info.get("author") or {}).get("name"),
                                 "user": {"login": c["author"]["login"]} if c.get("author") else None},
                      "signature": {"isValid": True} if (info.get("verification") or {}).get("verified") else None,
                      "parents": {"nodes": [{"oid": p["sha"]} for p in parents]},
                      "associatedPullRequests": {"totalCount": len(associated),
                                                 "nodes": [{"mergedAt": a.get("merged_at"),
                                                            "baseRefName": (a.get("base") or {}).get("ref")}
                                                           for a in associated]}})
    history = gql_page(nodes, variables)
    return 200, {"data": {"repository": {"isEmpty": False, "ref": {"target": {"history": history}}}}}


def repo(name, **kw):
    return {"name": name, "default_branch": "main", "visibility": "public", "archived": False, "fork": False,
            "size": 10, "pushed_at": "2026-10-01T00:00:00Z", **kw}


def ruleset(id_, name, enforcement, rules, include=("~DEFAULT_BRANCH",), source_type="Repository", **kw):
    return {"id": id_, "name": name, "target": "branch", "enforcement": enforcement, "source_type": source_type,
            "source": f"{ORG}/x", "conditions": {"ref_name": {"include": list(include), "exclude": []}},
            "rules": rules, "bypass_actors": kw.pop("bypass_actors", []), **kw}


PR_RULE = {"type": "pull_request", "parameters": {"required_approving_review_count": 1,
                                                   "dismiss_stale_reviews_on_push": True,
                                                   "require_code_owner_review": False,
                                                   "require_last_push_approval": False,
                                                   "required_review_thread_resolution": False}}
CHECKS_RULE = {"type": "required_status_checks",
               "parameters": {"strict_required_status_checks_policy": False,
                              "required_status_checks": [{"context": "ci"}]}}
NFF_RULE = {"type": "non_fast_forward"}
NOT_PROTECTED = (404, {"message": "Branch not protected"})


def enforced(rules, ruleset_id):
    return [{**r, "ruleset_source_type": "Repository", "ruleset_source": f"{ORG}/x", "ruleset_id": ruleset_id}
            for r in rules]


def org_routes(repos, public=None):
    return {
        f"orgs/{ORG}": {"login": ORG, "plan": {"name": "free"},
                        "public_repos": len(repos) if public is None else public, "total_private_repos": 0},
        f"orgs/{ORG}/repos": repos,
    }


def sandbox_routes():
    """The six-repository sandbox as measured, plus classic protection and an org ruleset with always-bypass."""
    active = ruleset(1, "fetcher-test-main", "active", [PR_RULE, CHECKS_RULE, NFF_RULE])
    names = ["protected", "disabled-rules", "evaluate-rules", "unprotected", "classic-only", "org-bypass"]
    routes = org_routes([repo(n) for n in names])
    for n in names:
        routes[f"repos/{ORG}/{n}/rulesets/rule-suites"] = []
        routes[f"repos/{ORG}/{n}/rules/branches/main"] = []
        routes[f"repos/{ORG}/{n}/rulesets"] = []
        routes[f"repos/{ORG}/{n}/branches/main/protection"] = NOT_PROTECTED
    routes[f"repos/{ORG}/protected/rules/branches/main"] = enforced(active["rules"], 1)
    routes[f"repos/{ORG}/protected/rulesets"] = [active]
    routes[f"repos/{ORG}/protected/rulesets/1"] = active
    for n, mode, id_ in (("disabled-rules", "disabled", 2), ("evaluate-rules", "evaluate", 3)):
        rs = ruleset(id_, "fetcher-test-main", mode, [PR_RULE, CHECKS_RULE, NFF_RULE],
                     bypass_actors=[{"actor_id": 1, "actor_type": "OrganizationAdmin", "bypass_mode": "always"}])
        routes[f"repos/{ORG}/{n}/rulesets"] = [rs]
        routes[f"repos/{ORG}/{n}/rulesets/{id_}"] = rs
    routes[f"repos/{ORG}/classic-only/branches/main/protection"] = {
        "required_status_checks": {"strict": True, "contexts": ["build"], "checks": [{"context": "build"}]},
        "required_pull_request_reviews": {"required_approving_review_count": 2, "dismiss_stale_reviews": True},
        "enforce_admins": {"enabled": False}, "required_signatures": {"enabled": True},
        "allow_force_pushes": {"enabled": False}, "allow_deletions": {"enabled": False},
    }
    org_rs = ruleset(9, "org-baseline", "active", [PR_RULE, {"type": "copilot_code_review", "parameters": {}}],
                     source_type="Organization",
                     bypass_actors=[{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}])
    routes[f"repos/{ORG}/org-bypass/rulesets"] = [org_rs]
    routes[f"repos/{ORG}/org-bypass/rulesets/9"] = org_rs
    routes[f"repos/{ORG}/org-bypass/rules/branches/main"] = enforced(org_rs["rules"], 9)
    return routes


@pytest.fixture
def fake(monkeypatch):
    holder = {}

    def install(routes):
        holder["fake"] = FakeGitHub(routes)
        monkeypatch.setattr(gc.requests, "Session", lambda: holder["fake"])
        monkeypatch.setattr(gc.time, "sleep", lambda s: holder.setdefault("slept", []).append(s))
        return holder["fake"]
    install.holder = holder
    return install


def run_fetcher(name, monkeypatch, tmp_path, **env):
    monkeypatch.setenv("GITHUB_ORG", ORG)
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    monkeypatch.setenv("GITHUB_API_URL", API)
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    code = gc.run(MODS[name].NAME, MODS[name].collect, getattr(MODS[name], "CONFIG", None),
                  inventory=getattr(MODS[name], "INVENTORY", False), check=getattr(MODS[name], "check_settings", None))
    evidence = json.loads(next(tmp_path.glob(f"{MODS[name].NAME}_*.json")).read_text())
    status = json.loads((tmp_path / "status.json").read_text()) if (tmp_path / "status.json").exists() else None
    return code, evidence, status


# --- the shape every fetcher follows -------------------------------------------

def target_shape(schema):
    """A target_schema without its descriptions: the fields one shared manifest target fills."""
    return {key: {k: v for k, v in field.items() if k != "description"} for key, field in schema.items()}


BP_TARGET = target_shape(yaml.safe_load((GITHUB / "branch_protection" / "fetcher.yaml").read_text())["target_schema"])
INVENTORY_SCHEME = yaml.safe_load((GITHUB / "repository_inventory" / "fetcher.yaml").read_text())["pipeline"]["id_scheme"]


@pytest.mark.parametrize("name", FETCHERS)
def test_every_fetcher_follows_the_shape(name):
    m, spec = MODS[name], yaml.safe_load((GITHUB / name / "fetcher.yaml").read_text())
    assert m.NAME == spec["name"] == f"github_{name}"
    assert target_shape(spec["target_schema"]) == BP_TARGET  # one target shape for the whole category
    declared = {f["env"] for f in spec.get("config_schema", {}).values()}
    assert {env for env, _ in getattr(m, "CONFIG", {}).values()} <= declared
    if spec.get("kind") == "issue_report":
        # An alert report (_shared/alert_report.py): its rows link to the repository inventory's records.
        assert callable(m.list_alerts) and callable(m.row) and m.KIND.endswith("/alerts")
        assert spec["pipeline"] == {"type": "vulnerability", "id_scheme": INVENTORY_SCHEME, "asset_id_field": "Asset ID"}
        return
    assert callable(m.collect)
    assert spec["evidence_set"]["reference_id"].startswith("EVD-GITHUB-")
    instructions = spec["evidence_set"]["instructions"]
    if "\nCommands Executed:\n" not in instructions:
        # Old-style prose instructions stay short. Those in the Script/Access/Commands/Output/Summary format are
        # held to that format by test_fetcher_text_follows_the_format, which lists every summary field.
        assert len(instructions.split()) <= 80


@pytest.mark.parametrize("api_url,graphql", [
    ("https://api.github.com", "https://api.github.com/graphql"),
    ("https://api.acme.ghe.com", "https://api.acme.ghe.com/graphql"),
    ("https://git.acme.internal/api/v3", "https://git.acme.internal/api/graphql"),
])
def test_graphql_lives_beside_each_hosts_rest_api(api_url, graphql):
    assert gc.GitHubClient(api_url, "t").graphql_url() == graphql


# --- the client ------------------------------------------------------------------

def client_for(fake, routes):
    fake(routes)
    return gc.GitHubClient(API, "t")


def test_pagination_follows_link_past_the_default_page_size(fake):
    client = client_for(fake, {"items": [{"n": i} for i in range(250)]})
    state, items = client.paginate("items")
    assert state is None and [i["n"] for i in items] == list(range(250))
    assert fake.holder["fake"].calls[0][1]["per_page"] == "100"


def test_a_repeated_page_fails_instead_of_looping(fake):
    client = client_for(fake, {"loop": lambda q: (200, [1], {"Link": f'<{API}/loop?page=1>; rel="next"'})})
    state, _ = client.paginate("loop")
    assert state == "failed" and client.failures[0]["type"] == "PaginationNotAdvancing"


def test_an_absolute_url_off_the_api_host_is_refused(fake):
    client = client_for(fake, {})
    with pytest.raises(ValueError):
        client.read("https://evil.example/x")


@pytest.mark.parametrize("status,message,state", [
    (404, "Branch not protected", gc.NOT_PROTECTED),
    (403, "Upgrade to GitHub Team to enable this feature.", gc.PLAN_UNAVAILABLE),
    (403, "Dependabot alerts are disabled for this repository.", gc.FEATURE_OFF),
    (404, "Vulnerability alerts are disabled.", gc.FEATURE_OFF),
    (404, "Secret scanning is disabled on this repository.", gc.FEATURE_OFF),
    (404, "no analysis found", gc.NOT_SET_UP),
])
def test_measured_feature_states_are_not_failures(fake, status, message, state):
    client = client_for(fake, {"x": (status, {"message": message})})
    assert client.read("x")[0] == state
    assert client.paginate("x")[0] == state
    assert client.failures == []


@pytest.mark.parametrize("status,message", [
    (404, "Not Found"),                                          # no permission, measured on classic protection
    (403, "You are not authorized to perform this operation."),  # measured on another org's alerts
    (403, "You are not authorized to read code scanning alerts."),
])
def test_permission_responses_are_failures_that_name_the_permission(fake, status, message):
    client = client_for(fake, {"x": (status, {"message": message},
                                     {"X-Accepted-GitHub-Permissions": "administration=read"})})
    assert client.read("x")[0] == "failed"
    assert "administration=read" in client.failures[0]["message"]
    assert client.failure_code() == "not_authorized"


def test_rate_limit_fails_rather_than_outsleeping_the_runner(fake):
    client = client_for(fake, {"x": (403, {"message": "API rate limit exceeded"},
                                     {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": str(int(time.time()) + 3600)})})
    assert client.read("x")[0] == "failed"
    assert "slept" not in fake.holder
    assert client.codes == ["rate_limited"]  # a 403, but not a missing permission


def test_an_allowlisted_repo_the_token_cannot_see_fails_as_bad_config(fake):
    client = client_for(fake, {**org_routes([repo("a"), repo("b")]), f"repos/{ORG}/B": repo("b")})
    repos = gc.list_repos(client, client.get(f"orgs/{ORG}"), ["B", "ghost"], False)
    assert [r["name"] for r in repos] == ["b"]
    assert client.codes == ["bad_config"]


def test_archived_repos_are_skipped_unless_asked_for(fake):
    client = client_for(fake, org_routes([repo("live"), repo("old", archived=True)]))
    org = client.get(f"orgs/{ORG}")
    assert [r["name"] for r in gc.list_repos(client, org, [], False)] == ["live"]
    assert [r["name"] for r in gc.list_repos(client, org, [], True)] == ["live", "old"]


# Measured 2026-10-04: one active ruleset per pattern on a sandbox repository, then
# rules/branches/{branch} for each branch. A bare ** does not cross "/"; only **/ does.
GLOB_PATTERNS = ["refs/heads/**/*", "refs/heads/*", "refs/heads/release/*", "refs/heads/release/**",
                 "refs/heads/**", "refs/heads/3.*", "refs/heads/?ev", "refs/heads/a/**/c"]
GITHUB_APPLIES = {
    "3.12": {"refs/heads/*", "refs/heads/**", "refs/heads/**/*", "refs/heads/3.*"},
    "a/b/c": {"refs/heads/**/*", "refs/heads/a/**/c"},
    "dev": {"refs/heads/*", "refs/heads/**", "refs/heads/**/*", "refs/heads/?ev"},
    "feature/x": {"refs/heads/**/*"},
    "main": {"refs/heads/*", "refs/heads/**", "refs/heads/**/*"},
    "release/1.0": {"refs/heads/**/*", "refs/heads/release/*", "refs/heads/release/**"},
}


@pytest.mark.parametrize("branch", sorted(GITHUB_APPLIES))
def test_ref_matching_agrees_with_what_github_applied(branch):
    ours = {p for p in GLOB_PATTERNS if gc.ref_matches(p, f"refs/heads/{branch}", "main")}
    assert ours == GITHUB_APPLIES[branch]


# --- branch_protection -------------------------------------------------------------

def test_branch_protection_verdicts_on_the_sandbox(fake, monkeypatch, tmp_path):
    fake(sandbox_routes())
    code, ev, status = run_fetcher("branch_protection", monkeypatch, tmp_path)
    assert code == 0 and status is None and ev["metadata"]["partial_failure"] is False
    s = ev["summary"]
    assert s["repositories_total"] == 6
    assert s["requiring_approval"] == 3  # protected, classic-only, org-bypass
    assert sorted(s["without_status_checks"]) == ["disabled-rules", "evaluate-rules", "org-bypass", "unprotected"]
    assert sorted(s["with_rulesets_not_enforced"]) == ["disabled-rules", "evaluate-rules"]
    assert s["with_always_bypass"] == ["org-bypass"]
    assert s["admins_exempt_from_classic"] == ["classic-only"]
    assert sorted(s["unprotected"]) == ["disabled-rules", "evaluate-rules", "unprotected"]
    by = {r["repository"]: r for r in ev["repositories"]}
    assert by["classic-only"]["requirements"]["approvals"] == 2
    assert by["classic-only"]["requirements"]["signed_commits"] is True
    assert by["protected"]["requirements"]["status_checks"] == ["ci"]
    # enforcement comes from what GitHub reports enforced, never from the ruleset's own definition
    assert [r["enforced_on_default_branch"] for r in by["disabled-rules"]["rulesets"]] == [False]
    assert [r["enforced_on_default_branch"] for r in by["protected"]["rulesets"]] == [True]
    assert "copilot_code_review" in by["org-bypass"]["requirements"]["rule_types"]  # unknown types carried through


def test_unreadable_classic_protection_is_unknown_never_unprotected(fake, monkeypatch, tmp_path):
    # Measured on cpython/vscode/kubernetes: 403 "Resource not accessible by personal access token".
    routes = sandbox_routes()
    for n in ("unprotected", "protected"):
        routes[f"repos/{ORG}/{n}/branches/main/protection"] = (
            403, {"message": "Resource not accessible by personal access token"},
            {"X-Accepted-GitHub-Permissions": "administration=read"})
    fake(routes)
    code, ev, status = run_fetcher("branch_protection", monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized" and "administration=read" in status["error"]
    by = {r["repository"]: r for r in ev["repositories"]}
    assert len(by) == 6  # one unreadable repository does not discard the others
    assert by["unprotected"]["requires_approval"] is None  # unknown, not a fabricated finding
    assert by["protected"]["requires_approval"] is True  # an enforced rule proves it regardless
    s = ev["summary"]
    assert "unprotected" not in s["unprotected"] and "unprotected" not in s["without_approval"]
    assert sorted(s["classic_protection_unreadable"]) == ["protected", "unprotected"]


def test_bad_target_config_fails_before_any_call(fake, monkeypatch, tmp_path):
    f = fake({})
    monkeypatch.setenv("GITHUB_API_URL", "http://insecure.test")
    monkeypatch.setenv("GITHUB_ORG", ORG)
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    assert gc.run("github_branch_protection", MODS["branch_protection"].collect) == 1
    assert json.loads((tmp_path / "status.json").read_text())["code"] == "bad_config" and f.calls == []


# --- pull_request_checks ---------------------------------------------------------

def ago(days):
    return gc.iso(time.time() - days * 86400)


def pr(number, merged_days_ago, author="dev", head=None, updated_days_ago=None):
    merged = None if merged_days_ago is None else ago(merged_days_ago)
    return {"number": number, "title": f"PR {number}", "user": {"login": author, "type": "User"},
            "merged_at": merged, "merge_commit_sha": f"m{number}", "head": {"sha": head or f"h{number}"},
            "updated_at": ago(updated_days_ago if updated_days_ago is not None else (merged_days_ago or 1))}


def review(user, state, days_ago, commit="h1", bot=False):
    return {"user": {"login": user, "type": "Bot" if bot else "User"}, "state": state,
            "submitted_at": ago(days_ago), "commit_id": commit}


def check(name, conclusion, completed_days_ago=1, status="completed"):
    return {"name": name, "status": status, "conclusion": conclusion, "completed_at": ago(completed_days_ago)}


def pr_routes(pulls, reviews, runs, statuses=None, commits=None, associated=None, rules=None, protection=NOT_PROTECTED):
    routes = org_routes([repo("app")])
    base = f"repos/{ORG}/app"
    routes[f"{base}/pulls"] = pulls
    routes[f"{base}/rules/branches/main"] = rules or []
    routes[f"{base}/branches/main/protection"] = protection
    for p in pulls:
        n, sha = p["number"], p["head"]["sha"]
        routes[f"{base}/pulls/{n}/reviews"] = reviews.get(n, [])
        routes[f"{base}/commits/{sha}/check-runs"] = lambda q, r=runs.get(n, []): (200, {"total_count": len(r),
                                                                                          "check_runs": r})
        routes[f"{base}/commits/{sha}/status"] = {"statuses": (statuses or {}).get(n, [])}
    routes[f"{base}/commits"] = commits or []
    for sha, prs in (associated or {}).items():
        routes[f"{base}/commits/{sha}/pulls"] = prs
    return routes


def test_approval_is_the_latest_decisive_review_before_the_merge():
    a = MODS["pull_request_checks"].approvals
    merged = time.time() - 86400
    assert a([review("x", "APPROVED", 3), review("x", "CHANGES_REQUESTED", 2)], "dev", merged, "h1") == []
    assert a([review("x", "CHANGES_REQUESTED", 3), review("x", "COMMENTED", 2.5), review("x", "APPROVED", 2)],
             "dev", merged, "h1")[0]["reviewer"] == "x"
    assert a([review("dev", "APPROVED", 2)], "dev", merged, "h1") == []           # the author cannot approve
    assert a([review("x", "APPROVED", 0.5)], "dev", merged, "h1") == []          # after the merge
    got = a([review("github-actions[bot]", "APPROVED", 2, bot=True), review("y", "APPROVED", 2, commit="old")],
            "dev", merged, "h1")
    assert {(g["reviewer"], g["bot"], g["on_final_commit"]) for g in got} == {
        ("github-actions[bot]", True, True), ("y", False, False)}


def test_the_pr_walk_stops_at_the_first_pr_updated_before_the_window(fake, monkeypatch, tmp_path):
    pulls = [pr(i, 1) for i in range(1, 151)] + [pr(1000 + i, 90) for i in range(300)]
    f = fake(pr_routes(pulls, {}, {}))
    code, ev, _ = run_fetcher("pull_request_checks", monkeypatch, tmp_path)
    assert code == 0 and ev["summary"]["merged_pull_requests"] == 150
    pages = [v for p, v in f.calls if p == "graphql" and "branch" in v]
    assert len(pages) == 4  # 50 a page; the fourth holds the first older PR, so not all 9


def test_pull_request_verdicts(fake, monkeypatch, tmp_path):
    rules = enforced([CHECKS_RULE], 1)  # requires "ci"
    pulls = [pr(1, 2), pr(2, 2), pr(3, 2), pr(4, 2), pr(5, None, updated_days_ago=2)]  # 5 closed unmerged
    reviews = {1: [review("lead", "APPROVED", 3)], 2: [review("github-actions[bot]", "APPROVED", 3, commit="h2", bot=True)]}
    runs = {1: [check("ci", "success", 3)], 2: [check("ci", "success", 3), check("lint", "failure", 3)],
            3: [check("ci", "failure", 3)], 4: []}
    commits = [{"sha": "m1"}, {"sha": "m2"}, {"sha": "m3"}, {"sha": "m4"},
               {"sha": "d1", "commit": {"message": "hotfix\nbody", "committer": {"date": ago(1)}},
                "author": {"login": "admin"}}]
    fake(pr_routes(pulls, reviews, runs, commits=commits, associated={"d1": []}, rules=rules))
    code, ev, _ = run_fetcher("pull_request_checks", monkeypatch, tmp_path)
    assert code == 0
    r = ev["repositories"][0]
    assert r["merged_pull_requests"] == 4 and r["required_checks_now"] == ["ci"]
    assert r["merged_without_approval"] == [3, 4]
    assert r["merged_without_human_approval"] == [2, 3, 4]
    assert r["merged_with_failed_checks"] == [2, 3]
    assert r["merged_with_failed_required_checks"] == [3, 4]  # 2 failed only optional lint; 4 never ran ci
    assert r["merged_without_checks"] == [4]
    assert [d["sha"] for d in r["direct_pushes"]] == ["d1"] and r["direct_pushes"][0]["message"] == "hotfix"


def test_linked_issues_are_off_by_default_and_not_asked_for(fake, monkeypatch, tmp_path):
    f = fake(pr_routes([pr(1, 2)], {}, {}))
    code, ev, _ = run_fetcher("pull_request_checks", monkeypatch, tmp_path)
    assert code == 0
    assert f.queries and not any("closingIssuesReferences" in q for q in f.queries)
    s, r = ev["summary"], ev["repositories"][0]
    assert s["linked_issues_collected"] is False
    assert (s["merged_without_linked_issue"], s["merged_without_linked_issue_human_authored"]) == (None, None)
    assert s["repositories_with_unlinked_merges"] is None
    assert r["merged_without_linked_issue"] is None and r["pull_requests"][0]["linked_issues"] is None


def test_linked_issues_count_merges_that_close_none(fake, monkeypatch, tmp_path):
    linked, other_repo, unlinked, bot, many = pr(1, 2), pr(2, 2), pr(3, 2), pr(4, 2, author="dependabot[bot]"), pr(5, 2)
    linked["linked_issues"] = [f"{ORG}/app#12"]
    other_repo["linked_issues"] = [f"{ORG}/tracker#7"]
    bot["user"] = {"login": "dependabot[bot]", "type": "Bot"}
    many.update({"linked_issues": [f"{ORG}/app#{i}" for i in range(10)], "linked_total": 14})
    f = fake(pr_routes([linked, other_repo, unlinked, bot, many], {}, {}))
    code, ev, _ = run_fetcher("pull_request_checks", monkeypatch, tmp_path, GITHUB_PR_INCLUDE_LINKED_ISSUES="true")
    assert code == 0
    assert any("closingIssuesReferences" in q for q in f.queries)
    r = ev["repositories"][0]
    by = {p["number"]: p for p in r["pull_requests"]}
    assert by[1]["linked_issues"] == [f"{ORG}/app#12"] and by[1]["linked_issue_count"] == 1
    assert by[2]["linked_issues"] == [f"{ORG}/tracker#7"]
    assert (by[3]["linked_issues"], by[3]["linked_issue_count"]) == ([], 0)
    assert len(by[5]["linked_issues"]) == 10 and by[5]["linked_issue_count"] == 14
    assert r["merged_without_linked_issue"] == [3, 4]
    assert r["merged_without_linked_issue_human_authored"] == [3]
    s = ev["summary"]
    assert s["linked_issues_collected"] is True
    assert (s["merged_without_linked_issue"], s["merged_without_linked_issue_human_authored"]) == (2, 1)
    assert s["repositories_with_unlinked_merges"] == ["app"]


# --- pull_request_checks: change records -------------------------------------------

PR_TEMPLATE = """## Description
<!-- What changed and why -->
Describe the change.

## Steps to validate
- [ ] Tested locally

## Related work
Link the issue, such as #123, or say why a small fix needs none.
"""
SECTIONS = "Description,Steps to validate,Related work"


def filled(description="Rotate the key.", steps="Ran the check: passed.", related="Small fix, no issue needed."):
    return f"## Description\n{description}\n\n## Steps to validate\n{steps}\n\n## Related work\n{related}\n"


def change_routes(pulls):
    routes = pr_routes(pulls, {}, {})
    base = f"repos/{ORG}/app"
    routes[base] = {"name": "app"}
    routes[f"{base}/contents/.github/pull_request_template.md"] = {
        "encoding": "base64", "content": base64.b64encode(PR_TEMPLATE.encode()).decode()}
    routes[f"{base}/issues/12"] = {"number": 12, "state": "open"}
    routes[f"{base}/issues/99"] = {"number": 99, "state": "closed", "pull_request": {"url": "x"}}
    return routes


def test_change_records_are_off_by_default_and_read_no_description(fake, monkeypatch, tmp_path):
    f = fake(change_routes([pr(1, 2)]))
    code, ev, _ = run_fetcher("pull_request_checks", monkeypatch, tmp_path)
    assert code == 0 and not any(" body" in q for q in f.queries)
    s, r = ev["summary"], ev["repositories"][0]
    assert s["change_records_collected"] is False and s["merged_without_change_record"] is None
    assert r["merged_without_change_record"] is None and "change_record" not in r["pull_requests"][0]


def test_change_records_need_section_headings(fake, monkeypatch, tmp_path):
    f = fake(change_routes([pr(1, 2)]))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    for k, v in {"GITHUB_ORG": ORG, "GITHUB_TOKEN": "t", "GITHUB_API_URL": API, "EVIDENCE_DIR": str(tmp_path),
                 "GITHUB_PR_INCLUDE_CHANGE_RECORDS": "true"}.items():
        monkeypatch.setenv(k, v)
    pc = MODS["pull_request_checks"]
    assert gc.run(pc.NAME, pc.collect, pc.CONFIG, check=pc.check_settings) == 1
    assert json.loads((tmp_path / "status.json").read_text())["code"] == "bad_config" and f.calls == []


def test_change_records_count_untraceable_merges(fake, monkeypatch, tmp_path):
    standalone, linked, untouched, to_pr, linear, bot, closing, private, denied = (pr(n, 2) for n in range(1, 10))
    standalone["body"] = filled()
    linked["body"] = filled(description="Describe the change.", related="Part of #12")
    untouched["body"] = PR_TEMPLATE
    to_pr["body"] = filled(steps="- [ ] Tested locally", related="See #77 and #99")
    linear["body"] = filled(steps="", related="https://linear.app/example/issue/abc-42/title")
    bot.update(body="", user={"login": "renovate[bot]", "type": "Bot"})
    closing.update(body="", linked_issues=[f"{ORG}/app#12"])
    private["body"] = filled(related="other/secret#3")
    denied["body"] = filled(related="Upstream: other-org/tool#5")
    routes = change_routes([standalone, linked, untouched, to_pr, linear, bot, closing, private, denied])
    # Another organization's IP allow list refuses the issue lookup: the link is unverified, the run goes on.
    routes["repos/other-org/tool"] = {"name": "tool"}
    routes["repos/other-org/tool/issues/5"] = (403, {"message": "The organization has an IP allow list enabled."})
    f = fake(routes)
    code, ev, _ = run_fetcher("pull_request_checks", monkeypatch, tmp_path, GITHUB_PR_INCLUDE_CHANGE_RECORDS="true",
                              GITHUB_PR_CHANGE_RECORD_SECTIONS=SECTIONS)
    assert code == 0 and any(" body" in q for q in f.queries)
    r = ev["repositories"][0]
    by = {p["number"]: p["change_record"] for p in r["pull_requests"]}
    assert by[1]["traceable_by"] == "standalone_record" and by[1]["work_items"] == []
    assert by[2]["traceable_by"] == "verified_work_item" and by[2]["sections"]["Description"] == "template"
    assert by[2]["work_items"] == [{"ref": f"{ORG}/app#12", "type": "github_issue", "source": "description",
                                    "status": "verified", "state": "OPEN"}]
    # An untouched template is not filled in, and its example #123 is not read as a link.
    assert set(by[3]["sections"].values()) == {"template"} and by[3]["work_items"] == []
    assert by[4]["sections"]["Steps to validate"] == "template"
    assert by[4]["work_items"] == [{"ref": f"{ORG}/app#77", "type": "github_issue", "source": "description",
                                    "status": "broken", "reason": "no_such_issue"}]
    # A #number that is a pull request is listed apart: neither a work item nor a broken link.
    assert by[4]["pull_request_references"] == [{"ref": f"{ORG}/app#99", "source": "description", "state": "CLOSED"}]
    assert by[5]["sections"]["Steps to validate"] == "empty"
    assert by[5]["work_items"] == [{"ref": "linear:ABC-42", "type": "linear", "source": "description",
                                    "status": "unverified", "reason": "linear_not_looked_up"}]
    assert set(by[6]["sections"].values()) == {"absent"} and by[6]["traceable"] is False
    assert by[7]["traceable_by"] == "verified_work_item" and by[7]["work_items"][0]["source"] == "closing"
    # A complete record stands alone even when its link cannot be verified.
    assert by[8]["traceable_by"] == "standalone_record"
    assert by[8]["work_items"][0] | {"ref": None} == {"ref": None, "type": "github_issue", "source": "description",
                                                     "status": "unverified", "reason": "repository_not_readable"}
    assert by[9]["work_items"][0]["status"] == "unverified" and by[9]["work_items"][0]["reason"] == "lookup_denied"
    assert ev["metadata"]["api_failures"] == [] and ev["metadata"]["partial_failure"] is False
    assert r["pull_request_template"] == ".github/pull_request_template.md"
    assert r["merged_without_change_record"] == [3, 4, 5, 6]
    assert r["merged_without_change_record_human_authored"] == [3, 4, 5]
    assert r["merged_without_change_record_bot_authored"] == [6]
    assert r["merged_with_broken_work_item_link"] == [4]
    assert r["merged_with_unverified_work_item_link"] == [5, 8, 9]
    assert r["merged_with_pull_request_reference"] == [4]
    s = ev["summary"]
    assert s["change_records_collected"] is True
    assert (s["merged_without_change_record"], s["merged_without_change_record_human_authored"],
            s["merged_without_change_record_bot_authored"]) == (4, 3, 1)
    assert (s["merged_with_broken_work_item_link"], s["merged_with_unverified_work_item_link"],
            s["merged_with_pull_request_reference"]) == (1, 3, 1)
    assert s["unverified_work_item_links_by_reason"] == {
        "linear_not_looked_up": 1, "lookup_denied": 1, "repository_not_readable": 1, "lookup_failed": 0,
        "lookup_limit_reached": 0}
    assert s["repositories_with_untraceable_merges"] == ["app"] and s["repositories_without_pull_request_template"] == []
    # Closing references read for the change record leave the linked-issue fields off.
    assert r["merged_without_linked_issue"] is None and r["pull_requests"][0]["linked_issues"] is None
    text = json.dumps(ev)
    assert "Rotate the key" not in text and "Ran the check" not in text  # the description is not kept
    # Each issue is looked up once per run.
    assert sum(1 for p, _ in f.calls if p == f"repos/{ORG}/app/issues/12") == 1


def test_markdown_links_are_read_by_destination_not_label():
    refs = cr.work_item_refs(
        "Upstream: [#553](https://github.com/other-org/fetchers/pull/553) and "
        "[#7743](https://github.com/other-org/tool/issues/7743 \"title\"), "
        "![shot](https://github.com/other-org/tool/issues/8), [#9][r1], #12\n"
        "[r1]: https://github.com/other-org/tool/issues/9\n"
        "[ABC-42](https://linear.app/example/issue/abc-42/title)", ORG, "app", "github.com")
    assert refs == [("github", "other-org/tool#7743"), ("github", "other-org/tool#8"), ("github", "other-org/tool#9"),
                    ("github_pull", "other-org/fetchers#553"), ("github", f"{ORG}/app#12"), ("linear", "linear:ABC-42")]


def test_change_records_read_link_destinations(fake, monkeypatch, tmp_path):
    p = pr(1, 2)
    web = cr.web_host(API)
    p["body"] = filled(related=f"[#553](https://{web}/other-org/fetchers/pull/553), "
                               f"[#5](https://{web}/other-org/tool/issues/5)")
    routes = change_routes([p])
    routes["repos/other-org/tool"] = {"name": "tool"}
    routes["repos/other-org/tool/issues/5"] = (403, {"message": "The organization has an IP allow list enabled."})
    f = fake(routes)
    code, ev, _ = run_fetcher("pull_request_checks", monkeypatch, tmp_path, GITHUB_PR_INCLUDE_CHANGE_RECORDS="true",
                              GITHUB_PR_CHANGE_RECORD_SECTIONS=SECTIONS)
    assert code == 0
    record = ev["repositories"][0]["pull_requests"][0]["change_record"]
    assert record["pull_request_references"] == [{"ref": "other-org/fetchers#553", "source": "description",
                                                  "state": None}]
    assert [(i["ref"], i["status"], i.get("reason")) for i in record["work_items"]] == [
        ("other-org/tool#5", "unverified", "lookup_denied")]
    # The labels are not read as #numbers in this repository, and a pull request link needs no lookup.
    assert not any(c.startswith(f"repos/{ORG}/app/issues/") or "fetchers" in c for c, _ in f.calls)
    assert ev["summary"]["merged_with_broken_work_item_link"] == 0


DEPENDABOT_BODY = """Bumps [tool](https://github.com/other-org/tool) from 1.0 to 1.1.
<details>
<summary>Release notes</summary>
<p><em>Sourced from <a href="https://github.com/other-org/tool/releases">tool's releases</a>.</em></p>
<ul>
<li>Fix by <a href="https://github.com/dev"><code>@dev</code></a> in <a href="https://redirect.github.com/other-org/tool/pull/553">other-org/tool#553</a></li>
<li><a href="https://github.com/other-org/tool/commit/abc123"><code>abc123</code></a> Fix (<a href="https://redirect.github.com/other-org/tool/issues/554">#554</a>)</li>
</ul>
</details>
"""


def test_html_link_labels_and_code_are_not_read_as_references():
    assert cr.work_item_refs(cr.strip_template(DEPENDABOT_BODY, None), ORG, "app", "github.com") == []
    text = ("<a class='x' href='https://github.com/other-org/tool/issues/7'>#8</a>, `#9`, ``a ` #10``, #12\n"
            "```\n#13\n~~~\n#14\n```\n- ~~~text\n  #15\n  ~~~\n"
            "https://github.com/other-org/tool/pull/16#17\n````\n```\n#18\n````\n#19\n```\n#20 in an unclosed block")
    assert cr.work_item_refs(cr.strip_template(text, None), ORG, "app", "github.com") == [
        ("github", "other-org/tool#7"), ("github_pull", "other-org/tool#16"), ("github", f"{ORG}/app#12"),
        ("github", f"{ORG}/app#19")]


def test_subheading_text_counts_toward_its_section_and_never_another_required_one():
    def states(body, template=None, headings=("Description", "Steps to validate")):
        return list(cr.section_states(body, template, headings).values())

    body = "## Description\nWhy.\n## Steps to validate\n### Unit\nAll pass.\n#### Detail\n## Other\nNot counted.\n"
    assert states(body) == ["filled", "filled"]
    assert states("## Description\n## Steps to validate\n### Unit\n<!-- say how -->\n### Manual\n") == ["empty", "empty"]
    prompt = "## Description\n## Steps to validate\n### Unit\n- [ ] Ran them\n"
    assert states(prompt, prompt) == ["empty", "template"]
    # A required section left empty is not filled by a required section below it, at any heading level.
    assert states("# Description\n## Steps to validate\nRan it.\n") == ["empty", "filled"]
    assert states("# Description\n## Steps to validate\n## Notes\nWhy.\n") == ["filled", "empty"]
    # A comment in a code block is not a heading.
    assert cr.split_sections("## Steps to validate\n```\n# run\npytest\n```\n", ["Steps to validate"]) == {
        "steps to validate": "```\n# run\npytest\n```"}


def org_template_routes(pulls, **repo):
    routes = change_routes(pulls)
    template = routes.pop(f"repos/{ORG}/app/contents/.github/pull_request_template.md")
    routes[f"repos/{ORG}/.github"] = {"name": ".github", **repo}
    routes[f"repos/{ORG}/.github/contents/docs/pull_request_template.md"] = template
    return routes


@pytest.mark.parametrize("repo,used", [({"private": False, "visibility": "public"}, True),
                                       ({"private": True, "visibility": "internal"}, True),
                                       ({"private": True, "visibility": "private"}, False)])
def test_the_organization_default_template_is_used_when_github_applies_it(fake, monkeypatch, tmp_path, repo, used):
    p = pr(1, 2)
    p["body"] = PR_TEMPLATE
    fake(org_template_routes([p], **repo))
    code, ev, _ = run_fetcher("pull_request_checks", monkeypatch, tmp_path, GITHUB_PR_INCLUDE_CHANGE_RECORDS="true",
                              GITHUB_PR_CHANGE_RECORD_SECTIONS=SECTIONS)
    r = ev["repositories"][0]
    assert code == 0
    assert (r["pull_request_template_repository"], r["pull_request_template"]) == (
        (f"{ORG}/.github", "docs/pull_request_template.md") if used else (None, None))
    assert r["merged_without_change_record"] == ([1] if used else [])
    assert ev["summary"]["repositories_without_pull_request_template"] == ([] if used else ["app"])


def test_the_default_template_is_read_once_and_never_over_a_repositorys_own(fake):
    routes = org_template_routes([])
    own = routes[f"repos/{ORG}/.github/contents/docs/pull_request_template.md"]
    routes[f"repos/{ORG}/own/contents/pull_request_template.md"] = own
    f = fake(routes)
    templates = cr.Templates(gc.GitHubClient(API, "t"))
    assert templates.read(ORG, "own")[:2] == (f"{ORG}/own", "pull_request_template.md")
    assert not any("/.github/contents" in path or path.endswith("/.github") for path, _ in f.calls)
    assert templates.read(ORG, "app")[0] == templates.read(ORG, "web")[0] == f"{ORG}/.github"
    assert sum(path == f"repos/{ORG}/.github" for path, _ in f.calls) == 1


def test_reaching_the_lookup_limit_fails_the_run_once(fake, monkeypatch, tmp_path):
    pulls = [pr(n, 2) for n in (1, 2, 3)]
    for p, issue in zip(pulls, (12, 13, 14)):
        p["body"] = filled(steps="", related=f"Part of #{issue}")
    routes = change_routes(pulls)
    routes |= {f"repos/{ORG}/app/issues/{n}": {"number": n, "state": "open"} for n in (13, 14)}
    f = fake(routes)
    code, ev, status = run_fetcher("pull_request_checks", monkeypatch, tmp_path, GITHUB_PR_INCLUDE_CHANGE_RECORDS="true",
                                   GITHUB_PR_CHANGE_RECORD_SECTIONS=SECTIONS, GITHUB_PR_MAX_WORK_ITEM_LOOKUPS="2")
    assert code == 1 and status["code"] == "partial_failure" and ev["metadata"]["partial_failure"] is True
    assert [e["type"] for e in ev["metadata"]["api_failures"]] == ["LookupLimitReached"]
    assert ev["summary"]["unverified_work_item_links_by_reason"]["lookup_limit_reached"] == 2
    assert sum("/issues/" in path for path, _ in f.calls) == 1


def test_an_issue_lookup_that_errors_is_unverified_not_broken_and_fails_the_run(fake, monkeypatch, tmp_path):
    p = pr(1, 2)
    p["body"] = filled(steps="", related="Part of #12")
    routes = change_routes([p])
    routes[f"repos/{ORG}/app/issues/12"] = (503, {"message": "Unavailable"})
    fake(routes)
    code, ev, _ = run_fetcher("pull_request_checks", monkeypatch, tmp_path, GITHUB_PR_INCLUDE_CHANGE_RECORDS="true",
                              GITHUB_PR_CHANGE_RECORD_SECTIONS=SECTIONS)
    [item] = ev["repositories"][0]["pull_requests"][0]["change_record"]["work_items"]
    assert (item["status"], item["reason"]) == ("unverified", "lookup_failed")
    assert code == 1 and ev["metadata"]["partial_failure"] is True


def test_change_records_without_a_template_still_catch_empty_sections(fake, monkeypatch, tmp_path):
    p = pr(1, 2)
    p["body"] = filled(steps="  ")
    routes = change_routes([p])
    del routes[f"repos/{ORG}/app/contents/.github/pull_request_template.md"]
    fake(routes)
    _, ev, _ = run_fetcher("pull_request_checks", monkeypatch, tmp_path, GITHUB_PR_INCLUDE_CHANGE_RECORDS="true",
                           GITHUB_PR_CHANGE_RECORD_SECTIONS=SECTIONS)
    r = ev["repositories"][0]
    assert r["pull_request_template"] is None
    assert r["pull_requests"][0]["change_record"]["sections"]["Steps to validate"] == "empty"
    assert ev["summary"]["repositories_without_pull_request_template"] == ["app"]


def test_a_window_beyond_the_maximum_fails_as_truncated(fake, monkeypatch, tmp_path):
    fake(pr_routes([pr(i, 1) for i in range(1, 6)], {}, {}))
    code, ev, status = run_fetcher("pull_request_checks", monkeypatch, tmp_path, GITHUB_PR_MAX_PER_REPOSITORY="3")
    assert code == 1 and status["code"] == "partial_failure" and "WindowTruncated" in json.dumps(ev["metadata"])
    assert ev["repositories"][0]["truncated"] is True


def test_who_merged_and_the_labels_are_reported(fake, monkeypatch, tmp_path):
    # Measured on kubernetes/kubernetes: Prow merges after `lgtm` and `approved` labels, with no GitHub review.
    prow = pr(1, 1)
    prow.update({"merged_by": {"login": "kubernetes-prow[bot]", "type": "Bot"},
                 "labels": [{"name": "lgtm"}, {"name": "approved"}]})
    self_merge = pr(2, 1)
    self_merge["merged_by"] = {"login": "dev", "type": "User"}
    fake(pr_routes([prow, self_merge], {}, {}))
    _, ev, _ = run_fetcher("pull_request_checks", monkeypatch, tmp_path)
    r = ev["repositories"][0]
    by = {p["number"]: p for p in r["pull_requests"]}
    assert by[1]["merged_by"] == "kubernetes-prow[bot]" and by[1]["merged_by_bot"] is True
    assert by[1]["labels"] == ["approved", "lgtm"]
    assert by[2]["merged_by"] == "dev" and by[2]["merged_by_bot"] is False
    assert r["merged_by_bot"] == [1] and r["merged_without_approval"] == [1, 2]


def test_reviews_checks_and_labels_beyond_one_graphql_page_are_read_over_rest(fake, monkeypatch, tmp_path):
    pc = MODS["pull_request_checks"]
    routes = pr_routes([pr(1, 2)], {1: [review("lead", "APPROVED", 3)]}, {1: [check("ci", "failure", 3)]})
    base = f"repos/{ORG}/app"

    def overflowing(query, variables):
        status, body = graphql_from_rest(routes, query, variables)
        for node in (body["data"]["repository"].get("pullRequests") or {}).get("nodes") or []:
            node["reviews"] = {"totalCount": pc.REVIEWS_PAGE + 1, "nodes": []}
            node["labels"] = {"totalCount": 21, "nodes": []}
            node["commits"]["nodes"][0]["commit"]["statusCheckRollup"] = {
                "contexts": {"totalCount": pc.CONTEXTS_PAGE + 1, "nodes": []}}
        return status, body
    routes["graphql"] = overflowing
    routes[f"{base}/issues/1/labels"] = [{"name": "bug"}]
    f = fake(routes)
    code, ev, _ = run_fetcher("pull_request_checks", monkeypatch, tmp_path)
    rec = ev["repositories"][0]["pull_requests"][0]
    assert code == 0 and rec["approved"] is True and rec["checks_failed"] == ["ci"] and rec["labels"] == ["bug"]
    rest = {p for p, _ in f.calls if p != "graphql"}
    assert {f"{base}/pulls/1/reviews", f"{base}/commits/h1/check-runs", f"{base}/issues/1/labels"} <= rest


def test_checks_on_another_commit_than_the_head_are_read_over_rest(fake, monkeypatch, tmp_path):
    routes = pr_routes([pr(1, 2)], {}, {1: [check("ci", "success", 3)]})

    def moved(query, variables):
        status, body = graphql_from_rest(routes, query, variables)
        for node in (body["data"]["repository"].get("pullRequests") or {}).get("nodes") or []:
            node["commits"]["nodes"][0]["commit"]["oid"] = "other"
        return status, body
    routes["graphql"] = moved
    f = fake(routes)
    run_fetcher("pull_request_checks", monkeypatch, tmp_path)
    assert f"repos/{ORG}/app/commits/h1/check-runs" in {p for p, _ in f.calls}


def test_a_graphql_timeout_halves_the_page_until_it_answers(fake, monkeypatch, tmp_path):
    routes = pr_routes([pr(i, 1) for i in range(1, 31)], {}, {})
    routes["graphql"] = lambda q, v: ((502, {"message": "Bad Gateway"}) if v["first"] > 12
                                      else graphql_from_rest(routes, q, v))
    f = fake(routes)
    code, ev, _ = run_fetcher("pull_request_checks", monkeypatch, tmp_path)
    assert code == 0 and ev["summary"]["merged_pull_requests"] == 30
    sizes = [v["first"] for p, v in f.calls if p == "graphql" and "branch" in v]
    assert sizes[:3] == [50, 25, 12]
    assert "slept" not in fake.holder  # a timeout is never retried at the same size


def test_a_graphql_page_that_never_answers_fails(fake, monkeypatch, tmp_path):
    routes = pr_routes([pr(1, 1)], {}, {})
    routes["graphql"] = lambda q, v: (502, {"message": "Bad Gateway"})
    fake(routes)
    code, ev, status = run_fetcher("pull_request_checks", monkeypatch, tmp_path)
    assert code == 1 and "GraphQLTimeout" in json.dumps(ev["metadata"]["api_failures"])
    assert ev["repositories"][0]["collected"] is False


def test_an_empty_repository_has_no_pushes_rather_than_failing(fake, monkeypatch, tmp_path):
    routes = pr_routes([], {}, {})

    def empty(query, variables):
        if "history(" in query:
            return 200, {"data": {"repository": {"isEmpty": True, "ref": None}}}
        return graphql_from_rest(routes, query, variables)
    routes["graphql"] = empty
    fake(routes)
    code, ev, _ = run_fetcher("pull_request_checks", monkeypatch, tmp_path)
    assert code == 0 and ev["repositories"][0]["direct_pushes"] == []


def test_a_missing_branch_in_a_repository_with_commits_fails(fake, monkeypatch, tmp_path):
    routes = pr_routes([], {}, {})
    routes["graphql"] = lambda q, v: ((200, {"data": {"repository": {"isEmpty": False, "ref": None}}})
                                      if "history(" in q else graphql_from_rest(routes, q, v))
    fake(routes)
    code, ev, _ = run_fetcher("pull_request_checks", monkeypatch, tmp_path)
    assert code == 1 and ev["repositories"][0]["collected"] is False


def test_a_commit_with_more_associated_prs_than_fit_is_read_over_rest(fake, monkeypatch, tmp_path):
    pc = MODS["pull_request_checks"]
    commits = [{"sha": "c1", "commit": {"message": "x", "committer": {"date": ago(1)}}}]
    routes = pr_routes([], {}, {}, commits=commits, associated={"c1": [{"merged_at": None}] * pc.ASSOCIATED_PAGE})
    routes_rest = f"repos/{ORG}/app/commits/c1/pulls"

    def crowded(query, variables):
        status, body = graphql_from_rest(routes, query, variables)
        if "history(" in query:
            body["data"]["repository"]["ref"]["target"]["history"]["nodes"][0]["associatedPullRequests"]["totalCount"] += 1
            routes[routes_rest] = [{"merged_at": ago(1), "base": {"ref": "main"}}]
        return status, body
    routes["graphql"] = crowded
    fake(routes)
    code, ev, _ = run_fetcher("pull_request_checks", monkeypatch, tmp_path)
    assert code == 0 and ev["repositories"][0]["direct_pushes"] == []  # the sixth PR merged it


def test_a_commit_merged_into_another_branch_then_pushed_here_is_a_direct_push(fake, monkeypatch, tmp_path):
    # GitHub returns only the pull request that introduced a commit: c1 came in by a pull request into develop,
    # and develop was then pushed to main; c2 is the squash commit of a pull request into main.
    commits = [{"sha": c, "commit": {"message": c, "committer": {"date": ago(1)}}} for c in ("c1", "c2")]
    into_develop = [{"merged_at": ago(2), "base": {"ref": "develop"}}]
    into_main = [{"merged_at": ago(1), "base": {"ref": "main"}}]
    fake(pr_routes([], {}, {}, commits=commits, associated={"c1": into_develop, "c2": into_main}))
    code, ev, _ = run_fetcher("pull_request_checks", monkeypatch, tmp_path)
    assert code == 0 and [d["sha"] for d in ev["repositories"][0]["direct_pushes"]] == ["c1"]


def test_feature_commits_a_release_pull_request_merged_here_are_not_direct_pushes(fake, monkeypatch, tmp_path):
    # Pull request A merged f1 and f2 into develop. Release pull request B merged develop into main with merge
    # commit b. GitHub names A, not B, for f1 and f2, but they are off main's first-parent line.
    def commit(sha, *parents):
        return {"sha": sha, "commit": {"message": sha, "committer": {"date": ago(1)}},
                "parents": [{"sha": p} for p in parents]}
    commits = [commit("b", "m0", "f2"), commit("f2", "f1"), commit("f1", "m0"), commit("m0")]
    a = [{"merged_at": ago(2), "base": {"ref": "develop"}}]
    b = [{"merged_at": ago(1), "base": {"ref": "main"}}]
    m0 = [{"merged_at": ago(3), "base": {"ref": "main"}}]
    fake(pr_routes([], {}, {}, commits=commits, associated={"b": b, "f2": a, "f1": a, "m0": m0}))
    code, ev, _ = run_fetcher("pull_request_checks", monkeypatch, tmp_path)
    assert code == 0 and ev["repositories"][0]["direct_pushes"] == []


def test_a_local_merge_commit_pushed_here_is_the_direct_push():
    pc = MODS["pull_request_checks"]
    line = [{"oid": "x", "parents": {"nodes": [{"oid": "m0"}, {"oid": "f1"}]}},
            {"oid": "f1", "parents": {"nodes": [{"oid": "m0"}]}}, {"oid": "m0", "parents": {"nodes": []}}]
    assert [c["oid"] for c in pc.first_parent_chain(line)] == ["x", "m0"]
    assert pc.first_parent_chain([]) == []


def test_the_rest_fallback_also_checks_the_base_branch(fake, monkeypatch, tmp_path):
    pc = MODS["pull_request_checks"]
    commits = [{"sha": "c1", "commit": {"message": "x", "committer": {"date": ago(1)}}}]
    routes = pr_routes([], {}, {}, commits=commits, associated={"c1": [{"merged_at": None}] * pc.ASSOCIATED_PAGE})

    def crowded(query, variables):
        status, body = graphql_from_rest(routes, query, variables)
        if "history(" in query:
            body["data"]["repository"]["ref"]["target"]["history"]["nodes"][0]["associatedPullRequests"]["totalCount"] += 1
            routes[f"repos/{ORG}/app/commits/c1/pulls"] = [{"merged_at": ago(1), "base": {"ref": "develop"}}]
        return status, body
    routes["graphql"] = crowded
    fake(routes)
    code, ev, _ = run_fetcher("pull_request_checks", monkeypatch, tmp_path)
    assert code == 0 and [d["sha"] for d in ev["repositories"][0]["direct_pushes"]] == ["c1"]


def test_a_commit_status_still_expected_is_pending():
    pc = MODS["pull_request_checks"]
    runs, statuses = pc.rest_checks([{"__typename": "StatusContext", "context": "ci/legacy", "state": "EXPECTED",
                                      "createdAt": ago(1)}])
    assert runs == [] and pc.check_outcomes(runs, statuses) == {"status:ci/legacy": "pending"}
    assert pc.actor({"login": "dependabot", "__typename": "Bot"}) == {"login": "dependabot[bot]", "type": "Bot"}
    assert pc.actor(None) is None and pc.actor({"login": None}) is None


def test_unreadable_required_checks_are_unknown_not_none_failed(fake, monkeypatch, tmp_path):
    fake(pr_routes([pr(1, 1)], {}, {1: [check("ci", "failure")]},
                   protection=(403, {"message": "Resource not accessible by personal access token"})))
    code, ev, _ = run_fetcher("pull_request_checks", monkeypatch, tmp_path)
    r = ev["repositories"][0]
    assert code == 1 and r["required_checks_now"] is None and r["merged_with_failed_required_checks"] is None
    assert r["merged_with_failed_checks"] == [1]
    assert ev["summary"]["required_checks_unreadable"] == ["app"]


# --- dependabot_alerts -------------------------------------------------------------

def dependabot_alert(number, state, severity, created_days_ago, closed_days_ago=None, cve="CVE-2021-1", reason=None):
    closed = None if closed_days_ago is None else ago(closed_days_ago)
    return {"number": number, "state": state, "created_at": ago(created_days_ago),
            "fixed_at": closed if state == "fixed" else None,
            "dismissed_at": closed if state == "dismissed" else None, "dismissed_reason": reason,
            "auto_dismissed_at": closed if state == "auto_dismissed" else None,
            "security_advisory": {"ghsa_id": f"GHSA-{number}", "cve_id": cve, "severity": severity,
                                  "epss": {"percentage": 0.5}},
            "security_vulnerability": {"severity": severity, "first_patched_version": {"identifier": "9.9"}},
            "dependency": {"package": {"ecosystem": "pip", "name": "django"}, "manifest_path": "requirements.txt",
                           "scope": "runtime"}}


def sbom(*names):
    return {"sbom": {"packages": [{"SPDXID": "SPDXRef-github-acme-x-main-repository", "name": "com.github.acme/x"}]
                     + [{"SPDXID": f"SPDXRef-{n}", "name": n} for n in names]}}


def dependabot_routes():
    names = ["scanned", "off", "graph-empty", "graph-off"]
    routes = org_routes([repo(n) for n in names])
    base = f"repos/{ORG}"
    routes[f"{base}/scanned/dependabot/alerts"] = [
        dependabot_alert(1, "open", "critical", 40, cve="CVE-KEV-1"),
        dependabot_alert(2, "open", "high", 3),
        dependabot_alert(3, "fixed", "high", 20, closed_days_ago=10),
        dependabot_alert(4, "dismissed", "low", 20, closed_days_ago=15, reason="tolerable_risk"),
    ]
    routes[f"{base}/scanned/dependency-graph/sbom"] = sbom("django", "requests")
    routes[f"{base}/scanned/automated-security-fixes"] = {"enabled": True, "paused": False}
    routes[f"{base}/off/dependabot/alerts"] = (403, {"message": "Dependabot alerts are disabled for this repository."})
    routes[f"{base}/off/dependency-graph/sbom"] = sbom("lodash")
    routes[f"{base}/off/automated-security-fixes"] = {"enabled": False, "paused": False}
    routes[f"{base}/graph-empty/dependabot/alerts"] = []  # measured: alerts on, manifests never parsed
    routes[f"{base}/graph-empty/dependency-graph/sbom"] = sbom()
    routes[f"{base}/graph-empty/automated-security-fixes"] = {"enabled": False, "paused": False}
    routes[f"{base}/graph-off/dependabot/alerts"] = []
    routes[f"{base}/graph-off/automated-security-fixes"] = {"enabled": False, "paused": False}  # sbom route absent: 404
    return routes


@pytest.fixture
def no_kev(monkeypatch):
    monkeypatch.setattr(MODS["dependabot_alerts"], "known_exploited", lambda client: {"CVE-KEV-1"})


def test_dependabot_coverage_and_alert_verdicts(fake, monkeypatch, tmp_path, no_kev):
    fake(dependabot_routes())
    code, ev, _ = run_fetcher("dependabot_alerts", monkeypatch, tmp_path)
    assert code == 0
    s = ev["summary"]
    assert s["repositories_alerts_disabled"] == ["off"]
    assert s["repositories_dependency_graph_empty"] == ["graph-empty"]
    assert s["repositories_dependency_graph_disabled"] == ["graph-off"]
    assert sorted(s["repositories_without_security_updates"]) == ["graph-empty", "graph-off", "off"]
    assert s["open_total"] == 2 and s["open_by_severity"] == {"critical": 1, "high": 1, "medium": 0, "low": 0}
    assert s["open_older_than_days"]["30"] == {"critical": 1, "high": 0, "medium": 0, "low": 0}
    assert s["open_known_exploited"] == 1
    assert s["fixed_total"] == 1 and s["median_days_to_fix"] == 10.0
    assert s["dismissed_by_reason"] == {"tolerable_risk": 1}
    by = {r["repository"]: r for r in ev["repositories"]}
    assert by["off"]["alerts"] == [] and by["off"]["alerts_enabled"] is False  # a disabled scanner, not a failure
    assert by["scanned"]["open_known_exploited"] == [1]


def test_an_unreachable_kev_catalog_fails_but_keeps_the_alerts(fake, monkeypatch, tmp_path):
    def broken(*a, **kw):
        raise requests.exceptions.ConnectionError("no route to cisa.gov")
    monkeypatch.setattr(MODS["dependabot_alerts"].requests, "get", broken)
    fake(dependabot_routes())
    code, ev, status = run_fetcher("dependabot_alerts", monkeypatch, tmp_path)
    assert code == 1 and "check_kev false" in status["error"]
    assert ev["summary"]["open_total"] == 2 and ev["summary"]["known_exploited_checked"] is False


def test_unauthorized_dependabot_read_is_a_failure_not_a_disabled_scanner(fake, monkeypatch, tmp_path, no_kev):
    routes = dependabot_routes()
    routes[f"repos/{ORG}/scanned/dependabot/alerts"] = (403, {"message": "You are not authorized to perform this operation."})
    fake(routes)
    code, ev, status = run_fetcher("dependabot_alerts", monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert ev["summary"]["not_collected"] == ["scanned"] and "scanned" not in ev["summary"]["repositories_alerts_disabled"]


# --- code_scanning_alerts --------------------------------------------------------

def cs_alert(number, state, sev, created_days_ago, closed_days_ago=None, rule="py/sql-injection"):
    closed = None if closed_days_ago is None else ago(closed_days_ago)
    return {"number": number, "state": state, "created_at": ago(created_days_ago),
            "fixed_at": closed if state == "fixed" else None, "dismissed_at": closed if state == "dismissed" else None,
            "dismissed_reason": "false positive" if state == "dismissed" else None,
            "rule": {"id": rule, "severity": "error", "security_severity_level": sev},
            "tool": {"name": "CodeQL"},
            "most_recent_instance": {"ref": "refs/heads/main", "location": {"path": "app.py"}}}


def cs_routes():
    names = ["scanned", "stale", "never", "ghas-off", "third-party"]
    routes = org_routes([repo(n) for n in names])
    b = f"repos/{ORG}"
    routes[f"{b}/scanned/code-scanning/default-setup"] = {"state": "configured", "languages": ["python"]}
    routes[f"{b}/scanned/code-scanning/analyses"] = [{"created_at": ago(1), "tool": {"name": "CodeQL"}}]
    routes[f"{b}/scanned/code-scanning/alerts"] = [cs_alert(1, "open", "high", 40), cs_alert(2, "open", None, 5,
                                                   rule="py/unused-import"),
                                                   cs_alert(3, "fixed", "critical", 30, 20), cs_alert(4, "dismissed", "low", 9, 8),
                                                   cs_alert(5, None, "high", 12)]
    routes[f"{b}/stale/code-scanning/default-setup"] = {"state": "configured", "languages": ["go"]}
    routes[f"{b}/stale/code-scanning/analyses"] = [{"created_at": ago(30), "tool": {"name": "CodeQL"}}]
    routes[f"{b}/stale/code-scanning/alerts"] = []
    routes[f"{b}/never/code-scanning/default-setup"] = {"state": "not-configured", "languages": []}
    routes[f"{b}/never/code-scanning/analyses"] = (404, {"message": "no analysis found"})
    routes[f"{b}/never/code-scanning/alerts"] = (404, {"message": "no analysis found"})
    for path in ("default-setup", "analyses", "alerts"):
        routes[f"{b}/ghas-off/code-scanning/{path}"] = (
            403, {"message": "Advanced Security must be enabled for this repository to use code scanning."})
    routes[f"{b}/third-party/code-scanning/default-setup"] = {"state": "not-configured", "languages": []}
    routes[f"{b}/third-party/code-scanning/analyses"] = [{"created_at": ago(2), "tool": {"name": "Trivy"}}]
    routes[f"{b}/third-party/code-scanning/alerts"] = [cs_alert(9, "open", "medium", 2, rule="CVE-2024-1")]
    return routes


def test_code_scanning_coverage_and_verdicts(fake, monkeypatch, tmp_path):
    fake(cs_routes())
    code, ev, _ = run_fetcher("code_scanning_alerts", monkeypatch, tmp_path)
    assert code == 0
    s = ev["summary"]
    assert sorted(s["repositories_not_analysed"]) == ["ghas-off", "never"]
    assert s["repositories_analysis_stale"] == ["stale"]
    assert s["tools"] == ["CodeQL", "Trivy"]  # uploaded SARIF counts, default setup or not
    assert s["open_total"] == 3 and s["open_by_security_severity"] == {"critical": 0, "high": 1, "medium": 1, "low": 0}
    assert s["open_older_than_days"]["30"]["high"] == 1
    assert s["fixed_total"] == 1 and s["median_days_to_fix"] == 10.0 and s["dismissed_total"] == 1
    assert s["state_unknown_total"] == 1
    by = {r["repository"]: r for r in ev["repositories"]}
    assert by["ghas-off"]["code_scanning_available"] is False and by["ghas-off"]["default_setup"] == "disabled"
    assert by["third-party"]["default_setup"] == "not-configured" and by["third-party"]["analysed"] is True


# --- secret_scanning ----------------------------------------------------------------

def ss_alert(number, state="open", validity="inactive", bypassed=False, resolution=None, leaked_value="ghp_x"):
    return {"number": number, "state": state, "resolution": resolution, "secret_type": "github_personal_access_token",
            "secret_type_display_name": "GitHub Personal Access Token", "secret": leaked_value,
            "validity": validity, "publicly_leaked": False, "multi_repo": False,
            "push_protection_bypassed": bypassed,
            "push_protection_bypassed_by": {"login": "dev"} if bypassed else None,
            "created_at": ago(5), "resolved_at": ago(1) if state == "resolved" else None}


def sa(scanning="enabled", push="enabled"):
    return {"secret_scanning": {"status": scanning}, "secret_scanning_push_protection": {"status": push},
            "secret_scanning_non_provider_patterns": {"status": "disabled"},
            "secret_scanning_validity_checks": {"status": "disabled"}}


def ss_routes():
    repos = [repo("clean", security_and_analysis=sa()), repo("leaked", security_and_analysis=sa(push="disabled")),
             repo("off", security_and_analysis=sa("disabled", "disabled")), repo("outsider")]
    routes = org_routes(repos)
    b = f"repos/{ORG}"
    routes[f"{b}/clean/secret-scanning/alerts"] = [ss_alert(1, "resolved", resolution="revoked")]
    routes[f"{b}/leaked/secret-scanning/alerts"] = [ss_alert(2, bypassed=True), ss_alert(3, validity="active")]
    routes[f"{b}/off/secret-scanning/alerts"] = (404, {"message": "Secret scanning is disabled on this repository."})
    routes[f"{b}/outsider/secret-scanning/alerts"] = []
    return routes


def test_secret_scanning_verdicts(fake, monkeypatch, tmp_path):
    f = fake(ss_routes())
    code, ev, _ = run_fetcher("secret_scanning", monkeypatch, tmp_path)
    assert code == 0
    s = ev["summary"]
    assert s["repositories_scanning_disabled"] == ["off"]
    assert s["repositories_push_protection_disabled"] == ["leaked", "off"]
    assert s["settings_unreadable"] == ["outsider"]  # null, never "disabled"
    assert s["open_total"] == 2 and s["open_by_validity"] == {"active": 1, "inactive": 1, "unknown": 0}
    assert s["push_protection_bypasses"] == 1 and s["resolved_by_resolution"] == {"revoked": 1}
    by = {r["repository"]: r for r in ev["repositories"]}
    assert by["outsider"]["push_protection_enabled"] is None
    assert all(q.get("hide_secret") == "true" for p, q in f.calls if p.endswith("/secret-scanning/alerts"))


# --- org_security_settings ----------------------------------------------------------

def org_settings_routes(owner=True):
    repos = [repo("a", security_and_analysis=sa()), repo("b", security_and_analysis=sa(push="disabled")),
             repo("c")]
    routes = org_routes(repos)
    org = routes[f"orgs/{ORG}"]
    if owner:
        org.update({"two_factor_requirement_enabled": False, "default_repository_permission": "write",
                    "members_can_create_public_repositories": True,
                    "members_can_invite_outside_collaborators": True})
    routes[f"orgs/{ORG}/members"] = lambda q: (200, [{"login": "nofa"}]) if q.get("filter") == "2fa_disabled" \
        else (200, [{"login": "nofa"}, {"login": "ok"}])
    routes[f"orgs/{ORG}/outside_collaborators"] = lambda q: (
        200, [{"login": "nofa"}]
    ) if q.get("filter") == "2fa_disabled" else (
        400, {"message": "Expected 2fa_disabled filter"}
    )
    routes[f"orgs/{ORG}/actions/permissions"] = {"enabled_repositories": "all", "allowed_actions": "all",
                                                 "sha_pinning_required": False}
    routes[f"orgs/{ORG}/actions/permissions/workflow"] = {"default_workflow_permissions": "write",
                                                          "can_approve_pull_request_reviews": True}
    routes[f"orgs/{ORG}/code-security/configurations"] = [
        {"id": 1, "name": "GitHub recommended", "target_type": "global", "enforcement": "unenforced",
         "secret_scanning": "enabled"},
        {"id": 2, "name": "baseline", "target_type": "organization", "enforcement": "enforced",
         "secret_scanning": "enabled"}]
    routes[f"orgs/{ORG}/code-security/configurations/defaults"] = [
        {"default_for_new_repos": "all", "configuration": {"id": 2}}]
    routes[f"orgs/{ORG}/code-security/configurations/1/repositories"] = []  # measured: defined, attached to nothing
    routes[f"orgs/{ORG}/code-security/configurations/2/repositories"] = [
        {"status": "enforced", "repository": {"name": "a"}}, {"status": "failed", "repository": {"name": "b"}}]
    return routes


def test_org_security_settings_verdicts(fake, monkeypatch, tmp_path):
    fake(org_settings_routes())
    code, ev, _ = run_fetcher("org_security_settings", monkeypatch, tmp_path)
    assert code == 0
    s = ev["summary"]
    assert s["two_factor_required"] is False and s["members_without_two_factor"] == 1
    assert ev["members_without_two_factor"] == ["nofa"]
    assert s["outside_collaborators_without_two_factor"] == 1
    assert ev["outside_collaborators_without_two_factor"] == ["nofa"]
    assert s["actions_default_token_permissions"] == "write" and s["actions_can_approve_pull_requests"] is True
    assert s["repositories_without_security_configuration"] == ["b", "c"]  # failed attachment is not applied
    assert s["repositories_settings_unreadable"] == ["c"]
    assert s["repositories_secret_scanning_push_protection_off"] == ["b"]
    configs = {c["name"]: c for c in ev["security_configurations"]}
    assert configs["GitHub recommended"]["repositories"] == [] and configs["baseline"]["default_for_new_repos"] == "all"


def test_an_unreadable_configuration_list_leaves_attachment_unknown(fake, monkeypatch, tmp_path):
    routes = org_settings_routes()
    routes[f"orgs/{ORG}/code-security/configurations/1/repositories"] = FAILING
    fake(routes)
    code, ev, _ = run_fetcher("org_security_settings", monkeypatch, tmp_path)
    assert code == 1 and ev["summary"]["repositories_without_security_configuration"] is None
    attached = {r["repository"]: r["security_configuration_attached"] for r in ev["repositories"]}
    assert attached == {"a": True, "b": None, "c": None}  # a is proven by the readable list


def test_two_factor_is_unknown_to_a_non_owner(fake, monkeypatch, tmp_path):
    f = fake(org_settings_routes(owner=False))
    _, ev, _ = run_fetcher("org_security_settings", monkeypatch, tmp_path)
    assert ev["summary"]["two_factor_required"] is None and ev["summary"]["members_without_two_factor"] is None
    assert not any(q.get("filter") == "2fa_disabled" for p, q in f.calls if p.endswith("/members"))


def managed_routes(members=("ana_acme", "bo_acme")):
    """An Enterprise Managed Users organization as measured: requirement off, every member listed as 2fa_disabled."""
    routes = org_settings_routes()
    routes[f"orgs/{ORG}/members"] = lambda q: (200, [{"login": m} for m in members])
    return routes


def test_managed_user_accounts_make_the_two_factor_fields_not_applicable(fake, monkeypatch, tmp_path):
    f = fake(managed_routes())
    code, ev, _ = run_fetcher("org_security_settings", monkeypatch, tmp_path)
    s = ev["summary"]
    assert code == 0 and s["managed_user_accounts"] is True and "identity provider" in s["two_factor_note"]
    assert s["two_factor_required"] is None and s["members_without_two_factor"] is None
    assert ev["members_without_two_factor"] is None and ev["organization"]["two_factor_requirement_enabled"] is None
    assert ev["metadata"]["managed_user_accounts"] == "auto" and ev["metadata"]["managed_user_accounts_source"] == "detected"
    assert not any(q.get("filter") == "2fa_disabled" for p, q in f.calls if p.endswith("/members"))
    # The rest of the file is unchanged.
    assert s["actions_default_token_permissions"] == "write" and s["repositories_without_security_configuration"] == ["b", "c"]


def test_one_personal_login_means_not_managed(fake, monkeypatch, tmp_path):
    routes = org_settings_routes()
    routes[f"orgs/{ORG}/members"] = lambda q: (200, [{"login": "nofa"}]) if q.get("filter") == "2fa_disabled" \
        else (200, [{"login": "ana_acme"}, {"login": "nofa"}])
    fake(routes)
    code, ev, _ = run_fetcher("org_security_settings", monkeypatch, tmp_path)
    s = ev["summary"]
    assert code == 0 and s["managed_user_accounts"] is False and "two_factor_note" not in s
    assert s["two_factor_required"] is False and s["members_without_two_factor"] == 1


@pytest.mark.parametrize("members_route", [[], (403, {"message": "Resource not accessible by integration"})])
def test_an_empty_or_unreadable_member_list_proves_nothing(fake, monkeypatch, tmp_path, members_route):
    routes = org_settings_routes()
    routes[f"orgs/{ORG}/members"] = lambda q: (200, [{"login": "nofa"}]) if q.get("filter") == "2fa_disabled" \
        else (members_route if isinstance(members_route, tuple) else (200, members_route))
    fake(routes)
    code, ev, status = run_fetcher("org_security_settings", monkeypatch, tmp_path)
    s = ev["summary"]
    assert s["managed_user_accounts"] is None and "two_factor_note" not in s
    assert s["two_factor_required"] is False and s["members_without_two_factor"] == 1  # collected as before
    assert code == 0  # a refused list leaves detection unknown and does not fail the run
    assert ev["metadata"]["api_failures"] == []


def test_a_server_error_on_the_member_list_still_fails(fake, monkeypatch, tmp_path):
    routes = org_settings_routes()
    routes[f"orgs/{ORG}/members"] = lambda q: (200, [{"login": "nofa"}]) if q.get("filter") == "2fa_disabled" \
        else FAILING
    fake(routes)
    code, ev, _ = run_fetcher("org_security_settings", monkeypatch, tmp_path)
    assert code == 1 and ev["summary"]["managed_user_accounts"] is None


def test_managed_user_accounts_can_be_stated(fake, monkeypatch, tmp_path):
    routes = org_settings_routes()
    routes[f"orgs/{ORG}/members"] = lambda q: (200, [{"login": "nofa"}])  # would detect as not managed
    f = fake(routes)
    code, ev, _ = run_fetcher("org_security_settings", monkeypatch, tmp_path, GITHUB_MANAGED_USER_ACCOUNTS="true")
    assert code == 0 and ev["summary"]["managed_user_accounts"] is True and ev["summary"]["two_factor_required"] is None
    assert ev["metadata"]["managed_user_accounts_source"] == "configured"
    assert not any(q.get("role") == "all" for p, q in f.calls if p.endswith("/members"))  # no detection call
    fake(managed_routes())
    code, ev, _ = run_fetcher("org_security_settings", monkeypatch, tmp_path, GITHUB_MANAGED_USER_ACCOUNTS="false")
    assert code == 0 and ev["summary"]["managed_user_accounts"] is False
    assert ev["summary"]["members_without_two_factor"] == 2  # stated false: GitHub's answer is reported as is


def test_a_bad_managed_user_accounts_value_fails_as_bad_config(fake, monkeypatch, tmp_path):
    fake(org_settings_routes())
    code, ev, status = run_fetcher("org_security_settings", monkeypatch, tmp_path, GITHUB_MANAGED_USER_ACCOUNTS="maybe")
    assert code == 1
    assert "managed_user_accounts must be auto, true or false" in json.dumps(ev["metadata"]["api_failures"])


def test_managed_detection_for_a_non_owner_leaves_two_factor_unknown(fake, monkeypatch, tmp_path):
    routes = managed_routes()
    org = routes[f"orgs/{ORG}"]
    org.pop("two_factor_requirement_enabled")
    fake(routes)
    code, ev, _ = run_fetcher("org_security_settings", monkeypatch, tmp_path)
    assert code == 0 and ev["summary"]["managed_user_accounts"] is True
    assert ev["summary"]["two_factor_required"] is None and ev["summary"]["members_without_two_factor"] is None


# --- access_review --------------------------------------------------------------

def access_routes():
    routes = org_routes([repo("app"), repo("infra")])
    o = f"orgs/{ORG}"
    routes[f"{o}/members"] = lambda q: (200, [{"login": "boss"}]) if q.get("role") == "admin" \
        else (200, [{"login": "boss"}, {"login": "dev"}])
    routes[f"{o}/outside_collaborators"] = [{"login": "contractor"}]
    routes[f"{o}/invitations"] = [{"login": None, "email": "new.hire@example.com", "role": "direct_member",
                                   "created_at": ago(3), "inviter": {"login": "boss"}}]
    routes[f"{o}/teams"] = [{"slug": "platform", "privacy": "closed"}]
    routes[f"{o}/teams/platform/members"] = [{"login": "dev"}]
    b = f"repos/{ORG}"
    routes[f"{b}/app/collaborators"] = [{"login": "boss", "role_name": "admin"},
                                        {"login": "dev", "role_name": "admin"},
                                        {"login": "contractor", "role_name": "write"}]
    routes[f"{b}/app/teams"] = [{"slug": "platform", "permission": "admin"}]
    routes[f"{b}/infra/collaborators"] = [{"login": "boss", "permissions": {"admin": True}},
                                          {"login": "contractor", "permissions": {"pull": True}}]
    routes[f"{b}/infra/teams"] = [{"slug": "platform", "permission": "push"}]
    routes[f"{o}/organization-roles"] = {"total_count": 3, "roles": [
        {"id": 1, "name": "security_manager", "source": "Predefined", "base_role": None, "permissions": ["x"]},
        {"id": 2, "name": "all_repo_admin", "source": "Predefined", "base_role": "admin", "permissions": []},
        {"id": 3, "name": "all_repo_read", "source": "Predefined", "base_role": "read", "permissions": []}]}
    routes[f"{o}/organization-roles/1/users"] = [{"login": "sec", "assignment": "direct", "inherited_from": []}]
    routes[f"{o}/organization-roles/1/teams"] = []
    routes[f"{o}/organization-roles/2/users"] = [{"login": "dev", "assignment": "indirect",
                                                  "inherited_from": [{"slug": "platform"}]}]
    routes[f"{o}/organization-roles/2/teams"] = [{"slug": "platform", "assignment": "direct"}]
    routes[f"{o}/organization-roles/3/users"] = []
    routes[f"{o}/organization-roles/3/teams"] = []
    return routes


def test_organization_roles_and_who_holds_them(fake, monkeypatch, tmp_path):
    fake(access_routes())
    code, ev, _ = run_fetcher("access_review", monkeypatch, tmp_path)
    s = ev["summary"]
    assert code == 0 and s["organization_role_holders"] == {"all_repo_admin": ["dev"], "security_manager": ["sec"]}
    assert s["organization_wide_write_or_admin"] == ["dev"]
    admin = next(r for r in ev["organization_roles"] if r["role"] == "all_repo_admin")
    assert admin["users"] == [{"login": "dev", "assignment": "indirect", "via_teams": ["platform"]}]
    assert ev["metadata"]["organization_roles_available"] is True


def test_organization_roles_unreadable_or_switched_off(fake, monkeypatch, tmp_path):
    routes = access_routes()
    routes[f"orgs/{ORG}/organization-roles"] = (403, {"message": "Resource not accessible by personal access token"},
                                                {"X-Accepted-GitHub-Permissions": "organization_custom_org_roles=read"})
    fake(routes)
    code, ev, status = run_fetcher("access_review", monkeypatch, tmp_path)
    assert code == 1 and "organization_custom_org_roles=read" in status["error"]
    assert ev["summary"]["organization_role_holders"] is None and ev["summary"]["owners"] == ["boss"]
    f = fake(routes)
    code, ev, _ = run_fetcher("access_review", monkeypatch, tmp_path, GITHUB_INCLUDE_ORGANIZATION_ROLES="false")
    assert code == 0 and not any("organization-roles" in p for p, _ in f.calls)
    routes[f"orgs/{ORG}/organization-roles"] = (404, {"message": "Upgrade to GitHub Enterprise to use this feature"})
    fake(routes)
    monkeypatch.delenv("GITHUB_INCLUDE_ORGANIZATION_ROLES")
    code, ev, _ = run_fetcher("access_review", monkeypatch, tmp_path)
    assert code == 0 and ev["metadata"]["organization_roles_available"] is False


def test_access_review_verdicts(fake, monkeypatch, tmp_path):
    fake(access_routes())
    code, ev, _ = run_fetcher("access_review", monkeypatch, tmp_path)
    assert code == 0
    s = ev["summary"]
    assert s["owners"] == ["boss"] and s["members_total"] == 2
    assert s["outside_collaborators_with_write"] == ["contractor"]  # write on app, read-only on infra
    assert s["repositories_with_non_owner_admins"] == ["app"]  # owners are excluded
    assert s["teams_with_admin"] == ["platform"] and ev["teams"][0]["write_on"] == ["infra"]
    assert ev["pending_invitations"][0]["email_domain"] == "example.com"
    assert "new.hire" not in json.dumps(ev)  # the address itself is never stored


def test_a_custom_repository_role_is_classified_by_its_permission_flags(fake, monkeypatch, tmp_path):
    routes = access_routes()
    routes[f"repos/{ORG}/infra/collaborators"] = [
        {"login": "contractor", "role_name": "release-manager",
         "permissions": {"admin": False, "maintain": True, "push": True, "triage": True, "pull": True}},
        {"login": "dev", "role_name": "security-auditor",
         "permissions": {"admin": False, "maintain": False, "push": False, "triage": True, "pull": True}}]
    routes[f"repos/{ORG}/app/collaborators"] = [{"login": "boss", "role_name": "admin"}]
    routes[f"repos/{ORG}/infra/teams"] = [{"slug": "platform", "permission": "deployers",
                                           "permissions": {"admin": False, "push": True, "pull": True}}]
    fake(routes)
    _, ev, _ = run_fetcher("access_review", monkeypatch, tmp_path)
    infra = next(r for r in ev["repositories"] if r["repository"] == "infra")
    assert infra["writers"] == ["contractor"]  # dev's custom role is read-level
    assert infra["outside_collaborators"] == [{"login": "contractor", "role": "release-manager", "access": "write"}]
    assert ev["summary"]["outside_collaborators_with_write"] == ["contractor"]
    assert ev["teams"][0]["write_on"] == ["infra"]


def test_access_review_needs_owner_reads(fake, monkeypatch, tmp_path):
    routes = access_routes()
    routes[f"orgs/{ORG}/outside_collaborators"] = (403, {"message": "You must be an owner of this organization to list outside collaborators."},
                                                   {"X-Accepted-GitHub-Permissions": "members=read"})
    fake(routes)
    code, ev, status = run_fetcher("access_review", monkeypatch, tmp_path)
    assert code == 1 and "members=read" in status["error"] and "repositories" not in ev


def scoped_access_routes():
    """access_routes plus a team with no grant, a team nested under platform, and a role held only outside scope."""
    routes = access_routes()
    o = f"orgs/{ORG}"
    routes[f"{o}/teams"] = [{"slug": "platform", "privacy": "closed"},
                            {"slug": "platform-oncall", "privacy": "closed", "parent": {"slug": "platform"}},
                            {"slug": "marketing", "privacy": "closed"}]
    routes[f"{o}/teams/platform-oncall/members"] = [{"login": "dev"}]
    routes[f"{o}/teams/marketing/members"] = [{"login": "ads"}]
    roles = routes[f"{o}/organization-roles"]["roles"]
    roles.append({"id": 4, "name": "billing_viewer", "source": "Organization", "base_role": None, "permissions": []})
    routes[f"{o}/organization-roles/4/users"] = [{"login": "ads", "assignment": "direct", "inherited_from": []}]
    routes[f"{o}/organization-roles/4/teams"] = [{"slug": "marketing", "assignment": "direct"}]
    routes[f"{o}/organization-roles/1/users"] = [{"login": "boss", "assignment": "direct", "inherited_from": []}]
    return routes


def test_access_review_repository_only_reports_roles_and_internal_visibility(fake, monkeypatch, tmp_path):
    path = f"repos/{ORG}/app"
    invited = [{"login": f"user-{i:03d}", "role_name": "read"} for i in range(100)]
    outsiders = [{"login": "vendor-one", "role_name": "maintain"},
                 {"login": "vendor-two", "role_name": "maintain", "permissions": {"push": True}}]
    session = fake({
        path: {**repo("app", full_name=f"{ORG}/app"), "visibility": "internal"},
        f"{path}/collaborators": lambda q: outsiders if q["affiliation"] == "outside" else invited + [
            {"login": "release-manager", "role_name": "custom-release", "permissions": {"maintain": True}},
            {"login": "admin", "role_name": "admin"},
        ],
    })
    code, evidence, _ = run_fetcher("access_review", monkeypatch, tmp_path, GITHUB_REPOSITORY_ONLY="true",
                                    GITHUB_REPOSITORIES="app")
    assert code == 0
    assert evidence["metadata"]["repository_only"] is True
    record, = evidence["repositories"]
    assert record["visibility"] == "internal"
    assert record["enterprise_members_have_read_via_internal_visibility"] is True
    assert record["collaborators_total"] == 102
    assert record["collaborators"][:2] == [
        {"login": "admin", "role": "admin", "access": "admin"},
        {"login": "release-manager", "role": "custom-release", "access": "write"},
    ]
    assert evidence["organization_roles"] is None
    assert evidence["summary"]["repositories_with_non_owner_admins"] is None
    assert evidence["summary"]["outside_collaborators_total"] == 2
    assert evidence["summary"]["outside_collaborators_with_write"] == ["vendor-one", "vendor-two"]
    assert record["outside_collaborators"] == [
        {"login": login, "role": "maintain", "access": "write"} for login in ("vendor-one", "vendor-two")
    ]
    assert [route for route, _ in session.calls] == [path] + [f"{path}/collaborators"] * 3
    assert [query["affiliation"] for _, query in session.calls[1:]] == ["all", "all", "outside"]
    from framework.validator_eval import evaluate
    for name in ("no_outside_collaborators_with_write", "repository_admins_owners_only"):
        validator = yaml.safe_load(
            (REPO_ROOT / "validators" / "github" / f"github_access_review_{name}.yaml").read_text())
        assert evaluate(validator, json.dumps(evidence), mode="api-today")["verdict"] == "FAIL"


@pytest.mark.parametrize("outside_rows", [[], (403, {"message": "Resource not accessible by integration"}),
                                          [{"login": "vendor", "role_name": "unclassified-custom-role"}]])
def test_access_review_repository_only_outside_coverage_controls_verdict(fake, monkeypatch, tmp_path, outside_rows):
    app, site = f"repos/{ORG}/app", f"repos/{ORG}/site"
    fake({app: repo("app", full_name=f"{ORG}/app"), site: repo("site", full_name=f"{ORG}/site"),
          f"{app}/collaborators": [],
          f"{site}/collaborators": lambda q: outside_rows if q["affiliation"] == "outside" else []})
    code, evidence, _ = run_fetcher("access_review", monkeypatch, tmp_path, GITHUB_REPOSITORY_ONLY="true",
                                    GITHUB_REPOSITORIES="app,site")
    complete = outside_rows == []
    assert code == (0 if complete else 1)
    assert evidence["summary"]["outside_collaborators_with_write"] == ([] if complete else None)
    assert evidence["summary"]["not_collected"] == ([] if complete else ["site"])
    from framework.validator_eval import evaluate
    file = "github_access_review_no_outside_collaborators_with_write.yaml"
    validator = yaml.safe_load((REPO_ROOT / "validators" / "github" / file).read_text())
    assert evaluate(validator, json.dumps(evidence), mode="api-today")["verdict"] == ("PASS" if complete else "FAIL")


def test_access_review_repository_only_keeps_denied_access_visible(fake, monkeypatch, tmp_path):
    path = f"repos/{ORG}/app"
    fake({path: repo("app", full_name=f"{ORG}/app"),
          f"{path}/collaborators": (403, {"message": "Resource not accessible by integration"})})
    code, evidence, _ = run_fetcher("access_review", monkeypatch, tmp_path, GITHUB_REPOSITORY_ONLY="true",
                                    GITHUB_REPOSITORIES="app")
    assert code == 1
    assert evidence["metadata"]["partial_failure"] is True
    assert evidence["summary"]["not_collected"] == ["app"]
    assert evidence["repositories"][0]["collaborators"] is None


def test_access_review_is_organization_wide_by_default(fake, monkeypatch, tmp_path):
    fake(scoped_access_routes())
    code, ev, _ = run_fetcher("access_review", monkeypatch, tmp_path)
    assert code == 0 and {t["team"] for t in ev["teams"]} == {"platform", "platform-oncall", "marketing"}
    assert "billing_viewer" in ev["summary"]["organization_role_holders"] and ev["members"] == ["boss", "dev"]
    assert ev["metadata"]["scoped_to_repositories"] is False and ev["metadata"]["teams_left_out"] == 0


def test_scope_to_repositories_keeps_only_teams_and_roles_that_reach_them(fake, monkeypatch, tmp_path):
    f = fake(scoped_access_routes())
    code, ev, _ = run_fetcher("access_review", monkeypatch, tmp_path, GITHUB_SCOPE_TO_REPOSITORIES="true")
    assert code == 0
    assert {t["team"] for t in ev["teams"]} == {"platform", "platform-oncall"}  # nested team inherits the grant
    assert f"orgs/{ORG}/teams/marketing/members" not in {p for p, _ in f.calls}
    holders = ev["summary"]["organization_role_holders"]
    # security_manager is held by boss, who has access; all_repo_admin has a base role; billing_viewer reaches nothing.
    assert set(holders) == {"security_manager", "all_repo_admin"}
    assert "ads" not in json.dumps({k: v for k, v in ev.items() if k != "metadata"})
    m = ev["metadata"]
    assert m["scoped_to_repositories"] is True and m["teams_left_out"] == 1 and m["organization_roles_left_out"] == 2
    assert ev["summary"]["owners"] == ["boss"] and ev["members"] == ["boss", "dev"]  # owners and members stay
    assert "_logins" not in json.dumps(ev)


def test_scope_follows_the_repositories_filter(fake, monkeypatch, tmp_path):
    routes = scoped_access_routes()
    routes[f"repos/{ORG}/infra/teams"] = [{"slug": "marketing", "permission": "pull"}]
    routes[f"repos/{ORG}/app/teams"] = []
    routes[f"repos/{ORG}/app"], routes[f"repos/{ORG}/infra"] = repo("app"), repo("infra")
    fake(routes)
    code, ev, _ = run_fetcher("access_review", monkeypatch, tmp_path, GITHUB_REPOSITORIES="app",
                              GITHUB_SCOPE_TO_REPOSITORIES="true")
    # marketing is granted on infra only; platform reaches app through its organization-wide admin role.
    assert code == 0 and {t["team"] for t in ev["teams"]} == {"platform", "platform-oncall"}
    assert ev["metadata"]["teams_left_out"] == 1
    fake(routes)
    code, ev, _ = run_fetcher("access_review", monkeypatch, tmp_path, GITHUB_REPOSITORIES="infra",
                              GITHUB_SCOPE_TO_REPOSITORIES="true")
    assert code == 0 and {t["team"] for t in ev["teams"]} == {"marketing", "platform", "platform-oncall"}


def test_scope_is_not_applied_when_a_repository_is_unread(fake, monkeypatch, tmp_path):
    routes = scoped_access_routes()
    routes[f"repos/{ORG}/infra/teams"] = FAILING
    fake(routes)
    code, ev, _ = run_fetcher("access_review", monkeypatch, tmp_path, GITHUB_SCOPE_TO_REPOSITORIES="true")
    assert code == 1 and ev["metadata"]["scoped_to_repositories"] is None
    assert {t["team"] for t in ev["teams"]} == {"platform", "platform-oncall", "marketing"}  # nothing left out
    assert ev["metadata"]["teams_left_out"] == 0 and ev["metadata"]["organization_roles_left_out"] == 0


def test_a_team_holding_an_organization_wide_role_stays_in_scope(fake, monkeypatch, tmp_path):
    routes = scoped_access_routes()
    routes[f"repos/{ORG}/app/teams"] = routes[f"repos/{ORG}/infra/teams"] = []  # no direct grant to any team
    fake(routes)
    code, ev, _ = run_fetcher("access_review", monkeypatch, tmp_path, GITHUB_SCOPE_TO_REPOSITORIES="true")
    # platform holds all_repo_admin (base role admin): it reaches every repository, so it and its nested team stay.
    assert code == 0 and {t["team"] for t in ev["teams"]} == {"platform", "platform-oncall"}


def test_scope_is_not_applied_when_requested_roles_are_unread(fake, monkeypatch, tmp_path):
    routes = scoped_access_routes()
    routes[f"orgs/{ORG}/organization-roles"] = FAILING
    fake(routes)
    code, ev, _ = run_fetcher("access_review", monkeypatch, tmp_path, GITHUB_SCOPE_TO_REPOSITORIES="true")
    assert code == 1 and ev["metadata"]["scoped_to_repositories"] is None
    assert {t["team"] for t in ev["teams"]} == {"platform", "platform-oncall", "marketing"}


def test_scope_without_organization_roles_is_bad_config(fake, monkeypatch, tmp_path):
    # platform reaches every repository only through all_repo_admin: with the roles unread, scoping would drop it and
    # still claim to be complete. So the combination is refused before anything is read.
    routes = scoped_access_routes()
    routes[f"repos/{ORG}/app/teams"] = routes[f"repos/{ORG}/infra/teams"] = []
    f = fake(routes)
    code, ev, status = run_fetcher("access_review", monkeypatch, tmp_path, GITHUB_SCOPE_TO_REPOSITORIES="true",
                                   GITHUB_INCLUDE_ORGANIZATION_ROLES="false")
    assert code == 1 and status["code"] == "bad_config" and "include_organization_roles" in status["error"]
    assert "teams" not in ev and ev["metadata"].get("scoped_to_repositories") is None
    # run() reads the organization and its repository list before collect; collect itself reads nothing.
    assert not any(k in p for p, _ in f.calls for k in ("/members", "/teams", "/collaborators", "organization-roles",
                                                         "outside_collaborators", "invitations"))


def test_roles_switched_off_without_scope_still_runs(fake, monkeypatch, tmp_path):
    f = fake(scoped_access_routes())
    code, ev, _ = run_fetcher("access_review", monkeypatch, tmp_path, GITHUB_INCLUDE_ORGANIZATION_ROLES="false")
    assert code == 0 and ev["organization_roles"] is None and ev["metadata"]["scoped_to_repositories"] is False
    assert {t["team"] for t in ev["teams"]} == {"platform", "platform-oncall", "marketing"}
    assert not any("organization-roles" in p for p, _ in f.calls)


def test_the_member_list_can_be_left_out(fake, monkeypatch, tmp_path):
    fake(access_routes())
    code, ev, _ = run_fetcher("access_review", monkeypatch, tmp_path, GITHUB_INCLUDE_MEMBERS="false")
    assert code == 0 and ev["members"] is None and ev["summary"]["members_total"] == 2
    assert ev["summary"]["owners"] == ["boss"]


# --- non_user_credentials ------------------------------------------------------------

def credential_routes(pats=None):
    routes = org_routes([repo("app"), repo("site")])
    routes[f"orgs/{ORG}"]["deploy_keys_enabled_for_repositories"] = True
    o, b = f"orgs/{ORG}", f"repos/{ORG}"
    routes[f"{o}/installations"] = lambda q: (200, {"total_count": 2, "installations": [
        {"app_slug": "ci-bot", "repository_selection": "all", "permissions": {"contents": "write", "metadata": "read"}},
        {"app_slug": "reader", "repository_selection": "selected", "permissions": {"metadata": "read"}}]})
    routes[f"{o}/actions/secrets"] = lambda q: (200, {"total_count": 1, "secrets": [
        {"name": "ORG_OLD", "updated_at": ago(400)}]})
    routes[f"{o}/hooks"] = [{"id": 1, "active": True, "events": ["push"],
                             "config": {"url": "https://hooks.example.com/x?token=SHOULDNOTLEAK", "insecure_ssl": "0",
                                        "secret": "********"}}]
    routes[f"{o}/personal-access-tokens"] = pats if pats is not None else [
        {"id": 5, "owner": {"login": "dev"}, "repository_selection": "all", "permissions": {},
         "token_expired": False, "token_expires_at": None, "token_last_used_at": ago(200),
         "access_granted_at": ago(300)}]
    routes[f"{b}/app/keys"] = [{"id": 1, "title": "deploy-rw", "read_only": False, "created_at": ago(30)}]
    routes[f"{b}/site/keys"] = [{"id": 2, "title": "deploy-ro", "read_only": True, "created_at": ago(3)}]
    routes[f"{b}/app/actions/secrets"] = lambda q: (200, {"total_count": 1, "secrets": [
        {"name": "NEW", "updated_at": ago(2)}]})
    routes[f"{b}/site/actions/secrets"] = lambda q: (200, {"total_count": 0, "secrets": []})
    routes[f"{b}/app/hooks"] = [{"id": 9, "active": True, "events": ["push"],
                                 "config": {"url": "https://ci.invalid/h", "insecure_ssl": "1"}}]
    routes[f"{b}/site/hooks"] = []
    return routes


def test_non_user_credential_verdicts(fake, monkeypatch, tmp_path):
    fake(credential_routes())
    code, ev, _ = run_fetcher("non_user_credentials", monkeypatch, tmp_path)
    assert code == 0
    s = ev["summary"]
    assert s["deploy_keys_allowed"] is True and s["deploy_keys_total"] == 2 and s["write_deploy_keys"] == ["app:deploy-rw"]
    assert s["apps_with_write"] == ["ci-bot"] and s["apps_on_all_repositories"] == ["ci-bot"]
    assert s["fine_grained_tokens_without_expiry"] == 1 and s["fine_grained_tokens_unused"] == 1
    assert s["actions_secrets_total"] == 2 and s["actions_secrets_older_than_max"] == ["org:ORG_OLD"]
    assert ev["metadata"]["actions_secrets_readable"] is True
    assert "actions_secrets_unreadable_because" not in ev["metadata"]
    assert s["webhooks_insecure_ssl"] == 1 and s["webhooks_without_secret"] == 1
    assert "SHOULDNOTLEAK" not in json.dumps(ev)  # webhook URLs are reduced to their host


def test_a_missing_key_access_or_tls_setting_is_unknown_not_safe(fake, monkeypatch, tmp_path):
    routes = credential_routes()
    routes[f"repos/{ORG}/app/keys"] = [{"id": 9, "title": "mystery", "read_only": None, "created_at": ago(1)}]
    routes[f"repos/{ORG}/app/hooks"] = [{"id": 5, "active": True, "config": {"url": "https://h.test/x"}}]
    fake(routes)
    _, ev, _ = run_fetcher("non_user_credentials", monkeypatch, tmp_path)
    s = ev["summary"]
    assert s["deploy_keys_access_unknown"] == ["app:mystery"] and "app:mystery" not in s["write_deploy_keys"]
    assert s["webhooks_tls_unknown"] >= 1


def _secrets_denied(permission):
    return (403, {"message": "Resource not accessible by personal access token"},
            {"X-Accepted-GitHub-Permissions": permission})


def test_missing_secrets_read_leaves_the_lists_null_and_keeps_the_rest(fake, monkeypatch, tmp_path):
    routes = credential_routes()
    routes[f"orgs/{ORG}/actions/secrets"] = _secrets_denied("organization_secrets=read")
    routes[f"repos/{ORG}/app/actions/secrets"] = _secrets_denied("secrets=read")
    routes[f"repos/{ORG}/site/actions/secrets"] = _secrets_denied("secrets=read")
    fake(routes)
    code, ev, status = run_fetcher("non_user_credentials", monkeypatch, tmp_path)
    assert code == 0 and status is None
    s = ev["summary"]
    assert s["actions_secrets_total"] is None and s["actions_secrets_older_than_max"] is None
    assert ev["organization_actions_secrets"] is None
    by = {r["repository"]: r for r in ev["repositories"]}
    assert by["app"]["collected"] is True and by["app"]["actions_secrets"] is None
    assert by["site"]["collected"] is True and by["site"]["deploy_keys"][0]["title"] == "deploy-ro"
    assert s["deploy_keys_total"] == 2 and s["webhooks_insecure_ssl"] == 1 and s["apps_installed"] == 2
    assert ev["metadata"]["actions_secrets_readable"] is False
    assert "no read access" in ev["metadata"]["actions_secrets_unreadable_because"]
    assert ev["metadata"]["api_failures"] == []


def test_a_secrets_error_that_is_not_a_missing_grant_still_fails(fake, monkeypatch, tmp_path):
    routes = credential_routes()
    routes[f"repos/{ORG}/app/actions/secrets"] = (
        403, {"message": "Resource not accessible by personal access token"},
        {"X-Accepted-GitHub-Permissions": "administration=read"})
    fake(routes)
    code, ev, status = run_fetcher("non_user_credentials", monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    by = {r["repository"]: r for r in ev["repositories"]}
    assert by["app"]["collected"] is False and by["site"]["collected"] is True
    assert ev["summary"]["actions_secrets_total"] == 1  # the organization secret only; app was not collected
    assert "actions_secrets_unreadable_because" not in ev["metadata"]


def test_a_personal_token_never_asks_for_the_apps_only_token_list(fake, monkeypatch, tmp_path):
    f = fake(credential_routes())
    code, ev, _ = run_fetcher("non_user_credentials", monkeypatch, tmp_path, GITHUB_TOKEN="github_pat_test")
    assert code == 0 and ev["summary"]["fine_grained_tokens"] is None and ev["fine_grained_tokens"] is None
    assert ev["metadata"]["fine_grained_tokens_readable"] is False
    assert "GitHub Apps only" in ev["metadata"]["fine_grained_tokens_unreadable_because"]
    assert f"orgs/{ORG}/personal-access-tokens" not in {p for p, _ in f.calls}


def test_a_ruleset_without_conditions_is_unknown_not_elsewhere():
    t = MODS["branch_protection"].ruleset_targets_branch
    assert t({"target": "branch", "conditions": None}, "app", "main") is None
    assert t({"target": "branch", "conditions": {"ref_name": {"include": []}}}, "app", "main") is None
    assert t({"target": "branch", "conditions": {"ref_name": {"include": ["refs/heads/dev"]}}}, "app", "main") is False


# --- optional or nullable fields --------------------


def test_a_required_check_that_finished_without_a_conclusion_did_not_pass(fake, monkeypatch, tmp_path):
    runs = {1: [{"name": "ci", "status": "completed", "conclusion": None, "completed_at": ago(2)}]}
    fake(pr_routes([pr(1, 1)], {}, runs, rules=enforced([CHECKS_RULE], 1)))
    _, ev, _ = run_fetcher("pull_request_checks", monkeypatch, tmp_path)
    rec = ev["repositories"][0]["pull_requests"][0]
    assert rec["checks"] == {"ci": "unknown"} and rec["checks_unknown"] == ["ci"]
    assert rec["required_checks_failed"] == ["ci"]


def test_a_bypass_is_seen_through_either_field(fake, monkeypatch, tmp_path):
    routes = ss_routes()
    alert = ss_alert(7)
    alert.update({"push_protection_bypassed": None, "push_protection_bypassed_by": {"login": "dev"}})
    routes[f"repos/{ORG}/leaked/secret-scanning/alerts"] = [alert]
    fake(routes)
    _, ev, _ = run_fetcher("secret_scanning", monkeypatch, tmp_path)
    assert ev["summary"]["push_protection_bypasses"] == 1


# --- found by mutation testing (mutate_all.py): paths no test exercised -----------------------

def test_every_rule_type_and_classic_flag_reaches_the_requirements():
    bp = MODS["branch_protection"]
    rules = [PR_RULE, CHECKS_RULE, NFF_RULE, {"type": "deletion"}, {"type": "required_signatures"},
             {"type": "required_linear_history"},
             {"type": "workflows", "parameters": {"workflows": [{"path": ".github/workflows/sec.yml"}]}},
             {"type": "code_scanning", "parameters": {"code_scanning_tools": [{"tool": "CodeQL"}, {}]}},
             {"type": "pull_request", "parameters": {"required_approving_review_count": 2,
                                                     "require_code_owner_review": True}}]
    req = bp.from_rules(rules)
    assert req["approvals"] == 2 and req["code_owner_review"] is True and req["dismiss_stale_reviews"] is True
    assert req["status_checks"] == ["ci"] and req["strict_status_checks"] is False
    assert (req["blocks_force_push"], req["blocks_deletion"], req["signed_commits"], req["linear_history"]) == \
        (True, True, True, True)
    assert req["required_workflows"] == 1 and req["code_scanning_tools"] == ["CodeQL"]
    classic = bp.from_classic({"required_status_checks": {"strict": True, "contexts": ["a"], "checks": [{"context": "b"}]},
                               "allow_force_pushes": {"enabled": True}, "allow_deletions": {"enabled": False},
                               "required_linear_history": {"enabled": False}})
    assert classic == {"status_checks": ["a", "b"], "strict_status_checks": True, "blocks_deletion": True}
    assert "pull_request" not in bp.from_classic({}) and bp.from_rules([]) == {"rule_types": []}
    merged = bp.merge({"approvals": 1, "signed_commits": False, "status_checks": ["a"], "required_workflows": 1},
                      {"approvals": 3, "signed_commits": True, "status_checks": ["b"], "required_workflows": 2})
    assert merged == {"approvals": 3, "signed_commits": True, "status_checks": ["a", "b"], "required_workflows": 3}


def test_org_rulesets_target_repositories_by_name():
    t = MODS["branch_protection"].ruleset_targets_branch
    rs = {"target": "branch", "conditions": {"repository_name": {"include": ["api-*"], "exclude": ["api-legacy"]},
                                             "ref_name": {"include": ["~DEFAULT_BRANCH"]}}}
    assert t(rs, "api-core", "main") is True
    assert t(rs, "api-legacy", "main") is False and t(rs, "web", "main") is False
    assert t({**rs, "target": "tag"}, "api-core", "main") is False
    assert t({"conditions": {"repository_property": {}}}, "api-core", "main") is None


def test_classic_protection_and_ruleset_details_are_reported(fake, monkeypatch, tmp_path):
    routes = sandbox_routes()
    routes[f"repos/{ORG}/classic-only/branches/main/protection"]["required_pull_request_reviews"][
        "bypass_pull_request_allowances"] = {"users": [{"login": "boss"}], "teams": []}
    routes[f"repos/{ORG}/org-bypass/rulesets/9"] = None  # detail unreadable falls back to the list entry
    fake(routes)
    _, ev, _ = run_fetcher("branch_protection", monkeypatch, tmp_path)
    by = {r["repository"]: r for r in ev["repositories"]}
    assert by["classic-only"]["classic_protection"] == {"enforce_admins": False, "bypass_pull_request_allowances": True}
    assert by["classic-only"]["requirements"]["blocks_force_push"] is True
    assert by["org-bypass"]["rulesets"][0]["name"] == "org-baseline"
    assert ev["metadata"]["org_rulesets_available"] is False and by["protected"]["empty"] is False


def test_an_exempt_actor_is_reported_apart_from_always_bypass(fake, monkeypatch, tmp_path):
    routes = sandbox_routes()
    exempt = ruleset(9, "org-baseline", "active", [PR_RULE], source_type="Organization",
                     bypass_actors=[{"actor_id": 7, "actor_type": "Integration", "bypass_mode": "exempt"}])
    routes[f"repos/{ORG}/org-bypass/rulesets"] = [exempt]
    routes[f"repos/{ORG}/org-bypass/rulesets/9"] = exempt
    routes[f"repos/{ORG}/org-bypass/rules/branches/main"] = enforced(exempt["rules"], 9)
    fake(routes)
    _, ev, _ = run_fetcher("branch_protection", monkeypatch, tmp_path)
    by = {r["repository"]: r for r in ev["repositories"]}
    assert by["org-bypass"]["rulesets_with_exempt_actors"] == ["org-baseline"]
    assert by["org-bypass"]["rulesets_with_always_bypass"] == []
    assert ev["summary"]["with_exempt_actors"] == ["org-bypass"]
    assert "org-bypass" not in ev["summary"]["with_always_bypass"]


def test_a_branch_the_plan_cannot_protect_is_unprotected(fake, monkeypatch, tmp_path):
    routes = sandbox_routes()
    routes[f"repos/{ORG}/unprotected/branches/main/protection"] = (
        403, {"message": "Upgrade to GitHub Pro or make this repository public to enable this feature."})
    fake(routes)
    _, ev, _ = run_fetcher("branch_protection", monkeypatch, tmp_path)
    by = {r["repository"]: r for r in ev["repositories"]}
    assert by["unprotected"]["classic_protection_state"] == "plan_unavailable"
    assert "unprotected" in ev["summary"]["unprotected"]


FAILING = (500, {"message": "Server Error"})


@pytest.mark.parametrize("fetcher,path", [
    ("branch_protection", "repos/acme/app/rules/branches/main"),
    ("pull_request_checks", "repos/acme/app/pulls"),
    ("pull_request_checks", "repos/acme/app/commits"),
    ("pull_request_checks", "repos/acme/app/pulls/1/reviews"),
    ("secret_scanning", "repos/acme/app/secret-scanning/alerts"),
    ("non_user_credentials", "repos/acme/app/keys"),
    ("access_review", "repos/acme/app/collaborators"),
    ("code_scanning_alerts", "repos/acme/app/code-scanning/alerts"),
])
def test_one_repository_failing_is_not_collected_and_the_rest_are(fake, monkeypatch, tmp_path, fetcher, path):
    routes = one_failing_routes(fetcher)
    routes[path] = FAILING
    fake(routes)
    code, ev, status = run_fetcher(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "internal_error"
    by = {r["repository"]: r for r in ev["repositories"]}
    assert by["app"]["collected"] is False and by["site"]["collected"] is True
    assert ev["summary"]["not_collected"] == ["app"]


def one_failing_routes(fetcher):
    """Two healthy repositories (app, site) with every endpoint the fetcher reads."""
    routes = org_routes([repo("app"), repo("site")])
    for n in ("app", "site"):
        b = f"repos/{ORG}/{n}"
        routes.update({f"{b}/rules/branches/main": [], f"{b}/rulesets": [], f"{b}/branches/main/protection": NOT_PROTECTED,
                       f"{b}/pulls": [pr(1, 1)], f"{b}/pulls/1/reviews": [], f"{b}/commits": [],
                       f"{b}/commits/h1/check-runs": lambda q: (200, {"total_count": 0, "check_runs": []}),
                       f"{b}/commits/h1/status": {"statuses": []},
                       f"{b}/secret-scanning/alerts": [], f"{b}/keys": [], f"{b}/hooks": [],
                       f"{b}/actions/secrets": lambda q: (200, {"total_count": 0, "secrets": []}),
                       f"{b}/collaborators": [], f"{b}/teams": [],
                       f"{b}/code-scanning/default-setup": {"state": "configured"},
                       f"{b}/code-scanning/analyses": [{"created_at": ago(1), "tool": {"name": "CodeQL"}}],
                       f"{b}/code-scanning/alerts": []})
    o = f"orgs/{ORG}"
    routes.update({f"{o}/members": [{"login": "boss"}], f"{o}/outside_collaborators": [], f"{o}/invitations": [],
                   f"{o}/teams": [], f"{o}/installations": lambda q: (200, {"installations": []}),
                   f"{o}/actions/secrets": lambda q: (200, {"secrets": []}), f"{o}/hooks": [],
                   f"{o}/personal-access-tokens": [], f"{o}/organization-roles": {"roles": []}})
    return routes


def test_review_order_bot_logins_and_window_edges():
    pc = MODS["pull_request_checks"]
    merged = time.time() - 86400
    late, early = review("x", "APPROVED", 2), review("x", "CHANGES_REQUESTED", 3)
    assert pc.approvals([late, early], "dev", merged, "h1")[0]["reviewer"] == "x"  # sorted by time, not list order
    assert pc.is_bot({"login": "renovate[bot]", "type": "User"}) and not pc.is_bot({"login": "dev", "type": "User"})
    assert not pc.is_bot(None)
    out = pc.check_outcomes([], [{"context": "legacy", "state": "success", "updated_at": ago(1)},
                                 {"context": "legacy", "state": "failure", "updated_at": ago(2)}])
    assert out == {"status:legacy": "success"}  # statuses sorted by time; the latest wins


def test_a_pr_merged_before_the_window_is_excluded_even_if_updated_inside_it(fake, monkeypatch, tmp_path):
    pulls = [pr(1, 2), pr(2, 60, updated_days_ago=1), pr(3, 5)]
    commits = [{"sha": "d9", "commit": {"message": "x" * 300, "committer": {"date": ago(1)},
                                        "author": {"name": "Local Name"}}, "author": None}]
    fake(pr_routes(pulls, {}, {}, commits=commits, associated={"d9": []}))
    _, ev, _ = run_fetcher("pull_request_checks", monkeypatch, tmp_path)
    r = ev["repositories"][0]
    assert [p["number"] for p in r["pull_requests"]] == [1, 3]  # newest merge first, PR 2 outside the window
    push = r["direct_pushes"][0]
    assert push["author"] == "Local Name" and len(push["message"]) == 120


def test_per_repository_alert_fields(fake, monkeypatch, tmp_path):
    fake(cs_routes())
    _, ev, _ = run_fetcher("code_scanning_alerts", monkeypatch, tmp_path)
    by = {r["repository"]: r for r in ev["repositories"]}
    assert by["scanned"]["open_by_security_severity"] == {"critical": 0, "high": 1, "medium": 0, "low": 0}
    assert by["scanned"]["code_scanning_available"] is True and by["scanned"]["default_setup"] == "configured"
    assert by["scanned"]["analysis_current"] is True and by["stale"]["last_analysis_age_days"] >= 29
    assert ev["summary"]["open_older_than_days"]["7"]["medium"] == 0  # the Trivy alert is 2 days old
    fixed = [a for a in by["scanned"]["alerts"] if a["state"] == "fixed"][0]
    assert fixed["age_days"] is None and fixed["days_to_close"] == 10.0


def test_non_provider_secret_alerts_are_requested_by_name(fake, monkeypatch, tmp_path):
    # GitHub returns provider patterns only unless secret_type names the generic ones.
    routes = ss_routes()
    generic = dict(ss_alert(4), secret_type="rsa_private_key")
    routes[f"repos/{ORG}/clean/secret-scanning/alerts"] = lambda q: (
        [generic] if "rsa_private_key" in q.get("secret_type", "") else [ss_alert(1, "resolved", resolution="revoked")])
    fake(routes)
    _, ev, _ = run_fetcher("secret_scanning", monkeypatch, tmp_path)
    clean = {r["repository"]: r for r in ev["repositories"]}["clean"]
    assert sorted(a["number"] for a in clean["alerts"]) == [1, 4] and clean["open_alerts"] == 1
    requested = ev["metadata"]["generic_secret_types_requested"]
    assert "rsa_private_key" in requested and "password" in requested


def test_a_plan_without_secret_scanning_is_not_scanning(fake, monkeypatch, tmp_path):
    routes = ss_routes()
    routes[f"repos/{ORG}/clean/secret-scanning/alerts"] = (403, {"message": "Upgrade to GitHub Team to enable this feature."})
    fake(routes)
    _, ev, _ = run_fetcher("secret_scanning", monkeypatch, tmp_path)
    assert {r["repository"]: r for r in ev["repositories"]}["clean"]["scanning_enabled"] is False


def test_per_repository_secret_fields(fake, monkeypatch, tmp_path):
    fake(ss_routes())
    _, ev, _ = run_fetcher("secret_scanning", monkeypatch, tmp_path)
    by = {r["repository"]: r for r in ev["repositories"]}
    assert by["leaked"]["open_alerts"] == 2 and by["leaked"]["open_active"] == [3]
    assert by["clean"]["push_protection_enabled"] is True and by["leaked"]["push_protection_enabled"] is False
    resolved = by["clean"]["alerts"][0]
    assert resolved["age_days"] is None and resolved["days_to_resolve"] == 4.0
    assert ev["summary"]["oldest_open_days"] == 5.0


def test_credential_record_fields(fake, monkeypatch, tmp_path):
    fake(credential_routes())
    _, ev, _ = run_fetcher("non_user_credentials", monkeypatch, tmp_path)
    hooks = {h["scope"]: h for h in ev["webhooks"]}
    assert hooks["organization"]["url_host"] == "hooks.example.com" and hooks["organization"]["has_secret"] is True
    assert hooks["app"]["insecure_ssl"] is True and hooks["app"]["has_secret"] is False
    assert ev["apps"][0]["write_permissions"] == ["contents"] and ev["fine_grained_tokens"][0]["owner"] == "dev"
    assert ev["summary"]["deploy_keys_allowed"] is True


def test_webhook_host_drops_credentials_in_the_url(fake, monkeypatch, tmp_path):
    routes = credential_routes()
    hook = routes[f"orgs/{ORG}/hooks"][0]
    hook["config"]["url"] = "https://user:s3cret@hooks.example.com:8443/path"
    fake(routes)
    _, ev, _ = run_fetcher("non_user_credentials", monkeypatch, tmp_path)
    assert "s3cret" not in json.dumps(ev)
    assert {h["scope"]: h for h in ev["webhooks"]}["organization"]["url_host"] == "hooks.example.com"


def test_access_record_fields(fake, monkeypatch, tmp_path):
    routes = access_routes()
    routes[f"repos/{ORG}/infra/collaborators"].append({"login": "ci", "type": "Bot", "permissions": None})
    routes[f"orgs/{ORG}/invitations"].append({"login": "ghost", "email": None, "role": "admin"})
    routes[f"orgs/{ORG}/teams/platform/members"] = FAILING
    fake(routes)
    code, ev, _ = run_fetcher("access_review", monkeypatch, tmp_path)
    infra = next(r for r in ev["repositories"] if r["repository"] == "infra")
    assert infra["outside_collaborators"] == [{"login": "contractor", "role": "pull", "access": "read"}]
    assert ev["pending_invitations"][1]["email_domain"] is None
    assert code == 1 and ev["teams"][0]["members"] is None  # unreadable, not empty


def sequence(*responses):
    it = iter(responses)
    return lambda q: next(it)


def test_server_errors_and_dropped_connections_are_retried_then_succeed(fake, monkeypatch):
    for status in (500, 502, 503, 504):
        client = client_for(fake, {"x": sequence((status, {"message": "oops"}), (200, {"ok": True}))})
        assert client.read("x") == (None, {"ok": True}) and client.failures == []
    calls = {"n": 0}

    def flaky(url, params=None, timeout=None):
        calls["n"] += 1
        if calls["n"] == 1:
            raise requests.exceptions.ConnectionError("reset")
        return response(200, {"ok": True})
    client = client_for(fake, {})
    monkeypatch.setattr(client.session, "get", flaky)
    assert client.read("x") == (None, {"ok": True}) and calls["n"] == 2


def test_errors_that_never_clear_fail_with_the_right_code(fake, monkeypatch):
    client = client_for(fake, {"x": (502, {"message": "Bad Gateway"})})
    assert client.read("x")[0] == "failed" and client.codes == ["internal_error"]
    client = client_for(fake, {})
    monkeypatch.setattr(client.session, "get",
                        lambda *a, **k: (_ for _ in ()).throw(requests.exceptions.ConnectionError("down")))
    assert client.read("x")[0] == "failed" and client.codes == ["target_unreachable"]
    assert "ConnectionError" in client.failures[0]["message"]
    client = client_for(fake, {"x": (401, {"message": "Bad credentials"})})
    client.read("x")
    assert client.codes == ["auth_failed"]


def test_secondary_rate_limits_are_honoured(fake):
    # GitHub's secondary limit: 403 with Retry-After, and a primary limit with only a reset time.
    client = client_for(fake, {"x": sequence((403, {"message": "You have exceeded a secondary rate limit"},
                                              {"Retry-After": "3"}), (200, {"ok": 1}))})
    assert client.read("x") == (None, {"ok": 1}) and fake.holder["slept"] == [3]
    fake.holder["slept"].clear()
    client = client_for(fake, {"x": sequence((429, {"message": "API rate limit exceeded"},
                                              {"X-RateLimit-Remaining": "0",
                                               "X-RateLimit-Reset": str(int(time.time()) + 5)}), (200, {"ok": 2}))})
    assert client.read("x") == (None, {"ok": 2}) and 0 < fake.holder["slept"][0] <= 5
    assert client.rate["limit"] == 5000 and client.rate["remaining"] == 4999


def test_empty_and_unparseable_bodies(fake):
    client = client_for(fake, {"empty": (204, None)})
    assert client.read("empty") == (None, None)

    class Html(FakeGitHub):
        def get(self, url, params=None, timeout=None):
            resp = response(502 if "err" in url else 200, None, url=url)
            resp._content = b"<html>Bad Gateway</html>"
            resp.headers["Content-Type"] = "text/html"
            return resp
    client = gc.GitHubClient(API, "t")
    client.session = Html({})
    assert client.read("ok")[0] == "failed" and client.failures[0]["type"] == "InvalidJSON"
    client.read("err")
    assert "<html>Bad Gateway</html>" in client.failures[1]["message"]
    assert client.paginate("ok")[0] == "failed" and client.failures[2]["type"] == "InvalidJSON"


def test_probe_reports_a_denied_lookup_without_failing(fake):
    far = str(int(time.time()) + 100000)
    client = client_for(fake, {"gone": (404, {"message": "Not Found"}), "obj": {"a": 1},
                               "walled": (403, {"message": "The organization has an IP allow list enabled."}),
                               "legal": (451, {"message": "Repository access blocked"}),
                               "boom": (500, {"message": "x"}),
                               "limited": (403, {"message": "API rate limit exceeded"},
                                           {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": far})})
    assert client.probe("obj") == ("found", {"a": 1})
    assert client.probe("gone") == ("not_found", None)
    assert client.probe("walled") == ("denied", None) and "IP allow list" in client.last_message
    assert client.probe("legal") == ("denied", None) and client.failures == []
    assert client.probe("boom") == ("failed", None) and client.failures[-1]["type"] == "HTTP 500"
    # A rate limit is not a denial: it fails the run as before.
    assert client.probe("limited") == ("failed", None) and len(client.failures) == 2


def test_lookup_and_get_on_states(fake):
    client = client_for(fake, {"gone": (404, {"message": "Not Found"}), "boom": (500, {"message": "x"}),
                               "off": (403, {"message": "Dependabot alerts are disabled for this repository."}),
                               "obj": {"a": 1}, "shape": {"not": "a list"}})
    assert client.lookup("gone") == (False, None) and client.failures == []
    assert client.lookup("boom") == (False, None) and client.failures[0]["type"] == "HTTP 500"
    assert client.lookup("obj") == (True, {"a": 1})
    assert client.get("off") is None and client.failures[-1]["type"] == "UnexpectedState"
    assert client.paginate_required("off") is None and client.failures[-1]["type"] == "UnexpectedState"
    assert client.paginate("shape")[0] == "failed" and client.failures[-1]["type"] == "UnexpectedShape"


def test_private_repositories_count_toward_completeness(fake):
    routes = org_routes([repo("a"), repo("b")], public=1)
    routes[f"orgs/{ORG}"]["total_private_repos"] = 2  # 3 exist, 2 listed: the token sees only some private ones
    client = client_for(fake, routes)
    gc.list_repos(client, client.get(f"orgs/{ORG}"), [], False)
    assert client.failures[0]["type"] == "IncompleteCollection" and "reports 3" in client.failures[0]["message"]


def test_enterprise_server_evidence_names_its_host(fake, monkeypatch, tmp_path):
    fake(sandbox_routes())
    monkeypatch.setenv("GITHUB_API_URL", "https://ghe.example.com/api/v3")
    run_fetcher("branch_protection", monkeypatch, tmp_path, GITHUB_API_URL="https://ghe.example.com/api/v3")
    assert (tmp_path / "github_branch_protection_ghe_example_com_acme.json").exists()


def test_many_failures_are_summarised(fake, monkeypatch, tmp_path):
    routes = sandbox_routes()
    for n in ("protected", "disabled-rules", "evaluate-rules", "unprotected", "classic-only", "org-bypass"):
        routes[f"repos/{ORG}/{n}/rules/branches/main"] = FAILING
        routes[f"repos/{ORG}/{n}/rulesets"] = FAILING
    fake(routes)
    code, _, status = run_fetcher("branch_protection", monkeypatch, tmp_path)
    assert code == 1 and status["error"].startswith("12 collection failure(s)") and "(+2 more)" in status["error"]


def test_remaining_requirement_flags():
    bp = MODS["branch_protection"]
    strict = {"type": "required_status_checks", "parameters": {"strict_required_status_checks_policy": True,
                                                               "required_status_checks": []}}
    assert bp.from_rules([PR_RULE, strict]) == {"rule_types": ["pull_request", "required_status_checks"],
                                                "pull_request": True, "approvals": 1, "code_owner_review": False,
                                                "dismiss_stale_reviews": True, "last_push_approval": False,
                                                "status_checks": [], "strict_status_checks": True}
    classic = bp.from_classic({"required_pull_request_reviews": {}, "required_linear_history": {"enabled": True}})
    assert classic["pull_request"] is True and classic["linear_history"] is True and classic["approvals"] == 0
    assert bp.merge({}, {"signed_commits": False}) == {"signed_commits": False}


# Answers from Ruby's File.fnmatch(FNM_PATHNAME), which reproduces GitHub's measured table; the matcher was then
# fuzzed against Ruby on 6 million random valid refs and patterns with 0 disagreements.
@pytest.mark.parametrize("pattern,ref,expected", [
    ("refs/heads/-**/a", "refs/heads/-9/x/a", False),      # ** is * unless it is a whole segment before /
    ("refs/heads/?**/*", "refs/heads/x/y/z", False),       # so ?**/* spans exactly two segments
    ("refs/heads/?**/*", "refs/heads/x/y", True),
    ("refs/heads/****/", "refs/heads/a", False),
    ("refs/heads/[ab]x", "refs/heads/bx", True),
    ("refs/heads/[!a]x", "refs/heads/ax", False),
    ("refs/heads/[a-c]", "refs/heads/b", True),
    ("refs/heads/[!a]", "refs/heads/x/y", False),          # a class never matches /
    ("refs/heads/[]a]", "refs/heads/a", False),            # [] is an empty class: matches nothing
    ("refs/heads/[!]]", "refs/heads/x]", True),            # [!] is any one character
    ("refs/heads/[b-a]", "refs/heads/a", True),            # a reversed range matches its endpoints
    ("refs/heads/[b-a]", "refs/heads/b", True),
    ("refs/heads/[z-a]", "refs/heads/m", False),
    ("refs/heads/[a-]", "refs/heads/-", True),
    ("refs/heads/[\\]]", "refs/heads/]", True),
    ("refs/heads/a[", "refs/heads/a[", False),             # an unclosed [ matches nothing
    ("refs/heads/{a,b}", "refs/heads/a", False),           # braces are literal without FNM_EXTGLOB
])
def test_glob_agrees_with_ruby_fnmatch(pattern, ref, expected):
    assert gc.ref_matches(pattern, ref, "main") is expected


# Backslash escapes, answered by Ruby 4.0 (File.fnmatch, FNM_PATHNAME). Git refs cannot contain a backslash, so only
# the pattern side matters; a lone trailing backslash is dropped (the fuzz missed it until its tokens included one).
@pytest.mark.parametrize("pattern,text,expected", [
    ('a\\*b', 'a*b', True),
    ('a\\*b', 'axb', False),
    ('a\\', 'a\\', False),
    ('a\\', 'a', True),
    ('\\?', '?', True),
    ('\\?', 'x', False),
    ('x\\[y', 'x[y', True),
    ('[\\]]', ']', True),
    ('[\\]]', '\\', False),
    ('[a\\-z]', '-', True),
    ('[a\\-z]', 'm', False),
    ('[a\\-z]', 'z', True),
    ('[\\a-c]', 'b', True),
    ('[\\a-c]', '\\', False),
    ('[a-\\c]', 'b', True),
    ('[a-\\c]', '\\', False),
    ('[\\a-\\c]', 'b', True),
    ('[\\a-\\c]', 'd', False),
    ('[!\\]]', ']', False),
    ('[!\\]]', 'x', True),
    ('[a\\]', 'a', False),
    ('[a\\]', '\\', False),
    ('[a\\]', ']', False),
    ('[\\-a]', '-', True),
    ('[\\-a]', 'b', False),
    ('[x-\\]', 'x', False),
    ('[x-\\]', '-', False),
    ('[x-\\]', '\\', False),
    ('[a-\\]', 'a', False),
    ('[a-\\]', 'b', False),
    ('refs/heads/re\\lease', 'refs/heads/release', True),
    ('refs/heads/[\\/]', 'refs/heads//', False),
    ('\\', '', True),
    ('\\', '\\', False),
    ('a\\b\\', 'ab', True),
    ('a\\/b', 'a/b', True),
    ('*\\', 'abc', True),
    ('*\\', 'abc\\', True),
    ('a\\\\', 'a\\', True),
    ('a\\\\', 'a', False),
    ('**/\\', 'x/', True),
    ('**/\\', 'x', False),
    ('[a-cx]', 'x', True),
    ('[a-cx]', 'b', True),
    ('[a-\\cx]', 'x', True),
    ('[a-\\cx]', 'b', True),
    ('[\\a-cx]', 'x', True),
    ('[a-c\\x]', 'x', True),
    ('[a-\\c\\x]', 'x', True),
    ('[a-\\c-]', '-', True),
    ('[a-\\]x]', 'x', True),
    ('a/***/b', 'a/x/y/b', False),
    ('a/***/b', 'a/x/b', True),
    ('a/**/b', 'a/x/y/b', True),
    ('***/b', 'x/y/b', False),
])
def test_glob_escapes_agree_with_ruby_fnmatch(pattern, text, expected):
    assert bool(gc.glob_regex(pattern).match(text)) is expected


# --- repository_inventory ----------------------------------------------------------

from framework import inventory as framework_inventory  # noqa: E402


def inv_routes(repos=None, schema=None, values=None):
    repos = repos if repos is not None else [repo("app", id=1, html_url="https://github.test/acme/app",
                                                  full_name="acme/app", topics=["web", "pci"],
                                                  security_and_analysis={"secret_scanning": {"status": "enabled"},
                                                                         "dependabot_security_updates":
                                                                             {"status": "disabled"}}),
                                             repo("site", id=2, visibility="private")]
    routes = org_routes(repos)
    routes[f"orgs/{ORG}/properties/schema"] = schema if schema is not None else [
        {"property_name": "environment"}, {"property_name": "owners"}]
    routes[f"orgs/{ORG}/properties/values"] = values if values is not None else [
        {"repository_id": 1, "repository_name": "app",
         "properties": [{"property_name": "environment", "value": "production"},
                        {"property_name": "owners", "value": ["web-team", "sec"]},
                        {"property_name": "deleted-since", "value": "x"}]}]
    return routes


def test_inventory_records_one_per_repository_with_flat_fields(fake, monkeypatch, tmp_path):
    fake(inv_routes())
    code, ev, _ = run_fetcher("repository_inventory", monkeypatch, tmp_path)
    assert code == 0 and framework_inventory.check(ev, code)["complete"] is True
    app, site = ev["data"]
    assert app["unique_asset_identifier"] == f"{API}/repositories/1" and app["public"] is True
    assert app["topics"] == "web, pci" and app["secret_scanning"] is True and app["dependabot_security_updates"] is False
    assert app["advanced_security"] is None  # absent from the response: unknown, not off
    assert app["property_environment"] == "production" and app["property_owners"] == "web-team, sec"
    assert "property_deleted-since" not in app  # a value for a property the schema no longer defines
    assert site["property_environment"] is None and site["public"] is False
    assert site["security_settings_readable"] is False and site["secret_scanning"] is None
    assert set(app) == set(site)  # one pipeline mapping holds for every record
    assert ev["record_count"] == 2 and ev["summary"]["by_visibility"] == {"private": 1, "public": 1}


def test_inventory_ignores_the_repository_filters_and_names_them(fake, monkeypatch, tmp_path):
    repos = [repo("app", id=1), repo("old", id=2, archived=True), repo("site", id=3)]
    fake(inv_routes(repos=repos, values=[]))
    code, ev, _ = run_fetcher("repository_inventory", monkeypatch, tmp_path,
                              GITHUB_REPOSITORIES="app", GITHUB_INCLUDE_ARCHIVED="false")
    assert code == 0 and ev["records_included"] is True
    assert sorted(r["name"] for r in ev["data"]) == ["app", "old", "site"]
    assert ev["metadata"]["filters_ignored"] == ["repositories", "include_archived"]
    assert ev["metadata"]["repositories_filter"] is None and ev["metadata"]["include_archived"] is True


@pytest.mark.parametrize("env", [{}, {"GITHUB_INCLUDE_ARCHIVED": "true"}])
def test_inventory_names_no_ignored_filter_when_none_was_set(fake, monkeypatch, tmp_path, env):
    monkeypatch.delenv("GITHUB_INCLUDE_ARCHIVED", raising=False)
    fake(inv_routes())
    _, ev, _ = run_fetcher("repository_inventory", monkeypatch, tmp_path, **env)
    assert ev["metadata"]["filters_ignored"] == []


def test_an_unknown_visibility_is_counted_as_unknown(fake, monkeypatch, tmp_path):
    fake(inv_routes(repos=[repo("app", id=1, visibility=None)]))
    _, ev, _ = run_fetcher("repository_inventory", monkeypatch, tmp_path)
    assert ev["summary"]["by_visibility"] == {"unknown": 1} and ev["data"][0]["public"] is None


def test_custom_properties_on_a_plan_without_them_are_absent_not_a_failure(fake, monkeypatch, tmp_path):
    routes = inv_routes()
    routes[f"orgs/{ORG}/properties/schema"] = (404, {"message": "Upgrade to GitHub Team to use this feature"})
    fake(routes)
    code, ev, _ = run_fetcher("repository_inventory", monkeypatch, tmp_path)
    assert code == 0 and ev["metadata"]["custom_properties_available"] is False
    assert not any(k.startswith("property_") for k in ev["data"][0])


# --- actions_security ------------------------------------------------------------

SHA = "a" * 40
SAFE_WORKFLOW = f"""name: ci
on: [push, pull_request]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA}
      - run: make test
"""
RISKY_WORKFLOW = """name: triage
on:
  pull_request_target:
    types: [opened]
permissions: write-all
jobs:
  label:
    runs-on: [self-hosted, linux]
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: docker://alpine:3.20
      - run: echo "${{ github.event.pull_request.title }}"
      - uses: actions/github-script@v7
        with:
          script: console.log("${{ github.event.issue.body }}")
  call:
    uses: other-org/shared/.github/workflows/deploy.yml@main
    secrets: inherit
"""
OIDC_WORKFLOW = f"""on:
  workflow_dispatch:
jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
      contents: read
    steps:
      - uses: ./.github/actions/local
      - uses: docker://alpine@sha256:{"b" * 64}
      - uses: aws-actions/configure-aws-credentials@{SHA}
"""


def actions_routes(files=None, repo_perms=None, org_perms=None, runners=None):
    routes = org_routes([repo("app"), repo("site", visibility="private")])
    o = f"orgs/{ORG}"
    routes.update({
        f"{o}/actions/permissions": org_perms or {"enabled_repositories": "all", "allowed_actions": "all",
                                                  "sha_pinning_required": False},
        f"{o}/actions/permissions/workflow": {"default_workflow_permissions": "write",
                                              "can_approve_pull_request_reviews": True},
        f"{o}/actions/permissions/fork-pr-contributor-approval": {"approval_policy": "first_time_contributors"},
        f"{o}/actions/permissions/fork-pr-workflows-private-repos": {"run_workflows_from_fork_pull_requests": False},
        f"{o}/actions/permissions/artifact-and-log-retention": {"days": 90, "maximum_allowed_days": 400},
        f"{o}/actions/permissions/self-hosted-runners": {"enabled_repositories": "all"},
        f"{o}/actions/runners": lambda q: (200, {"total_count": 0, "runners": []}),
        f"{o}/actions/runner-groups": lambda q: (200, {"total_count": 0, "runner_groups": []}),
    })
    for n in ("app", "site"):
        b = f"repos/{ORG}/{n}"
        routes.update({
            f"{b}/actions/oidc/customization/sub": {"use_default": True, "include_claim_keys": []},
            f"{b}/actions/permissions": (repo_perms or {}).get(n, {"enabled": True, "allowed_actions": "all",
                                                                   "sha_pinning_required": False}),
            f"{b}/actions/permissions/workflow": {"default_workflow_permissions": "read",
                                                  "can_approve_pull_request_reviews": False},
            f"{b}/actions/runners": (lambda rs: lambda q: (200, {"total_count": len(rs), "runners": rs}))(
                (runners or {}).get(n, [])),
            f"{b}/.workflows": (files or {}).get(n),
        })
    return routes


def test_workflow_files_are_read_and_judged(fake, monkeypatch, tmp_path):
    files = {"app": {"ci.yml": SAFE_WORKFLOW, "triage.yaml": RISKY_WORKFLOW, "notes.md": "x", "sub": None},
             "site": {"deploy.yml": OIDC_WORKFLOW}}
    fake(actions_routes(files))
    code, ev, _ = run_fetcher("actions_security", monkeypatch, tmp_path)
    assert code == 0
    s = ev["summary"]
    assert s["workflows_total"] == 3 and s["workflows_unparsed"] == []
    assert s["workflows_with_unpinned_actions"] == ["app:triage.yaml"]
    assert s["action_references_unpinned"] == 4
    assert s["workflows_without_permissions_block"] == []
    assert s["workflows_granting_write_all"] == ["app:triage.yaml"]
    assert s["workflows_on_privileged_triggers"] == ["app:triage.yaml"]
    assert s["workflows_checking_out_untrusted_pr_code"] == ["app:triage.yaml"]
    assert s["workflows_with_untrusted_input_in_scripts"] == ["app:triage.yaml"]
    assert s["workflows_using_oidc"] == ["app:triage.yaml", "site:deploy.yml"]  # write-all grants id-token
    assert s["workflows_on_self_hosted_runners"] == ["app:triage.yaml"]
    triage = next(w for w in ev["repositories"][0]["workflows"] if w["file"] == "triage.yaml")
    assert triage["unpinned"] == ["actions/checkout@v4", "actions/github-script@v7", "docker://alpine:3.20",
                                  "other-org/shared/.github/workflows/deploy.yml@main"]
    assert triage["unpinned_owners"] == ["actions", "other-org"]
    assert triage["untrusted_input_in_scripts"] == ["github.event.issue.body", "github.event.pull_request.title"]
    assert triage["passes_all_secrets"] is True and triage["triggers"] == ["pull_request_target"]


def test_actions_settings_reach_the_summary(fake, monkeypatch, tmp_path):
    perms = {"app": {"enabled": True, "allowed_actions": "selected", "sha_pinning_required": True},
             "site": {"enabled": False}}
    routes = actions_routes(repo_perms=perms)
    routes[f"repos/{ORG}/app/actions/permissions/selected-actions"] = {"github_owned_allowed": True,
                                                                     "patterns_allowed": ["acme/*"]}
    routes[f"repos/{ORG}/app/actions/permissions/workflow"] = {"default_workflow_permissions": "write",
                                                             "can_approve_pull_request_reviews": True}
    f = fake(routes)
    code, ev, _ = run_fetcher("actions_security", monkeypatch, tmp_path)
    assert code == 0
    s = ev["summary"]
    assert s["organization_allowed_actions"] == "all" and s["organization_default_workflow_permissions"] == "write"
    assert s["organization_workflow_token_can_approve_prs"] is True
    assert s["fork_pr_contributor_approval"] == "first_time_contributors"
    assert s["repositories_with_actions"] == 1 and s["repositories_allowing_all_actions"] == []
    assert s["repositories_without_sha_pinning_required"] == []
    assert s["repositories_with_write_token_default"] == ["app"] == s["repositories_token_can_approve_prs"]
    assert ev["repositories"][0]["selected_actions"]["patterns_allowed"] == ["acme/*"]
    # Actions off: no token or allow-list call for that repository.
    assert f"repos/{ORG}/site/actions/permissions/workflow" not in {p for p, _ in f.calls}


def test_a_workflow_without_a_permissions_block_everywhere_takes_the_default():
    m = MODS["actions_security"]
    half = "on: push\njobs:\n  a:\n    permissions: {}\n    runs-on: x\n  b:\n    runs-on: x\n"
    assert m.analyse("f.yml", half)["permissions_set"] is False
    assert m.analyse("f.yml", half.replace("  b:\n    runs-on: x\n", ""))["permissions_set"] is True
    assert m.analyse("f.yml", "on: push\njobs: {}\n")["permissions_set"] is False
    assert m.analyse("f.yml", "permissions: read-all\non: push\njobs: {}\n")["writes"] == []


@pytest.mark.parametrize("uses,expected", [
    ("actions/checkout@v4", ("action", "actions", False)),
    (f"actions/checkout@{SHA}", ("action", "actions", True)),
    (f"actions/checkout@{SHA.upper()}", ("action", "actions", False)),
    (f"actions/checkout@{SHA[:7]}", ("action", "actions", False)),
    ("actions/checkout", ("action", "actions", False)),
    (f"org/repo/path/to@{SHA}", ("action", "org", True)),
    ("./local", ("local", None, True)),
    ("docker://alpine:3", ("docker", None, False)),
    (f"docker://ghcr.io/x/y@sha256:{'c' * 64}", ("docker", None, True)),
])
def test_action_references(uses, expected):
    assert MODS["actions_security"].reference(uses) == expected


@pytest.mark.parametrize("text,triggers", [
    ("on: push\njobs: {}\n", ["push"]),
    ("on: [push, pull_request_target]\njobs: {}\n", ["push", "pull_request_target"]),
    ("'on':\n  workflow_run:\n    workflows: [x]\njobs: {}\n", ["workflow_run"]),
    ("jobs: {}\n", []),
])
def test_triggers_in_every_yaml_form(text, triggers):
    assert MODS["actions_security"].analyse("f.yml", text)["triggers"] == triggers


@pytest.mark.parametrize("script,expected", [
    ("gh pr checkout ${{ github.event.pull_request.number }}", True),
    ("git fetch origin pull/${{ github.event.number }}/head:pr && git checkout pr", True),
    ("git checkout ${{ github.head_ref }}", True),
    ("git fetch origin main", False),
    ("echo ${{ github.event.pull_request.head.sha }}", False),
])
def test_a_script_that_fetches_pull_request_code_is_a_head_checkout(script, expected):
    text = f"on: pull_request_target\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: {json.dumps(script)}\n"
    assert MODS["actions_security"].analyse("f.yml", text)["checks_out_pull_request_head"] is expected


def test_unparseable_and_unreadable_workflows_are_reported_not_guessed(fake, monkeypatch, tmp_path):
    routes = actions_routes({"app": {"bad.yml": "on: [push\n", "list.yml": "- a\n"}})
    fake(routes)
    code, ev, _ = run_fetcher("actions_security", monkeypatch, tmp_path)
    assert code == 0 and ev["summary"]["workflows_unparsed"] == ["app:bad.yml", "app:list.yml"]
    assert MODS["actions_security"].workflow_files.__doc__  # files GitHub ignores are skipped above


def test_runners_and_public_repositories_running_them(fake, monkeypatch, tmp_path):
    runner = {"name": "r1", "os": "Linux", "status": "online", "busy": False, "labels": [{"name": "self-hosted"}]}
    routes = actions_routes(runners={"app": [runner], "site": [runner]})
    routes[f"orgs/{ORG}/actions/runners"] = lambda q: (200, {"total_count": 1, "runners": [runner]})
    fake(routes)
    code, ev, _ = run_fetcher("actions_security", monkeypatch, tmp_path)
    assert code == 0
    s = ev["summary"]
    assert s["self_hosted_runners_organization"] == 1 and s["self_hosted_runners_repository"] == 2
    assert s["public_repositories_with_self_hosted_runners"] == ["app"]
    assert ev["repositories"][0]["self_hosted_runners"][0]["labels"] == ["self-hosted"]


def test_workflow_files_are_batched_and_a_timeout_halves_the_batch(fake, monkeypatch, tmp_path):
    names = [f"r{i:02}" for i in range(23)]
    routes = actions_routes()
    routes.update(org_routes([repo(n) for n in names]))
    for n in names:
        routes[f"repos/{ORG}/{n}/actions/permissions"] = {"enabled": False}
        routes[f"repos/{ORG}/{n}/actions/runners"] = lambda q: (200, {"runners": []})
        routes[f"repos/{ORG}/{n}/.workflows"] = {"ci.yml": SAFE_WORKFLOW}
    sizes = []

    def gql(query, variables):
        batch = sum(1 for k in variables if k.startswith("n"))
        sizes.append(batch)
        return (502, {"message": "timeout"}) if batch > 5 and len(sizes) == 2 else gql_repos(routes, query, variables)
    routes["graphql"] = gql
    fake(routes)
    code, ev, _ = run_fetcher("actions_security", monkeypatch, tmp_path)
    assert code == 0 and sizes == [10, 10, 5, 5, 3]
    assert len(ev["repositories"]) == 23


def test_a_graphql_error_on_workflow_files_fails_the_run(fake, monkeypatch, tmp_path):
    routes = actions_routes()
    routes["graphql"] = lambda q, v: (200, {"data": None, "errors": [{"type": "FORBIDDEN", "message": "no"}]})
    fake(routes)
    code, ev, status = run_fetcher("actions_security", monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized" and "repositories" not in ev


# --- significant_change_notifications ----------------------------------------------

_gl_spec = importlib.util.spec_from_file_location(
    "gitlab_scn_fixtures", REPO_ROOT / "fetchers/gitlab/significant_change_notifications/tests/mock_gitlab.py")
GL = importlib.util.module_from_spec(_gl_spec)
_gl_spec.loader.exec_module(GL)
SCN_ENV = {"PARAMIFY_CERT_PACKAGE_URI": GL.FALLBACK_URI}


def scn_pr(number, body, days_ago=2, labels=(), state="MERGED"):
    return {"number": number, "title": f"PR {number}", "body": body, "state": state,
            "url": f"https://github.test/{ORG}/app/pull/{number}", "createdAt": ago(days_ago + 1),
            "updatedAt": ago(days_ago), "mergedAt": ago(days_ago) if state == "MERGED" else None,
            "baseRefName": "main", "headRefName": f"b{number}", "author": {"login": "dev"},
            "mergedBy": {"login": "lead"}, "mergeCommit": {"oid": f"m{number}"},
            "labels": {"nodes": [{"name": x} for x in labels]}}


def scn_routes(prs, reviews=None):
    routes = org_routes([repo("app")])

    def gql(query, variables):
        assert "states: [MERGED]" in query or "states: [OPEN" in query
        return 200, {"data": {"repository": {"pullRequests": gql_page(prs, variables)}}}
    routes["graphql"] = gql
    for p in prs:
        routes[f"repos/{ORG}/app/pulls/{p['number']}/reviews"] = (reviews or {}).get(p["number"], [
            review("alice", "APPROVED", 1), review("bob", "APPROVED", 1), review("bob", "DISMISSED", 0)])
    return routes


def test_flagged_pull_requests_become_fedramp_notifications(fake, monkeypatch, tmp_path):
    prs = [scn_pr(1, GL.CHANGE_MR_COMPLETE), scn_pr(2, GL.ROUTINE_MR), scn_pr(3, GL.PLAIN_MR),
           scn_pr(4, GL.CHANGE_MR, labels=["significant-change"]), scn_pr(5, GL.BROKEN_MR),
           scn_pr(6, GL.CHANGE_MR_COMPLETE, days_ago=40)]
    fake(scn_routes(prs))
    code, ev, status = run_fetcher("significant_change_notifications", monkeypatch, tmp_path, **SCN_ENV)
    s = ev["summary"]
    assert s["pull_requests_scanned"] == 5 and s["flagged_count"] == 3
    assert s["unticked_marker_count"] == 1 and s["routine_recurring_count"] == 1
    by = {n["pull_request"]["number"]: n for n in ev["notifications"]}
    complete = by[1]
    assert complete["validation"] == {"valid": True, "errors": []} and complete["completeness"]["complete"] is True
    assert complete["scn"]["certificationPackageOverviewUri"] == GL.CPO_URI  # the description wins over config
    assert complete["pull_request"]["approvers"] == ["alice"]  # bob's approval was dismissed
    assert complete["pull_request"]["notification_id"] == f"SCN-{ORG}_app-1"
    assert by[4]["completeness"]["complete"] is False and by[5]["validation"]["valid"] is False
    # Strict and complete are both on by default: the run fails and names each pull request.
    assert code == 1 and "app#5" in status["error"] and "app#4: missing" in status["error"]


def test_a_label_flags_a_pull_request_without_the_checkbox(fake, monkeypatch, tmp_path):
    body = GL.CHANGE_MR_COMPLETE.replace("- [x] Significant Change", "- [ ] Significant Change").replace(
        "- [X] Significant Change", "- [ ] Significant Change")
    fake(scn_routes([scn_pr(1, body, labels=["Significant-Change"])]))
    code, ev, _ = run_fetcher("significant_change_notifications", monkeypatch, tmp_path,
                              GITHUB_SCN_MARKER_LABEL="significant-change", **SCN_ENV)
    assert code == 0 and ev["notifications"][0]["pull_request"]["marked_via"] == "label"


def test_unreadable_reviews_are_a_failure_not_an_empty_approver_list(fake, monkeypatch, tmp_path):
    routes = scn_routes([scn_pr(1, GL.CHANGE_MR_COMPLETE)])
    routes[f"repos/{ORG}/app/pulls/1/reviews"] = (403, {"message": "Resource not accessible"})
    fake(routes)
    code, ev, _ = run_fetcher("significant_change_notifications", monkeypatch, tmp_path, **SCN_ENV)
    assert code == 1 and ev["summary"]["approvers_unreadable"] == ["app#1"]


# --- release_integrity ---------------------------------------------------------------

def bundle(digest_hex, predicate="https://slsa.dev/provenance/v1"):
    payload = json.dumps({"_type": "https://in-toto.io/Statement/v1", "predicateType": predicate,
                          "subject": [{"name": "artifact.txt", "digest": {"sha256": digest_hex}}]})
    import base64
    return {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "dsseEnvelope": {"payload": base64.b64encode(payload.encode()).decode(), "payloadType": "x"}}


def release(tag, assets, immutable=False, draft=False):
    return {"tag_name": tag, "name": tag, "draft": draft, "prerelease": False, "immutable": immutable,
            "published_at": ago(1), "author": {"login": "github-actions[bot]"}, "assets": assets}


def asset(name, hexd):
    return {"name": name, "size": 10, "digest": f"sha256:{hexd}" if hexd else None, "uploader": {"login": "x"}}


def release_routes(releases, rulesets=(), attestations=None, immutable=None):
    routes = org_routes([repo("app")])
    b = f"repos/{ORG}/app"
    routes.update({f"orgs/{ORG}/settings/immutable-releases": {"enforced_repositories": "none"},
                   f"{b}/releases": releases, f"{b}/immutable-releases": immutable or {"enabled": False,
                                                                                         "enforced_by_owner": False},
                   f"{b}/rulesets": [{k: v for k, v in r.items() if k != "rules"} for r in rulesets]})
    for r in rulesets:
        routes[f"{b}/rulesets/{r['id']}"] = r
    for hexd, found in (attestations or {}).items():
        routes[f"{b}/attestations/sha256:{hexd}"] = {"attestations": found}
    return routes


def tag_ruleset(id_, include, rules=("deletion", "update"), enforcement="active", **kw):
    return {"id": id_, "name": f"tags-{id_}", "target": "tag", "enforcement": enforcement, "source_type": "Repository",
            "conditions": {"ref_name": {"include": list(include), "exclude": []}},
            "rules": [{"type": t} for t in rules], "bypass_actors": kw.get("bypass_actors", [])}


def test_release_verdicts(fake, monkeypatch, tmp_path):
    a, b, c = "a" * 64, "b" * 64, "c" * 64
    rels = [release("v3", [asset("x", c)], immutable=True), release("v2", [asset("x", b)]),
            release("v1", [asset("x", a), asset("old", None)]), release("v0", [asset("x", a)], draft=True)]
    routes = release_routes(rels, [tag_ruleset(1, ["refs/tags/v1"]), tag_ruleset(2, ["refs/tags/v2"],
                                                                                rules=("deletion",))],
                            {b: [{"bundle": bundle(b)}], c: [{"bundle": bundle(c)}, {"bundle": bundle(c, "x/sbom")}]})
    fake(routes)
    code, ev, _ = run_fetcher("release_integrity", monkeypatch, tmp_path)
    assert code == 0
    s = ev["summary"]
    assert s["releases_checked"] == 3 and s["release_assets"] == 4
    assert s["release_assets_without_digest"] == ["app@v1:old"]
    assert s["release_assets_with_build_provenance"] == 2 and s["release_assets_without_build_provenance"] == ["app@v1:x"]
    assert s["releases_not_immutable"] == ["app@v1", "app@v2"]
    # v1: deletion and update refused; v2: only deletion, so the tag can still be moved; v3 is immutable.
    assert s["release_tags_not_locked"] == ["app@v2"] and s["release_tags_lock_unknown"] == []
    v3 = ev["repositories"][0]["releases"][0]["assets"][0]["provenance"]
    assert v3 == {"count": 2, "initiators": [], "predicate_types": ["https://slsa.dev/provenance/v1", "x/sbom"],
                  "subject_matches": True, "bundles_not_inline": 0}
    calls = [q for p, q in fake.holder["fake"].calls if "/attestations/" in p]
    assert calls and all(q.get("predicate_type") == "provenance" for q in calls)


def test_an_exempt_actor_on_a_tag_ruleset_is_reported_apart_from_always_bypass(fake, monkeypatch, tmp_path):
    exempt = [{"actor_id": 3, "actor_type": "Integration", "bypass_mode": "exempt"}]
    always = [{"actor_id": 1, "actor_type": "OrganizationAdmin", "bypass_mode": "always"}]
    rulesets = [tag_ruleset(1, ["refs/tags/v1"], bypass_actors=exempt),
                tag_ruleset(2, ["refs/tags/v2"], bypass_actors=always)]
    fake(release_routes([release("v2", [asset("x", None)]), release("v1", [asset("x", None)])], rulesets))
    _, ev, _ = run_fetcher("release_integrity", monkeypatch, tmp_path)
    by_tag = {r["tag"]: r["tag_protection"] for r in ev["repositories"][0]["releases"]}
    assert by_tag["v1"]["exempt_actors"] == ["tags-1"] and by_tag["v1"]["always_bypass"] == []
    assert by_tag["v2"]["exempt_actors"] == [] and by_tag["v2"]["always_bypass"] == ["tags-2"]
    assert ev["summary"]["release_tags_with_exempt_actors"] == ["app@v1"]


def test_a_tag_ruleset_without_a_readable_bypass_list_is_unknown_not_bypass_free(fake, monkeypatch, tmp_path):
    hidden = {k: v for k, v in tag_ruleset(1, ["refs/tags/v1"]).items() if k != "bypass_actors"}
    other = tag_ruleset(2, ["refs/tags/v2"])
    fake(release_routes([release("v2", [asset("x", None)]), release("v1", [asset("x", None)])], [hidden, other]))
    _, ev, _ = run_fetcher("release_integrity", monkeypatch, tmp_path)
    by_tag = {r["tag"]: r["tag_protection"] for r in ev["repositories"][0]["releases"]}
    assert by_tag["v1"]["bypass_unknown"] is True and by_tag["v1"]["locked"] is True
    assert by_tag["v2"]["bypass_unknown"] is False
    assert ev["summary"]["release_tags_bypass_unreadable"] == ["app@v1"]


def test_an_attestation_whose_statement_names_another_digest_does_not_count():
    m = MODS["release_integrity"]
    s = m.attestation_summary([{"bundle": bundle("f" * 64)}], "sha256:" + "a" * 64)
    assert s["subject_matches"] is False
    s = m.attestation_summary([{"bundle": {"dsseEnvelope": {"payload": "!!"}}}], "sha256:" + "a" * 64)
    assert s["subject_matches"] is False
    assert m.attestation_summary([], "sha256:" + "a" * 64)["subject_matches"] is None


def test_a_bundle_served_from_storage_counts_without_a_subject_check(fake, monkeypatch, tmp_path):
    d = "d" * 64
    found = [{"bundle": None, "bundle_url": "https://blob.example/x.json.sn", "initiator": "user"}]
    fake(release_routes([release("v1", [asset("x", d)])], attestations={d: found}))
    _, ev, _ = run_fetcher("release_integrity", monkeypatch, tmp_path)
    a = ev["repositories"][0]["releases"][0]["assets"][0]
    assert a["build_provenance"] is True and a["provenance"]["subject_matches"] is None
    assert a["provenance"]["bundles_not_inline"] == 1 and a["provenance"]["initiators"] == ["user"]
    bad = [{"bundle": bundle("f" * 64), "initiator": "user"}]
    fake(release_routes([release("v1", [asset("x", d)])], attestations={d: bad}))
    _, ev, _ = run_fetcher("release_integrity", monkeypatch, tmp_path)
    assert ev["summary"]["release_assets_without_build_provenance"] == ["app@v1:x"]


def test_tag_ruleset_reach(fake, monkeypatch, tmp_path):
    m = MODS["release_integrity"]
    always = [{"actor_type": "OrganizationAdmin", "actor_id": 1, "bypass_mode": "always"}]
    assert m.tag_rules([tag_ruleset(1, ["refs/tags/v*"], bypass_actors=always)], "app", "v1.2", "main") == {
        "locked": True, "rules": ["deletion", "update"], "always_bypass": ["tags-1"], "exempt_actors": [],
        "bypass_unknown": False}
    assert m.tag_rules([tag_ruleset(1, ["refs/tags/v*"], enforcement="evaluate")], "app", "v1", "main")["locked"] is False
    assert m.tag_rules([tag_ruleset(1, ["~ALL"])], "app", "anything", "main")["locked"] is True
    branch_rs = {**tag_ruleset(1, ["~ALL"]), "target": "branch"}
    assert m.tag_rules([branch_rs], "app", "v1", "main")["locked"] is False
    by_property = {**tag_ruleset(1, []), "conditions": {"repository_property": {"include": []}}}
    assert m.tag_rules([by_property], "app", "v1", "main")["locked"] is None


def test_releases_per_repository_bounds_the_walk(fake, monkeypatch, tmp_path):
    rels = [release(f"v{i}", []) for i in range(30, 0, -1)]
    fake(release_routes(rels))
    code, ev, _ = run_fetcher("release_integrity", monkeypatch, tmp_path, GITHUB_RELEASES_PER_REPOSITORY="5")
    assert code == 0 and [r["tag"] for r in ev["repositories"][0]["releases"]] == ["v30", "v29", "v28", "v27", "v26"]


def test_an_attestation_lookup_that_fails_is_not_collected_rather_than_unattested(fake, monkeypatch, tmp_path):
    routes = release_routes([release("v1", [asset("x", "a" * 64)])])
    routes[f"repos/{ORG}/app/attestations/sha256:{'a' * 64}"] = (403, {"message": "Resource not accessible"},
                                                                   {"X-Accepted-GitHub-Permissions": "attestations=read"})
    fake(routes)
    code, ev, status = run_fetcher("release_integrity", monkeypatch, tmp_path)
    assert code == 1 and "attestations=read" in status["error"]
    assert ev["summary"]["not_collected"] == ["app"] and ev["summary"]["release_assets_without_build_provenance"] == []


# --- deployment_controls -------------------------------------------------------------

def environment(name, reviewers=None, self_review=False, wait=None, policy=None, bypass=True):
    rules = []
    if reviewers is not None:
        rules.append({"type": "required_reviewers", "prevent_self_review": not self_review,
                      "reviewers": [{"type": "Team", "reviewer": {"slug": r}} for r in reviewers]})
    if wait is not None:
        rules.append({"type": "wait_timer", "wait_timer": wait})
    return {"name": name, "protection_rules": rules, "deployment_branch_policy": policy, "can_admins_bypass": bypass}


def deployment(id_, ref, days_ago, app="github-actions", creator="dev"):
    return {"id": id_, "ref": ref, "sha": f"s{id_}", "task": "deploy", "created_at": ago(days_ago),
            "creator": {"login": creator}, "performed_via_github_app": {"slug": app} if app else None,
            "production_environment": True}


def deploy_routes(envs, deploys=None, statuses=None, ahead=None):
    """ahead: {sha: commits ahead of the default branch}, None for a commit that does not exist; default 0."""
    routes = org_routes([repo("app")])
    b = f"repos/{ORG}/app"

    def compare(query, variables):
        assert variables["ref"] == "refs/heads/main"
        out = {}
        for key, sha in variables.items():
            if key.startswith("s"):
                n = (ahead or {}).get(sha, 0)
                out[f"o{key[1:]}"] = None if n is None else {"oid": sha}
                out[f"c{key[1:]}"] = {"compare": {"aheadBy": 0 if n is None else n}}  # IDENTICAL for a bad oid
        return 200, {"data": {"repository": out}}
    routes["graphql"] = compare
    routes[f"{b}/environments"] = lambda q: (200, {"total_count": len(envs), "environments": envs})
    for e in envs:
        p = f"{b}/environments/{e['name']}"
        routes[f"{p}/deployment-branch-policies"] = lambda q: (200, {"branch_policies": [{"name": "main"}]})
        routes[f"{p}/deployment_protection_rules"] = lambda q: (200, {"custom_deployment_protection_rules": []})
    by_env = deploys or {}
    routes[f"{b}/deployments"] = lambda q: (200, by_env.get(q.get("environment"), []))
    for env_deploys in by_env.values():
        for d in env_deploys:
            routes[f"{b}/deployments/{d['id']}/statuses"] = [{"state": (statuses or {}).get(d["id"], "success"),
                                                              "created_at": d["created_at"]}]
    return routes


def test_a_compare_that_times_out_halves_then_fails_loudly(fake, monkeypatch, tmp_path):
    envs = [environment("production", ["ops"])]
    deploys = {"production": [deployment(2, "main", 1), deployment(1, "main", 2)]}
    routes = deploy_routes(envs, deploys)
    answer = routes["graphql"]
    routes["graphql"] = lambda q, v: answer(q, v) if len([k for k in v if k.startswith("s")]) == 1 else (502, {})
    fake(routes)
    code, ev, _ = run_fetcher("deployment_controls", monkeypatch, tmp_path)
    assert code == 0 and ev["summary"]["not_collected"] == []

    routes["graphql"] = lambda q, v: (502, {})
    fake(routes)
    code, ev, _ = run_fetcher("deployment_controls", monkeypatch, tmp_path)
    assert code != 0 and ev["summary"]["not_collected"] == ["app"]
    assert any(f["type"] == "GraphQLTimeout" for f in ev["metadata"]["api_failures"])


def test_deployment_verdicts(fake, monkeypatch, tmp_path):
    envs = [environment("production", ["ops"], wait=5, policy={"protected_branches": False,
                                                                "custom_branch_policies": True}, bypass=False),
            environment("Prod-EU", ["ops"], self_review=True), environment("staging"), environment("live")]
    deploys = {"production": [deployment(3, "main", 1), deployment(2, "hotfix", 2, app=None, creator="admin"),
                              deployment(1, "main", 40)],
               "live": [deployment(4, "main", 3)]}
    fake(deploy_routes(envs, deploys, statuses={2: "failure"}, ahead={"s2": 3, "s4": None}))
    code, ev, _ = run_fetcher("deployment_controls", monkeypatch, tmp_path)
    assert code == 0
    s = ev["summary"]
    assert s["environments_total"] == 4
    assert s["production_environments"] == ["app:Prod-EU", "app:live", "app:production"]
    assert s["production_without_required_reviewers"] == ["app:live"]
    assert s["production_allowing_self_review"] == ["app:Prod-EU"]
    assert s["production_deployable_from_any_branch"] == ["app:Prod-EU", "app:live"]
    assert s["production_admins_can_bypass"] == ["app:Prod-EU", "app:live"]
    assert s["production_deployments"] == 3  # the 40-day-old one is outside the window
    assert s["production_deployments_not_on_default_branch"] == ["app:production#2"]
    assert s["production_deployments_commit_unknown"] == ["app:live#4"]
    assert s["production_deployments_not_by_actions"] == ["app:production#2"]
    assert s["production_deployments_by_state"] == {"failure": 1, "success": 2}
    prod = next(e for e in ev["repositories"][0]["environments"] if e["name"] == "production")
    assert prod["allowed_refs"] == [{"name": "main", "type": "branch"}] and prod["wait_timer_minutes"] == 5
    assert prod["required_reviewers"] == [{"type": "Team", "reviewer": "ops"}]
    staging = next(e for e in ev["repositories"][0]["environments"] if e["name"] == "staging")
    assert "deployments" not in staging


def test_more_deployments_than_the_cap_fail_rather_than_cut_history(fake, monkeypatch, tmp_path):
    envs = [environment("production", ["ops"])]
    fake(deploy_routes(envs, {"production": [deployment(i, "main", 1) for i in range(10, 0, -1)]}))
    code, ev, status = run_fetcher("deployment_controls", monkeypatch, tmp_path, GITHUB_MAX_DEPLOYMENTS="5")
    assert code == 1 and "GITHUB_MAX_DEPLOYMENTS" in status["error"] and ev["summary"]["not_collected"] == ["app"]
    # Exactly at the cap, with the next one outside the window, is complete.
    fake(deploy_routes(envs, {"production": [deployment(i, "main", 1) for i in range(5, 0, -1)]
                              + [deployment(0, "main", 90)]}))
    code, ev, _ = run_fetcher("deployment_controls", monkeypatch, tmp_path, GITHUB_MAX_DEPLOYMENTS="5")
    assert code == 0 and ev["summary"]["production_deployments"] == 5


def test_deployed_commits_are_compared_in_batches(fake, monkeypatch, tmp_path):
    deploys = {"production": [deployment(i, "main", 1) for i in range(45, 0, -1)]}
    f = fake(deploy_routes([environment("production", ["ops"])], deploys))
    code, ev, _ = run_fetcher("deployment_controls", monkeypatch, tmp_path)
    batches = [sum(1 for k in q if k.startswith("s")) for p, q in f.calls if p == "graphql"]
    assert code == 0 and batches == [20, 20, 5] and ev["summary"]["production_deployments_not_on_default_branch"] == []


@pytest.mark.parametrize("env", [{"GITHUB_DEPLOYMENT_DAYS_BACK": "0"}, {"GITHUB_PRODUCTION_ENVIRONMENTS": ","},
                                 {"GITHUB_MAX_DEPLOYMENTS": "0"}])
def test_deployment_configuration_errors(fake, monkeypatch, tmp_path, env):
    fake(deploy_routes([]))
    code, _, status = run_fetcher("deployment_controls", monkeypatch, tmp_path, **env)
    assert code == 1 and status["code"] == "bad_config"


# --- vulnerability_disclosure -----------------------------------------------------

def advisory(ghsa, state, created_days_ago, resolved_days_ago=None, submitted=False):
    end = ago(resolved_days_ago) if resolved_days_ago is not None else None
    return {"ghsa_id": ghsa, "cve_id": None, "summary": "s", "severity": "high", "state": state,
            "created_at": ago(created_days_ago), "published_at": end if state == "published" else None,
            "closed_at": end if state == "closed" else None, "withdrawn_at": None,
            "submission": {"accepted": state != "triage"} if submitted else None}


def vd_routes(pvr, policy, advisories):
    routes = org_routes([repo("app"), repo("site", visibility="private")])
    for n in ("app", "site"):
        b = f"repos/{ORG}/{n}"
        routes[f"{b}/private-vulnerability-reporting"] = {"enabled": pvr.get(n, False)}
        routes[f"{b}/security-advisories"] = advisories.get(n, [])
        routes[f"{b}/.policy"] = {"isSecurityPolicyEnabled": policy.get(n, False),
                                   "securityPolicyUrl": f"https://github.test/{n}/security/policy"
                                   if policy.get(n) else None}
    return routes


def test_vulnerability_disclosure_verdicts(fake, monkeypatch, tmp_path):
    advisories = {"app": [advisory("GHSA-1", "triage", 20, submitted=True), advisory("GHSA-2", "draft", 5),
                          advisory("GHSA-3", "published", 40, 10, submitted=True), advisory("GHSA-4", "closed", 9, 8)]}
    fake(vd_routes({"site": True}, {"site": True}, advisories))
    code, ev, _ = run_fetcher("vulnerability_disclosure", monkeypatch, tmp_path)
    assert code == 0
    s = ev["summary"]
    assert s["public_repositories_without_private_reporting"] == ["app"]
    assert s["repositories_with_private_reporting"] == 1
    assert s["repositories_without_security_policy"] == ["app"]
    assert s["advisories_total"] == 4 and s["private_reports"] == 2
    assert s["advisories_by_state"] == {"closed": 1, "draft": 1, "published": 1, "triage": 1}
    assert s["advisories_awaiting_resolution"] == ["app:GHSA-1", "app:GHSA-2"]
    assert s["oldest_unresolved_days"] == 20.0
    rows = {a["ghsa_id"]: a for a in ev["repositories"][0]["advisories"]}
    assert rows["GHSA-3"]["days_to_resolution"] == 30.0 and rows["GHSA-3"]["days_open"] is None
    assert rows["GHSA-1"]["report_accepted"] is False and rows["GHSA-2"]["reported_privately"] is False


def test_unreadable_advisories_name_the_permission(fake, monkeypatch, tmp_path):
    routes = vd_routes({}, {}, {})
    routes[f"repos/{ORG}/app/security-advisories"] = (403, {"message": "Resource not accessible"},
                                                      {"X-Accepted-GitHub-Permissions": "repository_advisories=read"})
    fake(routes)
    code, ev, status = run_fetcher("vulnerability_disclosure", monkeypatch, tmp_path)
    assert code == 1 and "repository_advisories=read" in status["error"] and ev["summary"]["not_collected"] == ["app"]


# --- branch_protection: CODEOWNERS and ruleset bypasses -------------------------------

CODE_OWNER_RULE = {"type": "pull_request", "parameters": {**PR_RULE["parameters"], "require_code_owner_review": True}}


def owners_routes(errors):
    routes = sandbox_routes()
    rs = ruleset(1, "fetcher-test-main", "active", [CODE_OWNER_RULE, NFF_RULE])
    routes.update({f"repos/{ORG}/protected/rulesets": [rs], f"repos/{ORG}/protected/rulesets/1": rs,
                   f"repos/{ORG}/protected/rules/branches/main": enforced(rs["rules"], 1)})
    if errors is not None:
        routes[f"repos/{ORG}/protected/codeowners/errors"] = errors
    return routes


@pytest.mark.parametrize("errors,state", [
    (None, "missing"),
    ({"errors": []}, "valid"),
    ({"errors": [{"line": 3, "column": 1, "kind": "Unknown owner", "message": "x", "path": ".github/CODEOWNERS",
                  "source": "* @nobody", "suggestion": None}]}, "errors"),
])
def test_required_code_owner_review_needs_a_valid_codeowners_file(fake, monkeypatch, tmp_path, errors, state):
    f = fake(owners_routes(errors))
    code, ev, _ = run_fetcher("branch_protection", monkeypatch, tmp_path)
    by = {r["repository"]: r for r in ev["repositories"]}
    assert code == 0 and by["protected"]["codeowners"]["state"] == state
    assert ev["summary"]["code_owner_review_without_valid_codeowners"] == ([] if state == "valid" else ["protected"])
    # Only a repository that requires code-owner review is asked.
    asked = [p for p, _ in f.calls if p.endswith("/codeowners/errors")]
    assert asked == [f"repos/{ORG}/protected/codeowners/errors"]
    assert by["unprotected"]["codeowners"] is None


def test_an_unreadable_bypass_log_is_unknown_and_keeps_the_record(fake, monkeypatch, tmp_path):
    routes = sandbox_routes()
    routes[f"repos/{ORG}/protected/rulesets/rule-suites"] = (403, {"message": "Resource not accessible"},
                                                            {"X-Accepted-GitHub-Permissions": "administration=read"})
    fake(routes)
    code, ev, status = run_fetcher("branch_protection", monkeypatch, tmp_path)
    by = {r["repository"]: r for r in ev["repositories"]}
    assert code == 1 and "administration=read" in status["error"]
    assert by["protected"]["collected"] is True and by["protected"]["requires_approval"] is True
    assert ev["summary"]["ruleset_bypasses_unreadable"] == ["protected"]


def test_scn_details_from_mutation_testing(fake, monkeypatch, tmp_path):
    """Each assertion pins a behaviour a surviving mutant once changed unnoticed."""
    prs = [scn_pr(1, GL.CHANGE_MR_COMPLETE), scn_pr(2, GL.EMERGENCY_MR), scn_pr(5, GL.BROKEN_MR)]
    fake(scn_routes(prs, reviews={1: [review("alice", "APPROVED", 2), review("alice", "COMMENTED", 1)]}))
    code, ev, status = run_fetcher("significant_change_notifications", monkeypatch, tmp_path,
                                   GITHUB_SCN_REQUIRE_COMPLETE="false", **SCN_ENV)
    by = {n["pull_request"]["number"]: n for n in ev["notifications"]}
    assert by[1]["pull_request"]["approvers"] == ["alice"]  # a later comment does not withdraw an approval
    assert by[1]["pull_request"]["author"] == "dev" and by[1]["pull_request"]["marked_via"] == "checkbox"
    assert not any("Emergency" in n for n in by[1]["parse_notes"])
    assert any("Emergency" in n for n in by[2]["parse_notes"]) and ev["summary"]["emergency_change_count"] == 1
    assert ev["summary"]["by_change_type"]["Adaptive"] == 2
    # Strict is on by default: the invalid notification fails the run, and only it is named.
    assert code == 1 and "app#5" in status["error"] and "app#1" not in status["error"]


def test_a_marker_label_does_not_flag_unlabelled_unticked_pull_requests(fake, monkeypatch, tmp_path):
    fake(scn_routes([scn_pr(3, GL.PLAIN_MR), scn_pr(1, GL.CHANGE_MR_COMPLETE)]))
    code, ev, _ = run_fetcher("significant_change_notifications", monkeypatch, tmp_path,
                              GITHUB_SCN_MARKER_LABEL="significant-change", **SCN_ENV)
    assert code == 0 and [n["pull_request"]["number"] for n in ev["notifications"]] == [1]
    assert ev["notifications"][0]["pull_request"]["marked_via"] == "checkbox"


def test_a_flagged_pull_request_without_the_section_is_invalid_and_incomplete(fake, monkeypatch, tmp_path):
    fake(scn_routes([scn_pr(1, GL.CHANGE_MR_COMPLETE)]))
    code, ev, _ = run_fetcher("significant_change_notifications", monkeypatch, tmp_path,
                              GITHUB_SCN_SECTION_HEADING="No Such Heading", **SCN_ENV)
    n = ev["notifications"][0]
    assert code == 1 and n["scn"] is None
    assert n["validation"]["valid"] is False and n["completeness"]["complete"] is False


def test_scn_lowest_window_is_accepted(fake, monkeypatch, tmp_path):
    fake(scn_routes([scn_pr(1, GL.CHANGE_MR_COMPLETE, days_ago=0)]))
    code, ev, _ = run_fetcher("significant_change_notifications", monkeypatch, tmp_path,
                              GITHUB_SCN_DAYS_BACK="1", **SCN_ENV)
    assert code == 0 and ev["summary"]["flagged_count"] == 1


def test_the_same_package_uri_twice_is_no_warning(fake, monkeypatch, tmp_path):
    fake(scn_routes([scn_pr(5, GL.PLAIN_MR)]))
    _, ev, _ = run_fetcher("significant_change_notifications", monkeypatch, tmp_path,
                           FEDRAMP_CERT_PACKAGE_URI=GL.FALLBACK_URI, **SCN_ENV)
    assert not ev["metadata"].get("config_warnings")
    fake(scn_routes([scn_pr(5, GL.PLAIN_MR)]))
    _, ev, _ = run_fetcher("significant_change_notifications", monkeypatch, tmp_path,
                           FEDRAMP_CERT_PACKAGE_URI=GL.FALLBACK_URI, PARAMIFY_CERT_PACKAGE_URI="")
    assert not ev["metadata"].get("config_warnings")


# --- audit_log ---------------------------------------------------------------------

def audit_event(action, hours_ago, actor="boss", **kw):
    return {"@timestamp": int((time.time() - hours_ago * 3600) * 1000), "action": action, "actor": actor,
            "actor_location": {"country_name": "United States"}, "_document_id": f"d-{action}-{hours_ago}", **kw}


def audit_routes(events, plan="enterprise"):
    routes = org_routes([repo("app")])
    routes[f"orgs/{ORG}"]["plan"] = {"name": plan}
    routes[f"orgs/{ORG}/audit-log"] = events
    return routes


def test_audit_log_counts_everything_and_keeps_security_events(fake, monkeypatch, tmp_path):
    events = [audit_event("protected_branch.policy_override", 1, repo=f"{ORG}/app"),
              audit_event("repo.access", 2, repo=f"{ORG}/app", visibility="public", previous_visibility="private"),
              audit_event("org.add_member", 3, user="newbie"),
              audit_event("workflows.completed_workflow_run", 4), audit_event("workflows.completed_workflow_run", 5)]
    f = fake(audit_routes(events))
    code, ev, _ = run_fetcher("audit_log", monkeypatch, tmp_path)
    assert code == 0
    s = ev["summary"]
    assert s["events_total"] == 5 and s["security_events"] == 3 and s["actors"] == 1
    assert s["by_family"] == {"org": 1, "protected_branch": 1, "repo": 1, "workflows": 2}
    assert s["by_action"]["workflows.completed_workflow_run"] == 2
    vis = next(e for e in ev["security_events"] if e["action"] == "repo.access")
    assert vis["previous_visibility"] == "private" and vis["visibility"] == "public" and vis["country"] == "United States"
    assert vis["at"].endswith("Z") and s["newest_event"] >= s["oldest_event"]
    q = next(q for p, q in f.calls if p.endswith("/audit-log"))
    assert q["phrase"].startswith("created:>=") and q["include"] == "web" and q["order"] == "desc"


@pytest.mark.parametrize("value,expected", [(1606929874512, "2020-12-02T17:24:34Z"), (1606929874, "2020-12-02T17:24:34Z"),
                                            (None, None), ("x", None)])
def test_audit_timestamps_in_seconds_or_milliseconds(value, expected):
    assert MODS["audit_log"].when(value) == expected


def test_a_plan_without_the_audit_log_api_fails_with_the_reason(fake, monkeypatch, tmp_path):
    f = fake(audit_routes([], plan="free"))
    code, _, status = run_fetcher("audit_log", monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "bad_config" and "Enterprise Cloud" in status["error"]
    assert not any(p.endswith("/audit-log") for p, _ in f.calls)


@pytest.mark.parametrize("env", [{"GITHUB_AUDIT_DAYS_BACK": "0"}, {"GITHUB_AUDIT_DAYS_BACK": "181"},
                                 {"GITHUB_AUDIT_MAX_EVENTS": "0"}])
def test_audit_configuration_errors(fake, monkeypatch, tmp_path, env):
    fake(audit_routes([]))
    code, _, status = run_fetcher("audit_log", monkeypatch, tmp_path, **env)
    assert code == 1 and status["code"] == "bad_config"


@pytest.mark.parametrize("env", [{"GITHUB_AUDIT_DAYS_BACK": "1"}, {"GITHUB_AUDIT_DAYS_BACK": "180"},
                                 {"GITHUB_AUDIT_MAX_EVENTS": "1"}])
def test_audit_limits_at_their_edges_are_accepted(fake, monkeypatch, tmp_path, env):
    fake(audit_routes([audit_event("repo.create", 1, repository=f"{ORG}/app")]))
    code, ev, _ = run_fetcher("audit_log", monkeypatch, tmp_path, **env)
    assert code == 0 and ev["security_events"][0]["repo"] == f"{ORG}/app"  # the newer field name, when repo is absent


def test_a_window_over_the_event_cap_fails_but_keeps_the_newest_events(fake, monkeypatch, tmp_path):
    events = [audit_event("repo.create", h, repository=f"{ORG}/app") for h in (1, 2, 3)]
    fake(audit_routes(events))
    code, ev, status = run_fetcher("audit_log", monkeypatch, tmp_path, GITHUB_AUDIT_MAX_EVENTS="2")
    assert code == 1 and status["code"] == "partial_failure" and "Truncated" in json.dumps(ev["metadata"])
    assert ev["metadata"]["truncated"] is True and ev["summary"]["events_total"] == 2
    assert [e["document_id"] for e in ev["security_events"]] == ["d-repo.create-1", "d-repo.create-2"]


def test_access_review_sharper_verdicts(fake, monkeypatch, tmp_path):
    """Read-only outsiders, bots, writers and team admin rights, each told apart from its opposite."""
    routes = access_routes()
    b = f"repos/{ORG}"
    routes[f"{b}/app/collaborators"] = [{"login": "boss", "role_name": "admin"},
                                        {"login": "dev", "role_name": "write"},
                                        {"login": "ci-bot", "role_name": "triage", "type": "Bot"},
                                        {"login": "contractor", "role_name": "read"}]
    fake(routes)
    code, ev, _ = run_fetcher("access_review", monkeypatch, tmp_path)
    s = ev["summary"]
    assert code == 0 and s["outside_collaborators_with_write"] == []
    app = next(r for r in ev["repositories"] if r["repository"] == "app")
    assert app["writers"] == ["dev"]
    team = next(t for t in ev["teams"] if t["team"] == "platform")
    assert team["admin_on"] == ["app"]
    roles = {r["role"]: r for r in ev["organization_roles"]}
    assert roles["security_manager"]["permissions"] == ["x"]


def test_user_reviewers_and_protection_apps_are_named(fake, monkeypatch, tmp_path):
    env = environment("production", [])
    env["protection_rules"][0]["reviewers"] = [{"type": "User", "reviewer": {"login": "lead"}}]
    routes = deploy_routes([env])
    routes[f"repos/{ORG}/app/environments/production/deployment_protection_rules"] = lambda q: (200, {
        "custom_deployment_protection_rules": [{"app": {"slug": "datadog"}, "enabled": True}]})
    fake(routes)
    _, ev, _ = run_fetcher("deployment_controls", monkeypatch, tmp_path)
    prod = ev["repositories"][0]["environments"][0]
    assert prod["required_reviewers"] == [{"type": "User", "reviewer": "lead"}]
    assert prod["custom_protection_rules"] == [{"app": "datadog", "enabled": True}]


@pytest.mark.parametrize("unreadable", ["include", "exclude"])
def test_a_ref_pattern_the_matcher_cannot_read_leaves_the_reach_unknown(monkeypatch, unreadable):
    monkeypatch.setattr(gc, "ref_matches", lambda p, ref, default: None if p == "?" else p == ref)
    names = {"include": ["?"], "exclude": []} if unreadable == "include" else {"include": ["r"], "exclude": ["?"]}
    refs = {"include": ["?"], "exclude": []} if unreadable == "include" else {"include": ["refs/heads/main"],
                                                                               "exclude": ["?"]}
    for conditions in ({"repository_name": names, "ref_name": {"include": ["refs/heads/main"]}},
                       {"ref_name": refs}):
        assert gc.ruleset_targets_ref({"conditions": conditions}, "r", "refs/heads/main", "main") is None


@pytest.mark.parametrize("raw,expected", [("true", True), ("false", False), ("", True)])
def test_boolean_settings_read_from_the_environment(monkeypatch, raw, expected):
    monkeypatch.setenv("GITHUB_TEST_FLAG", raw)
    assert gc._env_value("GITHUB_TEST_FLAG", True) is expected


# --- actions_security: runner groups and OIDC subjects ------------------------------

def group(id_, name, visibility, public=False, restricted=False, **kw):
    return {"id": id_, "name": name, "default": id_ == 1, "visibility": visibility, "inherited": False,
            "allows_public_repositories": public, "restricted_to_workflows": restricted, **kw}


def groups_and_oidc_routes():
    routes = actions_routes({"app": {"deploy.yml": OIDC_WORKFLOW}, "site": {"deploy.yml": OIDC_WORKFLOW}})
    o = f"orgs/{ORG}"
    signing = group(2, "prod-signing", "selected", public=True, restricted=True,
                    selected_workflows=[f"{ORG}/app/.github/workflows/release.yml@refs/heads/main"])
    routes.update({
        f"{o}/actions/runner-groups": lambda q: (200, {"total_count": 2, "runner_groups": [
            group(1, "Default", "all"), signing]}),
        f"{o}/actions/runner-groups/1/runners": lambda q: (200, {"total_count": 1, "runners": [{"name": "r1"}]}),
        f"{o}/actions/runner-groups/2/runners": lambda q: (200, {"total_count": 1, "runners": [{"name": "signer"}]}),
        f"{o}/actions/runner-groups/2/repositories": lambda q: (200, {"total_count": 1,
                                                                      "repositories": [{"name": "app"}]}),
        f"{o}/actions/oidc/customization/sub": {"include_claim_keys": ["repository_owner", "context"]},
        # use_default false without keys opts in to the organization's template.
        f"repos/{ORG}/app/actions/oidc/customization/sub": {"use_default": False, "include_claim_keys": []},
        f"repos/{ORG}/site/actions/oidc/customization/sub": {"use_default": False, "use_immutable_subject": True,
                                                             "include_claim_keys": ["repository_id", "environment"]},
    })
    return routes


def test_runner_groups_and_oidc_subjects_reach_the_summary(fake, monkeypatch, tmp_path):
    fake(groups_and_oidc_routes())
    code, ev, _ = run_fetcher("actions_security", monkeypatch, tmp_path)
    assert code == 0
    s = ev["summary"]
    assert s["runner_groups"] == 2
    assert s["runner_groups_open_to_all_repositories"] == ["Default"]
    assert s["runner_groups_allowing_public_repositories"] == ["prod-signing"]
    assert s["runner_groups_not_restricted_to_workflows"] == ["Default"]
    groups = {g["name"]: g for g in ev["organization"]["runner_groups"]}
    assert groups["Default"]["repositories"] is None and groups["Default"]["runners"] == ["r1"]
    assert groups["prod-signing"]["repositories"] == ["app"] and groups["prod-signing"]["runners"] == ["signer"]
    # app opted in to the organization's template, which leaves the repository out; site names it by id.
    assert s["organization_oidc_subject_claims"] == ["repository_owner", "context"]
    assert s["repositories_with_custom_oidc_subject"] == ["site"]
    assert s["repositories_on_organization_oidc_template"] == ["app"]
    assert s["repositories_oidc_subject_without_repository"] == ["app"]
    by = {r["repository"]: r for r in ev["repositories"]}
    assert by["app"]["oidc_subject"]["effective_claim_keys"] == ["repository_owner", "context"]
    assert by["site"]["oidc_subject"] == {"use_default": False, "include_claim_keys": ["repository_id", "environment"],
                                          "use_immutable_subject": True,
                                          "effective_claim_keys": ["repository_id", "environment"]}


def test_an_organization_that_never_customized_oidc_gets_githubs_subject(fake, monkeypatch, tmp_path):
    routes = groups_and_oidc_routes()
    del routes[f"orgs/{ORG}/actions/oidc/customization/sub"]  # 404: never customized
    fake(routes)
    code, ev, _ = run_fetcher("actions_security", monkeypatch, tmp_path)
    assert code == 0 and ev["organization"]["oidc_subject_template"] == {}
    assert ev["summary"]["organization_oidc_subject_claims"] == ["repo", "context"]
    assert ev["summary"]["repositories_oidc_subject_without_repository"] == []


TEMPLATE = {"include_claim_keys": ["repository_owner", "context"]}


@pytest.mark.parametrize("setting,org_template,expected", [
    # GitHub's OIDC reference: true resets to GitHub's own subject and ignores the organization's template.
    ({"use_default": True, "include_claim_keys": []}, TEMPLATE, ["repo", "context"]),
    ({"use_default": False, "include_claim_keys": []}, TEMPLATE, ["repository_owner", "context"]),
    ({"use_default": False, "include_claim_keys": []}, {}, ["repo", "context"]),
    ({"use_default": False, "include_claim_keys": []}, None, None),
    ({"use_default": False, "include_claim_keys": ["repository_id"]}, None, ["repository_id"]),
    ({"include_claim_keys": ["repo"]}, TEMPLATE, None),
    (None, TEMPLATE, None),
])
def test_the_claim_keys_a_repository_subject_is_built_from(setting, org_template, expected):
    assert MODS["actions_security"].oidc_claims(setting, org_template) == expected


def test_a_repository_on_githubs_default_ignores_the_organization_template(fake, monkeypatch, tmp_path):
    routes = groups_and_oidc_routes()
    routes[f"repos/{ORG}/app/actions/oidc/customization/sub"] = {"use_default": True, "include_claim_keys": []}
    fake(routes)
    code, ev, _ = run_fetcher("actions_security", monkeypatch, tmp_path)
    assert code == 0
    assert ev["summary"]["repositories_oidc_subject_without_repository"] == []
    assert ev["summary"]["repositories_on_organization_oidc_template"] == []


@pytest.mark.parametrize("permissions,expected", [
    ("write-all", True),
    ("read-all", False),
    ("{id-token: write}", True),
    ("{id-token: read}", False),
    ("{contents: write}", False),
])
def test_a_workflow_that_can_write_an_id_token_uses_oidc(permissions, expected):
    text = f"on: push\npermissions: {permissions}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: true\n"
    assert MODS["actions_security"].analyse("f.yml", text)["oidc"] is expected


def test_a_write_all_workflow_has_its_oidc_subject_read(fake, monkeypatch, tmp_path):
    f = fake(actions_routes({"app": {"triage.yaml": RISKY_WORKFLOW}}))
    code, ev, _ = run_fetcher("actions_security", monkeypatch, tmp_path)
    assert code == 0 and f"repos/{ORG}/app/actions/oidc/customization/sub" in {p for p, _ in f.calls}
    assert ev["summary"]["workflows_using_oidc"] == ["app:triage.yaml"]


def test_oidc_subjects_are_read_only_where_a_workflow_uses_oidc(fake, monkeypatch, tmp_path):
    f = fake(actions_routes({"app": {"ci.yml": SAFE_WORKFLOW}, "site": {"deploy.yml": OIDC_WORKFLOW}}))
    code, ev, _ = run_fetcher("actions_security", monkeypatch, tmp_path)
    paths = {p for p, _ in f.calls}
    assert code == 0
    assert f"repos/{ORG}/site/actions/oidc/customization/sub" in paths
    assert f"repos/{ORG}/app/actions/oidc/customization/sub" not in paths
    assert ev["repositories"][0]["oidc_subject"] is None


def test_an_unreadable_oidc_subject_leaves_the_repository_not_collected(fake, monkeypatch, tmp_path):
    routes = groups_and_oidc_routes()
    routes[f"repos/{ORG}/site/actions/oidc/customization/sub"] = (
        403, {"message": "Resource not accessible by personal access token"},
        {"X-Accepted-GitHub-Permissions": "actions=read"})
    fake(routes)
    code, ev, status = run_fetcher("actions_security", monkeypatch, tmp_path)
    assert code == 1 and ev["summary"]["not_collected"] == ["site"]
    assert "actions=read" in status["error"]


def test_runner_groups_are_skipped_with_the_runners(fake, monkeypatch, tmp_path):
    f = fake(groups_and_oidc_routes())
    code, ev, _ = run_fetcher("actions_security", monkeypatch, tmp_path, GITHUB_INCLUDE_SELF_HOSTED_RUNNERS="false")
    assert code == 0 and ev["organization"]["runner_groups"] is None
    assert ev["summary"]["runner_groups"] is None and ev["summary"]["runner_groups_open_to_all_repositories"] is None
    assert not any("runner-groups" in p for p, _ in f.calls)


def test_an_unreadable_runner_group_fails_the_run(fake, monkeypatch, tmp_path):
    routes = groups_and_oidc_routes()
    del routes[f"orgs/{ORG}/actions/runner-groups/2/repositories"]
    fake(routes)
    code, ev, _ = run_fetcher("actions_security", monkeypatch, tmp_path)
    assert code == 1 and ev["organization"]["runner_groups"] is None and ev["summary"]["runner_groups"] is None


# --- deployment_controls: who approved ------------------------------------------------

def approval(user, env="production", state="approved", comment="", jobs=1, bot=False):
    # One review names its environment once per job it released (measured on cli/cli).
    return {"state": state, "comment": comment, "environments": [{"id": 7, "name": env}] * jobs,
            "user": {"login": user, "type": "Bot" if bot else "User"}}


SHIPPED = ("success", "in_progress", "queued", "waiting")  # newest first, as GitHub lists them (measured)


def approval_routes():
    envs = [environment("production", ["ops"])]
    deploys = {"production": [deployment(15, "main", 1), deployment(14, "main", 1), deployment(13, "main", 1), deployment(12, "main", 1),
                              deployment(11, "main", 1),
                              deployment(10, "main", 1), deployment(9, "main", 1), deployment(8, "main", 1),
                              deployment(7, "main", 1), deployment(6, "main", 1), deployment(5, "main", 1, creator="lead"),
                              deployment(4, "main", 1, creator="lead"), deployment(3, "main", 2),
                              deployment(2, "main", 3), deployment(1, "main", 4, app=None)]}
    routes = deploy_routes(envs, deploys)
    b = f"repos/{ORG}/app"

    def history(run, states=SHIPPED):
        url = f"https://github.com/{ORG}/app/actions/runs/{run}/job/9" if run else ""
        return [{"state": st, "created_at": ago(1), "log_url": url, "target_url": url} for st in states]
    for d, run, states in ((15, 25, ("waiting",)), (14, 25, SHIPPED), (13, 25, SHIPPED), (12, 20, SHIPPED), (11, 20, SHIPPED),
                           (10, 50, ("waiting",)), (9, 90, SHIPPED), (8, 80, SHIPPED), (7, 70, ("waiting",)),
                           (6, 60, ("failure", "waiting")), (5, 50, SHIPPED), (4, 40, SHIPPED), (3, 30, SHIPPED),
                           (2, None, SHIPPED), (1, 10, SHIPPED)):
        routes[f"{b}/deployments/{d}/statuses"] = history(run, states)
    # Anyone with deployments:write can add a status; the run is taken from the oldest, which Actions wrote.
    routes[f"{b}/deployments/4/statuses"][0]["log_url"] = f"https://github.com/{ORG}/app/actions/runs/999/job/1"
    # Run 25 has cli/cli's shape: a person and a bot each approved the two jobs that ran; a third still waits. In run
    # 20 two people approved one job each, which may have been the same job.
    routes[f"{b}/actions/runs/25/approvals"] = [approval("ops", jobs=2), approval("deploy-gate", bot=True, jobs=2)]
    routes[f"{b}/actions/runs/20/approvals"] = [approval("ops"), approval("ops2"), approval("deploy-gate", bot=True)]
    routes[f"{b}/actions/runs/90/approvals"] = [approval("deploy-gate", bot=True)]
    routes[f"{b}/actions/runs/80/approvals"] = []
    routes[f"{b}/actions/runs/70/approvals"] = []
    routes[f"{b}/actions/runs/60/approvals"] = [approval("lead", state="rejected")]
    # Run 50 made deployments 5 and 10: two reviews released two jobs, a third still waits. The staging review is
    # another environment's.
    routes[f"{b}/actions/runs/50/approvals"] = [approval("lead"), approval("gatewatcher[bot]", comment="Approved by @x"),
                                                approval("other", env="staging")]
    routes[f"{b}/actions/runs/40/approvals"] = [approval("lead", jobs=3)]
    # Run 30 is past its retention: no route, so 404.
    return routes


def test_who_approved_each_production_deployment(fake, monkeypatch, tmp_path):
    f = fake(approval_routes())
    code, ev, _ = run_fetcher("deployment_controls", monkeypatch, tmp_path)
    assert code == 0
    s = ev["summary"]
    assert s["production_deployments_by_gate"] == {"passed": 11, "stopped": 1, "waiting": 3}
    # Held at the gate is the control working, not a deployment without approval.
    assert s["production_deployments_held_at_gate"] == ["app:production#10", "app:production#15", "app:production#6",
                                                        "app:production#7"]
    assert s["production_deployments_approved"] == 7
    assert s["production_deployments_approved_independently"] == 2
    assert s["production_deployments_without_approval"] == ["app:production#8"]
    assert s["production_deployments_approval_unknown"] == ["app:production#1", "app:production#2", "app:production#3"]
    assert s["production_deployments_approved_by_bot"] == ["app:production#9"]
    # 5's creator and a bot approved its run: no one else did, but neither alone is the whole story.
    assert s["production_deployments_self_approved"] == ["app:production#4"]
    assert s["production_deployments_without_independent_approver"] == ["app:production#4", "app:production#5",
                                                                         "app:production#9"]
    assert s["production_deployments_approver_ambiguous"] == ["app:production#11", "app:production#12"]
    by = {d["id"]: d for d in ev["repositories"][0]["environments"][0]["deployments"]}
    assert by[5]["run_id"] == 50 and by[5]["gate"] == "passed" and by[5]["approvals"] == [
        {"user": "lead", "bot": False, "state": "approved", "comment": None, "jobs": 1},
        {"user": "gatewatcher[bot]", "bot": True, "state": "approved", "comment": "Approved by @x", "jobs": 1}]
    assert by[4]["run_id"] == 40 and by[4]["approvals"][0]["jobs"] == 3
    assert [by[i]["independent_approval"] for i in (14, 11, 9, 8, 10, 3)] == [True, None, False, False, None, None]
    assert (by[10]["gate"], by[7]["gate"], by[6]["gate"]) == ("waiting", "waiting", "stopped")
    assert (by[3]["approvals_unknown"], by[2]["approvals_unknown"], by[1]["approvals_unknown"]) == (
        "run_deleted", "run_not_linked", "not_made_by_actions")
    assert by[8]["approvals_unknown"] is None and by[8]["approvals"] == []
    assert by[1]["run_id"] is None  # another tool's deployment: a run link in its status is not GitHub's to vouch for
    # Reviews are read once per run, and only for deployments a workflow run made.
    assert sorted(p for p, _ in f.calls if p.endswith("/approvals")) == [
        f"repos/{ORG}/app/actions/runs/{r}/approvals" for r in (20, 25, 30, 40, 50, 60, 70, 80, 90)]


@pytest.mark.parametrize("states,expected", [
    (["success", "in_progress", "queued", "waiting"], "passed"),
    (["error", "in_progress", "queued", "waiting"], "passed"),
    (["success", "in_progress", "queued"], "passed"),
    (["waiting"], "waiting"),
    (["failure", "waiting"], "stopped"),
    (["error", "waiting"], "stopped"),
    (["failure"], None),
    ([], None),
])
def test_how_a_deployment_fared_at_the_gate(states, expected):
    assert MODS["deployment_controls"].gate(states) == expected


def test_unreadable_approvals_leave_the_repository_not_collected(fake, monkeypatch, tmp_path):
    routes = approval_routes()
    routes[f"repos/{ORG}/app/actions/runs/50/approvals"] = (
        403, {"message": "Resource not accessible by personal access token"},
        {"X-Accepted-GitHub-Permissions": "actions=read"})
    fake(routes)
    code, ev, status = run_fetcher("deployment_controls", monkeypatch, tmp_path)
    assert code == 1 and ev["summary"]["not_collected"] == ["app"] and "actions=read" in status["error"]


@pytest.mark.parametrize("status,expected", [
    ({"log_url": "https://github.com/a/b/actions/runs/123/job/9"}, 123),
    ({"log_url": "", "target_url": "https://github.com/a/b/actions/runs/77"}, 77),
    ({"log_url": "https://vercel.com/a/b/deployments/123"}, None),
    ({"log_url": "https://github.com/a/b/actions/runs/12x/job/9"}, None),
    ({}, None),
])
def test_the_run_is_read_from_the_status_link(status, expected):
    assert MODS["deployment_controls"].run_id(status) == expected


# --- workflow_runs -------------------------------------------------------------------

def wf_run(id_, days_ago, path="ci.yml", branch="main", conclusion="success", status="completed", attempt=1,
           fork=False):
    own = {"id": 1, "full_name": f"{ORG}/app"}
    return {"id": id_, "name": path.split(".")[0], "path": f".github/workflows/{path}", "run_number": id_,
            "run_attempt": attempt, "event": "pull_request" if fork else "push", "status": status,
            "conclusion": conclusion, "head_branch": branch, "head_sha": f"h{id_}", "actor": {"login": "dev"},
            "triggering_actor": {"login": "dev"}, "created_at": ago(days_ago), "updated_at": ago(days_ago),
            "repository": own, "head_repository": {"id": 99, "full_name": "outsider/app"} if fork else own,
            "display_title": "never collected"}


def artifact(id_, run_id, days_ago, size=100, expired=False):
    return {"id": id_, "name": f"a{id_}", "size_in_bytes": size, "digest": f"sha256:{id_}", "expired": expired,
            "created_at": ago(days_ago), "expires_at": ago(days_ago - 90), "workflow_run": {"id": run_id},
            "archive_download_url": "never collected"}


def paged(path, key, items):
    """A newest-first list under `key`, paged as GitHub does with a Link header."""
    def route(q):
        per_page, page = int(q.get("per_page", 30)), int(q.get("page", 1))
        headers = {}
        if page * per_page < len(items):
            headers["Link"] = f'<{API}/{path}?{urlencode({**q, "page": page + 1})}>; rel="next"'
        return 200, {"total_count": len(items), key: items[(page - 1) * per_page: page * per_page]}, headers
    return route


def runs_routes(runs=None, artifacts=None):
    routes = org_routes([repo("app"), repo("site")])
    for n in ("app", "site"):
        b = f"repos/{ORG}/{n}"
        routes[f"{b}/actions/runs"] = paged(f"{b}/actions/runs", "workflow_runs", (runs or {}).get(n, []))
        routes[f"{b}/actions/artifacts"] = paged(f"{b}/actions/artifacts", "artifacts", (artifacts or {}).get(n, []))
    return routes


def test_workflow_run_verdicts(fake, monkeypatch, tmp_path):
    runs = {"app": [wf_run(10, 0.5, "lint.yml", conclusion=None, status="queued"),
                    wf_run(9, 1, conclusion="failure"), wf_run(8, 1, "release.yml", conclusion=None, status="in_progress"),
                    wf_run(7, 2, "release.yml"), wf_run(6, 3, branch="feature", conclusion="failure"),
                    wf_run(5, 4, attempt=2), wf_run(4, 5, "lint.yml", conclusion="timed_out"),
                    wf_run(3, 40, conclusion="failure")]}
    artifacts = {"app": [artifact(13, 7, 2, size=300), artifact(12, 5, 4, size=200, expired=True),
                         artifact(11, 2, 6), artifact(10, 3, 40)]}
    fake(runs_routes(runs, artifacts))
    code, ev, _ = run_fetcher("workflow_runs", monkeypatch, tmp_path)
    assert code == 0
    s = ev["summary"]
    assert s["runs_total"] == 7  # run 3 is outside the window
    assert s["runs_by_outcome"] == {"failure": 2, "in_progress": 1, "queued": 1, "success": 2, "timed_out": 1}
    assert s["default_branch_runs"] == 6 and s["default_branch_runs_failed"] == 2
    # A workflow's newest finished run decides: lint.yml's queued run does not clear its timeout, nor does
    # release.yml's in-progress run hide its last success.
    assert s["workflows_failing_on_default_branch"] == ["app:.github/workflows/ci.yml",
                                                        "app:.github/workflows/lint.yml"]
    assert s["runs_rerun"] == 1 and s["workflows_run"] == 3
    assert s["repositories_with_runs"] == ["app"] and s["repositories_without_runs"] == ["site"]
    # Artifacts of runs outside the window (run 2, run 3) are not attached to anything.
    assert s["artifacts_total"] == 2 and s["artifacts_expired"] == 1 and s["artifacts_size_bytes"] == 500
    by = {r["id"]: r for r in ev["repositories"][0]["runs"]}
    assert by[7]["artifacts"] == [{"name": "a13", "size_in_bytes": 300, "digest": "sha256:13",
                                   "created_at": ago(2), "expires_at": ago(-88), "expired": False}]
    assert by[6]["on_default_branch"] is False and by[9]["actor"] == "dev"
    assert "display_title" not in by[9] and "never collected" not in json.dumps(ev)


def test_a_fork_branch_named_like_the_default_branch_is_not_the_default_branch(fake, monkeypatch, tmp_path):
    # Measured on cli/cli: pull requests from a fork's `trunk` run with head_branch "trunk".
    runs = {"app": [wf_run(3, 0.5, conclusion="failure", fork=True), wf_run(2, 1),
                    {**wf_run(1, 2, conclusion="failure"), "head_repository": None},
                    {**wf_run(0, 2, conclusion="failure"), "head_repository": None, "repository": None}]}
    fake(runs_routes(runs))
    code, ev, _ = run_fetcher("workflow_runs", monkeypatch, tmp_path)
    assert code == 0
    s = ev["summary"]
    assert s["default_branch_runs"] == 1 and s["default_branch_runs_failed"] == 0
    assert s["workflows_failing_on_default_branch"] == []
    by = {r["id"]: r for r in ev["repositories"][0]["runs"]}
    assert by[3]["head_repository"] == "outsider/app" and by[3]["on_default_branch"] is False
    assert by[2]["head_repository"] == f"{ORG}/app" and by[2]["on_default_branch"] is True
    assert by[1]["on_default_branch"] is False  # a deleted fork leaves no head repository
    assert by[0]["on_default_branch"] is False  # nor is a run that names no repository at all


def test_runs_are_walked_newest_first_never_filtered_by_date(fake, monkeypatch, tmp_path):
    # A created= filter stops at 1,000 results and then answers empty with total_count 0 (measured on cli/cli).
    runs = {"app": [wf_run(i, 1) for i in range(250, 0, -1)] + [wf_run(0, 60)]}
    f = fake(runs_routes(runs))
    code, ev, _ = run_fetcher("workflow_runs", monkeypatch, tmp_path)
    app_pages = [q for p, q in f.calls if p == f"repos/{ORG}/app/actions/runs"]
    assert code == 0 and ev["summary"]["runs_total"] == 250
    assert len(app_pages) == 3 and all("created" not in q for q in app_pages)


def test_more_runs_than_the_cap_fail_rather_than_cut_history(fake, monkeypatch, tmp_path):
    f = fake(runs_routes({"app": [wf_run(i, 1) for i in range(250, 0, -1)]}))
    code, ev, status = run_fetcher("workflow_runs", monkeypatch, tmp_path, GITHUB_MAX_WORKFLOW_RUNS="5")
    assert code == 1 and "GITHUB_MAX_WORKFLOW_RUNS" in status["error"] and ev["summary"]["not_collected"] == ["app"]
    assert len([p for p, _ in f.calls if p == f"repos/{ORG}/app/actions/runs"]) == 1  # stops at the cap
    # Exactly at the cap, with the next one outside the window, is complete.
    fake(runs_routes({"app": [wf_run(i, 1) for i in range(5, 0, -1)] + [wf_run(0, 90)]}))
    code, ev, _ = run_fetcher("workflow_runs", monkeypatch, tmp_path, GITHUB_MAX_WORKFLOW_RUNS="5")
    assert code == 0 and ev["summary"]["runs_total"] == 5


def test_more_artifacts_than_the_cap_fail(fake, monkeypatch, tmp_path):
    fake(runs_routes({"app": [wf_run(1, 1)]}, {"app": [artifact(i, 1, 1) for i in range(5)]}))
    code, ev, status = run_fetcher("workflow_runs", monkeypatch, tmp_path, GITHUB_MAX_ARTIFACTS="3")
    assert code == 1 and "GITHUB_MAX_ARTIFACTS" in status["error"] and ev["summary"]["not_collected"] == ["app"]


def test_a_repository_without_runs_reads_no_artifacts(fake, monkeypatch, tmp_path):
    f = fake(runs_routes())
    code, ev, _ = run_fetcher("workflow_runs", monkeypatch, tmp_path)
    assert code == 0 and ev["summary"]["runs_total"] == 0
    assert not any(p.endswith("/actions/artifacts") for p, _ in f.calls)


def test_unreadable_runs_name_the_permission(fake, monkeypatch, tmp_path):
    routes = runs_routes({"site": [wf_run(1, 1)]})
    routes[f"repos/{ORG}/app/actions/runs"] = (403, {"message": "Resource not accessible by personal access token"},
                                               {"X-Accepted-GitHub-Permissions": "actions=read"})
    fake(routes)
    code, ev, status = run_fetcher("workflow_runs", monkeypatch, tmp_path)
    assert code == 1 and ev["summary"]["not_collected"] == ["app"] and ev["summary"]["runs_total"] == 1
    assert "actions=read" in status["error"]


@pytest.mark.parametrize("env", [{"GITHUB_WORKFLOW_RUNS_DAYS_BACK": "0"}, {"GITHUB_WORKFLOW_RUNS_DAYS_BACK": "367"},
                                 {"GITHUB_MAX_WORKFLOW_RUNS": "0"}, {"GITHUB_MAX_ARTIFACTS": "0"}])
def test_workflow_run_configuration_errors(fake, monkeypatch, tmp_path, env):
    fake(runs_routes())
    code, _, status = run_fetcher("workflow_runs", monkeypatch, tmp_path, **env)
    assert code == 1 and status["code"] == "bad_config"


# --- image_signing -------------------------------------------------------------------

SIGNING = MODS["image_signing"]
# A key reference as cosign writes one for a key management service: a name, never key material.
KMS_KEY = "azurekms://example-vault.vault.azure.net/image-signing"
IMAGE = "registry.example/app"


def workflow(*steps, job=None, env=None):
    """A workflow file with one job, `promote`."""
    return yaml.safe_dump({"on": "push", **({"env": env} if env else {}),
                           "jobs": {"promote": {"runs-on": "ubuntu-latest", **(job or {}), "steps": list(steps)}}})


def script(text, **step):
    return {"run": text, **step}


def signing_steps(text, **kw):
    return SIGNING.analyse("f.yml", workflow(script(text), **kw))["signing_steps"]


@pytest.mark.parametrize("command,env,kind,reference", [
    (f"cosign sign --key {KMS_KEY} {IMAGE}@sha256:0123456789ab", None, "azure_key_vault", KMS_KEY),
    (f"cosign sign --key={KMS_KEY} {IMAGE}", None, "azure_key_vault", KMS_KEY),
    (f"cosign sign --key awskms:///alias/image-signing {IMAGE}", None, "aws_kms", "awskms:///alias/image-signing"),
    (f"cosign sign --key gcpkms://projects/p/locations/global/keyRings/r/cryptoKeys/k {IMAGE}", None, "gcp_kms",
     "gcpkms://projects/p/locations/global/keyRings/r/cryptoKeys/k"),
    (f"cosign sign --key hashivault://image-signing {IMAGE}", None, "hashicorp_vault", "hashivault://image-signing"),
    (f"cosign sign --key k8s://signing/image-signing {IMAGE}", None, "kubernetes_secret", "k8s://signing/image-signing"),
    (f"cosign sign --key cosign.key {IMAGE}", None, "other", None),
    (f"cosign sign --key env://COSIGN_PRIVATE_KEY {IMAGE}", None, "environment_variable", None),
    (f'cosign sign --key "$SIGNING_KEY" {IMAGE}', {"SIGNING_KEY": "env://COSIGN_PRIVATE_KEY"}, "environment_variable", None),
    (f"cosign sign --sk {IMAGE}", None, "other", None),
    (f"cosign sign --yes {IMAGE}", None, "keyless", None),
    # A key named through the workflow's own env is followed, in each way a script can spell it.
    (f'cosign sign --key "$SIGNING_KEY" {IMAGE}', {"SIGNING_KEY": KMS_KEY}, "azure_key_vault", KMS_KEY),
    (f"cosign sign --key ${{SIGNING_KEY}} {IMAGE}", {"SIGNING_KEY": KMS_KEY}, "azure_key_vault", KMS_KEY),
    (f"cosign sign --key ${{{{ env.SIGNING_KEY }}}} {IMAGE}", {"SIGNING_KEY": KMS_KEY}, "azure_key_vault", KMS_KEY),
    # Not followed: a value that only exists when the workflow runs is never guessed.
    (f'cosign sign --key "$SIGNING_KEY" {IMAGE}', None, "other", None),
    (f"cosign sign --key ${{{{ secrets.SIGNING_KEY }}}} {IMAGE}", None, "other", None),
    (f"cosign sign --key ${{{{ vars.SIGNING_KEY }}}} {IMAGE}", None, "other", None),
    # The service is known from the scheme, but a reference built from an expression is not a name to record.
    (f"cosign sign --key azurekms://${{{{ vars.VAULT }}}}/image-signing {IMAGE}", None, "azure_key_vault", None),
])
def test_the_signing_key_is_classified_and_only_a_plain_reference_is_kept(command, env, kind, reference):
    [step] = signing_steps(command, env=env)
    assert (step["key"], step["key_reference"]) == (kind, reference)


def test_step_env_overrides_job_env_overrides_workflow_env():
    other = "awskms:///alias/other"
    text = workflow(script(f'cosign sign --key "$K" {IMAGE}', env={"K": KMS_KEY}), script(f'cosign sign --key "$K" {IMAGE}'),
                    job={"env": {"K": other}}, env={"K": "cosign.key"})
    first, second = SIGNING.analyse("f.yml", text)["signing_steps"]
    assert (first["key"], second["key"], second["key_reference"]) == ("azure_key_vault", "aws_kms", other)


@pytest.mark.parametrize("text,signs,verifies,others", [
    (f"cosign sign {IMAGE}", 1, 0, []),
    (f"/usr/local/bin/cosign sign {IMAGE}", 1, 0, []),
    (f"docker run gcr.io/projectsigstore/cosign sign {IMAGE}", 1, 0, []),
    (f"cosign --verbose sign {IMAGE}", 1, 0, []),
    (f"cosign sign \\\n  --key cosign.key \\\n  {IMAGE}", 1, 0, []),
    (f"cosign sign {IMAGE}\ncosign sign {IMAGE}-worker", 2, 0, []),
    (f"cosign sign {IMAGE} && cosign verify --key cosign.pub {IMAGE}", 1, 1, []),
    (f"cosign verify --key cosign.pub {IMAGE} | jq .", 0, 1, []),
    # Not image signing: other subcommands are recorded as what they are.
    ("cosign sign-blob --key cosign.key release.tar.gz", 0, 0, ["sign-blob"]),
    ("cosign verify-blob --key cosign.pub release.tar.gz", 0, 0, ["verify-blob"]),
    (f"cosign verify-attestation --key cosign.pub {IMAGE}", 0, 0, ["verify-attestation"]),
    (f"cosign attest --predicate sbom.json {IMAGE}", 0, 0, ["attest"]),
    # Not commands at all.
    (f"# cosign sign {IMAGE}", 0, 0, []),
    (f"  # cosign sign {IMAGE}", 0, 0, []),
    (f"make build  # then cosign sign {IMAGE}", 0, 0, []),
    (f'echo "run cosign sign {IMAGE} by hand"', 0, 0, []),
    (f"printf 'cosign sign {IMAGE}'", 0, 0, []),
    (f"mycosign sign {IMAGE}", 0, 0, []),
    (f"cosign-helper sign {IMAGE}", 0, 0, []),
    ("cosign version", 0, 0, []),
    ("cosign signature-of something", 0, 0, []),
])
def test_cosign_commands_are_found_in_a_script_and_nothing_else_is(text, signs, verifies, others):
    row = SIGNING.analyse("f.yml", workflow(script(text)))
    assert (len(row["signing_steps"]), len(row["verification_steps"]),
            [s["command"] for s in row["other_cosign_steps"]]) == (signs, verifies, others)


def test_a_flag_of_the_next_command_is_not_read_as_this_ones():
    [step] = signing_steps(f"cosign sign {IMAGE} && cosign verify --key {KMS_KEY} {IMAGE}@sha256:0123456789ab")
    assert (step["key"], step["names_digest"]) == ("keyless", False)


@pytest.mark.parametrize("target,by_digest", [
    (f"{IMAGE}@sha256:0123456789ab", True), (f"{IMAGE}@${{{{ steps.push.outputs.digest }}}}", True),
    (f'"{IMAGE}@$DIGEST"', True), (f"{IMAGE}@${{DIGEST}}", True),
    # A tag, a variable or an address with a user in it is not evidence of a digest.
    (f"{IMAGE}:1.4.2", False), ('"$IMAGE"', False), ("user@registry.example/app:1.4.2", False),
])
def test_a_digest_is_recorded_only_when_the_command_names_one(target, by_digest):
    assert signing_steps(f"cosign sign --yes {target}")[0]["names_digest"] is by_digest


@pytest.mark.parametrize("flags,skipped", [("--tlog-upload=false", True), ("--tlog-upload false", True),
                                           ("--tlog-upload=FALSE", True), ("--tlog-upload=true", False), ("", False)])
def test_signing_without_the_transparency_log_is_recorded(flags, skipped):
    assert signing_steps(f"cosign sign {flags} {IMAGE}")[0]["skips_transparency_log"] is skipped


@pytest.mark.parametrize("flags,checks,skips", [
    ("--key cosign.pub", "key", False),
    ("--certificate-identity-regexp '^https://github.com/acme/' --certificate-oidc-issuer https://token.example",
     "certificate_identity", False),
    ("", "unspecified", False), ("--key cosign.pub --insecure-ignore-tlog", "key", True),
])
def test_what_a_verify_step_checks_against(flags, checks, skips):
    [step] = SIGNING.analyse("f.yml", workflow(script(f"cosign verify {flags} {IMAGE}")))["verification_steps"]
    assert (step["checks"], step["skips_transparency_log"]) == (checks, skips)


@pytest.mark.parametrize("step,job,conditional,continues", [
    ({}, {}, False, False),
    ({"if": "github.ref == 'refs/heads/main'"}, {}, True, False),
    ({}, {"if": "github.event_name == 'push'"}, True, False),
    ({"continue-on-error": True}, {}, False, True),
    ({}, {"continue-on-error": True}, False, True),
    ({"continue-on-error": "${{ matrix.experimental }}"}, {}, False, True),   # an expression can turn it on
    ({"continue-on-error": False}, {"continue-on-error": "false"}, False, False),
])
def test_a_step_that_can_be_skipped_or_fail_quietly_is_marked(step, job, conditional, continues):
    [row] = SIGNING.analyse("f.yml", workflow(script(f"cosign sign {IMAGE}", **step), job=job))["signing_steps"]
    assert (row["conditional"], row["continue_on_error"]) == (conditional, continues)


def test_a_step_is_located_by_job_number_and_name():
    text = workflow({"uses": "actions/checkout@v4"}, script(f"cosign sign {IMAGE}", name="Sign the image"),
                    script(f"cosign sign {IMAGE}"))
    named, unnamed = SIGNING.analyse("promote.yml", text)["signing_steps"]
    assert (named["job"], named["step_number"], named["step"]) == ("promote", 2, "Sign the image")
    assert (unnamed["step_number"], unnamed["step"]) == (3, None)


def test_the_installer_and_reusable_workflows_are_noted_because_their_signing_is_not_read():
    text = yaml.safe_dump({"on": "push", "jobs": {
        "setup": {"runs-on": "ubuntu-latest", "steps": [{"uses": "Sigstore/Cosign-Installer@v3"},
                                                        script("./scripts/sign-images.sh")]},
        "sign": {"uses": "acme/platform/.github/workflows/sign.yml@main"}}})
    row = SIGNING.analyse("f.yml", text)
    assert row["installs_cosign"] is True and row["signing_steps"] == []
    assert row["reusable_workflows_called"] == ["acme/platform/.github/workflows/sign.yml@main"]


def test_workflows_that_call_a_reusable_workflow_are_listed_in_the_summary(fake, monkeypatch, tmp_path):
    caller = yaml.safe_dump({"on": "push", "jobs": {"sign": {"uses": "acme/platform/.github/workflows/sign.yml@main"}}})
    fake(signing_routes({"app": {"release.yml": caller, "ci.yml": PLAIN}, "site": {"ci.yml": PLAIN}}))
    code, ev, _ = run_fetcher("image_signing", monkeypatch, tmp_path)
    s = ev["summary"]
    # The shared workflow may sign, but nothing here shows it: the repository is not counted as signing.
    assert code == 0 and s["repositories_signing"] == []
    assert s["workflows_calling_reusable_workflows"] == ["app:.github/workflows/release.yml"]
    assert s["workflows_mentioning_cosign_without_a_cosign_command"] == []


def test_pull_request_runs_of_a_signing_workflow_are_not_counted_as_signing(fake, monkeypatch, tmp_path):
    """GitHub's docker-publish starter runs on pull requests too, with the sign step skipped and the run a success."""
    publish = yaml.safe_dump({"on": {"push": {"branches": ["main"]}, "pull_request": {"branches": ["main"]}},
                              "jobs": {"build": {"runs-on": "ubuntu-latest", "steps": [
                                  {"uses": "sigstore/cosign-installer@v3"},
                                  script(f"cosign sign --yes {IMAGE}@${{{{ steps.build.outputs.digest }}}}",
                                         **{"if": "github.event_name != 'pull_request'"})]}}})
    pr = wf_run(3, 1, "docker-publish.yml", fork=True)
    target = {**wf_run(2, 2, "docker-publish.yml"), "event": "pull_request_target"}
    failed_push = wf_run(1, 3, "docker-publish.yml", conclusion="failure")
    fake(signing_routes({"app": {"docker-publish.yml": publish}},
                        runs={("app", "docker-publish.yml"): [pr, target, failed_push]}))
    code, ev, _ = run_fetcher("image_signing", monkeypatch, tmp_path)
    s = ev["summary"]
    assert code == 0
    assert (s["signing_workflow_runs"], s["signing_workflow_runs_successful"],
            s["signing_workflow_pull_request_runs"]) == (1, 0, 2)
    assert s["signing_workflows_without_successful_run"] == ["app:.github/workflows/docker-publish.yml"]
    assert s["latest_successful_signing_run"] is None
    [w] = ev["repositories"][0]["workflows"]
    assert w["runs"]["by_outcome"] == {"failure": 1} and w["runs"]["latest_outcome"] == "failure"


@pytest.mark.parametrize("text,error", [("jobs: [unclosed", None), ("- a list\n- not a workflow", "not a mapping"),
                                        ("", "not a mapping")])
def test_a_file_github_cannot_run_is_reported_not_guessed_at(text, error):
    row = SIGNING.analyse("f.yml", text)
    assert row["parsed"] is False and row["signing_steps"] == [] and (error is None or row["error"] == error)


@pytest.mark.parametrize("doc", [{"jobs": ["a", "b"]}, {"jobs": {"a": "text"}}, {"jobs": {"a": {"steps": "text"}}},
                                 {"jobs": {"a": {"steps": [None, "text", {"run": 7}, {"run": None, "name": 3}]}}},
                                 {"env": ["x"], "jobs": {"a": {"env": "x", "steps": [{"env": 3, "run": "cosign sign i"}]}}}])
def test_odd_shapes_in_a_workflow_file_do_not_break_the_read(doc):
    row = SIGNING.analyse("f.yml", yaml.safe_dump(doc))
    assert row["parsed"] is True and len(row["signing_steps"]) <= 1


NOT_COPIED = "TEXT-THAT-MUST-STAY-IN-THE-WORKFLOW"
PROMOTE = workflow(
    {"uses": "sigstore/cosign-installer@v3"},
    script(f"cosign sign --tlog-upload=false --key {KMS_KEY} {IMAGE}@${{{{ steps.push.outputs.digest }}}}\n"
           f"notes={NOT_COPIED}", name="Sign the image", env={"NOTES": NOT_COPIED}),
    script(f"cosign verify --key {KMS_KEY} {IMAGE}@sha256:0123456789ab", name="Verify the signature"))
RELEASE = workflow(script(f"cosign sign --yes {IMAGE}:latest", **{"if": "github.ref == 'refs/heads/main'",
                                                                  "continue-on-error": True}))
PLAIN = workflow(script("make test"))
SIGNING_FILES = {"app": {"image-promote.yml": PROMOTE, "ci.yml": PLAIN},
                 "site": {"release.yml": RELEASE},
                 "docs": {"broken.yml": "jobs: [unclosed", "lint.yml": PLAIN},
                 "tools": {}}


def runs_path(name, file):
    return f"repos/{ORG}/{name}/actions/workflows/{quote(file, safe='')}/runs"


def signing_routes(files=None, runs=None, refused=()):
    files = SIGNING_FILES if files is None else files
    routes = org_routes([repo(n) for n in files])
    for n, tree in files.items():
        routes[f"repos/{ORG}/{n}/.workflows"] = tree or None
        for f in tree:
            path = runs_path(n, f)
            routes[path] = ((403, {"message": "Resource not accessible by integration"}) if (n, f) in refused
                            else paged(path, "workflow_runs", (runs or {}).get((n, f), [])))
    return routes


def run_calls(fake_github):
    return sorted({path for path, _ in fake_github.calls if "/actions/workflows/" in path})


def test_image_signing_verdicts(fake, monkeypatch, tmp_path, assert_summary_documented):
    newest = wf_run(5, 1, "image-promote.yml")
    runs = {("app", "image-promote.yml"): [wf_run(6, 0.5, "image-promote.yml", conclusion=None, status="in_progress"),
                                           newest, wf_run(4, 2, "image-promote.yml", conclusion="failure"),
                                           wf_run(3, 3, "image-promote.yml"), wf_run(1, 40, "image-promote.yml")],
            ("site", "release.yml"): [wf_run(9, 2, "release.yml", conclusion="failure")]}
    github = fake(signing_routes(runs=runs))
    code, ev, _ = run_fetcher("image_signing", monkeypatch, tmp_path)
    assert code == 0 and ev["metadata"]["partial_failure"] is False
    assert_summary_documented("github/image_signing", ev["summary"])
    assert ev["summary"] == {
        "repositories_total": 4,
        "workflow_files": 5,
        "workflow_files_unparsed": ["docs:.github/workflows/broken.yml"],
        "repositories_signing": ["app", "site"],
        "signing_workflows": ["app:.github/workflows/image-promote.yml", "site:.github/workflows/release.yml"],
        "signing_steps": 2,
        "signing_steps_by_key": {"azure_key_vault": 1, "aws_kms": 0, "gcp_kms": 0, "hashicorp_vault": 0,
                                 "kubernetes_secret": 0, "environment_variable": 0, "keyless": 1, "other": 0},
        "signing_steps_naming_a_digest": 1,
        "signing_steps_skipping_transparency_log": 1,
        "signing_steps_conditional": ["site:.github/workflows/release.yml:promote:1"],
        "signing_steps_continue_on_error": ["site:.github/workflows/release.yml:promote:1"],
        "signing_steps_discarding_failure": [],
        "verification_workflows": ["app:.github/workflows/image-promote.yml"],
        "verification_steps": 1,
        "verification_steps_not_enforced": [],
        "repositories_signing_without_verification": ["site"],
        "workflows_calling_reusable_workflows": [],
        "workflows_mentioning_cosign_without_a_cosign_command": [],
        "runs_read": True,
        "signing_workflow_runs": 5,                     # run 1 is outside the window
        "signing_workflow_runs_successful": 2,
        "signing_workflow_pull_request_runs": 0,
        "signing_workflows_without_successful_run": ["site:.github/workflows/release.yml"],
        "latest_successful_signing_run": newest["created_at"],
        "not_collected": [],
    }
    # Runs are read only for the workflows that sign.
    assert run_calls(github) == [runs_path("app", "image-promote.yml"), runs_path("site", "release.yml")]
    app = next(r for r in ev["repositories"] if r["repository"] == "app")
    promote = next(w for w in app["workflows"] if w["file"] == "image-promote.yml")
    assert promote["installs_cosign"] is True and promote["signing_steps"] == [{
        "job": "promote", "step": "Sign the image", "step_number": 2, "command": "sign", "names_digest": True,
        "conditional": False, "continue_on_error": False, "failure_discarded": False, "key": "azure_key_vault",
        "key_reference": KMS_KEY,
        "skips_transparency_log": True}]
    assert promote["runs"] == {"read": True, "pull_request_runs": 0, "total": 4, "successful": 2,
                               "by_outcome": {"failure": 1, "in_progress": 1, "success": 2},
                               "latest_run_at": runs[("app", "image-promote.yml")][0]["created_at"],
                               "latest_outcome": "in_progress", "latest_success_at": newest["created_at"]}
    assert next(w for w in app["workflows"] if w["file"] == "ci.yml")["runs"] is None


def test_no_script_text_or_env_value_reaches_the_evidence(fake, monkeypatch, tmp_path):
    """Only what is derived from a cosign command is written: a script can hold anything."""
    fake(signing_routes())
    _, ev, _ = run_fetcher("image_signing", monkeypatch, tmp_path)
    written = json.dumps(ev)
    assert NOT_COPIED not in written and "display_title" not in written and "never collected" not in written
    assert "make test" not in written and "steps.push.outputs" not in written


def test_with_runs_turned_off_no_run_is_read_and_no_run_figure_is_given(fake, monkeypatch, tmp_path):
    github = fake(signing_routes())
    code, ev, _ = run_fetcher("image_signing", monkeypatch, tmp_path, GITHUB_IMAGE_SIGNING_INCLUDE_RUNS="false")
    s = ev["summary"]
    assert code == 0 and run_calls(github) == [] and ev["metadata"]["since"] is None
    assert (s["runs_read"], s["signing_workflow_runs"], s["signing_workflow_runs_successful"],
            s["signing_workflows_without_successful_run"], s["latest_successful_signing_run"]) == (None,) * 5
    # What the files say is still reported in full.
    assert (s["signing_steps"], s["repositories_signing_without_verification"]) == (2, ["site"])
    assert all(w["runs"] is None for r in ev["repositories"] for w in r.get("workflows", []))


def test_unreadable_runs_are_unknown_not_zero_and_the_files_are_still_reported(fake, monkeypatch, tmp_path):
    runs = {("app", "image-promote.yml"): [wf_run(5, 1, "image-promote.yml")]}
    fake(signing_routes(runs=runs, refused=[("site", "release.yml")]))
    code, ev, status = run_fetcher("image_signing", monkeypatch, tmp_path)
    s = ev["summary"]
    assert code == 1 and ev["metadata"]["partial_failure"] is True and status["code"] == "not_authorized"
    assert (s["runs_read"], s["signing_workflow_runs"], s["signing_workflow_runs_successful"],
            s["signing_workflows_without_successful_run"], s["latest_successful_signing_run"]) == (False, None, None,
                                                                                                None, None)
    assert (s["signing_steps"], s["verification_steps"], s["not_collected"]) == (2, 1, [])
    site = next(r for r in ev["repositories"] if r["repository"] == "site")
    assert site["workflows"][0]["runs"] == {"read": False}


def test_more_runs_than_the_cap_fails_rather_than_cutting_the_history(fake, monkeypatch, tmp_path):
    runs = {("app", "image-promote.yml"): [wf_run(i, 1, "image-promote.yml") for i in range(9, 0, -1)]}
    fake(signing_routes(runs=runs))
    code, ev, status = run_fetcher("image_signing", monkeypatch, tmp_path, GITHUB_IMAGE_SIGNING_MAX_RUNS="5")
    assert code == 1 and status["code"] == "partial_failure" and "GITHUB_IMAGE_SIGNING_MAX_RUNS" in status["error"]
    assert ev["summary"]["runs_read"] is False and ev["summary"]["signing_workflow_runs"] is None


def test_no_signing_anywhere_is_a_complete_answer(fake, monkeypatch, tmp_path):
    github = fake(signing_routes({"docs": {"lint.yml": PLAIN}, "tools": {}}))
    code, ev, _ = run_fetcher("image_signing", monkeypatch, tmp_path)
    s = ev["summary"]
    assert code == 0 and run_calls(github) == []
    assert (s["repositories_signing"], s["signing_steps"], s["runs_read"], s["signing_workflow_runs"],
            s["signing_workflows_without_successful_run"], s["latest_successful_signing_run"]) == ([], 0, True, 0, [], None)


def test_a_signing_workflow_that_never_ran_in_the_window_is_named(fake, monkeypatch, tmp_path):
    fake(signing_routes({"site": {"release.yml": RELEASE}}))
    code, ev, _ = run_fetcher("image_signing", monkeypatch, tmp_path)
    s = ev["summary"]
    assert code == 0 and (s["signing_workflow_runs"], s["signing_workflows_without_successful_run"]) == (
        0, ["site:.github/workflows/release.yml"])


@pytest.mark.parametrize("steps", [
    [{"uses": "sigstore/cosign-installer@v3"}, script("./scripts/sign-images.sh")],
    [script('make cosign-sign IMAGE="${IMAGE}" DIGEST="${DIGEST}"')],     # signing behind a make target
    [script("cosign version")],
])
def test_cosign_used_in_a_way_the_file_does_not_show_is_listed_not_counted(fake, monkeypatch, tmp_path, steps):
    fake(signing_routes({"app": {"promote.yml": workflow(*steps)}, "docs": {"lint.yml": PLAIN}}))
    _, ev, _ = run_fetcher("image_signing", monkeypatch, tmp_path)
    s = ev["summary"]
    assert s["workflows_mentioning_cosign_without_a_cosign_command"] == ["app:.github/workflows/promote.yml"]
    assert (s["repositories_signing"], s["signing_steps"]) == ([], 0)


def test_a_comment_about_cosign_is_not_a_mention():
    row = SIGNING.analyse("f.yml", workflow(script("# cosign sign would go here\nmake build")))
    assert row["mentions_cosign"] is False


def test_a_workflow_file_name_is_escaped_in_the_runs_path(fake, monkeypatch, tmp_path):
    github = fake(signing_routes({"app": {"image promote#1.yml": RELEASE}}))
    code, ev, _ = run_fetcher("image_signing", monkeypatch, tmp_path)
    assert code == 0 and run_calls(github) == [f"repos/{ORG}/app/actions/workflows/image%20promote%231.yml/runs"]


def test_a_workflow_file_with_no_readable_content_makes_its_repository_unknown(fake, monkeypatch, tmp_path):
    routes = signing_routes({"app": {"image-promote.yml": PROMOTE}, "site": {"release.yml": RELEASE}})

    def graphql(query, variables):
        status, body = gql_repos(routes, query, variables)
        for node in body["data"].values():
            for entry in (node.get("object") or {}).get("entries", []):
                if entry["name"] == "release.yml":
                    entry["object"] = {"text": None, "isBinary": False, "isTruncated": True}
        return status, body
    routes["graphql"] = graphql
    github = fake(routes)
    code, ev, status = run_fetcher("image_signing", monkeypatch, tmp_path)
    s = ev["summary"]
    assert code == 1 and status["code"] == "partial_failure" and ev["metadata"]["partial_failure"] is True
    assert (s["not_collected"], s["repositories_total"], s["repositories_signing"]) == (["site"], 2, ["app"])
    assert s["repositories_signing_without_verification"] == [] and run_calls(github) == [runs_path("app", "image-promote.yml")]
    assert next(r for r in ev["repositories"] if r["repository"] == "site") == {"repository": "site", "collected": False}


def test_a_failed_read_of_the_workflow_files_leaves_no_figures(fake, monkeypatch, tmp_path):
    routes = signing_routes()
    routes["graphql"] = (200, {"errors": [{"type": "FORBIDDEN", "message": "Resource not accessible"}]})
    github = fake(routes)
    code, ev, status = run_fetcher("image_signing", monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized" and ev["summary"] == {} and run_calls(github) == []


@pytest.mark.parametrize("env", [{"GITHUB_IMAGE_SIGNING_DAYS_BACK": "0"}, {"GITHUB_IMAGE_SIGNING_DAYS_BACK": "367"},
                                 {"GITHUB_IMAGE_SIGNING_MAX_RUNS": "0"}, {"GITHUB_IMAGE_SIGNING_INCLUDE_RUNS": "maybe"},
                                 {"GITHUB_IMAGE_SIGNING_DAYS_BACK": "0", "GITHUB_IMAGE_SIGNING_INCLUDE_RUNS": "false"}])
def test_image_signing_configuration_errors(fake, monkeypatch, tmp_path, env):
    github = fake(signing_routes())
    monkeypatch.setenv("GITHUB_ORG", ORG)
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    monkeypatch.setenv("GITHUB_API_URL", API)
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    assert gc.run(SIGNING.NAME, SIGNING.collect, SIGNING.CONFIG) == 1
    assert json.loads((tmp_path / "status.json").read_text())["code"] == "bad_config"
    assert not any(path == "graphql" or "/actions/" in path for path, _ in github.calls)


def test_a_repository_that_only_verifies_is_not_counted_as_signing(fake, monkeypatch, tmp_path):
    verify_only = workflow(script(f"cosign verify --key {KMS_KEY} {IMAGE}@sha256:0123456789ab"))
    github = fake(signing_routes({"deploy": {"deploy.yml": verify_only}, "site": {"release.yml": RELEASE}}))
    code, ev, _ = run_fetcher("image_signing", monkeypatch, tmp_path)
    s = ev["summary"]
    assert code == 0 and s["verification_workflows"] == ["deploy:.github/workflows/deploy.yml"]
    assert (s["repositories_signing"], s["repositories_signing_without_verification"]) == (["site"], ["site"])
    assert run_calls(github) == [runs_path("site", "release.yml")]


# Shapes taken from public workflow files, where the first version of this fetcher went wrong.
@pytest.mark.parametrize("text,signs,verifies", [
    # GitHub's own starter workflow: the command comes after a pipe from echo.
    ('echo "${TAGS}" | xargs -I {} cosign sign --yes {}@${DIGEST}', 1, 0),
    (f'echo "Signing {IMAGE}" && cosign sign --yes {IMAGE}', 1, 0),
    ('for tag in $TAGS; do\n  cosign sign \\\n  -a "sha=${GITHUB_SHA}" \\\n  -y \\\n  "$tag"@${DIGEST}\ndone', 1, 0),
    (f"test $# -gt 0 && cosign sign {IMAGE}", 1, 0),                  # $# is not a comment
    (f"cosign.exe sign {IMAGE}", 1, 0),
    (f"if ! cosign verify --key cosign.pub {IMAGE}; then exit 1; fi", 0, 1),
    (f'bash -c "cosign sign {IMAGE} && cosign verify --key cosign.pub {IMAGE}"', 1, 1),
    # A separator or a # inside quotes is text.
    (f'echo "first; cosign sign {IMAGE}"', 0, 0),
    (f"echo 'next | cosign sign {IMAGE}'", 0, 0),
    (f'printf "%s\\n" "see # cosign sign {IMAGE}"', 0, 0),
    (f"cosign sign {IMAGE} # then cosign verify {IMAGE}", 1, 0),
    (f'make cosign-sign IMAGE="{IMAGE}"', 0, 0),
])
def test_commands_are_split_the_way_a_shell_splits_them(text, signs, verifies):
    row = SIGNING.analyse("f.yml", workflow(script(text)))
    assert (len(row["signing_steps"]), len(row["verification_steps"])) == (signs, verifies)


def test_the_starter_workflow_line_is_read_in_full():
    [step] = signing_steps('echo "${TAGS}" | xargs -I {} cosign sign --yes {}@${DIGEST}')
    assert (step["key"], step["names_digest"], step["failure_discarded"]) == ("keyless", True, False)


def test_an_expression_or_a_quoted_pattern_does_not_cut_a_command_short():
    [sign] = signing_steps(f"cosign sign --key ${{{{ inputs.key || 'cosign.key' }}}} --tlog-upload=false {IMAGE}")
    assert (sign["key"], sign["skips_transparency_log"]) == ("other", True)
    text = f"cosign verify --certificate-identity-regexp '^https://github.com/(acme|example)/' --insecure-ignore-tlog {IMAGE}"
    [verify] = SIGNING.analyse("f.yml", workflow(script(text)))["verification_steps"]
    assert (verify["checks"], verify["skips_transparency_log"]) == ("certificate_identity", True)


@pytest.mark.parametrize("tail,discarded", [
    ("|| true", True), ("|| :", True), ('|| echo "signing failed"', True), ("||true", True),
    ("|| exit 1", False), ("|| { echo failed; exit 1; }", False), ("&& true", False), ("; true", False), ("", False),
    ("| tee sign.log", False),
])
def test_a_failure_the_script_throws_away_is_marked(tail, discarded):
    [step] = signing_steps(f"cosign sign --yes {IMAGE} {tail}")
    assert step["failure_discarded"] is discarded


def test_a_verify_step_that_cannot_fail_the_run_is_listed_as_not_enforced(fake, monkeypatch, tmp_path):
    text = workflow(script(f"cosign sign --yes {IMAGE} || true", name="sign"),
                    script(f"cosign verify --key cosign.pub {IMAGE} || true", name="soft verify"),
                    script(f"cosign verify --key cosign.pub {IMAGE}", name="warn only", **{"continue-on-error": True}),
                    script(f"cosign verify --key cosign.pub {IMAGE}", name="real verify"))
    fake(signing_routes({"app": {"promote.yml": text}}))
    code, ev, _ = run_fetcher("image_signing", monkeypatch, tmp_path)
    s = ev["summary"]
    at = "app:.github/workflows/promote.yml:promote"
    assert code == 0 and (s["verification_steps"], s["verification_steps_not_enforced"]) == (3, [f"{at}:2", f"{at}:3"])
    assert s["signing_steps_discarding_failure"] == [f"{at}:1"] and s["signing_steps_continue_on_error"] == []


def test_no_workflow_shape_can_break_the_read():
    """Random documents built from the keys a workflow uses, with values of every YAML type."""
    import random
    rng = random.Random(20261113)
    keys = ["jobs", "steps", "run", "uses", "env", "if", "continue-on-error", "name", "on", "a", "promote"]
    leaves = [None, True, False, 0, 7, 1.5, "", "text", "cosign sign img", "cosign verify img || true", "${{ x }}",
              "sigstore/cosign-installer@v3", "echo \"unclosed", "it's # cosign", "\\", "$(", "`", "'", '"', "&&", "||"]

    def value(depth):
        roll = rng.random()
        if depth > 4 or roll < 0.35:
            return rng.choice(leaves)
        if roll < 0.7:
            return {rng.choice(keys): value(depth + 1) for _ in range(rng.randint(0, 4))}
        return [value(depth + 1) for _ in range(rng.randint(0, 4))]
    for _ in range(3000):
        doc = {"jobs": value(0), "env": value(3)} if rng.random() < 0.8 else value(0)
        row = SIGNING.analyse("f.yml", yaml.safe_dump(doc))
        assert isinstance(row["signing_steps"], list) and isinstance(row["parsed"], bool)


@pytest.mark.parametrize("text", ["", "'", '"', "\\", "${{", "${{ a", "a ${{ b }} c", "# only a comment", "a\\\nb", "||", "&&;|&",
                                  "cosign sign 'unclosed", 'cosign sign "a\\"b" img', "x" * 20000 + " cosign sign img"])
def test_the_splitter_ends_on_any_script(text):
    assert isinstance(SIGNING.commands(text), list) and SIGNING.segments(text)[-1][1] == ""


def test_two_commands_in_one_quoted_string_keep_their_own_flags():
    text = f'bash -c "cosign sign {IMAGE} && cosign verify --key {KMS_KEY} {IMAGE}@sha256:0123456789ab"'
    row = SIGNING.analyse("f.yml", workflow(script(text)))
    [sign], [verify] = row["signing_steps"], row["verification_steps"]
    assert (sign["key"], sign["key_reference"], sign["names_digest"]) == ("keyless", None, False)
    assert (verify["checks"], verify["names_digest"]) == ("key", True)


# --- exclude_repositories, optional titles, messages and branch names -------------------------

def test_excluded_repositories_are_left_out_without_regard_to_case(fake):
    client = client_for(fake, org_routes([repo("app"), repo("Compliance-Repo"), repo("site")]))
    seen = {}
    repos = gc.list_repos(client, client.get(f"orgs/{ORG}"), [], False, ["compliance-repo", "typo-repo"], seen)
    assert [r["name"] for r in repos] == ["app", "site"]
    assert seen == {"repositories_excluded": ["Compliance-Repo"], "exclude_repositories_unmatched": ["typo-repo"]}
    assert client.codes == []  # an unmatched name is reported, not a failure


def test_an_excluded_archived_repository_counts_as_matched(fake):
    client = client_for(fake, org_routes([repo("app"), repo("old", archived=True)]))
    seen = {}
    repos = gc.list_repos(client, client.get(f"orgs/{ORG}"), [], False, ["old"], seen)
    assert [r["name"] for r in repos] == ["app"]
    assert seen["repositories_excluded"] == ["old"] and seen["exclude_repositories_unmatched"] == []


def test_exclusion_is_recorded_in_the_evidence(fake, monkeypatch, tmp_path):
    fake(runs_routes())
    code, ev, _ = run_fetcher("workflow_runs", monkeypatch, tmp_path, GITHUB_EXCLUDE_REPOSITORIES="SITE, nope")
    assert code == 0
    assert [r["repository"] for r in ev["repositories"]] == ["app"]
    m = ev["metadata"]
    assert m["exclude_repositories"] == ["SITE", "nope"]
    assert m["repositories_excluded"] == ["site"] and m["exclude_repositories_unmatched"] == ["nope"]


def test_without_an_exclusion_the_metadata_carries_no_exclusion_counts(fake, monkeypatch, tmp_path):
    monkeypatch.delenv("GITHUB_EXCLUDE_REPOSITORIES", raising=False)
    fake(runs_routes())
    _, ev, _ = run_fetcher("workflow_runs", monkeypatch, tmp_path)
    assert ev["metadata"]["exclude_repositories"] is None
    assert "repositories_excluded" not in ev["metadata"] and "exclude_repositories_unmatched" not in ev["metadata"]


def test_an_unread_repository_list_leaves_the_exclusion_unknown_not_empty(fake, monkeypatch, tmp_path):
    routes = runs_routes()
    routes[f"orgs/{ORG}/repos"] = (500, {"message": "boom"})
    fake(routes)
    code, ev, _ = run_fetcher("workflow_runs", monkeypatch, tmp_path, GITHUB_EXCLUDE_REPOSITORIES="site")
    assert code == 1 and ev["metadata"]["partial_failure"] is True
    assert ev["metadata"]["repositories_excluded"] is None
    assert ev["metadata"]["exclude_repositories_unmatched"] is None


def test_repositories_and_exclude_repositories_together_fail_as_bad_config(fake, monkeypatch, tmp_path):
    fake(runs_routes())
    monkeypatch.setenv("GITHUB_ORG", ORG)
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    monkeypatch.setenv("GITHUB_API_URL", API)
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    monkeypatch.setenv("GITHUB_REPOSITORIES", "app")
    monkeypatch.setenv("GITHUB_EXCLUDE_REPOSITORIES", "site")
    m = MODS["workflow_runs"]
    assert gc.run(m.NAME, m.collect, m.CONFIG) == 1
    status = json.loads((tmp_path / "status.json").read_text())
    assert "not both" in json.dumps(status) and "bad_config" in json.dumps(status)


def test_inventory_ignores_the_exclusion_and_names_it(fake, monkeypatch, tmp_path):
    repos = [repo("app", id=1), repo("site", id=3)]
    fake(inv_routes(repos=repos, values=[]))
    code, ev, _ = run_fetcher("repository_inventory", monkeypatch, tmp_path, GITHUB_EXCLUDE_REPOSITORIES="site")
    assert code == 0 and sorted(r["name"] for r in ev["data"]) == ["app", "site"]
    assert "exclude_repositories" in ev["metadata"]["filters_ignored"]
    assert ev["metadata"]["exclude_repositories"] is None


def _pr_case():
    pulls = [pr(1, 2)]
    reviews = {1: [review("lead", "APPROVED", 3)]}
    runs = {1: [check("ci", "success", 3)]}
    commits = [{"sha": "m1"}, {"sha": "d1", "commit": {"message": "hotfix for X\nbody", "committer": {"date": ago(1)}},
                               "author": {"login": "admin"}}]
    return pr_routes(pulls, reviews, runs, commits=commits, associated={"d1": []})


def test_pr_titles_and_push_messages_are_included_by_default(fake, monkeypatch, tmp_path):
    for env in ("GITHUB_PR_INCLUDE_TITLES", "GITHUB_PR_INCLUDE_COMMIT_MESSAGES"):
        monkeypatch.delenv(env, raising=False)
    fake(_pr_case())
    code, ev, _ = run_fetcher("pull_request_checks", monkeypatch, tmp_path)
    r = ev["repositories"][0]
    assert code == 0 and "title" in r["pull_requests"][0] and r["direct_pushes"][0]["message"] == "hotfix for X"
    assert ev["metadata"]["include_titles"] is True and ev["metadata"]["include_commit_messages"] is True


@pytest.mark.parametrize("titles,messages", [("false", "true"), ("true", "false"), ("false", "false")])
def test_pr_titles_and_push_messages_can_be_left_out_independently(fake, monkeypatch, tmp_path, titles, messages):
    fake(_pr_case())
    code, ev, _ = run_fetcher("pull_request_checks", monkeypatch, tmp_path,
                              GITHUB_PR_INCLUDE_TITLES=titles, GITHUB_PR_INCLUDE_COMMIT_MESSAGES=messages)
    assert code == 0
    r = ev["repositories"][0]
    p, push = r["pull_requests"][0], r["direct_pushes"][0]
    assert ("title" in p) is (titles == "true")
    assert ("message" in push) is (messages == "true")
    assert "hotfix for X" not in json.dumps(ev) if messages == "false" else True
    # The findings do not depend on either field.
    assert push["sha"] == "d1" and p["number"] == 1 and r["merged_without_approval"] == []
    assert ev["summary"]["direct_pushes"] == 1 and ev["summary"]["merged_pull_requests"] == 1
    assert ev["metadata"]["include_titles"] is (titles == "true")
    assert ev["metadata"]["include_commit_messages"] is (messages == "true")


def test_a_bad_true_false_value_fails_as_bad_config(fake, monkeypatch, tmp_path):
    fake(_pr_case())
    monkeypatch.setenv("GITHUB_PR_INCLUDE_TITLES", "maybe")
    monkeypatch.setenv("GITHUB_ORG", ORG)
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    monkeypatch.setenv("GITHUB_API_URL", API)
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    m = MODS["pull_request_checks"]
    assert gc.run(m.NAME, m.collect, m.CONFIG) == 1
    assert "bad_config" in (tmp_path / "status.json").read_text()


def test_branch_names_are_included_by_default(fake, monkeypatch, tmp_path):
    monkeypatch.delenv("GITHUB_WORKFLOW_RUNS_INCLUDE_BRANCH_NAMES", raising=False)
    fake(runs_routes({"app": [wf_run(2, 1), wf_run(1, 1, branch="feature-secret-name")]}))
    _, ev, _ = run_fetcher("workflow_runs", monkeypatch, tmp_path)
    by = {r["id"]: r for r in ev["repositories"][0]["runs"]}
    assert by[1]["head_branch"] == "feature-secret-name" and ev["metadata"]["include_branch_names"] is True


def test_branch_names_can_be_left_out_and_on_default_branch_still_holds(fake, monkeypatch, tmp_path):
    runs = {"app": [wf_run(3, 1), wf_run(2, 1, branch="feature-secret-name", conclusion="failure"),
                    wf_run(1, 1, conclusion="failure", fork=True)]}
    fake(runs_routes(runs))
    code, ev, _ = run_fetcher("workflow_runs", monkeypatch, tmp_path, GITHUB_WORKFLOW_RUNS_INCLUDE_BRANCH_NAMES="false")
    assert code == 0
    by = {r["id"]: r for r in ev["repositories"][0]["runs"]}
    assert all("head_branch" not in x for x in by.values())
    assert "feature-secret-name" not in json.dumps(ev)
    assert by[3]["on_default_branch"] is True and by[2]["on_default_branch"] is False
    assert by[1]["on_default_branch"] is False  # a fork's main is still not the default branch
    assert ev["summary"]["default_branch_runs"] == 1 and ev["summary"]["default_branch_runs_failed"] == 0
    assert ev["metadata"]["include_branch_names"] is False
    assert ev["repositories"][0]["default_branch"] == "main"  # the repository's default branch is kept


# --- audit_log: the repository filters apply to the events ---------------------------------

def _audit_scope_events():
    return [audit_event("repo.access", 1, repo=f"{ORG}/app"),
            audit_event("protected_branch.policy_override", 2, repo=f"{ORG}/Out-Of-Scope"),
            audit_event("repo.create", 3, repository=f"{ORG}/out-of-scope"),          # the newer field name
            audit_event("org.add_member", 4, user="newbie"),                           # names no repository
            audit_event("workflows.completed_workflow_run", 5, repo=f"{ORG}/out-of-scope")]


def _audit_scope_routes():
    routes = audit_routes(_audit_scope_events())
    routes[f"orgs/{ORG}/repos"] = [repo("app"), repo("out-of-scope")]
    routes[f"orgs/{ORG}"]["public_repos"] = 2
    routes[f"repos/{ORG}/app"] = routes[f"repos/{ORG}/App"] = repo("app")  # GitHub resolves names in any case
    return routes


def test_audit_log_without_a_filter_keeps_every_event(fake, monkeypatch, tmp_path):
    for env in ("GITHUB_REPOSITORIES", "GITHUB_EXCLUDE_REPOSITORIES"):
        monkeypatch.delenv(env, raising=False)
    fake(_audit_scope_routes())
    code, ev, _ = run_fetcher("audit_log", monkeypatch, tmp_path)
    m = ev["metadata"]
    assert code == 0 and ev["summary"]["events_total"] == 5 and m["events_read"] == 5
    assert m["repository_filter_applied"] is False and m["events_outside_repository_filter"] == 0


def test_audit_log_leaves_out_an_excluded_repositorys_events(fake, monkeypatch, tmp_path):
    fake(_audit_scope_routes())
    code, ev, _ = run_fetcher("audit_log", monkeypatch, tmp_path, GITHUB_EXCLUDE_REPOSITORIES="OUT-of-scope")
    m, s = ev["metadata"], ev["summary"]
    assert code == 0 and m["repositories_excluded"] == ["out-of-scope"]
    assert m["repository_filter_applied"] is True and m["events_read"] == 5
    assert m["events_outside_repository_filter"] == 3 and s["events_total"] == 2
    assert "out-of-scope" not in json.dumps(ev["security_events"]).lower()
    assert s["by_family"] == {"org": 1, "repo": 1}  # the organization-wide event is kept
    assert "workflows.completed_workflow_run" not in s["by_action"]


def test_audit_log_with_an_allow_list_keeps_listed_repositories_and_organization_events(fake, monkeypatch, tmp_path):
    fake(_audit_scope_routes())
    code, ev, _ = run_fetcher("audit_log", monkeypatch, tmp_path, GITHUB_REPOSITORIES="App")
    m, s = ev["metadata"], ev["summary"]
    assert code == 0 and m["repository_filter_applied"] is True
    assert m["events_outside_repository_filter"] == 3 and s["events_total"] == 2
    assert sorted(e["action"] for e in ev["security_events"]) == ["org.add_member", "repo.access"]


def test_audit_log_truncation_is_judged_on_the_events_read_not_the_events_kept(fake, monkeypatch, tmp_path):
    fake(_audit_scope_routes())
    code, ev, status = run_fetcher("audit_log", monkeypatch, tmp_path, GITHUB_EXCLUDE_REPOSITORIES="out-of-scope",
                                   GITHUB_AUDIT_MAX_EVENTS="4")
    assert code == 1 and status["code"] == "partial_failure" and ev["metadata"]["truncated"] is True
    assert ev["metadata"]["events_read"] == 4


@pytest.mark.parametrize("event,allow,exclude,kept", [
    ({"repo": "acme/app"}, set(), {"app"}, False),
    ({"repo": "acme/App"}, set(), {"app"}, False),
    ({"repo": "acme/app"}, {"app"}, set(), True),
    ({"repo": "acme/other"}, {"app"}, set(), False),
    ({"repository": "acme/other"}, set(), {"app"}, True),
    ({}, {"app"}, set(), True),
    ({"repo": None}, set(), {"app"}, True),
    ({"repo": 7}, set(), {"app"}, True),          # not a name: kept rather than guessed at
    ({"repo": "app"}, set(), {"app"}, False),     # no owner prefix
])
def test_audit_event_repository_scope(event, allow, exclude, kept):
    assert MODS["audit_log"].in_repository_scope(event, allow, exclude) is kept


# --- access_review: an organization with no invitation list -------------------------------

NO_INVITATIONS = (404, {"message": "Not Found"}, {"X-Accepted-GitHub-Permissions": "members=read"})
APP_TOKEN = {"GITHUB_TOKEN": "ghs_test"}            # an App installation token: permissions only, no user
USER_TOKEN = {"GITHUB_TOKEN": "github_pat_test"}    # a personal token: also bound by its user's role


def no_invitations_routes(user=None):
    routes = access_routes()
    routes[f"orgs/{ORG}/invitations"] = NO_INVITATIONS
    if user:
        routes["user"] = {"login": user}
    return routes


def invitation_failed(ev):
    return f"GET orgs/{ORG}/invitations" in [f["operation"] for f in ev["metadata"]["api_failures"]]


def test_invitations_read_normally_are_marked_available(fake, monkeypatch, tmp_path):
    fake(access_routes())
    code, ev, _ = run_fetcher("access_review", monkeypatch, tmp_path)
    assert code == 0 and ev["metadata"]["pending_invitations_available"] is True
    assert ev["summary"]["pending_invitations"] == 1


def test_an_app_token_404_on_invitations_with_teams_and_outsiders_readable_is_unavailable(fake, monkeypatch, tmp_path):
    f = fake(no_invitations_routes())
    code, ev, status = run_fetcher("access_review", monkeypatch, tmp_path, **APP_TOKEN)
    assert code == 0 and ev["metadata"]["partial_failure"] is False and ev["metadata"]["api_failures"] == []
    assert ev["metadata"]["pending_invitations_available"] is False
    assert ev["pending_invitations"] is None and ev["summary"]["pending_invitations"] is None  # unknown, never zero
    assert ev["summary"]["members_total"] == 2 and ev["summary"]["teams_total"] == 1  # the rest is collected
    assert "user" not in {p for p, _ in f.calls}  # an installation token has no user to ask about


def test_a_404_on_invitations_when_teams_are_unreadable_stays_a_failure(fake, monkeypatch, tmp_path):
    # A token without members: read gets the same 404, and cannot list teams either.
    routes = no_invitations_routes()
    routes[f"orgs/{ORG}/teams"] = (403, {"message": "Resource not accessible by integration"})
    fake(routes)
    code, ev, _ = run_fetcher("access_review", monkeypatch, tmp_path, **APP_TOKEN)
    operations = [f["operation"] for f in ev["metadata"]["api_failures"]]
    assert code == 1 and invitation_failed(ev) and f"GET orgs/{ORG}/teams" in operations


def test_a_404_on_invitations_when_outside_collaborators_are_unreadable_stays_a_failure(fake, monkeypatch, tmp_path):
    routes = no_invitations_routes()
    routes[f"orgs/{ORG}/outside_collaborators"] = (403, {"message": "Resource not accessible by integration"})
    fake(routes)
    code, ev, _ = run_fetcher("access_review", monkeypatch, tmp_path, **APP_TOKEN)
    assert code == 1 and invitation_failed(ev)


@pytest.mark.parametrize("answer", [(403, {"message": "Resource not accessible by integration"}),
                                    (500, {"message": "Server Error"})])
def test_any_other_invitations_error_stays_a_failure(fake, monkeypatch, tmp_path, answer):
    routes = access_routes()
    routes[f"orgs/{ORG}/invitations"] = answer
    fake(routes)
    code, ev, _ = run_fetcher("access_review", monkeypatch, tmp_path, **APP_TOKEN)
    assert code == 1 and ev["metadata"]["pending_invitations_available"] is None
    assert invitation_failed(ev) and ev["pending_invitations"] is None


def test_an_earlier_failure_is_kept_when_invitations_are_unavailable(fake, monkeypatch, tmp_path):
    routes = no_invitations_routes()
    routes[f"orgs/{ORG}/teams/platform/members"] = FAILING
    fake(routes)
    code, ev, _ = run_fetcher("access_review", monkeypatch, tmp_path, **APP_TOKEN)
    operations = [f["operation"] for f in ev["metadata"]["api_failures"]]
    assert code == 1 and not invitation_failed(ev) and len(operations) == 1
    assert ev["metadata"]["pending_invitations_available"] is False


def test_an_owners_personal_token_404_on_invitations_is_unavailable(fake, monkeypatch, tmp_path):
    fake(no_invitations_routes(user="boss"))  # boss is in the role=admin list
    code, ev, _ = run_fetcher("access_review", monkeypatch, tmp_path, **USER_TOKEN)
    assert code == 0 and ev["metadata"]["pending_invitations_available"] is False and not invitation_failed(ev)


@pytest.mark.parametrize("token", [USER_TOKEN, {"GITHUB_TOKEN": "some-other-kind-of-token"}])
def test_a_non_owners_token_404_on_invitations_stays_a_failure(fake, monkeypatch, tmp_path, token):
    # Not measured whether a non-owner gets this 404 on an ordinary organization, so it is not read as "none".
    fake(no_invitations_routes(user="dev"))  # dev is a member, not an owner
    code, ev, _ = run_fetcher("access_review", monkeypatch, tmp_path, **token)
    assert code == 1 and invitation_failed(ev) and ev["metadata"]["pending_invitations_available"] is None


def test_a_token_whose_user_cannot_be_read_stays_a_failure(fake, monkeypatch, tmp_path):
    routes = no_invitations_routes()
    routes["user"] = (403, {"message": "Resource not accessible by personal access token"})
    fake(routes)
    code, ev, _ = run_fetcher("access_review", monkeypatch, tmp_path, **USER_TOKEN)
    assert code == 1 and invitation_failed(ev) and ev["metadata"]["pending_invitations_available"] is None


def test_a_token_with_no_readable_user_route_stays_a_failure(fake, monkeypatch, tmp_path):
    routes = no_invitations_routes()
    routes["user"] = (404, {"message": "Not Found"})
    fake(routes)
    code, ev, _ = run_fetcher("access_review", monkeypatch, tmp_path, **USER_TOKEN)
    assert code == 1 and invitation_failed(ev)


# --- non_user_credentials: scope_to_repositories ---------------------------------------

def scoped_credential_routes(app_visibility="private"):
    """Organization apps, tokens and secrets, some reaching the collected repositories (app, site) and some not."""
    routes = credential_routes()
    o = f"orgs/{ORG}"
    routes[f"{o}/repos"] = [repo("app", visibility=app_visibility), repo("site")]
    routes[f"{o}/actions/secrets"] = lambda q: (200, {"total_count": 4, "secrets": [
        {"name": "FOR_ALL", "updated_at": ago(5), "visibility": "all"},
        {"name": "FOR_PRIVATE", "updated_at": ago(5), "visibility": "private"},
        {"name": "PICKED_IN", "updated_at": ago(5), "visibility": "selected"},
        {"name": "PICKED_OUT", "updated_at": ago(500), "visibility": "selected"}]})
    routes[f"{o}/actions/secrets/PICKED_IN/repositories"] = lambda q: (200, {"total_count": 1, "repositories": [
        {"name": "App"}]})  # matched without regard to case
    routes[f"{o}/actions/secrets/PICKED_OUT/repositories"] = lambda q: (200, {"total_count": 1, "repositories": [
        {"name": "elsewhere"}]})
    grant = {"permissions": {}, "token_expired": False, "token_expires_at": None, "token_last_used_at": ago(200),
             "access_granted_at": ago(300)}
    routes[f"{o}/personal-access-tokens"] = [
        {"id": 5, "owner": {"login": "everywhere"}, "repository_selection": "all", **grant},
        {"id": 6, "owner": {"login": "inside"}, "repository_selection": "subset", **grant},
        {"id": 7, "owner": {"login": "outside"}, "repository_selection": "subset", **grant},
        {"id": 8, "owner": {"login": "norepos"}, "repository_selection": "none", **grant}]
    routes[f"{o}/personal-access-tokens/6/repositories"] = [{"name": "site"}]
    routes[f"{o}/personal-access-tokens/7/repositories"] = [{"name": "elsewhere"}]
    return routes


def scoped_credentials(fake, monkeypatch, tmp_path, routes=None, **env):
    f = fake(routes or scoped_credential_routes())
    code, ev, status = run_fetcher("non_user_credentials", monkeypatch, tmp_path,
                                   GITHUB_SCOPE_TO_REPOSITORIES="true", **env)
    return f, code, ev, status


def test_credential_scope_is_off_by_default_and_reads_no_repository_lists(fake, monkeypatch, tmp_path):
    f = fake(scoped_credential_routes())
    code, ev, _ = run_fetcher("non_user_credentials", monkeypatch, tmp_path)
    m, s = ev["metadata"], ev["summary"]
    assert code == 0 and m["scoped_to_repositories"] is False and m["scope_to_repositories"] is False
    assert (m["apps_left_out"], m["fine_grained_tokens_left_out"], m["organization_secrets_left_out"]) == (0, 0, 0)
    assert len(ev["apps"]) == 2 and len(ev["fine_grained_tokens"]) == 4 and len(ev["organization_actions_secrets"]) == 4
    # No reach is claimed, and none is looked up, when scoping was not asked for.
    assert (s["apps_reach_unknown"], s["fine_grained_tokens_reach_unknown"],
            s["organization_secrets_reach_unknown"]) == (None, None, None)
    assert "reaches_collected_repositories" not in json.dumps(ev)
    assert not any(p.endswith("/repositories") for p, _ in f.calls)
    assert {x["name"]: x["visibility"] for x in ev["organization_actions_secrets"]}["PICKED_OUT"] == "selected"
    assert "org:PICKED_OUT" in s["actions_secrets_older_than_max"]  # unscoped, the old secret is still reported


def test_credential_scope_keeps_what_reaches_the_collected_repositories(fake, monkeypatch, tmp_path):
    _, code, ev, _ = scoped_credentials(fake, monkeypatch, tmp_path)
    m, s = ev["metadata"], ev["summary"]
    assert code == 0 and m["partial_failure"] is False and m["scoped_to_repositories"] is True
    # Apps: one on all repositories reaches them; one on selected repositories cannot be told, so it stays as unknown.
    assert {a["app"]: a["reaches_collected_repositories"] for a in ev["apps"]} == {"ci-bot": True, "reader": None}
    assert m["apps_left_out"] == 0 and s["apps_reach_unknown"] == ["reader"] and s["apps_installed"] == 2
    # Tokens: all repositories and a subset naming a collected one stay; a subset elsewhere and "none" are left out.
    assert {t["owner"]: t["reaches_collected_repositories"] for t in ev["fine_grained_tokens"]} == {
        "everywhere": True, "inside": True}
    assert m["fine_grained_tokens_left_out"] == 2 and s["fine_grained_tokens"] == 2
    assert s["fine_grained_tokens_reach_unknown"] == []
    # Secrets: all, private (app is private) and one selected for app stay; one selected for another repository goes.
    assert {x["name"]: x["reaches_collected_repositories"] for x in ev["organization_actions_secrets"]} == {
        "FOR_ALL": True, "FOR_PRIVATE": True, "PICKED_IN": True}
    assert m["organization_secrets_left_out"] == 1 and s["organization_secrets_reach_unknown"] == []
    assert s["actions_secrets_total"] == 4  # three organization secrets in scope and app's own NEW
    assert s["actions_secrets_older_than_max"] == []  # the old secret is out of scope, so it is not a finding here
    text = json.dumps(ev)
    assert "PICKED_OUT" not in text and '"outside"' not in text and '"norepos"' not in text
    # What is not scoped is untouched: repository sections and organization webhooks.
    assert s["deploy_keys_total"] == 2 and any(h["scope"] == "organization" for h in ev["webhooks"])


@pytest.mark.parametrize("visibility,reach,left_out", [("public", None, 1), ("internal", None, 0), (None, None, 0)])
def test_a_secret_for_private_repositories_is_out_only_when_every_repository_is_public(
        fake, monkeypatch, tmp_path, visibility, reach, left_out):
    routes = scoped_credential_routes(app_visibility=visibility)
    routes[f"orgs/{ORG}/actions/secrets"] = lambda q: (200, {"total_count": 1, "secrets": [
        {"name": "FOR_PRIVATE", "updated_at": ago(5), "visibility": "private"}]})
    _, code, ev, _ = scoped_credentials(fake, monkeypatch, tmp_path, routes)
    kept = {x["name"]: x["reaches_collected_repositories"] for x in ev["organization_actions_secrets"]}
    # Whether "private" covers an internal repository is not measured, and an unreported visibility could be private.
    assert code == 0 and ev["metadata"]["organization_secrets_left_out"] == left_out
    assert kept == ({} if left_out else {"FOR_PRIVATE": reach})
    assert ev["summary"]["organization_secrets_reach_unknown"] == ([] if left_out else ["FOR_PRIVATE"])


def test_an_unread_secret_repository_list_is_unknown_not_out_of_scope(fake, monkeypatch, tmp_path):
    routes = scoped_credential_routes()
    routes[f"orgs/{ORG}/actions/secrets/PICKED_OUT/repositories"] = FAILING
    _, code, ev, status = scoped_credentials(fake, monkeypatch, tmp_path, routes)
    kept = {x["name"]: x["reaches_collected_repositories"] for x in ev["organization_actions_secrets"]}
    assert code == 1 and ev["metadata"]["partial_failure"] is True and "PICKED_OUT" in status["error"]
    assert kept["PICKED_OUT"] is None and ev["metadata"]["organization_secrets_left_out"] == 0
    assert ev["summary"]["organization_secrets_reach_unknown"] == ["PICKED_OUT"]
    assert "org:PICKED_OUT" in ev["summary"]["actions_secrets_older_than_max"]  # kept, so still reported


def test_an_unread_token_repository_list_is_unknown_not_out_of_scope(fake, monkeypatch, tmp_path):
    routes = scoped_credential_routes()
    routes[f"orgs/{ORG}/personal-access-tokens/7/repositories"] = FAILING
    _, code, ev, _ = scoped_credentials(fake, monkeypatch, tmp_path, routes)
    kept = {t["owner"]: t["reaches_collected_repositories"] for t in ev["fine_grained_tokens"]}
    assert code == 1 and ev["metadata"]["partial_failure"] is True
    assert kept == {"everywhere": True, "inside": True, "outside": None}
    assert ev["metadata"]["fine_grained_tokens_left_out"] == 1  # only the token with no repository access
    assert ev["summary"]["fine_grained_tokens_reach_unknown"] == ["7"]


def test_an_unrecognised_selection_or_visibility_is_unknown(fake, monkeypatch, tmp_path):
    routes = scoped_credential_routes()
    o = f"orgs/{ORG}"
    routes[f"{o}/actions/secrets"] = lambda q: (200, {"total_count": 2, "secrets": [
        {"name": "NO_VISIBILITY", "updated_at": ago(5)},
        {"name": "NEW_KIND", "updated_at": ago(5), "visibility": "x"}]})
    routes[f"{o}/personal-access-tokens"] = [{"id": 9, "owner": {"login": "odd"}, "repository_selection": None},
                                             {"owner": {"login": "noid"}, "repository_selection": "subset"}]
    routes[f"{o}/installations"] = lambda q: (200, {"total_count": 1, "installations": [
        {"app_slug": "odd-app", "permissions": {}}]})
    f, code, ev, _ = scoped_credentials(fake, monkeypatch, tmp_path, routes)
    m = ev["metadata"]
    assert code == 0 and (m["apps_left_out"], m["fine_grained_tokens_left_out"],
                          m["organization_secrets_left_out"]) == (0, 0, 0)
    assert all(x["reaches_collected_repositories"] is None
               for x in ev["apps"] + ev["fine_grained_tokens"] + ev["organization_actions_secrets"])
    assert not any("/personal-access-tokens/" in p for p, _ in f.calls)  # no id, no lookup


def test_scope_leaves_an_unread_section_null(fake, monkeypatch, tmp_path):
    routes = scoped_credential_routes()
    routes[f"orgs/{ORG}/actions/secrets"] = FAILING
    routes[f"orgs/{ORG}/installations"] = FAILING
    _, code, ev, _ = scoped_credentials(fake, monkeypatch, tmp_path, routes, GITHUB_TOKEN="github_pat_test")
    m, s = ev["metadata"], ev["summary"]
    assert code == 1 and ev["apps"] is None and ev["organization_actions_secrets"] is None
    assert ev["fine_grained_tokens"] is None  # a personal token cannot list them
    assert (m["apps_left_out"], m["fine_grained_tokens_left_out"], m["organization_secrets_left_out"]) == (
        None, None, None)
    assert (s["apps_reach_unknown"], s["fine_grained_tokens_reach_unknown"],
            s["organization_secrets_reach_unknown"]) == (None, None, None)
    assert s["apps_installed"] is None and s["actions_secrets_total"] is None


def test_credential_scope_follows_the_repository_filter(fake, monkeypatch, tmp_path):
    routes = scoped_credential_routes()
    routes[f"repos/{ORG}/site"] = repo("site")  # the filter looks each named repository up
    _, code, ev, _ = scoped_credentials(fake, monkeypatch, tmp_path, routes, GITHUB_REPOSITORIES="site")
    assert code == 0 and [r["repository"] for r in ev["repositories"]] == ["site"]
    # Only site is collected now: the secret picked for app and the one for private repositories no longer reach it.
    assert [x["name"] for x in ev["organization_actions_secrets"]] == ["FOR_ALL"]
    assert ev["metadata"]["organization_secrets_left_out"] == 3
    assert [t["owner"] for t in ev["fine_grained_tokens"]] == ["everywhere", "inside"]


def confirmed_app_routes():
    """Apps on selected repositories whose reach only the organization can confirm, next to one on all repositories."""
    routes = scoped_credential_routes()
    routes[f"orgs/{ORG}/installations"] = lambda q: (200, {"total_count": 5, "installations": [
        {"app_slug": "ci-bot", "repository_selection": "all", "permissions": {"contents": "write"}},
        {"app_slug": "reader", "repository_selection": "selected", "permissions": {"metadata": "read"}},
        {"app_slug": "collector", "repository_selection": "selected", "permissions": {"metadata": "read"}},
        {"app_slug": "elsewhere-bot", "repository_selection": "selected", "permissions": {"contents": "write"}},
        {"app_slug": "odd-app", "permissions": {}}]})
    return routes


def test_confirmed_apps_are_placed_and_named(fake, monkeypatch, tmp_path):
    _, code, ev, _ = scoped_credentials(fake, monkeypatch, tmp_path, confirmed_app_routes(),
                                        GITHUB_APPS_CONFIRMED_REACHING="Collector",
                                        GITHUB_APPS_CONFIRMED_NOT_REACHING="ELSEWHERE-BOT")
    m, s = ev["metadata"], ev["summary"]
    assert code == 0 and m["partial_failure"] is False
    kept = {a["app"]: (a["reaches_collected_repositories"], a["reach_source"]) for a in ev["apps"]}
    assert kept == {"ci-bot": (True, "github"), "reader": (None, None),
                    "collector": (True, "organization_confirmation"), "odd-app": (None, None)}
    assert m["apps_left_out"] == 1 and m["apps_left_out_by_confirmation"] == ["elsewhere-bot"]
    assert s["apps_reach_confirmed_by_organization"] == ["collector"]
    assert s["apps_reach_unknown"] == ["odd-app", "reader"] and s["apps_installed"] == 4
    assert "elsewhere-bot" not in s["apps_with_write"]
    assert m["apps_confirmed_unmatched"] == [] and m["apps_confirmation_contradicted"] == []
    assert "organization's confirmation" in m["apps_confirmation_note"]


def test_a_confirmation_never_overrides_github(fake, monkeypatch, tmp_path):
    _, code, ev, _ = scoped_credentials(fake, monkeypatch, tmp_path, confirmed_app_routes(),
                                        GITHUB_APPS_CONFIRMED_NOT_REACHING="ci-bot,odd-app,gone-app")
    m = ev["metadata"]
    kept = {a["app"]: (a["reaches_collected_repositories"], a["reach_source"]) for a in ev["apps"]}
    # GitHub shows ci-bot on all repositories, so it stays; odd-app's selection was not named, so it stays unknown.
    assert code == 0 and kept["ci-bot"] == (True, "github") and kept["odd-app"] == (None, None)
    assert m["apps_left_out"] == 0 and m["apps_left_out_by_confirmation"] == []
    assert m["apps_confirmation_contradicted"] == ["ci-bot"] and m["apps_confirmed_unmatched"] == ["gone-app"]


def test_without_confirmations_nothing_is_claimed(fake, monkeypatch, tmp_path):
    _, code, ev, _ = scoped_credentials(fake, monkeypatch, tmp_path, confirmed_app_routes())
    m, s = ev["metadata"], ev["summary"]
    assert code == 0 and m["apps_left_out"] == 0 and m["apps_left_out_by_confirmation"] == []
    assert s["apps_reach_confirmed_by_organization"] == [] and "apps_confirmation_note" not in m
    assert s["apps_reach_unknown"] == ["collector", "elsewhere-bot", "odd-app", "reader"]


def test_unscoped_runs_carry_no_confirmation_fields(fake, monkeypatch, tmp_path):
    fake(confirmed_app_routes())
    code, ev, _ = run_fetcher("non_user_credentials", monkeypatch, tmp_path)
    m = ev["metadata"]
    assert code == 0 and ev["summary"]["apps_reach_confirmed_by_organization"] is None
    assert (m["apps_left_out_by_confirmation"], m["apps_confirmed_unmatched"],
            m["apps_confirmation_contradicted"]) == (None, None, None)
    assert "reach_source" not in json.dumps(ev["apps"])


@pytest.mark.parametrize("env,needle", [
    ({"GITHUB_APPS_CONFIRMED_REACHING": "reader"}, "scope_to_repositories"),
    ({"GITHUB_SCOPE_TO_REPOSITORIES": "true", "GITHUB_APPS_CONFIRMED_REACHING": "Reader",
      "GITHUB_APPS_CONFIRMED_NOT_REACHING": "reader"}, "both")])
def test_conflicting_confirmations_are_bad_config(fake, monkeypatch, tmp_path, env, needle):
    f = fake(confirmed_app_routes())
    with pytest.raises(StopIteration):  # no evidence file: the run stops before collecting anything
        run_fetcher("non_user_credentials", monkeypatch, tmp_path, **env)
    status = json.loads((tmp_path / "status.json").read_text())
    assert status["code"] == "bad_config" and needle in status["error"]
    assert f.calls == []  # checked before the first API call, like a bad boolean value


def test_confirmations_with_an_unread_app_list_stay_null(fake, monkeypatch, tmp_path):
    routes = confirmed_app_routes()
    routes[f"orgs/{ORG}/installations"] = FAILING
    _, code, ev, _ = scoped_credentials(fake, monkeypatch, tmp_path, routes,
                                        GITHUB_APPS_CONFIRMED_NOT_REACHING="elsewhere-bot")
    m = ev["metadata"]
    assert code == 1 and m["partial_failure"] is True and ev["apps"] is None and m["apps_left_out"] is None
    assert (m["apps_left_out_by_confirmation"], m["apps_confirmed_unmatched"],
            m["apps_confirmation_contradicted"]) == (None, None, None)
    assert ev["summary"]["apps_reach_confirmed_by_organization"] is None


# --- workflow_runs: scheduled runs and include_actors -----------------------------------

def scheduled(id_, days_ago, attempt=1, triggering="cron-editor", **kw):
    """A scheduled run as GitHub reports it: its actor is whoever last changed the schedule."""
    return {**wf_run(id_, days_ago, attempt=attempt, **kw), "event": "schedule", "actor": {"login": "cron-editor"},
            "triggering_actor": {"login": triggering}}


def test_a_scheduled_run_is_not_credited_to_whoever_edited_the_schedule(fake, monkeypatch, tmp_path):
    fake(runs_routes({"app": [scheduled(3, 1), scheduled(2, 2, attempt=2, triggering="rerunner"), wf_run(1, 3)]}))
    code, ev, _ = run_fetcher("workflow_runs", monkeypatch, tmp_path)
    by = {r["id"]: r for r in ev["repositories"][0]["runs"]}
    assert code == 0 and ev["summary"]["runs_scheduled"] == 2
    assert (by[3]["event"], by[3]["actor"], by[3]["triggering_actor"]) == ("schedule", None, None)
    # A person re-ran run 2: that person is kept, the schedule's editor is not.
    assert (by[2]["actor"], by[2]["triggering_actor"]) == (None, "rerunner")
    assert (by[1]["actor"], by[1]["triggering_actor"]) == ("dev", "dev")  # a pushed run is unchanged
    assert "cron-editor" not in json.dumps(ev)
    assert "schedule" in ev["metadata"]["scheduled_runs_actor_note"]
    assert by[3]["created_at"] == ago(1) and by[3]["conclusion"] == "success"  # when it ran and how it ended stay


def test_no_scheduled_runs_no_note(fake, monkeypatch, tmp_path):
    fake(runs_routes({"app": [wf_run(1, 1)]}))
    _, ev, _ = run_fetcher("workflow_runs", monkeypatch, tmp_path)
    assert ev["summary"]["runs_scheduled"] == 0 and "scheduled_runs_actor_note" not in ev["metadata"]
    assert ev["metadata"]["include_actors"] is True


def test_actors_can_be_left_out(fake, monkeypatch, tmp_path):
    runs = {"app": [scheduled(3, 1, attempt=2, triggering="rerunner"), wf_run(2, 1, conclusion="failure"),
                    wf_run(1, 2)]}
    fake(runs_routes(runs))
    code, ev, _ = run_fetcher("workflow_runs", monkeypatch, tmp_path, GITHUB_WORKFLOW_RUNS_INCLUDE_ACTORS="false")
    rows = ev["repositories"][0]["runs"]
    assert code == 0 and all("actor" not in x and "triggering_actor" not in x for x in rows)
    text = json.dumps(ev)
    assert '"dev"' not in text and "rerunner" not in text and "cron-editor" not in text
    assert ev["metadata"]["include_actors"] is False and "scheduled_runs_actor_note" not in ev["metadata"]
    # Everything that does not name a person still holds.
    s = ev["summary"]
    assert s["runs_total"] == 3 and s["runs_scheduled"] == 1 and s["runs_rerun"] == 1
    assert s["default_branch_runs_failed"] == 1 and all(x["created_at"] and x["head_sha"] for x in rows)


def test_actors_and_branch_names_can_both_be_left_out(fake, monkeypatch, tmp_path):
    fake(runs_routes({"app": [wf_run(2, 1, branch="feature-secret-name"), scheduled(1, 1)]}))
    code, ev, _ = run_fetcher("workflow_runs", monkeypatch, tmp_path, GITHUB_WORKFLOW_RUNS_INCLUDE_ACTORS="false",
                              GITHUB_WORKFLOW_RUNS_INCLUDE_BRANCH_NAMES="false")
    rows = ev["repositories"][0]["runs"]
    assert code == 0 and all(not {"actor", "triggering_actor", "head_branch"} & set(x) for x in rows)
    assert "feature-secret-name" not in json.dumps(ev) and ev["summary"]["runs_scheduled"] == 1


@pytest.mark.parametrize("fetcher,var", [("workflow_runs", "GITHUB_WORKFLOW_RUNS_INCLUDE_ACTORS"),
                                         ("non_user_credentials", "GITHUB_SCOPE_TO_REPOSITORIES")])
def test_a_bad_value_for_a_new_option_is_bad_config(fake, monkeypatch, tmp_path, fetcher, var):
    f = fake(scoped_credential_routes())
    monkeypatch.setenv("GITHUB_ORG", ORG)
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    monkeypatch.setenv("GITHUB_API_URL", API)
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    monkeypatch.setenv(var, "maybe")
    m = MODS[fetcher]
    assert gc.run(m.NAME, m.collect, m.CONFIG) == 1
    assert "bad_config" in (tmp_path / "status.json").read_text() and f.calls == []


def test_scope_without_secrets_read_reads_no_secret_repository_lists(fake, monkeypatch, tmp_path):
    routes = scoped_credential_routes()
    routes[f"orgs/{ORG}/actions/secrets"] = _secrets_denied("organization_secrets=read")
    routes[f"repos/{ORG}/app/actions/secrets"] = _secrets_denied("secrets=read")
    routes[f"repos/{ORG}/site/actions/secrets"] = _secrets_denied("secrets=read")
    f, code, ev, status = scoped_credentials(fake, monkeypatch, tmp_path, routes)
    m, s = ev["metadata"], ev["summary"]
    assert code == 0 and status is None and m["api_failures"] == []
    # The organization secrets were not read, so nothing about them is scoped, counted or looked up.
    assert ev["organization_actions_secrets"] is None and m["organization_secrets_left_out"] is None
    assert s["organization_secrets_reach_unknown"] is None
    assert not any("/actions/secrets/" in p for p, _ in f.calls)
    assert s["actions_secrets_total"] is None and s["actions_secrets_older_than_max"] is None
    assert m["actions_secrets_readable"] is False and "no read access" in m["actions_secrets_unreadable_because"]
    # Apps and tokens are scoped as before.
    assert m["fine_grained_tokens_left_out"] == 2 and s["apps_reach_unknown"] == ["reader"]


def test_scoped_secret_totals_count_only_the_secrets_in_scope(fake, monkeypatch, tmp_path):
    _, code, ev, _ = scoped_credentials(fake, monkeypatch, tmp_path)
    s, m = ev["summary"], ev["metadata"]
    # Three organization secrets reach the collected repositories (PICKED_OUT does not) plus app's own one.
    assert code == 0 and s["actions_secrets_total"] == 4 and m["organization_secrets_left_out"] == 1
    assert "org:PICKED_OUT" not in s["actions_secrets_older_than_max"] and m["actions_secrets_readable"] is True
