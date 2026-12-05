"""Optional read-only Linear issue lookup for GitHub change records."""

from urllib.parse import urlsplit
from uuid import UUID

import requests

LINEAR_API_URL = "https://api.linear.app/graphql"
ISSUE_QUERY = "query VerifyIssue($id: String!) { issue(id: $id) { id identifier url } }"
MAX_LINEAR_LOOKUPS = 200


def unverified(reason):
    return {"status": "unverified", "reason": reason}


class LinearLookup:
    """Verify only the configured workspace and cache each result for this run."""

    def __init__(self, workspace, token):
        self.workspace = workspace.casefold()
        self.token = token
        self.cache = {}
        self.stop_reason = None

    def check(self, identifier, linked_workspaces):
        if linked_workspaces != {self.workspace}:
            return unverified("linear_workspace_mismatch")
        if not self.token:
            return unverified("linear_lookup_not_configured")
        if identifier not in self.cache:
            if self.stop_reason:
                return unverified(self.stop_reason)
            if len(self.cache) >= MAX_LINEAR_LOOKUPS:
                return unverified("lookup_limit_reached")
            self.cache[identifier] = self._lookup(identifier)
        return self.cache[identifier]

    def _lookup(self, identifier):
        try:
            response = requests.post(
                LINEAR_API_URL,
                headers={"Authorization": f"Bearer {self.token}"},
                json={"query": ISSUE_QUERY, "variables": {"id": identifier}},
                timeout=(3.05, 5),
                allow_redirects=False,
            )
            if response.status_code in (401, 429):
                self.stop_reason = "lookup_failed" if response.status_code == 429 else "lookup_denied"
                return unverified(self.stop_reason)
            if response.status_code == 403:
                return unverified("lookup_denied")
            if response.status_code != 200:
                return unverified("lookup_failed")
            payload = response.json()
        except (requests.RequestException, ValueError):
            return unverified("lookup_failed")

        if not isinstance(payload, dict) or payload.get("errors"):
            return unverified("lookup_failed")
        data = payload.get("data")
        issue = data.get("issue") if isinstance(data, dict) else None
        if not isinstance(issue, dict) or issue.get("identifier") != identifier:
            return unverified("linear_issue_unconfirmed")

        issue_id, url = issue.get("id"), issue.get("url")
        if not isinstance(issue_id, str) or not isinstance(url, str):
            return unverified("linear_issue_unconfirmed")
        try:
            UUID(issue_id)
            parsed = urlsplit(url)
        except ValueError:
            return unverified("linear_issue_unconfirmed")
        parts = parsed.path.lstrip("/").split("/")
        if parsed.scheme != "https" or parsed.netloc != "linear.app" or parts[:3] != [self.workspace, "issue", identifier]:
            return unverified("linear_workspace_mismatch")
        return {"status": "verified", "linear_issue_id": issue_id, "url": url}
