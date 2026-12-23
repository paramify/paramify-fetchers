"""Why a fetcher failed, in plain words, and what to do about it.

Rules over the error text, its code and its type: an AWS AccessDenied names the missing action, region and role; a
401 or 403 names the scope; a missing variable is named. Pure, so a front end only shows the result.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional, Tuple


@dataclass(frozen=True)
class Diagnosis:
    """What happened and the likely fix. `terms` are the words worth picking out: an IAM action, a scope, a variable."""

    kind: str  # aws_access_denied | auth_scope | auth_denied | auth_failed | missing_credentials
    #            | timeout | network | rate_limited | bad_config | unknown
    what: str
    fix: str
    terms: Tuple[str, ...] = ()


_AWS_DENIED = re.compile(
    r"AccessDenied|UnauthorizedOperation|AuthorizationError|not authorized to perform", re.I)
_AWS_ACTION = re.compile(r"perform:\s*([a-z0-9-]+:[A-Za-z0-9*]+)")
_AWS_OPERATION = re.compile(r"calling the (\w+) operation")
_AWS_REGION = re.compile(r"\b((?:us|eu|ap|sa|ca|me|af|il|mx)(?:-gov|-iso[a-z]?)?-[a-z]+-\d)\b")
_AWS_PRINCIPAL = re.compile(r"(?:assumed-role|role|user)/([A-Za-z0-9+=,.@_-]+)")
_HTTP_STATUS = re.compile(r"(?:\bHTTP(?:/[\d.]+)?\s*|\bstatus(?:[ _]code)?\W{0,3}|\breturned\s+|\bcode\W{1,2}|\berror\W{1,2})(401|403)\b"
                          r"|\b(401|403)\b(?=\W{0,3}(?:Client Error|Unauthori[sz]ed|Forbidden)|:)", re.I)
_SCOPE = re.compile(
    r"\b(okta\.[a-zA-Z]+\.(?:read|manage))\b"            # Okta OAuth scopes
    r"|\bscopes?(?:\s*[:=]\s*|\s+)['\"]([A-Za-z][\w.:/-]{2,})"  # "missing scope 'x'"
    r"|\bscopes?\s*[:=]\s*([A-Za-z][\w.:/-]{2,})"         # "scope: x"
    r"|\b(read:[a-z_]+|admin:[a-z_]+|repo)\b(?= scope)"   # GitHub "read:org scope"
)
_ENV_VAR = re.compile(
    r"env(?:ironment)? var(?:iable)?\s*'?\"?([A-Z][A-Z0-9_]{2,})"
    r"|\b([A-Z][A-Z0-9]*_[A-Z0-9_]+)\b(?:\s+is)?\s+(?:not set|unset|missing|empty)"
)
_MISSING_CREDS = re.compile(
    r"Unable to locate credentials|NoCredentialsError|no credentials|credentials? (?:not|were not) found"
    r"|is unset or empty|not set in the (?:runner's )?environment|missing required secret", re.I)
_BAD_CREDS = re.compile(
    r"InvalidClientTokenId|UnrecognizedClientException|SignatureDoesNotMatch|ExpiredToken"
    r"|invalid[_ ](?:token|credentials|client)|Bad credentials|authentication failed", re.I)
_TIMEOUT = re.compile(r"timed? ?out|timeout|deadline exceeded", re.I)
_NETWORK = re.compile(
    r"Could not connect|Connection (?:refused|reset|aborted)|Name or service not known"
    r"|nodename nor servname|getaddrinfo|Temporary failure in name resolution|Max retries exceeded"
    r"|ConnectionError|Network is unreachable|No route to host|certificate verify failed|SSLError", re.I)
_HOST = re.compile(r"host='([^']+)'|https?://([^/\s:'\"]+)")
_RATE = re.compile(r"\b429\b|Too Many Requests|Throttl|rate.?limit", re.I)


def _first(pattern: re.Pattern, text: str) -> Optional[str]:
    m = pattern.search(text)
    if not m:
        return None
    return next((g for g in m.groups() if g), None) if m.groups() else m.group(0)

_EXPIRED_LOGIN = re.compile(r"session has expired|sso session .* (?:is )?expired|ExpiredToken|token included in the "
                            r"request is expired|Error loading SSO Token|az login|gcloud auth (?:application-default )?login", re.I)
_NO_PROFILE = re.compile(r"config profile \(([^)]+)\) could not be found")
_NO_PROGRAM = re.compile(r"No such file or directory: '([\w-]+)'|(?:^|: )([\w.-]+): command not found")


def classify(
    error: Optional[str],
    error_code: Optional[str] = None,
    error_type: Optional[str] = None,
    *,
    tool: str = "The service",
    target: Optional[Mapping[str, Any]] = None,
    exit_code: Optional[int] = None,
    secret_envs: Iterable[str] = (),
) -> Diagnosis:
    """The likely cause and fix for one failure, in a sentence or two each. `tool` is the tool's display name."""
    text = " ".join(str(error or "").split())
    code = (error_code or "").lower()
    etype = error_type or ""
    both = f"{etype} {text}"
    plat = tool
    region = (target or {}).get("region") if isinstance(target, Mapping) else None

    # AWS: a named action refused for a named principal.
    if _AWS_DENIED.search(both) and (plat == "AWS" or "arn:aws" in text or _AWS_ACTION.search(text)):
        action = _first(_AWS_ACTION, text)
        op = _first(_AWS_OPERATION, text)
        region = _first(_AWS_REGION, text.split("perform:")[-1]) or region
        role = _first(_AWS_PRINCIPAL, text) or "the fetcher's IAM role"
        where = f" in {region}" if region else ""
        call = op or (action.split(":")[1] if action else "an API")
        terms = tuple(t for t in (action, None if role.startswith("the ") else role, region) if t)
        if "service control policy" in text.lower():
            what = f"AWS refused {call}{where}: an organization SCP denies {action or 'it'}."
            fix = (f"Ask your AWS organization admin to allow {action or 'the action'}{where} "
                   f"for {role} in the SCP, then run again.")
        elif "permissions boundary" in text.lower():
            what = f"AWS refused {call}{where}: the permissions boundary on {role} blocks it."
            fix = f"Allow {action or 'the action'} in the boundary on {role}, then run again."
        else:
            subject = role if role.startswith("the ") else f"the {role} role"
            what = (f"AWS refused {call}{where}. {subject[0].upper() + subject[1:]} isn't allowed "
                    f"{action or 'that action'}{' there' if region else ''}, so "
                    f"{'that region' if region else 'that part'} wasn't collected.")
            fix = f"Add {action or 'the missing action'} to {subject}{' for ' + region if region else ''}, then run again."
        return Diagnosis("aws_access_denied", what, fix, terms)

    # The login or the program on this computer, before any API was asked.
    if _EXPIRED_LOGIN.search(text):
        profile = (target or {}).get("profile") if isinstance(target, Mapping) else None
        command = f"aws login{f' --profile {profile}' if profile else ''}" if plat == "AWS" else ""
        return Diagnosis("login_expired", f"Your {plat} login has expired.",
                         f"Sign in again{f' with `{command}`' if command else ''} in another terminal, then retry.",
                         (command,) if command else ())
    if profile := _first(_NO_PROFILE, text):
        return Diagnosis("bad_config", f"This computer has no AWS profile called {profile}.",
                         "Run `aws configure list-profiles` to see the ones it has, and change it on the Set up tab.", (profile,))
    if program := _first(_NO_PROGRAM, text):
        return Diagnosis("not_installed", f"{program} isn't installed on this computer.",
                         f"Install {program}, then run again.", (program,))

    # Credentials that are there but wrong.
    if _BAD_CREDS.search(both) or code == "auth_failed" or _status(text, etype) == "401":
        envs = [e for e in secret_envs if e]
        where = f" in {envs[0]}" if envs else ""
        what = f"{plat} didn't accept the credentials. The key or token is wrong, expired or revoked."
        fix = f"Create a new one, save it{where}, and run again."
        return Diagnosis("auth_failed", what, fix, tuple(envs[:1]))

    # Missing credentials / env vars.
    var = _first(_ENV_VAR, text)
    if _MISSING_CREDS.search(text) or (var and re.search(r"not set|unset|missing|empty", text)):
        if var:
            what = f"The fetcher had no credentials: {var} isn't set."
            fix = "Add it on the Set up tab, then run again."
            return Diagnosis("missing_credentials", what, fix, (var,))
        what = f"The fetcher couldn't find any {plat} credentials to sign in with."
        fix = "Set the secrets this fetcher lists (or a profile / role it can use), then run again."
        return Diagnosis("missing_credentials", what, fix)

    # 403 / not authorized, with or without a named scope.
    status = _status(text, etype)
    if status == "403" or code == "not_authorized":
        scope = _first(_SCOPE, text)
        op = _first(re.compile(r"\b((?:GET|POST|PUT|PATCH|DELETE) /\S+)"), text)
        on = f" for {op}" if op else ""
        if scope:
            what = (f"{plat} refused the request{on} (HTTP 403). "
                    f"The credentials work, but they don't have {scope}.")
            fix = f"Give the token (or the role it runs as) the {scope} scope, then run again."
            return Diagnosis("auth_scope", what, fix, (scope,))
        what = f"{plat} refused the request{on} (HTTP 403). The credentials work but aren't allowed to do this."
        fix = f"Give the account read access to this in {plat}, then run again."
        return Diagnosis("auth_denied", what, fix)

    if exit_code == 124 or code == "timeout" or _TIMEOUT.search(text):
        host = _first(_HOST, text)
        what = (f"A request to {host} took too long and was cut off." if host
                else "The fetcher ran out of time before it finished.")
        fix = ("Run again. If it keeps happening, check the network path to the service, "
               "or give the fetcher a longer timeout.")
        return Diagnosis("timeout", what, fix, (host,) if host else ())

    if _NETWORK.search(text) or code == "target_unreachable":
        host = _first(_HOST, text)
        if re.search(r"certificate verify failed|SSLError", text, re.I):
            what = f"The connection to {host or plat} failed its TLS check."
            fix = ("If a proxy inspects TLS here, point REQUESTS_CA_BUNDLE at its CA bundle, "
                   "then run again.")
            return Diagnosis("network", what, fix, ("REQUESTS_CA_BUNDLE",))
        what = f"The fetcher couldn't reach {host or plat}."
        fix = "Check the URL, and that this machine can reach it (VPN, proxy, firewall), then run again."
        return Diagnosis("network", what, fix, (host,) if host else ())

    if _RATE.search(both) or code == "rate_limited":
        what = f"{plat} asked the fetcher to slow down (rate limited)."
        fix = "Wait a few minutes and run again, or run fewer targets at once."
        return Diagnosis("rate_limited", what, fix)

    if code == "bad_config":
        what = "The fetcher's settings are wrong or incomplete, so it stopped before collecting."
        fix = "Check its settings against the error below, then run again."
        return Diagnosis("bad_config", what, fix)

    what = "The fetcher stopped with an error we don't have a plain-words explanation for yet."
    fix = "Read the error below and the full log."
    return Diagnosis("unknown", what, fix)


def _status(text: str, etype: str) -> Optional[str]:
    m = re.search(r"HTTP\s*(\d{3})", etype)
    if m and m.group(1) in ("401", "403"):
        return m.group(1)
    return _first(_HTTP_STATUS, text)
