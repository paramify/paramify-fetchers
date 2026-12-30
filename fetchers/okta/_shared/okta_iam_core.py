#!/usr/bin/env python3
"""
Okta IAM Evidence Fetcher

Based on Official Okta API Documentation:
https://developer.okta.com/docs/api/

API Version: v1
URL Format: https://{yourOktaDomain}/api/v1/{endpoint}
Authentication: SSWS {api_token}

Extracts IAM evidence from Okta. Each collector below backs one fetcher in
fetchers/okta/; which KSI that evidence maps to is declared in that fetcher's
fetcher.yaml, not here.

Environment variables required:
- OKTA_API_TOKEN: Your Okta API token
- OKTA_ORG_URL: Your Okta org URL (e.g., https://yourorg.okta.com)

Usage:
    python okta_iam_core.py --check-only
    (Or use the dedicated wrapper scripts, e.g. python okta_phishing_resistant_mfa.py)
"""

import functools
import json
import math
import os
import sys
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    Iterator,
    List,
    Mapping,
    Optional,
    Tuple,
)

import requests
from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
from fetcher_status import error_text  # noqa: E402

# Load environment variables from .env file
# Try multiple strategies to find and load .env file
env_loaded = False

# Strategy 1: Try to find .env relative to script location
try:
    script_path = Path(__file__).resolve()
    script_dir = script_path.parent
    project_root = script_dir.parent.parent  # Go up from fetchers/okta/ to project root
    env_path = project_root / '.env'
    if env_path.exists():
        load_dotenv(dotenv_path=env_path, override=False)
        env_loaded = True
except (NameError, AttributeError):
    # __file__ might not be defined in some contexts
    pass

# Strategy 2: Try current working directory
if not env_loaded:
    cwd_env = Path.cwd() / '.env'
    if cwd_env.exists():
        load_dotenv(dotenv_path=cwd_env, override=False)
        env_loaded = True

# Strategy 3: Auto-discovery (searches up from current directory)
if not env_loaded:
    load_dotenv(override=False)

# Final verification - if still using placeholder, try one more time from explicit paths
loaded_org_url = os.getenv("OKTA_ORG_URL", "")
if not loaded_org_url or loaded_org_url == "https://yourorg.okta.com" or loaded_org_url.strip() == "":
    # Try explicit paths
    possible_paths = [
        Path.cwd() / '.env',
        Path.cwd().parent / '.env',
        Path.home() / '.env',
    ]
    for env_file in possible_paths:
        if env_file.exists():
            load_dotenv(dotenv_path=env_file, override=False)
            if os.getenv("OKTA_ORG_URL", "") and os.getenv("OKTA_ORG_URL", "") != "https://yourorg.okta.com":
                break


# =========================================================================
# FIDO2/WebAuthn AAGUID to Model Name Lookup
# AAGUIDs are unique identifiers for specific authenticator models
# Reference: https://fidoalliance.org/metadata/
# =========================================================================
AAGUID_MODEL_NAMES = {
    # YubiKey 5 FIPS Series
    "73bb0cd4-e502-49b8-9c6f-b59445bf720b": "YubiKey 5 FIPS Series",
    "c1f9a0bc-1dd2-404a-b27f-8e29047a43fd": "YubiKey 5Ci FIPS",
    "5b0e46ba-db02-44ac-b979-ca9b84f5e335": "YubiKey Bio FIPS",
    "62e54e98-c209-4df3-b692-de71bb6a8528": "YubiKey 5 NFC FIPS",
    "ee882879-721c-4913-9775-3dfcce97072a": "YubiKey 5 Nano FIPS",
    "a4e9fc6d-4cbe-4758-b8ba-37598bb5bbaa": "YubiKey 5C FIPS",
    "c5ef55ff-ad9a-4b9f-b580-adebafe026d0": "YubiKey 5C Nano FIPS",
    "d8522d9f-575b-4866-88a9-ba99fa02f35b": "YubiKey 5C NFC FIPS",
    
    # YubiKey 5 Series (non-FIPS)
    "85203421-48f9-4355-9bc8-8a53846e5083": "YubiKey 5 Series",
    "2fc0579f-8113-47ea-b116-bb5a8db9202a": "YubiKey 5 NFC",
    "cb69481e-8ff7-4039-93ec-0a2729a154a8": "YubiKey 5C",
    "c5ef55ff-ad9a-4b9f-b580-adebafe026d0": "YubiKey 5C Nano",
    "fa2b99dc-9e39-4257-8f92-4a30d23c4118": "YubiKey 5 Nano",
    "ee882879-721c-4913-9775-3dfcce97072a": "YubiKey 5Ci",
    "f8a011f3-8c0a-4d15-8006-17111f9edc7d": "YubiKey Bio Series",
    "d8522d9f-575b-4866-88a9-ba99fa02f35b": "YubiKey 5C NFC",
    "b92c3f9a-c014-4056-887f-140a2501163b": "YubiKey 5C Nano",
    
    # YubiKey Bio Series
    "d8522d9f-575b-4866-88a9-ba99fa02f35b": "YubiKey Bio - FIDO Edition",
    "6d44ba9b-f6ec-2e49-b930-0c8fe920cb73": "YubiKey Bio - Multi-protocol Edition",
    
    # Security Key by Yubico
    "149a2021-8ef6-4133-96b8-81f8d5b7f1f5": "Security Key NFC by Yubico",
    "a4e9fc6d-4cbe-4758-b8ba-37598bb5bbaa": "Security Key by Yubico",
    
    # Google Titan
    "42b4fb4a-2866-43b2-9bf7-6c6669c2e5d3": "Google Titan Security Key",
    
    # Windows Hello
    "08987058-cadc-4b81-b6e1-30de50dcbe96": "Windows Hello Hardware Authenticator",
    "6028b017-b1d4-4c02-b4b3-afcdafc96bb2": "Windows Hello Software Authenticator",
    "9ddd1817-af5a-4672-a2b9-3e3dd95000a9": "Windows Hello VBS Hardware Authenticator",
    
    # Apple
    "dd4ec289-e01d-41c9-bb89-70fa845d4bf2": "Apple Touch ID / Face ID",
    "531126d6-e717-415c-9320-3d9aa6981239": "Apple Passkey",
    
    # Feitian
    "3e22415d-7fdf-4ea4-8a0c-dd60c4249b9d": "Feitian ePass FIDO2 Authenticator",
    "833b721a-ff5f-4d00-bb2e-bdda3ec01e29": "Feitian BioPass FIDO2 Authenticator",
}


def lookup_aaguid_model_name(aaguid: str) -> str:
    """Look up the human-readable model name for an AAGUID."""
    return AAGUID_MODEL_NAMES.get(aaguid, f"Unknown Model ({aaguid})")


def account_list_from_env(var_name: str) -> List[str]:
    """Read a comma- or newline-separated list of Okta logins/emails from an env var.

    Some collectors accept an explicit list of accounts to treat as service
    accounts or Super Admins, for tenants whose Okta configuration does not make
    that discoverable on its own (no userType=Service, admin role granted outside
    a group, and so on). Those lists are tenant-specific, so they are configured
    per run and never hardcoded here. Empty is the correct default -- the
    name-independent detection methods stand on their own.

    Returns the entries lowercased, ready to compare against a profile's
    email/login.
    """
    raw = os.getenv(var_name, "")
    return [entry.strip().lower() for entry in raw.replace("\n", ",").split(",") if entry.strip()]


# Okta's "Feature not enabled" error (HTTP 401): the org lacks the feature, which is not a failed call.
# https://developer.okta.com/docs/reference/error-codes/
FEATURE_NOT_ENABLED = "E0000015"
RATE_LIMIT_RETRIES = 1
MAX_RATE_LIMIT_WAIT = 60.0
DEFAULT_RATE_LIMIT_WAIT = 5.0
DEFAULT_MAX_PAGES = 100
# Under the passwordless fetcher's 3,600 s runtime.timeout, so a run that stops reading factors still writes evidence.
DEFAULT_FACTOR_READ_BUDGET = 3000
# Factor reads in flight at once. Okta's org-wide concurrency limit (75 on Workforce) is shared with every other
# integration: https://developer.okta.com/docs/reference/rl2-concurrency/
DEFAULT_FACTOR_READ_WORKERS = 4
MAX_FACTOR_READ_WORKERS = 16
# Okta's rate-limit counters typically reset every 60 seconds: https://developer.okta.com/docs/reference/rate-limits/
RATE_LIMIT_WINDOW = 60.0
# Phishing-resistant factor types: Passkey (FIDO2 WebAuthn) and U2F keys. One-time codes (token:hotp too) are phishable.
PHISHING_RESISTANT_FACTOR_TYPES = ("webauthn", "u2f")
# Spacing after a 429 that names no limit (a concurrency 429 sends X-Rate-Limit-Limit: 0).
RESUME_SPACING = 1.0


class BadConfig(RuntimeError):
    """A setting the fetcher can't use. The wrappers report it as bad_config before any call."""


def whole_number_from_env(name: str, default: int, setting: str) -> int:
    """A whole number of at least 1 from the environment variable `name` (config key `setting`); `default` when unset."""
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise BadConfig(f"{setting} ({name}) must be a whole number (got {raw!r})") from None
    if value < 1:
        raise BadConfig(f"{setting} ({name}) must be at least 1 (got {value})")
    return value


def max_pages_from_env() -> int:
    """OKTA_MAX_PAGES, the page cap for every list: a whole number of at least 1, 100 when unset."""
    return whole_number_from_env("OKTA_MAX_PAGES", DEFAULT_MAX_PAGES, "max_pages")


def factor_read_workers_from_env() -> int:
    """OKTA_FACTOR_READ_WORKERS, the factor reads in flight at once: 1 to 16, 4 when unset."""
    workers = whole_number_from_env("OKTA_FACTOR_READ_WORKERS", DEFAULT_FACTOR_READ_WORKERS, "factor_read_workers")
    if workers > MAX_FACTOR_READ_WORKERS:
        raise BadConfig(f"factor_read_workers (OKTA_FACTOR_READ_WORKERS) must be at most {MAX_FACTOR_READ_WORKERS} "
                        f"(got {workers}): Okta's concurrency limit is shared by the whole org")
    return workers


def factor_read_settings_from_env() -> Tuple[int, int]:
    """Passwordless authentication's factor-read settings: (budget in seconds, workers)."""
    budget = whole_number_from_env("OKTA_FACTOR_READ_BUDGET_SECONDS", DEFAULT_FACTOR_READ_BUDGET,
                                   "factor_read_budget_seconds")
    return budget, factor_read_workers_from_env()


class _Unread:
    """Marks what a read that recorded a failure returned: not the whole answer, so a count from it is unknown."""


class PartialList(_Unread, list):
    pass


class PartialDict(_Unread, dict):
    pass


def unread(*sources: Any) -> bool:
    """Whether any source is a read that recorded a failure, or a True "a read failed" flag."""
    return any(source is True or isinstance(source, _Unread) for source in sources)


def known(value: Any, *sources: Any) -> Any:
    """The value, or None when it comes from a read that recorded a failure: an unknown count reads as null, not 0."""
    return None if unread(*sources) else value


def kept(rows: Any, limit: Optional[int] = None) -> Any:
    """The first `limit` rows (all when None), or None when they come from a read that recorded a failure."""
    return None if unread(rows) else list(rows[:limit])


def percentage(part: Any, whole: Any, digits: int = 1) -> Any:
    """part / whole as a percentage; None when either is unknown, 0 when whole is 0."""
    if part is None or whole is None:
        return None
    return round(part / whole * 100, digits) if whole > 0 else 0


def okta_error(response: requests.Response) -> Dict[str, str]:
    """errorCode and errorSummary from an Okta error body, when it has them."""
    try:
        body = response.json()
    except ValueError:
        return {}
    if not isinstance(body, dict):
        return {}
    return {key: str(body[key]) for key in ("errorCode", "errorSummary") if body.get(key)}


def rate_limit_wait(response: requests.Response) -> float:
    """Seconds to wait after a 429: Retry-After if sent, else until X-Rate-Limit-Reset (epoch seconds)."""
    headers: Mapping[str, str] = response.headers or {}
    for name in ("Retry-After", "X-Rate-Limit-Reset"):
        value = headers.get(name)
        if value is None:
            continue
        try:
            seconds = float(value) if name == "Retry-After" else float(value) - time.time() + 1
        except ValueError:
            continue
        if not math.isfinite(seconds):
            continue
        return min(max(seconds, 0.0), MAX_RATE_LIMIT_WAIT)
    return DEFAULT_RATE_LIMIT_WAIT


def rate_limit_headers(response: requests.Response) -> Tuple[Optional[int], Optional[int], Optional[float]]:
    """X-Rate-Limit-Limit, X-Rate-Limit-Remaining, and seconds until X-Rate-Limit-Reset; None for any not sent."""
    headers: Mapping[str, str] = response.headers or {}

    def number(name: str) -> Optional[float]:
        try:
            value = float(headers.get(name, ""))
        except ValueError:
            return None
        return value if math.isfinite(value) else None

    limit, remaining, reset = (number(f"X-Rate-Limit-{name}") for name in ("Limit", "Remaining", "Reset"))
    return (None if limit is None else int(limit), None if remaining is None else int(remaining),
            None if reset is None else max(reset - time.time(), 0.0))


class PastBudget(Exception):
    """A factor read whose turn at the rate gate comes after the budget: skipped, never sent."""


class _Unpaced:
    """The rate gate outside the factor-read pool: send at once, and wait out a 429 alone."""

    deadline = math.inf
    at_least = ""  # a read waits alone, so its wait is exact

    @staticmethod
    def send(send: Callable[[], requests.Response]) -> requests.Response:
        return send()

    @staticmethod
    def until_retry(wait: float) -> float:
        return wait

    @staticmethod
    def back_off(wait: float) -> None:
        time.sleep(wait)


class RateGate:
    """Paces the factor-read workers as one. After a 429 every worker waits, and requests resume one at a time at the
    window's pace rather than in a burst. When X-Rate-Limit-Remaining runs low, the calls left are spread until the
    window resets. A request whose turn comes after `deadline` (monotonic) raises PastBudget instead of waiting.
    https://developer.okta.com/docs/reference/rl-best-practices/
    """

    at_least = "at least "  # another read's 429 can still push a retry later than its logged wait

    def __init__(self, workers: int, deadline: float = math.inf) -> None:
        self.workers = workers
        self.deadline = deadline
        self._lock = threading.Lock()
        self._held_until = 0.0  # monotonic time a 429's hold ends
        self._next = 0.0  # monotonic time the next spaced request may start
        self._spacing = 0.0  # seconds between request starts
        self._spacing_until = math.inf  # the window's reset, after which the spacing no longer applies

    def send(self, send: Callable[[], requests.Response]) -> requests.Response:
        held: Optional[float] = None
        while True:
            with self._lock:
                now = time.monotonic()
                # Go, unless a hold set while this read waited for its slot is still on: then wait it out too.
                if held is not None and (self._held_until <= held or self._held_until <= now):
                    break
                held = self._held_until
                start = max(now, held, self._next)
                if start > self.deadline:
                    raise PastBudget(f"its turn comes {start - self.deadline:.0f} s after the budget")
                step = start + self._spacing
                self._next = step if step < self._spacing_until else max(start, self._spacing_until)
            if start > now:
                time.sleep(start - now)
        response = send()
        self._observe(response)
        return response

    def until_retry(self, wait: float) -> float:
        """Seconds until a read that waits `wait` after its 429 may retry: longer while another read's hold runs, or
        while reads queued behind it hold the next slots."""
        with self._lock:
            now = time.monotonic()
            return max(wait, self._held_until - now, self._next - now)

    def back_off(self, wait: float) -> None:
        """Hold every worker's next request, this one's retry included, for `wait` seconds."""
        with self._lock:
            self._held_until = max(self._held_until, time.monotonic() + wait)

    def _observe(self, response: requests.Response) -> None:
        limit, remaining, reset_in = rate_limit_headers(response)
        limited = response.status_code == 429
        if limited:
            spacing, until = (RATE_LIMIT_WINDOW / limit if limit else RESUME_SPACING), math.inf
        elif remaining is None or reset_in is None:
            return
        elif remaining <= max(2 * self.workers, (limit or 0) // 10):
            spacing, until = reset_in / max(remaining, 1), time.monotonic() + reset_in
        else:
            spacing, until = 0.0, math.inf
        with self._lock:
            now = time.monotonic()
            if limited:
                self._held_until = max(self._held_until, now + rate_limit_wait(response))
            elif now < self._held_until:
                return  # an answer from the window that ran out
            self._spacing, self._spacing_until = min(spacing, MAX_RATE_LIMIT_WAIT), until
            if not spacing:
                self._next = 0.0


class OktaAPIClient:
    """
    Okta API Client based on official documentation.
    Reference: https://developer.okta.com/docs/api/
    
    API Version: v1
    Auth: SSWS token (API token authentication)
    """

    def __init__(self):
        self.org_url = os.getenv("OKTA_ORG_URL", "").rstrip("/")
        self.api_token = os.getenv("OKTA_API_TOKEN", "").strip()
        
        if not self.org_url:
            raise RuntimeError("OKTA_ORG_URL environment variable is required")
        if not self.api_token:
            raise RuntimeError("OKTA_API_TOKEN environment variable is required")
        self.max_pages = max_pages_from_env()

        # Okta API uses SSWS prefix for API token authentication
        # Reference: https://developer.okta.com/docs/api/#authentication
        self.headers = {
            "Authorization": f"SSWS {self.api_token}",
            "Accept": "application/json",
            "Content-Type": "application/json"
        }
        
        # API base URL with version
        self.api_base = f"{self.org_url}/api/v1"
        
        # Track feature availability
        self.feature_availability = {}
        self.unavailable_features = []

        # Failed calls and cut-short lists; wrappers exit non-zero when it isn't empty. A 404 isn't recorded yet.
        self.api_failures: List[Dict[str, Any]] = []
        # A pool worker records its read's failures and absent features here instead (own_ledgers), in user order.
        self._local = threading.local()
        # Set while the factor-read pool runs; every other read is unpaced.
        self.rate_gate: Optional[RateGate] = None
        # Endpoints Okta answered with "feature not enabled": absent from this org, not failed.
        self.features_absent: List[Dict[str, Any]] = []

    def check_endpoint_availability(self, endpoint: str, feature_name: str) -> bool:
        """Check if an endpoint is available and track the result. A probe: any error means "unavailable"."""
        url = f"{self.api_base}{endpoint}"
        try:
            response = requests.get(url, headers=self.headers, timeout=10)
            available = response.status_code == 200
            self.feature_availability[feature_name] = {
                "available": available,
                "status_code": response.status_code,
                "endpoint": endpoint
            }
            if not available:
                prediction = self._get_feature_prediction(feature_name, response.status_code)
                self.unavailable_features.append({
                    "feature": feature_name,
                    "endpoint": endpoint,
                    "status_code": response.status_code,
                    "reason": self._get_unavailable_reason(response.status_code),
                    "prediction": prediction
                })
            return available
        except Exception as e:
            prediction = self._get_feature_prediction(feature_name, None)
            self.feature_availability[feature_name] = {
                "available": False,
                "error": error_text(e),
                "endpoint": endpoint
            }
            self.unavailable_features.append({
                "feature": feature_name,
                "endpoint": endpoint,
                "status_code": None,
                "reason": error_text(e),
                "prediction": prediction
            })
            return False

    def _get_unavailable_reason(self, status_code: int) -> str:
        """Get human-readable reason for unavailability."""
        reasons = {
            401: "Authentication failed - check API token",
            403: "Access denied - insufficient permissions or feature not enabled",
            404: "Feature not available (may require Okta Identity Engine or add-on)",
            429: "Rate limited"
        }
        return reasons.get(status_code, f"HTTP {status_code}")
    
    def _get_feature_prediction(self, feature_name: str, status_code: int) -> str:
        """Get best prediction for why a feature is unavailable and how to enable it."""
        predictions = {
            "Authenticators API (OIE)": "Requires Okta Identity Engine (OIE). Upgrade from Classic Engine to OIE to enable this feature.",
            "Access Policies (OIE)": "Requires Okta Identity Engine (OIE). Upgrade from Classic Engine to OIE to enable this feature.",
            "Authenticator Enrollment (OIE)": "Requires Okta Identity Engine (OIE). Upgrade from Classic Engine to OIE to enable this feature.",
            "Authorization Servers (API AM)": "Requires API Access Management add-on. Contact Okta support to enable this paid add-on feature.",
            "Group Rules": "Requires Okta Identity Engine (OIE) or may need specific admin permissions. Verify you have Group Management admin role.",
            "MFA Enrollment Policies": "Requires Okta Identity Engine (OIE). Upgrade from Classic Engine to OIE to enable this feature.",
            "API Tokens (Super Admin)": "Requires Super Admin role. Only Super Admins can access the API Tokens endpoint.",
            "Users API": "Check API token permissions. Ensure token has User Read permissions.",
            "Groups API": "Check API token permissions. Ensure token has Group Read permissions.",
            "Applications API": "Check API token permissions. Ensure token has Application Read permissions.",
            "Password Policies": "Check API token permissions. Ensure token has Policy Read permissions.",
            "Sign-On Policies": "Check API token permissions. Ensure token has Policy Read permissions.",
            "System Log API": "Check API token permissions. Ensure token has Log Read permissions."
        }
        
        # Get base prediction
        prediction = predictions.get(feature_name, "Unknown feature - check Okta documentation for requirements")
        
        # Add status code specific guidance
        if status_code == 401:
            prediction += " Also verify your API token is valid and not expired."
        elif status_code == 403:
            prediction += " Verify your API token has the required scopes/permissions for this feature."
        elif status_code == 404:
            if "OIE" in feature_name or "Identity Engine" in prediction:
                prediction += " This is a 404 error, which typically means the feature is not available in your org type."
            else:
                prediction += " This feature may not be available in your Okta org or may require a different API endpoint."
        
        return prediction

    def run_compatibility_check(self) -> Dict:
        """Run compatibility check for all features used by this fetcher."""
        print("\n🔍 Running Okta API Compatibility Check...")
        print("-" * 50)
        
        checks = [
            ("/users?limit=1", "Users API"),
            ("/groups?limit=1", "Groups API"),
            ("/apps?limit=1", "Applications API"),
            ("/policies?type=PASSWORD", "Password Policies"),
            ("/policies?type=OKTA_SIGN_ON", "Sign-On Policies"),
            ("/logs?limit=1", "System Log API"),
            ("/authenticators", "Authenticators API (OIE)"),
            ("/policies?type=ACCESS_POLICY", "Access Policies (OIE)"),
            ("/authorizationServers", "Authorization Servers (API AM)"),
            ("/groups/rules", "Group Rules"),
            ("/policies?type=MFA_ENROLL", "MFA Enrollment Policies"),
            ("/api-tokens", "API Tokens (Super Admin)"),
        ]
        
        for endpoint, feature_name in checks:
            available = self.check_endpoint_availability(endpoint, feature_name)
            status = "✅" if available else "⚠️ "
            print(f"  {status} {feature_name}")
        
        # Determine org type
        is_oie = self.feature_availability.get("Authenticators API (OIE)", {}).get("available", False)
        org_type = "Okta Identity Engine (OIE)" if is_oie else "Okta Classic"
        
        print("-" * 50)
        print(f"  Org Type: {org_type}")
        
        if self.unavailable_features:
            print(f"\n  ⚠️  {len(self.unavailable_features)} features unavailable:")
            for uf in self.unavailable_features:
                print(f"     - {uf['feature']}: {uf['reason']}")
                if uf.get('prediction'):
                    print(f"       Prediction: {uf.get('prediction')}")
            print("\n  Note: Evidence collection will continue.")
            print("        Unavailable features will return empty data.")
        else:
            print("\n  ✅ All features available!")
        
        print("-" * 50)
        
        return {
            "org_type": org_type,
            "features_checked": len(checks),
            "features_available": len(checks) - len(self.unavailable_features),
            "features_unavailable": len(self.unavailable_features),
            "unavailable_details": self.unavailable_features,
            "feature_availability": self.feature_availability
        }

    def _failures(self) -> List[Dict[str, Any]]:
        """Where this thread records failures: its own_ledgers() list in a pool worker, else api_failures."""
        mine = getattr(self._local, "failures", None)
        return self.api_failures if mine is None else mine

    def _absent(self) -> List[Dict[str, Any]]:
        """Where this thread records absent features: its own_ledgers() list in a pool worker, else features_absent."""
        mine = getattr(self._local, "absent", None)
        return self.features_absent if mine is None else mine

    @contextmanager
    def own_ledgers(self) -> Iterator[Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]]:
        """Record this thread's failures and absent features in lists of their own until the block ends."""
        self._local.failures, self._local.absent = [], []
        try:
            yield self._local.failures, self._local.absent
        finally:
            del self._local.failures, self._local.absent

    def mark(self) -> int:
        """A point to check failed_since() against."""
        return len(self._failures())

    def failed_since(self, mark: int) -> bool:
        """Whether a read in this thread recorded a failure after mark()."""
        return len(self._failures()) > mark

    def record_unexpected(self, endpoint: str, error: Exception) -> None:
        """Record an error that isn't a failed request, such as an answer of the wrong shape."""
        self._failures().append({"endpoint": endpoint, "type": type(error).__name__, "message": error_text(error)})
        print(f"    ⚠️ Unexpected error reading {endpoint}: {type(error).__name__}: {error_text(error)}")

    def _send(self, endpoint: str, send) -> requests.Response:
        """Send a request, retrying after a 429 as long as RATE_LIMIT_RETRIES allows. In the factor-read pool the
        rate gate paces the send and holds every worker for the wait."""
        gate = self.rate_gate or _Unpaced
        response = gate.send(send)
        for _ in range(RATE_LIMIT_RETRIES):
            if response.status_code != 429:
                break
            wait = rate_limit_wait(response)
            retry_in = gate.until_retry(wait)
            if time.monotonic() + retry_in > gate.deadline:
                print(f"    ⚠️ Rate limited on {endpoint}; its retry would come after the factor read budget, "
                      f"so it's skipped")
            else:
                print(f"    ⚠️ Rate limited on {endpoint}, retrying in {gate.at_least}{retry_in:.0f}s")
            gate.back_off(wait)
            response = gate.send(send)
        return response

    def read_user_factors(self, user_ids: Iterable[str], workers: int,
                          deadline: float) -> List[Tuple[List[Dict], List[Dict[str, Any]], List[Dict[str, Any]]]]:
        """Each user's factors, and the failures and absent features that read recorded, in the order of user_ids.

        Up to `workers` reads run at once behind one RateGate. A read is dispatched only before `deadline` (monotonic),
        and one whose turn at the gate comes after it is skipped unsent, so the users read are always the first ones,
        as in a one-at-a-time run.
        """
        def read(user_id: str) -> Optional[Tuple[List[Dict], List[Dict[str, Any]], List[Dict[str, Any]]]]:
            with self.own_ledgers() as (failures, absent):
                try:
                    return self.list_user_factors(user_id), failures, absent
                except PastBudget:
                    return None

        self.rate_gate = RateGate(workers, deadline)
        try:
            with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="okta-factors") as pool:
                started: List[Any] = []
                running: set = set()
                for user_id in user_ids:
                    if len(running) >= workers:
                        done, running = wait(running, return_when=FIRST_COMPLETED)
                        # An unexpected error stops the run, as it would one at a time; a skipped read ends the reads.
                        if any([future.result() is None for future in done]):
                            break
                    if time.monotonic() >= deadline:
                        break
                    started.append(pool.submit(read, user_id))
                    running.add(started[-1])
            reads = [future.result() for future in started]
            return reads[:reads.index(None)] if None in reads else reads
        finally:
            self.rate_gate = None

    def _record_error_status(self, response: requests.Response, endpoint: str) -> bool:
        """Record a 401, 403, 404 or 429 answer. True means it holds no data to read."""
        status = response.status_code
        if status not in (401, 403, 404, 429):
            return False
        error = okta_error(response)
        code = error.get("errorCode", "")
        if code == FEATURE_NOT_ENABLED:
            self._absent().append({"endpoint": endpoint, "status_code": status, "error_code": code})
            print(f"    ℹ️ Feature not enabled for {endpoint} ({code}), recorded as absent")
        elif status != 404:
            message = " ".join(filter(None, (code, error.get("errorSummary")))) or str(response.reason or "")
            self._failures().append({
                "endpoint": endpoint,
                "type": f"HTTP {status}",
                "message": message,
                "status_code": status,
            })
            print(f"    ⚠️ HTTP {status} on {endpoint}: {message}")
        return True

    def _more_pages(self, endpoint: str, url: str) -> bool:
        """Whether the page after the cap holds records. A page that can't be read counts as yes."""
        try:
            response = self._send(endpoint, lambda: requests.get(url, headers=self.headers, timeout=30))
            if response.status_code != 200:
                return True
            return bool(response.json() if response.content else [])
        except (requests.exceptions.RequestException, ValueError):
            return True

    def _request(self, method: str, endpoint: str, params: Optional[Dict] = None, data: Optional[Dict] = None) -> Any:
        """
        Make an API request to Okta.
        
        Reference: https://developer.okta.com/docs/api/#http-verbs
        """
        url = f"{self.api_base}{endpoint}"
        mark = self.mark()

        try:
            response = self._send(endpoint, lambda: requests.request(
                method=method,
                url=url,
                headers=self.headers,
                params=params,
                json=data,
                timeout=30
            ))
            
            # Reference: https://developer.okta.com/docs/api/#errors
            if self._record_error_status(response, endpoint):
                return PartialList() if self.failed_since(mark) else []
            
            response.raise_for_status()
            
            # Handle empty responses
            if not response.content:
                return []
                
            return response.json()
            
        except requests.exceptions.RequestException as e:
            self._failures().append({
                "endpoint": endpoint,
                "type": type(e).__name__,
                "message": error_text(e),
            })
            print(f"    ⚠️ Request failed for {endpoint}: {error_text(e)}")
            return PartialList()

    def _paginated_get(self, endpoint: str, params: Optional[Dict] = None, max_pages: Optional[int] = None, sample: bool = False) -> List[Dict]:
        """
        Handle Okta's pagination via Link headers.
        
        Reference: https://developer.okta.com/docs/api/#pagination
        Okta uses the Link header for pagination with rel="next"
        """
        results = []
        url = f"{self.api_base}{endpoint}"
        page = 0
        max_pages = max_pages or self.max_pages
        mark = self.mark()

        if params is None:
            params = {}
        if "limit" not in params:
            params["limit"] = "200"  # Max allowed by most endpoints
        
        while url and page < max_pages:
            try:
                response = self._send(endpoint, lambda: requests.get(url, headers=self.headers, params=params, timeout=30))
                
                if self._record_error_status(response, endpoint):
                    break
                    
                response.raise_for_status()
                
                data = response.json() if response.content else []
                
                if isinstance(data, list):
                    results.extend(data)
                elif isinstance(data, dict):
                    results.append(data)
                if not data:
                    break  # an empty page ends the list: System Log polling sends a next link even after the last record
                
                # Parse Link header for pagination
                # Reference: https://developer.okta.com/docs/api/#link-header
                url = None
                params = None  # URL already contains params
                
                link_header = response.headers.get("Link", "")
                for link in link_header.split(","):
                    if 'rel="next"' in link:
                        # Extract URL from: <https://...>; rel="next"
                        url = link.split(";")[0].strip("<> ")
                        break
                
                page += 1
                
            except requests.exceptions.RequestException as e:
                self._failures().append({
                    "endpoint": endpoint,
                    "type": type(e).__name__,
                    "message": error_text(e),
                })
                print(f"    ⚠️ Pagination failed: {error_text(e)}")
                break
                
        # A sample wants only the first pages, so stopping there doesn't cut anything short.
        if not sample and url and page >= max_pages and self._more_pages(endpoint, url):
            self._failures().append({
                "endpoint": endpoint,
                "type": "PaginationLimitExceeded",
                "message": (f"stopped after {max_pages} pages with {len(results)} records; Okta has more. Raise "
                            f"max_pages under platforms.okta.config (OKTA_MAX_PAGES when run directly; now {max_pages})"),
            })
            print(f"    ⚠️ {endpoint}: stopped after {max_pages} pages, the list is incomplete")
        return PartialList(results) if self.failed_since(mark) else results

    # =========================================================================
    # OKTA API ENDPOINTS
    # Reference: https://developer.okta.com/docs/api/
    # =========================================================================

    # --- Users API ---
    # Reference: https://developer.okta.com/docs/api/openapi/okta-management/management/tag/User/
    
    def list_users(self, filter_query: str = None, search: str = None, limit: int = 200, sample: Optional[int] = None) -> List[Dict]:
        """List users with optional filter. With `sample`, only the first `sample` users."""
        params = {"limit": str(sample or limit)}
        if filter_query:
            params["filter"] = filter_query
        if search:
            params["search"] = search
        if sample:
            return self._paginated_get("/users", params, max_pages=1, sample=True)
        return self._paginated_get("/users", params)
    
    def get_user(self, user_id: str) -> Dict:
        """Get a specific user."""
        return self._request("GET", f"/users/{user_id}")

    def found_user(self, user_id: str) -> Optional[Dict]:
        """A user's details; None when Okta has no such user (a 404) or the read failed (recorded)."""
        try:
            user = self.get_user(user_id)
        except Exception as e:  # _request records failed requests itself, so this is something else
            self.record_unexpected(f"/users/{user_id}", e)
            return None
        if isinstance(user, dict):
            return user
        if user and not unread(user):
            self.record_unexpected(f"/users/{user_id}", TypeError(f"expected a JSON object, got {type(user).__name__}"))
        return None

    def get_list(self, endpoint: str, params: Optional[Dict] = None) -> List[Dict]:
        """One GET whose answer is a list (or {"data": [...]}); unread, with the reason recorded, otherwise."""
        try:
            answer = self._request("GET", endpoint, params=params)
        except Exception as e:  # _request records failed requests itself, so this is something else
            self.record_unexpected(endpoint, e)
            return PartialList()
        if isinstance(answer, dict) and isinstance(answer.get("data"), list):
            return answer["data"]
        if isinstance(answer, list):
            return answer
        self.record_unexpected(endpoint, TypeError(f"expected a JSON list, got {type(answer).__name__}"))
        return PartialList()
    
    def list_user_factors(self, user_id: str) -> List[Dict]:
        """List enrolled factors for a user (MFA)."""
        return self._paginated_get(f"/users/{user_id}/factors")
    
    def list_user_roles(self, user_id: str) -> List[Dict]:
        """List admin roles assigned to a user.

        Reference: https://developer.okta.com/docs/api/openapi/okta-management/management/tag/RoleAssignment/
        """
        return self._paginated_get(f"/users/{user_id}/roles")

    # --- Groups API ---
    # Reference: https://developer.okta.com/docs/api/openapi/okta-management/management/tag/Group/
    
    def list_groups(self, filter_query: str = None) -> List[Dict]:
        """List all groups."""
        params = {}
        if filter_query:
            params["filter"] = filter_query
        return self._paginated_get("/groups", params)
    
    def list_group_members(self, group_id: str) -> List[Dict]:
        """List members of a group."""
        return self._paginated_get(f"/groups/{group_id}/users")
    
    def list_group_rules(self) -> List[Dict]:
        """List group rules (dynamic group membership)."""
        return self._paginated_get("/groups/rules")

    # --- Applications API ---
    # Reference: https://developer.okta.com/docs/api/openapi/okta-management/management/tag/Application/
    
    def list_applications(self) -> List[Dict]:
        """List all applications."""
        return self._paginated_get("/apps")
    
    def list_app_users(self, app_id: str) -> List[Dict]:
        """List users assigned to an application."""
        return self._paginated_get(f"/apps/{app_id}/users")
    
    def list_app_groups(self, app_id: str) -> List[Dict]:
        """List groups assigned to an application."""
        return self._paginated_get(f"/apps/{app_id}/groups")

    # --- Authenticators API ---
    # Reference: https://developer.okta.com/docs/api/openapi/okta-management/management/tag/Authenticator/
    
    def list_authenticators(self) -> List[Dict]:
        """List all authenticators (MFA methods)."""
        return self._paginated_get("/authenticators")
    
    def get_authenticator(self, authenticator_id: str) -> Dict:
        """Get a specific authenticator configuration."""
        return self._request("GET", f"/authenticators/{authenticator_id}")
    
    def get_authenticator_methods(self, authenticator_id: str) -> List[Dict]:
        """Get methods/settings for an authenticator (includes FIPS, attestation settings)."""
        return self._paginated_get(f"/authenticators/{authenticator_id}/methods")

    # --- Policies API ---
    # Reference: https://developer.okta.com/docs/api/openapi/okta-management/management/tag/Policy/
    
    def list_policies(self, policy_type: str) -> List[Dict]:
        """
        List policies by type.
        Types: OKTA_SIGN_ON, PASSWORD, MFA_ENROLL, ACCESS_POLICY,
               PROFILE_ENROLLMENT. Authenticator enrollment policies are
               MFA_ENROLL; AUTHENTICATOR_ENROLLMENT is not a Policy API type.
        """
        return self._paginated_get("/policies", params={"type": policy_type})
    
    def list_policy_rules(self, policy_id: str) -> List[Dict]:
        """List rules for a policy."""
        return self._paginated_get(f"/policies/{policy_id}/rules")

    # --- Authorization Servers API ---
    # Reference: https://developer.okta.com/docs/api/openapi/okta-management/management/tag/AuthorizationServer/
    
    def list_authorization_servers(self) -> List[Dict]:
        """List all authorization servers."""
        return self._paginated_get("/authorizationServers")
    
    def list_auth_server_scopes(self, auth_server_id: str) -> List[Dict]:
        """List scopes for an authorization server."""
        return self._paginated_get(f"/authorizationServers/{auth_server_id}/scopes")
    
    def list_auth_server_claims(self, auth_server_id: str) -> List[Dict]:
        """List claims for an authorization server."""
        return self._paginated_get(f"/authorizationServers/{auth_server_id}/claims")
    
    def list_auth_server_policies(self, auth_server_id: str) -> List[Dict]:
        """List policies for an authorization server."""
        return self._paginated_get(f"/authorizationServers/{auth_server_id}/policies")

    # --- System Log API ---
    # Reference: https://developer.okta.com/docs/api/openapi/okta-management/management/tag/SystemLog/
    
    def get_system_logs(self, since: str = None, filter_query: str = None, limit: int = 500, sample: Optional[int] = None) -> List[Dict]:
        """
        Get system log events. With `sample`, only the first `sample` events.

        Filter operators supported: eq, ne, lt, le, gt, ge, sw, co
        Reference: https://developer.okta.com/docs/api/#filter
        """
        params = {"limit": str(sample or limit)}
        if since:
            params["since"] = since
        if filter_query:
            params["filter"] = filter_query
        if sample:
            return self._paginated_get("/logs", params, max_pages=1, sample=True)
        return self._paginated_get("/logs", params)

    # --- API Tokens API ---
    
    def list_api_tokens(self) -> List[Dict]:
        """List API tokens."""
        return self._paginated_get("/api-tokens")
    
    # --- ThreatInsight API ---
    # Reference: https://developer.okta.com/docs/api/openapi/okta-management/management/tag/ThreatInsight/
    
    def get_threat_insight_settings(self) -> Dict:
        """ThreatInsight configuration (GET /api/v1/threats/configuration)."""
        try:
            result = self._request("GET", "/threats/configuration")
        except Exception as e:  # _request records failed requests itself, so this is something else
            self.record_unexpected("/threats/configuration", e)
            return PartialDict()
        if isinstance(result, dict):
            return result
        if unread(result):
            return PartialDict()
        if result == []:  # a 404, or a feature Okta says isn't enabled: absent
            return {}
        self.record_unexpected("/threats/configuration",
                               TypeError(f"expected a JSON object, got {type(result).__name__}"))
        return PartialDict()
    
    # --- Behavior Detection API ---
    # Reference: https://developer.okta.com/docs/api/openapi/okta-management/management/tag/Behavior/
    
    def list_behaviors(self) -> List[Dict]:
        """List behavior detection rules (Security > Behavior Detection)."""
        try:
            behaviors = self._paginated_get("/behaviors")
        except Exception as e:  # _paginated_get records failed requests itself, so this is something else
            self.record_unexpected("/behaviors", e)
            return PartialList()
        odd = next((rule for rule in behaviors if not isinstance(rule, dict)), None)
        if odd is not None:
            self.record_unexpected("/behaviors", TypeError(f"expected JSON objects, got {type(odd).__name__}"))
            return PartialList()
        return behaviors


def _failure_ledger(failures: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The contract's api_failures[] entries: operation, type and message, plus any extra keys (status_code, ...)."""
    return [{"operation": failure.get("endpoint"), "type": failure.get("type"), "message": failure.get("message"),
             **{k: v for k, v in failure.items() if k not in ("endpoint", "type", "message")}} for failure in failures]


def _records_absent_features(collect):
    """Add the failure ledger to the evidence's metadata, and the endpoints Okta answered "feature not enabled"."""
    @functools.wraps(collect)
    def wrapper(self):
        evidence = collect(self)
        evidence.setdefault("metadata", {}).update({
            "partial_failure": bool(self.client.api_failures),
            "api_failures": _failure_ledger(self.client.api_failures),
        })
        if self.client.features_absent:
            evidence["features_absent"] = list(self.client.features_absent)
        return evidence
    return wrapper


class OktaIAMEvidenceFetcher:
    """
    Fetches IAM evidence from Okta.
    Organized by evidence set.
    """

    def __init__(self, skip_compatibility_check: bool = False, factor_reads: bool = False):
        self.client = OktaAPIClient()
        # Passwordless's own settings, checked before the compatibility check makes any call
        self.factor_read_settings = factor_read_settings_from_env() if factor_reads else None
        self.compatibility_results = None
        
        # Run compatibility check unless skipped
        if not skip_compatibility_check:
            self.compatibility_results = self.client.run_compatibility_check()

    # =========================================================================
    # Phishing-Resistant MFA
    # =========================================================================
    @_records_absent_features
    def collect_phishing_resistant_mfa(self) -> Dict:
        """Phishing-Resistant MFA.

        The KSI this maps to lives in the fetcher's fetcher.yaml (`ksis:`) --
        FedRAMP re-keys its indicators, and this code should not have to follow.
        """
        print("\n📌 Phishing-Resistant MFA")
        evidence = {
            "name": "Phishing-Resistant MFA",
            "data": {}
        }

        # 1. Authenticators configuration
        print("  → Fetching authenticators...")
        authenticators = self.client.list_authenticators()
        evidence["data"]["authenticators"] = authenticators
        
        # Identify phishing-resistant authenticators (FIDO2/WebAuthn)
        phishing_resistant_types = ["security_key", "webauthn"]
        phishing_resistant = [a for a in authenticators if a.get("type") in phishing_resistant_types]
        
        # Fetch detailed methods/settings for each phishing-resistant authenticator
        # This includes FIPS mode, attestation requirements, etc.
        print("  → Fetching phishing-resistant authenticator details (FIPS, attestation)...")
        for auth in phishing_resistant:
            auth_id = auth.get("id")
            if auth_id:
                methods = self.client.get_authenticator_methods(auth_id)
                auth["methods"] = methods
                
                # Extract key FIPS/security details for easy reference
                auth["security_details"] = {
                    "authenticator_type": auth.get("type"),
                    "authenticator_key": auth.get("key"),
                    "authenticator_name": auth.get("name"),
                    "status": auth.get("status"),
                    "methods_count": known(len(methods) if methods else 0, methods),
                    "method_details": []
                }
                
                # Parse method details for FIPS, user verification, attestation settings
                for method in (methods or []):
                    method_info = {
                        "type": method.get("type"),
                        "status": method.get("status")
                    }
                    settings = method.get("settings", {})
                    if settings:
                        # Capture FIPS and attestation settings if present
                        method_info["fips_compliant"] = settings.get("fipsCompliant")
                        method_info["user_verification"] = settings.get("userVerification")
                        method_info["attestation"] = settings.get("attestation")
                        method_info["authenticator_attachment"] = settings.get("authenticatorAttachment")
                        method_info["aaguid_groups"] = settings.get("aaguidGroups")  # Allowed authenticator models
                        method_info["all_settings"] = settings  # Full settings for audit
                    auth["security_details"]["method_details"].append(method_info)
        
        evidence["data"]["phishing_resistant_authenticators"] = phishing_resistant

        # 2. Authentication/Access policies
        print("  → Fetching access policies...")
        access_policies = self.client.list_policies("ACCESS_POLICY")
        for policy in access_policies:
            policy["rules"] = self.client.list_policy_rules(policy["id"])
        evidence["data"]["access_policies"] = access_policies

        # 3. Sign-on policies
        print("  → Fetching sign-on policies...")
        signon_policies = self.client.list_policies("OKTA_SIGN_ON")
        for policy in signon_policies:
            policy["rules"] = self.client.list_policy_rules(policy["id"])
        evidence["data"]["sign_on_policies"] = signon_policies

        # 4. Sample users with MFA factors
        print("  → Fetching user MFA factors (sampling active users)...")
        active_users = self.client.list_users(filter_query='status eq "ACTIVE"', sample=50)
        users_with_factors = []
        factors_failed = False

        for i, user in enumerate(active_users[:50]):  # Sample first 50
            if (i + 1) % 10 == 0:
                print(f"      Processing user {i + 1}/50...")
            
            factors = self.client.list_user_factors(user["id"])
            user_summary = {
                "id": user["id"],
                "login": user.get("profile", {}).get("login"),
                "status": user.get("status"),
            }
            if unread(factors):
                # The read failed, so whether this user has a phishing-resistant factor is unknown, not "no".
                factors_failed = True
                user_summary.update({"factors": None, "has_phishing_resistant": None, "factor_types": None,
                                     "factors_read": False})
            else:
                user_summary.update({
                    "factors": factors,
                    "has_phishing_resistant": any(
                        (f.get("factorType") in PHISHING_RESISTANT_FACTOR_TYPES or f.get("provider") == "FIDO")
                        and f.get("status") == "ACTIVE"  # a factor not yet activated can't be used to sign in
                        for f in factors
                    ),
                    "factor_types": sorted({f.get("factorType") for f in factors}, key=str),
                })
            users_with_factors.append(user_summary)
        
        evidence["data"]["users_mfa_status"] = users_with_factors

        # 5. MFA authentication logs (last 7 days)
        print("  → Fetching MFA authentication logs...")
        since = (datetime.utcnow() - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        mfa_logs = self.client.get_system_logs(
            since=since,
            filter_query='eventType eq "user.authentication.auth_via_mfa"'
        )
        evidence["data"]["mfa_authentication_logs"] = mfa_logs[:100]  # Limit for output size

        # Summary
        # Extract FIPS and security details for the summary
        phishing_resistant_details = []
        for auth in phishing_resistant:
            detail = {
                "type": auth.get("type"),
                "name": auth.get("name"),
                "status": auth.get("status")
            }
            # Add FIPS info if available
            security_details = auth.get("security_details", {})
            for method_detail in security_details.get("method_details", []):
                if method_detail.get("fips_compliant") is not None:
                    detail["fips_compliant"] = method_detail.get("fips_compliant")
                if method_detail.get("user_verification"):
                    detail["user_verification"] = method_detail.get("user_verification")
                if method_detail.get("attestation"):
                    detail["attestation"] = method_detail.get("attestation")
                if method_detail.get("aaguid_groups"):
                    # Translate AAGUIDs to human-readable model names
                    aaguid_groups = method_detail.get("aaguid_groups", [])
                    translated_groups = []
                    for group in aaguid_groups:
                        translated_group = {
                            "name": group.get("name"),
                            "aaguids": group.get("aaguids", []),
                            "model_names": [
                                lookup_aaguid_model_name(aaguid) 
                                for aaguid in group.get("aaguids", [])
                            ]
                        }
                        translated_groups.append(translated_group)
                    detail["allowed_authenticator_models"] = translated_groups
            phishing_resistant_details.append(detail)
        
        # Calculate percentage
        total_users = known(len(users_with_factors), active_users)
        users_with_phishing_resistant = known(sum(1 for u in users_with_factors if u["has_phishing_resistant"]),
                                              active_users, factors_failed)
        phishing_resistant_mfa_percentage = percentage(users_with_phishing_resistant, total_users)

        evidence["summary"] = {
            "phishing_resistant_authenticator_types_count": known(len(phishing_resistant), authenticators),
            "phishing_resistant_types": [a.get("type") for a in phishing_resistant],
            "phishing_resistant_authenticator_details": phishing_resistant_details,
            "total_users": total_users,
            "users_read": known(sum(1 for u in users_with_factors if u.get("factors_read", True)), active_users),
            "users_with_phishing_resistant_mfa": users_with_phishing_resistant,
            "phishing_resistant_mfa_percentage": phishing_resistant_mfa_percentage,
            "mfa_events_last_7_days": known(len(mfa_logs), mfa_logs)
        }
        
       # print(f"  ✓ Summary: {evidence['summary']}")
        return evidence

    # =========================================================================
    # Passwordless Authentication
    # =========================================================================
    @_records_absent_features
    def collect_passwordless_authentication(self) -> Dict:
        """Passwordless Authentication.

        The KSI this maps to lives in the fetcher's fetcher.yaml (`ksis:`) --
        FedRAMP re-keys its indicators, and this code should not have to follow.
        """
        print("\n📌 Passwordless Authentication")
        factor_read_budget, factor_read_workers = self.factor_read_settings or factor_read_settings_from_env()
        started = time.monotonic()
        evidence = {
            "name": "Passwordless Authentication",
            "data": {}
        }

        # 1. Password policies
        print("  → Fetching password policies...")
        password_policies = self.client.list_policies("PASSWORD")
        for policy in password_policies:
            policy["rules"] = self.client.list_policy_rules(policy["id"])
        evidence["data"]["password_policies"] = password_policies
        
        # 1a. Password Authenticator settings (Security > Authenticators > Password)
        print("  → Fetching Password Authenticator settings...")
        authenticators = self.client.list_authenticators()
        password_authenticator = None
        password_authenticator_methods = []
        
        for auth in authenticators:
            if auth.get("type") == "password" or auth.get("key") == "okta_password":
                password_authenticator = auth
                auth_id = auth.get("id")
                if auth_id:
                    try:
                        methods = self.client.get_authenticator_methods(auth_id)
                    except Exception as e:  # _paginated_get records failed requests itself, so this is something else
                        self.client.record_unexpected(f"/authenticators/{auth_id}/methods", e)
                        methods = PartialList()
                    password_authenticator_methods = methods if methods else []
                    password_authenticator["methods"] = methods
                break
        
        evidence["data"]["password_authenticator"] = password_authenticator
        evidence["data"]["password_authenticator_methods"] = password_authenticator_methods

        # 2. MFA enrollment policies
        print("  → Fetching MFA enrollment policies...")
        mfa_policies = self.client.list_policies("MFA_ENROLL")
        for policy in mfa_policies:
            policy["rules"] = self.client.list_policy_rules(policy["id"])
        evidence["data"]["mfa_enrollment_policies"] = mfa_policies

        # Authenticator enrollment policies are type MFA_ENROLL. Okta rejects
        # type=AUTHENTICATOR_ENROLLMENT with HTTP 400.
        evidence["data"]["authenticator_enrollment_policies"] = mfa_policies

        # 4. Passwordless-capable authenticators
        print("  → Identifying passwordless authenticators...")
        # Reuse authenticators already fetched for password authenticator
        if not authenticators:
            authenticators = self.client.list_authenticators()
        passwordless_types = ["security_key", "webauthn", "phone", "email"]
        passwordless = [a for a in authenticators if a.get("type") in passwordless_types]
        evidence["data"]["passwordless_authenticators"] = passwordless

        # 5. Analyze access policies to determine REQUIRED vs AVAILABLE authenticators
        print("  → Analyzing access policies for required authentication methods...")
        access_policies = self.client.list_policies("ACCESS_POLICY")
        for policy in access_policies:
            policy["rules"] = self.client.list_policy_rules(policy["id"])
        evidence["data"]["access_policies"] = access_policies
        
        # Extract required factors from access policies
        required_factors = set()
        allowed_factors = set()
        
        for policy in access_policies:
            for rule in policy.get("rules", []):
                actions = rule.get("actions", {})
                app_signon = actions.get("appSignOn", {})
                
                # Check verification method requirements
                verification = app_signon.get("verificationMethod", {})
                factor_mode = verification.get("factorMode", "")
                assurance_type = verification.get("type", "")
                
                # If factorMode is "2FA_REQUIRED" or assurance type specifies factors, extract them
                if factor_mode == "2FA_REQUIRED":
                    # Check if specific factors are required in the rule
                    # Look for factor constraints in the rule
                    pass
                
                # Check for primary factor requirements
                primary_factor = app_signon.get("primaryFactor", "")
                if primary_factor:
                    if "FIDO" in primary_factor or "WEBAUTHN" in primary_factor or "SECURITY_KEY" in primary_factor:
                        required_factors.add("security_key")
        
        # 6. Analyze sign-on policies for primary factor requirements
        print("  → Analyzing sign-on policies for primary authentication methods...")
        signon_policies = self.client.list_policies("OKTA_SIGN_ON")
        for policy in signon_policies:
            policy["rules"] = self.client.list_policy_rules(policy["id"])
        evidence["data"]["sign_on_policies"] = signon_policies
        
        for policy in signon_policies:
            for rule in policy.get("rules", []):
                actions = rule.get("actions", {})
                signon = actions.get("signon", {})
                primary_factor = signon.get("primaryFactor", "")
                require_factor = signon.get("requireFactor", False)
                
                # If requireFactor is true, check what's required
                if require_factor:
                    if "FIDO" in primary_factor or "WEBAUTHN" in primary_factor or "SECURITY_KEY" in primary_factor:
                        required_factors.add("security_key")
                    elif primary_factor == "PASSWORD_IDP_ANY_FACTOR":
                        # Any factor allowed, but check if security key is enforced elsewhere
                        allowed_factors.add("any")
        
        # 7. Check user enrollments to see what's actually being used
        print("  → Checking user factor enrollments to determine enforced methods...")
        active_users = self.client.list_users(filter_query='status eq "ACTIVE"')
        enrolled_factor_types = set()
        users_with_key = 0
        user_enrollment_summary = []
        factors_failed = False
        reads = self.client.read_user_factors(
            (user["id"] for user in active_users), factor_read_workers, deadline=started + factor_read_budget)

        for user, (factors, failures, absent) in zip(active_users, reads):
            self.client.api_failures.extend(failures)
            self.client.features_absent.extend(absent)
            if unread(factors):
                # The read failed, so whether this user has a security key is unknown, not "no".
                factors_failed = True
                user_enrollment_summary.append({
                    "user_id": user["id"],
                    "login": user.get("profile", {}).get("login"),
                    "has_security_key": None,
                    "enrolled_factors": None,
                    "factors_read": False,
                })
                continue
            user_factors = []
            has_security_key = False
            
            for factor in factors:
                factor_type = factor.get("factorType", "")
                provider = factor.get("provider", "")
                
                if factor_type in ["webauthn", "u2f"] or provider == "FIDO":
                    if factor.get("status") == "ACTIVE":  # a key not yet activated can't be used to sign in
                        enrolled_factor_types.add("security_key")
                        has_security_key = True
                    user_factors.append({
                        "type": "security_key",
                        "factorType": factor_type,
                        "provider": provider,
                        "status": factor.get("status"),
                        "authenticatorName": factor.get("profile", {}).get("authenticatorName")
                    })
                elif factor_type == "sms":
                    enrolled_factor_types.add("phone")
                    user_factors.append({"type": "phone", "factorType": factor_type})
                elif factor_type == "email":
                    enrolled_factor_types.add("email")
                    user_factors.append({"type": "email", "factorType": factor_type})
            
            users_with_key += has_security_key
            user_enrollment_summary.append({
                "user_id": user["id"],
                "login": user.get("profile", {}).get("login"),
                "has_security_key": has_security_key,
                "enrolled_factors": user_factors
            })

        users_read = len(reads)
        if users_read < len(active_users):
            factors_failed = True
            self.client.api_failures.append({
                "endpoint": "/users/{id}/factors",
                "type": "TimeBudgetExceeded",
                "message": (f"read factors for {users_read} of {len(active_users)} active users before the "
                            f"{factor_read_budget} s budget ran out. Raise factor_read_budget_seconds under the "
                            f"fetcher's config (OKTA_FACTOR_READ_BUDGET_SECONDS when run directly), keeping it "
                            f"below runtime.timeout"),
                "users_read": users_read,
                "users_total": len(active_users),
            })
            print(f"    ⚠️ Factor read budget ran out after {users_read} of {len(active_users)} users")

        evidence["data"]["user_authentication_enrollments"] = user_enrollment_summary
        
        # Enforced if a policy requires a key or every active user has one; "not enforced" needs every policy read.
        users_without_key = sum(1 for enrollment in user_enrollment_summary if enrollment["has_security_key"] is False)
        all_users_read = not (factors_failed or unread(active_users))
        policies_failed = unread(access_policies, signon_policies,
                                 *(policy.get("rules") for policy in access_policies + signon_policies))
        if "security_key" in required_factors or (all_users_read and not users_without_key and active_users):
            security_key_enforced: Optional[bool] = True
        elif (users_without_key or all_users_read) and not policies_failed:
            security_key_enforced = False
        else:
            security_key_enforced = None
        
        # Categorize authenticators
        available_authenticators = [a.get("type") for a in passwordless]
        
        # Separate default 2FA methods from enforced methods
        default_2fa_methods = [t for t in available_authenticators if t in ["email", "phone"]]
        enforced_methods = None if security_key_enforced is None else ["security_key"] if security_key_enforced else []
        
        # Extract password policy requirements
        # First, get Password Authenticator settings (Security > Authenticators > Password)
        password_authenticator_settings = {}
        if password_authenticator:
            auth_id = password_authenticator.get("id")
            
            # Method 1: Try to get settings from methods
            if password_authenticator_methods:
                for method in password_authenticator_methods:
                    method_type = method.get("type", "")
                    if method_type == "password":
                        settings = method.get("settings", {})
                        if settings:
                            # Try multiple nested paths
                            extracted = {
                                "min_length": settings.get("minLength") or settings.get("min_length"),
                                "max_length": settings.get("maxLength") or settings.get("max_length"),
                                "min_lowercase": settings.get("minLowerCase") or settings.get("min_lowercase"),
                                "min_uppercase": settings.get("minUpperCase") or settings.get("min_uppercase"),
                                "min_number": settings.get("minNumber") or settings.get("min_number"),
                                "min_symbol": settings.get("minSymbol") or settings.get("min_symbol"),
                                "exclude_username": settings.get("excludeUsername") or settings.get("exclude_username"),
                                "exclude_first_name": settings.get("excludeFirstName") or settings.get("exclude_first_name"),
                                "exclude_last_name": settings.get("excludeLastName") or settings.get("exclude_last_name"),
                                "exclude_email": settings.get("excludeEmail") or settings.get("exclude_email"),
                                "password_history_count": settings.get("historyCount") or settings.get("history_count"),
                                "password_expire_days": settings.get("passwordExpireDays") or settings.get("age", {}).get("expireInDays") or settings.get("expire_days"),
                                "password_min_age_minutes": settings.get("passwordMinAgeMinutes") or settings.get("age", {}).get("minAgeInMinutes") or settings.get("min_age_minutes"),
                                "lockout_attempts": settings.get("lockoutAttempts") or settings.get("lockout", {}).get("maxAttempts") or settings.get("max_attempts"),
                                "lockout_duration_minutes": settings.get("lockoutDurationMinutes") or settings.get("lockout", {}).get("autoUnlockMinutes") or settings.get("auto_unlock_minutes")
                            }
                            if any(v is not None for v in extracted.values()):
                                password_authenticator_settings = {
                                    "source": "Password Authenticator (Security > Authenticators > Password)",
                                    "authenticator_id": auth_id,
                                    "authenticator_name": password_authenticator.get("name"),
                                    **{k: v for k, v in extracted.items() if v is not None},
                                    "all_settings": settings  # Include full settings for audit
                                }
                                break
            
            # Method 2: If no settings from methods, try to get full authenticator details
            settings_keys = ["min_length", "max_length", "min_lowercase", "min_uppercase", "min_number", "min_symbol"]
            has_settings = password_authenticator_settings and any(
                password_authenticator_settings.get(k) is not None 
                for k in settings_keys
            )
            if not has_settings and auth_id:
                try:
                    full_authenticator = self.client._request("GET", f"/authenticators/{auth_id}")
                    if full_authenticator:
                        # Check multiple paths for settings
                        paths_to_check = [
                            ("settings",),
                            ("_embedded", "settings"),
                            ("methods", 0, "settings"),  # First method's settings
                        ]
                        
                        for path in paths_to_check:
                            current = full_authenticator
                            for key in path:
                                if isinstance(current, (dict, list)):
                                    if isinstance(current, list) and isinstance(key, int) and 0 <= key < len(current):
                                        current = current[key]
                                    elif isinstance(current, dict) and key in current:
                                        current = current[key]
                                    else:
                                        current = None
                                        break
                                else:
                                    current = None
                                    break
                            
                            if current and isinstance(current, dict):
                                extracted = {
                                    "min_length": current.get("minLength") or current.get("min_length"),
                                    "max_length": current.get("maxLength") or current.get("max_length"),
                                    "min_lowercase": current.get("minLowerCase") or current.get("min_lowercase"),
                                    "min_uppercase": current.get("minUpperCase") or current.get("min_uppercase"),
                                    "min_number": current.get("minNumber") or current.get("min_number"),
                                    "min_symbol": current.get("minSymbol") or current.get("min_symbol"),
                                    "exclude_username": current.get("excludeUsername") or current.get("exclude_username"),
                                    "exclude_first_name": current.get("excludeFirstName") or current.get("exclude_first_name"),
                                    "exclude_last_name": current.get("excludeLastName") or current.get("exclude_last_name"),
                                    "exclude_email": current.get("excludeEmail") or current.get("exclude_email"),
                                    "password_history_count": current.get("historyCount") or current.get("history_count"),
                                    "password_expire_days": current.get("passwordExpireDays") or current.get("age", {}).get("expireInDays") or current.get("expire_days"),
                                    "password_min_age_minutes": current.get("passwordMinAgeMinutes") or current.get("age", {}).get("minAgeInMinutes") or current.get("min_age_minutes"),
                                    "lockout_attempts": current.get("lockoutAttempts") or current.get("lockout", {}).get("maxAttempts") or current.get("max_attempts"),
                                    "lockout_duration_minutes": current.get("lockoutDurationMinutes") or current.get("lockout", {}).get("autoUnlockMinutes") or current.get("auto_unlock_minutes")
                                }
                                if any(v is not None for v in extracted.values()):
                                    if not password_authenticator_settings:
                                        password_authenticator_settings = {
                                            "source": "Password Authenticator (Security > Authenticators > Password)",
                                            "authenticator_id": auth_id,
                                            "authenticator_name": full_authenticator.get("name"),
                                        }
                                    password_authenticator_settings.update({k: v for k, v in extracted.items() if v is not None})
                                    password_authenticator_settings["all_settings"] = current
                except Exception as e:  # _request records failed requests itself, so this is something else
                    self.client.record_unexpected(f"/authenticators/{auth_id}", e)
        
        # Also extract from password policies (for completeness)
        # Comprehensive extraction trying multiple methods and paths
        password_policy_requirements = []
        for policy in password_policies:
            policy_requirements = {
                "policy_id": policy.get("id"),
                "policy_name": policy.get("name"),
                "status": policy.get("status"),
                "source": "Password Policy",
                "settings": {}
            }
            
            policy_id = policy.get("id")
            if not policy_id:
                password_policy_requirements.append(policy_requirements)
                continue
            
            # Method 1: Extract from rules already loaded -> actions -> passwordChange
            for rule in policy.get("rules", []):
                actions = rule.get("actions", {})
                password_change = actions.get("passwordChange", {})
                if password_change:
                    # Extract all possible fields
                    extracted = {
                        "min_length": password_change.get("minLength"),
                        "max_length": password_change.get("maxLength"),
                        "min_lowercase": password_change.get("minLowerCase"),
                        "min_uppercase": password_change.get("minUpperCase"),
                        "min_number": password_change.get("minNumber"),
                        "min_symbol": password_change.get("minSymbol"),
                        "exclude_username": password_change.get("excludeUsername"),
                        "exclude_first_name": password_change.get("excludeFirstName"),
                        "exclude_last_name": password_change.get("excludeLastName"),
                        "exclude_email": password_change.get("excludeEmail"),
                        "password_history_count": password_change.get("historyCount"),
                        "password_expire_days": password_change.get("passwordExpireDays"),
                        "password_min_age_minutes": password_change.get("passwordMinAgeMinutes"),
                        "lockout_attempts": password_change.get("lockoutAttempts"),
                        "lockout_duration_minutes": password_change.get("lockoutDurationMinutes")
                    }
                    # Only update if we found at least one non-None value
                    if any(v is not None for v in extracted.values()):
                        policy_requirements["settings"].update(extracted)
            
            # Method 2: Fetch full policy details and inspect all possible paths
            if not policy_requirements["settings"] or all(v is None for v in policy_requirements["settings"].values()):
                try:
                    full_policy = self.client._request("GET", f"/policies/{policy_id}")
                    if full_policy:
                        # Try multiple nested paths for settings
                        paths_to_check = [
                            ("settings", "password"),
                            ("settings", "lockout"),
                            ("settings",),
                            ("password",),
                            ("lockout",),
                            ("_embedded", "settings"),
                            ("_embedded", "password"),
                        ]
                        
                        for path in paths_to_check:
                            current = full_policy
                            for key in path:
                                if isinstance(current, dict) and key in current:
                                    current = current[key]
                                else:
                                    current = None
                                    break
                            
                            if current and isinstance(current, dict):
                                # Extract from this path
                                extracted = {
                                    "min_length": current.get("minLength") or current.get("min_length"),
                                    "max_length": current.get("maxLength") or current.get("max_length"),
                                    "min_lowercase": current.get("minLowerCase") or current.get("min_lowercase"),
                                    "min_uppercase": current.get("minUpperCase") or current.get("min_uppercase"),
                                    "min_number": current.get("minNumber") or current.get("min_number"),
                                    "min_symbol": current.get("minSymbol") or current.get("min_symbol"),
                                    "exclude_username": current.get("excludeUsername") or current.get("exclude_username"),
                                    "password_history_count": current.get("historyCount") or current.get("historyCount") or current.get("history_count"),
                                    "lockout_attempts": current.get("maxAttempts") or current.get("lockoutAttempts") or current.get("max_attempts"),
                                    "lockout_duration_minutes": current.get("autoUnlockMinutes") or current.get("lockoutDurationMinutes") or current.get("auto_unlock_minutes")
                                }
                                if any(v is not None for v in extracted.values()):
                                    policy_requirements["settings"].update({k: v for k, v in extracted.items() if v is not None})
                        
                        # Also check rules in the full policy response (may have more detail)
                        full_policy_rules = full_policy.get("rules", [])
                        for rule in full_policy_rules:
                            # Check actions -> passwordChange
                            actions = rule.get("actions", {})
                            password_change = actions.get("passwordChange", {})
                            if password_change:
                                extracted = {
                                    "min_length": password_change.get("minLength"),
                                    "max_length": password_change.get("maxLength"),
                                    "min_lowercase": password_change.get("minLowerCase"),
                                    "min_uppercase": password_change.get("minUpperCase"),
                                    "min_number": password_change.get("minNumber"),
                                    "min_symbol": password_change.get("minSymbol"),
                                    "exclude_username": password_change.get("excludeUsername"),
                                    "exclude_first_name": password_change.get("excludeFirstName"),
                                    "exclude_last_name": password_change.get("excludeLastName"),
                                    "exclude_email": password_change.get("excludeEmail"),
                                    "password_history_count": password_change.get("historyCount"),
                                    "password_expire_days": password_change.get("passwordExpireDays"),
                                    "password_min_age_minutes": password_change.get("passwordMinAgeMinutes"),
                                    "lockout_attempts": password_change.get("lockoutAttempts"),
                                    "lockout_duration_minutes": password_change.get("lockoutDurationMinutes")
                                }
                                if any(v is not None for v in extracted.values()):
                                    policy_requirements["settings"].update({k: v for k, v in extracted.items() if v is not None})
                            
                            # Also check if settings are directly in the rule
                            rule_settings = rule.get("settings", {})
                            if rule_settings:
                                extracted = {
                                    "min_length": rule_settings.get("minLength"),
                                    "max_length": rule_settings.get("maxLength"),
                                    "min_lowercase": rule_settings.get("minLowerCase"),
                                    "min_uppercase": rule_settings.get("minUpperCase"),
                                    "min_number": rule_settings.get("minNumber"),
                                    "min_symbol": rule_settings.get("minSymbol"),
                                }
                                if any(v is not None for v in extracted.values()):
                                    policy_requirements["settings"].update({k: v for k, v in extracted.items() if v is not None})
                except Exception as e:  # _request records failed requests itself, so this is something else
                    self.client.record_unexpected(f"/policies/{policy_id}", e)
            
            # Method 3: Try fetching individual rules to get more detail
            if not policy_requirements["settings"] or all(v is None for v in policy_requirements["settings"].values()):
                try:
                    for rule in policy.get("rules", []):
                        rule_id = rule.get("id")
                        if rule_id:
                            try:
                                full_rule = self.client._request("GET", f"/policies/{policy_id}/rules/{rule_id}")
                                if full_rule:
                                    actions = full_rule.get("actions", {})
                                    password_change = actions.get("passwordChange", {})
                                    if password_change:
                                        extracted = {
                                            "min_length": password_change.get("minLength"),
                                            "max_length": password_change.get("maxLength"),
                                            "min_lowercase": password_change.get("minLowerCase"),
                                            "min_uppercase": password_change.get("minUpperCase"),
                                            "min_number": password_change.get("minNumber"),
                                            "min_symbol": password_change.get("minSymbol"),
                                            "exclude_username": password_change.get("excludeUsername"),
                                            "exclude_first_name": password_change.get("excludeFirstName"),
                                            "exclude_last_name": password_change.get("excludeLastName"),
                                            "exclude_email": password_change.get("excludeEmail"),
                                            "password_history_count": password_change.get("historyCount"),
                                            "password_expire_days": password_change.get("passwordExpireDays"),
                                            "password_min_age_minutes": password_change.get("passwordMinAgeMinutes"),
                                            "lockout_attempts": password_change.get("lockoutAttempts"),
                                            "lockout_duration_minutes": password_change.get("lockoutDurationMinutes")
                                        }
                                        if any(v is not None for v in extracted.values()):
                                            policy_requirements["settings"].update({k: v for k, v in extracted.items() if v is not None})
                            except Exception as e:  # _request records failed requests itself
                                self.client.record_unexpected(f"/policies/{policy_id}/rules/{rule_id}", e)
                except Exception as e:  # a rule that isn't an object
                    self.client.record_unexpected(f"/policies/{policy_id}/rules", e)
            
            # Method 4: Include raw policy data for debugging if still no settings found
            if not policy_requirements["settings"] or all(v is None for v in policy_requirements["settings"].values()):
                # Store the full policy structure for inspection
                policy_requirements["raw_policy_data"] = {
                    "policy_keys": list(policy.keys()),
                    "rules_count": known(len(policy.get("rules", [])), policy.get("rules")),
                    "first_rule_structure": policy.get("rules", [])[0] if policy.get("rules") else None,
                    "full_policy_sample": {k: v for k, v in policy.items() if k not in ["rules"]}  # Exclude rules to avoid huge output
                }
                policy_requirements["note"] = "Settings not found in standard locations. Raw policy data included above for inspection."
            
            password_policy_requirements.append(policy_requirements)
        
        # Combine both sources - Password Authenticator settings take precedence
        if password_authenticator_settings:
            password_policy_requirements.insert(0, password_authenticator_settings)
        
        # Summary
        users_checked = known(len(active_users), active_users, factors_failed)
        users_with_security_key = known(users_with_key, active_users, factors_failed)
        # Say only what was read: a rule that requires a key does not show who has one, or which model it is.
        if "security_key" in required_factors:
            enforced_note = "At least one sign-on policy rule requires a security key. " + (
                "The users who have one could not be counted, because the users or their factors could not all be read."
                if users_with_security_key is None else
                f"{users_with_security_key} of {users_checked} active users have an active security key enrolled.")
        else:
            enforced_note = "Every active user has an active security key enrolled. " + (
                "Whether a sign-on policy rule requires one is unknown, because a policy could not be read."
                if policies_failed else
                "No sign-on policy rule that requires one was found, so this shows enrollment, not a requirement.")
        evidence["summary"] = {
            "password_policies_count": known(len(password_policies), password_policies),
            "password_policy_requirements": password_policy_requirements,
            "mfa_enrollment_policies_count": known(len(mfa_policies), mfa_policies),
            "passwordless_authenticators_count": known(len(passwordless), authenticators),
            "default_2fa_methods_available": default_2fa_methods,
            "enforced_authentication_method_for_sign_on": enforced_methods,
            "security_key_enforced_for_application_sign_on": security_key_enforced,
            "users_with_security_key_enrolled": users_with_security_key,
            "total_active_users_checked": users_checked,
            "security_key_enrollment_percentage": percentage(users_with_security_key, users_checked),
            "note": {
                True: enforced_note,
                False: "Multiple authentication methods available. Review access policies to determine enforcement.",
                None: "Security key enforcement couldn't be determined: a policy, user or factor read failed, or the factor read budget ran out, so neither a policy requiring a security key nor a key for every active user could be confirmed, and neither ruled out.",
            }[security_key_enforced],
        }

    #    print(f"  ✓ Summary: {evidence['summary']}")
        return evidence

    # =========================================================================
    # Non-User Accounts
    # =========================================================================
    @_records_absent_features
    def collect_non_user_accounts_authentication(self) -> Dict:
        """Non-User Accounts.

        The KSI this maps to lives in the fetcher's fetcher.yaml (`ksis:`) --
        FedRAMP re-keys its indicators, and this code should not have to follow.
        """
        print("\n📌 Non-User Accounts")
        evidence = {
            "name": "Non-User Accounts",
            "data": {}
        }

        # 1. Service accounts - only definitive indicators (100% certain)
        print("  → Searching for service accounts using definitive indicators only...")
        service_accounts = []
        
        # Get all users, API tokens, apps, and groups first
        print("  → Fetching all users, API tokens, apps, and groups...")
        all_users = self.client.list_users()
        api_tokens = self.client.list_api_tokens()
        evidence["data"]["api_tokens"] = api_tokens
        apps = self.client.list_applications()
        groups = self.client.list_groups()
        # Which accounts are service accounts depends on every detection read below, so a failed one leaves the count unknown.
        detection_failed = unread(all_users, api_tokens, apps, groups)

        # Build API token owner map
        api_token_user_ids = set()
        api_token_details = {}
        for token in api_tokens:
            user_id = token.get("userId")
            if user_id:
                api_token_user_ids.add(user_id)
                if user_id not in api_token_details:
                    api_token_details[user_id] = []
                api_token_details[user_id].append({
                    "token_id": token.get("id"),
                    "token_name": token.get("name"),
                    "created": token.get("created")
                })
        
        # Build OAuth client assignments map (users assigned to OAuth apps as clients)
        # Service accounts are often used as OAuth clients for API authentication
        oauth_client_user_ids = set()
        oauth_client_details = {}
        for app in apps:
            if app.get("signOnMode") in ["OPENID_CONNECT", "OAUTH_2_0"]:
                app_id = app.get("id")
                try:
                    # Get app users (OAuth clients)
                    app_users = self.client.list_app_users(app_id)
                    detection_failed = detection_failed or unread(app_users)
                    for app_user in app_users:
                        user_id = app_user.get("id")
                        if user_id:
                            oauth_client_user_ids.add(user_id)
                            if user_id not in oauth_client_details:
                                oauth_client_details[user_id] = []
                            oauth_client_details[user_id].append({
                                "app_id": app_id,
                                "app_name": app.get("name"),
                                "app_label": app.get("label"),
                                "sign_on_mode": app.get("signOnMode")
                            })
                except Exception as e:  # _paginated_get records failed requests itself, so this is something else
                    self.client.record_unexpected(f"/apps/{app_id}/users", e)
                    detection_failed = True
        
        # Build service account group memberships map
        # Check for groups that might indicate service accounts (configurable)
        # Common patterns: groups with "service" in name, or dedicated service account groups
        service_account_group_ids = set()
        service_account_group_details = {}
        for group in groups:
            group_name = group.get("profile", {}).get("name", "").lower()
            # Look for groups that explicitly indicate service accounts
            # This is configurable - you can add your own group names here
            service_group_indicators = ["service account", "service-account", "service_account", "svc-account", "api-account"]
            if any(indicator in group_name for indicator in service_group_indicators):
                group_id = group.get("id")
                try:
                    members = self.client.list_group_members(group_id)
                    detection_failed = detection_failed or unread(members)
                    for member in members:
                        user_id = member.get("id")
                        if user_id:
                            service_account_group_ids.add(user_id)
                            if user_id not in service_account_group_details:
                                service_account_group_details[user_id] = []
                            service_account_group_details[user_id].append({
                                "group_id": group_id,
                                "group_name": group.get("profile", {}).get("name")
                            })
                except Exception as e:  # _paginated_get records failed requests itself, so this is something else
                    self.client.record_unexpected(f"/groups/{group_id}/users", e)
                    detection_failed = True
        
        # Service accounts the tenant declares explicitly (OKTA_KNOWN_SERVICE_ACCOUNTS).
        # NOTE: This method is name-dependent and should be phased out in favor of
        # more reliable methods like userType, API tokens, OAuth clients, etc.
        known_service_accounts = account_list_from_env("OKTA_KNOWN_SERVICE_ACCOUNTS")
        
        # Analyze each user for definitive service account indicators only
        print("  → Analyzing users for definitive service account indicators...")
        for user in all_users:
            user_id = user["id"]
            email = user.get("profile", {}).get("email", "").lower()
            login = user.get("profile", {}).get("login", "").lower()
            user_type = user.get("profile", {}).get("userType", "")
            
            # Collect definitive indicators only (name-independent methods)
            indicators = []
            is_service_account = False
            
            # Method 1: userType field (definitive - Okta's official field)
            # This is the most reliable method and should be set for all service accounts
            if user_type == "Service":
                indicators.append("userType=Service")
                is_service_account = True
            
            # Method 2: API token ownership (definitive - service accounts use API tokens for automation)
            # This is name-independent and reliable
            if user_id in api_token_user_ids:
                indicators.append("api_token_owner")
                is_service_account = True
            
            # Method 3: OAuth client assignment (definitive - service accounts often used as OAuth clients)
            # This is name-independent and indicates the account is used for API/service authentication
            if user_id in oauth_client_user_ids:
                indicators.append("oauth_client_assignment")
                is_service_account = True
            
            # Method 4: Service account group membership (definitive - if in dedicated service account group)
            # This is name-independent if groups are properly named/maintained
            if user_id in service_account_group_ids:
                indicators.append("service_account_group_member")
                is_service_account = True
            
            # Method 5: Service accounts named in OKTA_KNOWN_SERVICE_ACCOUNTS
            # NOTE: This is name-dependent and should be phased out. Consider setting userType=Service instead.
            if email in known_service_accounts or login in known_service_accounts:
                indicators.append(f"known_service_account={email or login}")
                is_service_account = True
            
            # Only add if we have at least one definitive indicator
            if is_service_account:
                # Check if we already added this user
                if not any(sa["id"] == user_id for sa in service_accounts):
                    # Get full user details for evidence
                    try:
                        user_detail = self.client.found_user(user_id) or user
                        factors = self.client.list_user_factors(user_id)
                        roles = self.client.list_user_roles(user_id)
                        
                        # Extract role information
                        role_info = []
                        if roles:
                            for role in roles:
                                role_info.append({
                                    "type": role.get("type"),
                                    "label": role.get("label"),
                                    "status": role.get("status")
                                })
                        
                        service_accounts.append({
                            "id": user_id,
                            "login": user_detail.get("profile", {}).get("login"),
                            "email": user_detail.get("profile", {}).get("email"),
                            "role": role_info,
                            "status": user_detail.get("status"),
                            "userType": user_detail.get("profile", {}).get("userType"),
                            "mfa_factors_count": known(len(factors) if factors else 0, factors),
                            "api_tokens_owned": api_token_details.get(user_id, []),
                            "oauth_client_assignments": oauth_client_details.get(user_id, []),
                            "service_account_groups": service_account_group_details.get(user_id, []),
                            "detection_method": " | ".join(indicators)
                        })
                    except Exception as e:  # the reads record failed requests themselves, so this is something else
                        self.client.record_unexpected(f"/users/{user_id}", e)
                        detection_failed = True
                        service_accounts.append({
                            "id": user_id,
                            "login": login,
                            "email": email,
                            "role": [],
                            "status": user.get("status"),
                            "userType": user_type,
                            "api_tokens_owned": api_token_details.get(user_id, []),
                            "oauth_client_assignments": oauth_client_details.get(user_id, []),
                            "service_account_groups": service_account_group_details.get(user_id, []),
                            "detection_method": " | ".join(indicators)
                        })
        
        evidence["data"]["service_accounts"] = service_accounts
        
        evidence["data"]["service_account_detection_methods"] = {
            "definitive_indicators_only": [
                "userType=Service (Okta's official service account field - MOST RELIABLE, name-independent)",
                "API token ownership (service accounts use API tokens for automation - name-independent)",
                "OAuth client assignment (service accounts used as OAuth clients for API authentication - name-independent)",
                "Service account group membership (membership in dedicated service account groups - name-independent if groups maintained)",
                "Known service account emails (explicitly identified - NAME-DEPENDENT, for backward compatibility only)"
            ],
            "recommendations": [
                "Set userType=Service for all service accounts (most reliable method)",
                "Use API token ownership or OAuth client assignments for name-independent detection",
                "Create and maintain a dedicated 'Service Accounts' group for additional detection",
                "Phase out email-based detection in favor of userType field"
            ],
            "note": "Only accounts with definitive indicators are included. Methods are prioritized by reliability and name-independence."
        }

        # 3. OAuth/OIDC applications (service apps)
        print("  → Fetching OAuth/OIDC applications...")
        apps = self.client.list_applications()
        oauth_apps = [a for a in apps if a.get("signOnMode") in ["OPENID_CONNECT", "SAML_2_0"]]
        evidence["data"]["oauth_apps"] = [{
            "id": a["id"],
            "name": a.get("name"),
            "label": a.get("label"),
            "signOnMode": a.get("signOnMode"),
            "status": a.get("status")
        } for a in oauth_apps]

        # 4. Authorization servers
        print("  → Fetching authorization servers...")
        auth_servers = self.client.list_authorization_servers()
        for server in auth_servers:
            server["scopes"] = self.client.list_auth_server_scopes(server["id"])
            server["policies"] = self.client.list_auth_server_policies(server["id"])
        evidence["data"]["authorization_servers"] = auth_servers

        # Summary - group by detection method for detailed evidence
        service_accounts_by_method = {}
        for sa in service_accounts:
            # Extract primary detection method
            methods = sa.get("detection_method", "unknown").split(" | ")
            primary_method = methods[0] if methods else "unknown"
            
            if primary_method not in service_accounts_by_method:
                service_accounts_by_method[primary_method] = []
            
            service_accounts_by_method[primary_method].append({
                "login": sa.get("login"),
                "email": sa.get("email"),
                "status": sa.get("status"),
                "all_indicators": methods
            })
        
        service_accounts_count = known(len(service_accounts), detection_failed)
        evidence["summary"] = {
            "service_accounts_count": service_accounts_count,
            "service_accounts_by_detection_method": service_accounts_by_method,
            "api_tokens_count": known(len(api_tokens), api_tokens),
            "api_token_owners_count": known(len(api_token_user_ids), api_tokens),
            "oauth_apps_count": known(len(oauth_apps), apps),
            "authorization_servers_count": known(len(auth_servers), auth_servers),
            "note": f"Service accounts identified using definitive indicators only: userType=Service, API token ownership, OAuth client assignments, service account group membership, or known service account emails. Total unique service accounts: {'unknown, a read failed' if service_accounts_count is None else service_accounts_count}. Methods are name-independent except for known email addresses."
        }

        print(f"  ✓ Summary: {evidence['summary']}")
        return evidence

    # =========================================================================
    # Just-in-Time Authorization
    # =========================================================================
    @_records_absent_features
    def collect_just_in_time_authorization(self) -> Dict:
        """Just-in-Time Authorization.

        The KSI this maps to lives in the fetcher's fetcher.yaml (`ksis:`) --
        FedRAMP re-keys its indicators, and this code should not have to follow.
        """
        print("\n📌 Just-in-Time Authorization")
        evidence = {
            "name": "Just-in-Time Authorization",
            "data": {}
        }

        # 1. Groups (role-based access)
        print("  → Fetching groups...")
        groups = self.client.list_groups()
        evidence["data"]["groups"] = [{
            "id": g["id"],
            "name": g.get("profile", {}).get("name"),
            "description": g.get("profile", {}).get("description"),
            "type": g.get("type")
        } for g in groups]

        # 2. Group rules (dynamic/automated membership - JIT)
        print("  → Fetching group rules (dynamic membership for JIT)...")
        group_rules = self.client.list_group_rules()
        # Analyze group rules for JIT indicators
        active_group_rules = [r for r in group_rules if r.get("status") == "ACTIVE"]
        evidence["data"]["group_rules"] = group_rules
        evidence["data"]["group_rules_analysis"] = {
            "total_rules": known(len(group_rules), group_rules),
            "active_rules": known(len(active_group_rules), group_rules),
            "rules_with_conditions": known(sum(1 for r in group_rules if r.get("conditions")), group_rules),
            "note": "Dynamic group rules enable Just-in-Time group membership based on user attributes"
        }

        # 3. Access policies (conditional access - JIT authorization)
        print("  → Fetching access policies (conditional access for JIT)...")
        access_policies = self.client.list_policies("ACCESS_POLICY")
        for policy in access_policies:
            policy["rules"] = self.client.list_policy_rules(policy["id"])
        evidence["data"]["access_policies"] = access_policies
        access_failed = unread(access_policies, *(p.get("rules") for p in access_policies))
        
        # Analyze access policies for JIT indicators
        # Build both the count list and detailed rules list from the same rules
        policies_with_conditions = []
        access_policy_rules_details = []
        for policy in access_policies:
            for rule in policy.get("rules", []):
                conditions = rule.get("conditions", {})
                if conditions:
                    # Add to count list
                    policies_with_conditions.append({
                        "policy_id": policy.get("id"),
                        "policy_name": policy.get("name"),
                        "rule_id": rule.get("id"),
                        "rule_name": rule.get("name"),
                        "has_conditions": True
                    })
                    # Add detailed rule information
                    access_policy_rules_details.append({
                        "policy_id": policy.get("id"),
                        "policy_name": policy.get("name"),
                        "rule_id": rule.get("id"),
                        "rule_name": rule.get("name"),
                        "status": rule.get("status"),
                        "conditions": conditions,
                        "actions": rule.get("actions")
                    })
        
        evidence["data"]["access_policies_analysis"] = {
            "total_policies": known(len(access_policies), access_policies),
            "policies_with_conditional_rules": known(len(policies_with_conditions), access_failed),
            "note": "Access policies with conditions enable Just-in-Time authorization based on context"
        }

        # 4. Sign-on policies (context-aware authentication - supports JIT)
        print("  → Fetching sign-on policies (context-aware authentication)...")
        signon_policies = self.client.list_policies("OKTA_SIGN_ON")
        for policy in signon_policies:
            policy["rules"] = self.client.list_policy_rules(policy["id"])
        evidence["data"]["sign_on_policies"] = signon_policies
        signon_failed = unread(signon_policies, *(p.get("rules") for p in signon_policies))
        
        # Build both the count list and detailed rules list from the same rules
        signon_policies_with_conditions = []
        signon_policy_rules_details = []
        for policy in signon_policies:
            for rule in policy.get("rules", []):
                conditions = rule.get("conditions", {})
                if conditions:
                    # Add to count list
                    signon_policies_with_conditions.append({
                        "policy_id": policy.get("id"),
                        "policy_name": policy.get("name"),
                        "rule_id": rule.get("id"),
                        "has_conditions": True
                    })
                    # Add detailed rule information
                    signon_policy_rules_details.append({
                        "policy_id": policy.get("id"),
                        "policy_name": policy.get("name"),
                        "rule_id": rule.get("id"),
                        "rule_name": rule.get("name"),
                        "status": rule.get("status"),
                        "conditions": conditions,
                        "actions": rule.get("actions")
                    })

        # 5. Applications with group assignments (role-based access)
        print("  → Fetching application access assignments...")
        apps = self.client.list_applications()
        app_summaries = []
        apps_with_group_assignments = 0
        apps_with_user_assignments = 0
        app_groups_failed = unread(apps)
        
        for app in apps[:50]:  # Sample first 50 apps
            app_id = app["id"]
            app_groups = self.client.list_app_groups(app_id)
            app_users = self.client.list_app_users(app_id)
            app_groups_failed = app_groups_failed or unread(app_groups)
            
            if len(app_groups) > 0:
                apps_with_group_assignments += 1
            if len(app_users) > 0:
                apps_with_user_assignments += 1
            
            app_summaries.append({
                "id": app_id,
                "name": app.get("name"),
                "label": app.get("label"),
                "status": app.get("status"),
                "sign_on_mode": app.get("signOnMode"),
                "assigned_groups_count": known(len(app_groups), app_groups),
                "assigned_users_count": known(len(app_users), app_users),
                "uses_group_based_access": len(app_groups) > 0,
                "assigned_group_ids": [g.get("id") for g in app_groups[:10]]
            })
        evidence["data"]["applications"] = app_summaries

        # 6. Authorization servers (OAuth/OIDC - supports JIT token issuance)
        print("  → Fetching authorization servers (OAuth/OIDC for JIT tokens)...")
        auth_servers = self.client.list_authorization_servers()
        for server in auth_servers:
            server["scopes"] = self.client.list_auth_server_scopes(server["id"])
            server["policies"] = self.client.list_auth_server_policies(server["id"])
        evidence["data"]["authorization_servers"] = auth_servers
        
        # Analyze authorization servers for JIT capabilities
        total_servers = known(len(auth_servers), auth_servers)
        total_scopes = known(sum(len(s.get("scopes", [])) for s in auth_servers),
                             auth_servers, *(s.get("scopes") for s in auth_servers))
        total_policies = known(sum(len(s.get("policies", [])) for s in auth_servers),
                               auth_servers, *(s.get("policies") for s in auth_servers))
        evidence["data"]["authorization_servers_analysis"] = {
            "total_servers": total_servers,
            "total_scopes": total_scopes,
            "total_policies": total_policies,
            "note": "Authorization servers enable Just-in-Time OAuth/OIDC token issuance with scoped access"
        }

        # 7. User-to-app assignments (showing JIT provisioning patterns)
        print("  → Analyzing user-to-app assignment patterns...")
        all_users = self.client.list_users(filter_query='status eq "ACTIVE"', sample=50)
        users_with_app_assignments = 0
        total_app_assignments = 0
        app_links_failed = unread(all_users)
        
        for user in all_users[:50]:  # Sample first 50 users
            try:
                # Get user's app links (assigned apps)
                user_apps = self.client._paginated_get(f"/users/{user['id']}/appLinks")
                app_links_failed = app_links_failed or unread(user_apps)
                if user_apps:
                    users_with_app_assignments += 1
                    total_app_assignments += len(user_apps)
            except Exception as e:  # _paginated_get records failed requests itself, so this is something else
                self.client.record_unexpected(f"/users/{user['id']}/appLinks", e)
                app_links_failed = True
        
        evidence["data"]["user_app_assignments_analysis"] = {
            "users_sampled": known(len(all_users[:50]), all_users),
            "users_with_app_assignments": known(users_with_app_assignments, app_links_failed),
            "average_apps_per_user": known(round(total_app_assignments / users_with_app_assignments, 2) if users_with_app_assignments > 0 else 0, app_links_failed),
            "note": "User-to-app assignments demonstrate role-based access control"
        }

        # 8. System logs - JIT access events (recent access grants)
        print("  → Fetching recent JIT access events from system logs...")
        since = (datetime.utcnow() - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        jit_events = self.client.get_system_logs(
            since=since,
            filter_query='eventType sw "user.session" or eventType sw "user.authentication" or eventType sw "app"',
            sample=100,
        )
        # Filter for events that indicate JIT access
        access_grant_events = [
            e for e in jit_events[:100] 
            if any(keyword in e.get("eventType", "").lower() for keyword in ["session", "authentication", "app"])
        ]
        evidence["data"]["recent_jit_access_events"] = access_grant_events[:50]

        # Summary - only show mechanisms that demonstrate JIT authorization compliance
        # Build a clean, positive summary showing what's configured
        
        total_applications = known(len(app_summaries), apps)
        apps_with_group_assignments = known(apps_with_group_assignments, app_groups_failed)
        group_based_percentage = percentage(apps_with_group_assignments, total_applications)
        
        # Extract group rules details
        group_rules_details = []
        for rule in group_rules:
            group_rules_details.append({
                "rule_id": rule.get("id"),
                "rule_name": rule.get("name"),
                "status": rule.get("status"),
                "conditions": rule.get("conditions"),
                "actions": rule.get("actions")
            })
        
        # Calculate percentages
        total_access_policies = known(len(access_policies), access_policies)
        conditional_access_policies = known(len(policies_with_conditions), access_failed)
        conditional_access_percentage = percentage(conditional_access_policies, total_access_policies)
        total_signon_policies = known(len(signon_policies), signon_policies)
        context_aware_signon_policies = known(len(signon_policies_with_conditions), signon_failed)
        context_aware_sign_on_percentage = percentage(context_aware_signon_policies, total_signon_policies)
        # For recent_access_activity, we'll use a percentage based on total possible events (this is a bit arbitrary, but shows activity)
        recent_access_percentage = known(min(100, round((len(access_grant_events) / 100 * 100), 1)) if access_grant_events else 0, jit_events)
        
        # Build summary with only configured mechanisms
        evidence["summary"] = {}
        
        # Conditional Access Policies (if configured)
        if len(policies_with_conditions) > 0 or access_failed:
            evidence["summary"]["conditional_access_policies"] = {
                "total_policies": total_access_policies,
                "policies_with_conditional_rules": conditional_access_policies,
                "conditional_rules_percentage": conditional_access_percentage,
                "rules_details": access_policy_rules_details,
                "description": "Context-aware authorization decisions based on user attributes, device, location, and other contextual factors"
            }
        
        # Context-Aware Sign-On Policies (if configured)
        if len(signon_policies_with_conditions) > 0 or signon_failed:
            evidence["summary"]["context_aware_sign_on"] = {
                "total_policies": total_signon_policies,
                "policies_with_conditions": context_aware_signon_policies,
                "context_aware_percentage": context_aware_sign_on_percentage,
                "rules_details": signon_policy_rules_details,
                "description": "Authentication decisions based on context (device, location, network, risk factors)"
            }
        
        # Group-Based App Assignments (if configured)
        if group_based_percentage is None or group_based_percentage > 0:
            evidence["summary"]["role_based_app_access"] = {
                "total_applications": total_applications,
                "applications_with_group_assignments": apps_with_group_assignments,
                "group_based_access_percentage": group_based_percentage,
                "description": "Role-based access control where applications are assigned to groups rather than individual users, enabling Just-in-Time access based on group membership"
            }
        
        # Dynamic Group Rules (only if configured)
        if len(active_group_rules) > 0 or unread(group_rules):
            evidence["summary"]["dynamic_group_membership"] = {
                "active_dynamic_rules": known(len(active_group_rules), group_rules),
                "rules_details": group_rules_details,
                "description": "Just-in-Time group membership automatically assigned based on user attributes"
            }
        
        # Authorization Servers (only if configured)
        if len(auth_servers) > 0 or unread(auth_servers):
            evidence["summary"]["oauth_oidc_authorization"] = {
                "authorization_servers": total_servers,
                "total_scopes": total_scopes,
                "authorization_policies": total_policies,
                "description": "Just-in-Time OAuth/OIDC token issuance with scoped, least-privileged access"
            }
        
        # Recent access activity (always show if there are events)
        if len(access_grant_events) > 0 or unread(jit_events):
            evidence["summary"]["recent_access_activity"] = {
                "access_events_last_7_days": known(len(access_grant_events), jit_events),
                "activity_percentage": recent_access_percentage,
                "description": "Recent authentication and authorization events demonstrating Just-in-Time access decisions"
            }

        print(f"  ✓ Summary: {evidence['summary']}")
        return evidence

    # =========================================================================
    # Least Privilege
    # =========================================================================
    @_records_absent_features
    def collect_least_privilege(self) -> Dict:
        """Least Privilege.

        The KSI this maps to lives in the fetcher's fetcher.yaml (`ksis:`) --
        FedRAMP re-keys its indicators, and this code should not have to follow.
        """
        print("\n📌 Least Privilege")
        evidence = {
            "name": "Least Privilege",
            "data": {}
        }

        # 1. Identify admin users - multiple detection methods
        print("  → Identifying admin users...")
        # Every read from here to the admin list decides who is an admin; a failed one leaves the admin counts unknown.
        detection_mark = self.client.mark()
        all_users = self.client.list_users(filter_query='status eq "ACTIVE"')
        admins = []
        admin_user_ids = set()
        
        # Super Admins the tenant declares explicitly (OKTA_KNOWN_SUPER_ADMINS).
        known_super_admin_emails = account_list_from_env("OKTA_KNOWN_SUPER_ADMINS")
        
        # Method 0: Explicitly check the configured Super Admin logins
        if known_super_admin_emails:
            print(f"      Method 0: Explicitly checking {len(known_super_admin_emails)} configured Super Admin login(s)...")
        for user in all_users:
            email = user.get("profile", {}).get("email", "").lower()
            login = user.get("profile", {}).get("login", "").lower()
            
            if email in known_super_admin_emails or login in known_super_admin_emails:
                print(f"        ✓ Found configured Super Admin: {email or login}")
                # Full user details, or the listed ones when Okta has none: a configured Super Admin is added either way.
                user_detail = self.client.found_user(user["id"]) or user
                if user["id"] not in admin_user_ids:
                    admin_user_ids.add(user["id"])
                    admins.append({
                        "id": user["id"],
                        "login": user_detail.get("profile", {}).get("login"),
                        "email": user_detail.get("profile", {}).get("email"),
                        "name": f"{user_detail.get('profile', {}).get('firstName', '')} {user_detail.get('profile', {}).get('lastName', '')}".strip(),
                        "detection_method": "known_super_admin_email",
                        "is_super_admin": True,
                        "admin_type": "SUPER_ADMIN"
                    })
                else:
                    # Update existing admin entry to mark as Super Admin
                    for admin in admins:
                        if admin["id"] == user["id"]:
                            admin["is_super_admin"] = True
                            admin["admin_type"] = "SUPER_ADMIN"
                            break

        # Standard role assignment. Group name and the allowlist do not see a
        # SUPER_ADMIN role granted directly to the user.
        print("      Checking assigned standard roles...")

        def mark_super_admin(user_obj: Dict, detection_method: str) -> None:
            user_id = user_obj["id"]
            profile = user_obj.get("profile", {})
            if user_id in admin_user_ids:
                for admin in admins:
                    if admin["id"] != user_id:
                        continue
                    admin["is_super_admin"] = True
                    admin["admin_type"] = "SUPER_ADMIN"
                    current = admin.get("detection_method") or ""
                    if detection_method not in current.split(" | "):
                        admin["detection_method"] = (
                            f"{current} | {detection_method}" if current else detection_method
                        )
                    break
                return
            admin_user_ids.add(user_id)
            admins.append({
                "id": user_id,
                "login": profile.get("login"),
                "email": profile.get("email"),
                "name": f"{profile.get('firstName', '')} {profile.get('lastName', '')}".strip(),
                "detection_method": detection_method,
                "is_super_admin": True,
                "admin_type": "SUPER_ADMIN",
            })

        role_super_admins = 0
        for user in all_users:
            roles = self.client.list_user_roles(user["id"])
            if any(
                (role.get("type") or "").upper() == "SUPER_ADMIN"
                and (role.get("status") or "ACTIVE").upper() == "ACTIVE"
                for role in roles
            ):
                login = user.get("profile", {}).get("login") or user.get("profile", {}).get("email")
                print(f"        ✓ Assigned SUPER_ADMIN role: {login}")
                mark_super_admin(user, "assigned_role")
                role_super_admins += 1
        print(f"        Found {role_super_admins} user(s) with an assigned SUPER_ADMIN role")
        
        # Method 1: Check admin groups (Okta Administrators, etc.)
        print("      Method 2: Checking admin groups...")
        groups = self.client.list_groups()
        admin_group_names = ["Okta Administrators", "Administrators", "Super Admin", "Org Admin", "admin", "Admin"]
        admin_groups_found = []
        
        # Debug: List all groups to help identify admin groups
        print(f"        Total groups found: {len(groups)}")
        print("        All groups:")
        for group in groups:
            group_name = group.get("profile", {}).get("name", "")
            group_type = group.get("type", "")
            print(f"          - {group_name} (type: {group_type})")
        
        for group in groups:
            group_name = group.get("profile", {}).get("name", "")
            group_type = group.get("type", "")
            
            # Check if group name contains admin keywords OR if it's a BUILT_IN group (Okta system groups)
            is_admin_group = any(admin_name.lower() in group_name.lower() for admin_name in admin_group_names)
            is_builtin_admin = (group_type == "BUILT_IN" and "admin" in group_name.lower())
            
            if is_admin_group or is_builtin_admin:
                admin_groups_found.append(group_name)
                print(f"        Found admin group: {group_name} (type: {group_type})")
                try:
                    members = self.client.list_group_members(group["id"])
                    print(f"          Group has {len(members)} members")
                    for member in members:
                        if member["id"] not in admin_user_ids:
                            admin_user_ids.add(member["id"])
                            # Full user details, or the member's own when Okta has none
                            user = self.client.found_user(member["id"])
                            admins.append({
                                "id": member["id"],
                                "login": user.get("profile", {}).get("login") if user else member.get("profile", {}).get("login"),
                                "email": user.get("profile", {}).get("email") if user else member.get("profile", {}).get("email"),
                                "name": f"{user.get('profile', {}).get('firstName', '')} {user.get('profile', {}).get('lastName', '')}".strip() if user else "",
                                "detection_method": f"admin_group={group_name}"
                            })
                except Exception as e:  # _paginated_get records failed requests itself, so this is something else
                    self.client.record_unexpected(f"/groups/{group['id']}/users", e)
        
        if not admin_groups_found:
            print("        ⚠️ No admin groups found with standard names. Checking all BUILT_IN groups...")
            # Check all BUILT_IN groups as they might be admin groups
            for group in groups:
                if group.get("type") == "BUILT_IN":
                    group_name = group.get("profile", {}).get("name", "")
                    try:
                        members = self.client.list_group_members(group["id"])
                        if len(members) > 0:
                            print(f"        Checking BUILT_IN group: {group_name} ({len(members)} members)")
                            for member in members:
                                if member["id"] not in admin_user_ids:
                                    admin_user_ids.add(member["id"])
                                    user = self.client.found_user(member["id"])
                                    admins.append({
                                        "id": member["id"],
                                        "login": user.get("profile", {}).get("login") if user else member.get("profile", {}).get("login"),
                                        "email": user.get("profile", {}).get("email") if user else member.get("profile", {}).get("email"),
                                        "name": f"{user.get('profile', {}).get('firstName', '')} {user.get('profile', {}).get('lastName', '')}".strip() if user else "",
                                        "detection_method": f"builtin_group={group_name}"
                                    })
                    except Exception as e:  # _paginated_get records failed requests itself, so this is something else
                        self.client.record_unexpected(f"/groups/{group['id']}/users", e)
        
        # Method 3: Check API token owners (read-only admins often have API tokens)
        print("      Method 3: Checking API token owners...")
        try:
            api_tokens = self.client.list_api_tokens()
            for token in api_tokens:
                user_id = token.get("userId")
                user = self.client.found_user(user_id) if user_id and user_id not in admin_user_ids else None
                if user:
                    admin_user_ids.add(user_id)
                    admins.append({
                        "id": user_id,
                        "login": user.get("profile", {}).get("login"),
                        "email": user.get("profile", {}).get("email"),
                        "name": f"{user.get('profile', {}).get('firstName', '')} {user.get('profile', {}).get('lastName', '')}".strip(),
                        "detection_method": "api_token_owner",
                        "api_token_name": token.get("name")
                    })
        except Exception as e:  # _paginated_get records failed requests itself, so this is something else
            self.client.record_unexpected("/api-tokens", e)
        
        # Method 4: Check system logs for admin actions (users who performed admin tasks)
        print("      Method 4: Checking system logs for admin actions...")
        try:
            since = (datetime.utcnow() - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
            # Look for admin-related event types
            admin_event_types = [
                "user.admin.privilege.grant",
                "user.admin.privilege.revoke",
                "user.admin.role.assign",
                "user.admin.role.unassign",
                "system.config.update",
                "policy.rule.create",
                "policy.rule.update",
                "policy.rule.delete"
            ]
            
            admin_action_users = set()
            for event_type in admin_event_types[:3]:  # Check first 3 to avoid too many API calls
                try:
                    logs = self.client.get_system_logs(
                        since=since,
                        filter_query=f'eventType eq "{event_type}"',
                        limit=50
                    )
                    for log in logs:
                        actor = log.get("actor", {})
                        if actor.get("type") == "User":
                            user_id = actor.get("id")
                            if user_id and user_id not in admin_user_ids:
                                admin_action_users.add(user_id)
                except Exception as e:  # _paginated_get records failed requests itself, so this is something else
                    self.client.record_unexpected("/logs", e)
            
            # Get details for users who performed admin actions
            for user_id in sorted(admin_action_users):
                user = self.client.found_user(user_id)
                if user:
                    admin_user_ids.add(user_id)
                    admins.append({
                        "id": user_id,
                        "login": user.get("profile", {}).get("login"),
                        "email": user.get("profile", {}).get("email"),
                        "name": f"{user.get('profile', {}).get('firstName', '')} {user.get('profile', {}).get('lastName', '')}".strip(),
                        "detection_method": "admin_actions_in_logs"
                    })
            print(f"        Found {len(admin_action_users)} users with admin actions in logs")
        except Exception as e:  # the reads record failed requests themselves, so this is something else
            self.client.record_unexpected("/logs", e)
        
        # Method 5: Check users assigned to Okta Admin Console app
        print("      Method 5: Checking users assigned to Okta Admin Console...")
        try:
            apps = self.client.list_applications()
            admin_console_app = None
            for app in apps:
                app_name = app.get("name", "").lower()
                app_label = app.get("label", "").lower()
                if "okta admin" in app_name or "okta admin" in app_label or "admin console" in app_name:
                    admin_console_app = app
                    print(f"        Found admin app: {app.get('name')} (id: {app.get('id')})")
                    break
            
            if admin_console_app:
                app_users = self.client.list_app_users(admin_console_app["id"])
                print(f"        Admin console has {len(app_users)} assigned users")
                for app_user in app_users:
                    user_id = app_user.get("id")
                    if user_id and user_id not in admin_user_ids:
                        user = self.client.found_user(user_id)
                        if user:
                            admin_user_ids.add(user_id)
                            admins.append({
                                "id": user_id,
                                "login": user.get("profile", {}).get("login"),
                                "email": user.get("profile", {}).get("email"),
                                "name": f"{user.get('profile', {}).get('firstName', '')} {user.get('profile', {}).get('lastName', '')}".strip(),
                                "detection_method": "admin_console_app_assignment"
                            })
        except Exception as e:  # the reads record failed requests themselves, so this is something else
            self.client.record_unexpected("/apps", e)
        
        # Method 6: Comprehensive system log search for admin users (STRICT - only actual admin actions)
        print("      Method 6: Checking system logs for STRICT admin actions only...")
        try:
            since = (datetime.utcnow() - timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
            # Only search for HIGH-PRIVILEGE admin events (not policy evaluation, which regular users trigger)
            strict_admin_event_types = [
                "user.admin.privilege.grant",
                "user.admin.privilege.revoke",
                "user.admin.role.assign",
                "user.admin.role.unassign",
                "system.config.update",
                "system.config.create",
                "system.config.delete",
                "policy.rule.create",
                "policy.rule.update",
                "policy.rule.delete",
                "policy.lifecycle.create",
                "policy.lifecycle.update",
                "policy.lifecycle.delete",
                "group.user_membership.add",
                "group.user_membership.remove",
                "app.user_membership.add",
                "app.user_membership.remove",
                "user.lifecycle.create",
                "user.lifecycle.activate",
                "user.lifecycle.deactivate",
                "user.lifecycle.suspend",
                "user.lifecycle.unsuspend"
            ]
            
            admin_log_users = set()
            # Only check for these specific high-privilege events
            for event_type in strict_admin_event_types[:10]:  # Check first 10 to avoid too many API calls
                try:
                    logs = self.client.get_system_logs(
                        since=since,
                        filter_query=f'eventType eq "{event_type}"',
                        limit=50
                    )
                    for log in logs:
                        actor = log.get("actor", {})
                        if actor.get("type") == "User":
                            user_id = actor.get("id")
                            if user_id:
                                # Only add if they don't already have admin roles (to avoid duplicates)
                                # We'll verify they have admin roles before adding
                                admin_log_users.add((user_id, event_type))
                except Exception as e:  # _paginated_get records failed requests itself, so this is something else
                    self.client.record_unexpected("/logs", e)
            
            # Get details for users found in logs
            for user_id, event_type in sorted(admin_log_users):
                if user_id not in admin_user_ids:
                    user = self.client.found_user(user_id)
                    if user:
                        admin_user_ids.add(user_id)
                        admins.append({
                            "id": user_id,
                            "login": user.get("profile", {}).get("login"),
                            "email": user.get("profile", {}).get("email"),
                            "name": f"{user.get('profile', {}).get('firstName', '')} {user.get('profile', {}).get('lastName', '')}".strip(),
                            "detection_method": f"admin_activity_in_logs ({event_type})"
                        })
            print(f"        Found {len([u for u in admin_log_users if u[0] in admin_user_ids])} users with admin activities")
        except Exception as e:  # the reads record failed requests themselves, so this is something else
            self.client.record_unexpected("/logs", e)
        
        # Method 7: Check for users who created/modified critical resources
        print("      Method 7: Checking users who created/modified users, groups, or policies...")
        try:
            since = (datetime.utcnow() - timedelta(days=180)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
            creation_events = [
                "user.lifecycle.create",
                "group.lifecycle.create",
                "policy.rule.create",
                "policy.lifecycle.create"
            ]
            
            resource_creators = set()
            for event_type in creation_events:
                try:
                    logs = self.client.get_system_logs(since=since, filter_query=f'eventType eq "{event_type}"', limit=100)
                    for log in logs:
                        actor = log.get("actor", {})
                        if actor.get("type") == "User":
                            user_id = actor.get("id")
                            if user_id:
                                resource_creators.add(user_id)
                except Exception as e:  # _paginated_get records failed requests itself, so this is something else
                    self.client.record_unexpected("/logs", e)
            
            for user_id in sorted(resource_creators):
                if user_id not in admin_user_ids:
                    user = self.client.found_user(user_id)
                    if user:
                        admin_user_ids.add(user_id)
                        admins.append({
                            "id": user_id,
                            "login": user.get("profile", {}).get("login"),
                            "email": user.get("profile", {}).get("email"),
                            "name": f"{user.get('profile', {}).get('firstName', '')} {user.get('profile', {}).get('lastName', '')}".strip(),
                            "detection_method": "resource_creator"
                        })
            verified_resource_creators = len([u for u in resource_creators if u in admin_user_ids])
            print(f"        Found {len(resource_creators)} users who created resources, {verified_resource_creators} identified as admins")
        except Exception as e:  # the reads record failed requests themselves, so this is something else
            self.client.record_unexpected("/logs", e)
        
        users_by_id = {user["id"]: user for user in all_users if user.get("id")}
        kept_admins = []
        for admin in admins:
            user = users_by_id.get(admin["id"]) or self.client.found_user(admin["id"])
            status = (user or {}).get("status")
            admin["status"] = status
            # Locked-out or suspended admins keep their access, so only deprovisioned ones are left out.
            if str(status or "").upper() == "DEPROVISIONED":
                admin_user_ids.discard(admin["id"])
                continue
            kept_admins.append(admin)
        admins = kept_admins
        evidence["data"]["admin_users"] = admins
        detection_failed = self.client.failed_since(detection_mark)
        
        # Identify regular users (non-admins) - before summary calculation
        regular_users = []
        for user in all_users:
            if user["id"] not in admin_user_ids:
                regular_users.append({
                    "email": user.get("profile", {}).get("email"),
                    "name": f"{user.get('profile', {}).get('firstName', '')} {user.get('profile', {}).get('lastName', '')}".strip(),
                    "status": user.get("status")
                })
        
        evidence["data"]["regular_users"] = regular_users
        
        # Debug summary: List all users checked
        print(f"\n      📊 Detection Summary:")
        print(f"        Total users checked: {len(all_users)}")
        print(f"        Admin users found: {len(admins)}")
        print(f"        All users in org:")
        for user in all_users:
            login = user.get("profile", {}).get("login", "unknown")
            email = user.get("profile", {}).get("email", "").lower()
            status = user.get("status", "unknown")
            is_admin = "✓ ADMIN" if user["id"] in admin_user_ids else ""
            is_super = "⭐ SUPER ADMIN" if any(
                admin.get("id") == user["id"] and admin.get("is_super_admin") for admin in admins
            ) else ""
            print(f"          - {login} ({status}) {is_admin} {is_super}")
        
        # Highlight the configured Super Admins
        if known_super_admin_emails:
            print(f"\n      ⭐ Configured Super Admins:")
        for email in known_super_admin_emails:
            found = any(
                user.get("profile", {}).get("email", "").lower() == email.lower() or
                user.get("profile", {}).get("login", "").lower() == email.lower()
                for user in all_users
            )
            is_detected = any(
                admin.get("email", "").lower() == email.lower() or
                admin.get("login", "").lower() == email.lower()
                for admin in admins
            )
            status = "✓ FOUND & DETECTED" if found and is_detected else "✓ FOUND (but not detected as admin)" if found else "✗ NOT FOUND"
            print(f"        - {email}: {status}")
        
        print(f"\n      🔍 If Super Admins are missing, they may be:")
        print(f"        1. In a group not named 'Okta Administrators'")
        print(f"        2. Not assigned to the Okta Admin Console app")
        print(f"        3. Not assigned the standard SUPER_ADMIN role, and not listed in known_super_admins")
        print(f"        4. Check Okta Admin Console manually to verify admin assignments")

        # 2. Group membership analysis
        print("  → Analyzing group memberships...")
        groups = self.client.list_groups()
        group_sizes = []
        for group in groups[:50]:  # Sample first 50
            members = self.client.list_group_members(group["id"])
            group_sizes.append({
                "id": group["id"],
                "name": group.get("profile", {}).get("name"),
                "type": group.get("type"),
                "member_count": known(len(members), members)
            })
        evidence["data"]["group_memberships"] = group_sizes

        # Summary - categorize admins by type (Super Admin vs Read-Only Admin)
        total_users = known(len(all_users), all_users)
        admin_count = known(len(admins), detection_failed)
        
        # Categorize admins by type
        super_admins = []
        read_only_admins = []
        other_admins = []
        
        for admin in admins:
            email = admin.get("email", "").lower()
            login = admin.get("login", "").lower()
            is_super = admin.get("is_super_admin", False)
            admin_type = admin.get("admin_type", "")
            
            # Check if Super Admin by known email or explicit flag
            is_super_admin = (
                is_super or
                admin_type == "SUPER_ADMIN" or
                email in known_super_admin_emails or
                login in known_super_admin_emails
            )
            
            # Check if Read-Only Admin
            is_read_only = (
                admin.get("detection_method") == "api_token_owner"
            )
            
            # Simplified admin summary
            admin_summary = {
                "email": admin.get("email"),
                "name": admin.get("name")
            }
            
            if is_super_admin:
                super_admins.append(admin_summary)
            elif is_read_only:
                read_only_admins.append(admin_summary)
            else:
                other_admins.append(admin_summary)
        
        # Create organized summary
        regular_user_count = known(len(regular_users), detection_failed)
        evidence["summary"] = {
            "total_active_users": total_users,
            "admin_users_count": admin_count,
            "regular_users_count": regular_user_count,
            "admin_percentage": percentage(admin_count, total_users, 2),
            "regular_user_percentage": percentage(regular_user_count, total_users, 2),
            "super_admin_count": known(len(super_admins), detection_failed),
            "super_admins": super_admins,
            "read_only_admin_count": known(len(read_only_admins), detection_failed),
            "read_only_admins": read_only_admins,
            "other_admin_count": known(len(other_admins), detection_failed),
            "other_admins": other_admins,
            "groups_analyzed": known(len(group_sizes), groups)
        }

        # Print organized summary in JSON-like format
        print(f"  ✓ Summary:")
        print(f"    {{")
        print(f"      \"total_active_users\": {total_users},")
        print(f"      \"admin_users_count\": {admin_count},")
        print(f"      \"regular_users_count\": {regular_user_count},")
    #    print(f"      \"admin_percentage\": {evidence['summary']['admin_percentage']},")
    #    print(f"      \"regular_user_percentage\": {evidence['summary']['regular_user_percentage']},")
        print(f"      \"super_admin_count\": {len(super_admins)},")
        print(f"      \"super_admins\": [")
        for i, sa in enumerate(super_admins):
            comma = "," if i < len(super_admins) - 1 else ""
            name_escaped = json.dumps(sa['name'])
            email_escaped = json.dumps(sa['email'])
            print(f"        {{")
        #    print(f"          \"name\": {name_escaped},")
        #    print(f"          \"email\": {email_escaped}")
            print(f"        }}{comma}")
        print(f"      ],")
        print(f"      \"read_only_admin_count\": {len(read_only_admins)},")
        print(f"      \"read_only_admins\": [")
        for i, roa in enumerate(read_only_admins):
            comma = "," if i < len(read_only_admins) - 1 else ""
            name_escaped = json.dumps(roa['name'])
            email_escaped = json.dumps(roa['email'])
            print(f"        {{")
        #    print(f"          \"name\": {name_escaped},")
        #    print(f"          \"email\": {email_escaped}")
            print(f"        }}{comma}")
        print(f"      ],")
        if other_admins:
            print(f"      \"other_admin_count\": {len(other_admins)},")
            print(f"      \"other_admins\": [")
            for i, oa in enumerate(other_admins):
                comma = "," if i < len(other_admins) - 1 else ""
                name_escaped = json.dumps(oa['name'])
                email_escaped = json.dumps(oa['email'])
                print(f"        {{")
        #        print(f"          \"name\": {name_escaped},")
        #        print(f"          \"email\": {email_escaped}")
                print(f"        }}{comma}")
            print(f"      ],")
        print(f"      \"groups_analyzed\": {len(group_sizes)}")
        print(f"    }}")
        
        return evidence

    # =========================================================================
    # Suspicious Activity
    # =========================================================================
    @_records_absent_features
    def collect_suspicious_activity_management(self) -> Dict:
        """Suspicious Activity.

        The KSI this maps to lives in the fetcher's fetcher.yaml (`ksis:`) --
        FedRAMP re-keys its indicators, and this code should not have to follow.
        """
        print("\n📌 Suspicious Activity")
        evidence = {
            "name": "Suspicious Activity",
            "data": {}
        }

        since = (datetime.utcnow() - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%S.000Z")

        # 1. Security threat events
        print("  → Fetching security events...")
        security_events = self.client.get_system_logs(
            since=since,
            filter_query='eventType sw "security."'
        )
        evidence["data"]["security_events"] = kept(security_events, 50)

        # 2. Failed authentication attempts
        print("  → Fetching failed authentication logs...")
        failed_auths = self.client.get_system_logs(
            since=since,
            filter_query='outcome.result eq "FAILURE"'
        )
        evidence["data"]["failed_authentications"] = kept(failed_auths, 50)

        # 3. Account lockout events
        print("  → Fetching account lockout events...")
        lockouts = self.client.get_system_logs(
            since=since,
            filter_query='eventType eq "user.account.lock"'
        )
        evidence["data"]["account_lockouts"] = kept(lockouts)

        # 4. Suspended users (result of suspicious activity response)
        print("  → Fetching suspended users...")
        suspended = self.client.list_users(filter_query='status eq "SUSPENDED"')
        evidence["data"]["suspended_users"] = None if unread(suspended) else [{
            "id": u["id"],
            "login": u.get("profile", {}).get("login"),
            "statusChanged": u.get("statusChanged")
        } for u in suspended]

        # 5. ThreatInsight settings (Security > Identity Threat Protection > ThreatInsight)
        print("  → Fetching ThreatInsight settings...")
        threat_insight_action = "none"
        threat_insight_exempt_zones = []
        threat_insight_configured = False
        # A failed or unexpected read comes back as a PartialDict, so the summary's ThreatInsight fields read null.
        threat_insight_settings = self.client.get_threat_insight_settings()
        # null when unread; {} when read and absent (a 404, or the feature not enabled)
        evidence["data"]["threat_insight_settings"] = None if unread(threat_insight_settings) else threat_insight_settings
        if threat_insight_settings:
            threat_insight_action = threat_insight_settings.get("action", "none")
            threat_insight_exempt_zones = threat_insight_settings.get("excludeZones")
            if threat_insight_exempt_zones is None:
                threat_insight_exempt_zones = threat_insight_settings.get("exemptZones") or []
            threat_insight_configured = threat_insight_action != "none" and threat_insight_action is not None

        # 6. Behavior Detection rules (Security > Behavior Detection)
        print("  → Fetching Behavior Detection rules...")
        behaviors = []
        active_behaviors = []
        behavior_types = {}
        
        try:
            behaviors = self.client.list_behaviors()
            evidence["data"]["behavior_detection_rules"] = kept(behaviors)
            if behaviors:
                active_behaviors = [b for b in behaviors if b.get("status") == "ACTIVE"]
                for behavior in active_behaviors:
                    behavior_type = behavior.get("type", "unknown")
                    behavior_types[behavior_type] = behavior_types.get(behavior_type, 0) + 1
        except Exception as e:
            # Unknown, not "none": the summary's Behavior Detection fields read null.
            self.client.record_unexpected("/behaviors", e)
            behaviors, active_behaviors, behavior_types = PartialList(), [], {}
            evidence["data"]["behavior_detection_rules"] = None

        # 7. ThreatInsight events from system logs
        print("  → Fetching ThreatInsight events from system logs...")
        threat_insight_events = []
        try:
            threat_insight_events = self.client.get_system_logs(
                since=since,
                filter_query='eventType sw "security.threat.detected" or eventType sw "security.threat.blocked"'
            )
        except Exception as e:
            self.client.record_unexpected("/logs", e)
            threat_insight_events = PartialList()
        evidence["data"]["threat_insight_events"] = kept(threat_insight_events, 50)

        # 8. Behavior-based security events
        print("  → Fetching behavior-based security events...")
        behavior_events = []
        try:
            behavior_events = self.client.get_system_logs(
                since=since,
                filter_query='eventType sw "user.session.risk" or eventType sw "user.authentication.risk"'
            )
        except Exception as e:
            self.client.record_unexpected("/logs", e)
            behavior_events = PartialList()
        evidence["data"]["behavior_based_security_events"] = kept(behavior_events, 50)

        # Summary - only show mechanisms that demonstrate suspicious activity detection
        evidence["summary"] = {
            "security_event_monitoring": {
                "security_events_last_30_days": known(len(security_events), security_events),
                "failed_auth_attempts": known(len(failed_auths), failed_auths),
                "account_lockouts": known(len(lockouts), lockouts),
                "suspended_users": known(len(suspended), suspended),
                "description": "Security event monitoring tracks failed authentications, account lockouts, and suspended accounts"
            }
        }
        
        # ThreatInsight (if configured)
        if threat_insight_configured or threat_insight_settings or unread(threat_insight_settings):
            evidence["summary"]["threat_insight"] = {
                "configured": known(threat_insight_configured, threat_insight_settings),
                "action": known(threat_insight_action, threat_insight_settings),
                "exempt_zones_count": known(len(threat_insight_exempt_zones), threat_insight_settings),
                "threat_events_detected": known(len(threat_insight_events), threat_insight_events),
                "description": "ThreatInsight monitors and responds to authentication requests from IPs exhibiting suspicious behaviors. Can log, rate limit, or block based on threat level."
            }
        
        # Behavior Detection (if configured)
        if len(active_behaviors) > 0 or unread(behaviors):
            evidence["summary"]["behavior_detection"] = {
                "total_rules": known(len(behaviors), behaviors),
                "active_rules": known(len(active_behaviors), behaviors),
                "behavior_types_configured": known(behavior_types, behaviors),
                "behavior_based_events": known(len(behavior_events), behavior_events),
                "description": "Behavior Detection rules couldn't be read." if unread(behaviors) else f"Behavior Detection rules monitor for anomalous user behavior patterns. {len(active_behaviors)} active rule(s) configured for: {', '.join(behavior_types.keys())}"
            }
        
        # Overall note
        detection_mechanisms = [] if unread(security_events) else ["security event monitoring"]
        if threat_insight_configured:
            detection_mechanisms.append("ThreatInsight")
        if len(active_behaviors) > 0:
            detection_mechanisms.append("Behavior Detection")
        
        mechanism_reads = (("Security event monitoring", security_events), ("ThreatInsight", threat_insight_settings),
                           ("Behavior Detection", behaviors))
        unknown = [name for name, source in mechanism_reads if unread(source)]
        description = (f"Suspicious activity detection is implemented through {', '.join(detection_mechanisms)}."
                       if detection_mechanisms else "No suspicious activity detection mechanism could be confirmed.")
        if unknown:
            it = "it is" if len(unknown) == 1 else "they are"
            names = " and ".join([", ".join(unknown[:-1]), unknown[-1]] if len(unknown) > 2 else unknown)
            description += f" {names} couldn't be read, so whether {it} configured is unknown."
        else:
            description += (" These mechanisms enable automated detection, logging, and response to suspicious "
                            "authentication patterns and behaviors.")
        evidence["summary"]["suspicious_activity_detection"] = {
            "mechanisms_configured": known(len(detection_mechanisms), *(source for _, source in mechanism_reads)),
            "mechanisms": known(detection_mechanisms, *(source for _, source in mechanism_reads)),
            "description": description,
        }

        print(f"  ✓ Summary: {evidence['summary']}")
        return evidence

    # =========================================================================
    # Automated Account Management
    # =========================================================================
    @_records_absent_features
    def collect_automated_account_management(self) -> Dict:
        """Automated Account Management.

        The KSI this maps to lives in the fetcher's fetcher.yaml (`ksis:`) --
        FedRAMP re-keys its indicators, and this code should not have to follow.
        """
        print("\n📌 Automated Account Management")
        evidence = {
            "name": "Automated Account Management",
            "data": {}
        }

        since = (datetime.utcnow() - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%S.000Z")

        # 1. User status distribution
        print("  → Fetching user status distribution...")
        all_users = self.client.list_users()
        status_counts = {}
        for user in all_users:
            status = user.get("status", "UNKNOWN")
            status_counts[status] = status_counts.get(status, 0) + 1
        evidence["data"]["user_status_distribution"] = known(status_counts, all_users)

        # 2. Deprovisioned users
        print("  → Fetching deprovisioned users...")
        deprovisioned = self.client.list_users(filter_query='status eq "DEPROVISIONED"')
        evidence["data"]["deprovisioned_users"] = [{
            "id": u["id"],
            "login": u.get("profile", {}).get("login"),
            "statusChanged": u.get("statusChanged")
        } for u in deprovisioned[:50]]

        # 3. Group rules (automated membership)
        print("  → Fetching automated group rules...")
        group_rules = self.client.list_group_rules()
        evidence["data"]["group_automation_rules"] = group_rules

        # 4. Lifecycle events
        print("  → Fetching lifecycle events...")
        lifecycle_events = self.client.get_system_logs(
            since=since,
            filter_query='eventType sw "user.lifecycle"',
            sample=50,
        )
        evidence["data"]["lifecycle_events"] = lifecycle_events[:50]

        # 5. Provisioning-enabled apps (SCIM)
        print("  → Identifying provisioning-enabled apps...")
        apps = self.client.list_applications()
        provisioning_apps = []
        for app in apps:
            features = app.get("features", [])
            if any(f in features for f in ["IMPORT_NEW_USERS", "PUSH_NEW_USERS", "IMPORT_PROFILE_UPDATES"]):
                provisioning_apps.append({
                    "id": app["id"],
                    "name": app.get("name"),
                    "label": app.get("label"),
                    "features": features
                })
        evidence["data"]["provisioning_apps"] = provisioning_apps

        # 6. User creation/deactivation event analysis (who/what triggered it)
        print("  → Analyzing user creation/deactivation automation...")
        since_90_days = (datetime.utcnow() - timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        
        # User creation events
        creation_events = self.client.get_system_logs(
            since=since_90_days,
            filter_query='eventType eq "user.lifecycle.create"',
            limit=100
        )
        
        # Analyze who/what created users (automated vs manual)
        automated_creations = []
        manual_creations = []
        for event in creation_events:
            actor = event.get("actor", {})
            actor_type = actor.get("type", "")
            actor_id = actor.get("id", "")
            
            creation_info = {
                "timestamp": event.get("published"),
                "user_created": event.get("target", [{}])[0].get("alternateId", "unknown") if event.get("target") else "unknown",
                "actor_type": actor_type,
                "actor_id": actor_id,
                "actor_name": actor.get("displayName", "unknown")
            }
            
            # System/automated actors
            if actor_type in ["System", "AppInstance", "Okta"] or "automation" in actor_id.lower():
                automated_creations.append(creation_info)
            else:
                manual_creations.append(creation_info)
        
        # User deactivation events
        deactivation_events = self.client.get_system_logs(
            since=since_90_days,
            filter_query='eventType eq "user.lifecycle.deactivate"',
            limit=100
        )
        
        automated_deactivations = []
        manual_deactivations = []
        for event in deactivation_events:
            actor = event.get("actor", {})
            actor_type = actor.get("type", "")
            actor_id = actor.get("id", "")
            
            deactivation_info = {
                "timestamp": event.get("published"),
                "user_deactivated": event.get("target", [{}])[0].get("alternateId", "unknown") if event.get("target") else "unknown",
                "actor_type": actor_type,
                "actor_id": actor_id,
                "actor_name": actor.get("displayName", "unknown")
            }
            
            if actor_type in ["System", "AppInstance", "Okta"] or "automation" in actor_id.lower():
                automated_deactivations.append(deactivation_info)
            else:
                manual_deactivations.append(deactivation_info)
        
        evidence["data"]["user_creation_automation"] = {
            "automated_creations": automated_creations,
            "manual_creations": manual_creations,
            "automated_creation_count": known(len(automated_creations), creation_events),
            "manual_creation_count": known(len(manual_creations), creation_events),
            "automation_percentage": known(percentage(len(automated_creations), len(automated_creations) + len(manual_creations), 2), creation_events)
        }
        
        evidence["data"]["user_deactivation_automation"] = {
            "automated_deactivations": automated_deactivations,
            "manual_deactivations": manual_deactivations,
            "automated_deactivation_count": known(len(automated_deactivations), deactivation_events),
            "manual_deactivation_count": known(len(manual_deactivations), deactivation_events),
            "automation_percentage": known(percentage(len(automated_deactivations), len(automated_deactivations) + len(manual_deactivations), 2), deactivation_events)
        }

        # 7. Inactivity detection (users not logging in)
        print("  → Detecting inactive users...")
        inactive_threshold_30 = (datetime.utcnow() - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        inactive_threshold_60 = (datetime.utcnow() - timedelta(days=60)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        inactive_threshold_90 = (datetime.utcnow() - timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        
        # Get all active users and check their last login
        active_users = self.client.list_users(filter_query='status eq "ACTIVE"')
        
        # Identify service accounts (API-only accounts that don't login)
        print("  → Identifying service accounts (API-only accounts)...")
        service_account_ids = set()
        api_tokens: List[Dict] = []
        try:
            api_tokens = self.client.list_api_tokens()
            for token in api_tokens:
                user_id = token.get("userId")
                if user_id:
                    service_account_ids.add(user_id)
        except Exception as e:  # a 403 is recorded by _paginated_get; this is something else
            self.client.record_unexpected("/api-tokens", e)
            api_tokens = PartialList()
        
        # Separate user accounts from service accounts
        user_accounts = [u for u in active_users if u["id"] not in service_account_ids]
        service_accounts = [u for u in active_users if u["id"] in service_account_ids]
        inactive_users_30 = []
        inactive_users_60 = []
        inactive_users_90 = []
        never_logged_in = []
        
        for user in active_users:
            last_login = user.get("lastLogin")
            user_info = {
                "id": user["id"],
                "login": user.get("profile", {}).get("login"),
                "email": user.get("profile", {}).get("email"),
                "status": user.get("status"),
                "last_login": last_login,
                "created": user.get("created")
            }
            
            if not last_login:
                never_logged_in.append(user_info)
            else:
                # Parse last login date
                try:
                    # Handle ISO format with or without timezone
                    if last_login.endswith("Z"):
                        login_date = datetime.fromisoformat(last_login.replace("Z", "+00:00"))
                    else:
                        login_date = datetime.fromisoformat(last_login)
                    
                    # Calculate days inactive
                    now = datetime.utcnow()
                    if login_date.tzinfo:
                        now = now.replace(tzinfo=login_date.tzinfo)
                    else:
                        login_date = login_date.replace(tzinfo=None)
                        now = now.replace(tzinfo=None)
                    
                    days_inactive = (now - login_date).days
                    
                    if days_inactive >= 90:
                        inactive_users_90.append({**user_info, "days_inactive": days_inactive})
                    elif days_inactive >= 60:
                        inactive_users_60.append({**user_info, "days_inactive": days_inactive})
                    elif days_inactive >= 30:
                        inactive_users_30.append({**user_info, "days_inactive": days_inactive})
                except Exception:  # a lastLogin that isn't ISO 8601 is parsed data, not a failed read
                    never_logged_in.append(user_info)
        
        # Calculate average inactive time for users who have logged in
        all_inactive_times = []
        for user_list in [inactive_users_30, inactive_users_60, inactive_users_90]:
            for user in user_list:
                if "days_inactive" in user:
                    all_inactive_times.append(user["days_inactive"])
        
        avg_inactive_days = round(sum(all_inactive_times) / len(all_inactive_times), 1) if all_inactive_times else 0
        
        # Calculate account age distribution
        now = datetime.utcnow()
        account_ages = {
            "new_accounts_0_30_days": 0,
            "medium_accounts_31_180_days": 0,
            "established_accounts_181_365_days": 0,
            "mature_accounts_1_2_years": 0,
            "veteran_accounts_2_plus_years": 0
        }
        
        for user in active_users:
            created_str = user.get("created")
            if created_str:
                try:
                    if created_str.endswith("Z"):
                        created_date = datetime.fromisoformat(created_str.replace("Z", "+00:00"))
                    else:
                        created_date = datetime.fromisoformat(created_str)
                    
                    if created_date.tzinfo:
                        now_tz = now.replace(tzinfo=created_date.tzinfo)
                    else:
                        created_date = created_date.replace(tzinfo=None)
                        now_tz = now.replace(tzinfo=None)
                    
                    age_days = (now_tz - created_date).days
                    
                    if age_days <= 30:
                        account_ages["new_accounts_0_30_days"] += 1
                    elif age_days <= 180:
                        account_ages["medium_accounts_31_180_days"] += 1
                    elif age_days <= 365:
                        account_ages["established_accounts_181_365_days"] += 1
                    elif age_days <= 730:
                        account_ages["mature_accounts_1_2_years"] += 1
                    else:
                        account_ages["veteran_accounts_2_plus_years"] += 1
                except Exception:  # a date that isn't ISO 8601 is parsed data, not a failed read
                    pass
        
        # Calculate time-to-deprovision metrics (time between deactivation and deprovisioning)
        time_to_deprovision = []
        deprovision_failed = unread(deactivation_events)
        for deact_event in deactivation_events:
            user_id = deact_event.get("target", [{}])[0].get("id") if deact_event.get("target") else None
            deact_time = deact_event.get("published")
            
            if user_id and deact_time:
                # Find corresponding deprovision event
                deprov_events = self.client.get_system_logs(
                    since=deact_time,
                    filter_query=f'eventType eq "user.lifecycle.delete" and target.id eq "{user_id}"',
                    limit=1
                )
                deprovision_failed = deprovision_failed or unread(deprov_events)

                if deprov_events:
                    deprov_time = deprov_events[0].get("published")
                    try:
                        if deact_time.endswith("Z"):
                            deact_dt = datetime.fromisoformat(deact_time.replace("Z", "+00:00"))
                        else:
                            deact_dt = datetime.fromisoformat(deact_time)
                        
                        if deprov_time.endswith("Z"):
                            deprov_dt = datetime.fromisoformat(deprov_time.replace("Z", "+00:00"))
                        else:
                            deprov_dt = datetime.fromisoformat(deprov_time)
                        
                        if deact_dt.tzinfo:
                            deprov_dt = deprov_dt.replace(tzinfo=deact_dt.tzinfo)
                        else:
                            deact_dt = deact_dt.replace(tzinfo=None)
                            deprov_dt = deprov_dt.replace(tzinfo=None)
                        
                        hours_to_deprov = (deprov_dt - deact_dt).total_seconds() / 3600
                        time_to_deprovision.append(hours_to_deprov)
                    except Exception:  # a date that isn't ISO 8601 is parsed data, not a failed read
                        pass
        
        avg_time_to_deprovision_hours = known(round(sum(time_to_deprovision) / len(time_to_deprovision), 1) if time_to_deprovision else None, deprovision_failed)
        
        # Calculate account lifecycle velocity (creation/deactivation rates)
        creation_rate_30d = known(len([e for e in creation_events if e.get("published", "") >= since]), creation_events)
        creation_rate_90d = known(len(creation_events), creation_events)
        deactivation_rate_30d = known(len([e for e in deactivation_events if e.get("published", "") >= since]), deactivation_events)
        deactivation_rate_90d = known(len(deactivation_events), deactivation_events)
        
        # Calculate last activity distribution (excluding service accounts)
        last_activity_distribution = {
            "active_last_7_days": 0,
            "active_last_30_days": 0,
            "active_last_90_days": 0,
            "inactive_90_plus_days": 0
        }
        
        for user in user_accounts:  # Only count user accounts, not service accounts
            last_login = user.get("lastLogin")
            if last_login:
                try:
                    if last_login.endswith("Z"):
                        login_date = datetime.fromisoformat(last_login.replace("Z", "+00:00"))
                    else:
                        login_date = datetime.fromisoformat(last_login)
                    
                    if login_date.tzinfo:
                        now_tz = now.replace(tzinfo=login_date.tzinfo)
                    else:
                        login_date = login_date.replace(tzinfo=None)
                        now_tz = now.replace(tzinfo=None)
                    
                    days_since_login = (now_tz - login_date).days
                    
                    if days_since_login <= 7:
                        last_activity_distribution["active_last_7_days"] += 1
                    elif days_since_login <= 30:
                        last_activity_distribution["active_last_30_days"] += 1
                    elif days_since_login <= 90:
                        last_activity_distribution["active_last_90_days"] += 1
                    else:
                        last_activity_distribution["inactive_90_plus_days"] += 1
                except Exception:  # a date that isn't ISO 8601 is parsed data, not a failed read
                    pass
        
        # Calculate account health metrics (excluding service accounts)
        # Service accounts use API tokens and don't login, so they shouldn't affect health percentage
        # User accounts are the active users minus the API token owners: unknown when either read failed.
        user_accounts_failed = unread(active_users, api_tokens)
        total_active_user_accounts = known(len(user_accounts), user_accounts_failed)
        active_recently = known(last_activity_distribution["active_last_7_days"] + last_activity_distribution["active_last_30_days"], user_accounts_failed)
        health_percentage = percentage(active_recently, total_active_user_accounts)
        last_activity_distribution = known(last_activity_distribution, user_accounts_failed)
        account_ages = known(account_ages, active_users)
        
        evidence["data"]["inactive_users"] = {
            "never_logged_in": never_logged_in,
            "inactive_30_days": inactive_users_30,
            "inactive_60_days": inactive_users_60,
            "inactive_90_days": inactive_users_90,
            "never_logged_in_count": known(len(never_logged_in), active_users),
            "inactive_30_days_count": known(len(inactive_users_30), active_users),
            "inactive_60_days_count": known(len(inactive_users_60), active_users),
            "inactive_90_days_count": known(len(inactive_users_90), active_users),
            "average_inactive_days": known(avg_inactive_days, active_users),
            "total_users_with_login_history": known(len(all_inactive_times) + (len(user_accounts) - len(never_logged_in) - len(inactive_users_30) - len(inactive_users_60) - len(inactive_users_90)), user_accounts_failed)
        }
        
        evidence["data"]["account_age_distribution"] = account_ages
        evidence["data"]["time_to_deprovision_metrics"] = {
            "average_hours_to_deprovision": avg_time_to_deprovision_hours,
            "samples_analyzed": known(len(time_to_deprovision), deprovision_failed),
            "note": "Time between user deactivation and account deprovisioning"
        }
        evidence["data"]["account_lifecycle_velocity"] = {
            "user_creation_rate_30_days": creation_rate_30d,
            "user_creation_rate_90_days": creation_rate_90d,
            "user_deactivation_rate_30_days": deactivation_rate_30d,
            "user_deactivation_rate_90_days": deactivation_rate_90d,
            "net_growth_30_days": known(len([e for e in creation_events if e.get("published", "") >= since]) - len([e for e in deactivation_events if e.get("published", "") >= since]), creation_events, deactivation_events),
            "net_growth_90_days": known(len(creation_events) - len(deactivation_events), creation_events, deactivation_events)
        }
        evidence["data"]["last_activity_distribution"] = last_activity_distribution
        evidence["data"]["account_health_metrics"] = {
            "total_active_user_accounts": total_active_user_accounts,
            "total_active_accounts_including_service": known(len(active_users), active_users),
            "service_accounts_count": known(len(service_accounts), user_accounts_failed),
            "accounts_active_recently": active_recently,
            "account_health_percentage": health_percentage,
            "note": "Percentage of active user accounts (excluding service/API-only accounts) that have logged in within the last 30 days. Service accounts are excluded because they use API tokens and don't login."
        }

        # 8. Integration inventory (HR systems, directories)
        print("  → Identifying HR and directory integrations...")
        hr_keywords = ["workday", "bamboo", "adp", "paychex", "paycom", "ultipro", "successfactors", "oracle hcm", "peoplesoft"]
        directory_keywords = ["active directory", "ldap", "ad", "azure ad", "google workspace", "g suite"]
        
        hr_integrations = []
        directory_integrations = []
        other_automation_integrations = []
        
        for app in apps:
            app_name = app.get("name", "").lower()
            app_label = app.get("label", "").lower()
            sign_on_mode = app.get("signOnMode", "")
            features = app.get("features", [])
            
            # Check for HR integrations
            is_hr = any(keyword in app_name or keyword in app_label for keyword in hr_keywords)
            # Check for directory integrations
            is_directory = any(keyword in app_name or keyword in app_label for keyword in directory_keywords)
            # Check for provisioning features
            has_provisioning = any(f in features for f in ["IMPORT_NEW_USERS", "PUSH_NEW_USERS", "IMPORT_PROFILE_UPDATES", "PUSH_PROFILE_UPDATES"])
            
            app_info = {
                "id": app["id"],
                "name": app.get("name"),
                "label": app.get("label"),
                "sign_on_mode": sign_on_mode,
                "status": app.get("status"),
                "features": features,
                "has_provisioning": has_provisioning
            }
            
            if is_hr:
                hr_integrations.append(app_info)
            elif is_directory:
                directory_integrations.append(app_info)
            elif has_provisioning:
                other_automation_integrations.append(app_info)
        
        evidence["data"]["integration_inventory"] = {
            "hr_integrations": hr_integrations,
            "directory_integrations": directory_integrations,
            "other_automation_integrations": other_automation_integrations,
            "hr_integration_count": known(len(hr_integrations), apps),
            "directory_integration_count": known(len(directory_integrations), apps),
            "other_automation_count": known(len(other_automation_integrations), apps)
        }

        # 9. Workflow/hook evidence (if available)
        print("  → Checking for workflow automation and hooks...")
        
        # Event Hooks (automation triggers) and Inline Hooks (real-time automation)
        event_hooks = self.client.get_list("/eventHooks")
        inline_hooks = self.client.get_list("/inlineHooks")
        # Workflows are not GET /api/v1/workflows (that path 405s). A flow
        # registered as an event hook is listed with category=FLOW.
        workflows = self.client.get_list("/eventHooks", params={"category": "FLOW"})
        
        evidence["data"]["workflow_automation"] = {
            "event_hooks": [{
                "id": h.get("id"),
                "name": h.get("name"),
                "status": h.get("status"),
                "events": h.get("events", []),
                "channel": h.get("channel", {})
            } for h in event_hooks[:20]],
            "inline_hooks": [{
                "id": h.get("id"),
                "name": h.get("name"),
                "status": h.get("status"),
                "type": h.get("type")
            } for h in inline_hooks[:20]],
            "workflows": [{
                "id": w.get("id"),
                "name": w.get("name"),
                "status": w.get("status")
            } for w in workflows[:20]] if workflows else [],
            "event_hooks_count": known(len(event_hooks), event_hooks),
            "inline_hooks_count": known(len(inline_hooks), inline_hooks),
            "workflows_count": known(len(workflows) if workflows else 0, workflows)
        }

        # Summary - Focus on evidence that demonstrates automated account management
        # Only include metrics that tell a meaningful story
        
        # Build lifecycle activity summary (only if non-zero)
        lifecycle_activity = []
        total_creations = len(automated_creations) + len(manual_creations)
        total_deactivations = len(automated_deactivations) + len(manual_deactivations)
        if unread(creation_events):
            lifecycle_activity.append("User creations unknown: the System Log read failed")
        elif total_creations > 0:
            auto_pct = evidence["data"]["user_creation_automation"]["automation_percentage"]
            lifecycle_activity.append(f"{total_creations} user creation(s) ({auto_pct}% automated)")
        if unread(deactivation_events):
            lifecycle_activity.append("User deactivations unknown: the System Log read failed")
        elif total_deactivations > 0:
            auto_pct = evidence["data"]["user_deactivation_automation"]["automation_percentage"]
            lifecycle_activity.append(f"{total_deactivations} user deactivation(s) ({auto_pct}% automated)")
        if avg_time_to_deprovision_hours is not None:
            lifecycle_activity.append(f"Average {avg_time_to_deprovision_hours:.1f} hours to deprovision")
        
        # Build inactive account summary (only if there are inactive accounts)
        inactive_summary = None
        total_inactive = len(never_logged_in) + len(inactive_users_30) + len(inactive_users_60) + len(inactive_users_90)
        if total_inactive > 0 or unread(active_users):
            inactive_summary = {
                "never_logged_in": known(len(never_logged_in), active_users),
                "inactive_30_plus_days": known(len(inactive_users_30) + len(inactive_users_60) + len(inactive_users_90), active_users),
                "average_inactive_days": known(avg_inactive_days if avg_inactive_days > 0 else None, active_users)
            }
        
        # Build user lists for summary
        detected_users = {
            "never_logged_in_users": [{"email": u.get("email"), "login": u.get("login"), "created": u.get("created")} for u in never_logged_in[:20]],
            "inactive_users_30_days": [{"email": u.get("email"), "login": u.get("login"), "days_inactive": u.get("days_inactive")} for u in inactive_users_30[:20]],
            "inactive_users_60_days": [{"email": u.get("email"), "login": u.get("login"), "days_inactive": u.get("days_inactive")} for u in inactive_users_60[:20]],
            "inactive_users_90_days": [{"email": u.get("email"), "login": u.get("login"), "days_inactive": u.get("days_inactive")} for u in inactive_users_90[:20]],
            "automated_creations": [{"user_created": u.get("user_created"), "timestamp": u.get("timestamp"), "actor_name": u.get("actor_name")} for u in automated_creations[:20]],
            "automated_deactivations": [{"user_deactivated": u.get("user_deactivated"), "timestamp": u.get("timestamp"), "actor_name": u.get("actor_name")} for u in automated_deactivations[:20]]
        }
        
        # Build lists of all users and active users with details
        total_users_list = [{
            "id": u.get("id"),
            "email": u.get("profile", {}).get("email"),
            "login": u.get("profile", {}).get("login"),
            "status": u.get("status"),
            "created": u.get("created"),
            "last_login": u.get("lastLogin"),
            "status_changed": u.get("statusChanged")
        } for u in all_users]
        
        active_users_list = [{
            "id": u.get("id"),
            "email": u.get("profile", {}).get("email"),
            "login": u.get("profile", {}).get("login"),
            "status": u.get("status"),
            "created": u.get("created"),
            "last_login": u.get("lastLogin"),
            "status_changed": u.get("statusChanged")
        } for u in active_users]
        
        # Focused summary
        evidence["summary"] = {
            "account_management_overview": {
                "total_users": known(len(all_users), all_users),
                "total_users_details": total_users_list,
                "active_accounts": total_active_user_accounts,  # Excludes service accounts
                "active_accounts_including_service": known(len(active_users), active_users),  # Includes all active accounts
                "service_accounts_count": known(len(service_accounts), user_accounts_failed),
                "active_accounts_details": active_users_list,
                "account_health_percentage": health_percentage,
                "note": "Account health shows percentage of active user accounts (excluding service/API-only accounts) with recent login activity (within 30 days). Service accounts are excluded because they use API tokens and don't login."
            },
            "account_lifecycle_monitoring": {
                "account_age_distribution": account_ages,
                "last_activity_distribution": last_activity_distribution,
                "note": "Demonstrates active monitoring of account lifecycle and user activity patterns"
            },
            "detected_users": detected_users
        }
        
        # Only add lifecycle activity if there's actual activity
        if lifecycle_activity:
            evidence["summary"]["lifecycle_activity"] = {
                "activities": lifecycle_activity,
                "note": "Recent account lifecycle events demonstrating automation in practice"
            }
        
        # Only add inactive accounts if there are any
        if inactive_summary:
            evidence["summary"]["inactive_account_monitoring"] = inactive_summary

        # Print organized summary in JSON-like format - Focused on meaningful evidence
        print(f"  ✓ Summary:")
        print(f"    {{")
        print(f"      \"account_management_overview\": {{")
        print(f"        \"total_users\": {len(all_users)},")
        print(f"        \"total_users_details\": {json.dumps(total_users_list)},")
        print(f"        \"active_accounts\": {total_active_user_accounts},")
        print(f"        \"active_accounts_including_service\": {len(active_users)},")
        print(f"        \"service_accounts_count\": {len(service_accounts)},")
        print(f"        \"active_accounts_details\": {json.dumps(active_users_list)},")
        print(f"        \"account_health_percentage\": {health_percentage},")
        print(f"        \"note\": \"Account health shows percentage of active user accounts (excluding service/API-only accounts) with recent login activity (within 30 days)\"")
        print(f"      }},")
        print(f"      \"account_lifecycle_monitoring\": {{")
        print(f"        \"account_age_distribution\": {json.dumps(account_ages)},")
        print(f"        \"last_activity_distribution\": {json.dumps(last_activity_distribution)},")
        print(f"        \"note\": \"Demonstrates active monitoring of account lifecycle and user activity patterns\"")
        print(f"      }},")
        print(f"      \"detected_users\": {json.dumps(detected_users)}")
        
        # Only print lifecycle activity if there's actual activity
        if lifecycle_activity:
            print(f"      ,")
            print(f"      \"lifecycle_activity\": {{")
            activity_json = json.dumps(lifecycle_activity)
            print(f"        \"activities\": {activity_json},")
            print(f"        \"note\": \"Recent account lifecycle events demonstrating automation in practice\"")
            print(f"      }}")
        
        # Only print inactive accounts if there are any
        if inactive_summary:
            print(f"      ,")
            print(f"      \"inactive_account_monitoring\": {json.dumps(inactive_summary)}")
        
        print(f"    }}")
        
        return evidence
def main():
    """Main entry point."""
    # Check for --check-only flag
    if "--check-only" in sys.argv:
        print("=" * 60)
        print("OKTA API COMPATIBILITY CHECK ONLY")
        print("=" * 60)
        try:
            client = OktaAPIClient()
            results = client.run_compatibility_check()
            print(f"\n✅ Compatibility check complete.")
            print(f"   Features available: {results['features_available']}/{results['features_checked']}")
            if results['unavailable_details']:
                print(f"\n   Run full evidence collection to see what data is available.")
            sys.exit(0 if results['features_unavailable'] == 0 else 1)
        except RuntimeError as e:
            print(f"\n❌ Error: {e}")
            sys.exit(1)
 
    # Combined evidence output has been intentionally disabled.
    # Use the dedicated fetchers instead:
    # - okta_phishing_resistant_mfa.py
    # - okta_passwordless_authentication.py
    # - okta_non_user_accounts_authentication.py
    # - okta_just_in_time_authorization.py
    # - okta_least_privilege.py
    # - okta_suspicious_activity_management.py
    # - okta_automated_account_management.py
    print("=" * 70)
    print("OKTA IAM EVIDENCE (COMBINED) DISABLED")
    print("=" * 70)
    print("This repo uses 7 separate Okta fetchers, one per evidence set.")
    print("The combined okta_iam_evidence.json output is no longer generated to avoid duplicate evidence artifacts.")
    print("\nRun one of the fetchers in fetchers/okta/ instead.")
    print("\nTip: You can still run compatibility check only:")
    print("  python fetchers/okta/okta_iam_evidence.py --check-only")
    sys.exit(2)


if __name__ == "__main__":
    main()

