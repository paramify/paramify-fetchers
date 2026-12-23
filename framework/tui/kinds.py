"""The kinds of fetcher, as the console names and groups them.

A fetcher asserts a configuration state (evidence), lists every asset of some
kind for Paramify's Inventory (an inventory — see docs/inventory_fetchers_guide.md),
or hands over a report a scanner already produced (an issue report — see
docs/issue_report_fetchers_guide.md). The kind, not the platform, decides where the output goes, whether it is
enveloped, and which key sends it, so everywhere the console lists fetchers it
groups by kind first and platform second.

The console calls the second kind **scan reports**, the word the guides use and
an operator recognises. `issue_report` stays the contract's word for it: it is
the `kind:` value in fetcher.yaml and the key the descriptors carry.
"""

from __future__ import annotations

from typing import Dict, Optional, Tuple

EVIDENCE = "evidence"
INVENTORY = "inventory"
SCAN_REPORT = "issue_report"

# kind -> (section heading, singular noun), in display order.
_NAMES: Dict[str, Tuple[str, str]] = {
    EVIDENCE: ("Evidence", "evidence"),
    INVENTORY: ("Inventory", "inventory"),
    SCAN_REPORT: ("Scan reports", "scan report"),
}

def kind_of(fetcher: Optional[dict]) -> str:
    """A descriptor's kind; one without the key predates kinds, so it is evidence."""
    return (fetcher or {}).get("kind") or EVIDENCE


def noun(kind: str) -> str:
    """The singular name for one fetcher of a kind ("scan report")."""
    return _NAMES.get(kind, (kind, kind))[1]
