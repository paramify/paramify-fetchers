#!/usr/bin/env python3
"""FedRAMP Marketplace certification status via substring service name matching.

Searches all FedRAMP Marketplace products for each configured service name
term and returns certification status, class, and impact level for every match.
Terms that match nothing are recorded with match_count: 0.

Output: $EVIDENCE_DIR/fedramp_marketplace_service_filter.json
"""

from __future__ import annotations

import logging
import os
import re
import sys
from pathlib import Path

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))

from marketplace import (  # noqa: E402
    CollectionError,
    Marketplace,
    build_evidence,
    fail,
    summarize,
)

logger = logging.getLogger("fedramp_marketplace_service_filter")

FILE_STEM = "fedramp_marketplace_service_filter"


def _norm(value: object) -> str:
    return re.sub(r"[^a-z0-9]+", " ", str(value or "").lower()).strip()


def _search_fields(product: dict) -> list[str]:
    return [
        product.get("cso") or "",
        product.get("csp") or "",
        product.get("service_offering") or "",
        product.get("name") or "",
    ]


def match_term(term: str, market: Marketplace) -> list[str]:
    """Return package IDs whose product name/company contains `term` (case-insensitive substring)."""
    needle = _norm(term)
    if not needle:
        return []
    return sorted(
        pid for pid, product in market.products.items()
        if any(needle in _norm(field) for field in _search_fields(product))
    )


def parse_services(raw: str) -> list[str]:
    terms = [t.strip() for t in re.split(r"[,;\n]", raw or "") if t.strip()]
    if not terms:
        raise CollectionError("FEDRAMP_SERVICES is empty: list service name substrings to search for", "bad_config")
    return terms


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()
    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))

    try:
        terms = parse_services(os.environ.get("FEDRAMP_SERVICES", ""))
        market = Marketplace.load()
    except CollectionError as exc:
        return fail(output_dir, FILE_STEM, str(exc), exc.code, "load FedRAMP marketplace data")
    except Exception as exc:  # noqa: BLE001
        return fail(output_dir, FILE_STEM, f"Unexpected error: {type(exc).__name__}: {exc}",
                    "internal_error", "load FedRAMP marketplace data")

    term_results = []
    all_vendors = []
    seen_ids: set[str] = set()

    for term in terms:
        matches = match_term(term, market)
        vendors = []
        for pid in matches:
            product = market.products[pid]
            listed_name = " - ".join(x for x in (product.get("csp"), product.get("cso")) if x) or None
            record = market.record(listed_name or term, pid, matched_term=term)
            vendors.append(record)
            if pid not in seen_ids:
                seen_ids.add(pid)
                all_vendors.append(record)

        term_results.append({
            "term": term,
            "match_count": len(matches),
            "matches": vendors,
        })

        if not matches:
            logger.warning("No products found matching %r", term)
        elif len(matches) > 5:
            logger.warning("%r matched %d products; consider a more specific term", term, len(matches))

    output_dir.mkdir(parents=True, exist_ok=True)
    output_path = output_dir / f"{FILE_STEM}.json"

    import json
    from marketplace import current_timestamp
    evidence = {
        "collected_at": current_timestamp(),
        "summary": {
            **summarize(all_vendors),
            "terms_total": len(terms),
            "terms_unmatched": sum(1 for t in term_results if t["match_count"] == 0),
        },
        "feed": market.feed(),
        "search_results": term_results,
    }
    with open(output_path, "w") as f:
        json.dump(evidence, f, indent=2, default=str)

    logger.info("Evidence saved to %s (%d terms, %d unique products)", output_path, len(terms), len(seen_ids))
    return 0


if __name__ == "__main__":
    sys.exit(main())
