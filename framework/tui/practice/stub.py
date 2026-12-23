"""Stands in for every fetcher of the practice workspace: writes made-up evidence and reads nothing.

The runner starts it as it starts a real fetcher (see workspace.py), so it uses only the standard library and the
fetcher contract. The workspace gives it FETCHER, CATEGORY, OUTPUT, ABOUT and PACE.
"""

import hashlib
import json
import os
import sys
import time
from pathlib import Path

REFUSED = Path(__file__).resolve().parent.parent / "refused-token"
PEOPLE = ("dana.whitfield", "marcus.oyelaran", "priya.raman", "aiko.tanaka", "elena.petrova")
NO_MFA = "elena.petrova"  # so that one validator has something to find


def refused(token: str) -> bool:
    """The first token is refused, whatever it is, and any other one works."""
    this = hashlib.sha256(token.encode()).hexdigest()
    if not REFUSED.exists():
        REFUSED.write_text(this)
    return REFUSED.read_text() == this


def main(about: dict) -> int:
    print(f"reading {about['ABOUT']}", flush=True)
    time.sleep(about["PACE"])
    if about["CATEGORY"] == "okta" and refused(os.environ.get("OKTA_API_TOKEN", "")):
        error = "GET /api/v1/users returned 401 Unauthorized: Invalid token provided"
        print(error, file=sys.stderr)
        Path(os.environ["FETCHER_STATUS_FILE"]).write_text(json.dumps({"error": error}))
        return 1
    out = Path(os.environ["EVIDENCE_DIR"]) / about["OUTPUT"]
    n = 1
    while out.exists():  # one file per account or region
        n += 1
        out = out.with_name(f"{Path(about['OUTPUT']).stem}-{n}{out.suffix}")
    if out.suffix == ".csv":
        out.write_text("id,title,severity\nPRACTICE-1,Made-up finding,LOW\n")
    else:
        out.write_text(json.dumps({
            "metadata": {"source": "practice", "note": "Made-up data. Nothing was read from any real system."},
            "results": [{"user": f"{p}@northwind.example", "status": "ACTIVE", "mfa": p != NO_MFA}
                        for p in PEOPLE],
        }, indent=2))
    print(f"saved {out.name}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main({k: globals()[k] for k in ("CATEGORY", "OUTPUT", "ABOUT", "PACE")}))
