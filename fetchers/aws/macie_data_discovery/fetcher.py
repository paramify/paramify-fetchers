#!/usr/bin/env python3
"""Amazon Macie data discovery.

The Macie session, automated sensitive-data discovery, the classification jobs
and the number of findings of each type. Macie not in use is valid evidence that
it is not enabled, not a failure.

Output: $EVIDENCE_DIR/aws_macie_data_discovery_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

JOB_FIELDS = ("jobId", "name", "jobStatus", "jobType", "createdAt")


def collect(run: aws.Run) -> None:
    session = run.call("macie2", "get_macie_session", label=False)
    if session is None:
        if run.service_unavailable:
            session = {"status": "DISABLED"}
        else:
            run.fail(f"aws macie2 get-macie-session failed: {run.error}")
            run.results["classification_jobs"] = None
    run.results["session"] = session or {}
    # The other calls only work while the session is enabled.
    if run.results["session"].get("status") != "ENABLED":
        return

    run.results["automated_discovery"] = run.call("macie2", "get_automated_discovery_configuration") or {}
    jobs = aws.listed(run.call("macie2", "list_classification_jobs"), "items")
    run.results["classification_jobs"] = None if jobs is None else [{field: job.get(field) for field in JOB_FIELDS} for job in jobs]
    run.results["findings_summary"] = run.call("macie2", "get_finding_statistics", groupBy="type") or {}


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_macie_data_discovery", collect, results={
        "session": {}, "automated_discovery": {}, "classification_jobs": [], "findings_summary": {}}))
