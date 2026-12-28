"""A fake `aws` CLI on PATH, so the bash AWS fetchers can be tested without AWS.

The fetchers shell out to `aws` (through the wrapper function in
fetchers/aws/_shared/aws.sh, which calls `command aws`), so the cheapest honest
double is a real executable named `aws` early on PATH. It answers from a list of
rules, first match wins:

    {"match": ["rds describe-db-instances"], "body": {"DBInstances": []}}
    {"match": ["rds describe-db-clusters"], "error": "An error occurred (AccessDenied...)"}

`match` entries are substrings of the joined argument line, so a rule can be as
broad as a service call or as narrow as one `--cluster-name`. A call matching no
rule fails with an access-denied message, which keeps a test honest: a fetcher
that starts making a call the test never described fails loudly instead of
silently collecting nothing.
"""
from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent

_FAKE_AWS = r'''#!/usr/bin/env python3
import json, os, sys
line = " ".join(sys.argv[1:])
with open(os.environ["FAKE_AWS_LOG"], "a") as f:
    f.write(line + "\n")
for rule in json.load(open(os.environ["FAKE_AWS_RESPONSES"])):
    if all(m in line for m in rule["match"]):
        if "error" in rule:
            sys.stderr.write(rule["error"] + "\n")
            sys.exit(rule.get("exit", 254))
        body = rule["body"]
        print(body if isinstance(body, str) else json.dumps(body))
        sys.exit(0)
sys.stderr.write(
    "An error occurred (AccessDeniedException) when calling the operation: "
    "no fake response for: " + line + "\n")
sys.exit(254)
'''

IDENTITY = {"Account": "111122223333", "Arn": "arn:aws:iam::111122223333:role/evidence-reader"}
IDENTITY_RULE = {"match": ["sts get-caller-identity"], "body": IDENTITY}


@dataclass
class Run:
    """One fetcher run: its process, the evidence it wrote, the calls it made.

    `evidence` and `path` are None only for a run that bailed out before
    collection (a bad config value), which a test asks for with
    expect_evidence=False.
    """
    proc: subprocess.CompletedProcess
    evidence: dict[str, Any] | None
    calls: list[str]
    status: dict[str, Any] | None
    path: Path | None

    @property
    def summary(self) -> dict[str, Any]:
        assert self.evidence is not None, "the run wrote no evidence file"
        return self.evidence["summary"]

    @property
    def metadata(self) -> dict[str, Any]:
        assert self.evidence is not None, "the run wrote no evidence file"
        return self.evidence["metadata"]

    def called(self, fragment: str) -> bool:
        return any(fragment in c for c in self.calls)


def run_fetcher(
    fetcher: str,
    tmp_path: Path,
    rules: list[dict],
    env: dict[str, str] | None = None,
    region: str = "us-gov-west-1",
    expect_evidence: bool = True,
) -> Run:
    """Run fetchers/aws/<fetcher>/fetcher.sh against the fake CLI in tmp_path.

    cwd is tmp_path so the fetcher's `[ -f .env ]` can never source the repo's,
    and every AWS_* variable of the real environment is dropped so a developer's
    own profile cannot reach the run.
    """
    script = REPO_ROOT / "fetchers" / "aws" / fetcher / "fetcher.sh"
    tmp_path.mkdir(parents=True, exist_ok=True)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    exe = bin_dir / "aws"
    exe.write_text(_FAKE_AWS)
    exe.chmod(0o755)

    responses = tmp_path / "responses.json"
    responses.write_text(json.dumps(rules))
    log = tmp_path / "aws_calls.log"
    log.touch()
    evidence_dir = tmp_path / "evidence"
    status_file = tmp_path / "status.json"

    environ = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")} | {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "FAKE_AWS_RESPONSES": str(responses),
        "FAKE_AWS_LOG": str(log),
        "EVIDENCE_DIR": str(evidence_dir),
        "FETCHER_STATUS_FILE": str(status_file),
        "AWS_DEFAULT_REGION": region,
    } | (env or {})

    proc = subprocess.run(
        ["bash", str(script)], cwd=tmp_path, env=environ, capture_output=True, text=True
    )
    written = sorted(evidence_dir.glob("*.json")) if evidence_dir.exists() else []
    if expect_evidence:
        assert len(written) == 1, f"expected one evidence file, got {[p.name for p in written]}"
    out = written[0] if written else None
    return Run(
        proc=proc,
        evidence=json.loads(out.read_text()) if out else None,
        calls=log.read_text().splitlines(),
        status=json.loads(status_file.read_text()) if status_file.exists() else None,
        path=out,
    )
