#!/usr/bin/env python3
"""Inspector coverage and active findings for EC2 instances and ECR images, keyed by account and resource ID."""

from __future__ import annotations

import json
import logging
import os
import re
import sys
from collections import Counter
from contextlib import closing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))
from inspector_common import (  # noqa: E402
    SEVERITIES,
    Aws,
    CollectionError,
    equal,
    first_sighting,
    nonempty_strings,
    publish,
    query_findings,
    read_list,
    report_failure,
    run,
    utc_now,
)

EC2, ECR_IMAGE = "AWS_EC2_INSTANCE", "AWS_ECR_CONTAINER_IMAGE"
RESOURCE_TYPES = (EC2, ECR_IMAGE)
ACCOUNT_ID = re.compile(r"\d{12}")
PACKAGE_FIELDS = (
    "name", "version", "release", "epoch", "arch", "packageManager",
    "filePath", "fixedInVersion", "remediation", "sourceLayerHash",
)


def read_account_ids():
    ids = read_list("AWS_INSPECTOR_ACCOUNT_IDS")
    bad = [i for i in ids if not ACCOUNT_ID.fullmatch(i)]
    if bad:
        raise CollectionError(f"account_ids must be 12-digit AWS account IDs: {', '.join(bad)}", "bad_config")
    return ids


def project_coverage(record, account_ids):
    account, rid, rtype = record.get("accountId"), record.get("resourceId"), record.get("resourceType")
    if not nonempty_strings(account, rid) or rtype not in RESOURCE_TYPES or (account_ids and account not in account_ids):
        raise CollectionError("Inspector returned a coverage record without its account or resource ID, or out of scope")
    meta = record.get("resourceMetadata") or {}
    status = record.get("scanStatus") or {}
    out = {
        "accountId": account,
        "resourceId": rid,
        "resourceType": rtype,
        "scanType": record.get("scanType"),
        "scanMode": record.get("scanMode"),
        "statusCode": status.get("statusCode"),
        "statusReason": status.get("reason"),
        "lastScannedAt": record.get("lastScannedAt"),
    }
    if rtype == EC2:
        ec2 = meta.get("ec2") or {}
        out["ec2"] = {"amiId": ec2.get("amiId"), "platform": ec2.get("platform"),
                      "name": (ec2.get("tags") or {}).get("Name")}
    else:
        image = meta.get("ecrImage") or {}
        repo = meta.get("ecrRepository") or {}
        out["ecrImage"] = {"repositoryName": repo.get("name"), "imageTags": image.get("tags"),
                           "inUseCount": image.get("inUseCount"), "lastInUseAt": image.get("lastInUseAt")}
    return out


def project_resource(resource):
    rid, rtype = resource.get("id"), resource.get("type")
    if not nonempty_strings(rid) or rtype not in RESOURCE_TYPES:
        raise CollectionError("Inspector returned a finding resource without its ID, or of another type")
    details = resource.get("details") or {}
    out = {"resourceId": rid, "resourceType": rtype, "region": resource.get("region"),
           "name": (resource.get("tags") or {}).get("Name")}
    if rtype == EC2:
        ec2 = details.get("awsEc2Instance") or {}
        out["ec2"] = {k: ec2.get(k) for k in ("type", "imageId", "platform", "vpcId", "subnetId")}
    else:
        image = details.get("awsEcrContainerImage") or {}
        if not nonempty_strings(image.get("repositoryName"), image.get("imageHash")):
            raise CollectionError("Inspector returned an ECR image finding without its repository or digest")
        out["ecrImage"] = {k: image.get(k) for k in
                           ("registry", "repositoryName", "imageHash", "imageTags", "platform", "pushedAt")}
    return out


def project_finding(finding, account_ids):
    account = finding.get("awsAccountId")
    if (not nonempty_strings(finding.get("findingArn")) or not ACCOUNT_ID.fullmatch(str(account))
            or finding.get("status") != "ACTIVE" or (account_ids and account not in account_ids)):
        raise CollectionError("Inspector returned a finding without its ARN or account, or out of scope")
    if not finding.get("resources"):
        raise CollectionError("Inspector returned a finding without affected resources")
    package = finding.get("packageVulnerabilityDetails") or {}
    vulnerable = package.get("vulnerablePackages") or []
    resources = [project_resource(r) for r in finding["resources"]]
    record = {
        "findingArn": finding["findingArn"],
        "accountId": account,
        "type": finding.get("type"),
        "severity": finding.get("severity"),
        "status": finding["status"],
        "title": finding.get("title"),
        "vulnerabilityId": package.get("vulnerabilityId"),
        "inspectorScore": finding.get("inspectorScore"),
        "fixAvailable": finding.get("fixAvailable"),
        "exploitAvailable": finding.get("exploitAvailable"),
        "firstObservedAt": finding.get("firstObservedAt"),
        "lastObservedAt": finding.get("lastObservedAt"),
        "updatedAt": finding.get("updatedAt"),
        "resources": resources,
        "vulnerablePackageCount": len(vulnerable),
    }
    packages = [
        {
            "accountId": account,
            "resourceId": r["resourceId"],
            "resourceType": r["resourceType"],
            "findingArn": finding["findingArn"],
            "vulnerabilityId": package.get("vulnerabilityId"),
            "severity": finding.get("severity"),
            **{k: p.get(k) for k in PACKAGE_FIELDS},
        }
        for r in resources
        for p in vulnerable
    ]
    return record, packages


def summarize(coverage, findings, packages):
    cov = coverage is not None
    fnd = findings is not None
    covered_ids = {(c["accountId"], c["resourceId"]) for c in coverage or []}
    finding_resources = {(f["accountId"], r["resourceId"]) for f in findings or [] for r in f["resources"]}
    severities = Counter(f["severity"] if f["severity"] in SEVERITIES else "UNKNOWN" for f in findings or [])
    return {
        "covered_resources": len(coverage) if cov else None,
        "covered_resources_by_type": {t: sum(c["resourceType"] == t for c in coverage) for t in RESOURCE_TYPES} if cov else None,
        "not_actively_scanned": sum(c["statusCode"] != "ACTIVE" for c in coverage) if cov else None,
        "findings": len(findings) if fnd else None,
        "findings_by_severity": {s: severities[s] for s in (*SEVERITIES, "UNKNOWN")} if fnd else None,
        "findings_by_resource_type": {
            t: sum(any(r["resourceType"] == t for r in f["resources"]) for f in findings) for t in RESOURCE_TYPES
        } if fnd else None,
        "resources_with_findings": len(finding_resources) if fnd else None,
        "findings_on_uncovered_resources": sum(
            any((f["accountId"], r["resourceId"]) not in covered_ids for r in f["resources"]) for f in findings
        ) if cov and fnd else None,
        "vulnerable_package_rows": len(packages) if fnd else None,
        "os_package_rows": sum(p["packageManager"] == "OS" for p in packages) if fnd else None,
        "accounts": sorted({c["accountId"] for c in coverage} | {f["accountId"] for f in findings})
        if cov and fnd else None,
    }


def collect(aws, account_ids):
    started = utc_now()
    failures, codes = [], []

    def failed(operation, exc):
        failures.append({"operation": operation, "type": type(exc).__name__, "message": str(exc)})
        codes.append(exc.code if isinstance(exc, CollectionError) else "internal_error")

    account, arn = None, None
    try:
        identity = aws.call("sts", "get-caller-identity")
        account, arn = identity.get("Account"), identity.get("Arn")
    except Exception as exc:
        failed("sts get-caller-identity", exc)

    scope_filter = {"accountId": equal(account_ids)} if account_ids else {}
    coverage = []
    try:
        query = {**scope_filter, "resourceType": equal(list(RESOURCE_TYPES))}
        for record in aws.pages("inspector2", "list-coverage", "coveredResources", filterCriteria=query):
            coverage.append(project_coverage(record, account_ids))
        coverage.sort(key=lambda c: (c["accountId"], c["resourceType"], c["resourceId"]))
    except Exception as exc:
        failed("inspector2 list-coverage", exc)
        coverage = None

    findings, packages, seen = {}, [], {}
    try:
        account_filter = {"awsAccountId": equal(account_ids)} if account_ids else {}
        queries = [{**account_filter, "findingStatus": equal(["ACTIVE"]), "resourceType": equal([t])}
                   for t in RESOURCE_TYPES]
        with closing(query_findings(aws, queries)) as found:
            for finding in found:
                if not first_sighting(seen, finding):
                    continue
                record, rows = project_finding(finding, account_ids)
                findings[record["findingArn"]] = record
                packages.extend(rows)
        findings = sorted(findings.values(), key=lambda f: f["findingArn"])
        packages.sort(key=lambda p: (p["accountId"], p["resourceId"], p["findingArn"], str(p["name"])))
    except Exception as exc:
        failed("inspector2 list-findings", exc)
        findings, packages = None, None

    evidence = {
        "metadata": {
            "account_id": account,
            "arn": arn,
            "region": aws.region,
            "profile": os.environ.get("AWS_PROFILE", ""),
            "datetime": started,
            "completed_at": utc_now(),
            "partial_failure": bool(failures),
            "api_failures": failures,
        },
        "results": {
            "scope": {"resource_types": list(RESOURCE_TYPES), "finding_status": ["ACTIVE"],
                      "account_ids": account_ids or None},
            "summary": summarize(coverage, findings, packages),
            "coverage": coverage,
            "findings": findings,
            "packages": packages,
        },
    }
    return evidence, codes


def main():
    def body():
        account_ids = read_account_ids()
        aws = Aws()
        evidence, codes = collect(aws, account_ids)
        target = re.sub(r"[^A-Za-z0-9._-]", "_", f"{os.environ.get('AWS_PROFILE') or 'ambient'}_{aws.region}")
        directory = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
        dest = publish(directory, f"aws_inspector_findings_coverage_{target}.json",
                       lambda stream: json.dump(evidence, stream, separators=(",", ":")))
        logging.info("Evidence saved to %s", dest)
        failures = evidence["metadata"]["api_failures"]
        if failures:
            code = codes[0] if len(set(codes)) == 1 else "partial_failure"
            message = "; ".join(f"{f['operation']}: {f['message']}" for f in failures)
            report_failure(message, code)
            return 1
        return 0

    return run(body)


if __name__ == "__main__":
    raise SystemExit(main())
