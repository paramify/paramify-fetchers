#!/usr/bin/env bash
#
# Turn a Grype JSON report into a short Markdown summary, for the job summary of
# .github/workflows/release-image.yml.
#
#   tools/image_scan_summary.sh scan.json amd64
set -euo pipefail

report="${1:?usage: tools/image_scan_summary.sh REPORT ARCH}"
arch="${2:?usage: tools/image_scan_summary.sh REPORT ARCH}"

jq -r --arg arch "$arch" '
  def count($severity): map(select(.vulnerability.severity == $severity)) | length;
  def fixable: map(select(.vulnerability.fix.state == "fixed"));
  # One package can hold a CVE in several files; count it once.
  (.matches | unique_by([.vulnerability.id, .artifact.name, .artifact.version])) as $all
  | ($all | fixable) as $fixable
  | "### Known vulnerabilities, linux/\($arch)",
    "",
    "| Severity | Found | Fix released |",
    "|---|---|---|",
    (("Critical", "High", "Medium", "Low", "Negligible", "Unknown") as $s
      | "| \($s) | \($all | count($s)) | \($fixable | count($s)) |"),
    "",
    ([$fixable[] | select(.vulnerability.severity == "Critical" or .vulnerability.severity == "High")]
     | sort_by(.vulnerability.severity, .artifact.name)
     | if length == 0 then "No Critical or High with a released fix."
       else "Critical and High with a released fix:", "",
            "| Severity | ID | Package | Fixed in | Where |", "|---|---|---|---|---|",
            (.[:50][] | "| \(.vulnerability.severity) | \(.vulnerability.id) | \(.artifact.name) \(.artifact.version) | \(.vulnerability.fix.versions | join(", ")) | \(.artifact.locations[0].path // "") |"),
            (if length > 50 then "", "And \(length - 50) more, in scan.json of the run artifact." else empty end)
       end),
    ""
' "$report"
