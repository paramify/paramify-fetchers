"""tenable_vuln_scan_csv: export one Tenable VM scan run and flatten it to CSV.

The export flow is the one tenable_vuln_scan uses and tests in depth
(tests/test_tenable_vuln_scan.py); this file reuses that file's fake Tenable
and tests what is different: only the CSV reaches issue-reports/, its rows, and
the refusals that keep a bad or empty report from closing every open issue.
"""

from __future__ import annotations

import csv
import importlib.util
import io
import re
import tempfile
from pathlib import Path

import pytest

from tests.test_tenable_vuln_scan import (  # noqa: F401  (fake is a fixture)
    SCAN,
    Resp,
    fake,
    reports,
    status,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "tenable" / "vuln_scan_csv" / "fetcher.py"
OUT = f"tenable_vuln_scan_csv_{SCAN}.csv"


def load():
    spec = importlib.util.spec_from_file_location("tenable_vuln_scan_csv_under_test", FETCHER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


tenable_csv = load()

HEAD = b"""<?xml version="1.0" ?>
<NessusClientData_v2 xmlns:cm="http://www.nessus.org/cm"><Report name="weekly">
"""
# Fields beyond the 25 named columns sit on some items and one host only.
WEB = b"""<ReportHost name="web-1.example.test"><HostProperties>
  <tag name="host-ip">10.0.0.1</tag><tag name="host-fqdn">web-1.example.test</tag>
  <tag name="operating-system">Linux Kernel 6.1</tag><tag name="os">linux</tag>
  <tag name="HOST_START">Tue Sep  1 02:00:00 2026</tag><tag name="Credentialed_Scan">true</tag></HostProperties>
  <ReportItem port="443" svc_name="www" protocol="tcp" severity="3" pluginID="100001" pluginName="OpenSSL &lt; 3.0.9" pluginFamily="General">
    <risk_factor>High</risk_factor><cvss_base_score>7.5</cvss_base_score><cvss3_base_score>8.1</cvss3_base_score>
    <cve>CVE-2023-0001</cve><cve>CVE-2023-0002</cve>
    <synopsis>The remote service uses an old OpenSSL.</synopsis>
    <description>Line one, with a comma.
Line two.</description>
    <solution>Upgrade OpenSSL.</solution>
    <plugin_output>Installed: 3.0.1, "quoted"</plugin_output>
    <exploit_available>true</exploit_available><plugin_name>OpenSSL &lt; 3.0.9</plugin_name>
    <xref>IAVA:2023-A-0001</xref><xref>CWE:79</xref>
    <see_also>https://a.example.test
https://b.example.test</see_also>
  </ReportItem>
  <ReportItem port="80" svc_name="www" protocol="tcp" severity="3" pluginID="100001" pluginName="OpenSSL &lt; 3.0.9">
    <risk_factor>High</risk_factor><cve>CVE-2023-0001</cve>
  </ReportItem>
  <ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="19506" pluginName="Nessus Scan Information">
    <risk_factor>None</risk_factor><exploit_available>false</exploit_available>
  </ReportItem>
</ReportHost>
"""
TEN = b"""<ReportHost name="10.0.0.2"><HostProperties><tag name="host-ip">10.0.0.2</tag></HostProperties>
  <ReportItem port="22" svc_name="ssh" protocol="tcp" severity="4" pluginID="100002" pluginName="SSH weak keys">
    <risk_factor>Critical</risk_factor>
  </ReportItem>
  <ReportItem port="0" svc_name="general" protocol="tcp" severity="3" pluginID="21157" pluginName="Unix Compliance Checks">
    <description>Password minimum length must be 15.</description>
    <cm:compliance-check-id>aaa111</cm:compliance-check-id>
    <cm:compliance-check-name>1.1 Ensure minimum password length</cm:compliance-check-name>
    <cm:compliance-result>FAILED</cm:compliance-result>
    <cm:compliance-actual-value>8</cm:compliance-actual-value>
    <cm:compliance-policy-value>15</cm:compliance-policy-value>
    <cm:compliance-solution>Set PASS_MIN_LEN to 15.</cm:compliance-solution>
    <cm:compliance-info>CIS 1.1</cm:compliance-info>
  </ReportItem>
  <ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="21157" pluginName="Unix Compliance Checks">
    <cm:compliance-check-id>bbb222</cm:compliance-check-id>
    <cm:compliance-check-name>1.2 Ensure root login is disabled</cm:compliance-check-name>
    <cm:compliance-result>PASSED</cm:compliance-result>
  </ReportItem>
</ReportHost>
"""
TAIL = b"</Report></NessusClientData_v2>\n"
NESSUS = HEAD + WEB + TEN + TAIL
# The 25 columns that intake presets map by name, in their released order.
RELEASED_COLUMNS = [
    "finding_id", "title", "host", "ip", "fqdn", "os", "port", "protocol", "svc_name", "plugin_id", "plugin_name",
    "severity", "risk_factor", "cvss2_score", "cvss3_score", "cve", "synopsis", "description", "solution",
    "plugin_output", "compliance_check_id", "compliance_check_name", "compliance_result", "compliance_actual_value",
    "compliance_policy_value",
]
EXTRA_COLUMNS = [
    "compliance_info", "compliance_solution", "exploit_available", "plugin_family", "plugin_name_2", "see_also",
    "xref", "host_credentialed_scan", "host_host_start", "host_os",
]
NO_HOSTS = b'<?xml version="1.0" ?>\n<NessusClientData_v2><Report name="weekly"></Report></NessusClientData_v2>\n'
NO_FINDINGS = (b'<?xml version="1.0" ?>\n<NessusClientData_v2><Report name="weekly">'
               b'<ReportHost name="10.0.0.9"><HostProperties/></ReportHost></Report></NessusClientData_v2>\n')
DOWNLOAD = f"/scans/{SCAN}/export/F1/download"


@pytest.fixture
def temp_root(tmp_path, monkeypatch):
    """Point tempfile at a directory the test can inspect, to see the .nessus is cleaned up."""
    root = tmp_path.parent / f"{tmp_path.name}-tmp"
    root.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(root))
    return root


def read_rows(tmp_path: Path) -> list[dict]:
    with (tmp_path / OUT).open(newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


# ------------------------------------------------------------------ success

def test_only_the_csv_reaches_issue_reports(fake, tmp_path, temp_root):  # noqa: F811
    fake.set("GET", DOWNLOAD, Resp(content=NESSUS, chunk=7))
    assert tenable_csv.main() == 0
    assert reports(tmp_path) == [OUT]
    assert list(temp_root.iterdir()) == []  # the .nessus is gone too
    assert not (tmp_path / "status.json").exists()


def test_header_is_the_documented_columns(fake, tmp_path, temp_root):  # noqa: F811
    fake.set("GET", DOWNLOAD, Resp(content=NESSUS))
    assert tenable_csv.main() == 0
    header = (tmp_path / OUT).read_text(encoding="utf-8").splitlines()[0]
    assert header.split(",")[:25] == tenable_csv.CSV_COLUMNS == RELEASED_COLUMNS
    readme = (FETCHER.parent / "README.md").read_text(encoding="utf-8")
    assert all(f"| `{c}` |" in readme for c in tenable_csv.CSV_COLUMNS)


def test_one_row_per_finding_with_host_details(fake, tmp_path, temp_root):  # noqa: F811
    fake.set("GET", DOWNLOAD, Resp(content=NESSUS))
    assert tenable_csv.main() == 0
    rows = read_rows(tmp_path)
    assert [r["finding_id"] for r in rows] == [
        "web-1.example.test|100001|443|tcp",
        "web-1.example.test|100001|80|tcp",
        "web-1.example.test|19506|0|tcp",
        "10.0.0.2|100002|22|tcp",
        "10.0.0.2|21157|0|tcp|aaa111",
        "10.0.0.2|21157|0|tcp|bbb222",
    ]
    first = rows[0]
    assert {k: first[k] for k in RELEASED_COLUMNS} == {
        "finding_id": "web-1.example.test|100001|443|tcp",
        "title": "OpenSSL < 3.0.9",
        "host": "web-1.example.test", "ip": "10.0.0.1", "fqdn": "web-1.example.test",
        "os": "Linux Kernel 6.1", "port": "443", "protocol": "tcp", "svc_name": "www",
        "plugin_id": "100001", "plugin_name": "OpenSSL < 3.0.9",
        "severity": "High", "risk_factor": "High", "cvss2_score": "7.5", "cvss3_score": "8.1",
        "cve": "CVE-2023-0001, CVE-2023-0002",
        "synopsis": "The remote service uses an old OpenSSL.",
        "description": "Line one, with a comma.\nLine two.",
        "solution": "Upgrade OpenSSL.",
        "plugin_output": 'Installed: 3.0.1, "quoted"',
        "compliance_check_id": "", "compliance_check_name": "", "compliance_result": "",
        "compliance_actual_value": "", "compliance_policy_value": "",
    }
    assert [r["severity"] for r in rows] == ["High", "High", "Info", "Critical", "High", "Info"]
    assert rows[3]["fqdn"] == "" and rows[3]["ip"] == "10.0.0.2"


def test_rows_are_valid_csv_after_round_trip(fake, tmp_path, temp_root):  # noqa: F811
    fake.set("GET", DOWNLOAD, Resp(content=NESSUS))
    assert tenable_csv.main() == 0
    text = (tmp_path / OUT).read_text(encoding="utf-8")
    assert len(list(csv.reader(io.StringIO(text)))) == 1 + 6


def test_compliance_checks_are_one_row_each(fake, tmp_path, temp_root):  # noqa: F811
    # Every check of an audit has the same plugin, port and protocol; without the
    # check ID they would share one finding_id and the preset would merge them.
    fake.set("GET", DOWNLOAD, Resp(content=NESSUS))
    assert tenable_csv.main() == 0
    failed, passed = read_rows(tmp_path)[4:]
    assert {k: failed[k] for k in ("title", "plugin_name", "compliance_check_id", "compliance_result",
                                   "compliance_actual_value", "compliance_policy_value", "solution")} == {
        "title": "1.1 Ensure minimum password length", "plugin_name": "Unix Compliance Checks",
        "compliance_check_id": "aaa111", "compliance_result": "FAILED",
        "compliance_actual_value": "8", "compliance_policy_value": "15",
        "solution": "Set PASS_MIN_LEN to 15.",
    }
    assert passed["compliance_result"] == "PASSED" and passed["finding_id"] != failed["finding_id"]


def convert(tmp_path: Path, content: bytes) -> tuple[list[str], list[dict]]:
    src, dest = tmp_path / "in.nessus", tmp_path / "out.csv"
    src.write_bytes(content)
    tenable_csv.nessus_to_csv(src, dest)
    with dest.open(newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        return reader.fieldnames, list(reader)


def test_every_other_field_follows_the_released_columns(tmp_path):
    header, _ = convert(tmp_path, NESSUS)
    assert header == RELEASED_COLUMNS + EXTRA_COLUMNS


def test_column_order_does_not_depend_on_host_order(tmp_path):
    header, rows = convert(tmp_path, HEAD + TEN + WEB + TAIL)
    assert header == RELEASED_COLUMNS + EXTRA_COLUMNS
    assert rows[0]["finding_id"] == "10.0.0.2|100002|22|tcp"


def test_field_on_some_items_is_blank_on_the_others(tmp_path):
    _, rows = convert(tmp_path, NESSUS)
    assert [r["exploit_available"] for r in rows] == ["true", "", "false", "", "", ""]
    assert [r["plugin_family"] for r in rows] == ["General", "", "", "", "", ""]
    assert [r["compliance_info"] for r in rows] == ["", "", "", "", "CIS 1.1", ""]
    # A host property is on every row of its host and blank on the other host's.
    assert [r["host_credentialed_scan"] for r in rows] == ["true"] * 3 + [""] * 3


def test_repeated_element_is_joined_like_cve(tmp_path):
    _, rows = convert(tmp_path, NESSUS)
    assert rows[0]["xref"] == "IAVA:2023-A-0001, CWE:79"
    assert rows[0]["cve"] == "CVE-2023-0001, CVE-2023-0002"
    assert rows[0]["see_also"] == "https://a.example.test\nhttps://b.example.test"


def test_names_that_collide_keep_both_values(tmp_path):
    # Host tag os is not the os column (operating-system); child plugin_name is not the pluginName attribute.
    _, rows = convert(tmp_path, NESSUS)
    assert (rows[0]["os"], rows[0]["host_os"]) == ("Linux Kernel 6.1", "linux")
    assert (rows[0]["plugin_name"], rows[0]["plugin_name_2"]) == ("OpenSSL < 3.0.9", "OpenSSL < 3.0.9")
    assert rows[0]["host_host_start"] == "Tue Sep  1 02:00:00 2026"


def test_mapped_fields_get_no_second_column(tmp_path):
    header, rows = convert(tmp_path, NESSUS)
    assert not {"cvss_base_score", "compliance_result_2", "host_host_ip", "host_operating_system"} & set(header)
    # compliance-solution is only solution's fallback, so it keeps a column of its own.
    assert (rows[4]["solution"], rows[4]["compliance_solution"]) == ("Set PASS_MIN_LEN to 15.",) * 2


def test_long_cells_are_not_truncated(tmp_path):
    long = "x" * 100_000  # over Excel's 32,767-character cell limit, under the csv reader's field limit
    content = NESSUS.replace(b"<exploit_available>false</exploit_available>",
                             f"<exploit_available>false</exploit_available><attachment>{long}</attachment>".encode())
    header, rows = convert(tmp_path, content)
    assert "attachment" in header and rows[2]["attachment"] == long


def test_header_names_are_sanitized(tmp_path):
    odd = (b'<ReportHost name="odd"><HostProperties><tag name="=cmd|calc">1</tag><tag name="a&#10;b">2</tag>'
           b'<tag>3</tag></HostProperties><ReportItem port="0" protocol="tcp" severity="0" pluginID="1" pluginName="p">'
           b'<y:other xmlns:y="urn:y">4</y:other></ReportItem></ReportHost>')
    header, rows = convert(tmp_path, HEAD + odd + TAIL)
    assert all(re.fullmatch(r"[a-z0-9_]+", cell) for cell in header)
    assert header[25:] == ["other", "host_a_b", "host_cmd_calc", "host_field"]
    assert [rows[0][c] for c in header[25:]] == ["4", "2", "1", "3"]


def test_user_agent_names_this_fetcher(fake, tmp_path, temp_root):  # noqa: F811
    fake.set("GET", DOWNLOAD, Resp(content=NESSUS))
    assert tenable_csv.main() == 0
    agents = {c["headers"]["User-Agent"] for c in fake.calls if c["method"] != "SLEEP"}
    assert agents == {"Integration/1.0 (Paramify; paramify-fetchers; tenable_vuln_scan_csv)"}


# ------------------------------------------------------------- refusals

def test_no_hosts_is_refused_and_nothing_is_written(fake, tmp_path, temp_root):  # noqa: F811
    fake.set("GET", DOWNLOAD, Resp(content=NO_HOSTS))
    assert tenable_csv.main() == 1
    assert "no hosts" in status(tmp_path)["error"]
    assert reports(tmp_path) == []
    assert list(temp_root.iterdir()) == []


def test_hosts_without_findings_is_refused(fake, tmp_path, temp_root):  # noqa: F811
    fake.set("GET", DOWNLOAD, Resp(content=NO_FINDINGS))
    assert tenable_csv.main() == 1
    assert "no findings" in status(tmp_path)["error"]
    assert status(tmp_path)["code"] == "partial_failure"
    assert reports(tmp_path) == []


def test_allow_empty_writes_a_header_only_csv(fake, tmp_path, temp_root, monkeypatch):  # noqa: F811
    fake.set("GET", DOWNLOAD, Resp(content=NO_HOSTS))
    monkeypatch.setenv("TENABLE_ALLOW_EMPTY", "true")
    assert tenable_csv.main() == 0
    assert (tmp_path / OUT).read_text(encoding="utf-8").splitlines() == [",".join(tenable_csv.CSV_COLUMNS)]


def test_malformed_xml_fails_and_leaves_no_file(fake, tmp_path, temp_root):  # noqa: F811
    fake.set("GET", DOWNLOAD, Resp(content=NESSUS[: len(NESSUS) // 2]))
    assert tenable_csv.main() == 1
    assert status(tmp_path)["code"] == "partial_failure"
    assert "could not be read as XML" in status(tmp_path)["error"]
    assert reports(tmp_path) == []
    assert list(temp_root.iterdir()) == []


def test_entity_declarations_are_refused(fake, tmp_path, temp_root):  # noqa: F811
    bomb = (b'<?xml version="1.0"?>\n<!DOCTYPE r [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;">]>\n'
            b'<NessusClientData_v2><Report><ReportHost name="h"><ReportItem pluginID="1" severity="1">'
            b'<description>&b;</description></ReportItem></ReportHost></Report></NessusClientData_v2>')
    fake.set("GET", DOWNLOAD, Resp(content=bomb))
    assert tenable_csv.main() == 1
    assert "could not be read as XML" in status(tmp_path)["error"]
    assert reports(tmp_path) == []


def test_csv_over_the_upload_limit_fails_and_leaves_no_file(fake, tmp_path, temp_root, monkeypatch):  # noqa: F811
    fake.set("GET", DOWNLOAD, Resp(content=NESSUS))
    monkeypatch.setattr(tenable_csv, "MAX_REPORT_BYTES", 1000)
    assert tenable_csv.main() == 1
    assert status(tmp_path)["code"] == "bad_config"
    assert "Split the scan in Tenable" in status(tmp_path)["error"]
    assert reports(tmp_path) == []  # no CSV and no .part
    assert list(temp_root.iterdir()) == []


def test_upload_limit_is_the_uploaders_and_a_csv_at_it_passes(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("issues_uploader_limit", REPO_ROOT / "uploaders/paramify_issues/uploader.py")
    uploader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(uploader)
    assert tenable_csv.MAX_REPORT_BYTES == uploader._MAX_REPORT_BYTES
    src, dest = tmp_path / "in.nessus", tmp_path / "out.csv"
    src.write_bytes(NESSUS)
    tenable_csv.nessus_to_csv(src, dest)
    size = dest.stat().st_size
    monkeypatch.setattr(tenable_csv, "MAX_REPORT_BYTES", size)
    assert tenable_csv.nessus_to_csv(src, dest) == 6
    monkeypatch.setattr(tenable_csv, "MAX_REPORT_BYTES", size - 1)
    dest.unlink()
    with pytest.raises(tenable_csv.TenableError) as e:
        tenable_csv.nessus_to_csv(src, dest)
    assert e.value.code == "bad_config"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["in.nessus"]


def test_export_failure_writes_nothing(fake, tmp_path, temp_root):  # noqa: F811
    fake.set("GET", f"/scans/{SCAN}/export/F1/status", Resp(body={"status": "error"}))
    assert tenable_csv.main() == 1
    assert reports(tmp_path) == []
    assert list(temp_root.iterdir()) == []
