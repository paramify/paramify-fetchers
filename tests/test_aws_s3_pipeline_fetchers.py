"""aws_s3_inventory, aws_s3_vulnerability_report and aws_s3_nessus_report, with a fake S3 client.

The inventory is all or nothing. The reports reach disk byte for byte, and an
empty, cut-off or old report is never sent.
"""

from __future__ import annotations

import json
from datetime import timedelta

import pytest

from tests.aws_s3_fake import FakeS3, client_error, load_fetcher, one_file, set_target

inventory = load_fetcher("s3_inventory")
vuln_report = load_fetcher("s3_vulnerability_report")
nessus_report = load_fetcher("s3_nessus_report")

NESSUS = (
    b'<?xml version="1.0" ?>\n<NessusClientData_v2>\n<Report name="scan">\n'
    b'<ReportHost name="host-1"><ReportItem pluginID="19506" severity="0"/></ReportHost>\n'
    b'<ReportHost name="host-2"></ReportHost>\n</Report>\n</NessusClientData_v2>\n'
)
VULN_CSV = b'\xef\xbb\xbf"Plugin","Severity","IP Address"\r\n"51192","Medium","10.0.0.1"\r\n"19506","Info","10.0.0.2"\r\n'


@pytest.fixture
def run_dir(monkeypatch, tmp_path):
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    return tmp_path


def status(run_dir):
    path = run_dir / "status.json"
    return json.loads(path.read_text()) if path.exists() else None


# --------------------------------------------------------------------------- inventory


def test_inventory_csv_becomes_records(monkeypatch, run_dir):
    set_target(
        monkeypatch,
        id_field="HostID",
        asset_type="endpoint",
        asset_type_field="Platform",
    )
    s3 = one_file(
        "tool/scans/computers.csv", "HostID,Name,Platform\nh-1,web-1,linux\nh-2,db-1,\n"
    )
    assert inventory.main(s3) == 0
    payload = json.loads((run_dir / "aws_s3_inventory_scans.json").read_text())
    assert payload["records_included"] is True
    assert payload["record_count"] == 2
    assert payload["data"] == [
        {
            "HostID": "h-1",
            "Name": "web-1",
            "Platform": "linux",
            "unique_asset_identifier": "h-1",
            "asset_type": "linux",
        },
        {
            "HostID": "h-2",
            "Name": "db-1",
            "Platform": "",
            "unique_asset_identifier": "h-2",
            "asset_type": "endpoint",
        },
    ]
    assert payload["source"]["key"] == "tool/scans/computers.csv"


def test_inventory_reads_a_list_inside_json(monkeypatch, run_dir):
    set_target(
        monkeypatch,
        id_field="id",
        asset_type="endpoint",
        records_path="response.computers",
    )
    body = json.dumps(
        {"response": {"computers": [{"id": 7, "name": "a"}, {"id": 8, "name": "b"}]}}
    )
    assert inventory.main(one_file("tool/scans/computers.json", body)) == 0
    payload = json.loads((run_dir / "aws_s3_inventory_scans.json").read_text())
    assert [r["unique_asset_identifier"] for r in payload["data"]] == ["7", "8"]


@pytest.mark.parametrize(
    "body,fields,message",
    [
        ("id,name\n1,a\n1,b\n", {}, "have the same id"),
        ("id,name\n1,a\n,b\n", {}, "record 2 has no id"),
        ('{"computers": []}', {"format": "json"}, "holds no list of records"),
        ("id,name\n", {}, "has no records"),
        (
            "id,name\nhost-001,a\nhost-00",
            {},
            "data row 2 has 1 of the header's 2 columns",
        ),
        ('id,name\nhost-001,"a\nhost-002,b\n', {}, "may be cut off"),
    ],
)
def test_inventory_withholds_every_record_on_a_gap(
    monkeypatch, run_dir, body, fields, message
):
    set_target(monkeypatch, id_field="id", asset_type="endpoint", **fields)
    assert inventory.main(one_file("tool/scans/computers.csv", body)) == 1
    payload = json.loads((run_dir / "aws_s3_inventory_scans.json").read_text())
    assert payload["records_included"] is False and payload["data"] == []
    assert message in payload["error"]
    assert message in status(run_dir)["error"]


def test_inventory_withholds_every_record_when_the_download_stops(monkeypatch, run_dir):
    set_target(monkeypatch, id_field="id", asset_type="endpoint")
    body = "id,name\n" + "".join(f"host-{i:03},n{i}\n" for i in range(40))
    s3 = FakeS3(
        {"tool/scans/computers.csv": (body, timedelta(hours=1))},
        short={"tool/scans/computers.csv": len(body) // 2},
    )
    assert inventory.main(s3) == 1
    payload = json.loads((run_dir / "aws_s3_inventory_scans.json").read_text())
    assert payload["records_included"] is False and payload["data"] == []
    assert status(run_dir)["code"] == "target_unreachable"


def test_inventory_allow_empty_writes_a_complete_empty_inventory(monkeypatch, run_dir):
    set_target(monkeypatch, id_field="id", asset_type="endpoint", allow_empty="true")
    assert inventory.main(one_file("tool/scans/computers.csv", "id,name\n")) == 0
    payload = json.loads((run_dir / "aws_s3_inventory_scans.json").read_text())
    assert payload["records_included"] is True and payload["data"] == []


def test_inventory_needs_an_asset_type(monkeypatch, run_dir):
    set_target(monkeypatch, id_field="id")
    assert inventory.main(one_file("tool/scans/computers.csv", "id\n1\n")) == 1
    assert "set asset_type" in status(run_dir)["error"]


# --------------------------------------------------------------------------- reports


def test_vulnerability_csv_reaches_disk_byte_for_byte(monkeypatch, run_dir):
    set_target(monkeypatch, pattern="*.csv")
    s3 = FakeS3(
        {
            "tool/scans/2026-12-20.csv": (b"a,b\n1,2\n", timedelta(days=8)),
            "tool/scans/2026-12-27.csv": (VULN_CSV, timedelta(hours=20)),
            "tool/scans/2026-12-28.json": ("[]", timedelta(hours=1)),
        }
    )
    assert vuln_report.main(s3) == 0
    assert (run_dir / "aws_s3_vulnerability_report_scans.csv").read_bytes() == VULN_CSV
    assert s3.gets == ["tool/scans/2026-12-27.csv"]


def test_nessus_reaches_disk_byte_for_byte_with_its_extension(monkeypatch, run_dir):
    set_target(monkeypatch, pattern="*.nessus")
    assert nessus_report.main(one_file("tool/scans/scan.nessus", NESSUS)) == 0
    assert (run_dir / "aws_s3_nessus_report_scans.nessus").read_bytes() == NESSUS


@pytest.mark.parametrize(
    "module,key,body,message",
    [
        (vuln_report, "r.csv", b'"Plugin","Severity"\r\n', "holds nothing to report"),
        (vuln_report, "r.csv", b"", "is empty (0 bytes)"),
        (vuln_report, "r.csv", VULN_CSV[:-5], "may be cut off"),
        (
            vuln_report,
            "r.csv",
            VULN_CSV[: VULN_CSV.rindex(b',"10.0.0.2"')],
            "is cut off",
        ),
        (
            vuln_report,
            "r.csv",
            b"<html>\n<body>Session expired</body>\n</html>\n",
            "has one column",
        ),
        (vuln_report, "r.csv", b"\x1f\x8b\x08\x00", "not UTF-8"),
        (
            nessus_report,
            "r.nessus",
            NESSUS.replace(b'<ReportHost name="host-1">', b"<X>").replace(
                b'<ReportHost name="host-2"></ReportHost>', b""
            ),
            "holds nothing to report",
        ),
        (nessus_report, "r.nessus", NESSUS[:-30], "cut off"),
        (nessus_report, "r.nessus", b"<html>login</html>", "is not a .nessus file"),
    ],
)
def test_a_report_that_would_close_issues_wrongly_is_not_sent(
    monkeypatch, run_dir, module, key, body, message
):
    set_target(monkeypatch)
    assert module.main(one_file(f"tool/scans/{key}", body)) == 1
    assert message in status(run_dir)["error"]
    assert status(run_dir)["code"] == "bad_config"
    assert not [p for p in run_dir.iterdir() if p.name != "status.json"]


def test_allow_empty_sends_a_header_only_report(monkeypatch, run_dir):
    set_target(monkeypatch, allow_empty="true")
    body = b'"Plugin","Severity"\r\n'
    assert vuln_report.main(one_file("tool/scans/r.csv", body)) == 0
    assert (run_dir / "aws_s3_vulnerability_report_scans.csv").read_bytes() == body


def test_a_long_cell_does_not_fail_the_report(monkeypatch, run_dir):
    set_target(monkeypatch)
    body = b'"Plugin","Plugin Output"\r\n"1","' + b"x" * 200_000 + b'"\r\n'
    assert vuln_report.main(one_file("tool/scans/r.csv", body)) == 0


@pytest.mark.parametrize(
    "module,key,body",
    [(vuln_report, "r.csv", VULN_CSV), (nessus_report, "r.nessus", NESSUS)],
)
def test_a_download_that_stops_partway_is_not_sent(
    monkeypatch, run_dir, module, key, body
):
    set_target(monkeypatch)
    s3 = FakeS3(
        {f"tool/scans/{key}": (body, timedelta(hours=1))},
        short={f"tool/scans/{key}": len(body) // 2},
    )
    assert module.main(s3) == 1
    assert "stopped after" in status(run_dir)["error"]
    assert status(run_dir)["code"] == "target_unreachable"
    assert not [p for p in run_dir.iterdir() if p.name != "status.json"]


def test_a_report_over_a_week_old_fails_without_max_age_hours(monkeypatch, run_dir):
    set_target(monkeypatch)
    s3 = one_file("tool/scans/r.csv", VULN_CSV, hours=200)
    assert vuln_report.main(s3) == 1
    assert "over max_age_hours (168)" in status(run_dir)["error"]
    assert s3.gets == []


def test_an_unknown_profile_is_bad_config(monkeypatch, run_dir, tmp_path):
    set_target(monkeypatch)
    config = tmp_path / "aws_config"
    config.write_text("")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(config))
    monkeypatch.setenv("AWS_PROFILE", "no-such-profile")
    assert vuln_report.main() == 1
    assert status(run_dir)["code"] == "bad_config"
    assert "no-such-profile" in status(run_dir)["error"]


def test_max_age_hours_stops_an_old_scan_being_sent_again(monkeypatch, run_dir):
    set_target(monkeypatch, max_age_hours="96")
    s3 = one_file("tool/scans/scan.nessus", NESSUS, hours=120)
    assert nessus_report.main(s3) == 1
    assert "over max_age_hours (96)" in status(run_dir)["error"]
    assert s3.gets == []


def test_access_denied_is_not_authorized(monkeypatch, run_dir):
    set_target(monkeypatch)
    assert vuln_report.main(FakeS3(error=client_error("AccessDenied", 403))) == 1
    assert status(run_dir)["code"] == "not_authorized"


@pytest.mark.parametrize("value", ["0", "-3", "soon"])
def test_bad_max_age_hours(monkeypatch, run_dir, value):
    set_target(monkeypatch, max_age_hours=value)
    assert nessus_report.main(FakeS3()) == 1
    assert "max_age_hours must be" in status(run_dir)["error"]
