#!/usr/bin/env python3
"""Every asset that one search returns, as inventory records.

The query returns the columns that docs/splunk_data_guide.md lists. All or nothing:
Paramify archives the assets that a file leaves out, so any doubt about the
rows (see search_job) or their IDs writes no records.
"""

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
from search_job import CAPABILITIES, CONFIG, collect_rows, column_problems, text  # noqa: E402
from splunk_client import as_bool, run  # noqa: E402

NAME = "splunk_inventory"
ID = "unique_asset_identifier"
SOURCE_ID = "unique_asset_id"

# The column guide. Every record has every one of these, so a pipeline built from one file fits the next.
COLUMNS = [
    "asset_type", "component", "host_name", "ip_address", "mac_address", "operating_system", "os_version",
    "location", "asset_criticality", "internet_facing", "is_virtual", "system_admin", "serial_number",
    "netbios_name", "url", "subnet", "application_admin", "patch_level", "security_baseline",
    "authenticated_scan", "end_of_life_date", "is_dynamic", "related_components", "tags", "ato_system", "last_seen",
]
FLAGS = ["internet_facing", "is_virtual", "authenticated_scan", "is_dynamic"]
LISTS = ["related_components", "tags"]
CRITICALITY = {"low", "moderate", "high", "critical"}


def record(row, unrecognized):
    """One asset. Values Paramify cannot read are counted in `unrecognized`, and a flag among them is left empty."""
    # Splunk's own fields (_raw, _time ...) are not asset data.
    cells = {name: text(value) for name, value in row.items() if not name.startswith("_")}
    asset_id = cells.pop(ID, None) or cells.pop(SOURCE_ID, None)
    cells.pop(SOURCE_ID, None)
    out = {ID: asset_id, **{name: cells.pop(name, None) for name in COLUMNS}, **cells}

    def check(name, ok):
        if out[name] is not None and not ok:
            unrecognized[name] = unrecognized.get(name, 0) + 1

    for name in FLAGS:
        flag = as_bool(out[name])
        check(name, flag is not None)
        out[name] = flag
    if out["asset_criticality"]:
        out["asset_criticality"] = out["asset_criticality"].lower()
        check("asset_criticality", out["asset_criticality"] in CRITICALITY)
    check("end_of_life_date", re.fullmatch(r"\d{4}-\d{2}-\d{2}", out["end_of_life_date"] or ""))
    for name in LISTS:
        out[name] = [v.strip() for v in (out[name] or "").split(";") if v.strip()]
    return out


def collect(client, config):
    found = collect_rows(client, config)
    if found is None:
        return {"records_included": False, "data": []}
    unrecognized = {}
    data = [record(r, unrecognized) for r in found["rows"]]
    for problem in column_problems(data, [ID, "asset_type"], ID):
        client.fail("asset records", "ColumnGuide", problem.replace(ID, SOURCE_ID), "bad_config")
    complete = not client.failures
    return {
        "metadata": {"search": found["search"]},
        "summary": {"assets": len(data), "unrecognized_values": unrecognized},
        "records_included": complete,
        "data": data if complete else [],
    }


if __name__ == "__main__":
    sys.exit(run(NAME, collect, CAPABILITIES, CONFIG))
