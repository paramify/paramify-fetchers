"""Offline tests for the optional host filter of crowdstrike_hosts and crowdstrike_host_inventory.

A tenant can hold many systems and only some are in scope. With the filter set, only
matching hosts are collected and the evidence says which filter was used. A filter that
matches nothing must fail: Falcon compares values case-sensitively, so a filter in the
wrong case matches no host, and an empty result would read as an empty estate.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import pytest
import yaml

from framework import inventory

CATEGORY = Path(__file__).resolve().parent.parent / "fetchers" / "crowdstrike"
SCROLL = "/devices/queries/devices-scroll/v1"
ENTITIES = "/devices/entities/devices/v2"
FILTER = "machine_domain:'PROD.example.com'"
OUTPUTS = {"hosts": "crowdstrike_hosts.json", "host_inventory": "crowdstrike_host_inventory.json"}
BOTH = pytest.mark.parametrize("name", sorted(OUTPUTS))


def _device(n: int, domain: str) -> Dict[str, Any]:
    return {"device_id": f"{n:032x}", "hostname": f"host-{n}", "machine_domain": domain, "platform_name": "Windows"}


DEVICES = [_device(1, "PROD.example.com"), _device(2, "PROD.example.com"), _device(3, "other.example.com")]


def _serve(fake: Any) -> None:
    """Serve one ID per page, honouring `machine_domain:'X'` the way Falcon does: case-sensitively."""

    def scroll(params: Dict[str, Any], _body: Any) -> tuple:
        fql = params.get("filter")
        ids = [d["device_id"] for d in DEVICES if fql is None or fql == f"machine_domain:'{d['machine_domain']}'"]
        start = int(params.get("offset") or 0)
        token = str(start + 1) if start + 1 < len(ids) else ""
        return 200, fake.envelope(ids[start : start + 1], {"offset": token, "total": len(ids)})

    def entities(_params: Any, body: Dict[str, Any]) -> tuple:
        return 200, fake.envelope([d for d in DEVICES if d["device_id"] in set(body["ids"])])

    fake.route(SCROLL, scroll)
    fake.route(ENTITIES, entities)


def _run(fake: Any, name: str, monkeypatch: pytest.MonkeyPatch) -> tuple[int, Dict[str, Any]]:
    import falcon_client  # type: ignore  # on sys.path through the falcon_fake fixture

    monkeypatch.setattr(falcon_client, "load_dotenv", lambda *a, **k: None)
    mod = fake.load_fetcher(name)
    code = mod.main() if name == "host_inventory" else falcon_client.run_fetcher(mod.collect, OUTPUTS[name], mod.logger)
    return code, json.loads((fake.output_dir / OUTPUTS[name]).read_text())


def _hostnames(payload: Dict[str, Any]) -> List[str]:
    return sorted(r["hostname"] for r in payload["data"])


@BOTH
def test_without_a_filter_every_host_is_collected(name, falcon_fake, monkeypatch) -> None:
    monkeypatch.delenv("CROWDSTRIKE_HOST_FILTER", raising=False)
    _serve(falcon_fake)
    code, payload = _run(falcon_fake, name, monkeypatch)

    assert code == 0, falcon_fake.status()
    assert _hostnames(payload) == ["host-1", "host-2", "host-3"]
    assert payload["filter"] is None
    assert all("filter" not in c[2] for c in falcon_fake.calls)


@BOTH
def test_a_filter_limits_every_page_and_is_recorded(name, falcon_fake, monkeypatch) -> None:
    monkeypatch.setenv("CROWDSTRIKE_HOST_FILTER", f"  {FILTER} ")
    _serve(falcon_fake)
    code, payload = _run(falcon_fake, name, monkeypatch)

    assert code == 0, falcon_fake.status()
    assert _hostnames(payload) == ["host-1", "host-2"]
    assert payload["filter"] == FILTER
    assert [c[2].get("filter") for c in falcon_fake.calls if c[1] == SCROLL] == [FILTER, FILTER]


@BOTH
def test_a_blank_filter_counts_as_not_set(name, falcon_fake, monkeypatch) -> None:
    monkeypatch.setenv("CROWDSTRIKE_HOST_FILTER", "   ")
    _serve(falcon_fake)
    code, payload = _run(falcon_fake, name, monkeypatch)

    assert code == 0, falcon_fake.status()
    assert payload["record_count"] == 3 and payload["filter"] is None


@BOTH
def test_a_filter_that_matches_no_host_fails(name, falcon_fake, monkeypatch) -> None:
    wrong_case = "machine_domain:'PROD.EXAMPLE.COM'"
    monkeypatch.setenv("CROWDSTRIKE_HOST_FILTER", wrong_case)
    _serve(falcon_fake)
    code, payload = _run(falcon_fake, name, monkeypatch)

    assert code == 1
    reason = falcon_fake.status()["error"]
    assert wrong_case in reason and "case-sensitive" in reason
    assert not payload.get("data")


def test_a_filter_that_matches_no_host_never_yields_a_usable_inventory(falcon_fake, monkeypatch) -> None:
    """An empty inventory accepted as complete would archive every host in Paramify."""
    monkeypatch.setenv("CROWDSTRIKE_HOST_FILTER", "machine_domain:'nope'")
    _serve(falcon_fake)
    code, payload = _run(falcon_fake, "host_inventory", monkeypatch)

    assert payload["records_included"] is False
    assert inventory.check(payload, code)["complete"] is False
    assert falcon_fake.status()["code"] == "bad_config"


@BOTH
def test_a_filter_falcon_rejects_reports_falcons_reason(name, falcon_fake, monkeypatch) -> None:
    monkeypatch.setenv("CROWDSTRIKE_HOST_FILTER", "not fql")
    _serve(falcon_fake)
    rejected = falcon_fake.envelope([], errors=[{"code": 400, "message": "invalid filter"}])
    falcon_fake.route(SCROLL, lambda _p, _b: (400, rejected))
    code, _payload = _run(falcon_fake, name, monkeypatch)

    assert code == 1
    assert "matched no host" not in falcon_fake.status()["error"]


@BOTH
def test_the_filter_is_an_optional_setting(name) -> None:
    spec = yaml.safe_load((CATEGORY / name / "fetcher.yaml").read_text())
    setting = spec["config_schema"]["host_filter"]
    assert setting["env"] == "CROWDSTRIKE_HOST_FILTER"
    assert setting["required"] is False and "default" not in setting
