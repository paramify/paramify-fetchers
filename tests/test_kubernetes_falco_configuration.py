"""Falco override handling, per-node coverage and partial collection evidence."""

import copy
import hashlib
import importlib.util
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "falco_fetcher", ROOT / "fetchers/kubernetes/falco_configuration/fetcher.py"
)
f = importlib.util.module_from_spec(spec)
spec.loader.exec_module(f)
NOW = datetime(2026, 10, 14, 12, tzinfo=timezone.utc)


def population():
    definitions = [
        {
            "rule": name,
            "condition": "spawned_process and container",
            "output": "Escalation %proc.name",
            "priority": "WARNING",
            "tags": ["mitre_privilege_escalation"],
        }
        for name in f.RULES
    ]
    rules = yaml.safe_dump(definitions)
    main = yaml.safe_dump(
        {
            "rules_files": [
                "/etc/falco/rules.d/stable-rules.yaml",
                "/etc/falco/rules.d/disable-rules.yaml",
            ],
            "priority": "debug",
        }
    )
    cms = [
        {"metadata": {"name": "falco"}, "data": {"falco.yaml": main}},
        {
            "metadata": {"name": "falco-stable-rules"},
            "data": {"stable-rules.yaml": rules},
        },
        {
            "metadata": {"name": "falco-disable-rules"},
            "data": {"disable-rules.yaml": "[]\n"},
        },
    ]
    ds = {
        "metadata": {"uid": "ds-uid", "namespace": "falco", "generation": 2},
        "spec": {
            "template": {
                "spec": {
                    "containers": [
                        {
                            "name": "falco",
                            "volumeMounts": [
                                {"name": "config", "mountPath": "/etc/falco"},
                                {
                                    "name": "stable",
                                    "mountPath": "/etc/falco/rules.d/stable-rules.yaml",
                                    "subPath": "stable-rules.yaml",
                                },
                                {
                                    "name": "disable",
                                    "mountPath": "/etc/falco/rules.d/disable-rules.yaml",
                                    "subPath": "disable-rules.yaml",
                                },
                            ],
                        }
                    ],
                    "volumes": [
                        {"name": "config", "configMap": {"name": "falco"}},
                        {"name": "stable", "configMap": {"name": "falco-stable-rules"}},
                        {
                            "name": "disable",
                            "configMap": {"name": "falco-disable-rules"},
                        },
                    ],
                }
            },
        },
        "status": {
            "desiredNumberScheduled": 1,
            "numberReady": 1,
            "currentNumberScheduled": 1,
            "updatedNumberScheduled": 1,
            "observedGeneration": 2,
        },
    }
    pod = {
        "metadata": {
            "name": "falco-1",
            "ownerReferences": [{"kind": "DaemonSet", "uid": "ds-uid"}],
        },
        "spec": {"nodeName": "node-1"},
        "status": {"conditions": [{"type": "Ready", "status": "True"}]},
    }
    targets = [
        {
            "labels": {"pod": "falco-1", "namespace": "falco"},
            "health": "up",
            "lastError": "",
            "lastScrape": NOW.isoformat(),
        },
        {
            "labels": {"namespace": "falco", "service": "falco-falcosidekick"},
            "health": "up",
            "lastError": "",
            "lastScrape": NOW.isoformat(),
        },
    ]

    def sample(metric, value):
        return {"metric": metric, "value": [NOW.timestamp(), str(value)]}

    samples = {
        "rules": [
            sample(
                {
                    "pod": "falco-1",
                    "rule_name": n,
                    "tag_mitre_privilege_escalation": "true",
                    "source": "syscall",
                    "priority": "4",
                },
                0,
            )
            for n in f.RULES
        ],
        "hashes": [
            sample(
                {
                    "pod": "falco-1",
                    "file_name": name,
                    "sha256": hashlib.sha256(content.encode()).hexdigest(),
                },
                1,
            )
            for name, content in [
                ("stable-rules.yaml", rules),
                ("disable-rules.yaml", "[]\n"),
            ]
        ],
        "activity": [sample({"pod": "falco-1"}, 20)],
        "output_success": [
            sample({"destination": d}, 2) for d in ["loki", "alertmanager"]
        ],
        "output_errors": [],
    }
    return cms, ds, [pod], targets, samples


def test_declared_overrides_and_native_controls_are_applied_in_order():
    cms, ds, *_ = population()
    files = f.documents(cms, ds)
    files["disable-rules.yaml"] = yaml.safe_dump(
        [{"rule": f.RULES[0], "enabled": False, "override": {"enabled": "replace"}}]
    )
    observed, _ = f.configured_rules(files, ds)
    assert observed[0]["enabled"] is False
    config = yaml.safe_load(files["falco.yaml"])
    config["rules"] = [
        {"enable": {"tag": "mitre_privilege_escalation"}},
        {"disable": {"rule": "PTRACE*"}},
    ]
    files["falco.yaml"] = yaml.safe_dump(config)
    observed, _ = f.configured_rules(files, ds)
    assert observed[0]["enabled"] is True
    assert observed[2]["enabled"] is False


def test_unmounted_rule_files_are_not_accepted():
    cms, ds, *_ = population()
    ds["spec"]["template"]["spec"]["containers"][0]["volumeMounts"].pop()
    with pytest.raises(ValueError, match="mounted|uncollected"):
        f.configured_rules(f.documents(cms, ds), ds)


def test_cli_rule_override_is_not_assumed_known():
    cms, ds, *_ = population()
    ds["spec"]["template"]["spec"]["containers"][0]["args"] = ["-D", "*"]
    observed, _ = f.configured_rules(f.documents(cms, ds), ds)
    assert all(r["controls_known"] is False for r in observed)


def test_priority_threshold_can_suppress_configured_alerts():
    cms, ds, *_ = population()
    files = f.documents(cms, ds)
    config = yaml.safe_load(files["falco.yaml"])
    config["priority"] = "critical"
    files["falco.yaml"] = yaml.safe_dump(config)
    observed, _ = f.configured_rules(files, ds)
    assert all(r["emitted_at_configured_priority"] is False for r in observed)


def test_zero_match_counters_are_valid_loaded_rule_evidence():
    cms, ds, pods, targets, samples = population()
    _, hashes = f.configured_rules(f.documents(cms, ds), ds)
    nodes, coverage, delivery = f.runtime_evidence(
        ds, pods, targets, samples, hashes, NOW
    )
    assert nodes[0]["loaded_rule_files_match"]
    assert nodes[0]["debugfs_rule_counter_present"]
    assert nodes[0]["processed_syscalls_increased"]
    assert coverage["sidekick_targets"] == coverage["healthy_sidekick_targets"] == 1
    assert all(d["successful_deliveries_increased"] for d in delivery)


def test_missing_counter_or_hash_is_not_a_healthy_zero():
    cms, ds, pods, targets, samples = population()
    _, hashes = f.configured_rules(f.documents(cms, ds), ds)
    samples["rules"].pop(0)
    samples["hashes"].pop()
    nodes, _, _ = f.runtime_evidence(ds, pods, targets, samples, hashes, NOW)
    assert nodes[0]["debugfs_rule_counter_present"] is False
    assert nodes[0]["loaded_rule_files_match"] is False


def test_stale_scrapes_and_stalled_syscalls_are_visible():
    cms, ds, pods, targets, samples = population()
    _, hashes = f.configured_rules(f.documents(cms, ds), ds)
    targets[0]["lastScrape"] = (NOW - timedelta(seconds=301)).isoformat()
    samples["activity"][0]["value"][1] = "0"
    nodes, _, _ = f.runtime_evidence(ds, pods, targets, samples, hashes, NOW)
    assert not nodes[0]["scrape_healthy"]
    assert not nodes[0]["processed_syscalls_increased"]


def test_different_namespace_cannot_supply_scrape_health():
    cms, ds, pods, targets, samples = population()
    _, hashes = f.configured_rules(f.documents(cms, ds), ds)
    targets[0]["labels"]["namespace"] = "other"
    nodes, _, _ = f.runtime_evidence(ds, pods, targets, samples, hashes, NOW)
    assert not nodes[0]["scrape_healthy"]


def test_terminating_or_other_daemonset_pods_do_not_count():
    cms, ds, pods, targets, samples = population()
    _, hashes = f.configured_rules(f.documents(cms, ds), ds)
    other = copy.deepcopy(pods[0])
    other["metadata"]["name"] = "other"
    other["metadata"]["ownerReferences"][0]["uid"] = "other"
    dying = copy.deepcopy(pods[0])
    dying["metadata"]["name"] = "dying"
    dying["metadata"]["deletionTimestamp"] = NOW.isoformat()
    _, coverage, _ = f.runtime_evidence(
        ds, pods + [other, dying], targets, samples, hashes, NOW
    )
    assert coverage["collected_pods"] == 1


@pytest.mark.parametrize(
    "response",
    [
        {"status": "error"},
        {"status": "success", "data": {"resultType": "scalar", "result": []}},
        {
            "status": "success",
            "data": {"resultType": "vector", "result": [{"value": [1, "NaN"]}]},
        },
        {
            "status": "success",
            "warnings": ["partial"],
            "data": {"resultType": "vector", "result": []},
        },
    ],
)
def test_invalid_or_partial_prometheus_data_fails(response):
    with pytest.raises(ValueError):
        f.vector(response)


def test_collection_failure_is_written_and_reported(monkeypatch, tmp_path):
    monkeypatch.setenv("KUBERNETES_CONTEXT", "test-context")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FALCO_HTTP_TRANSPORT", "proxy")
    monkeypatch.setenv("FALCO_NAMESPACE", "falco")
    monkeypatch.setattr(
        f, "kubectl", lambda *args: (_ for _ in ()).throw(RuntimeError("offline"))
    )
    failures = []
    monkeypatch.setattr(f, "report_failure", failures.append)
    assert f.main() == 1
    payload = json.loads(next(tmp_path.glob("*.json")).read_text())
    assert payload["metadata"]["partial_failure"]
    assert failures


def test_full_collection_keeps_configuration_and_queries_in_same_context(monkeypatch, assert_summary_documented):
    cms, ds, pods, targets, samples = population()
    query_keys = {query: key for key, query in f.queries("falco").items()}
    calls = []

    def read(context, *args):
        calls.append((context, args))
        if "--raw" in args:
            path = args[-1]
            if "/targets?" in path:
                result = {"status": "success", "data": {"activeTargets": targets}}
            else:
                query = parse_qs(urlparse(path).query)["query"][0]
                result = {
                    "status": "success",
                    "data": {
                        "resultType": "vector",
                        "result": samples[query_keys[query]],
                    },
                }
        else:
            result = {
                "items": {"configmaps": cms, "daemonsets": [ds], "pods": pods}[args[1]]
            }
        return json.dumps(result)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW

    monkeypatch.setattr(f, "kubectl", read)
    monkeypatch.setattr(f, "datetime", Clock)
    payload = f.collect(
        "test-context",
        "falco",
        "monitoring",
        "prometheus",
        "9090",
        http_transport="proxy",
    )
    assert not payload["metadata"]["partial_failure"], payload["metadata"][
        "api_failures"
    ]
    assert_summary_documented("kubernetes/falco_configuration", payload["results"])
    assert len(payload["results"]["configured_rules"]) == 3
    assert payload["results"]["runtime_nodes"][0]["loaded_rule_files_match"]
    assert len(calls) == 9
    assert all(context == "test-context" for context, _ in calls)
    assert all(args[0] == "get" for _, args in calls)
