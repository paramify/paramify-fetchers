#!/usr/bin/env python3
"""Read UDS Falco rule configuration, node coverage and Prometheus runtime evidence."""

import fnmatch
import hashlib
import json
import math
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
from fetcher_status import report_failure  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))
from monitoring_http import service_reader  # noqa: E402

PRIORITIES = [
    "EMERGENCY",
    "ALERT",
    "CRITICAL",
    "ERROR",
    "WARNING",
    "NOTICE",
    "INFORMATIONAL",
    "DEBUG",
]
RULE_TAG = "mitre_privilege_escalation"
RULES = [
    "Debugfs Launched in Privileged Container",
    "Detect release_agent File Container Escapes",
    "PTRACE attached to process",
]


def kubectl(context, *args):
    command = ["kubectl", "--context", context, "--request-timeout=30s", *args]
    result = subprocess.run(command, capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise RuntimeError("kubectl failed: " + result.stderr.strip())
    return result.stdout


def documents(configmaps, daemonset=None):
    files = {}
    mounted_paths = set()
    if daemonset is not None:
        spec = daemonset.get("spec", {}).get("template", {}).get("spec", {})
        container = next(
            (c for c in spec.get("containers", []) if c.get("name") == "falco"), {}
        )
        volumes = {v["name"]: v.get("configMap", {}) for v in spec.get("volumes", [])}
        maps = {cm.get("metadata", {}).get("name"): cm for cm in configmaps}
        selected = []
        for mount in container.get("volumeMounts", []):
            source = volumes.get(mount.get("name"), {})
            cm = maps.get(source.get("name"))
            if cm is None:
                continue
            selected.append(cm)
            paths = {i["key"]: i["path"] for i in source.get("items", [])}
            for key in cm.get("data", {}):
                relative = paths.get(key, key)
                if mount.get("subPath"):
                    if mount["subPath"] != relative:
                        continue
                    mounted_paths.add(mount["mountPath"])
                else:
                    mounted_paths.add(mount["mountPath"].rstrip("/") + "/" + relative)
        configmaps = list({cm["metadata"]["name"]: cm for cm in selected}.values())
    for cm in configmaps:
        for name, content in (cm.get("data") or {}).items():
            if name.endswith((".yaml", ".yml")):
                if name in files:
                    raise ValueError("Ambiguous Falco config/rule filename: " + name)
                files[name] = content
    if daemonset is not None:
        files["__mounted_paths__"] = mounted_paths
    return files


def configured_rules(files, daemonset):
    """Resolve declared rule-file order and YAML overrides; preserve unknown controls."""
    config = yaml.safe_load(files.get("falco.yaml", ""))
    if not isinstance(config, dict):
        raise ValueError("Falco falco.yaml configuration was not collected")
    paths = config.get("rules_files") or config.get("rules_file")
    if not isinstance(paths, list) or not paths:
        raise ValueError("Falco rule-file loading order is unknown")
    filenames = [Path(path).name for path in paths]
    if "__mounted_paths__" in files and not {"/etc/falco/falco.yaml", *paths}.issubset(
        files["__mounted_paths__"]
    ):
        raise ValueError(
            "Configured Falco files are not mounted at their declared paths"
        )
    if len(set(filenames)) != len(filenames) or any(
        name not in files for name in filenames
    ):
        raise ValueError("Falco uses ambiguous or uncollected rule files/directories")
    effective = {}
    for name in filenames:
        entries = yaml.safe_load(files[name]) or []
        if not isinstance(entries, list):
            raise ValueError("Invalid Falco rule file: " + name)
        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError("Invalid Falco rule entry")
            if "rule" not in entry:
                continue
            previous = effective.get(entry["rule"], {})
            updated = dict(previous)
            for field, value in entry.items():
                if field == "override":
                    continue
                action = (entry.get("override") or {}).get(field, "replace")
                if action == "append":
                    old = previous.get(field)
                    if isinstance(old, list) and isinstance(value, list):
                        value = old + value
                    elif isinstance(old, str) and isinstance(value, str):
                        value = old + " " + value
                    else:
                        raise ValueError("Cannot resolve Falco append override")
                elif action != "replace":
                    raise ValueError("Unknown Falco override action")
                updated[field] = value
            effective[entry["rule"]] = updated
    # Modern Falco enable/disable commands apply after rule-file overrides.
    for command in config.get("rules") or []:
        if not isinstance(command, dict) or len(command) != 1:
            raise ValueError("Unsupported Falco rule control")
        action, selector = next(iter(command.items()))
        if (
            action not in ("enable", "disable")
            or not isinstance(selector, dict)
            or len(selector) != 1
        ):
            raise ValueError("Unsupported Falco rule control")
        field, pattern = next(iter(selector.items()))
        if field not in ("rule", "tag") or not isinstance(pattern, str):
            raise ValueError("Unsupported Falco rule selector")
        for name, rule in effective.items():
            values = [name] if field == "rule" else rule.get("tags", [])
            if any(fnmatch.fnmatchcase(value, pattern) for value in values):
                rule["enabled"] = action == "enable"
    containers = (
        daemonset.get("spec", {})
        .get("template", {})
        .get("spec", {})
        .get("containers", [])
    )
    falco = next((c for c in containers if c.get("name") == "falco"), {})
    args = falco.get("args", [])
    # CLI rule/config overrides can supersede ConfigMaps: do not infer their result.
    known = bool(falco) and not any(
        arg.startswith(
            (
                "-D",
                "-T",
                "-t",
                "-r",
                "-o",
                "--disable",
                "--enable",
                "--rules",
                "--option",
                "--config",
                "-c/",
            )
        )
        for arg in args
    )
    known = known and not (
        config.get("config_files") and config["config_files"] != ["/dummy"]
    )
    known = known and falco.get("command", []) in (
        [],
        ["falco"],
        ["/usr/bin/falco"],
        ["/usr/local/bin/falco"],
    )
    if "-c" in args:
        index = args.index("-c")
        known = (
            known
            and index + 1 < len(args)
            and args[index + 1] == "/etc/falco/falco.yaml"
        )
    cutoff = PRIORITIES.index(str(config.get("priority", "debug")).upper())
    observations = []
    for name, rule in effective.items():
        priority = str(rule.get("priority", "")).upper()
        observations.append(
            {
                "rule_name": name,
                "enabled": rule.get("enabled", True),
                "privilege_escalation_tag": RULE_TAG in rule.get("tags", []),
                "priority_rank": PRIORITIES.index(priority)
                if priority in PRIORITIES
                else None,
                "condition_length": len(str(rule.get("condition") or "").strip()),
                "output_length": len(str(rule.get("output") or "").strip()),
                "emitted_at_configured_priority": priority in PRIORITIES
                and PRIORITIES.index(priority) <= cutoff,
                "controls_known": known,
            }
        )
    hashes = {
        name: hashlib.sha256(files[name].encode()).hexdigest() for name in filenames
    }
    return observations, hashes


def vector(response):
    if response.get("status") != "success" or response.get("warnings"):
        raise ValueError("Prometheus query failed or returned warnings")
    data = response.get("data", {})
    if data.get("resultType") != "vector" or not isinstance(data.get("result"), list):
        raise ValueError("Prometheus query did not return a vector")
    for sample in data["result"]:
        value = sample.get("value", [])
        if len(value) != 2 or not math.isfinite(float(value[1])):
            raise ValueError("Invalid Prometheus numeric sample")
    return data["result"]


def queries(namespace):
    scoped = "{namespace=" + json.dumps(namespace) + "}"
    outputs = (
        "{namespace="
        + json.dumps(namespace)
        + ',__name__=~"falcosecurity_falcosidekick_outputs_total|falcosidekick_outputs_total"}'
    )
    return {
        "rules": "falcosecurity_falco_rules_matches_total" + scoped,
        "hashes": "falcosecurity_falco_sha256_rules_files_info" + scoped,
        "activity": "increase(falcosecurity_scap_n_evts_total" + scoped + "[10m])",
        "output_success": "sum by (destination) (increase("
        + outputs[:-1]
        + ',status=~"(?i)ok"}[24h]))',
        "output_errors": "sum by (destination) (increase("
        + outputs[:-1]
        + ',status!~"(?i)ok"}[10m]))',
    }


def runtime_evidence(daemonset, pods, targets, samples, hashes, now):
    metadata = daemonset.get("metadata", {})
    status = daemonset.get("status", {})
    active = [
        p
        for p in pods
        if not p.get("metadata", {}).get("deletionTimestamp")
        and any(
            o.get("uid") == metadata.get("uid") and o.get("kind") == "DaemonSet"
            for o in p.get("metadata", {}).get("ownerReferences", [])
        )
    ]
    observations = []
    for pod in active:
        name = pod["metadata"]["name"]
        ready = any(
            c.get("type") == "Ready" and c.get("status") == "True"
            for c in pod.get("status", {}).get("conditions", [])
        )
        matching_targets = [
            t
            for t in targets
            if t.get("labels", {}).get("pod") == name
            and t.get("labels", {}).get("namespace") == metadata.get("namespace")
        ]
        scrape_ok = False
        for target in matching_targets:
            try:
                age = (
                    now
                    - datetime.fromisoformat(
                        target["lastScrape"].replace("Z", "+00:00")
                    )
                ).total_seconds()
                scrape_ok |= (
                    target.get("health") == "up"
                    and 0 <= age <= 300
                    and not target.get("lastError")
                )
            except (KeyError, ValueError, TypeError):
                pass
        activity = [
            float(s["value"][1])
            for s in samples["activity"]
            if s.get("metric", {}).get("pod") == name
        ]
        reported_hashes = {
            (
                Path(s.get("metric", {}).get("file_name", "")).name,
                s.get("metric", {}).get("sha256"),
            )
            for s in samples["hashes"]
            if s.get("metric", {}).get("pod") == name and float(s["value"][1]) == 1
        }
        loaded = sum(
            (file, digest) in reported_hashes for file, digest in hashes.items()
        )
        for rule_name in RULES:
            matching = [
                s
                for s in samples["rules"]
                if s.get("metric", {}).get("pod") == name
                and s.get("metric", {}).get("rule_name") == rule_name
            ]
            labels = matching[0].get("metric", {}) if len(matching) == 1 else {}
            priority = labels.get("priority")
            observations.append(
                {
                    "pod": name,
                    "node": pod.get("spec", {}).get("nodeName"),
                    "rule_name": rule_name,
                    "pod_ready": ready,
                    "scrape_healthy": scrape_ok,
                    "processed_syscalls_increased": bool(activity)
                    and all(value > 0 for value in activity),
                    "expected_rule_files": len(hashes),
                    "matching_loaded_rule_files": loaded,
                    "rule_counter_present": len(matching) == 1
                    and float(matching[0]["value"][1]) >= 0,
                    "privilege_escalation_tag": labels.get("tag_" + RULE_TAG) == "true",
                    "source": labels.get("source"),
                    "priority_rank": int(priority)
                    if priority and priority.isdigit()
                    else None,
                }
            )
    desired = status.get("desiredNumberScheduled")
    coverage = {
        "desired_nodes": desired,
        "ready_nodes": status.get("numberReady"),
        "current_nodes": status.get("currentNumberScheduled"),
        "updated_nodes": status.get("updatedNumberScheduled"),
        "observed_generation": status.get("observedGeneration"),
        "generation": metadata.get("generation"),
        "collected_pods": len(active),
        "distinct_nodes": len(
            {
                p.get("spec", {}).get("nodeName")
                for p in active
                if p.get("spec", {}).get("nodeName")
            }
        ),
    }
    delivery = []
    for destination in ("loki", "alertmanager"):
        success = [
            float(s["value"][1])
            for s in samples["output_success"]
            if s.get("metric", {}).get("destination", "").lower() == destination
        ]
        errors = [
            float(s["value"][1])
            for s in samples["output_errors"]
            if s.get("metric", {}).get("destination", "").lower() == destination
        ]
        delivery.append(
            {
                "destination": destination,
                "successful_deliveries_increased": len(success) == 1 and success[0] > 0,
                "recent_delivery_errors": sum(errors) if errors else 0,
            }
        )
    nodes = []
    for pod in active:
        records = [
            item for item in observations if item["pod"] == pod["metadata"]["name"]
        ]
        node = {
            key: records[0][key]
            for key in (
                "pod",
                "node",
                "pod_ready",
                "scrape_healthy",
                "processed_syscalls_increased",
                "expected_rule_files",
                "matching_loaded_rule_files",
            )
        }
        node["loaded_rule_files_match"] = (
            bool(hashes)
            and node["expected_rule_files"] == node["matching_loaded_rule_files"]
        )
        for short, record in zip(("debugfs", "release_agent", "ptrace"), records):
            for field in (
                "rule_name",
                "rule_counter_present",
                "privilege_escalation_tag",
                "source",
                "priority_rank",
            ):
                node[short + "_" + field] = record[field]
        nodes.append(node)
    sidekick = [
        t
        for t in targets
        if t.get("labels", {}).get("namespace") == metadata.get("namespace")
        and "falcosidekick"
        in (t.get("labels", {}).get("service", "") + t.get("labels", {}).get("job", ""))
    ]
    healthy = 0
    for target in sidekick:
        try:
            age = (
                now
                - datetime.fromisoformat(target["lastScrape"].replace("Z", "+00:00"))
            ).total_seconds()
            healthy += (
                target.get("health") == "up"
                and 0 <= age <= 300
                and not target.get("lastError")
            )
        except (KeyError, TypeError, ValueError):
            pass
    coverage["sidekick_targets"] = len(sidekick)
    coverage["healthy_sidekick_targets"] = healthy
    return nodes, coverage, delivery


def collect(
    context,
    namespace,
    monitoring_namespace,
    prometheus_service,
    port,
    http_transport="port_forward",
):
    raw, failures = {}, []

    def read(key, args):
        try:
            raw[key] = json.loads(kubectl(context, *args))
            return raw[key]
        except Exception as exc:
            failures.append({"operation": key, "message": str(exc)})
            return {}

    configmaps = read(
        "configmaps", ["get", "configmaps", "-n", namespace, "-o", "json"]
    )
    if isinstance(configmaps.get("items"), list):
        configmaps["items"] = [
            cm
            for cm in configmaps["items"]
            if "falco.yaml" in (cm.get("data") or {})
            or cm.get("metadata", {}).get("name")
            in (
                "falco-stable-rules",
                "falco-incubating-rules",
                "falco-sandbox-rules",
                "falco-disable-rules",
                "falco-override-rules",
            )
        ]
    daemonsets = read(
        "daemonsets",
        [
            "get",
            "daemonsets",
            "-n",
            namespace,
            "-l",
            "app.kubernetes.io/name=falco",
            "-o",
            "json",
        ],
    )
    pods = read(
        "pods",
        [
            "get",
            "pods",
            "-n",
            namespace,
            "-l",
            "app.kubernetes.io/name=falco",
            "-o",
            "json",
        ],
    )
    targets = {}
    samples = {key: [] for key in queries(namespace)}
    try:
        with service_reader(
            context,
            monitoring_namespace,
            prometheus_service,
            port,
            http_transport,
            kubectl,
        ) as read_http:

            def http_read(key, path):
                try:
                    raw[key] = read_http(path)
                    return raw[key]
                except Exception as exc:
                    failures.append({"operation": key, "message": str(exc)})
                    return None

            targets = http_read("targets", "/api/v1/targets?state=active") or {}
            for key, query in queries(namespace).items():
                response = http_read(
                    key, "/api/v1/query?" + urlencode({"query": query})
                )
                if response is None:
                    continue
                try:
                    samples[key] = vector(response)
                except Exception as exc:
                    failures.append({"operation": key, "message": str(exc)})
    except Exception as exc:
        failures.append({"operation": "connect Prometheus", "message": str(exc)})
    results = {
        "configured_rules": [],
        "runtime_nodes": [],
        "coverage": {},
        "delivery": [],
    }
    try:
        for obj in (configmaps, daemonsets, pods):
            if not isinstance(obj.get("items"), list):
                raise ValueError("Kubernetes inventory is incomplete")
        if len(daemonsets["items"]) != 1:
            raise ValueError("Expected exactly one Falco DaemonSet")
        ds = daemonsets["items"][0]
        configured, hashes = configured_rules(documents(configmaps["items"], ds), ds)
        results["configured_rules"] = configured
        if targets.get("status") != "success" or not isinstance(
            targets.get("data", {}).get("activeTargets"), list
        ):
            raise ValueError("Prometheus target inventory is incomplete")
        observed, coverage, delivery = runtime_evidence(
            ds,
            pods["items"],
            targets["data"]["activeTargets"],
            samples,
            hashes,
            datetime.now(timezone.utc),
        )
        results = {
            "configured_rules": configured,
            "runtime_nodes": observed,
            "coverage": coverage,
            "delivery": delivery,
        }
    except Exception as exc:
        failures.append({"operation": "project Falco evidence", "message": str(exc)})
    return {
        "metadata": {
            "context": context,
            "namespace": namespace,
            "http_transport": http_transport,
            "datetime": datetime.now(timezone.utc).isoformat(),
            "partial_failure": bool(failures),
            "api_failures": failures,
        },
        "results": results,
        "raw": raw,
    }


def main():
    try:
        context = os.environ.get("KUBERNETES_CONTEXT")
        if not context:
            response = subprocess.run(
                ["kubectl", "config", "current-context"],
                capture_output=True,
                text=True,
                timeout=30,
                check=True,
            )
            context = response.stdout.strip()
        if not context:
            raise ValueError("No kubeconfig context selected")
        namespace = os.environ.get("FALCO_NAMESPACE", "falco")
        monitoring = os.environ.get("FALCO_MONITORING_NAMESPACE", "monitoring")
        service = os.environ.get(
            "FALCO_PROMETHEUS_SERVICE", "kube-prometheus-stack-prometheus"
        )
        port = os.environ.get("FALCO_PROMETHEUS_PORT", "9090")
        if (
            any(
                not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", value)
                for value in (namespace, monitoring, service)
            )
            or not port.isdigit()
            or not 1 <= int(port) <= 65535
        ):
            raise ValueError("Invalid Kubernetes namespace/service/port configuration")
        payload = collect(
            context,
            namespace,
            monitoring,
            service,
            port,
            http_transport=os.environ.get("FALCO_HTTP_TRANSPORT", "port_forward"),
        )
        output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
        output_dir.mkdir(parents=True, exist_ok=True)
        output = output_dir / "kubernetes_falco_configuration.json"
        output.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
        if payload["metadata"]["partial_failure"]:
            report_failure(json.dumps(payload["metadata"]["api_failures"]))
            return 1
    except Exception as exc:
        report_failure(str(exc))
        return 1
    print(f"Evidence saved to {output}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
