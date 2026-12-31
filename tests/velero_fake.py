"""A fake Kubernetes API with Velero 1.19 records, for the velero fetchers' tests. Names are made up."""

import importlib.util
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "_lib"))
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "velero" / "_shared"))
import velero_records as velero  # noqa: E402

NOW = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
VELERO_KINDS = {"backupstoragelocations", "schedules", "backups", "restores", "podvolumebackups", "podvolumerestores"}


def load(name):
    spec = importlib.util.spec_from_file_location(f"velero_{name}_under_test",
                                                  REPO_ROOT / "fetchers" / "velero" / name / "fetcher.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def ago(hours):
    return (NOW - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


def location(name="default", phase="Available", checked=0.0, **spec):
    return {"metadata": {"name": name}, "status": {"phase": phase, "lastValidationTime": ago(checked)},
            "spec": {"provider": "aws", "objectStorage": {"bucket": "backups"}, **spec}}


def schedule(name="daily", phase="Enabled", paused=False, cron="0 2 * * *", errors=None, **template):
    return {"metadata": {"name": name}, "spec": {"schedule": cron, "paused": paused, "template": template},
            "status": {"phase": phase, "validationErrors": errors} if phase else {}}


def backup(name="daily-1", hours=2, of="daily", phase="Completed", keep=720, synced=False, status=None, **spec):
    started = {} if phase in ("New", "FailedValidation") else {"startTimestamp": ago(hours)}
    ended = {"completionTimestamp": ago(hours - 0.5)} if phase in ("Completed", "PartiallyFailed", "Failed") else {}
    return {"metadata": {"name": name, "uid": f"uid-{name}", "creationTimestamp": ago(hours - 1 if synced else hours),
                         "labels": {"velero.io/schedule-name": of} if of else {}},
            "spec": {"storageLocation": "default", **spec},
            "status": {"phase": phase, "expiration": ago(hours - keep), **started, **ended, **(status or {})}}


def namespace(name="team-a", hours=1000, phase="Active", labels=None):
    return {"metadata": {"name": name, "labels": labels or {}, "creationTimestamp": ago(hours)}, "status": {"phase": phase}}


def claim(ns="team-a", uid="u1", hours=1000, phase="Bound"):
    return {"metadata": {"name": "data", "namespace": ns, "uid": uid, "creationTimestamp": ago(hours)},
            "spec": {"storageClassName": "fast"}, "status": {"phase": phase}}


def copy(of="daily-1", uid="u1", phase="Completed"):
    return {"metadata": {"labels": {"velero.io/backup-name": of[:63], "velero.io/backup-uid": f"uid-{of}", "velero.io/pvc-uid": uid}}, "status": {"phase": phase}}


def restore(name="test-1", hours=24, phase="Completed", items=5, source="daily-1", **spec):
    times = {} if phase == "FailedValidation" else {"startTimestamp": ago(hours), "completionTimestamp": ago(hours - 0.5)}
    return {"metadata": {"name": name, "uid": f"uid-{name}", "creationTimestamp": ago(hours)}, "spec": {"backupName": source, **spec},
            "status": {"phase": phase, "progress": {"itemsRestored": items} if items else {}, **times}}


def volume_restore(of="test-1", phase="Completed"):
    return {"metadata": {"labels": {"velero.io/restore-name": of[:63], "velero.io/restore-uid": f"uid-{of}"}}, "status": {"phase": phase}}


class ApiError(Exception):
    def __init__(self, status):
        super().__init__(f"HTTP {status}")
        self.status, self.reason = status, "refused"


class Api:
    """Both clients in one. `data` maps kinds to items, or to an HTTP status to fail with."""

    api_client = type("S", (), {"sanitize_for_serialization": staticmethod(lambda o: o)})

    def __init__(self, page=100, **data):
        self.data, self.page, self.calls = {"backupstoragelocations": [location()], **data}, page, []

    def _list(self, what, _continue, _request_timeout):
        assert _request_timeout
        self.calls.append(what)
        items, start = self.data.get(what, []), int(_continue or 0)
        if isinstance(items, int):
            raise ApiError(items)
        end = start + self.page
        return {"items": items[start:end], "metadata": {"continue": str(end)} if end < len(items) else {}}

    def list_namespace(self, limit, _continue, _request_timeout):
        return self._list("namespaces", _continue, _request_timeout)

    def list_persistent_volume_claim_for_all_namespaces(self, limit, _continue, _request_timeout):
        return self._list("claims", _continue, _request_timeout)

    def list_namespaced_custom_object(self, group, version, namespace, plural, limit, _continue, _request_timeout):
        assert (group, namespace) == ("velero.io", "velero")
        assert version == ("v1" if plural in VELERO_KINDS else "v2alpha1")
        return self._list(plural, _continue, _request_timeout)


def reader(**data):
    api = Api(**data)
    return velero.ClusterReader(api, api)
