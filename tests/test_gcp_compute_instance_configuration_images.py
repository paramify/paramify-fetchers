"""gcp_compute_instance_configuration 0.2.0: boot image and its age, how a workload is started, and tenancy."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from tests.gcp_fake import load_fetcher

fetcher = load_fetcher("compute_instance_configuration")

API = "https://www.googleapis.com/compute/v1/"
NOW = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
DIGEST = "sha256:" + "ab12" * 16

COS_IMAGE_URL = API + "projects/cos-cloud/global/images/cos-stable-121-18867-90-4"
COS_IMAGE = {"name": "cos-stable-121-18867-90-4", "family": "cos-stable",
             "creation_timestamp": "2026-11-28T09:30:00.000-08:00", "status": "READY"}
OLD_IMAGE = {"name": "golden-2026-01", "family": "golden", "creation_timestamp": "2026-01-10T00:00:00.000Z",
             "deprecated": {"state": "DEPRECATED", "replacement": API + "projects/proj-a/global/images/golden-2026-06"}}

SECRET_ENV = "db-pa55word-value"
DECLARATION = f"""spec:
  containers:
  - name: api
    image: us-docker.pkg.dev/proj-a/apps/api@{DIGEST}
    env:
    - name: DB_PASSWORD
      value: {SECRET_ENV}
    - name: image
      value: not-an-image-{SECRET_ENV}
    - name: NOTES
      value: |
        image: block-scalar-{SECRET_ENV}
    args:
    - --token={SECRET_ENV}
    securityContext:
      privileged: false
    stdin: false
    tty: false
  restartPolicy: Always
  volumes: []
# This container declaration format is not public API and may change without notice.
"""
SCRIPT = f"#! /bin/bash\ndocker run -e TOKEN={SECRET_ENV} us-docker.pkg.dev/proj-a/apps/api:1\n"


def disk_url(name, zone="us-east4-a", project="proj-a"):
    return f"{API}projects/{project}/zones/{zone}/disks/{name}"


def vm(name, zone="us-east4-a", boot=True, metadata=None, scheduling=None):
    """An instance in GAPIC to_dict() shape, with a boot disk named after it."""
    instance = {"name": name, "zone": f"{API}projects/proj-a/zones/{zone}", "status": "RUNNING",
                "disks": [{"boot": False, "source": disk_url(f"{name}-data", zone)}]}
    if boot:
        instance["disks"].append({"boot": True, "source": disk_url(name, zone)})
    if metadata:
        instance["metadata"] = {"items": [{"key": k, "value": v} for k, v in metadata.items()]}
    if scheduling:
        instance["scheduling"] = scheduling
    return instance


def disk(name, zone="us-east4-a", **fields):
    return fetcher.disk_record({"name": name, "self_link": disk_url(name, zone),
                                "creation_timestamp": "2026-12-01T10:00:00.000-08:00", **fields})


def disks_by_path(*records):
    return {r["path"]: r for r in records}


DEFAULTS = fetcher.project_record(None)


# --- boot image (no SDK) ---

def test_references_are_read_from_urls():
    assert fetcher.image_reference(COS_IMAGE_URL) == ("cos-cloud", "cos-stable-121-18867-90-4")
    assert fetcher.image_reference("projects/proj-a/global/images/golden-2026-01") == ("proj-a", "golden-2026-01")
    assert fetcher.image_reference(None) == (None, None)
    assert fetcher.image_reference(API + "projects/p/global/snapshots/s") == (None, None)
    # A full URL and a partial one name the same disk.
    assert fetcher.resource_path(disk_url("vm-1")) == "projects/proj-a/zones/us-east4-a/disks/vm-1"
    assert fetcher.resource_path("projects/proj-a/zones/us-east4-a/disks/vm-1/") == fetcher.resource_path(disk_url("vm-1"))
    assert fetcher.resource_path(None) is None


@pytest.mark.parametrize("timestamp, expected", [
    ("2026-11-28T09:30:00.000-08:00", 29),   # 17:30 UTC on the 28th: 29 days and 18.5 hours
    ("2026-12-28T11:59:59Z", 0),
    ("2026-12-27T12:00:00+00:00", 1),
    ("2026-12-27T12:00:01+00:00", 0),         # whole days, rounded down
    ("2026-01-10T00:00:00", 352),             # no offset is read as UTC
    ("2027-01-01T00:00:00Z", 0),              # a clock ahead of ours is not a negative age
    ("yesterday", None),
    (None, None),
])
def test_age_is_whole_days_to_the_collection_time(timestamp, expected):
    assert fetcher.age_in_days(timestamp, NOW) == expected


def test_age_needs_a_collection_time():
    assert fetcher.age_in_days("2026-12-01T00:00:00Z", None) is None


def test_a_disk_says_what_it_was_created_from():
    assert disk("a", source_image=COS_IMAGE_URL)["source_type"] == "image"
    assert disk("a", source_snapshot=API + "projects/proj-a/global/snapshots/s")["source_type"] == "snapshot"
    assert disk("a", source_disk=disk_url("other"))["source_type"] == "disk"
    assert disk("a")["source_type"] == "unknown"
    rest = fetcher.disk_record({"name": "a", "selfLink": disk_url("a"), "sourceImage": COS_IMAGE_URL,
                                "creationTimestamp": "2026-12-01T10:00:00.000-08:00"})
    assert rest == disk("a", source_image=COS_IMAGE_URL)


def test_the_boot_image_is_followed_from_the_boot_disk_to_the_image():
    disks = disks_by_path(disk("vm-1", source_image=COS_IMAGE_URL), disk("vm-1-data"))
    images = {("cos-cloud", "cos-stable-121-18867-90-4"): {"status": "read", "image": COS_IMAGE}}
    assert fetcher.boot_image_record(vm("vm-1"), disks, images, NOW) == {
        "boot_disk": "vm-1",
        "boot_disk_creation_timestamp": "2026-12-01T10:00:00.000-08:00",
        "boot_disk_source_type": "image",
        "boot_image": "cos-stable-121-18867-90-4",
        "boot_image_project": "cos-cloud",
        "boot_image_family": "cos-stable",
        "boot_image_creation_timestamp": "2026-11-28T09:30:00.000-08:00",
        "boot_image_age_days": 29,
        "boot_image_deprecation_state": None,
        "boot_image_deprecated": False,
        "boot_image_status": "read",
    }


def test_a_deprecated_image_is_flagged_and_keeps_its_state():
    disks = disks_by_path(disk("vm-1", source_image=API + "projects/proj-a/global/images/golden-2026-01"))
    images = {("proj-a", "golden-2026-01"): {"status": "read", "image": OLD_IMAGE}}
    record = fetcher.boot_image_record(vm("vm-1"), disks, images, NOW)
    assert (record["boot_image_deprecation_state"], record["boot_image_deprecated"]) == ("DEPRECATED", True)
    assert (record["boot_image_family"], record["boot_image_age_days"]) == ("golden", 352)
    # ACTIVE is a state an image can be given too, and is not a deprecation.
    images[("proj-a", "golden-2026-01")]["image"] = {**OLD_IMAGE, "deprecated": {"state": "ACTIVE"}}
    record = fetcher.boot_image_record(vm("vm-1"), disks, images, NOW)
    assert (record["boot_image_deprecation_state"], record["boot_image_deprecated"]) == ("ACTIVE", False)


@pytest.mark.parametrize("lookup", ["not_readable", "not_found", "failed"])
def test_an_image_that_could_not_be_read_keeps_its_name_and_says_why(lookup):
    disks = disks_by_path(disk("vm-1", source_image=COS_IMAGE_URL))
    images = {("cos-cloud", "cos-stable-121-18867-90-4"): {"status": lookup, "image": None}}
    record = fetcher.boot_image_record(vm("vm-1"), disks, images, NOW)
    assert record["boot_image_status"] == lookup
    assert (record["boot_image"], record["boot_image_project"]) == ("cos-stable-121-18867-90-4", "cos-cloud")
    assert (record["boot_image_family"], record["boot_image_age_days"], record["boot_image_deprecated"]) == (
        None, None, None)


def test_each_way_the_lookup_can_stop_short_has_its_own_status():
    with_image = disks_by_path(disk("vm-1", source_image=COS_IMAGE_URL))
    assert fetcher.boot_image_record(vm("vm-1", boot=False), with_image, {}, NOW)["boot_image_status"] == "no_boot_disk"
    assert fetcher.boot_image_record(vm("vm-1"), None, {}, NOW)["boot_image_status"] == "not_collected"
    assert fetcher.boot_image_record(vm("vm-1"), {}, {}, NOW)["boot_image_status"] == "boot_disk_not_found"
    from_snapshot = disks_by_path(disk("vm-1", source_snapshot=API + "projects/proj-a/global/snapshots/s"))
    record = fetcher.boot_image_record(vm("vm-1"), from_snapshot, {}, NOW)
    assert (record["boot_image_status"], record["boot_disk_source_type"]) == ("no_source_image", "snapshot")
    # The image was named on the disk but never looked up.
    assert fetcher.boot_image_record(vm("vm-1"), with_image, {}, NOW)["boot_image_status"] == "not_collected"
    # The same disk name in another zone is another disk.
    other_zone = disks_by_path(disk("vm-1", zone="us-east4-b", source_image=COS_IMAGE_URL))
    assert fetcher.boot_image_record(vm("vm-1"), other_zone, {}, NOW)["boot_image_status"] == "boot_disk_not_found"


# --- how the workload is started (no SDK) ---

def test_the_container_image_is_read_and_nothing_else_in_the_declaration():
    assert fetcher.container_declaration_images(DECLARATION) == [f"us-docker.pkg.dev/proj-a/apps/api@{DIGEST}"]
    record = fetcher.instance_record(vm("vm-1", metadata={"gce-container-declaration": DECLARATION}), DEFAULTS)
    assert record["container_declaration_present"] is True and record["container_declaration_parsed"] is True
    assert record["container_images"] == [f"us-docker.pkg.dev/proj-a/apps/api@{DIGEST}"]
    text = json.dumps(record)
    assert SECRET_ENV not in text
    for name in ("DB_PASSWORD", "NOTES", "--token", "block-scalar", "not-an-image"):
        assert name not in text, name


@pytest.mark.parametrize("declaration, expected", [
    # Items indented under the key, quoted values, two containers.
    ("spec:\n  containers:\n    - image: 'gcr.io/p/a:1.2'\n      name: a\n    - name: b\n      image: \"gcr.io/p/b\"\n",
     ["gcr.io/p/a:1.2", "gcr.io/p/b"]),
    ('{"spec": {"containers": [{"name": "a", "image": "gcr.io/p/a:1", "env": [{"name": "K", "value": "v"}]}]}}',
     ["gcr.io/p/a:1"]),
    # An env entry named image, at the indentation of the container's own keys, is not the container's image.
    ("spec:\n  containers:\n  - name: a\n    env:\n    - image: gcr.io/p/decoy\n      value: x\n", None),
    # A value that is not an image reference is not copied.
    ("spec:\n  containers:\n  - name: a\n    image: $(cat /etc/secret) and spaces\n", None),
    ("spec:\n  containers:\n  - name: a\n    image: https://user:pass@host/x\n", None),
    ("spec:\n  restartPolicy: Always\n", None),
    ("image: gcr.io/p/top-level-is-not-a-container\n", None),
    ("{not json", None),
    ('["a list"]', None),
    ("", None),
    (None, None),
])
def test_container_declaration_shapes(declaration, expected):
    assert fetcher.container_declaration_images(declaration) == expected


def test_a_declaration_that_cannot_be_read_is_present_and_not_parsed():
    record = fetcher.instance_record(vm("vm-1", metadata={"gce-container-declaration": "kind: surprise"}), DEFAULTS)
    assert (record["container_declaration_present"], record["container_declaration_parsed"],
            record["container_images"]) == (True, False, [])
    plain = fetcher.instance_record(vm("vm-1"), DEFAULTS)
    assert (plain["container_declaration_present"], plain["container_declaration_parsed"],
            plain["container_images"]) == (False, None, [])


def test_a_startup_script_and_cloud_init_data_are_presence_only():
    record = fetcher.instance_record(
        vm("vm-1", metadata={"startup-script": SCRIPT, "user-data": f"#cloud-config\nruncmd: [{SECRET_ENV}]"}), DEFAULTS)
    assert (record["startup_script_present"], record["startup_script_source"]) == (True, "instance")
    assert record["cloud_init_user_data_present"] is True
    text = json.dumps(record)
    assert SECRET_ENV not in text and "docker run" not in text and "cloud-config" not in text
    url = fetcher.instance_record(vm("vm-1", metadata={"startup-script-url": "gs://bucket/start.sh"}), DEFAULTS)
    assert url["startup_script_present"] is True and "gs://" not in json.dumps(url)


def test_a_project_wide_startup_script_is_inherited():
    defaults = fetcher.project_record(
        {"commonInstanceMetadata": {"items": [{"key": "startup-script", "value": SCRIPT}]}})
    assert defaults["startup_script_present"] is True and SECRET_ENV not in json.dumps(defaults)
    inherited = fetcher.instance_record(vm("vm-1"), defaults)
    assert (inherited["startup_script_present"], inherited["startup_script_source"]) == (True, "project")
    own = fetcher.instance_record(vm("vm-1", metadata={"startup-script": "#!/bin/sh"}), defaults)
    assert own["startup_script_source"] == "instance"
    none = fetcher.instance_record(vm("vm-1"), DEFAULTS)
    assert (none["startup_script_present"], none["startup_script_source"]) == (False, None)
    assert DEFAULTS["startup_script_present"] is False


def test_node_affinity_is_sole_tenancy():
    scheduling = {"node_affinities": [
        {"key": "compute.googleapis.com/node-group-name", "operator": "IN", "values": ["grp-b", "grp-a"]},
        {"key": "compute.googleapis.com/node-name", "operator": "NOT_IN", "values": ["node-9"]}]}
    record = fetcher.instance_record(vm("vm-1", scheduling=scheduling), DEFAULTS)
    assert record["sole_tenant"] is True
    assert record["node_affinities"] == [
        {"key": "compute.googleapis.com/node-group-name", "operator": "IN", "values": ["grp-a", "grp-b"]},
        {"key": "compute.googleapis.com/node-name", "operator": "NOT_IN", "values": ["node-9"]}]
    rest = fetcher.instance_record(vm("vm-1", scheduling={"nodeAffinities": scheduling["node_affinities"]}), DEFAULTS)
    assert rest["node_affinities"] == record["node_affinities"]
    plain = fetcher.instance_record(vm("vm-1"), DEFAULTS)
    assert (plain["sole_tenant"], plain["node_affinities"]) == (False, [])


# --- records and summary ---

OLD_INSTANCE_KEYS = {
    "name", "id", "zone", "machine_type", "status", "creation_timestamp", "network_tags", "gke_managed", "secure_boot",
    "vtpm", "integrity_monitoring", "shielded_vm_enabled", "confidential_computing", "confidential_instance_type",
    "os_login_enabled", "os_login_source", "os_login_2fa_enabled", "os_login_2fa_configured",
    "serial_port_access_enabled", "block_project_ssh_keys", "instance_ssh_keys_present", "can_ip_forward",
    "network_interfaces", "network_interface_count", "public_ip", "service_accounts", "service_account_attached",
    "uses_default_compute_service_account", "has_full_api_access_scope",
    "default_service_account_with_full_api_access", "deletion_protection", "on_host_maintenance",
    "automatic_restart", "preemptible", "provisioning_model",
}
OLD_SUMMARY_KEYS = {
    "compute_api_readable", "project_os_login_enabled", "project_os_login_2fa_enabled",
    "project_default_service_account", "project_wide_ssh_keys_present", "total_instances", "running_instances",
    "gke_managed_instances", "shielded_vm_instances", "shielded_vm_percentage", "secure_boot_instances",
    "vtpm_instances", "integrity_monitoring_instances", "confidential_computing_instances", "os_login_instances",
    "os_login_percentage", "os_login_2fa_instances", "serial_port_access_instances",
    "block_project_ssh_keys_instances", "public_ip_instances", "ip_forwarding_instances", "multi_nic_instances",
    "instances_without_service_account", "default_service_account_instances",
    "default_service_account_full_api_access_instances", "full_api_access_scope_instances",
    "deletion_protection_instances", "preemptible_instances",
}
NEW_INSTANCE_KEYS = {
    "boot_disk", "boot_disk_creation_timestamp", "boot_disk_source_type", "boot_image", "boot_image_project",
    "boot_image_family", "boot_image_creation_timestamp", "boot_image_age_days", "boot_image_deprecation_state",
    "boot_image_deprecated", "boot_image_status", "container_declaration_present", "container_declaration_parsed",
    "container_images", "startup_script_present", "startup_script_source", "cloud_init_user_data_present",
    "sole_tenant", "node_affinities",
}


def test_the_0_1_fields_are_all_still_there_and_the_new_ones_are_the_documented_set():
    record = fetcher.instance_record(vm("vm-1"), DEFAULTS)
    assert set(record) == OLD_INSTANCE_KEYS | NEW_INSTANCE_KEYS
    # Without a boot image record the fields say they were not collected.
    assert (record["boot_disk"], record["boot_image_status"]) == ("vm-1", "not_collected")
    assert set(DEFAULTS) == {"os_login_enabled", "os_login_2fa_enabled", "os_login_2fa_configured",
                             "default_service_account", "default_network_tier", "project_wide_ssh_keys_present",
                             "startup_script_present"}


def instances_for_summary():
    disks = disks_by_path(
        disk("cos-a", source_image=COS_IMAGE_URL), disk("cos-b", source_image=COS_IMAGE_URL),
        disk("golden", source_image=API + "projects/proj-a/global/images/golden-2026-01"),
        disk("shared", source_image=API + "projects/images-proj/global/images/base-7"),
        disk("nofam", source_image=API + "projects/proj-a/global/images/one-off"),
        disk("restored", source_snapshot=API + "projects/proj-a/global/snapshots/s"))
    images = {
        ("cos-cloud", "cos-stable-121-18867-90-4"): {"status": "read", "image": COS_IMAGE},
        ("proj-a", "golden-2026-01"): {"status": "read", "image": OLD_IMAGE},
        ("images-proj", "base-7"): {"status": "not_readable", "image": None},
        ("proj-a", "one-off"): {"status": "read", "image": {"name": "one-off",
                                                             "creation_timestamp": "2026-12-20T00:00:00Z"}},
    }
    specs = [
        ("cos-a", {"gce-container-declaration": DECLARATION}, None),
        ("cos-b", {"startup-script": SCRIPT, "user-data": "#cloud-config"}, None),
        ("golden", None, {"node_affinities": [{"key": "compute.googleapis.com/node-group-name", "operator": "IN",
                                               "values": ["grp"]}]}),
        ("shared", None, None), ("nofam", None, None), ("restored", None, None),
    ]
    return [fetcher.instance_record(vm(name, metadata=metadata, scheduling=scheduling), DEFAULTS,
                                    fetcher.boot_image_record(vm(name), disks, images, NOW))
            for name, metadata, scheduling in specs]


def test_summary_groups_boot_images_and_counts_workload_start():
    summary = fetcher.summarize(instances_for_summary(), DEFAULTS)
    assert OLD_SUMMARY_KEYS <= set(summary)
    assert (summary["total_instances"], summary["running_instances"]) == (6, 6)
    assert {k: v for k, v in summary.items() if k not in OLD_SUMMARY_KEYS} == {
        "boot_disks_readable": True,
        "instances_by_boot_image_family": {"cos-cloud/cos-stable": 2, "images-proj/unknown": 1,
                                           "proj-a/(no family)": 1, "proj-a/golden": 1, "unknown": 1},
        "boot_image_read_instances": 4,
        "boot_image_unknown_instances": 2,
        "oldest_boot_image_age_days": 352,
        "deprecated_boot_image_instances": 1,
        "container_declaration_instances": 1,
        "startup_script_instances": 1,
        "cloud_init_user_data_instances": 1,
        "sole_tenant_instances": 1,
    }


def test_summary_without_a_disk_list_has_no_age_and_says_the_disks_were_not_read():
    records = [fetcher.instance_record(vm("vm-1"), DEFAULTS)]
    summary = fetcher.summarize(records, DEFAULTS, disks_readable=False)
    assert (summary["boot_disks_readable"], summary["oldest_boot_image_age_days"]) == (False, None)
    assert (summary["boot_image_read_instances"], summary["boot_image_unknown_instances"]) == (0, 1)
    assert summary["instances_by_boot_image_family"] == {"unknown": 1}
    empty = fetcher.summarize([], DEFAULTS, api_readable=False)
    assert (empty["compute_api_readable"], empty["boot_disks_readable"]) == (False, False)
    assert empty["instances_by_boot_image_family"] == {} and empty["oldest_boot_image_age_days"] is None
    # The 0.1 call, with no keywords, still works.
    assert fetcher.summarize(records, DEFAULTS)["total_instances"] == 1


# --- main() through the compute client classes, faked (needs the gcp extra) ---

@pytest.fixture(name="compute")
def compute_fixture():
    return pytest.importorskip("google.cloud.compute_v1", reason="needs the gcp extra: pip install -e '.[gcp]'")


def errors():
    from google.api_core import exceptions

    return exceptions


class FakeCompute:
    """Stands in for the four compute client classes, answering with real compute_v1 messages.

    `instances`: {zone: [instance kwargs]} or an exception. `disks`: {scope: [disk kwargs]} or an exception.
    `images`: {(project, name): image kwargs or an exception}.
    """

    def __init__(self, compute, monkeypatch, instances, disks=None, images=None, project=None):
        self.calls: list[str] = []
        fake = self

        def answer(value):
            if isinstance(value, Exception):
                raise value
            return value

        class Projects:
            def __init__(self, credentials=None):
                pass

            def get(self, project):
                fake.calls.append(f"projects.get {project}")
                return compute.Project(**answer(project_resource))

        class Instances:
            def __init__(self, credentials=None):
                pass

            def aggregated_list(self, project):
                fake.calls.append(f"instances.aggregatedList {project}")
                scoped = {zone: compute.InstancesScopedList(instances=[compute.Instance(**i) for i in items])
                          for zone, items in answer(instances).items()}
                # A zone with nothing in it is still listed, as the API does.
                scoped["zones/us-west1-a"] = compute.InstancesScopedList()
                return iter(scoped.items())

        class Disks:
            def __init__(self, credentials=None):
                pass

            def aggregated_list(self, project):
                fake.calls.append(f"disks.aggregatedList {project}")
                return iter({scope: compute.DisksScopedList(disks=[compute.Disk(**d) for d in items])
                             for scope, items in answer(disks or {}).items()}.items())

        class Images:
            def __init__(self, credentials=None):
                pass

            def get(self, project, image):
                fake.calls.append(f"images.get {project}/{image}")
                return compute.Image(**answer((images or {})[(project, image)]))

        project_resource = project if project is not None else {"name": "proj-a"}
        monkeypatch.setattr(compute, "ProjectsClient", Projects)
        monkeypatch.setattr(compute, "InstancesClient", Instances)
        monkeypatch.setattr(compute, "DisksClient", Disks)
        monkeypatch.setattr(compute, "ImagesClient", Images)


def proto_vm(compute, name, zone="us-east4-a", metadata=None, node_group=None):
    kwargs = {"name": name, "zone": f"{API}projects/proj-a/zones/{zone}", "status": "RUNNING",
              "disks": [compute.AttachedDisk(boot=True, source=disk_url(name, zone)),
                        compute.AttachedDisk(boot=False, source=disk_url(f"{name}-data", zone))]}
    if metadata:
        kwargs["metadata"] = compute.Metadata(items=[compute.Items(key=k, value=v) for k, v in metadata.items()])
    if node_group:
        kwargs["scheduling"] = compute.Scheduling(node_affinities=[compute.SchedulingNodeAffinity(
            key="compute.googleapis.com/node-group-name", operator="IN", values=[node_group])])
    return kwargs


def proto_disk(name, zone="us-east4-a", **fields):
    return {"name": name, "self_link": disk_url(name, zone), "creation_timestamp": "2026-12-01T10:00:00.000-08:00",
            **fields}


class FixedClock(datetime):
    @classmethod
    def now(cls, tz=None):
        return NOW


def run_main(monkeypatch, tmp_path):
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "proj-a")
    monkeypatch.delenv("GCP_ENVIRONMENT", raising=False)
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path / "evidence"))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    monkeypatch.setattr(fetcher, "credentials", lambda scopes=None: object())
    monkeypatch.setattr(fetcher, "datetime", FixedClock)
    code = fetcher.main()
    files = sorted((tmp_path / "evidence").glob("*.json"))
    assert [f.name for f in files] == ["gcp_compute_instance_configuration_proj-a.json"]
    status_file = tmp_path / "status.json"
    status = json.loads(status_file.read_text()) if status_file.exists() else None
    return code, files[0].read_text(), status


def standard_project(compute):
    """Three instances over two zones: two from one public image, one from a custom image on a sole-tenant node."""
    instances = {
        "zones/us-east4-b": [proto_vm(compute, "web-2", "us-east4-b", {"startup-script": SCRIPT})],
        "zones/us-east4-a": [
            proto_vm(compute, "web-1", metadata={"gce-container-declaration": DECLARATION, "enable-oslogin": "TRUE"}),
            proto_vm(compute, "batch-1", node_group="grp")],
    }
    disks = {
        "zones/us-east4-a": [proto_disk("web-1", source_image=COS_IMAGE_URL), proto_disk("web-1-data"),
                             proto_disk("batch-1", source_image=API + "projects/proj-a/global/images/golden-2026-01")],
        "zones/us-east4-b": [proto_disk("web-2", "us-east4-b", source_image=COS_IMAGE_URL)],
        "regions/us-east4": [proto_disk("unattached-regional")],
    }
    images = {
        ("cos-cloud", "cos-stable-121-18867-90-4"): dict(COS_IMAGE),
        ("proj-a", "golden-2026-01"): {**OLD_IMAGE, "deprecated": compute.DeprecationStatus(state="DEPRECATED")},
    }
    return instances, disks, images


def test_main_reads_each_boot_image_once_and_writes_sorted_evidence(compute, monkeypatch, tmp_path):
    instances, disks, images = standard_project(compute)
    fake = FakeCompute(compute, monkeypatch, instances, disks, images)
    code, text, status = run_main(monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    assert fake.calls == [
        "projects.get proj-a", "instances.aggregatedList proj-a", "disks.aggregatedList proj-a",
        # One read for each distinct image, in a stable order: two instances share the first.
        "images.get cos-cloud/cos-stable-121-18867-90-4", "images.get proj-a/golden-2026-01",
    ]
    assert SECRET_ENV not in text and "docker run" not in text

    evidence = json.loads(text)
    assert evidence["metadata"]["partial_failure"] is False and "skipped_calls" not in evidence["metadata"]
    records = evidence["results"]["instances"]
    assert [(r["zone"], r["name"]) for r in records] == [
        ("us-east4-a", "batch-1"), ("us-east4-a", "web-1"), ("us-east4-b", "web-2")]
    batch, web1, web2 = records
    assert {k: web1[k] for k in ("boot_disk", "boot_image", "boot_image_project", "boot_image_family",
                                 "boot_image_creation_timestamp", "boot_image_age_days", "boot_image_status")} == {
        "boot_disk": "web-1", "boot_image": "cos-stable-121-18867-90-4", "boot_image_project": "cos-cloud",
        "boot_image_family": "cos-stable", "boot_image_creation_timestamp": "2026-11-28T09:30:00.000-08:00",
        "boot_image_age_days": 29, "boot_image_status": "read"}
    assert web1["container_images"] == [f"us-docker.pkg.dev/proj-a/apps/api@{DIGEST}"]
    assert web1["os_login_enabled"] is True          # the 0.1 metadata reads still work beside the new ones
    assert (web2["boot_image_age_days"], web2["startup_script_present"], web2["container_declaration_present"]) == (
        29, True, False)
    assert (batch["boot_image_family"], batch["boot_image_deprecated"], batch["boot_image_age_days"]) == (
        "golden", True, 352)
    assert batch["sole_tenant"] is True and batch["node_affinities"][0]["values"] == ["grp"]

    summary = evidence["summary"]
    assert summary["compute_api_readable"] is True and summary["boot_disks_readable"] is True
    assert summary["instances_by_boot_image_family"] == {"cos-cloud/cos-stable": 2, "proj-a/golden": 1}
    assert (summary["oldest_boot_image_age_days"], summary["boot_image_unknown_instances"]) == (352, 0)
    assert (summary["container_declaration_instances"], summary["startup_script_instances"],
            summary["sole_tenant_instances"], summary["deprecated_boot_image_instances"]) == (1, 1, 1, 1)


def test_an_image_read_refused_in_another_project_is_unknown_and_not_a_failure(compute, monkeypatch, tmp_path):
    instances, disks, images = standard_project(compute)
    images[("cos-cloud", "cos-stable-121-18867-90-4")] = errors().Forbidden(
        "Required 'compute.images.get' permission for 'projects/cos-cloud/global/images/cos-stable-121-18867-90-4'")
    FakeCompute(compute, monkeypatch, instances, disks, images)
    code, text, status = run_main(monkeypatch, tmp_path)
    evidence = json.loads(text)
    assert (code, status) == (0, None)
    assert evidence["metadata"]["partial_failure"] is False
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == [
        "compute.images.get (cos-cloud/cos-stable-121-18867-90-4)"]
    by_name = {r["name"]: r for r in evidence["results"]["instances"]}
    assert by_name["web-1"]["boot_image_status"] == "not_readable"
    assert (by_name["web-1"]["boot_image"], by_name["web-1"]["boot_image_age_days"]) == (
        "cos-stable-121-18867-90-4", None)
    assert by_name["batch-1"]["boot_image_status"] == "read"
    summary = evidence["summary"]
    assert summary["instances_by_boot_image_family"] == {"cos-cloud/unknown": 2, "proj-a/golden": 1}
    assert (summary["boot_image_unknown_instances"], summary["oldest_boot_image_age_days"]) == (2, 352)


def test_a_deleted_image_is_not_found_and_not_a_failure(compute, monkeypatch, tmp_path):
    instances, disks, images = standard_project(compute)
    images[("proj-a", "golden-2026-01")] = errors().NotFound(
        "The resource 'projects/proj-a/global/images/golden-2026-01' was not found")
    FakeCompute(compute, monkeypatch, instances, disks, images)
    code, text, _status = run_main(monkeypatch, tmp_path)
    evidence = json.loads(text)
    assert code == 0
    by_name = {r["name"]: r for r in evidence["results"]["instances"]}
    assert by_name["batch-1"]["boot_image_status"] == "not_found"
    assert evidence["summary"]["oldest_boot_image_age_days"] == 29


def test_an_image_read_refused_inside_the_project_fails_the_run(compute, monkeypatch, tmp_path):
    instances, disks, images = standard_project(compute)
    images[("proj-a", "golden-2026-01")] = errors().Forbidden(
        "Required 'compute.images.get' permission for 'projects/proj-a/global/images/golden-2026-01'")
    FakeCompute(compute, monkeypatch, instances, disks, images)
    code, text, status = run_main(monkeypatch, tmp_path)
    evidence = json.loads(text)
    assert code == 1 and status["code"] == "not_authorized"
    assert evidence["metadata"]["partial_failure"] is True
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [
        "compute.images.get (proj-a/golden-2026-01)"]
    by_name = {r["name"]: r for r in evidence["results"]["instances"]}
    assert by_name["batch-1"]["boot_image_status"] == "failed"
    assert by_name["web-1"]["boot_image_status"] == "read"


def test_a_refused_disk_list_fails_the_run_and_no_image_reads_as_known(compute, monkeypatch, tmp_path):
    instances, _disks, images = standard_project(compute)
    fake = FakeCompute(compute, monkeypatch, instances,
                       errors().Forbidden("Required 'compute.disks.list' permission for 'projects/proj-a'"), images)
    code, text, status = run_main(monkeypatch, tmp_path)
    evidence = json.loads(text)
    assert code == 1 and status["code"] == "not_authorized"
    assert "compute.disks.aggregatedList" in status["error"]
    assert not [c for c in fake.calls if c.startswith("images.get")]
    # The instances and their 0.1 fields are still written; the boot image is not guessed.
    assert len(evidence["results"]["instances"]) == 3
    assert {r["boot_image_status"] for r in evidence["results"]["instances"]} == {"not_collected"}
    summary = evidence["summary"]
    assert (summary["compute_api_readable"], summary["boot_disks_readable"]) == (True, False)
    assert summary["oldest_boot_image_age_days"] is None and summary["boot_image_unknown_instances"] == 3
    assert summary["container_declaration_instances"] == 1


def test_a_disabled_compute_api_is_evidence_and_asks_for_nothing_more(compute, monkeypatch, tmp_path):
    disabled = errors().Forbidden(
        "Compute Engine API has not been used in project 123456789012 before or it is disabled. SERVICE_DISABLED")
    fake = FakeCompute(compute, monkeypatch, disabled, project=disabled)
    code, text, status = run_main(monkeypatch, tmp_path)
    evidence = json.loads(text)
    assert (code, status) == (0, None)
    assert fake.calls == ["projects.get proj-a", "instances.aggregatedList proj-a"]
    assert len(evidence["metadata"]["skipped_calls"]) == 2
    assert (evidence["summary"]["compute_api_readable"], evidence["summary"]["boot_disks_readable"]) == (False, False)
    assert evidence["results"]["instances"] == []


def test_a_project_with_no_instances_reads_no_images(compute, monkeypatch, tmp_path):
    fake = FakeCompute(compute, monkeypatch, {}, {"zones/us-east4-a": [proto_disk("orphan", source_image=COS_IMAGE_URL)]})
    code, text, _status = run_main(monkeypatch, tmp_path)
    summary = json.loads(text)["summary"]
    assert code == 0
    # With no boot disk to look up, the disk list is not asked for either.
    assert fake.calls == ["projects.get proj-a", "instances.aggregatedList proj-a"]
    assert (summary["total_instances"], summary["boot_disks_readable"]) == (0, True)
    assert summary["instances_by_boot_image_family"] == {}


# --- review r7 ---

@pytest.mark.parametrize("declaration", [
    '{"spec": {"containers": 5}}', '{"spec": {"containers": true}}', '{"spec": 7}', '{"spec": [1]}', "7", "null",
    '{"spec": {"containers": [5, null, "x", {"image": {"nested": 1}}, {"image": ["a"]}, {"image": 3}]}}',
    '{"spec": {"containers": {"image": "gcr.io/p/a:1"}}}', "{" * 5000,
])
def test_a_json_declaration_of_any_shape_is_unparsed_and_never_an_error(declaration):
    # Metadata is whatever somebody put there. One odd value must not take the whole evidence set down.
    assert fetcher.container_declaration_images(declaration) is None
    record = fetcher.instance_record(vm("vm-1", metadata={"gce-container-declaration": declaration}), DEFAULTS)
    assert (record["container_declaration_present"], record["container_declaration_parsed"],
            record["container_images"]) == (True, False, [])


def test_windows_startup_scripts_count_as_startup_scripts():
    for key in ("windows-startup-script-ps1", "windows-startup-script-cmd", "windows-startup-script-bat",
                "windows-startup-script-url", "sysprep-specialize-script-ps1"):
        record = fetcher.instance_record(vm("win-1", metadata={key: f"net user admin {SECRET_ENV}"}), DEFAULTS)
        assert (record["startup_script_present"], record["startup_script_source"]) == (True, "instance"), key
        assert SECRET_ENV not in json.dumps(record)
        defaults = fetcher.project_record({"commonInstanceMetadata": {"items": [{"key": key, "value": "x"}]}})
        assert defaults["startup_script_present"] is True, key
    # A shutdown script is not a startup script.
    assert fetcher.instance_record(vm("vm-1", metadata={"shutdown-script": "x"}), DEFAULTS)[
        "startup_script_present"] is False


def test_no_metadata_value_of_any_key_reaches_the_record():
    marker = "METADATA-VALUE-MARKER"
    keys = ["startup-script", "startup-script-url", "shutdown-script", "user-data", "ssh-keys", "sshKeys",
            "windows-keys", "windows-startup-script-ps1", "sysprep-specialize-script-cmd", "gce-container-declaration",
            "enable-oslogin", "enable-oslogin-2fa", "serial-port-enable", "block-project-ssh-keys",
            "google-logging-enabled", "konlet-env", "anything-else"]
    metadata = {key: f"{marker}-{key}" for key in keys}
    metadata["gce-container-declaration"] = (
        f"spec:\n  containers:\n  - name: a\n    image: gcr.io/p/app:1\n    env:\n    - name: K\n      value: {marker}\n"
        f"    command: ['{marker}']\n    args:\n    - {marker}\n  volumes:\n  - name: {marker}\n")
    record = fetcher.instance_record(vm("vm-1", metadata=metadata), DEFAULTS)
    assert marker not in json.dumps(record)
    assert record["container_images"] == ["gcr.io/p/app:1"]
    defaults = fetcher.project_record({"commonInstanceMetadata": {"items": [
        {"key": key, "value": value} for key, value in metadata.items()]}})
    assert marker not in json.dumps(defaults)


def test_an_instance_with_several_disks_is_followed_through_its_boot_disk_only():
    # The data disk comes first and was made from a fresh image; the boot disk is the old one.
    instance = {"name": "vm-1", "zone": f"{API}projects/proj-a/zones/us-east4-a",
                "disks": [{"source": disk_url("data"), "boot": False},
                          {"source": disk_url("scratch")},
                          {"source": disk_url("root"), "boot": True}]}
    disks = disks_by_path(disk("data", source_image=COS_IMAGE_URL),
                          disk("scratch", source_image=COS_IMAGE_URL),
                          disk("root", source_image=API + "projects/proj-a/global/images/golden-2026-01"))
    images = {("cos-cloud", "cos-stable-121-18867-90-4"): {"status": "read", "image": COS_IMAGE},
              ("proj-a", "golden-2026-01"): {"status": "read", "image": OLD_IMAGE}}
    record = fetcher.boot_image_record(instance, disks, images, NOW)
    assert (record["boot_disk"], record["boot_image"], record["boot_image_age_days"]) == (
        "root", "golden-2026-01", 352)


@pytest.mark.parametrize("fields, source_type", [
    ({"source_snapshot": API + "projects/proj-a/global/snapshots/s"}, "snapshot"),
    ({"source_disk": disk_url("other")}, "disk"),
    ({}, "unknown"),
    ({"source_instant_snapshot": "x"}, "unknown"),
])
def test_a_boot_disk_with_no_source_image_has_no_image_and_no_age(fields, source_type):
    record = fetcher.boot_image_record(vm("vm-1"), disks_by_path(disk("vm-1", **fields)), {}, NOW)
    assert (record["boot_disk_source_type"], record["boot_image_status"]) == (source_type, "no_source_image")
    assert (record["boot_image"], record["boot_image_age_days"], record["boot_image_deprecated"]) == (None, None, None)
    summary = fetcher.summarize([fetcher.instance_record(vm("vm-1"), DEFAULTS, record)], DEFAULTS)
    assert (summary["boot_image_read_instances"], summary["boot_image_unknown_instances"],
            summary["oldest_boot_image_age_days"]) == (0, 1, None)


@pytest.mark.parametrize("timestamp, expected", [
    # The same instant written in three offsets is the same age.
    ("2026-12-27T12:00:00.000Z", 1), ("2026-12-27T04:00:00.000-08:00", 1), ("2026-12-27T21:00:00.000+09:00", 1),
    # One second short of a whole day, across the UTC date line of the local date.
    ("2026-12-27T04:00:01.000-08:00", 0), ("2026-12-28T23:59:59+14:00", 0),
])
def test_age_is_the_same_whatever_offset_the_timestamp_is_written_in(timestamp, expected):
    assert fetcher.age_in_days(timestamp, NOW) == expected


def collect(compute, project="proj-a"):
    import logging

    from gcp_common import Collector

    ledger = Collector(logging.getLogger("test"))
    records, disks_readable = fetcher.collect_instances(project, object(), ledger, DEFAULTS, NOW)
    return records, disks_readable, ledger


def test_an_image_read_refused_in_the_target_project_fails_when_the_target_is_given_by_number(compute, monkeypatch):
    # GOOGLE_CLOUD_PROJECT may hold the project number. The image URL always spells the project by id, so a
    # refusal on the project's own image must not be waved through as "another project".
    instances, disks, images = standard_project(compute)
    images[("proj-a", "golden-2026-01")] = errors().Forbidden(
        "Required 'compute.images.get' permission for 'projects/proj-a/global/images/golden-2026-01'")
    images[("cos-cloud", "cos-stable-121-18867-90-4")] = errors().Forbidden("Required 'compute.images.get' permission")
    FakeCompute(compute, monkeypatch, instances, disks, images)
    records, _readable, ledger = collect(compute, project="123456789012")
    assert [f["operation"] for f in ledger.failures] == ["compute.images.get (proj-a/golden-2026-01)"]
    assert [s["operation"] for s in ledger.skipped] == ["compute.images.get (cos-cloud/cos-stable-121-18867-90-4)"]
    by_name = {r["name"]: r for r in records}
    assert (by_name["batch-1"]["boot_image_status"], by_name["web-1"]["boot_image_status"]) == ("failed", "not_readable")


def test_a_project_with_no_instances_does_not_ask_for_the_disk_list(compute, monkeypatch, tmp_path):
    # 0.1 passed on a project with no VM and a role without compute.disks.list. With nothing to look up it still does.
    fake = FakeCompute(compute, monkeypatch, {},
                       errors().Forbidden("Required 'compute.disks.list' permission for 'projects/proj-a'"))
    code, text, status = run_main(monkeypatch, tmp_path)
    evidence = json.loads(text)
    assert (code, status) == (0, None)
    assert fake.calls == ["projects.get proj-a", "instances.aggregatedList proj-a"]
    assert evidence["metadata"]["partial_failure"] is False
    assert (evidence["summary"]["total_instances"], evidence["summary"]["boot_disks_readable"]) == (0, True)


def test_a_disk_list_that_left_a_zone_out_is_not_a_complete_list(compute, monkeypatch):
    instances, disks, images = standard_project(compute)
    FakeCompute(compute, monkeypatch, instances, disks, images)

    class Disks:
        def __init__(self, credentials=None):
            pass

        def aggregated_list(self, project):
            scoped = {scope: compute.DisksScopedList(disks=[compute.Disk(**d) for d in items])
                      for scope, items in disks.items() if scope != "zones/us-east4-b"}
            scoped["zones/us-east4-b"] = compute.DisksScopedList(
                warning=compute.Warning(code="UNREACHABLE", message="Scope zones/us-east4-b is unreachable."))
            # An empty zone carries a warning too, and that one is not a problem.
            scoped["zones/us-west1-a"] = compute.DisksScopedList(
                warning=compute.Warning(code="NO_RESULTS_ON_PAGE", message="No results for the scope."))
            return iter(scoped.items())

    monkeypatch.setattr(compute, "DisksClient", Disks)
    records, disks_readable, ledger = collect(compute)
    assert disks_readable is False
    assert [f["operation"] for f in ledger.failures] == ["compute.disks.aggregatedList"]
    assert "us-east4-b" in ledger.failures[0]["message"]
    assert {r["boot_image_status"] for r in records} == {"not_collected"}


def test_an_instance_list_that_left_a_zone_out_fails_the_run(compute, monkeypatch, tmp_path):
    # 0.1 kept whatever zones answered. A VM in the zone that did not answer was missing, and every count read clean.
    instances, disks, images = standard_project(compute)
    FakeCompute(compute, monkeypatch, instances, disks, images)

    class Instances:
        def __init__(self, credentials=None):
            pass

        def aggregated_list(self, project):
            scoped = {scope: compute.InstancesScopedList(instances=[compute.Instance(**i) for i in items])
                      for scope, items in instances.items() if scope != "zones/us-east4-b"}
            scoped["zones/us-east4-b"] = compute.InstancesScopedList(
                warning=compute.Warning(code="UNREACHABLE", message="Scope zones/us-east4-b is unreachable."))
            # An empty zone carries a warning too, and that one is not a problem.
            scoped["zones/us-west1-a"] = compute.InstancesScopedList(
                warning=compute.Warning(code="NO_RESULTS_ON_PAGE", message="No results for the scope."))
            return iter(scoped.items())

    monkeypatch.setattr(compute, "InstancesClient", Instances)
    code, text, status = run_main(monkeypatch, tmp_path)
    evidence = json.loads(text)
    assert code == 1 and status["code"] == "target_unreachable"
    assert evidence["metadata"]["partial_failure"] is True
    failure = evidence["metadata"]["api_failures"][0]
    assert failure["operation"] == "compute.instances.aggregatedList" and "us-east4-b" in failure["message"]
    assert evidence["summary"]["compute_api_readable"] is False and evidence["results"]["instances"] == []


def test_a_record_that_cannot_be_built_fails_the_run_and_still_writes_evidence(compute, monkeypatch, tmp_path):
    # 0.1 built each record inside the guarded list call. A surprise in one instance is a recorded failure, not a crash.
    instances, disks, images = standard_project(compute)
    FakeCompute(compute, monkeypatch, instances, disks, images)

    def broken(*_args, **_kwargs):
        raise TypeError("unexpected shape")

    monkeypatch.setattr(fetcher, "workload_start_record", broken)
    code, text, status = run_main(monkeypatch, tmp_path)
    evidence = json.loads(text)
    assert code == 1 and status["code"] == "internal_error"
    assert evidence["metadata"]["partial_failure"] is True
    assert evidence["summary"]["compute_api_readable"] is False and evidence["results"]["instances"] == []


@pytest.mark.parametrize("message", [
    "Rate Limit Exceeded", "Quota exceeded for quota group 'ReadGroup' and limit 'Read requests per 100 seconds'",
    "rateLimitExceeded",
])
def test_a_rate_limit_on_a_public_image_is_a_failure_and_not_an_unreadable_image(compute, monkeypatch, message):
    # Compute answers a rate limit with 403, the same status as a refusal. It is not an answer about the image.
    instances, disks, images = standard_project(compute)
    images[("cos-cloud", "cos-stable-121-18867-90-4")] = errors().Forbidden(message)
    FakeCompute(compute, monkeypatch, instances, disks, images)
    records, _readable, ledger = collect(compute)
    assert [f["operation"] for f in ledger.failures] == ["compute.images.get (cos-cloud/cos-stable-121-18867-90-4)"]
    assert not ledger.skipped
    assert {r["name"]: r["boot_image_status"] for r in records}["web-1"] == "failed"
