#!/usr/bin/env python3
"""
GCP Compute Engine Instance Configuration

Per-instance hardening posture for every VM in one project: Shielded VM (secure
boot, vTPM, integrity monitoring), Confidential Computing, OS Login, serial-port
access, IP forwarding, block-project-ssh-keys, the attached service account and
its OAuth scopes, public-IP presence and deletion protection. OS Login is
resolved per instance rather than read project-wide — an instance's own
`enable-oslogin` metadata overrides the project default, which is collected
alongside it. Instance metadata is read key by key on purpose: the same block
carries `startup-script` and `ssh-keys`, which must never land in evidence.

Each instance also carries the image its boot disk was created from (name,
project, family, creation time and age in whole days), read from the boot disk
and the image resource, and how a workload is started on it: the container
declaration key and the image it names, whether a startup script or cloud-init
user data is set (presence only), and sole-tenant node affinity.

Ported from Prowler's GCP compute service (Apache-2.0).
"""

import json
import logging
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from gcp_common import (  # noqa: E402
    Collector,
    IncompleteList,
    access_denied,
    basename,
    build_payload,
    coverage_percentage,
    credentials,
    first,
    not_found,
    resolve_project,
    sanitize_for_filename,
    service_disabled,
    write_evidence,
    report_failure,
)

logger = logging.getLogger("gcp_compute_instance_configuration")

# Compute lists no method under cloud-platform.read-only; compute.readonly is its read scope.
SCOPES = ["https://www.googleapis.com/auth/compute.readonly"]

# Suffix of the Compute Engine default service account: every project gets one,
# and it is a project Editor by default.
DEFAULT_COMPUTE_SA_SUFFIX = "-compute@developer.gserviceaccount.com"

# The scope that grants an instance every API its service account can reach.
CLOUD_PLATFORM_SCOPE = "https://www.googleapis.com/auth/cloud-platform"

# GKE node-pool instances are named `gke-*`. Prowler exempts them from the
# default-SA-with-full-access check because GKE requires that combination;
# node identity is judged by `gcp_gke_cluster_configuration`.
GKE_INSTANCE_PREFIX = "gke-"

# The only metadata keys this fetcher reads — see the module docstring.
OS_LOGIN_KEY = "enable-oslogin"
OS_LOGIN_2FA_KEY = "enable-oslogin-2fa"
SERIAL_PORT_KEY = "serial-port-enable"
BLOCK_PROJECT_SSH_KEYS_KEY = "block-project-ssh-keys"
SSH_KEYS_KEYS = ("ssh-keys", "sshKeys")
# How a workload is started. Only the container declaration's image reference is
# read; the scripts and the cloud-init data are recorded as present or not.
CONTAINER_DECLARATION_KEY = "gce-container-declaration"
STARTUP_SCRIPT_KEYS = (
    "startup-script", "startup-script-url",
    # The Windows spellings: run at every boot, and once at first boot (sysprep).
    "windows-startup-script-ps1", "windows-startup-script-cmd", "windows-startup-script-bat",
    "windows-startup-script-url",
    "sysprep-specialize-script-ps1", "sysprep-specialize-script-cmd", "sysprep-specialize-script-bat",
    "sysprep-specialize-script-url",
)
CLOUD_INIT_KEY = "user-data"

_IMAGE_URL = re.compile(r"projects/([^/]+)/global/images/([^/]+)$")
# A container image reference: registry/path[:tag][@sha256:digest]. Anything else is not copied.
_IMAGE_REFERENCE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:-]*(@sha256:[a-f0-9]{64})?$")
_DEPRECATED_STATES = frozenset({"DEPRECATED", "OBSOLETE", "DELETED"})
# Scoped-list warning codes that mean the aggregated list is missing resources. An empty scope carries a
# warning too (NO_RESULTS_ON_PAGE), and that one is expected.
_INCOMPLETE_SCOPE_WARNINGS = frozenset({"UNREACHABLE", "PARTIAL_SUCCESS"})


# --- pure transforms ---

def metadata_enabled(value) -> bool:
    """True for the values GCP accepts as "on" in a metadata entry.

    Metadata values are always strings; this one truthy set covers every spelling
    Prowler's per-check comparisons accept ("1", "true", case-insensitively).
    """
    return str(value).strip().lower() in ("true", "1", "y", "yes")


def metadata_items(metadata: dict | None) -> dict:
    """{key: value} over a Compute metadata block's `items` — a lookup table for
    the documented hardening keys, never copied into the evidence.
    """
    out: dict = {}
    for item in first(metadata, "items") or []:
        key = first(item, "key")
        if key is not None:
            out[str(key)] = first(item, "value")
    return out


def project_record(project: dict | None) -> dict:
    """Project-wide defaults from compute projects.get.

    A failed or absent call still yields the block with everything off; what tells
    it apart from a genuinely unset project is metadata.api_failures.
    """
    common = metadata_items(first(project, "commonInstanceMetadata", "common_instance_metadata"))
    os_login = metadata_enabled(common.get(OS_LOGIN_KEY))
    os_login_2fa_configured = metadata_enabled(common.get(OS_LOGIN_2FA_KEY))
    return {
        "os_login_enabled": os_login,
        # 2FA is enforced only through OS Login; the flag alone does nothing.
        "os_login_2fa_enabled": os_login and os_login_2fa_configured,
        # The raw project flag, which instances inherit key by key: an instance
        # that turns OS Login on itself gets 2FA from here.
        "os_login_2fa_configured": os_login_2fa_configured,
        "default_service_account": first(
            project, "defaultServiceAccount", "default_service_account"
        ),
        "default_network_tier": first(project, "defaultNetworkTier", "default_network_tier"),
        # Presence only, never the keys themselves.
        "project_wide_ssh_keys_present": any(k in common for k in SSH_KEYS_KEYS),
        # Presence only, never the script.
        "startup_script_present": any(k in common for k in STARTUP_SCRIPT_KEYS),
    }


def resource_path(url) -> str | None:
    """`projects/...` onward of a Compute self link, so a full URL and a partial one compare equal."""
    text = str(url or "")
    index = text.find("projects/")
    return text[index:].rstrip("/") if index >= 0 else None


def image_reference(source_image) -> tuple[str | None, str | None]:
    """(image project, image name) from a disk's sourceImage URL."""
    match = _IMAGE_URL.search(str(source_image or "").rstrip("/"))
    return (match.group(1), match.group(2)) if match else (None, None)


def age_in_days(timestamp, now: datetime | None) -> int | None:
    """Whole days from an RFC 3339 timestamp to `now`; None when either is missing or unreadable."""
    if not timestamp or now is None:
        return None
    try:
        then = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
    except ValueError:
        return None
    if then.tzinfo is None:
        then = then.replace(tzinfo=timezone.utc)
    return max((now - then).days, 0)


def boot_disk_source(instance: dict) -> str | None:
    """The self link of the instance's boot disk."""
    for disk in first(instance, "disks") or []:
        if first(disk, "boot"):
            return first(disk, "source")
    return None


def disk_record(disk: dict) -> dict:
    """The few fields of a disk that say what it was created from."""
    source_image = first(disk, "sourceImage", "source_image")
    if source_image:
        source_type = "image"
    elif first(disk, "sourceSnapshot", "source_snapshot"):
        source_type = "snapshot"
    elif first(disk, "sourceDisk", "source_disk"):
        source_type = "disk"
    else:
        # Also what a disk reports once its source image has been deleted.
        source_type = "unknown"
    return {
        "path": resource_path(first(disk, "selfLink", "self_link")),
        "name": first(disk, "name"),
        "creation_timestamp": first(disk, "creationTimestamp", "creation_timestamp"),
        "source_image": source_image,
        "source_type": source_type,
    }


def boot_image_record(
    instance: dict, disks: dict | None, images: dict, now: datetime | None
) -> dict:
    """What the instance's boot disk was created from.

    `disks` maps a disk's resource path to its disk_record, or is None when the disk
    list was not read. `images` maps (project, image name) to {"status", "image"}.
    `boot_image_status` says how far the lookup got, so an empty image field is
    never mistaken for "no image".
    """
    source = boot_disk_source(instance)
    record = {
        "boot_disk": basename(source),
        "boot_disk_creation_timestamp": None,
        "boot_disk_source_type": None,
        "boot_image": None,
        "boot_image_project": None,
        "boot_image_family": None,
        "boot_image_creation_timestamp": None,
        "boot_image_age_days": None,
        "boot_image_deprecation_state": None,
        "boot_image_deprecated": None,
    }
    if not source:
        return {**record, "boot_image_status": "no_boot_disk"}
    if disks is None:
        return {**record, "boot_image_status": "not_collected"}
    disk = disks.get(resource_path(source))
    if disk is None:
        return {**record, "boot_image_status": "boot_disk_not_found"}
    record["boot_disk_creation_timestamp"] = disk["creation_timestamp"]
    record["boot_disk_source_type"] = disk["source_type"]
    image_project, image_name = image_reference(disk["source_image"])
    if not image_name:
        return {**record, "boot_image_status": "no_source_image"}
    record["boot_image"] = image_name
    record["boot_image_project"] = image_project
    lookup = images.get((image_project, image_name)) or {}
    image = lookup.get("image")
    if not image:
        return {**record, "boot_image_status": lookup.get("status") or "not_collected"}
    created = first(image, "creationTimestamp", "creation_timestamp")
    # Absent on an image that was never deprecated.
    state = first(first(image, "deprecated") or {}, "state") or None
    return {
        **record,
        "boot_image_family": first(image, "family") or None,
        "boot_image_creation_timestamp": created,
        "boot_image_age_days": age_in_days(created, now),
        "boot_image_deprecation_state": state,
        "boot_image_deprecated": state in _DEPRECATED_STATES,
        "boot_image_status": "read",
    }


def _clean_image_reference(value) -> str | None:
    text = str(value or "").strip().strip("'\"")
    return text if _IMAGE_REFERENCE.match(text) else None


def container_declaration_images(declaration) -> list[str] | None:
    """The image each container of a gce-container-declaration names; None when it cannot be read.

    Read line by line, with no YAML library: only a container's own `image:` key is
    taken (the key at the indentation of the list item under `containers:`), so no
    line under env, args, command or a volume is ever looked at.
    """
    text = str(declaration or "")
    if text.lstrip().startswith("{"):
        # The value is whatever was put in the metadata: any JSON, of any depth. Nothing here may raise.
        try:
            document = json.loads(text)
        except (ValueError, RecursionError):
            return None
        spec = document.get("spec") if isinstance(document, dict) else None
        containers = spec.get("containers") if isinstance(spec, dict) else None
        if not isinstance(containers, list):
            return None
        found = [
            _clean_image_reference(c["image"])
            for c in containers
            if isinstance(c, dict) and isinstance(c.get("image"), str)
        ]
        return [image for image in found if image] or None

    images: list[str] = []
    parent_indent = item_indent = key_indent = None
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if parent_indent is None:
            if stripped == "containers:":
                parent_indent = indent
            continue
        is_item = stripped.startswith("- ")
        if item_indent is None:
            if not is_item or indent < parent_indent:
                break
            item_indent = indent
        if indent < item_indent or (indent == item_indent and not is_item):
            break
        if is_item and indent == item_indent:
            body = stripped[1:].lstrip(" ")
            key_indent = indent + (len(stripped) - len(body))
        elif indent == key_indent:
            body = stripped
        else:
            continue
        if body.startswith("image:"):
            image = _clean_image_reference(body[len("image:"):])
            if image:
                images.append(image)
    return images or None


def workload_start_record(flags: dict, project_defaults: dict) -> dict:
    """How a workload is started on the instance, from its metadata keys.

    The container declaration was read by the container startup agent, which Google
    shut down for new instances on 2026-07-31; a startup script or cloud-init is the
    replacement, and neither is read here, so presence is all they show.
    """
    declared = CONTAINER_DECLARATION_KEY in flags
    images = container_declaration_images(flags.get(CONTAINER_DECLARATION_KEY)) if declared else None
    own_script = any(k in flags for k in STARTUP_SCRIPT_KEYS)
    inherited_script = bool(project_defaults.get("startup_script_present"))
    return {
        "container_declaration_present": declared,
        # None when there is no declaration; False when there is one this fetcher could not read.
        "container_declaration_parsed": (images is not None) if declared else None,
        "container_images": images or [],
        # A project-wide startup script runs on every instance that sets none of its own.
        "startup_script_present": own_script or inherited_script,
        "startup_script_source": "instance" if own_script else ("project" if inherited_script else None),
        "cloud_init_user_data_present": CLOUD_INIT_KEY in flags,
    }


def node_affinity_records(scheduling: dict) -> list[dict]:
    """Sole-tenant node affinity rules: which node, node group or project the instance is pinned to."""
    records = [
        {
            "key": first(affinity, "key"),
            "operator": first(affinity, "operator"),
            "values": sorted(first(affinity, "values") or []),
        }
        for affinity in (first(scheduling, "nodeAffinities", "node_affinities") or [])
    ]
    return sorted(records, key=lambda r: (r["key"] or "", r["operator"] or ""))


def service_account_record(service_account: dict) -> dict:
    """Normalize one attached service account + its OAuth scopes."""
    email = first(service_account, "email")
    scopes = sorted(first(service_account, "scopes") or [])
    return {
        "email": email,
        "scopes": scopes,
        "default_compute_service_account": bool(
            email and DEFAULT_COMPUTE_SA_SUFFIX in str(email)
        ),
        "full_api_access": CLOUD_PLATFORM_SCOPE in scopes,
    }


def network_interface_record(interface: dict) -> dict:
    """Normalize one NIC.

    A public IP is an accessConfig carrying a natIP, recorded as presence only.
    `nat_i_p` is the GAPIC `to_dict()` spelling (verified against
    google-cloud-compute), `natIP` the REST one; `type_` likewise.
    """
    access_configs = first(interface, "accessConfigs", "access_configs") or []
    return {
        "name": first(interface, "name"),
        "network": basename(first(interface, "network")),
        "subnetwork": basename(first(interface, "subnetwork")),
        "stack_type": first(interface, "stackType", "stack_type"),
        "nic_type": first(interface, "nicType", "nic_type"),
        "has_external_ip": any(
            first(cfg, "natIP", "nat_i_p", "nat_ip", "natIp") for cfg in access_configs
        ),
        "access_config_types": sorted(
            {
                str(first(cfg, "type", "type_"))
                for cfg in access_configs
                if first(cfg, "type", "type_")
            }
        ),
    }


def instance_record(
    instance: dict, project_defaults: dict, boot_image: dict | None = None
) -> dict:
    """Normalize one instance resource into an evidence record.

    `boot_image` is the instance's boot_image_record; left out, the boot image
    fields say they were not collected.
    """
    name = first(instance, "name")
    shielded = first(instance, "shieldedInstanceConfig", "shielded_instance_config") or {}
    confidential = (
        first(instance, "confidentialInstanceConfig", "confidential_instance_config") or {}
    )
    scheduling = first(instance, "scheduling") or {}
    flags = metadata_items(first(instance, "metadata"))
    service_accounts = [
        service_account_record(sa)
        for sa in (first(instance, "serviceAccounts", "service_accounts") or [])
    ]
    interfaces = [
        network_interface_record(n)
        for n in (first(instance, "networkInterfaces", "network_interfaces") or [])
    ]
    network_tags = sorted(first(first(instance, "tags") or {}, "items") or [])
    node_affinities = node_affinity_records(scheduling)
    if boot_image is None:
        boot_image = boot_image_record(instance, None, {}, None)

    vtpm = bool(first(shielded, "enableVtpm", "enable_vtpm"))
    integrity = bool(first(shielded, "enableIntegrityMonitoring", "enable_integrity_monitoring"))
    gke_managed = str(name or "").startswith(GKE_INSTANCE_PREFIX)

    # Each key resolves on its own: the instance's value if set, else the project's.
    os_login_override = flags.get(OS_LOGIN_KEY)
    os_login_2fa_override = flags.get(OS_LOGIN_2FA_KEY)
    os_login = (
        metadata_enabled(os_login_override)
        if os_login_override is not None
        else bool(project_defaults.get("os_login_enabled"))
    )
    os_login_2fa_configured = (
        metadata_enabled(os_login_2fa_override)
        if os_login_2fa_override is not None
        else bool(project_defaults.get("os_login_2fa_configured"))
    )

    return {
        "name": name,
        "id": first(instance, "id"),
        "zone": basename(first(instance, "zone")),
        "machine_type": basename(first(instance, "machineType", "machine_type")),
        "status": first(instance, "status"),
        "creation_timestamp": first(instance, "creationTimestamp", "creation_timestamp"),
        "network_tags": network_tags,
        "gke_managed": gke_managed,
        # --- Shielded VM ---
        "secure_boot": bool(first(shielded, "enableSecureBoot", "enable_secure_boot")),
        "vtpm": vtpm,
        "integrity_monitoring": integrity,
        # Prowler's two-field definition, kept comparable; secure boot is separate.
        "shielded_vm_enabled": vtpm and integrity,
        # --- Confidential Computing ---
        "confidential_computing": bool(
            first(confidential, "enableConfidentialCompute", "enable_confidential_compute")
        ),
        "confidential_instance_type": first(
            confidential, "confidentialInstanceType", "confidential_instance_type"
        ),
        # --- SSH / console access ---
        "os_login_enabled": os_login,
        # The inherited project default is "off" when the project is silent.
        "os_login_source": "instance" if os_login_override is not None else "project",
        # Effective 2FA: enable-oslogin-2fa has no effect unless OS Login is on.
        "os_login_2fa_enabled": os_login and os_login_2fa_configured,
        # The resolved enable-oslogin-2fa flag, whether or not OS Login is on.
        "os_login_2fa_configured": os_login_2fa_configured,
        "serial_port_access_enabled": metadata_enabled(flags.get(SERIAL_PORT_KEY)),
        "block_project_ssh_keys": metadata_enabled(flags.get(BLOCK_PROJECT_SSH_KEYS_KEY)),
        # Presence only. The key's value is a list of public keys and is not copied.
        "instance_ssh_keys_present": any(k in flags for k in SSH_KEYS_KEYS),
        # --- network posture ---
        "can_ip_forward": bool(first(instance, "canIpForward", "can_ip_forward")),
        "network_interfaces": interfaces,
        "network_interface_count": len(interfaces),
        "public_ip": any(n["has_external_ip"] for n in interfaces),
        # --- identity ---
        "service_accounts": service_accounts,
        "service_account_attached": bool(service_accounts),
        "uses_default_compute_service_account": any(
            sa["default_compute_service_account"] for sa in service_accounts
        ),
        "has_full_api_access_scope": any(sa["full_api_access"] for sa in service_accounts),
        # Prowler's default-SA-with-full-API-access check, gke-* exemption included.
        "default_service_account_with_full_api_access": (
            not gke_managed
            and any(
                sa["default_compute_service_account"] and sa["full_api_access"]
                for sa in service_accounts
            )
        ),
        # --- availability / lifecycle ---
        "deletion_protection": bool(
            first(instance, "deletionProtection", "deletion_protection")
        ),
        "on_host_maintenance": first(scheduling, "onHostMaintenance", "on_host_maintenance"),
        "automatic_restart": bool(first(scheduling, "automaticRestart", "automatic_restart")),
        "preemptible": bool(first(scheduling, "preemptible")),
        "provisioning_model": first(scheduling, "provisioningModel", "provisioning_model"),
        # --- boot image ---
        **boot_image,
        # --- how the workload is started ---
        **workload_start_record(flags, project_defaults),
        # --- tenancy ---
        "sole_tenant": bool(node_affinities),
        "node_affinities": node_affinities,
    }


def boot_image_family_key(instance: dict) -> str:
    """`<image project>/<family>` for the summary; `unknown` for whatever part was not read."""
    project = instance.get("boot_image_project")
    if not project:
        return "unknown"
    if instance.get("boot_image_status") != "read":
        return f"{project}/unknown"
    return f"{project}/{instance.get('boot_image_family') or '(no family)'}"


def summarize(
    instances: list[dict],
    project_defaults: dict,
    *,
    api_readable: bool = True,
    disks_readable: bool = True,
) -> dict:
    total = len(instances)
    shielded = sum(1 for i in instances if i["shielded_vm_enabled"])
    os_login = sum(1 for i in instances if i["os_login_enabled"])
    by_family: dict[str, int] = {}
    for instance in instances:
        key = boot_image_family_key(instance)
        by_family[key] = by_family.get(key, 0) + 1
    ages = [i["boot_image_age_days"] for i in instances if i.get("boot_image_age_days") is not None]
    return {
        # False when compute.googleapis.com is disabled (see metadata.skipped_calls)
        # or the list call failed — "no instances" must not read as "could not look".
        "compute_api_readable": api_readable,
        "project_os_login_enabled": bool(project_defaults.get("os_login_enabled")),
        "project_os_login_2fa_enabled": bool(project_defaults.get("os_login_2fa_enabled")),
        "project_default_service_account": project_defaults.get("default_service_account"),
        "project_wide_ssh_keys_present": bool(
            project_defaults.get("project_wide_ssh_keys_present")
        ),
        "total_instances": total,
        "running_instances": sum(1 for i in instances if str(i["status"] or "") == "RUNNING"),
        "gke_managed_instances": sum(1 for i in instances if i["gke_managed"]),
        # --- host hardening ---
        "shielded_vm_instances": shielded,
        "shielded_vm_percentage": coverage_percentage(shielded, total),
        "secure_boot_instances": sum(1 for i in instances if i["secure_boot"]),
        "vtpm_instances": sum(1 for i in instances if i["vtpm"]),
        "integrity_monitoring_instances": sum(
            1 for i in instances if i["integrity_monitoring"]
        ),
        "confidential_computing_instances": sum(
            1 for i in instances if i["confidential_computing"]
        ),
        # --- access ---
        "os_login_instances": os_login,
        "os_login_percentage": coverage_percentage(os_login, total),
        "os_login_2fa_instances": sum(1 for i in instances if i["os_login_2fa_enabled"]),
        "serial_port_access_instances": sum(
            1 for i in instances if i["serial_port_access_enabled"]
        ),
        "block_project_ssh_keys_instances": sum(
            1 for i in instances if i["block_project_ssh_keys"]
        ),
        # --- network ---
        "public_ip_instances": sum(1 for i in instances if i["public_ip"]),
        "ip_forwarding_instances": sum(1 for i in instances if i["can_ip_forward"]),
        "multi_nic_instances": sum(1 for i in instances if i["network_interface_count"] > 1),
        # --- identity ---
        "instances_without_service_account": sum(
            1 for i in instances if not i["service_account_attached"]
        ),
        "default_service_account_instances": sum(
            1 for i in instances if i["uses_default_compute_service_account"]
        ),
        # The classic finding: the default service account plus cloud-platform.
        "default_service_account_full_api_access_instances": sum(
            1 for i in instances if i["default_service_account_with_full_api_access"]
        ),
        "full_api_access_scope_instances": sum(
            1 for i in instances if i["has_full_api_access_scope"]
        ),
        # --- lifecycle ---
        "deletion_protection_instances": sum(1 for i in instances if i["deletion_protection"]),
        "preemptible_instances": sum(1 for i in instances if i["preemptible"]),
        # --- boot image ---
        # False when the disk list could not be read: no image age is then known.
        "boot_disks_readable": api_readable and disks_readable,
        "instances_by_boot_image_family": dict(sorted(by_family.items())),
        "boot_image_read_instances": sum(
            1 for i in instances if i.get("boot_image_status") == "read"
        ),
        "boot_image_unknown_instances": sum(
            1 for i in instances if i.get("boot_image_status") != "read"
        ),
        "oldest_boot_image_age_days": max(ages) if ages else None,
        "deprecated_boot_image_instances": sum(
            1 for i in instances if i.get("boot_image_deprecated")
        ),
        # --- how the workload is started, and tenancy ---
        "container_declaration_instances": sum(
            1 for i in instances if i.get("container_declaration_present")
        ),
        "startup_script_instances": sum(1 for i in instances if i.get("startup_script_present")),
        "cloud_init_user_data_instances": sum(
            1 for i in instances if i.get("cloud_init_user_data_present")
        ),
        "sole_tenant_instances": sum(1 for i in instances if i.get("sole_tenant")),
    }


# --- collection ---

def collect_project_defaults(project, creds, collector: Collector) -> dict:
    """Project-wide instance metadata (OS Login defaults, default service account)."""
    from google.cloud import compute_v1

    def _get():
        client = compute_v1.ProjectsClient(credentials=creds)
        return compute_v1.Project.to_dict(client.get(project=project))

    return project_record(
        collector.guard("compute.projects.get", _get, tolerate=service_disabled)
    )


def collect_raw_instances(project, creds, collector: Collector) -> list[dict] | None:
    """Every instance resource in the project, or None when Compute could not be listed."""
    from google.cloud import compute_v1

    def _list():
        client = compute_v1.InstancesClient(credentials=creds)
        out = []
        left_out = []
        # One paged call covers every zone; empty zones return an empty scoped list.
        for scope, scoped in client.aggregated_list(project=project):
            # A zone the API could not reach comes back as an empty scope with a warning, inside a 200.
            # Its instances are missing from the answer, so the list is not the project's instances.
            warning = getattr(getattr(scoped, "warning", None), "code", None)
            if str(warning or "") in _INCOMPLETE_SCOPE_WARNINGS:
                left_out.append(str(scope))
            for instance in getattr(scoped, "instances", []) or []:
                out.append(compute_v1.Instance.to_dict(instance))
        if left_out:
            raise IncompleteList(
                f"the instance list left out scopes it could not reach: {', '.join(sorted(left_out))}"
            )
        return out

    return collector.guard("compute.instances.aggregatedList", _list, tolerate=service_disabled)


def collect_boot_disks(project, creds, collector: Collector, wanted: set) -> dict | None:
    """disk_record by resource path for the disks in `wanted`, or None when the list failed.

    One aggregated list covers zonal and regional disks. Only boot disks are kept.
    """
    from google.cloud import compute_v1

    def _list():
        client = compute_v1.DisksClient(credentials=creds)
        out = {}
        left_out = []
        for scope, scoped in client.aggregated_list(project=project):
            # A zone the API could not reach comes back as an empty scope with a warning, inside a 200.
            warning = getattr(getattr(scoped, "warning", None), "code", None)
            if str(warning or "") in _INCOMPLETE_SCOPE_WARNINGS:
                left_out.append(str(scope))
            for disk in getattr(scoped, "disks", []) or []:
                record = disk_record(compute_v1.Disk.to_dict(disk))
                if record["path"] in wanted:
                    out[record["path"]] = record
        if left_out:
            raise IncompleteList(f"the disk list left out scopes it could not reach: {', '.join(sorted(left_out))}")
        return out

    return collector.guard("compute.disks.aggregatedList", _list)


def _rate_limited(exc: BaseException) -> bool:
    """True for a rate limit or quota error, which Compute also answers with 403."""
    text = str(exc).lower()
    return any(marker in text for marker in ("rate limit", "ratelimit", "quota"))


def collect_images(
    project, creds, collector: Collector, references: set, own_projects: frozenset = frozenset()
) -> dict:
    """{(image project, image name): {"status", "image"}}, one read per distinct image.

    A public image lives in Google's project (cos-cloud, debian-cloud) and a shared
    one in another of the customer's. A read refused there is above this project's
    role, and a 404 is an image deleted since the disk was made: both are answers,
    recorded as skipped calls. A refusal inside this project is a failure, and so
    is a rate limit, which carries the same 403 and says nothing about the image.
    `own_projects` are the other spellings of this project (the id its own disk URLs
    use, when the target was given as a project number).
    """
    from google.cloud import compute_v1

    own = {str(project)} | set(own_projects)
    images: dict = {}
    for image_project, image_name in sorted(references):
        answers: list[str] = []

        def _tolerable(exc, image_project=image_project, answers=answers):
            if not_found(exc):
                answers.append("not_found")
            elif image_project not in own and access_denied(exc) and not _rate_limited(exc):
                answers.append("not_readable")
            return bool(answers)

        def _get(image_project=image_project, image_name=image_name):
            client = compute_v1.ImagesClient(credentials=creds)
            return compute_v1.Image.to_dict(client.get(project=image_project, image=image_name))

        image = collector.guard(
            f"compute.images.get ({image_project}/{image_name})", _get, tolerate=_tolerable
        )
        status = "read" if image else (answers[0] if answers else "failed")
        images[(image_project, image_name)] = {"status": status, "image": image}
    return images


def collect_instances(
    project, creds, collector: Collector, project_defaults: dict, now: datetime | None = None
) -> tuple[list[dict] | None, bool]:
    """(every instance record, whether the disk list was read); (None, False) when Compute could not be listed."""
    raw = collect_raw_instances(project, creds, collector)
    if raw is None:
        return None, False
    now = now or datetime.now(timezone.utc)
    wanted = {resource_path(boot_disk_source(i)) for i in raw} - {None}
    # With no boot disk to look up (a project with no instances) the list is not asked for: there is
    # nothing it could add, and a role without compute.disks.list keeps passing as it did in 0.1.
    disks = collect_boot_disks(project, creds, collector, wanted) if wanted else {}
    references = {image_reference(d["source_image"]) for d in (disks or {}).values()}
    # A disk lives in the target project, and its URL spells that project by id.
    own_projects = frozenset(path.split("/")[1] for path in (disks or {}) if path.count("/") >= 1)
    images = collect_images(
        project, creds, collector, {ref for ref in references if ref[0] and ref[1]}, own_projects
    )

    def _records():
        return [
            instance_record(i, project_defaults, boot_image_record(i, disks, images, now)) for i in raw
        ]

    # Guarded, as the record building was in 0.1: a value this code did not expect is a recorded failure.
    records = collector.guard("compute.instances.aggregatedList (build records)", _records)
    if records is None:
        return None, False
    records.sort(key=lambda r: (r.get("zone") or "", r.get("name") or ""))
    return records, disks is not None


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    collector = Collector(logger)

    proj = resolve_project(collector)
    project = proj["project"]
    creds = collector.guard("google.auth.default (credentials)", lambda: credentials(SCOPES))

    project_defaults = project_record(None)
    instances: list[dict] | None = None
    disks_readable = False
    if project and creds is not None:
        project_defaults = collect_project_defaults(project, creds, collector)
        instances, disks_readable = collect_instances(project, creds, collector, project_defaults)
    elif not project:
        collector.record(
            "resolve_project",
            RuntimeError("no project id (set GOOGLE_CLOUD_PROJECT or configure ADC)"),
        )

    evidence = build_payload(
        project=project,
        project_source=proj["project_source"],
        collector=collector,
        results={"project_defaults": project_defaults, "instances": instances or []},
        summary=summarize(
            instances or [],
            project_defaults,
            api_readable=instances is not None,
            disks_readable=disks_readable,
        ),
    )

    filename = (
        f"gcp_compute_instance_configuration_{sanitize_for_filename(project or 'unknown')}.json"
    )
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        reason, code = collector.failure_report()
        report_failure(reason, code)
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
