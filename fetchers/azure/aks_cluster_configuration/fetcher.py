#!/usr/bin/env python3
"""
Azure Kubernetes Service cluster configuration — API server exposure, RBAC, monitoring

Ported from Prowler's prowler/providers/azure/services/aks/aks_service.py
(Apache-2.0), with ONE DELIBERATE DEPARTURE: Prowler drops any cluster whose
`kubernetes_version` is falsy. Every cluster the API returns is reported here — a
cluster mid-provision or in a failed state is exactly the one a reviewer needs to see.
"""

import base64
import binascii
import logging
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from azure_common import (  # noqa: E402
    NOT_REGISTERED,
    REGISTRATION_UNKNOWN,
    Collector,
    arm_client_kwargs,
    bad_read_scope_exit,
    build_payload,
    classify_failure_code,
    coverage_percentage,
    credential,
    failure_reason,
    model_attr,
    provider_registration_status,
    read_scope_ok,
    report_failure,
    resolve_subscription,
    resource_group_from_id,
    sanitize_for_filename,
    write_evidence,
)
from resource_exclusions import ResourceExclusions  # noqa: E402

logger = logging.getLogger("azure_aks_cluster_configuration")

# auto_upgrade_profile.upgrade_channel: "none" is the literal for "no automatic
# upgrades"; an absent field means the same thing.
UPGRADE_CHANNEL_NONE = "none"
# auto_upgrade_profile.node_os_upgrade_channel values that replace node images (or apply security patches to them)
# on their own. Unmanaged leaves node images alone but lets the node OS's own updater install security updates, such
# as Ubuntu's nightly unattended upgrades with no automatic reboot; None installs nothing.
NODE_OS_AUTO_UPGRADE_CHANNELS = frozenset({"securitypatch", "nodeimage"})
NODE_OS_UNMANAGED_CHANNEL = "unmanaged"
KINDS = ("cluster",)
APPROVED_ANCHORS_ENV = "AZURE_AKS_APPROVED_TRUST_ANCHORS"
_FINGERPRINT = re.compile(r"^[0-9a-f]{64}$")
_PEM_BLOCK = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)


# --- projection: the only code that touches an azure-mgmt model ---

def project_agent_pool_profile(profile) -> dict:
    """Read a `ManagedClusterAgentPoolProfile`; Prowler keeps only name + public IP."""
    return {
        "name": model_attr(profile, "name"),
        "enable_node_public_ip": model_attr(profile, "enable_node_public_ip"),
        "mode": model_attr(profile, "mode"),
        "count": model_attr(profile, "count"),
        "vm_size": model_attr(profile, "vm_size"),
        "os_type": model_attr(profile, "os_type"),
        "os_sku": model_attr(profile, "os_sku"),
        "os_disk_type": model_attr(profile, "os_disk_type"),
        "enable_encryption_at_host": model_attr(profile, "enable_encryption_at_host"),
        "enable_auto_scaling": model_attr(profile, "enable_auto_scaling"),
        "min_count": model_attr(profile, "min_count"),
        "orchestrator_version": model_attr(profile, "orchestrator_version"),
        "vnet_subnet_id": model_attr(profile, "vnet_subnet_id"),
        # Node security: FIPS image, the node image build, and the pool's security profile
        # (Trusted Launch flags and SSH access). Each is left None when Azure omits it, so a
        # FIPS claim reads "unknown", never a false "not FIPS", when the field was not returned.
        "enable_fips": model_attr(profile, "enable_fips"),
        "node_image_version": model_attr(profile, "node_image_version"),
        "security_profile": project_agent_pool_security_profile(model_attr(profile, "security_profile")),
    }


def project_agent_pool_security_profile(security_profile) -> dict:
    """Read an `AgentPoolSecurityProfile`: Trusted Launch (secure boot, vTPM) and SSH access."""
    return {
        "enable_secure_boot": model_attr(security_profile, "enable_secure_boot"),
        "enable_vtpm": model_attr(security_profile, "enable_vtpm"),
        "ssh_access": model_attr(security_profile, "ssh_access"),
    }


def project_managed_cluster(cluster) -> dict:
    """Read a `ManagedCluster` model's attributes into a flat snake_case dict.

    The Defender and Azure Monitor readings are three and two optional hops deep: a
    cluster that never enabled either omits the whole subtree. `network_policy` and
    `upgrade_channel` are enums, which `model_attr` unwraps to their wire strings.
    """
    network_profile = model_attr(cluster, "network_profile")
    api_server_access = model_attr(cluster, "api_server_access_profile")
    auto_upgrade = model_attr(cluster, "auto_upgrade_profile")
    security_profile = model_attr(cluster, "security_profile")
    defender = model_attr(security_profile, "defender")
    aad_profile = model_attr(cluster, "aad_profile")

    return {
        "id": model_attr(cluster, "id"),
        "name": model_attr(cluster, "name"),
        "location": model_attr(cluster, "location"),
        "provisioning_state": model_attr(cluster, "provisioning_state"),
        "sku_tier": model_attr(model_attr(cluster, "sku"), "tier"),
        # --- API server exposure ---
        "public_fqdn": model_attr(cluster, "fqdn"),
        "private_fqdn": model_attr(cluster, "private_fqdn"),
        "public_network_access": model_attr(cluster, "public_network_access"),
        "enable_private_cluster": model_attr(api_server_access, "enable_private_cluster"),
        "authorized_ip_ranges": model_attr(api_server_access, "authorized_ip_ranges"),
        "disable_run_command": model_attr(api_server_access, "disable_run_command"),
        # --- authorization ---
        "rbac_enabled": model_attr(cluster, "enable_rbac"),
        "azure_rbac_enabled": model_attr(aad_profile, "enable_azure_rbac"),
        "entra_managed_identity": model_attr(aad_profile, "managed"),
        "local_accounts_disabled": model_attr(cluster, "disable_local_accounts"),
        "workload_identity_enabled": model_attr(
            model_attr(security_profile, "workload_identity"), "enabled"
        ),
        "custom_ca_trust_certificates": model_attr(security_profile, "custom_ca_trust_certificates"),
        # Azure returned no securityProfile at all, so an empty certificate list can't be told from an unread one.
        "security_profile_present": security_profile is not None,
        "oidc_issuer_enabled": model_attr(
            model_attr(cluster, "oidc_issuer_profile"), "enabled"
        ),
        # --- network ---
        "network_policy": model_attr(network_profile, "network_policy"),
        "network_plugin": model_attr(network_profile, "network_plugin"),
        "outbound_type": model_attr(network_profile, "outbound_type"),
        # --- patching ---
        "kubernetes_version": model_attr(cluster, "kubernetes_version"),
        "current_kubernetes_version": model_attr(cluster, "current_kubernetes_version"),
        "auto_upgrade_channel": model_attr(auto_upgrade, "upgrade_channel"),
        "node_os_upgrade_channel": model_attr(auto_upgrade, "node_os_upgrade_channel"),
        # --- monitoring ---
        "defender_enabled": model_attr(
            model_attr(defender, "security_monitoring"), "enabled"
        ),
        "defender_log_analytics_workspace_id": model_attr(
            defender, "log_analytics_workspace_resource_id"
        ),
        "azure_monitor_enabled": model_attr(
            model_attr(model_attr(cluster, "azure_monitor_profile"), "metrics"), "enabled"
        ),
        # --- node estate + at-rest key ---
        "disk_encryption_set_id": model_attr(cluster, "disk_encryption_set_id"),
        "node_resource_group": model_attr(cluster, "node_resource_group"),
        "agent_pool_profiles": [
            project_agent_pool_profile(profile)
            for profile in (model_attr(cluster, "agent_pool_profiles") or [])
        ],
    }


# --- pure transforms (dicts in, evidence records out) ---

def agent_pool_record(profile: dict) -> dict:
    """Normalize one projected agent pool, coercing the optional `enable_*` flags."""
    return {
        "name": profile.get("name"),
        "enable_node_public_ip": bool(profile.get("enable_node_public_ip") or False),
        "mode": profile.get("mode"),
        "count": profile.get("count"),
        "vm_size": profile.get("vm_size"),
        "os_type": profile.get("os_type"),
        "os_sku": profile.get("os_sku"),
        "os_disk_type": profile.get("os_disk_type"),
        "enable_encryption_at_host": bool(profile.get("enable_encryption_at_host") or False),
        "enable_auto_scaling": bool(profile.get("enable_auto_scaling") or False),
        "min_count": profile.get("min_count"),
        "orchestrator_version": profile.get("orchestrator_version"),
        "vnet_subnet_id": profile.get("vnet_subnet_id"),
        # Tri-state on purpose (see project_agent_pool_profile): True, False, or None for not returned.
        "enable_fips": _tri_state(profile.get("enable_fips")),
        "node_image_version": profile.get("node_image_version"),
        "secure_boot_enabled": _tri_state((profile.get("security_profile") or {}).get("enable_secure_boot")),
        "vtpm_enabled": _tri_state((profile.get("security_profile") or {}).get("enable_vtpm")),
        # "Disabled" or "LocalUser" (the AKS enum); None when the pool predates the field.
        "ssh_access": (profile.get("security_profile") or {}).get("ssh_access"),
    }


def _tri_state(value):
    """A boolean Azure returned, or None when it returned nothing: never coerce unknown to False.

    A string is read by its text ("true"/"false"), never by truthiness: bool("false") is True.
    """
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        text = value.strip().lower()
        return True if text in ("true", "1", "yes") else False if text in ("false", "0", "no") else None
    return bool(value)


def certificate_blocks(value) -> list[bytes]:
    """The certificates in one customCATrustCertificates entry: PEM text, its base64, or DER; each as bytes."""
    data = value if isinstance(value, (bytes, bytearray)) else str(value or "").encode()
    data = bytes(data)
    if b"-----BEGIN" not in data:
        try:
            decoded = base64.b64decode(data, validate=True)
        except (binascii.Error, ValueError):
            decoded = None
        if decoded:
            data = decoded
    blocks = _PEM_BLOCK.findall(data)
    return blocks or ([data] if data.strip() else [])


def trust_anchor(data: bytes, now: datetime) -> dict:
    """A trusted CA certificate's SHA-256 fingerprint, subject, issuer and expiry. Certificates are public; an
    unreadable one keeps only the fingerprint of its bytes, so it can still be approved or flagged."""
    # Lazy, but outside the try: a missing package fails the run instead of reading as an unreadable certificate.
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    try:
        cert = (x509.load_pem_x509_certificate(data) if data.lstrip().startswith(b"-----BEGIN")
                else x509.load_der_x509_certificate(data))
    except Exception:  # noqa: BLE001 — unreadable: identified by its bytes, judged unknown
        from hashlib import sha256
        return {"sha256": sha256(data).hexdigest(), "readable": False, "subject": None, "issuer": None,
                "not_after": None, "expired": None, "is_ca": None}
    try:
        is_ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        is_ca = None
    not_after = cert.not_valid_after_utc
    return {"sha256": cert.fingerprint(hashes.SHA256()).hex(), "readable": True,
            "subject": cert.subject.rfc4514_string(), "issuer": cert.issuer.rfc4514_string(),
            "not_after": not_after.strftime("%Y-%m-%dT%H:%M:%SZ"), "expired": not_after < now, "is_ca": is_ca}


def parse_approved_anchors(value: str | None) -> tuple[set[str] | None, list[str]]:
    """SHA-256 fingerprints, hex with or without colons, any case; `none` alone approves no custom CA at all.
    None when unset. Returns (set, invalid entries)."""
    items = [v.strip() for v in (value or "").split(",") if v.strip()]
    if not items:
        return None, []
    if [i.lower() for i in items] == ["none"]:
        return set(), []
    approved, invalid = set(), []
    for item in items:
        fp = item.replace(":", "").lower()
        (approved.add(fp) if _FINGERPRINT.match(fp) else invalid.append(item))
    return approved, invalid


def cluster_record(cluster: dict) -> dict:
    """Normalize one projected managed cluster into an evidence record.

    Optional booleans are coerced with `bool(x or False)`: Azure omits a false-y field
    rather than returning `false`, and a regex asserting `false` would not match `null`.
    """
    resource_id = cluster.get("id")
    agent_pools = [agent_pool_record(p) for p in (cluster.get("agent_pool_profiles") or [])]
    now = datetime.now(timezone.utc)
    anchors = [trust_anchor(b, now) for v in (cluster.get("custom_ca_trust_certificates") or [])
               for b in certificate_blocks(v)]
    authorized_ip_ranges = cluster.get("authorized_ip_ranges") or []
    private_fqdn = cluster.get("private_fqdn")
    upgrade_channel = cluster.get("auto_upgrade_channel")

    return {
        "id": resource_id,
        "name": cluster.get("name"),
        "location": cluster.get("location"),
        "resource_group": resource_group_from_id(resource_id),
        "provisioning_state": cluster.get("provisioning_state"),
        "sku_tier": cluster.get("sku_tier"),
        # SDK-projected values before normalization, not the raw HTTP response.
        # None means no value was supplied, not explicit false or an empty list.
        "configuration_observations": {
            key: cluster.get(key)
            for key in ("rbac_enabled", "local_accounts_disabled",
                        "enable_private_cluster", "authorized_ip_ranges")
        },
        # --- API server exposure ---
        "public_fqdn": cluster.get("public_fqdn"),
        "private_fqdn": private_fqdn,
        "public_network_access": cluster.get("public_network_access"),
        "private_cluster": bool(cluster.get("enable_private_cluster") or False),
        "authorized_ip_ranges": authorized_ip_ranges,
        # A private cluster has no public API endpoint, so it needs no IP allow-list;
        # either one restricts who can reach the API server.
        "api_server_access_restricted": bool(
            authorized_ip_ranges or cluster.get("enable_private_cluster")
        ),
        "run_command_disabled": bool(cluster.get("disable_run_command") or False),
        # --- authorization ---
        "rbac_enabled": bool(cluster.get("rbac_enabled") or False),
        "azure_rbac_enabled": bool(cluster.get("azure_rbac_enabled") or False),
        "entra_managed_identity": bool(cluster.get("entra_managed_identity") or False),
        "local_accounts_disabled": bool(cluster.get("local_accounts_disabled") or False),
        "workload_identity_enabled": bool(cluster.get("workload_identity_enabled") or False),
        "oidc_issuer_enabled": bool(cluster.get("oidc_issuer_enabled") or False),
        # --- trust anchors AKS adds to every Linux node's trust store (securityProfile.customCATrustCertificates) ---
        "custom_ca_trust_anchors": anchors,
        # False when Azure returned no securityProfile: the empty list above is then unverified, not zero custom CAs.
        "custom_ca_trust_read": cluster.get("security_profile_present") is True,
        # --- network ---
        "network_policy": cluster.get("network_policy"),
        "network_policy_enabled": bool(cluster.get("network_policy")),
        "network_plugin": cluster.get("network_plugin"),
        "outbound_type": cluster.get("outbound_type"),
        # --- patching ---
        "kubernetes_version": cluster.get("kubernetes_version"),
        "current_kubernetes_version": cluster.get("current_kubernetes_version"),
        "auto_upgrade_channel": upgrade_channel,
        # Absent and the literal "none" both mean no automatic upgrades.
        "auto_upgrade_enabled": bool(upgrade_channel)
        and str(upgrade_channel).lower() != UPGRADE_CHANNEL_NONE,
        "node_os_upgrade_channel": cluster.get("node_os_upgrade_channel"),
        # --- monitoring ---
        "defender_enabled": bool(cluster.get("defender_enabled") or False),
        "defender_log_analytics_workspace_id": cluster.get(
            "defender_log_analytics_workspace_id"
        ),
        "azure_monitor_enabled": bool(cluster.get("azure_monitor_enabled") or False),
        # --- node estate ---
        "disk_encryption_set_id": cluster.get("disk_encryption_set_id"),
        "node_resource_group": cluster.get("node_resource_group"),
        "agent_pool_profiles": agent_pools,
        # Prowler's aks_clusters_created_with_private_nodes reading: any pool handing
        # its nodes a public IP puts them on the Internet.
        "node_public_ip_pools": [p["name"] for p in agent_pools if p["enable_node_public_ip"]],
    }


EXPECTED_POOLS_ENV = "AZURE_AKS_EXPECTED_AUTOSCALING_POOLS"
_POOL = re.compile(r"^[a-z][a-z0-9]{0,11}$")
_CLUSTER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$")


def parse_expected_pools(value: str | None) -> tuple[list[dict] | None, list[str]]:
    """`pool` or `cluster/pool` entries; None when unset. A bound entry is checked only in that cluster, an unbound one
    in every in-scope cluster, because pool names are unique only within a cluster."""
    if not (value or "").strip():
        return None, []
    expected, invalid = [], []
    for entry in (e.strip() for e in (value or "").split(",")):
        if not entry:
            continue
        cluster, _, pool = entry.rpartition("/")
        pool = pool.lower()
        if _POOL.match(pool) and (not cluster or _CLUSTER.match(cluster)):
            expected.append({"cluster": cluster or None, "pool": pool})
        else:
            invalid.append(entry)
    return expected, invalid


def expected_pool_checks(clusters: list[dict], expected: list[dict]) -> list[dict]:
    """Each expected pool in each cluster it applies to: present, autoscaling, and its node count. A pool at zero
    nodes stays expected and is judged like any other; a bound cluster that wasn't found leaves its pools missing."""
    out = []
    for c in clusters:
        name = (c.get("name") or "").lower()
        pools = {(p.get("name") or "").lower(): p for p in c["agent_pool_profiles"]}
        for e in expected:
            if e["cluster"] is not None and e["cluster"].lower() != name:
                continue
            p = pools.get(e["pool"])
            out.append({"cluster": c.get("name"), "pool": e["pool"], "cluster_found": True, "present": p is not None,
                        "autoscaling": p["enable_auto_scaling"] if p else None, "node_count": p.get("count") if p else None,
                        "min_count": p.get("min_count") if p else None})
    names = {(c.get("name") or "").lower() for c in clusters}
    out += [{"cluster": e["cluster"], "pool": e["pool"], "cluster_found": False, "present": False, "autoscaling": None,
             "node_count": None, "min_count": None}
            for e in expected if e["cluster"] is not None and e["cluster"].lower() not in names]
    return out


def summarize_expected_pools(clusters: list[dict] | None, expected: list[dict] | None) -> dict:
    keys = ("expected_autoscaling_pools", "expected_autoscaling_pools_missing", "expected_autoscaling_pools_missing_names",
            "expected_autoscaling_pools_not_autoscaling", "expected_autoscaling_pools_not_autoscaling_names",
            "expected_autoscaling_pools_at_zero_nodes", "all_expected_pools_autoscaling")
    if clusters is None or expected is None:
        return dict.fromkeys(keys)
    checks = expected_pool_checks(clusters, expected)
    missing = sorted(f"{k['cluster']}/{k['pool']}" for k in checks if not k["present"])
    off = sorted(f"{k['cluster']}/{k['pool']}" for k in checks if k["present"] and not k["autoscaling"])
    return dict(zip(keys, (len(checks), len(missing), missing, len(off), off,
                           sum(1 for k in checks if k["present"] and k["node_count"] == 0),
                           bool(checks) and not missing and not off)))


def summarize_trust_anchors(clusters: list[dict] | None, approved: set[str] | None) -> dict:
    """Custom CA trust anchors across the clusters; approval fields are null while no approved list is set."""
    if clusters is None:
        return dict.fromkeys(("clusters_with_custom_ca_trust", "custom_ca_trust_anchors",
                              "custom_ca_trust_anchors_unreadable", "custom_ca_trust_anchors_expired",
                              "approved_trust_anchors_set", "custom_ca_trust_anchors_unapproved",
                              "clusters_with_unapproved_trust_anchor", "clusters_with_unverified_trust_anchor"))
    anchors = {a["sha256"]: a for c in clusters for a in c.get("custom_ca_trust_anchors") or []}
    judged = approved is not None
    # A certificate that can't be parsed is not judged either way: it is unverified, counted on its own. So is a
    # cluster with no securityProfile, whose custom CA list couldn't be confirmed empty.
    unapproved = lambda a: a["readable"] and a["sha256"] not in approved  # noqa: E731
    return {
        "clusters_with_custom_ca_trust": sum(1 for c in clusters if c.get("custom_ca_trust_anchors")),
        "custom_ca_trust_anchors": len(anchors),
        "custom_ca_trust_anchors_unreadable": sum(1 for a in anchors.values() if not a["readable"]),
        "custom_ca_trust_anchors_expired": sum(1 for a in anchors.values() if a["expired"]),
        "approved_trust_anchors_set": judged,
        "custom_ca_trust_anchors_unapproved": sorted(fp for fp, a in anchors.items() if unapproved(a))
        if judged else None,
        "clusters_with_unapproved_trust_anchor": sum(
            1 for c in clusters if any(unapproved(a) for a in c.get("custom_ca_trust_anchors") or [])
        ) if judged else None,
        "clusters_with_unverified_trust_anchor": sum(
            1 for c in clusters if c.get("custom_ca_trust_read") is not True
            or any(not a["readable"] for a in c.get("custom_ca_trust_anchors") or [])),
    }


def summarize(clusters: list[dict] | None, expected_pools: list[dict] | None = None,
              approved_anchors: set[str] | None = None) -> dict:
    """Coverage counts across the cluster estate, one per Prowler AKS check.

    `clusters` None means the list could not be read: every count is null, never 0.
    """
    if clusters is None:
        return dict.fromkeys(summarize([], []))
    total = len(clusters)
    private = sum(1 for c in clusters if c["private_cluster"])
    restricted = sum(1 for c in clusters if c["api_server_access_restricted"])
    return {
        "total_clusters": total,
        "private_clusters": private,
        "private_cluster_percentage": coverage_percentage(private, total),
        "api_server_access_restricted_clusters": restricted,
        "api_server_access_restricted_percentage": coverage_percentage(restricted, total),
        "clusters_with_authorized_ip_ranges": sum(
            1 for c in clusters if c["authorized_ip_ranges"]
        ),
        "rbac_enabled_clusters": sum(1 for c in clusters if c["rbac_enabled"]),
        "azure_rbac_enabled_clusters": sum(1 for c in clusters if c["azure_rbac_enabled"]),
        "local_accounts_disabled_clusters": sum(
            1 for c in clusters if c["local_accounts_disabled"]
        ),
        "workload_identity_clusters": sum(
            1 for c in clusters if c["workload_identity_enabled"]
        ),
        "network_policy_clusters": sum(1 for c in clusters if c["network_policy_enabled"]),
        "auto_upgrade_clusters": sum(1 for c in clusters if c["auto_upgrade_enabled"]),
        "defender_enabled_clusters": sum(1 for c in clusters if c["defender_enabled"]),
        "azure_monitor_enabled_clusters": sum(
            1 for c in clusters if c["azure_monitor_enabled"]
        ),
        "clusters_with_public_node_ips": sum(1 for c in clusters if c["node_public_ip_pools"]),
        "total_agent_pools": sum(len(c["agent_pool_profiles"]) for c in clusters),
        "autoscaling_agent_pools": sum(1 for c in clusters for p in c["agent_pool_profiles"] if p.get("enable_auto_scaling") is True),
        # SecurityPatch and NodeImage update node images automatically. Unmanaged is counted apart: the node OS may
        # still install its own updates, which this count must not read as "no patching".
        "node_os_auto_upgrade_clusters": sum(
            1 for c in clusters if str(c.get("node_os_upgrade_channel") or "").lower() in NODE_OS_AUTO_UPGRADE_CHANNELS
        ),
        "node_os_unmanaged_clusters": sum(
            1 for c in clusters if str(c.get("node_os_upgrade_channel") or "").lower() == NODE_OS_UNMANAGED_CHANNEL
        ),
        "node_os_upgrade_channel_unknown_clusters": sum(1 for c in clusters if c.get("node_os_upgrade_channel") is None),
        **summarize_node_security([p for c in clusters for p in c["agent_pool_profiles"]]),
        # Sorted unique: the version spread at a glance, and a byte-stable payload.
        "kubernetes_versions": sorted(
            {c["kubernetes_version"] for c in clusters if c["kubernetes_version"]}
        ),
        **summarize_expected_pools(clusters, expected_pools),
        **summarize_trust_anchors(clusters, approved_anchors),
    }


def summarize_node_security(pools: list[dict]) -> dict:
    """Node pool FIPS, Trusted Launch and SSH posture. Unknown pools are counted apart, never as failing."""
    def count(key, value):
        return sum(1 for p in pools if p.get(key) is value)

    total = len(pools)
    fips_unknown = count("enable_fips", None)
    ssh = [p.get("ssh_access") for p in pools]
    return {
        "fips_enabled_agent_pools": count("enable_fips", True),
        "fips_disabled_agent_pools": count("enable_fips", False),
        "fips_unknown_agent_pools": fips_unknown,
        # All pools FIPS, judged only when every pool answered; None while any pool is unknown, and None when there
        # are no pools, since there is nothing to judge (as the description and CHANGELOG say).
        "all_agent_pools_fips": None if fips_unknown or total == 0 else count("enable_fips", True) == total,
        "secure_boot_enabled_agent_pools": count("secure_boot_enabled", True),
        "vtpm_enabled_agent_pools": count("vtpm_enabled", True),
        "trusted_launch_unknown_agent_pools": sum(
            1 for p in pools if p.get("secure_boot_enabled") is None and p.get("vtpm_enabled") is None),
        "ssh_disabled_agent_pools": sum(1 for v in ssh if isinstance(v, str) and v.lower() == "disabled"),
        "ssh_local_user_agent_pools": sum(1 for v in ssh if isinstance(v, str) and v.lower() == "localuser"),
        "ssh_access_unknown_agent_pools": sum(1 for v in ssh if v is None),
        # Sorted unique node image builds across the estate: a spread here means pools on old images.
        "node_image_versions": sorted({p["node_image_version"] for p in pools if p.get("node_image_version")}),
    }


# --- collection (lazy azure imports) ---

def collect_clusters(subscription_id, cred, collector: Collector) -> list[dict] | None:
    """One subscription-wide managed_clusters.list().

    The list response carries the whole projection (no per-cluster GET needed) and is an
    ItemPaged, so the SDK follows nextLink. The SDK import lives inside the guarded
    factory so a missing azure-mgmt-containerservice becomes a recorded failure
    (classified `internal_error`) with evidence plus a status file, not a traceback.
    """

    def _client():
        from azure.mgmt.containerservice import ContainerServiceClient  # lazy

        return ContainerServiceClient(credential=cred, subscription_id=subscription_id, **arm_client_kwargs())

    client = collector.guard("containerservice.ContainerServiceClient (init)", _client)
    if client is None:
        return None

    clusters = collector.guard(
        "containerservice.managed_clusters.list",
        lambda: [
            cluster_record(project_managed_cluster(c)) for c in client.managed_clusters.list()
        ],
    )
    return None if clusters is None else sorted(clusters, key=lambda r: r.get("id") or "")


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    # The azure-* SDKs log every request and response header at INFO, which would bury
    # this fetcher's lines in the runner's stderr tail. Warnings still come through.
    logging.getLogger("azure").setLevel(logging.WARNING)
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    collector = Collector(logger)

    if not read_scope_ok(collector):
        return bad_read_scope_exit(collector, output_dir, "azure_aks_cluster_configuration")
    sub = resolve_subscription(collector)
    subscription_id = sub["subscription_id"]
    cred = collector.guard("azure.identity.DefaultAzureCredential", credential)

    clusters: list[dict] | None = None
    expected_pools, invalid_pools = parse_expected_pools(os.environ.get(EXPECTED_POOLS_ENV))
    approved_anchors, invalid_anchors = parse_approved_anchors(os.environ.get(APPROVED_ANCHORS_ENV))
    if invalid_anchors:
        collector.record(f"config {APPROVED_ANCHORS_ENV}", ValueError(
            f"invalid setting {APPROVED_ANCHORS_ENV}: {', '.join(invalid_anchors)} not a SHA-256 fingerprint"))
    if invalid_pools:
        collector.record(f"config {EXPECTED_POOLS_ENV}", ValueError(
            f"invalid setting {EXPECTED_POOLS_ENV}: {', '.join(invalid_pools)} not pool or cluster/pool"))
    exclusions = ResourceExclusions.from_env()
    excluded: list[dict] = []
    registration = REGISTRATION_UNKNOWN
    if subscription_id and cred is not None:
        # Asked BEFORE the list call, so a zero-cluster result is legible: Azure
        # returns an empty list rather than an error for an unregistered provider.
        registration = provider_registration_status(
            collector, subscription_id, cred, "Microsoft.ContainerService"
        )
        if registration == NOT_REGISTERED:
            logger.warning(
                "Microsoft.ContainerService is not registered on subscription %s — no "
                "AKS in use; reporting status not_registered",
                subscription_id,
            )
        clusters = collect_clusters(subscription_id, cred, collector)
        if clusters is not None:
            clusters, excluded = exclusions.split(clusters, "cluster")
    elif not subscription_id:
        collector.record(
            "resolve_subscription",
            RuntimeError(
                "no subscription id (set AZURE_SUBSCRIPTION_ID or configure an "
                "ambient Azure credential that can list subscriptions)"
            ),
        )

    exclusions.record_invalid(collector)
    listed = clusters is not None
    if not listed:
        exclusions.mark_unread()
    exclusions.warn_unmatched(logger)
    clusters = clusters or []

    evidence = build_payload(
        subscription_id=subscription_id,
        subscription_source=sub["subscription_source"],
        collector=collector,
        results={
            "clusters": clusters,
            "provider_registration_status": registration,
            "excluded": excluded,
            "expected_autoscaling_pools": expected_pool_checks(clusters, expected_pools) if listed and expected_pools is not None else None,
        },
        summary={
            **summarize(clusters if listed else None, expected_pools, approved_anchors),
            "provider_registration_status": registration,
            **exclusions.summary(excluded, KINDS, {"clusters": len(clusters) if listed else None}),
        },
    )

    filename = (
        f"azure_aks_cluster_configuration_"
        f"{sanitize_for_filename(subscription_id or 'unknown')}.json"
    )
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        report_failure(
            failure_reason(collector.failures), classify_failure_code(collector.failures)
        )
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
