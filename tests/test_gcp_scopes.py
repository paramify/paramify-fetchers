"""Every GCP fetcher asks for OAuth scopes that the API methods it calls accept, by Google's own API descriptions.

A service account token carries exactly the scopes asked for, and an API refuses a token whose scopes its method does
not list (ACCESS_TOKEN_SCOPE_INSUFFICIENT). cloud-platform.read-only is listed by few methods, so each fetcher that
calls one outside that set names its scopes in SCOPES. The discovery fetchers prove theirs in their own tests
(gcp_fake.assert_clean); this covers the client-library fetchers, whose method ids are written out here.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

GCP = Path(__file__).resolve().parent.parent / "fetchers" / "gcp"
AUTH = "https://www.googleapis.com/auth/"
READ_ONLY = AUTH + "cloud-platform.read-only"

# fetcher -> (api, version, the method ids it calls)
CLIENT_LIBRARY_FETCHERS = {
    "api_keys_inventory": [("apikeys", "v2", ["apikeys.projects.locations.keys.list"])],
    "bigquery_dataset_configuration": [("bigquery", "v2", ["bigquery.datasets.list", "bigquery.datasets.get"])],
    "cloud_logging_configuration": [
        ("logging", "v2", ["logging.projects.sinks.list", "logging.folders.sinks.list", "logging.organizations.sinks.list",
                           "logging.projects.locations.buckets.list", "logging.projects.getSettings",
                           "logging.projects.metrics.list"]),
        ("monitoring", "v3", ["monitoring.projects.alertPolicies.list", "monitoring.projects.notificationChannels.list"]),
        ("cloudresourcemanager", "v3", ["cloudresourcemanager.projects.get", "cloudresourcemanager.folders.get"]),
    ],
    "cloud_sql_backup_configuration": [("sqladmin", "v1beta4", ["sql.instances.list", "sql.backupRuns.list"])],
    "cloud_sql_encryption_status": [("sqladmin", "v1beta4", ["sql.instances.list"])],
    "cloud_sql_network_configuration": [("sqladmin", "v1beta4", ["sql.instances.list", "sql.users.list"])],
    "cloud_storage_encryption_status": [("storage", "v1", ["storage.buckets.list"])],
    "compute_instance_configuration": [("compute", "v1", [
        "compute.projects.get", "compute.instances.aggregatedList", "compute.disks.aggregatedList", "compute.images.get"])],
    "dns_configuration": [("dns", "v1", ["dns.managedZones.list", "dns.policies.list"])],
    "firewall_rules": [("compute", "v1", [
        "compute.firewalls.list", "compute.networks.list", "compute.networks.getEffectiveFirewalls",
        "compute.networkFirewallPolicies.aggregatedList"])],
    "gke_cluster_configuration": [("container", "v1", ["container.projects.locations.clusters.list"])],
    "iam_custom_roles": [
        ("iam", "v1", ["iam.projects.roles.list", "iam.organizations.roles.list"]),
        ("cloudresourcemanager", "v3", ["cloudresourcemanager.projects.get", "cloudresourcemanager.folders.get"]),
    ],
    "iam_policy_bindings": [("cloudresourcemanager", "v3", [
        "cloudresourcemanager.projects.get", "cloudresourcemanager.projects.getIamPolicy",
        "cloudresourcemanager.folders.get", "cloudresourcemanager.folders.getIamPolicy",
        "cloudresourcemanager.organizations.get", "cloudresourcemanager.organizations.getIamPolicy"])],
    "iam_service_accounts": [
        ("iam", "v1", ["iam.projects.serviceAccounts.list", "iam.projects.serviceAccounts.keys.list",
                       "iam.projects.serviceAccounts.getIamPolicy"]),
        ("cloudresourcemanager", "v3", ["cloudresourcemanager.projects.getIamPolicy"]),
    ],
    "kms_key_configuration": [("cloudkms", "v1", [
        "cloudkms.projects.locations.list", "cloudkms.projects.locations.keyRings.list",
        "cloudkms.projects.locations.keyRings.getIamPolicy", "cloudkms.projects.locations.keyRings.cryptoKeys.list",
        "cloudkms.projects.locations.keyRings.cryptoKeys.getIamPolicy",
        "cloudkms.projects.locations.keyRings.cryptoKeys.cryptoKeyVersions.list"])],
    "load_balancer_tls_configuration": [("compute", "v1", [
        "compute.sslPolicies.aggregatedList", "compute.targetHttpsProxies.aggregatedList", "compute.targetSslProxies.list",
        "compute.targetHttpProxies.aggregatedList", "compute.urlMaps.aggregatedList",
        "compute.forwardingRules.aggregatedList", "compute.globalForwardingRules.list",
        "compute.sslCertificates.aggregatedList", "compute.backendServices.aggregatedList",
        "compute.networkEndpointGroups.aggregatedList"])],
    "persistent_disk_encryption_status": [("compute", "v1", ["compute.disks.aggregatedList", "compute.snapshots.list"])],
    "secret_manager_configuration": [("secretmanager", "v1", [
        "secretmanager.projects.secrets.list", "secretmanager.projects.secrets.versions.list",
        "secretmanager.projects.secrets.getIamPolicy"])],
    "vpc_network_configuration": [("compute", "v1", [
        "compute.networks.list", "compute.subnetworks.aggregatedList", "compute.routes.list",
        "compute.vpnTunnels.aggregatedList", "compute.vpnGateways.aggregatedList",
        "compute.targetVpnGateways.aggregatedList", "compute.routers.aggregatedList",
        "compute.interconnectAttachments.aggregatedList"])],
}


def scopes_of(short_name: str) -> list[str]:
    """The fetcher's SCOPES list, read from its source; cloud-platform.read-only when it has none."""
    source = (GCP / short_name / "fetcher.py").read_text()
    block = re.search(r"^SCOPES = \[(.*?)\]", source, re.M | re.S)
    if not block:
        return [READ_ONLY]
    names = {"CLOUD_PLATFORM_SCOPE": AUTH + "cloud-platform"}
    found = re.findall(r'"(https://[^"]+)"|\b([A-Z_]+_SCOPE)\b', block.group(1))
    return [url or names[name] for url, name in found]


def test_every_gcp_fetcher_is_covered_here_or_by_the_fake():
    """A fetcher is either a client-library one listed above, or a discovery one whose test calls assert_clean()."""
    tests_dir = Path(__file__).resolve().parent
    missing = []
    for fetcher in sorted(p.parent.name for p in GCP.glob("*/fetcher.py")):
        if fetcher in CLIENT_LIBRARY_FETCHERS:
            continue
        test = tests_dir / f"test_gcp_{fetcher}.py"
        if not (test.exists() and "assert_clean(" in test.read_text()):
            missing.append(fetcher)
    assert not missing, f"no scope check for: {missing}"


@pytest.mark.parametrize("fetcher", sorted(CLIENT_LIBRARY_FETCHERS))
def test_the_fetchers_scopes_are_accepted_by_every_method_it_calls(fetcher):
    pytest.importorskip("googleapiclient", reason="needs the gcp extra: pip install -e '.[gcp]'")
    from tests.gcp_fake import _methods

    asked = set(scopes_of(fetcher))
    refused = []
    for api, version, method_ids in CLIENT_LIBRARY_FETCHERS[fetcher]:
        described = _methods(api, version)
        for method_id in method_ids:
            assert method_id in described, f"{api} {version} has no method {method_id}"
            if not asked & set(described[method_id].get("scopes", [])):
                refused.append(f"{method_id} accepts {sorted(described[method_id].get('scopes', []))}")
    assert not refused, f"{fetcher} asks for {sorted(asked)}, which these methods don't accept: {refused}"


@pytest.mark.parametrize("fetcher", sorted(CLIENT_LIBRARY_FETCHERS))
def test_the_method_list_names_every_api_the_fetcher_imports(fetcher):
    """Keeps the table honest: a client library the fetcher imports must have its API in the list above."""
    source = (GCP / fetcher / "fetcher.py").read_text()
    apis = {api for api, _version, _ids in CLIENT_LIBRARY_FETCHERS[fetcher]}
    imports = {
        "compute_v1": "compute", "container_v1": "container", "iam_admin_v1": "iam", "resourcemanager_v3": "cloudresourcemanager",
        "logging_v2": "logging", "monitoring_v3": "monitoring", "api_keys_v2": "apikeys", "secretmanager": "secretmanager",
        "bigquery": "bigquery", "storage": "storage", "kms": "cloudkms",
    }
    used = {api for name, api in imports.items() if re.search(rf"from google\.cloud import [^\n]*\b{name}\b", source)}
    used |= {api for api in re.findall(r'(?:build|rest_service)\(\s*"([a-z]+)"', source)}
    assert used <= apis, f"{fetcher} uses {sorted(used - apis)}, which the scope table does not list"
