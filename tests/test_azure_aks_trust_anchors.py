"""aks_cluster_configuration 0.8.0: custom CA trust certificates AKS adds to node trust stores. No network.

Certificates are generated here, self-signed, with placeholder names.
"""
from __future__ import annotations

import base64
import importlib.util
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace as NS

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "azure" / "_shared"))
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "_lib"))
spec = importlib.util.spec_from_file_location(
    "aks_trust_under_test", REPO_ROOT / "fetchers" / "azure" / "aks_cluster_configuration" / "fetcher.py")
aks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(aks)

NOW = datetime.now(timezone.utc)


def ca(name, days=365, is_ca=True):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(NOW - timedelta(days=400)).not_valid_after(NOW + timedelta(days=days)))
    if is_ca is not None:
        builder = builder.add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    cert = builder.sign(key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.PEM), cert.fingerprint(hashes.SHA256()).hex()


ROOT_PEM, ROOT_FP = ca("Example Root CA")
OLD_PEM, OLD_FP = ca("Example Old CA", days=-1)
PROXY_PEM, PROXY_FP = ca("Example Proxy CA")


def record(*entries, name="aks-1"):
    cluster = NS(id=f"/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-example/providers/"
                    f"Microsoft.ContainerService/managedClusters/{name}", name=name, location="regionwest",
                 security_profile=NS(custom_ca_trust_certificates=list(entries)), agent_pool_profiles=[])
    return aks.cluster_record(aks.project_managed_cluster(cluster))


@pytest.mark.parametrize("entry", [ROOT_PEM, base64.b64encode(ROOT_PEM), base64.b64encode(ROOT_PEM).decode(),
                                   bytearray(ROOT_PEM), ROOT_PEM.decode()],
                         ids=["pem_bytes", "base64_bytes", "base64_str", "pem_bytearray", "pem_str"])
def test_each_entry_shape_reads_as_the_same_anchor(entry):
    [anchor] = record(entry)["custom_ca_trust_anchors"]
    assert anchor["sha256"] == ROOT_FP and anchor["readable"] is True
    assert anchor["subject"] == "CN=Example Root CA" and anchor["issuer"] == "CN=Example Root CA"
    assert anchor["is_ca"] is True and anchor["expired"] is False


def test_one_entry_with_several_pem_blocks_gives_one_anchor_each():
    anchors = record(ROOT_PEM + b"\n" + PROXY_PEM)["custom_ca_trust_anchors"]
    assert [a["sha256"] for a in anchors] == [ROOT_FP, PROXY_FP]


def test_unreadable_certificate_is_kept_by_the_hash_of_its_bytes():
    [anchor] = record(b"not a certificate")["custom_ca_trust_anchors"]
    assert anchor["readable"] is False and len(anchor["sha256"]) == 64
    assert anchor["subject"] is None and anchor["expired"] is None


def test_no_custom_ca_reads_as_an_empty_list():
    rec = record()
    assert (rec["custom_ca_trust_anchors"], rec["custom_ca_trust_read"]) == ([], True)


def without_security_profile(name, missing):
    """A cluster whose ARM response has no securityProfile: the attribute absent, or present as null."""
    fields = dict(id=f"/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-example/providers/"
                     f"Microsoft.ContainerService/managedClusters/{name}", name=name, location="regionwest",
                  agent_pool_profiles=[])
    if not missing:
        fields["security_profile"] = None
    return aks.cluster_record(aks.project_managed_cluster(NS(**fields)))


@pytest.mark.parametrize("missing", [True, False], ids=["absent", "null"])
def test_a_cluster_without_a_security_profile_is_unverified(missing):
    rec = without_security_profile("aks-1", missing)
    assert (rec["custom_ca_trust_anchors"], rec["custom_ca_trust_read"]) == ([], False)
    none, _ = aks.parse_approved_anchors("none")
    s = aks.summarize([rec], None, none)
    # Zero custom CAs can't be confirmed, so the cluster fails the verifiability check rather than passing both.
    assert s["clusters_with_unverified_trust_anchor"] == 1
    assert (s["clusters_with_unapproved_trust_anchor"], s["clusters_with_custom_ca_trust"]) == (0, 0)


def test_a_readable_profile_with_no_custom_ca_stays_verified():
    none, _ = aks.parse_approved_anchors("none")
    s = aks.summarize([record(name="aks-1"), without_security_profile("aks-2", True)], None, none)
    assert (s["clusters_with_unverified_trust_anchor"], s["clusters_with_unapproved_trust_anchor"]) == (1, 0)
    assert aks.summarize([record(name="aks-1")], None, none)["clusters_with_unverified_trust_anchor"] == 0


@pytest.mark.parametrize("value, approved, invalid", [
    (None, None, []), ("  ", None, []),
    (f"{ROOT_FP.upper()}, {':'.join(PROXY_FP[i:i + 2] for i in range(0, 64, 2))}", {ROOT_FP, PROXY_FP}, []),
    (f"{ROOT_FP},abc,", {ROOT_FP}, ["abc"]),
    ("none", set(), []), (" NONE ", set(), []), (",", None, []),
    (f"none,{ROOT_FP}", {ROOT_FP}, ["none"]),
], ids=["unset", "blank", "upper_and_colons", "invalid_entry", "none", "none_padded", "comma_only", "none_with_fp"])
def test_approved_fingerprints_accept_case_and_colons(value, approved, invalid):
    assert aks.parse_approved_anchors(value) == (approved, invalid)


def test_summary_counts_and_approval():
    clusters = [record(ROOT_PEM, OLD_PEM, name="aks-1"), record(ROOT_PEM, name="aks-2"),
                record(PROXY_PEM, name="aks-3"), record(name="aks-4")]
    s = aks.summarize(clusters, None, {ROOT_FP, OLD_FP})
    assert (s["clusters_with_custom_ca_trust"], s["custom_ca_trust_anchors"]) == (3, 3)
    assert (s["custom_ca_trust_anchors_expired"], s["custom_ca_trust_anchors_unreadable"]) == (1, 0)
    assert s["approved_trust_anchors_set"] is True
    assert s["custom_ca_trust_anchors_unapproved"] == [PROXY_FP]
    assert s["clusters_with_unapproved_trust_anchor"] == 1
    assert s["clusters_with_unverified_trust_anchor"] == 0


def test_without_an_approved_list_the_approval_fields_are_null():
    s = aks.summarize([record(PROXY_PEM)])
    assert s["approved_trust_anchors_set"] is False
    assert (s["custom_ca_trust_anchors_unapproved"], s["clusters_with_unapproved_trust_anchor"]) == (None, None)
    assert s["custom_ca_trust_anchors"] == 1


def test_unread_cluster_list_leaves_every_trust_field_null():
    s = aks.summarize(None)
    assert all(s[k] is None for k in ("clusters_with_custom_ca_trust", "custom_ca_trust_anchors",
                                      "approved_trust_anchors_set", "clusters_with_unapproved_trust_anchor"))


def test_no_custom_anchors_and_an_approved_list_is_zero_unapproved():
    s = aks.summarize([record(name="aks-1")], None, {ROOT_FP})
    assert (s["clusters_with_custom_ca_trust"], s["clusters_with_unapproved_trust_anchor"]) == (0, 0)
    assert s["custom_ca_trust_anchors_unapproved"] == []


def test_approving_none_passes_only_clusters_with_no_custom_ca():
    none, _ = aks.parse_approved_anchors("none")
    clean = aks.summarize([record(name="aks-1"), record(name="aks-2")], None, none)
    assert clean["approved_trust_anchors_set"] is True
    assert (clean["clusters_with_unapproved_trust_anchor"], clean["custom_ca_trust_anchors_unapproved"]) == (0, [])
    found = aks.summarize([record(name="aks-1"), record(PROXY_PEM, name="aks-2")], None, none)
    assert (found["clusters_with_unapproved_trust_anchor"], found["custom_ca_trust_anchors_unapproved"]) == (1, [PROXY_FP])


def test_an_unreadable_certificate_is_unverified_not_unapproved():
    s = aks.summarize([record(b"not a certificate", name="aks-1"), record(name="aks-2")], None, set())
    assert s["custom_ca_trust_anchors_unreadable"] == 1 and s["clusters_with_unverified_trust_anchor"] == 1
    assert (s["clusters_with_unapproved_trust_anchor"], s["custom_ca_trust_anchors_unapproved"]) == (0, [])
