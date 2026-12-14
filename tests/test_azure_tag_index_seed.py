"""TagIndex.seed: Resources rows a fetcher already read answer the tag index as its own Resource Graph read would,
without that read; a container's lookup still reads. Synthetic rows, no network."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "azure" / "_shared"))

import resource_graph  # noqa: E402
import tag_index  # noqa: E402
from resource_exclusions import MISSING, ResourceScope  # noqa: E402
from tag_index import TagIndex  # noqa: E402

SUB_ID = "00000000-0000-0000-0000-00000000ABCD"
SUB = f"/subscriptions/{SUB_ID}"
RG = f"{SUB}/resourceGroups/RG-App"
RG_DATA = f"{SUB}/resourceGroups/rg-data"
VAULT = f"{RG}/providers/Microsoft.KeyVault/vaults/kv-Contoso"
KEY = f"{VAULT}/keys/key-1"  # a child Resources doesn't return: judged by its parent's tags
SERVER = f"{RG_DATA}/providers/Microsoft.Sql/servers/sql-contoso"
DATABASE = f"{SERVER}/databases/db-1"  # a child Resources returns, with its own (empty) tags
ACCOUNT = f"{RG_DATA}/providers/Microsoft.Storage/storageAccounts/stcontoso"
RULE = f"{RG}/providers/microsoft.alertsManagement/smartDetectorAlertRules/failure-anomalies"  # shaped like a record on its group
LOCK = f"{RG}/providers/Microsoft.Authorization/locks/no-delete"  # on its group, not in Resources

# Resources rows as Resource Graph returns them: ids as Azure spells them, tags an object, null or JSON text.
RESOURCES = [
    {"id": VAULT, "tags": {"Boundary": "FedRAMP", "Cost Center": "Shared"}, "location": "eastus"},
    {"id": SERVER, "tags": {"boundary": "fedramp", "Owner": "data"}, "location": "eastus2"},
    {"id": DATABASE, "tags": None, "location": "eastus2"},
    {"id": ACCOUNT, "tags": '{"Owner": "platform"}', "location": ""},
    {"id": RULE, "tags": {"Boundary": "FedRAMP"}, "location": "global"},
]
# ResourceContainers rows: the subscription and its groups. Group tags never pass down to what the group holds.
CONTAINERS = [
    {"id": SUB, "tags": None, "location": None},
    {"id": RG, "tags": {"Boundary": "FedRAMP", "Owner": "app"}, "location": "eastus"},
    {"id": RG_DATA, "tags": {}, "location": "eastus2"},
]
PROBES = [r["id"] for r in RESOURCES] + [KEY, LOCK, SUB, RG, RG_DATA, VAULT.upper(), f"{DATABASE}/", ACCOUNT.lower()]
PATTERNS = [
    (["tag:Boundary=FedRAMP"], []),
    ([], ["tag:Boundary=FedRAMP"]),
    (["tag:Owner"], ["location:eastus*"]),
    ([], ["location:eastus2"]),
    (["rg:rg-data"], ["tag:boundary", "rg:rg-app"]),
    ([], ["id:*/vaults/*"]),
    ([], ["rg:rg-app"]),
    (['tag:"Cost Center"=shared'], ["tag:Owner=*"]),
]


@pytest.fixture
def reads(monkeypatch):
    """The index's own read (Resources | union ResourceContainers, ids lowercased), counted."""
    sent = []

    def query_all(client, subscription_id, query):
        assert query == tag_index.QUERY
        sent.append(subscription_id)
        rows = [{**r, "id": r["id"].lower()} for r in RESOURCES + CONTAINERS]
        return {"rows": sorted(rows, key=lambda r: r["id"]), "pages": 1, "total_records": len(rows)}

    monkeypatch.setattr(tag_index, "_clients", [object()])
    monkeypatch.setattr(resource_graph, "query_all", query_all)
    return sent


def read_index():
    return TagIndex()


def seeded_index():
    index = TagIndex()
    index.seed(SUB_ID, [dict(r) for r in RESOURCES])
    return index


def test_a_seeded_index_answers_every_resource_lookup_as_the_read_does_without_reading(reads):
    read, seeded = read_index(), seeded_index()
    for rid in [p for p in PROBES if p not in (SUB, RG, RG_DATA)]:
        assert seeded.held(rid) == read.held(rid), rid
        assert seeded.tags_of(rid) == read.tags_of(rid), rid
        assert seeded.location_of(rid) == read.location_of(rid), rid
    assert reads == [SUB_ID.lower()]  # the read index's one read; the seeded one made none
    assert seeded.tags_of(KEY) == {"boundary": "FedRAMP", "cost center": "Shared"}
    assert seeded.tags_of(DATABASE) == {} and seeded.tags_of(ACCOUNT) == {"owner": "platform"}
    assert seeded.location_of(ACCOUNT) is None and seeded.held(LOCK) is False
    assert not seeded.failures


@pytest.mark.parametrize("container", [SUB, RG, RG_DATA])
def test_a_container_lookup_on_a_seeded_index_reads_the_subscription(reads, container):
    read, seeded = read_index(), seeded_index()
    assert seeded.tags_of(container) == read.tags_of(container)
    assert seeded.held(container) is read.held(container) is True
    assert reads == [SUB_ID.lower(), SUB_ID.lower()]
    assert all(seeded.tags_of(rid) == read.tags_of(rid) for rid in PROBES)
    assert len(reads) == 2  # read once, then held


def test_a_failed_container_read_on_a_seeded_index_fails_as_before(monkeypatch):
    def broken(subscription_id):
        raise RuntimeError("(AuthorizationFailed) Resource Graph read refused")

    index = TagIndex(broken)
    index.seed(SUB_ID, RESOURCES)
    assert index.tags_of(VAULT) == {"boundary": "FedRAMP", "cost center": "Shared"} and not index.failures
    assert index.tags_of(RG) is None and index.tags_of(VAULT) is None
    assert [op for op, _ in index.failures] == [tag_index.OPERATION.format(SUB_ID.lower())]


def test_seeding_keeps_an_earlier_read(reads):
    index = read_index()
    assert index.tags_of(RG) == {"boundary": "FedRAMP", "owner": "app"}
    index.seed(SUB_ID, [])
    assert index.tags_of(VAULT) == {"boundary": "FedRAMP", "cost center": "Shared"} and len(reads) == 1


def test_seeding_without_a_subscription_id_holds_nothing(reads):
    index = TagIndex()
    index.seed("", [dict(r) for r in RESOURCES])
    assert index._subscriptions == {} and not index._seeded
    assert index.tags_of(VAULT) == {"boundary": "FedRAMP", "cost center": "Shared"} and reads == [SUB_ID.lower()]


def test_seeding_one_subscription_leaves_another_to_its_read(reads):
    index = seeded_index()
    other = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg/providers/Microsoft.Web/sites/app"
    assert index.tags_of(other) is None
    assert reads == ["11111111-1111-1111-1111-111111111111"]


def _records(with_tags):
    """The Resources rows as a fetcher's records: with their own tags, or (like most adopters) without."""
    return [{"id": r["id"], "location": r["location"] or None, "resource_group": r["id"].split("/")[4],
             **({"tags": r["tags"] if isinstance(r["tags"], dict) else {}} if with_tags else {})}
            for r in RESOURCES]


def _judge(rules, with_tags):
    kept, excluded = rules.split(_records(with_tags), "resource",
                                 tags=(lambda r: r.get("tags", MISSING)) if with_tags else (lambda r: MISSING))
    return [r["id"] for r in kept], excluded, rules.summary(excluded, ("resource",), {"resources": len(kept)})


@pytest.mark.parametrize("with_tags", [True, False], ids=["record-tags", "no-record-tags"])
@pytest.mark.parametrize("exclusions, inclusions", PATTERNS)
def test_a_seeded_scope_judges_every_resource_as_the_read_scope_does(reads, exclusions, inclusions, with_tags):
    before = _judge(ResourceScope(exclusions, inclusions, index=read_index()), with_tags)
    read_count = len(reads)
    rules = ResourceScope(exclusions, inclusions, index=TagIndex())
    rules.seed_tag_index(SUB_ID, RESOURCES)
    assert _judge(rules, with_tags) == before
    assert len(reads) == read_count  # no read


def test_a_scope_no_tag_or_inclusion_can_ask_builds_no_index():
    rules = ResourceScope(["rg:rg-data", "location:eastus"], [])
    rules.seed_tag_index(SUB_ID, RESOURCES)
    assert rules._index is None
