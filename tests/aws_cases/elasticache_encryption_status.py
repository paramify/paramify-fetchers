from tests.aws_parity import case, on

SINCE_BASH = "the nodes of a replication group are not counted beside it; a list that was not read is null, and so are the totals"

CLUSTERS, GROUPS = ("elasticache", "describe_cache_clusters"), ("elasticache", "describe_replication_groups")
ON = {"AtRestEncryptionEnabled": True, "TransitEncryptionEnabled": True, "AuthTokenEnabled": True}
OFF = {"AtRestEncryptionEnabled": False, "TransitEncryptionEnabled": False, "AuthTokenEnabled": False}


def node(ident: str, **extra) -> dict:
    return {"CacheClusterId": ident, "Engine": "redis", "CacheClusterStatus": "available", **extra}


def group(ident: str, **extra) -> dict:
    return {"ReplicationGroupId": ident, "Status": "available", **extra}


CASES = {
    "empty": case(on(*CLUSTERS, {"CacheClusters": []}), on(*GROUPS, {"ReplicationGroups": []})),
    "populated": case(
        on(*CLUSTERS, {"CacheClusters": [node("zeta", **ON), node("alpha", **OFF)]},
           {"CacheClusters": [node("at-rest-only", AtRestEncryptionEnabled=True), node("café", **ON)]}),
        on(*GROUPS, {"ReplicationGroups": [group("g2", **ON), group("g1", **OFF)]},
           {"ReplicationGroups": [group("transit-only", TransitEncryptionEnabled=True, AuthTokenEnabled=True)]})),
    "nodes_of_a_group": case(on(*CLUSTERS, {"CacheClusters": [node("g-001", ReplicationGroupId="g", **ON), node("g-002", ReplicationGroupId="g", **ON),
                                                              node("single", **OFF)]}), on(*GROUPS, {"ReplicationGroups": [group("g", **ON)]})),
    "two_of_three": case(on(*CLUSTERS, {"CacheClusters": [node("a", **ON), node("b", **ON)]}),
                         on(*GROUPS, {"ReplicationGroups": [group("g", **OFF)]})),
    "missing_fields": case(on(*CLUSTERS, {"CacheClusters": [{}, node("", **ON), {"CacheClusterId": "x", "Engine": ""}]}),
                           on(*GROUPS, {"ReplicationGroups": [{}, group("", **ON), {"ReplicationGroupId": "y", "Status": ""}]})),
    "no_lists": case(on(*CLUSTERS), on(*GROUPS)),
    "clusters_denied": case(on(*CLUSTERS, error="AccessDenied"), on(*GROUPS, {"ReplicationGroups": [group("g", **ON)]})),
    "groups_throttled": case(on(*CLUSTERS, {"CacheClusters": [node("a", **ON)]}), on(*GROUPS, error="Throttling")),
    "both_denied": case(on(*CLUSTERS, error="AccessDenied"), on(*GROUPS, error="AccessDenied")),
    "second_page_fails": case(on(*CLUSTERS, {"CacheClusters": [node("a", **ON)]}, error="Throttling", on_page=1),
                              on(*GROUPS, {"ReplicationGroups": [group("g", **ON)]})),
}
