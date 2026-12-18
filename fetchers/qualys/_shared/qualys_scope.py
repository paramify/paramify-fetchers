"""Optional host, asset group and asset tag limits that every Qualys fetcher applies.

QUALYS_HOST_IDS, QUALYS_ASSET_GROUP_IDS, QUALYS_INCLUDE_TAGS and
QUALYS_EXCLUDE_TAGS are platform-wide config (see
fetchers/_categories/qualys.yaml). Unset, a fetcher reads everything its API
user can see. Each one set narrows the hosts read, and a host must pass every
limit that is set.

Qualys refuses tag_set_exclude without tag_set_include (code 1903). So an
exclusion on its own is applied here instead: the fetcher lists the hosts that
carry an excluded tag, which is an ordinary inclusion query, and drops those
host IDs from what it reads. That keeps a new host nobody has tagged yet in the
evidence, which an inclusion list of every in-boundary tag would not.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field, replace
from typing import Callable, Iterable, Optional

from qualys_client import QualysError

HOST_IDS_ENV = "QUALYS_HOST_IDS"
ASSET_GROUP_IDS_ENV = "QUALYS_ASSET_GROUP_IDS"
INCLUDE_TAGS_ENV = "QUALYS_INCLUDE_TAGS"
EXCLUDE_TAGS_ENV = "QUALYS_EXCLUDE_TAGS"
HOST_LIST_PATH = "/api/5.0/fo/asset/host/"
_IDS = re.compile(r"[1-9]\d*(?:-[1-9]\d*)?(?:,[1-9]\d*(?:-[1-9]\d*)?)*")


def parse_ids(raw: str) -> str:
    """`raw` unchanged when it is comma-separated positive IDs or ascending ranges; ValueError otherwise."""
    if raw and not _IDS.fullmatch(raw):
        raise ValueError("IDs must be comma-separated positive integers or ranges")
    for item in raw.split(",") if raw else []:
        if "-" in item and int(item.split("-")[0]) > int(item.split("-")[1]):
            raise ValueError("ID ranges must be ascending")
    return raw


def parse_tag_names(raw: str) -> str:
    """Comma-separated tag names, each trimmed; ValueError when one is empty."""
    if not raw:
        return ""
    names = [name.strip() for name in raw.split(",")]
    if not all(names):
        raise ValueError("tag names must be comma-separated and non-empty")
    return ",".join(names)


def name_set(raw: str) -> set[str]:
    """The tag names in a comma-separated list, for comparing with the tags a schedule targets."""
    return {name.strip() for name in raw.split(",") if name.strip()} if raw else set()


@dataclass(frozen=True)
class Scope:
    host_ids: str = ""
    asset_group_ids: str = ""
    include_tags: str = ""
    exclude_tags: str = ""
    #: Hosts carrying an excluded tag, found by `lookup_params()` when there is no include list.
    excluded_host_ids: frozenset[str] = field(default=frozenset(), compare=False)

    @classmethod
    def from_env(cls) -> "Scope":
        """The limits from the environment; a malformed one is a bad_config QualysError."""
        values = {}
        for name, env, parse in (("host_ids", HOST_IDS_ENV, parse_ids),
                                 ("asset_group_ids", ASSET_GROUP_IDS_ENV, parse_ids),
                                 ("include_tags", INCLUDE_TAGS_ENV, parse_tag_names),
                                 ("exclude_tags", EXCLUDE_TAGS_ENV, parse_tag_names)):
            raw = os.environ.get(env, "").strip()
            try:
                values[name] = parse(raw)
            except ValueError as e:
                raise QualysError(f"{env}: {e}", "bad_config", "configuration") from e
        return cls(**values)

    @property
    def limited(self) -> bool:
        return bool(self.host_ids or self.asset_group_ids or self.include_tags or self.exclude_tags)

    @property
    def excludes_by_lookup(self) -> bool:
        """An exclusion Qualys cannot take on its own, so the fetcher drops the excluded hosts itself."""
        return bool(self.exclude_tags and not self.include_tags)

    def lookup_params(self) -> dict[str, str]:
        """Host list parameters that find every host carrying an excluded tag."""
        return {"use_tags": "1", "tag_set_by": "name", "tag_include_selector": "any",
                "tag_set_include": self.exclude_tags}

    def with_exclusions(self, list_host_ids: "HostLister") -> "Scope":
        """This scope with the excluded hosts filled in, when Qualys cannot exclude them itself.

        `list_host_ids` takes host list parameters and yields the ID of each host Qualys returns for them.
        """
        if not self.excludes_by_lookup:
            return self
        return replace(self, excluded_host_ids=frozenset(
            host_id for host_id in list_host_ids(self.lookup_params()) if host_id))

    def keeps(self, host_id) -> bool:
        """False for a host the exclusion lookup found; the API applies every other limit."""
        return host_id not in self.excluded_host_ids

    def params(self, hosts: str = "ids", groups: str = "ag_ids") -> dict[str, str]:
        """API parameters for this scope, under the names the endpoint uses for host and group IDs."""
        params = {}
        if self.host_ids:
            params[hosts] = self.host_ids
        if self.asset_group_ids:
            params[groups] = self.asset_group_ids
        if self.include_tags:
            params.update(use_tags="1", tag_set_by="name", tag_include_selector="any",
                          tag_set_include=self.include_tags)
            if self.exclude_tags:
                params.update(tag_exclude_selector="any", tag_set_exclude=self.exclude_tags)
        return params

    def describe(self, drops_hosts: bool = True) -> dict:
        """The limits the fetcher applied, as the evidence records them; None means unlimited or not applied.

        `drops_hosts` False is a fetcher that never filters by host, so host_ids and the lookup count read None.
        """
        return {"host_ids": self.host_ids if drops_hosts and self.host_ids else None,
                "asset_group_ids": self.asset_group_ids or None,
                "include_tags": self.include_tags or None, "exclude_tags": self.exclude_tags or None,
                "hosts_excluded_by_tag": len(self.excluded_host_ids) if drops_hosts and self.excludes_by_lookup else None}


HostLister = Callable[[dict[str, str]], Iterable[Optional[str]]]
