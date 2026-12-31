"""Loads an Elastic fetcher and runs its collect() against canned replies."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ELASTIC = Path(__file__).resolve().parent.parent / "fetchers" / "elastic"
sys.path.insert(0, str(ELASTIC / "_shared"))
import elastic_client  # noqa: E402

REFUSED = (403, "no privilege")


def load(name):
    spec = importlib.util.spec_from_file_location(f"elastic_{name}_under_test", ELASTIC / name / "fetcher.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeClient(elastic_client.ElasticClient):
    """`routes` maps a path to a body, to REFUSED, or to a function of the query parameters. No route is an error."""

    def __init__(self, routes, serverless=False):
        super().__init__("https://elastic.example.com", api_key="k")
        self.routes, self.serverless, self.asked = routes, serverless, []

    def get(self, path, **params):
        self.asked.append((path, params))
        reply = self.routes[path]
        reply = reply(params) if callable(reply) else reply
        if isinstance(reply, tuple):
            self.fail(f"GET {path}", f"HTTP {reply[0]}", reply[1], "not_authorized")
            return None
        return reply


def cluster(indices=(), streams=(), system=(), aliases=None):
    """A cluster state. Each data stream gets one backing index."""
    state = {n: {"state": "open", "system": n in system} for n in [*indices, *(f".ds-{s}-000001" for s in streams)]}
    return {"metadata": {"indices": state, "data_stream": {
        "data_stream": {s: {"system": s in system, "indices": [{"index_name": f".ds-{s}-000001"}]} for s in streams},
        "data_stream_aliases": {a: {"data_streams": s} for a, s in (aliases or {}).items()}}}}
