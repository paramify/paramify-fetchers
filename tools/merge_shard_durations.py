#!/usr/bin/env python3
"""Merge the test durations that the shards of one run recorded into one file.

On main the deployed Python runs as shards, and each records only its own
tests (--store-shard-durations, tests/conftest.py). A module can be split over
shards, so its times add up; a slow test ran in one shard only.

Usage (see the test job in .github/workflows/ci.yml):
    gh run download <run-id> -p 'test-durations-*' -D /tmp/durations
    python tools/merge_shard_durations.py /tmp/durations/*/*.json > tests/shard_durations.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def merge(recorded: list[dict]) -> dict:
    modules: dict[str, float] = {}
    tests: dict[str, float] = {}
    for one in recorded:
        for module, seconds in one.get("modules", {}).items():
            modules[module] = modules.get(module, 0.0) + seconds
        for nodeid, seconds in one.get("tests", {}).items():
            tests[nodeid] = tests.get(nodeid, 0.0) + seconds
    return {
        "modules": {m: round(s, 2) for m, s in sorted(modules.items())},
        "tests": {t: round(s, 2) for t, s in sorted(tests.items())},
    }


def main(paths: list[str]) -> int:
    if not paths:
        print(__doc__, file=sys.stderr)
        return 2
    merged = merge([json.loads(Path(p).read_text(encoding="utf-8")) for p in paths])
    sys.stdout.write(json.dumps(merged, indent=1) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
