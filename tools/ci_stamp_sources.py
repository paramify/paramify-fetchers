#!/usr/bin/env python3
"""Give every tracked .py file an mtime made from its content. Run by ci.yml.

Python and pytest keep compiled modules in __pycache__ and use one again only
if its source has the same mtime and size as when it was compiled. A fresh
checkout gives every file the time of the checkout, so nothing a job cached in
an earlier run would ever be used: each test job compiled and assert-rewrote
the whole suite again, 10 to 20 seconds per job.

After this step a file's mtime depends only on its git blob id, so it is the
same in every checkout of the same content and different (to one chance in
500 million, at the same size) when the content changes. A cached .pyc of an
unchanged file is used as is; one of a changed file is out of date and is
compiled again, as it would be on a developer's machine.

The times fall between 2001 and 2017: in the past, so no tool sees a file
from the future, and within the 32 bits a .pyc keeps.

Usage, from the root of a clean checkout:
    python3 tools/ci_stamp_sources.py
Stdlib only, like tools/ci_plan.py: it runs before the install step.
"""

from __future__ import annotations

import os
import subprocess
import sys

EARLIEST = 1_000_000_000  # 2001-09-09
SPAN = 500_000_000  # about 16 years


def mtime_for(blob: str) -> int:
    """The mtime for a file whose git blob id is `blob`."""
    return EARLIEST + int(blob[:15], 16) % SPAN


def tracked_sources(root: str = ".") -> list[tuple[str, str]]:
    """(path, blob id) of every tracked .py file, from the index."""
    out = subprocess.run(
        ["git", "ls-files", "--stage", "-z", "--", "*.py"],
        cwd=root, check=True, capture_output=True, text=True,
    ).stdout
    entries = []
    for entry in out.split("\0"):
        if entry:
            meta, path = entry.split("\t", 1)
            entries.append((path, meta.split()[1]))
    return entries


def stamp(root: str = ".") -> int:
    count = 0
    for path, blob in tracked_sources(root):
        full = os.path.join(root, path)
        if os.path.isfile(full):
            when = mtime_for(blob)
            os.utime(full, (when, when))
            count += 1
    return count


def main() -> int:
    print(f"ci_stamp_sources: stamped {stamp()} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
