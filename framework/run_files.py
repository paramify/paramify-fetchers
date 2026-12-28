"""Which files in a run directory are evidence, and how its bookkeeping is written.

A run directory holds evidence envelopes next to the engine's own bookkeeping.
Every reader of a run directory uses this rule, so a new bookkeeping file never
gets mistaken for evidence.
"""

from __future__ import annotations

import contextlib
import os
import secrets
import stat
from pathlib import Path

UPLOAD_STATE_FILE = "_upload_state.json"
UPLOAD_LOCK_FILE = "_upload.lock"

RESERVED_RUN_FILES: frozenset[str] = frozenset(
    {"_run_metadata.json", "upload_log.json", UPLOAD_STATE_FILE, UPLOAD_LOCK_FILE}
)


def is_evidence_file(path: Path) -> bool:
    """True for a `*.json` file that is not engine bookkeeping."""
    name = path.name
    return (
        name.endswith(".json")
        and not name.startswith("_")
        and name not in RESERVED_RUN_FILES
    )


def write_text_atomic(path: Path, text: str) -> None:
    """Write `text` to `path` so a reader (or a crash) never sees a half-written file.

    A new temp file in the same directory (same filesystem, so os.replace is
    atomic), flushed to disk, then renamed over `path`. A link at `path` is
    replaced, never written through. The mode is what a plain write would give:
    the existing file's, else the umask's.
    """
    mode = None
    try:
        existing = os.lstat(path).st_mode
        if stat.S_ISREG(existing):
            mode = stat.S_IMODE(existing) & 0o777
    except FileNotFoundError:
        pass
    tmp = path.with_name(f"{path.name}.{secrets.token_hex(8)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666 if mode is None else mode)
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None:
            # The umask may have narrowed it. Some mounts refuse chmod; the log matters more.
            with contextlib.suppress(OSError):
                os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
