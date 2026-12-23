"""The practice run: the real TUI on a made-up company, in a process of its own.

Nothing of the user's is in reach: the process starts in a temporary workspace with a short list of environment
variables, every fetcher in that workspace is a stub, and Paramify is answered in `pretend`. See
docs/superpowers/specs/2026-12-23-tui-practice-run-design.md.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, Mapping, Optional

SET_UP_MINE = 10  # the exit code that says: now open the real thing

_KEPT = ("PATH", "HOME", "USER", "SHELL", "TERM", "COLORTERM", "TERM_PROGRAM", "TERM_PROGRAM_VERSION", "TMPDIR", "TZ", "LANG",
         "NO_COLOR", "PARAMIFY_TUI_THEME", "SYSTEMROOT")


def clean_env(env: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    """What the practice process may know of this one: the terminal and the language, no credential or setting."""
    env = os.environ if env is None else env
    out = {k: v for k, v in env.items() if k in _KEPT or k.startswith(("LC_", "TEXTUAL_"))}
    # The code runs from here, but the process starts in the temporary workspace.
    out["PYTHONPATH"] = str(Path(__file__).resolve().parents[3])
    out["PARAMIFY_ASK_CLAUDE"] = "0"  # it would send the made-up error to a real account
    return out


def start(source: Path) -> bool:
    """Practise with the catalog of the checkout at `source`. True when the user wants to set up their own next."""
    with tempfile.TemporaryDirectory(prefix="paramify-practice-") as where:
        code = subprocess.run([sys.executable, "-m", "framework.tui.practice", str(Path(source).resolve())],
                              cwd=where, env=clean_env()).returncode
    if code not in (0, SET_UP_MINE):
        raise SystemExit(code)  # it crashed, and its report is on screen
    return code == SET_UP_MINE
