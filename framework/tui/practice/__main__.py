"""The practice process: python -m framework.tui.practice SOURCE, in an empty directory. Started by practice.start()."""

from __future__ import annotations

import socket
import sys
from pathlib import Path
from typing import Any

import dotenv.main

from framework import api
from framework.tui import app as tui_app
from framework.tui.app import FetcherApp
from framework.tui.practice import pretend, workspace
from framework.tui.practice.coach import PracticeScreen


def no_network() -> None:
    """The last guard: whatever gets past the stand-ins finds no network. The event loop's own socket pair still works."""
    def refuse(*_a: Any, **_k: Any) -> Any:
        raise OSError(pretend.NOT_HERE)

    for name in ("getaddrinfo", "gethostbyname", "gethostbyname_ex", "create_connection"):
        setattr(socket, name, refuse)
    for name in ("connect", "connect_ex", "sendto", "sendmsg"):
        real = getattr(socket.socket, name)
        setattr(socket.socket, name, lambda self, *a, _real=real: _real(self, *a) if self.family == socket.AF_UNIX else refuse())


class PracticeApp(FetcherApp):
    CSS_PATH = Path(tui_app.__file__).with_name("styles") / "index.tcss"  # Textual looks next to this file

    def enter_workspace(self, path: Any) -> None:
        self.load_manifest(path)
        self.push_screen(PracticeScreen())


def main() -> None:
    root = Path.cwd().resolve()
    # Every load_dotenv() reads this file; by default it would walk up from the code and find the user's.
    dotenv.main.find_dotenv = lambda *_a, **_k: str(root / ".env")
    no_network()
    print("Getting the practice run ready…", flush=True)
    manifest = workspace.build(root, Path(sys.argv[1]))
    for name, answer in pretend.answers(root).items():
        setattr(api, name, answer)
    app = PracticeApp(manifest_path=str(manifest), root_override=str(root))
    app.run()
    sys.exit(app.return_code or 0)


if __name__ == "__main__":
    main()
