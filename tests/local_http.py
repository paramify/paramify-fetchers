"""Run a fake API on a local port for the length of a test.

`serve_forever` looks for a shutdown request once per `poll_interval`, 0.5 s
by default, so every `shutdown()` waited up to half a second. Over the
function-scoped fake-API fixtures that was about a minute of a serial run.
"""

import socketserver
import threading
from contextlib import contextmanager
from typing import Iterator


@contextmanager
def serving(server: socketserver.TCPServer) -> Iterator[str]:
    """Serve `server` on a daemon thread and yield its base URL. Shut it down and close it on exit."""
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
