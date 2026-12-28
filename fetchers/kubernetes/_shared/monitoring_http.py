"""Short-lived, loopback-only access to Kubernetes monitoring services."""

import json
import os
import re
import selectors
import subprocess
import time
from contextlib import contextmanager

import requests


def validate_service(namespace, service, port):
    if any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", value)
        for value in (namespace, service)
    ):
        raise ValueError("Invalid monitoring service namespace/name")
    if not str(port).isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError("Invalid monitoring service port")


def wait_for_forward(process, timeout=30):
    """Read kubectl's allocated port without blocking past the startup deadline."""
    deadline = time.monotonic() + timeout
    output = b""
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while time.monotonic() < deadline:
            for key, _ in selector.select(
                min(0.5, max(0, deadline - time.monotonic()))
            ):
                chunk = os.read(key.fileobj.fileno(), 4096)
                if not chunk:
                    raise RuntimeError(
                        "kubectl port-forward exited: "
                        + output.decode(errors="replace")[-2000:]
                    )
                output = (output + chunk)[-8192:]
                match = re.search(rb"Forwarding from 127\.0\.0\.1:(\d+) ->", output)
                if match:
                    return int(match[1])
            if process.poll() is not None:
                raise RuntimeError(
                    "kubectl port-forward exited: "
                    + output.decode(errors="replace")[-2000:]
                )
    raise TimeoutError("kubectl port-forward did not start within the timeout")


def stop_forward(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
    if process.stdout is not None:
        process.stdout.close()


@contextmanager
def service_reader(context, namespace, service, port, transport, kubectl):
    """Yield a JSON GET function; close the tunnel on success and on failure."""
    validate_service(namespace, service, port)
    if transport not in ("port_forward", "proxy"):
        raise ValueError("http_transport must be port_forward or proxy")

    def valid_path(path):
        if not path.startswith("/") or path.startswith("//"):
            raise ValueError(
                "Monitoring GET path must be relative to the selected service"
            )

    if transport == "proxy":

        def read(path):
            valid_path(path)
            base = (
                f"/api/v1/namespaces/{namespace}/services/http:{service}:{port}/proxy"
            )
            return json.loads(kubectl(context, "get", "--raw", base + path))

        yield read
        return

    process = subprocess.Popen(
        [
            "kubectl",
            "--context",
            context,
            "--namespace",
            namespace,
            "port-forward",
            "--address",
            "127.0.0.1",
            "--pod-running-timeout=20s",
            "service/" + service,
            ":" + str(port),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    try:
        local_port = wait_for_forward(process)
        with requests.Session() as session:
            # Local requests must not go through an ambient HTTP proxy.
            session.trust_env = False

            def read(path):
                valid_path(path)
                if process.poll() is not None:
                    raise RuntimeError("kubectl port-forward stopped during collection")
                response = session.get(
                    f"http://127.0.0.1:{local_port}" + path,
                    timeout=30,
                    allow_redirects=False,
                )
                response.raise_for_status()
                if response.status_code != 200:
                    raise RuntimeError("Monitoring service did not return HTTP 200")
                return response.json()

            yield read
    finally:
        stop_forward(process)
