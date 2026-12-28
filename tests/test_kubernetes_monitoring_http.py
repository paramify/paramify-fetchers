"""Monitoring transport startup, loopback scope, and cleanup on every exit path."""

import importlib.util
import io
import os
from pathlib import Path
from types import SimpleNamespace

import pytest
import requests

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "monitoring_http_test", ROOT / "fetchers/kubernetes/_shared/monitoring_http.py"
)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class Process:
    def __init__(self):
        self.stdout = io.BytesIO()
        self.exited = False
        self.terminated = False
        self.killed = False

    def poll(self):
        return 0 if self.exited else None

    def terminate(self):
        self.terminated = self.exited = True

    def wait(self, timeout):
        return 0

    def kill(self):
        self.killed = self.exited = True


class Session:
    def __init__(self, fail=False):
        self.trust_env = True
        self.calls = []
        self.fail = fail

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if self.fail:
            raise requests.HTTPError("service unavailable")
        return SimpleNamespace(
            status_code=200,
            raise_for_status=lambda: None,
            json=lambda: {"status": "success"},
        )


def setup_forward(monkeypatch, fail=False):
    process, session, commands = Process(), Session(fail), []

    def popen(command, **kwargs):
        commands.append((command, kwargs))
        return process

    monkeypatch.setattr(m.subprocess, "Popen", popen)
    monkeypatch.setattr(m, "wait_for_forward", lambda process: 41234)
    monkeypatch.setattr(m.requests, "Session", lambda: session)
    return process, session, commands


def test_loopback_ephemeral_forward_and_cleanup(monkeypatch):
    process, session, commands = setup_forward(monkeypatch)
    with m.service_reader(
        "ctx", "loki", "loki-gateway", 80, "port_forward", None
    ) as read:
        assert read("/prometheus/api/v1/rules")["status"] == "success"
        assert not process.terminated
    command = commands[0][0]
    assert command[:5] == ["kubectl", "--context", "ctx", "--namespace", "loki"]
    assert command[-2:] == ["service/loki-gateway", ":80"]
    assert command[command.index("--address") + 1] == "127.0.0.1"
    assert session.trust_env is False
    assert session.calls[0][0] == "http://127.0.0.1:41234/prometheus/api/v1/rules"
    assert session.calls[0][1]["allow_redirects"] is False
    assert process.terminated and process.stdout.closed


def test_forward_stops_when_http_read_fails(monkeypatch):
    process, _, _ = setup_forward(monkeypatch, fail=True)
    with pytest.raises(requests.HTTPError):
        with m.service_reader(
            "ctx", "loki", "loki-gateway", 80, "port_forward", None
        ) as read:
            read("/rules")
    assert process.terminated and process.stdout.closed


def test_forward_stops_when_startup_fails(monkeypatch):
    process, _, _ = setup_forward(monkeypatch)

    def fail(process):
        raise TimeoutError("startup timed out")

    monkeypatch.setattr(m, "wait_for_forward", fail)
    with pytest.raises(TimeoutError):
        with m.service_reader("ctx", "loki", "loki-gateway", 80, "port_forward", None):
            pass
    assert process.terminated and process.stdout.closed


def test_cleanup_kills_an_unresponsive_forward():
    process = Process()
    calls = []

    def wait(timeout):
        calls.append(timeout)
        if len(calls) == 1:
            raise m.subprocess.TimeoutExpired("kubectl", timeout)
        return 0

    process.wait = wait
    m.stop_forward(process)
    assert process.killed and process.stdout.closed
    assert calls == [5, 5]


def test_actual_forward_banner_parser_uses_reported_random_port():
    read_fd, write_fd = os.pipe()
    stream = os.fdopen(read_fd, "rb")
    try:
        os.write(write_fd, b"Forwarding from 127.0.0.1:43123 -> 8080\n")
        process = SimpleNamespace(stdout=stream, poll=lambda: None)
        assert m.wait_for_forward(process, timeout=1) == 43123
    finally:
        stream.close()
        os.close(write_fd)


def test_exited_forward_reports_error_instead_of_hanging():
    read_fd, write_fd = os.pipe()
    os.close(write_fd)
    stream = os.fdopen(read_fd, "rb")
    try:
        with pytest.raises(RuntimeError, match="exited"):
            m.wait_for_forward(
                SimpleNamespace(stdout=stream, poll=lambda: 1), timeout=1
            )
    finally:
        stream.close()


def test_proxy_compatibility_and_path_restriction():
    calls = []

    def kubectl(context, *args):
        calls.append((context, args))
        return '{"status":"success"}'

    with m.service_reader("ctx", "loki", "loki-gateway", 80, "proxy", kubectl) as read:
        assert read("/rules")["status"] == "success"
        with pytest.raises(ValueError):
            read("//external.invalid/rules")
    assert calls == [
        (
            "ctx",
            (
                "get",
                "--raw",
                "/api/v1/namespaces/loki/services/http:loki-gateway:80/proxy/rules",
            ),
        )
    ]


@pytest.mark.parametrize("transport", ["invalid", ""])
def test_invalid_transport_does_not_start_a_process(transport):
    with pytest.raises(ValueError, match="http_transport"):
        with m.service_reader("ctx", "loki", "loki-gateway", 80, transport, None):
            pass
