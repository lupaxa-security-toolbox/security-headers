"""Shared fixtures for local HTTP servers and the TLS test certificate."""

from __future__ import annotations

import socket
import ssl
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from tests.server import LocalServer, Routes

_CERT = Path(__file__).resolve().parent / "fixtures" / "localhost.crt"
_RESERVED_PORTS: set[int] = set()


def _closed_loopback_port() -> int:
    """Bind a loopback port, close it, and reserve it so later servers cannot reuse it."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    sock.close()
    _RESERVED_PORTS.add(port)
    return port


@pytest.fixture
def serve() -> Iterator[Callable[..., LocalServer]]:
    """Start ``LocalServer`` instances and shut them down after the test."""
    servers: list[LocalServer] = []

    def factory(routes: Routes, tls: bool = False) -> LocalServer:
        for _ in range(32):
            server = LocalServer(routes, tls=tls)
            if server.port not in _RESERVED_PORTS:
                servers.append(server)
                return server
            server.close()
        raise RuntimeError("could not bind a local server outside reserved closed ports")

    yield factory
    for server in servers:
        server.close()


@pytest.fixture
def closed_port() -> Iterator[int]:
    """Return a loopback port that is not accepting connections."""
    port = _closed_loopback_port()
    try:
        yield port
    finally:
        _RESERVED_PORTS.discard(port)


@pytest.fixture(autouse=True)
def closed_default_ports(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Point transport default ports at closed loopback ports so tests never touch 80 or 443."""
    from lupaxa.security_headers import transport

    http_port = _closed_loopback_port()
    https_port = _closed_loopback_port()
    monkeypatch.setattr(transport, "HTTP_PORT", http_port)
    monkeypatch.setattr(transport, "HTTPS_PORT", https_port)
    try:
        yield
    finally:
        _RESERVED_PORTS.discard(http_port)
        _RESERVED_PORTS.discard(https_port)


@pytest.fixture
def trust_fixture(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make ``fetch.tls_context`` trust the fixture certificate when verifying."""
    from lupaxa.security_headers import fetch

    original = fetch.tls_context

    def trusting(verify: bool) -> ssl.SSLContext:
        context = original(verify)
        if verify:
            context.load_verify_locations(cafile=str(_CERT))
        return context

    monkeypatch.setattr(fetch, "tls_context", trusting)
