"""Shared fixtures. The autouse DNS fake keeps tests off the network."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Iterator

import pytest

from lupaxa.port_scanner import targets


@pytest.fixture
def open_port() -> Iterator[int]:
    """Yield a listening TCP port on 127.0.0.1."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(128)
    try:
        yield sock.getsockname()[1]
    finally:
        sock.close()


@pytest.fixture
def closed_port() -> Iterator[int]:
    """Yield a port that was bound and then closed, so nothing is listening."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    yield port


@pytest.fixture
def open_port6() -> Iterator[int]:
    """Yield a listening TCP port on ::1, or skip if IPv6 bind fails."""
    sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    try:
        sock.bind(("::1", 0))
        sock.listen(128)
    except OSError:
        sock.close()
        pytest.skip("IPv6 loopback bind failed")
    try:
        yield sock.getsockname()[1]
    finally:
        sock.close()


class DnsMap(dict[str, list[str]]):
    """Hostname table plus the real ``_lookup`` saved before the fake is installed."""

    real_lookup: object


@pytest.fixture(autouse=True)
def dns(monkeypatch: pytest.MonkeyPatch) -> Iterator[DnsMap]:
    """Fake ``targets._lookup`` from a dict; unknown names raise ``gaierror``."""
    table = DnsMap()
    table.real_lookup = targets._lookup

    def fake_lookup(hostname: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        try:
            addresses = table[hostname]
        except KeyError:
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known") from None
        return [ipaddress.ip_address(address) for address in addresses]

    monkeypatch.setattr(targets, "_lookup", fake_lookup)
    yield table
