"""Port parsing, groups, exclusions, and service lookup."""

from __future__ import annotations

import socket
from collections.abc import Iterator
from types import MappingProxyType

import pytest

from lupaxa.port_scanner.exceptions import InvalidPortError
from lupaxa.port_scanner.ports import DEFAULT_PORTS, parse_ports, select_ports
from lupaxa.port_scanner.services import PORT_GROUPS, SERVICES, service_name, service_port

_BUILTIN_SERVICES = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    88: "kerberos",
    110: "pop3",
    111: "rpcbind",
    139: "netbios-ssn",
    143: "imap",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    587: "submission",
    631: "ipp",
    636: "ldaps",
    873: "rsync",
    993: "imaps",
    995: "pop3s",
    1433: "ms-sql-s",
    1521: "oracle",
    1883: "mqtt",
    2049: "nfs",
    2375: "docker",
    2376: "docker-tls",
    2379: "etcd",
    3000: "dev-http",
    3260: "iscsi",
    3306: "mysql",
    3389: "ms-wbt-server",
    4222: "nats",
    5000: "upnp",
    5432: "postgresql",
    5672: "amqp",
    5900: "vnc",
    5984: "couchdb",
    5985: "wsman",
    5986: "wsmans",
    6379: "redis",
    6443: "kubernetes-api",
    8000: "http-alt-8000",
    8008: "http-alt-8008",
    8080: "http-alt",
    8443: "https-alt",
    8883: "secure-mqtt",
    8888: "http-alt-8888",
    9042: "cassandra",
    9092: "kafka",
    9100: "jetdirect",
    9200: "elasticsearch",
    10250: "kubelet",
    11211: "memcached",
    15672: "rabbitmq-mgmt",
    27017: "mongodb",
}

_GROUP_PORTS = {
    "web": (80, 443, 3000, 5000, 8000, 8008, 8080, 8443, 8888),
    "remote-access": (22, 23, 3389, 5900, 5985, 5986),
    "databases": (1433, 1521, 3306, 5432, 5984, 6379, 9042, 9200, 11211, 27017),
    "mail": (25, 110, 143, 465, 587, 993, 995),
    "file-sharing": (21, 111, 139, 445, 873, 2049, 3260),
    "messaging": (1883, 4222, 5672, 8883, 9092, 15672),
    "containers": (2375, 2376, 2379, 6443, 10250),
}


@pytest.fixture(autouse=True)
def _clear_service_cache() -> Iterator[None]:
    cache_clear = getattr(service_name, "cache_clear", None)
    if cache_clear is not None:
        cache_clear()
    from lupaxa.port_scanner import services as services_module

    system_clear = getattr(getattr(services_module, "_system_tcp_services", None), "cache_clear", None)
    if system_clear is not None:
        system_clear()
    yield
    cache_clear = getattr(service_name, "cache_clear", None)
    if cache_clear is not None:
        cache_clear()
    system_clear = getattr(getattr(services_module, "_system_tcp_services", None), "cache_clear", None)
    if system_clear is not None:
        system_clear()


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ("80-82", (80, 81, 82)),
        ("80:82", (80, 81, 82)),
        ("443, 22,22", (22, 443)),
        (22, (22,)),
        (["ssh", 80, "HTTPS"], (22, 80, 443)),
        ("remote-access", (22, 23, 3389, 5900, 5985, 5986)),
    ],
    ids=["dash-range", "colon-range", "csv-dedup", "int", "names", "group"],
)
def test_parse(spec: object, expected: tuple[int, ...]) -> None:
    assert parse_ports(spec) == expected  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "spec",
    ["", "22,", "0", "65536", "90-80", "x1-5", "1-5x", "²", "9" * 5000, "no-such-service", "a\x00b", True, 1.5, []],
    ids=["empty", "trail-comma", "zero", "too-high", "reversed", "prefix", "suffix", "unicode-digit", "too-long", "unknown", "nul", "bool", "float", "empty-list"],
)
def test_invalid(spec: object) -> None:
    with pytest.raises(InvalidPortError):
        parse_ports(spec)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "spec",
    [None, b"80", bytearray(b"80"), {"80": 22}, [[80]], ["ssh", ["https"]], (item for item in ([80],))],
    ids=["none", "bytes", "bytearray", "mapping", "nested-list", "nested-item", "nested-gen"],
)
def test_malformed_parse(spec: object) -> None:
    with pytest.raises(InvalidPortError):
        parse_ports(spec)  # type: ignore[arg-type]


def test_parse_set_of_ints() -> None:
    assert parse_ports({80, 22}) == (22, 80)


def test_groups() -> None:
    assert DEFAULT_PORTS == "1-1024"
    assert len(parse_ports("1-1024")) == 1024 and len(parse_ports("all")) == 65535
    assert not set(SERVICES.values()) & set(PORT_GROUPS)
    assert len(set(SERVICES.values())) == len(SERVICES)
    assert all(port in SERVICES for name, ports in PORT_GROUPS.items() if name != "all" for port in ports)
    assert dict(SERVICES) == _BUILTIN_SERVICES
    assert tuple(PORT_GROUPS) == ("all", "common", "web", "remote-access", "databases", "mail", "file-sharing", "messaging", "containers")
    assert PORT_GROUPS["all"] == tuple(range(1, 65536))
    assert PORT_GROUPS["common"] == tuple(sorted(SERVICES))
    for name, ports in _GROUP_PORTS.items():
        assert PORT_GROUPS[name] == ports
        assert parse_ports(name) == ports
        assert parse_ports(name.upper()) == ports
    assert isinstance(SERVICES, MappingProxyType)
    assert isinstance(PORT_GROUPS, MappingProxyType)
    with pytest.raises(TypeError):
        SERVICES[22] = "ssh"  # type: ignore[index]
    with pytest.raises(TypeError):
        PORT_GROUPS["web"] = (80,)  # type: ignore[index]


def test_exclude() -> None:
    assert select_ports("20-23", "21,23") == (20, 22)
    with pytest.raises(InvalidPortError):
        select_ports("22", "ssh")
    assert select_ports("22") == (22,)
    assert select_ports("22", ()) == (22,)
    assert select_ports("22", []) == (22,)


@pytest.mark.parametrize(
    "exclude",
    [None, b"21", {"21": 21}, [[21]], True, ""],
    ids=["none", "bytes", "mapping", "nested", "bool", "empty"],
)
def test_malformed_select(exclude: object) -> None:
    with pytest.raises(InvalidPortError):
        select_ports("20-23", exclude)  # type: ignore[arg-type]


def test_select_rejects_malformed_spec() -> None:
    with pytest.raises(InvalidPortError):
        select_ports(b"22")  # type: ignore[arg-type]
    with pytest.raises(InvalidPortError):
        select_ports({"22": 22})  # type: ignore[arg-type]


def test_service_name_builtin_and_bounds() -> None:
    assert service_name(22) == "ssh"
    assert service_name(443) == "https"
    assert service_name(0) is None
    assert service_name(65536) is None
    assert service_name(-1) is None


def test_service_name_reads_system_services_file(monkeypatch: pytest.MonkeyPatch, tmp_path: object) -> None:
    from pathlib import Path

    path = Path(str(tmp_path)) / "services"
    path.write_text(
        "\n".join(
            [
                "# comment",
                "first-tcp      12345/tcp",
                "second-tcp     12345/tcp",
                "udp-only       12346/udp",
                "alias-svc      12347/tcp  alias",
                "",
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr("lupaxa.port_scanner.services._system_services_path", lambda: str(path))
    calls: list[int] = []

    def boom(port: int, protocol: str) -> str:
        calls.append(port)
        raise AssertionError("getservbyport should not run when the services file is readable")

    monkeypatch.setattr(socket, "getservbyport", boom)
    assert service_name(12345) == "first-tcp"
    assert service_name(12346) is None
    assert service_name(12347) == "alias-svc"
    assert calls == []


def test_service_name_uses_services_file_before_getservbyport(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(port: int, protocol: str) -> str:
        raise AssertionError("getservbyport should not run when the services file is readable")

    monkeypatch.setattr(socket, "getservbyport", boom)
    name = service_name(7)
    assert name is None or isinstance(name, str)
    if name is not None:
        assert name == name.lower()


def test_service_name_falls_back_to_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    def missing() -> str:
        raise OSError("unreadable")

    monkeypatch.setattr("lupaxa.port_scanner.services._system_services_path", missing)

    def fake_getservbyport(port: int, protocol: str) -> str:
        assert protocol == "tcp"
        if port == 12345:
            return "custom-svc"
        raise OSError("unknown")

    monkeypatch.setattr(socket, "getservbyport", fake_getservbyport)
    assert service_name(12345) == "custom-svc"
    assert service_name(12346) is None


def test_service_port_builtin_then_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    assert service_port("SSH") == 22
    assert service_port("https") == 443

    def fake_getservbyname(name: str, protocol: str) -> int:
        assert protocol == "tcp"
        if name == "custom-svc":
            return 12345
        raise OSError("unknown")

    monkeypatch.setattr(socket, "getservbyname", fake_getservbyname)
    assert service_port("Custom-Svc") == 12345
    assert service_port("no-such-service") is None
    assert service_port("not a name") is None
    assert service_port("web") is None
