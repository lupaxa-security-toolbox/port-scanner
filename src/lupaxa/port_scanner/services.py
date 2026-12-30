"""Built-in service table, named port groups, and service lookup."""

from __future__ import annotations

import functools
import os
import re
import socket
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType

_NAME_RE = re.compile(r"[a-z0-9][a-z0-9._+-]{0,63}")
_PORT_RE = re.compile(r"[0-9]{1,5}")

_SERVICES: dict[int, str] = {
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

SERVICES: Mapping[int, str] = MappingProxyType(_SERVICES)

_PORT_GROUPS: dict[str, tuple[int, ...]] = {
    "all": tuple(range(1, 65536)),
    "common": tuple(sorted(_SERVICES)),
    "web": (80, 443, 3000, 5000, 8000, 8008, 8080, 8443, 8888),
    "remote-access": (22, 23, 3389, 5900, 5985, 5986),
    "databases": (1433, 1521, 3306, 5432, 5984, 6379, 9042, 9200, 11211, 27017),
    "mail": (25, 110, 143, 465, 587, 993, 995),
    "file-sharing": (21, 111, 139, 445, 873, 2049, 3260),
    "messaging": (1883, 4222, 5672, 8883, 9092, 15672),
    "containers": (2375, 2376, 2379, 6443, 10250),
}

PORT_GROUPS: Mapping[str, tuple[int, ...]] = MappingProxyType(_PORT_GROUPS)

_SERVICE_PORTS: dict[str, int] = {name: port for port, name in _SERVICES.items()}


def _valid_port(port: object) -> bool:
    return isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535


@functools.cache
def service_name(port: int) -> str | None:
    """Return the usual TCP service name for ``port``, or ``None``."""
    if not _valid_port(port):
        return None
    name = _SERVICES.get(port)
    if name is not None:
        return name
    table = _system_tcp_services()
    if table is not None:
        return table.get(port)
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return None


def _system_services_path() -> str:
    if os.name == "nt":
        root = os.environ.get("SYSTEMROOT", r"C:\Windows")
        return str(Path(root) / "System32" / "drivers" / "etc" / "services")
    return "/etc/services"


@functools.cache
def _system_tcp_services() -> dict[int, str] | None:
    try:
        text = Path(_system_services_path()).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    found: dict[int, str] = {}
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2 or "/" not in parts[1]:
            continue
        port_text, proto = parts[1].split("/", 1)
        if proto.lower() != "tcp" or _PORT_RE.fullmatch(port_text) is None:
            continue
        port = int(port_text)
        name = parts[0].lower()
        if not _valid_port(port) or port in found or _NAME_RE.fullmatch(name) is None:
            continue
        found[port] = name
    return found


def service_port(name: str) -> int | None:
    """Return the TCP port for ``name`` from the built-in table, then the system."""
    if not isinstance(name, str):
        return None
    key = name.lower()
    if _NAME_RE.fullmatch(key) is None:
        return None
    port = _SERVICE_PORTS.get(key)
    if port is not None:
        return port
    try:
        found = socket.getservbyname(key, "tcp")
    except OSError:
        return None
    if not _valid_port(found):
        return None
    return found
