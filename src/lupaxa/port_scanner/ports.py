"""Parse port specifications into a sorted unique tuple of ports."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Mapping

from lupaxa.port_scanner.exceptions import InvalidPortError
from lupaxa.port_scanner.services import PORT_GROUPS, service_port

DEFAULT_PORTS = "1-1024"
PortSpec = str | int | Iterable[str | int]

_PORT_RE = re.compile(r"([0-9]{1,5})(?:[-:]([0-9]{1,5}))?")


def parse_ports(spec: PortSpec) -> tuple[int, ...]:
    """Return the sorted unique ports named by ``spec``."""
    try:
        ports: set[int] = set()
        for entry in _entries(spec):
            ports.update(_parse_entry(entry))
        if not ports:
            raise InvalidPortError("No ports specified")
        return tuple(sorted(ports))
    except InvalidPortError:
        raise
    except (TypeError, ValueError) as exc:
        raise InvalidPortError("Invalid port specification") from exc


def select_ports(spec: PortSpec, exclude: PortSpec = ()) -> tuple[int, ...]:
    """Return ``parse_ports(spec)`` minus excluded ports. An empty iterable excludes nothing."""
    selected = parse_ports(spec)
    excluded = _excluded_ports(exclude)
    remaining = tuple(port for port in selected if port not in excluded)
    if not remaining:
        raise InvalidPortError("No ports left after exclusion")
    return remaining


def _excluded_ports(exclude: object) -> set[int]:
    try:
        if isinstance(exclude, str) or (isinstance(exclude, int) and not isinstance(exclude, bool)):
            return set(parse_ports(exclude))
        if isinstance(exclude, bool) or exclude is None:
            raise InvalidPortError("Invalid port specification")
        if isinstance(exclude, (bytes, bytearray, memoryview, Mapping)):
            raise InvalidPortError("Invalid port specification")
        if not isinstance(exclude, Iterable):
            raise InvalidPortError("Invalid port specification")
        items = list(exclude)
        if not items:
            return set()
        return set(parse_ports(items))
    except InvalidPortError:
        raise
    except (TypeError, ValueError) as exc:
        raise InvalidPortError("Invalid port specification") from exc


def _entries(spec: object) -> Iterator[str | int]:
    if isinstance(spec, bool) or spec is None:
        raise InvalidPortError("Invalid port specification")
    if isinstance(spec, int):
        yield spec
        return
    if isinstance(spec, str):
        yield from _split_entry(spec)
        return
    if isinstance(spec, (bytes, bytearray, memoryview, Mapping)):
        raise InvalidPortError("Invalid port specification")
    if not isinstance(spec, Iterable):
        raise InvalidPortError("Invalid port specification")
    try:
        items = list(spec)
    except TypeError as exc:
        raise InvalidPortError("Invalid port specification") from exc
    for item in items:
        if isinstance(item, bool) or not isinstance(item, (str, int)):
            raise InvalidPortError("Invalid port specification")
        if isinstance(item, str):
            yield from _split_entry(item)
        else:
            yield item


def _split_entry(text: str) -> Iterator[str]:
    for part in text.split(","):
        yield part.strip()


def _parse_entry(entry: str | int) -> tuple[int, ...]:
    if isinstance(entry, int):
        return (_require_port(entry),)
    if not entry:
        raise InvalidPortError("Empty port entry")
    matched = _PORT_RE.fullmatch(entry)
    if matched is not None:
        start = int(matched.group(1))
        end_text = matched.group(2)
        end = start if end_text is None else int(end_text)
        start = _require_port(start)
        end = _require_port(end)
        if start > end:
            raise InvalidPortError("Reversed port range")
        return tuple(range(start, end + 1))
    name = entry.lower()
    group = PORT_GROUPS.get(name)
    if group is not None:
        return group
    port = service_port(entry)
    if port is None:
        raise InvalidPortError("Unknown port or service")
    return (port,)


def _require_port(port: int) -> int:
    if port < 1 or port > 65535:
        raise InvalidPortError("Port out of range")
    return port
