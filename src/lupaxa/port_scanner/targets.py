"""Parse targets, resolve hostnames, apply exclusions, and de-duplicate addresses."""

from __future__ import annotations

import bisect
import ipaddress
import queue
import re
import socket
import threading
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass

from lupaxa.port_scanner.exceptions import InvalidTargetError, ResolutionError
from lupaxa.port_scanner.models import TargetError

DEFAULT_MAX_HOSTS = 65536
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
TargetSpec = str | Iterable[str]

_LOOKUP_WORKERS = 16
_LABEL_RE = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")
_PREFIX_RE = re.compile(r"[0-9]{1,3}")
_DIGITS_DOTS_RE = re.compile(r"[0-9.]+")
_NO_ADDRESS = "No usable address"
_MAPPED_NETWORK = ipaddress.IPv6Network("::ffff:0:0/96")
_MAPPED_FIRST = int(_MAPPED_NETWORK.network_address)
_MAPPED_LAST = int(_MAPPED_NETWORK.broadcast_address)
_WORKER_STOP = (Exception, KeyboardInterrupt, SystemExit)


@dataclass(frozen=True)
class Target:
    """One parsed include or exclude entry."""

    text: str
    hostname: str | None = None
    family: int | None = None
    first: int = 0
    last: int = 0
    block_first: int = 0
    block_last: int = 0


@dataclass(frozen=True)
class Host:
    """One distinct address and the normalised targets that produced it."""

    address: IPAddress
    targets: tuple[str, ...]


def parse_targets(spec: TargetSpec, *, family: int | None = None) -> tuple[Target, ...]:
    """Return de-duplicated targets. An empty iterable is allowed and yields ``()``."""
    try:
        parsed: list[Target] = []
        seen: set[str] = set()
        for entry in _entries(spec):
            target = _parse_entry(entry, family)
            if target.text in seen:
                continue
            seen.add(target.text)
            parsed.append(target)
        return tuple(parsed)
    except InvalidTargetError:
        raise
    except (TypeError, ValueError, UnicodeError) as exc:
        raise InvalidTargetError("Invalid target specification") from exc


def resolve_targets(include: Sequence[Target], exclude: Sequence[Target] = (), *, family: int | None = None, max_hosts: int = DEFAULT_MAX_HOSTS) -> tuple[tuple[Host, ...], tuple[TargetError, ...]]:
    """Resolve, exclude, and de-duplicate ``include``. Exclusion lookup failures raise ``ResolutionError``."""
    return _resolve_targets(include, exclude, family=family, max_hosts=max_hosts)


def _lookup(hostname: str) -> list[IPAddress]:
    """Resolve ``hostname`` with the system TCP resolver and drop scoped addresses."""
    try:
        records = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except OSError:
        raise
    except UnicodeError as exc:
        raise OSError(str(exc)) from exc
    found: list[IPAddress] = []
    seen: set[tuple[int, int]] = set()
    for family, _type, _proto, _canon, sockaddr in records:
        address = _sockaddr_address(family, sockaddr)
        if address is None:
            continue
        key = (address.version, int(address))
        if key in seen:
            continue
        seen.add(key)
        found.append(address)
    return found


def _resolve_targets(include: Sequence[Target], exclude: Sequence[Target], *, family: int | None, max_hosts: int) -> tuple[tuple[Host, ...], tuple[TargetError, ...]]:
    for target in include:
        _reject_family_mismatch(target, family)
    hostnames = [target.hostname for target in (*exclude, *include) if target.hostname is not None]
    outcomes = _lookup_all(hostnames)
    excluded = _exclusion_intervals(exclude, outcomes)
    include_intervals: dict[int, list[tuple[int, int]]] = {4: [], 6: []}
    errors: list[TargetError] = []
    resolved: dict[str, list[IPAddress]] = {}
    for target in include:
        if target.hostname is None:
            if target.family in (4, 6) and target.first <= target.last:
                include_intervals[target.family].append((target.first, target.last))
            continue
        outcome = outcomes[target.hostname]
        if isinstance(outcome, OSError):
            errors.append(TargetError(target=target.text, message=_error_message(outcome)))
            continue
        usable = _filter_family(_unmap_addresses(outcome), family)
        if not usable:
            errors.append(TargetError(target=target.text, message=_NO_ADDRESS))
            continue
        resolved[target.hostname] = usable
        for address in usable:
            value = int(address)
            include_intervals[address.version].append((value, value))
    _fold_mapped_includes(include_intervals)
    _fold_mapped_excludes(excluded)
    if family == 4:
        include_intervals[6] = []
    elif family == 6:
        include_intervals[4] = []
    remaining: dict[int, list[tuple[int, int]]] = {}
    total = 0
    for version in (4, 6):
        leftover = _subtract(_merge(include_intervals[version]), _merge(excluded[version]))
        remaining[version] = leftover
        total += _interval_size(leftover)
        if total > max_hosts:
            raise InvalidTargetError("Too many addresses")
    if total == 0:
        if errors:
            return (), tuple(errors)
        raise InvalidTargetError("No addresses left to scan")
    addresses = _expand(remaining)
    hosts = _assign_targets(addresses, include, resolved, family)
    return hosts, tuple(errors)


def _entries(spec: object) -> Iterator[str]:
    if isinstance(spec, str):
        items: Iterable[object] = (spec,)
    elif isinstance(spec, (bytes, bytearray, memoryview, Mapping)) or spec is None or isinstance(spec, (bool, int, float)):
        raise InvalidTargetError("Invalid target specification")
    elif isinstance(spec, Iterable):
        try:
            items = list(spec)
        except TypeError as exc:
            raise InvalidTargetError("Invalid target specification") from exc
    else:
        raise InvalidTargetError("Invalid target specification")
    for item in items:
        if not isinstance(item, str):
            raise InvalidTargetError("Invalid target specification")
        for part in item.split(","):
            entry = part.strip()
            if not entry:
                raise InvalidTargetError("Empty target")
            yield entry


def _parse_entry(text: str, family: int | None) -> Target:
    if "%" in text:
        raise InvalidTargetError("Scoped addresses are invalid")
    if "://" in text:
        raise InvalidTargetError("URLs are invalid")
    if "/" in text:
        target = _parse_cidr(text)
    else:
        ranged = _parse_range(text)
        if ranged is not None:
            target = ranged
        else:
            address = _try_address(text)
            if address is not None:
                address = _unmap_address(address)
                value = int(address)
                target = Target(text=str(address), family=address.version, first=value, last=value, block_first=value, block_last=value)
            else:
                hostname = _parse_hostname(text)
                target = Target(text=hostname, hostname=hostname)
    _reject_family_mismatch(target, family)
    return target


def _parse_cidr(text: str) -> Target:
    if text.count("/") != 1:
        raise InvalidTargetError("Invalid CIDR target")
    address_text, prefix_text = text.split("/")
    if _PREFIX_RE.fullmatch(prefix_text) is None:
        raise InvalidTargetError("Invalid CIDR target")
    address = _try_address(address_text)
    if address is None:
        raise InvalidTargetError("Invalid CIDR target")
    prefix = int(prefix_text)
    if prefix > address.max_prefixlen:
        raise InvalidTargetError("Invalid CIDR target")
    network = ipaddress.ip_network((address, prefix), strict=False)
    if isinstance(network, ipaddress.IPv6Network) and network.subnet_of(_MAPPED_NETWORK):
        mapped = ipaddress.IPv4Address(int(network.network_address) - _MAPPED_FIRST)
        network = ipaddress.IPv4Network((mapped, prefix - 96), strict=False)
    first, last = _inclusion_bounds(network)
    return Target(text=str(network), family=network.version, first=first, last=last, block_first=int(network.network_address), block_last=int(network.broadcast_address))


def _parse_range(text: str) -> Target | None:
    dash = text.find("-")
    if dash <= 0:
        return None
    left = _try_address(text[:dash])
    if left is None:
        return None
    right = _try_address(text[dash + 1 :])
    if right is None or left.version != right.version:
        raise InvalidTargetError("Invalid address range")
    start = int(left)
    end = int(right)
    if start > end:
        raise InvalidTargetError("Reversed address range")
    if left.version == 6 and start >= _MAPPED_FIRST and end <= _MAPPED_LAST:
        left = _unmap_address(left)
        right = _unmap_address(right)
        start = int(left)
        end = int(right)
    return Target(text=f"{left}-{right}", family=left.version, first=start, last=end, block_first=start, block_last=end)


def _parse_hostname(text: str) -> str:
    name = text.lower()
    if name.endswith("."):
        name = name[:-1]
    if not name or name.endswith(".") or len(name) > 253:
        raise InvalidTargetError("Invalid hostname")
    try:
        encoded = name.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvalidTargetError("Invalid hostname") from exc
    if encoded.endswith("."):
        encoded = encoded[:-1]
    if not encoded or len(encoded) > 253 or _DIGITS_DOTS_RE.fullmatch(encoded) is not None:
        raise InvalidTargetError("Invalid hostname")
    labels = encoded.split(".")
    if any(_LABEL_RE.fullmatch(label) is None for label in labels):
        raise InvalidTargetError("Invalid hostname")
    return encoded


def _try_address(text: str) -> IPAddress | None:
    candidate = text
    if len(candidate) >= 2 and candidate[0] == "[" and candidate[-1] == "]":
        candidate = candidate[1:-1]
    if not candidate or "%" in candidate or "/" in candidate:
        return None
    try:
        parsed = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if isinstance(parsed, ipaddress.IPv4Address | ipaddress.IPv6Address):
        return parsed
    return None


def _inclusion_bounds(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> tuple[int, int]:
    first = int(network.network_address)
    last = int(network.broadcast_address)
    if network.prefixlen >= network.max_prefixlen - 1:
        return first, last
    if network.version == 4:
        return first + 1, last - 1
    return first + 1, last


def _reject_family_mismatch(target: Target, family: int | None) -> None:
    if family in (4, 6) and target.family is not None and target.family != family:
        raise InvalidTargetError("Address family mismatch")


def _lookup_all(hostnames: Sequence[str]) -> dict[str, list[IPAddress] | OSError]:
    unique = list(dict.fromkeys(hostnames))
    if not unique:
        return {}
    pending: queue.SimpleQueue[str] = queue.SimpleQueue()
    for hostname in unique:
        pending.put(hostname)
    outcomes: dict[str, list[IPAddress] | OSError] = {}
    fatal: queue.SimpleQueue[BaseException] = queue.SimpleQueue()  # holds Exception, KeyboardInterrupt, or SystemExit
    lock = threading.Lock()

    def worker() -> None:
        while True:
            try:
                hostname = pending.get_nowait()
            except queue.Empty:
                return
            try:
                found = _lookup(hostname)
            except OSError as exc:
                with lock:
                    outcomes[hostname] = exc
            except _WORKER_STOP as exc:
                fatal.put(exc)
                return
            else:
                with lock:
                    outcomes[hostname] = found

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(min(_LOOKUP_WORKERS, len(unique)))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    try:
        raise fatal.get_nowait()
    except queue.Empty:
        return outcomes


def _exclusion_intervals(exclude: Sequence[Target], outcomes: Mapping[str, list[IPAddress] | OSError]) -> dict[int, list[tuple[int, int]]]:
    intervals: dict[int, list[tuple[int, int]]] = {4: [], 6: []}
    for target in exclude:
        if target.hostname is None:
            if target.family in (4, 6) and target.block_first <= target.block_last:
                intervals[target.family].append((target.block_first, target.block_last))
            continue
        outcome = outcomes[target.hostname]
        if isinstance(outcome, OSError):
            raise ResolutionError(f"cannot resolve excluded target {target.text}: {_error_message(outcome)}") from outcome
        if not outcome:
            raise ResolutionError(f"cannot resolve excluded target {target.text}: {_NO_ADDRESS}")
        for address in _unmap_addresses(outcome):
            value = int(address)
            intervals[address.version].append((value, value))
    return intervals


def _filter_family(addresses: Sequence[IPAddress], family: int | None) -> list[IPAddress]:
    if family not in (4, 6):
        return list(addresses)
    return [address for address in addresses if address.version == family]


def _merge(intervals: Sequence[tuple[int, int]]) -> list[tuple[int, int]]:
    if not intervals:
        return []
    ordered = sorted(intervals)
    merged = [ordered[0]]
    for start, end in ordered[1:]:
        last_start, last_end = merged[-1]
        if start <= last_end + 1:
            merged[-1] = (last_start, max(last_end, end))
        else:
            merged.append((start, end))
    return merged


def _subtract(includes: Sequence[tuple[int, int]], excludes: Sequence[tuple[int, int]]) -> list[tuple[int, int]]:
    if not includes:
        return []
    if not excludes:
        return list(includes)
    remaining: list[tuple[int, int]] = []
    excl_index = 0
    excl_count = len(excludes)
    for start, end in includes:
        cursor = start
        while excl_index < excl_count and excludes[excl_index][1] < cursor:
            excl_index += 1
        scan = excl_index
        while scan < excl_count and cursor <= end and excludes[scan][0] <= end:
            excl_start, excl_end = excludes[scan]
            if excl_start > cursor:
                remaining.append((cursor, min(end, excl_start - 1)))
            if excl_end + 1 > cursor:
                cursor = excl_end + 1
            scan += 1
        if cursor <= end:
            remaining.append((cursor, end))
    return remaining


def _interval_size(intervals: Sequence[tuple[int, int]]) -> int:
    return sum(end - start + 1 for start, end in intervals)


def _expand(remaining: Mapping[int, Sequence[tuple[int, int]]]) -> list[IPAddress]:
    addresses: list[IPAddress] = []
    for value_start_end in remaining[4]:
        start, end = value_start_end
        addresses.extend(ipaddress.IPv4Address(value) for value in range(start, end + 1))
    for value_start_end in remaining[6]:
        start, end = value_start_end
        addresses.extend(ipaddress.IPv6Address(value) for value in range(start, end + 1))
    return addresses


def _assign_targets(addresses: Sequence[IPAddress], include: Sequence[Target], resolved: Mapping[str, Sequence[IPAddress]], family: int | None) -> tuple[Host, ...]:
    index = {(address.version, int(address)): position for position, address in enumerate(addresses)}
    owned: list[list[str]] = [[] for _ in addresses]
    seen: list[set[str]] = [set() for _ in addresses]
    ipv4_values = [int(address) for address in addresses if address.version == 4]
    ipv6_values = [int(address) for address in addresses if address.version == 6]
    ipv4_positions = [position for position, address in enumerate(addresses) if address.version == 4]
    ipv6_positions = [position for position, address in enumerate(addresses) if address.version == 6]

    def add(position: int, text: str) -> None:
        if text not in seen[position]:
            seen[position].add(text)
            owned[position].append(text)

    for target in include:
        if target.hostname is not None:
            for address in resolved.get(target.hostname, ()):
                if family in (4, 6) and address.version != family:
                    continue
                position = index.get((address.version, int(address)))
                if position is not None:
                    add(position, target.text)
            continue
        if target.family == 4:
            values, positions = ipv4_values, ipv4_positions
        elif target.family == 6:
            values, positions = ipv6_values, ipv6_positions
        else:
            continue
        left = bisect.bisect_left(values, target.first)
        right = bisect.bisect_right(values, target.last)
        for position in positions[left:right]:
            add(position, target.text)
        if target.family == 6:
            mapped_first = max(target.first, _MAPPED_FIRST)
            mapped_last = min(target.last, _MAPPED_LAST)
            if mapped_first <= mapped_last:
                v4_left = bisect.bisect_left(ipv4_values, mapped_first - _MAPPED_FIRST)
                v4_right = bisect.bisect_right(ipv4_values, mapped_last - _MAPPED_FIRST)
                for position in ipv4_positions[v4_left:v4_right]:
                    add(position, target.text)
    return tuple(Host(address=address, targets=tuple(owned[position])) for position, address in enumerate(addresses))


def _sockaddr_address(family: int, sockaddr: tuple[object, ...]) -> IPAddress | None:
    if family not in (socket.AF_INET, socket.AF_INET6) or not sockaddr:
        return None
    text = sockaddr[0]
    scope_id = sockaddr[3] if family == socket.AF_INET6 and len(sockaddr) > 3 else 0
    if not isinstance(text, str) or not isinstance(scope_id, int) or scope_id or "%" in text:
        return None
    try:
        parsed = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(parsed, ipaddress.IPv4Address | ipaddress.IPv6Address):
        return _unmap_address(parsed)
    return None


def _unmap_address(address: IPAddress) -> IPAddress:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _unmap_addresses(addresses: Sequence[IPAddress]) -> list[IPAddress]:
    return [_unmap_address(address) for address in addresses]


def _split_mapped_interval(start: int, end: int) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    ipv6: list[tuple[int, int]] = []
    ipv4: list[tuple[int, int]] = []
    if start < _MAPPED_FIRST:
        ipv6.append((start, min(end, _MAPPED_FIRST - 1)))
    overlap_start = max(start, _MAPPED_FIRST)
    overlap_end = min(end, _MAPPED_LAST)
    if overlap_start <= overlap_end:
        ipv4.append((overlap_start - _MAPPED_FIRST, overlap_end - _MAPPED_FIRST))
    if end > _MAPPED_LAST:
        ipv6.append((max(start, _MAPPED_LAST + 1), end))
    return ipv6, ipv4


def _fold_mapped_includes(intervals: dict[int, list[tuple[int, int]]]) -> None:
    remaining_v6: list[tuple[int, int]] = []
    for start, end in intervals[6]:
        outside, mapped = _split_mapped_interval(start, end)
        remaining_v6.extend(outside)
        intervals[4].extend(mapped)
    intervals[6] = remaining_v6


def _fold_mapped_excludes(intervals: dict[int, list[tuple[int, int]]]) -> None:
    for start, end in intervals[6]:
        _outside, mapped = _split_mapped_interval(start, end)
        intervals[4].extend(mapped)


def _error_message(exc: OSError) -> str:
    return exc.strerror or str(exc)
