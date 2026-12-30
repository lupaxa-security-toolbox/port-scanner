"""asyncio probing, state classification, ordering, and rate limiting."""

from __future__ import annotations

import asyncio
import errno
import os
import secrets
import socket
import time
from collections.abc import Awaitable, Callable, Iterator, Sequence

from lupaxa.port_scanner.models import PortResult, Progress, Settings, State
from lupaxa.port_scanner.services import service_name
from lupaxa.port_scanner.targets import Host, IPAddress

ProgressCallback = Callable[[Progress], None]
Results = dict[int, list[PortResult]]

_CLOSED_ERRNOS = frozenset(code for code in (getattr(errno, "ECONNREFUSED", None), getattr(errno, "ECONNRESET", None)) if code is not None)
_TIMEOUT_ERRNOS = frozenset(code for code in (getattr(errno, "ETIMEDOUT", None),) if code is not None)
_UNREACHABLE_ERRNOS = frozenset(
    code
    for code in (
        getattr(errno, "EHOSTUNREACH", None),
        getattr(errno, "ENETUNREACH", None),
        getattr(errno, "EHOSTDOWN", None),
        getattr(errno, "ENETDOWN", None),
        getattr(errno, "EADDRNOTAVAIL", None),
        getattr(errno, "EAFNOSUPPORT", None),
    )
    if code is not None
)
_FILE_RESERVE = 64


class _CallbackInterrupt(Exception):
    """Carry a callback ``KeyboardInterrupt`` through ``TaskGroup`` as an ``Exception``."""

    def __init__(self, original: KeyboardInterrupt) -> None:
        super().__init__()
        self.original = original


def effective_concurrency(requested: int) -> int:
    """Return ``requested`` capped by the Unix open-file limit when that limit is known."""
    limit = _open_file_limit()
    if limit is None:
        return requested
    return max(1, min(requested, limit - _FILE_RESERVE))


def _open_file_limit() -> int | None:
    """Return the soft open-file limit, or ``None`` when it is unknown or unlimited."""
    try:
        import resource
    except ImportError:
        return None
    try:
        soft, _hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    except (OSError, ValueError):
        return None
    if soft == resource.RLIM_INFINITY or soft < 0:
        return None
    return int(soft)


def probe_order(count: int, shuffle: bool) -> Iterator[int]:
    """Yield each index in ``range(count)`` once, optionally in keyed pseudo-random order."""
    if not shuffle or count < 2:
        yield from range(count)
        return
    half = max(1, ((count - 1).bit_length() + 1) // 2)
    mask = (1 << half) - 1
    keys = [secrets.randbits(64) for _ in range(6)]
    for index in range(count):
        value = index
        while True:
            left, right = value >> half, value & mask
            for key in keys:
                mixed = ((right ^ key) * 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
                left, right = right, left ^ ((mixed >> 32 ^ mixed) & mask)
            value = (left << half) | right
            if value < count:
                break
        yield value


def classify(exc: OSError, timeout: float) -> tuple[State, str]:
    """Map a probe ``OSError`` to a state and a short reason."""
    if isinstance(exc, TimeoutError):
        return "timeout", f"timed out after {timeout:g}s"
    code = exc.errno
    if code in _TIMEOUT_ERRNOS:
        return "timeout", f"timed out after {timeout:g}s"
    reason = _os_reason(exc)
    if isinstance(exc, ConnectionRefusedError) or code in _CLOSED_ERRNOS:
        return "closed", reason or "connection refused"
    if code in _UNREACHABLE_ERRNOS:
        return "unreachable", reason
    return "error", reason


async def _connect(sock: socket.socket, sockaddr: tuple[object, ...]) -> None:
    """Connect ``sock`` with the running loop. Tests replace this seam."""
    await asyncio.get_running_loop().sock_connect(sock, sockaddr)


async def probe(address: IPAddress, port: int, timeout: float) -> PortResult:
    """Attempt one TCP connection and classify the outcome. The socket is always closed."""
    started = time.monotonic()
    sock: socket.socket | None = None
    state: State = "error"
    reason = ""
    try:
        family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.setblocking(False)
        sockaddr: tuple[object, ...] = (str(address), port, 0, 0) if address.version == 6 else (str(address), port)
        async with asyncio.timeout(timeout):
            await _connect(sock, sockaddr)
        state, reason = _connected_outcome(sock)
    except OSError as exc:
        state, reason = classify(exc, timeout)
    finally:
        if sock is not None:
            sock.close()
    elapsed_ms = round((time.monotonic() - started) * 1000, 2)
    return PortResult(port=port, state=state, service=service_name(port), elapsed_ms=elapsed_ms, reason=reason)


class RateLimiter:
    """Space connection starts by ``1 / rate`` seconds. Idle time does not build credit."""

    def __init__(self, rate: float | None, *, clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], Awaitable[None]] = asyncio.sleep) -> None:
        self._interval = None if rate is None else 1.0 / rate
        self._clock = clock
        self._sleep = sleep
        self._next = 0.0

    async def wait(self) -> None:
        if self._interval is None:
            return
        while True:
            now = self._clock()
            if now >= self._next:
                self._next = now + self._interval
                return
            await self._sleep(self._next - now)


async def run_probes(hosts: Sequence[Host], ports: Sequence[int], settings: Settings, results: Results, on_progress: ProgressCallback | None = None) -> None:
    """Probe every host and port pair, appending completion-order results into ``results``."""
    port_count = len(ports)
    total = len(hosts) * port_count
    if total == 0:
        return
    order = probe_order(total, settings.shuffle)
    limiter = RateLimiter(settings.rate)
    completed = 0

    async def worker() -> None:
        nonlocal completed
        while True:
            try:
                index = next(order)
            except StopIteration:
                return
            host_index = index // port_count
            host = hosts[host_index]
            port = ports[index % port_count]
            await limiter.wait()
            result = await probe(host.address, port, settings.timeout)
            results.setdefault(host_index, []).append(result)
            completed += 1
            if on_progress is not None:
                try:
                    on_progress(Progress(completed=completed, total=total, address=str(host.address), result=result))
                except KeyboardInterrupt as exc:
                    raise _CallbackInterrupt(exc) from exc

    workers = min(settings.concurrency, total)
    try:
        async with asyncio.TaskGroup() as group:
            for _ in range(workers):
                group.create_task(worker())
    except ExceptionGroup as group_error:
        inner = group_error.exceptions[0]
        if isinstance(inner, _CallbackInterrupt):
            raise inner.original from None
        raise inner from None


def _os_reason(exc: OSError) -> str:
    if exc.errno is not None:
        try:
            return os.strerror(exc.errno).lower()
        except (ValueError, OverflowError):
            pass
    message = exc.strerror if exc.strerror else str(exc)
    return message.lower()


def _connected_outcome(sock: socket.socket) -> tuple[State, str]:
    try:
        local = sock.getsockname()
        peer = sock.getpeername()
    except OSError as exc:
        if exc.errno == errno.ENOTCONN:
            return "open", "connected"
        raise
    if local == peer:
        return "closed", "connection refused"
    return "open", "connected"
