"""asyncio probing, classification, ordering, concurrency, and rate limiting."""

from __future__ import annotations

import asyncio
import errno
import ipaddress
import os
import socket

import pytest

from lupaxa.port_scanner import scanner
from lupaxa.port_scanner.models import Progress, Settings
from lupaxa.port_scanner.services import service_name
from lupaxa.port_scanner.targets import Host

_DOC = ipaddress.IPv4Address("192.0.2.10")
_LOOPBACK = ipaddress.IPv4Address("127.0.0.1")
_LOOPBACK6 = ipaddress.IPv6Address("::1")

_CLOSED_ERRNOS = ("ECONNREFUSED", "ECONNRESET")
_TIMEOUT_ERRNOS = ("ETIMEDOUT",)
_UNREACHABLE_ERRNOS = ("EHOSTUNREACH", "ENETUNREACH", "EHOSTDOWN", "ENETDOWN", "EADDRNOTAVAIL", "EAFNOSUPPORT")
_ERROR_ERRNOS = ("EMFILE", "EACCES")


def _host(address: ipaddress.IPv4Address | ipaddress.IPv6Address = _DOC) -> Host:
    return Host(address=address, targets=(str(address),))


def _oserror(name: str) -> OSError:
    code = getattr(errno, name)
    return OSError(code, os.strerror(code))


def _track_sockets(monkeypatch: pytest.MonkeyPatch) -> list[socket.socket]:
    created: list[socket.socket] = []
    real_socket = socket.socket

    def factory(*args: object, **kwargs: object) -> socket.socket:
        sock = real_socket(*args, **kwargs)  # type: ignore[arg-type]
        created.append(sock)
        return sock

    monkeypatch.setattr(scanner.socket, "socket", factory)
    return created


def _assert_closed(sockets: list[socket.socket]) -> None:
    assert sockets
    assert all(sock.fileno() == -1 for sock in sockets)


async def _succeed(_sock: socket.socket, _sockaddr: tuple[object, ...]) -> None:
    return None


def test_probe_open_ipv4(open_port: int) -> None:
    result = asyncio.run(scanner.probe(_LOOPBACK, open_port, 2.0))
    assert result.port == open_port
    assert result.state == "open"
    assert result.reason == "connected"
    assert result.service == service_name(open_port)
    assert result.elapsed_ms >= 0
    assert result.is_open is True


def test_probe_closed_ipv4(closed_port: int) -> None:
    result = asyncio.run(scanner.probe(_LOOPBACK, closed_port, 2.0))
    assert result.port == closed_port
    assert result.state == "closed"
    assert result.reason == "connection refused"
    assert result.is_open is False


def test_probe_open_ipv6(open_port6: int) -> None:
    result = asyncio.run(scanner.probe(_LOOPBACK6, open_port6, 2.0))
    assert result.port == open_port6
    assert result.state == "open"
    assert result.reason == "connected"


@pytest.mark.parametrize("name", _CLOSED_ERRNOS)
def test_classify_closed_errnos(name: str) -> None:
    state, reason = scanner.classify(_oserror(name), 2.0)
    assert state == "closed"
    assert reason == os.strerror(getattr(errno, name)).lower()


@pytest.mark.parametrize("name", _TIMEOUT_ERRNOS)
def test_classify_timeout_errnos(name: str) -> None:
    state, reason = scanner.classify(_oserror(name), 2.0)
    assert state == "timeout"
    assert reason == "timed out after 2s"


@pytest.mark.parametrize("name", _UNREACHABLE_ERRNOS)
def test_classify_unreachable_errnos(name: str) -> None:
    state, reason = scanner.classify(_oserror(name), 2.0)
    assert state == "unreachable"
    assert reason == os.strerror(getattr(errno, name)).lower()


@pytest.mark.parametrize("name", _ERROR_ERRNOS)
def test_classify_error_errnos(name: str) -> None:
    state, reason = scanner.classify(_oserror(name), 2.0)
    assert state == "error"
    assert reason == os.strerror(getattr(errno, name)).lower()


def test_classify_timeout_error_first() -> None:
    state, reason = scanner.classify(TimeoutError("ignored"), 2.0)
    assert state == "timeout"
    assert reason == "timed out after 2s"
    half, half_reason = scanner.classify(TimeoutError(), 0.5)
    assert half == "timeout"
    assert half_reason == "timed out after 0.5s"


def test_classify_unknown_oserror_lowercases_message() -> None:
    state, reason = scanner.classify(OSError("Permission Denied"), 2.0)
    assert state == "error"
    assert reason == "permission denied"


def test_classify_connection_refused_without_errno() -> None:
    state, reason = scanner.classify(ConnectionRefusedError(), 2.0)
    assert state == "closed"
    assert reason


def test_hanging_connect_times_out(monkeypatch: pytest.MonkeyPatch) -> None:
    async def hang(_sock: socket.socket, _sockaddr: tuple[object, ...]) -> None:
        await asyncio.sleep(3600)

    monkeypatch.setattr(scanner, "_connect", hang)
    result = asyncio.run(scanner.probe(_DOC, 80, 0.05))
    assert result.state == "timeout"
    assert result.reason == "timed out after 0.05s"
    assert result.port == 80


def test_fake_connect_enotconn_counts_as_open(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scanner, "_connect", _succeed)
    result = asyncio.run(scanner.probe(_DOC, 443, 2.0))
    assert result.state == "open"
    assert result.reason == "connected"
    assert result.service == "https"


def test_self_connect_is_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    real_socket = socket.socket

    class SelfConnectSocket(real_socket):  # type: ignore[misc,valid-type]
        def getpeername(self) -> tuple[str, int]:
            local = self.getsockname()
            return local[0], local[1]

    def factory(family: int = socket.AF_INET, type: int = socket.SOCK_STREAM, proto: int = 0, fileno: int | None = None) -> socket.socket:
        if family in (socket.AF_INET, socket.AF_INET6) and fileno is None:
            return SelfConnectSocket(family, type, proto)
        return real_socket(family, type, proto, fileno)

    monkeypatch.setattr(scanner, "_connect", _succeed)
    monkeypatch.setattr(scanner.socket, "socket", factory)
    result = asyncio.run(scanner.probe(_DOC, 9, 2.0))
    assert result.state == "closed"
    assert result.reason == "connection refused"


def test_effective_concurrency_caps_open_files(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scanner, "_open_file_limit", lambda: 100)
    assert scanner.effective_concurrency(200) == 36
    assert scanner.effective_concurrency(10) == 10


def test_effective_concurrency_unlimited(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scanner, "_open_file_limit", lambda: None)
    assert scanner.effective_concurrency(200) == 200


def test_effective_concurrency_floor(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scanner, "_open_file_limit", lambda: 10)
    assert scanner.effective_concurrency(200) == 1


@pytest.mark.parametrize("count", (0, 1, 2, 1000))
@pytest.mark.parametrize("shuffle", (False, True))
def test_probe_order_visits_each_index_once(count: int, shuffle: bool) -> None:
    order = list(scanner.probe_order(count, shuffle))
    assert sorted(order) == list(range(count))
    if not shuffle or count < 2:
        assert order == list(range(count))
    if shuffle and count == 1000:
        assert order != list(range(count))


def test_rate_limiter_spaces_starts_with_fake_clock() -> None:
    now = 0.0
    sleeps: list[float] = []

    def clock() -> float:
        return now

    async def sleep(delay: float) -> None:
        nonlocal now
        sleeps.append(delay)
        now += delay

    limiter = scanner.RateLimiter(2.0, clock=clock, sleep=sleep)

    async def run() -> None:
        await limiter.wait()
        await limiter.wait()
        await limiter.wait()

    asyncio.run(run())
    assert sleeps == [0.5, 0.5]


def test_rate_limiter_idle_does_not_build_credit() -> None:
    now = 0.0
    sleeps: list[float] = []

    def clock() -> float:
        return now

    async def sleep(delay: float) -> None:
        nonlocal now
        sleeps.append(delay)
        now += delay

    limiter = scanner.RateLimiter(2.0, clock=clock, sleep=sleep)

    async def run() -> None:
        nonlocal now
        await limiter.wait()
        now += 10.0
        await limiter.wait()
        await limiter.wait()

    asyncio.run(run())
    assert sleeps == [0.5]


def test_rate_limiter_rechecks_clock_after_early_wakeup() -> None:
    now = 0.0
    sleeps: list[float] = []

    def clock() -> float:
        return now

    async def sleep(delay: float) -> None:
        nonlocal now
        sleeps.append(delay)
        now += delay / 2

    limiter = scanner.RateLimiter(2.0, clock=clock, sleep=sleep)

    async def run() -> list[float]:
        starts: list[float] = []
        await limiter.wait()
        starts.append(clock())
        await limiter.wait()
        starts.append(clock())
        await limiter.wait()
        starts.append(clock())
        return starts

    starts = asyncio.run(run())
    assert starts[1] - starts[0] >= 0.5
    assert starts[2] - starts[1] >= 0.5
    assert sleeps


def test_rate_limiter_spaces_from_actual_previous_start() -> None:
    now = 0.0
    sleeps: list[float] = []

    def clock() -> float:
        return now

    late = False

    async def sleep(delay: float) -> None:
        nonlocal now, late
        sleeps.append(delay)
        now += delay
        if not late:
            now += 0.2
            late = True

    limiter = scanner.RateLimiter(2.0, clock=clock, sleep=sleep)

    async def run() -> list[float]:
        starts: list[float] = []
        await limiter.wait()
        starts.append(clock())
        await limiter.wait()
        starts.append(clock())
        await limiter.wait()
        starts.append(clock())
        return starts

    starts = asyncio.run(run())
    assert starts[1] - starts[0] >= 0.5
    assert starts[2] - starts[1] >= 0.5


def test_rate_limiter_none_never_sleeps() -> None:
    sleeps: list[float] = []

    async def sleep(delay: float) -> None:
        sleeps.append(delay)

    limiter = scanner.RateLimiter(None, clock=lambda: 0.0, sleep=sleep)
    asyncio.run(limiter.wait())
    asyncio.run(limiter.wait())
    assert sleeps == []


def test_run_probes_records_peak_concurrency(monkeypatch: pytest.MonkeyPatch) -> None:
    active = 0
    peak = 0
    started = 0
    release = asyncio.Event()

    async def fake_connect(_sock: socket.socket, _sockaddr: tuple[object, ...]) -> None:
        nonlocal active, peak, started
        active += 1
        peak = max(peak, active)
        started += 1
        if started >= 3:
            release.set()
        await release.wait()
        active -= 1

    monkeypatch.setattr(scanner, "_connect", fake_connect)
    hosts = (_host(),)
    ports = (80, 81, 82, 83, 84)
    results: scanner.Results = {}
    asyncio.run(scanner.run_probes(hosts, ports, Settings(concurrency=3, timeout=2.0), results))
    assert peak == 3
    assert started == 5
    assert len(results[0]) == 5
    assert {item.port for item in results[0]} == set(ports)


def test_run_probes_trusts_settings_concurrency(monkeypatch: pytest.MonkeyPatch) -> None:
    active = 0
    peak = 0
    started = 0
    release = asyncio.Event()

    async def fake_connect(_sock: socket.socket, _sockaddr: tuple[object, ...]) -> None:
        nonlocal active, peak, started
        active += 1
        peak = max(peak, active)
        started += 1
        if started >= 4:
            release.set()
        await release.wait()
        active -= 1

    monkeypatch.setattr(scanner, "_connect", fake_connect)
    monkeypatch.setattr(scanner, "_open_file_limit", lambda: 10)
    results: scanner.Results = {}
    asyncio.run(scanner.run_probes((_host(),), (1, 2, 3, 4), Settings(concurrency=4), results))
    assert peak == 4


def test_progress_ends_at_completed_equals_total(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scanner, "_connect", _succeed)
    events: list[Progress] = []
    results: scanner.Results = {}
    hosts = (_host(), _host(ipaddress.IPv4Address("192.0.2.11")))
    ports = (22, 80)
    asyncio.run(scanner.run_probes(hosts, ports, Settings(concurrency=2), results, events.append))
    total = 4
    assert [event.completed for event in events] == [1, 2, 3, 4]
    assert events[-1].completed == events[-1].total == total
    assert all(event.total == total for event in events)
    assert {event.address for event in events} == {"192.0.2.10", "192.0.2.11"}
    assert sum(len(bucket) for bucket in results.values()) == total


def test_default_order_is_host_then_port(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scanner, "_connect", _succeed)
    seen: list[tuple[str, int]] = []

    def on_progress(progress: Progress) -> None:
        seen.append((progress.address, progress.result.port))

    hosts = (_host(), _host(ipaddress.IPv4Address("192.0.2.11")))
    asyncio.run(scanner.run_probes(hosts, (22, 80), Settings(concurrency=1), {}, on_progress))
    assert seen == [("192.0.2.10", 22), ("192.0.2.10", 80), ("192.0.2.11", 22), ("192.0.2.11", 80)]


def test_sockets_closed_after_success(monkeypatch: pytest.MonkeyPatch, open_port: int) -> None:
    created = _track_sockets(monkeypatch)
    result = asyncio.run(scanner.probe(_LOOPBACK, open_port, 2.0))
    assert result.state == "open"
    _assert_closed(created)


def test_sockets_closed_after_failure(monkeypatch: pytest.MonkeyPatch, closed_port: int) -> None:
    created = _track_sockets(monkeypatch)
    result = asyncio.run(scanner.probe(_LOOPBACK, closed_port, 2.0))
    assert result.state == "closed"
    _assert_closed(created)


def test_sockets_closed_after_cancellation(monkeypatch: pytest.MonkeyPatch) -> None:
    created = _track_sockets(monkeypatch)
    started = asyncio.Event()

    async def hang(_sock: socket.socket, _sockaddr: tuple[object, ...]) -> None:
        started.set()
        await asyncio.sleep(3600)

    monkeypatch.setattr(scanner, "_connect", hang)

    async def run() -> None:
        task = asyncio.create_task(scanner.probe(_DOC, 80, 2.0))
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(run())
    _assert_closed(created)


def test_raising_callback_stops_other_workers(monkeypatch: pytest.MonkeyPatch) -> None:
    started = 0
    hold = asyncio.Event()

    async def fake_connect(_sock: socket.socket, _sockaddr: tuple[object, ...]) -> None:
        nonlocal started
        started += 1
        if started == 1:
            return
        await hold.wait()

    monkeypatch.setattr(scanner, "_connect", fake_connect)
    calls = 0

    def on_progress(_progress: Progress) -> None:
        nonlocal calls
        calls += 1
        raise RuntimeError("callback failed")

    results: scanner.Results = {}
    ports = tuple(range(20, 40))
    with pytest.raises(RuntimeError, match="callback failed"):
        asyncio.run(scanner.run_probes((_host(),), ports, Settings(concurrency=4), results, on_progress))
    assert calls == 1
    assert sum(len(bucket) for bucket in results.values()) == 1
    assert started < len(ports)


def test_keyboard_interrupt_from_progress_closes_sockets(monkeypatch: pytest.MonkeyPatch) -> None:
    created = _track_sockets(monkeypatch)
    started = 0
    hold = asyncio.Event()

    async def fake_connect(_sock: socket.socket, _sockaddr: tuple[object, ...]) -> None:
        nonlocal started
        started += 1
        if started == 1:
            return
        await hold.wait()

    monkeypatch.setattr(scanner, "_connect", fake_connect)

    def on_progress(_progress: Progress) -> None:
        raise KeyboardInterrupt

    results: scanner.Results = {}
    with pytest.raises(KeyboardInterrupt):
        asyncio.run(scanner.run_probes((_host(),), (80, 81, 82, 83), Settings(concurrency=3), results, on_progress))
    _assert_closed(created)
    assert sum(len(bucket) for bucket in results.values()) == 1


def test_socket_created_inside_try_classifies_emfile(monkeypatch: pytest.MonkeyPatch) -> None:
    real_socket = socket.socket

    def factory(family: int = socket.AF_INET, type: int = socket.SOCK_STREAM, proto: int = 0, fileno: int | None = None) -> socket.socket:
        if family in (socket.AF_INET, socket.AF_INET6) and fileno is None:
            raise OSError(errno.EMFILE, os.strerror(errno.EMFILE))
        return real_socket(family, type, proto, fileno)

    monkeypatch.setattr(scanner.socket, "socket", factory)
    result = asyncio.run(scanner.probe(_DOC, 80, 2.0))
    assert result.state == "error"
    assert result.reason == os.strerror(errno.EMFILE).lower()


def test_open_file_limit_is_int_or_none() -> None:
    limit = scanner._open_file_limit()
    assert limit is None or (isinstance(limit, int) and limit > 0)


def test_real_run_probes_open_and_closed(open_port: int, closed_port: int) -> None:
    results: scanner.Results = {}
    events: list[Progress] = []
    asyncio.run(scanner.run_probes((_host(_LOOPBACK),), (open_port, closed_port), Settings(concurrency=2, timeout=2.0), results, events.append))
    by_port = {item.port: item for item in results[0]}
    assert by_port[open_port].state == "open"
    assert by_port[closed_port].state == "closed"
    assert events[-1].completed == events[-1].total == 2
