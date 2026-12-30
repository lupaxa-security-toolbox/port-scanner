"""Public scan() API, option validation, interruption, and package exports."""

from __future__ import annotations

import asyncio
import math
import os
import signal
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import get_args

import pytest

from lupaxa.port_scanner import (
    PORT_GROUPS,
    HostReport,
    InvalidInputError,
    InvalidOptionError,
    InvalidPortError,
    InvalidTargetError,
    PortResult,
    PortScannerError,
    Progress,
    Report,
    ResolutionError,
    ScanInterrupted,
    Settings,
    State,
    TargetError,
    get_version,
    parse_ports,
    scan,
    scanner,
    service_name,
    targets,
)
from lupaxa.port_scanner.models import STATES
from lupaxa.port_scanner.models import PortResult as ModelPortResult
from lupaxa.port_scanner.targets import IPAddress
from tests.conftest import DnsMap

_BAD_NUMBERS = (0, -1, math.nan, math.inf, True, "2")
_BAD_INTS = (0, -1, True, "2", 1.5)
_HUGE = 10**10000


def _closed_result(port: int) -> ModelPortResult:
    return ModelPortResult(port=port, state="closed", service=service_name(port), elapsed_ms=0.01, reason="connection refused")


def _fake_probe(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, int]]:
    seen: list[tuple[str, int]] = []

    async def probe(address: IPAddress, port: int, timeout: float) -> ModelPortResult:
        seen.append((str(address), port))
        return _closed_result(port)

    monkeypatch.setattr(scanner, "probe", probe)
    return seen


@contextmanager
def _default_sigint() -> Iterator[None]:
    previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, previous)


def _hang_connect(monkeypatch: pytest.MonkeyPatch) -> threading.Event:
    started = threading.Event()

    async def hang(_sock: object, _sockaddr: tuple[object, ...]) -> None:
        started.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(scanner, "_connect", hang)
    return started


def _lookup_spy(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    called: list[str] = []

    def boom(hostname: str) -> list[IPAddress]:
        called.append(hostname)
        raise AssertionError(f"lookup ran for {hostname}")

    monkeypatch.setattr(targets, "_lookup", boom)
    return called


def test_package_exports() -> None:
    import lupaxa.port_scanner as package

    expected = {
        "HostReport",
        "InvalidInputError",
        "InvalidOptionError",
        "InvalidPortError",
        "InvalidTargetError",
        "PORT_GROUPS",
        "PortResult",
        "PortScannerError",
        "Progress",
        "Report",
        "ResolutionError",
        "ScanInterrupted",
        "Settings",
        "State",
        "TargetError",
        "__version__",
        "get_version",
        "parse_ports",
        "scan",
        "service_name",
    }
    assert set(package.__all__) == expected
    assert package.scan is scan
    assert parse_ports("22,80") == (22, 80)
    assert service_name(22) == "ssh"
    assert "web" in PORT_GROUPS
    assert get_version()
    assert PortResult is ModelPortResult
    assert issubclass(InvalidOptionError, InvalidInputError)
    assert issubclass(ScanInterrupted, KeyboardInterrupt)
    assert issubclass(PortScannerError, Exception)
    assert issubclass(ResolutionError, PortScannerError)
    assert get_args(State) == STATES == ("open", "closed", "timeout", "unreachable", "error")
    assert HostReport(address="192.0.2.10", family=4, targets=("192.0.2.10",), ports=()).open_ports == ()
    assert TargetError(target="missing.example", message="Name or service not known").target == "missing.example"
    assert Settings().timeout == 2.0
    sample = PortResult(port=22, state="open", service="ssh", elapsed_ms=1.0, reason="connected")
    assert Progress(completed=1, total=1, address="192.0.2.10", result=sample).result is sample
    assert Report(settings=Settings(), planned=0).completed == 0


def test_real_loopback_scan(open_port: int, closed_port: int) -> None:
    report = scan("127.0.0.1", ports=[closed_port, open_port], timeout=2.0, concurrency=2)
    assert report.interrupted is False
    assert report.planned == 2
    assert report.completed == 2
    assert len(report.hosts) == 1
    host = report.hosts[0]
    assert host.address == "127.0.0.1"
    assert host.family == 4
    assert [item.port for item in host.ports] == sorted([open_port, closed_port])
    by_port = {item.port: item for item in host.ports}
    assert by_port[open_port].state == "open"
    assert by_port[open_port].reason == "connected"
    assert by_port[closed_port].state == "closed"
    assert report.settings.timeout == 2.0
    assert report.settings.concurrency >= 1
    assert report.duration_seconds >= 0


@pytest.mark.parametrize("option", ["timeout", "rate"])
@pytest.mark.parametrize("value", _BAD_NUMBERS)
def test_invalid_timeout_and_rate(option: str, value: object, monkeypatch: pytest.MonkeyPatch) -> None:
    _lookup_spy(monkeypatch)
    with pytest.raises(InvalidOptionError):
        scan("192.0.2.10", ports=80, **{option: value})  # type: ignore[arg-type]


@pytest.mark.parametrize("option", ["concurrency", "max_hosts"])
@pytest.mark.parametrize("value", (*_BAD_INTS, math.nan, math.inf))
def test_invalid_concurrency_and_max_hosts(option: str, value: object, monkeypatch: pytest.MonkeyPatch) -> None:
    _lookup_spy(monkeypatch)
    with pytest.raises(InvalidOptionError):
        scan("192.0.2.10", ports=80, **{option: value})  # type: ignore[arg-type]


@pytest.mark.parametrize("value", (*_BAD_INTS, math.nan, math.inf, 5, 4.0, 6.0, "4"))
def test_invalid_family(value: object, monkeypatch: pytest.MonkeyPatch) -> None:
    _lookup_spy(monkeypatch)
    with pytest.raises(InvalidOptionError):
        scan("192.0.2.10", ports=80, family=value)  # type: ignore[arg-type]


@pytest.mark.parametrize("value", [0, 1, "true", None])
def test_invalid_shuffle(value: object, monkeypatch: pytest.MonkeyPatch) -> None:
    _lookup_spy(monkeypatch)
    with pytest.raises(InvalidOptionError):
        scan("192.0.2.10", ports=80, shuffle=value)  # type: ignore[arg-type]


@pytest.mark.parametrize("value", [1, "progress", object()])
def test_non_callable_on_progress(value: object, monkeypatch: pytest.MonkeyPatch) -> None:
    _lookup_spy(monkeypatch)
    with pytest.raises(InvalidOptionError):
        scan("192.0.2.10", ports=80, on_progress=value)  # type: ignore[arg-type]


@pytest.mark.parametrize("option", ["timeout", "rate"])
def test_huge_integer_options_are_rejected(option: str, monkeypatch: pytest.MonkeyPatch) -> None:
    _lookup_spy(monkeypatch)
    with pytest.raises(InvalidOptionError):
        scan("192.0.2.10", ports=80, **{option: _HUGE})  # type: ignore[arg-type]


def test_invalid_ports_rejected_before_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    called = _lookup_spy(monkeypatch)
    with pytest.raises(InvalidPortError):
        scan("missing.example", ports="not-a-port")
    assert called == []


def test_invalid_options_rejected_before_ports(monkeypatch: pytest.MonkeyPatch) -> None:
    called = _lookup_spy(monkeypatch)
    with pytest.raises(InvalidOptionError):
        scan("missing.example", ports="not-a-port", timeout=0)
    assert called == []


def test_empty_include_list_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    called = _lookup_spy(monkeypatch)
    with pytest.raises(InvalidTargetError):
        scan((), ports=80)
    assert called == []


def test_errors_only_report_without_starting_a_loop(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_run(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("probing loop started")

    monkeypatch.setattr(scanner, "run_probes", fail_run)
    monkeypatch.setattr(asyncio, "run", fail_run)
    report = scan("missing.example", ports=80)
    assert report.hosts == ()
    assert report.planned == 0
    assert report.completed == 0
    assert report.interrupted is False
    assert len(report.errors) == 1
    assert report.errors[0].target == "missing.example"
    assert report.errors[0].message == "Name or service not known"


def test_settings_store_floats_and_effective_concurrency(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_probe(monkeypatch)
    monkeypatch.setattr(scanner, "_open_file_limit", lambda: 100)
    report = scan("192.0.2.10", ports=80, timeout=2, rate=10, concurrency=200)
    assert report.settings.timeout == 2.0
    assert isinstance(report.settings.timeout, float)
    assert report.settings.rate == 10.0
    assert isinstance(report.settings.rate, float)
    assert report.settings.concurrency == 36
    assert report.settings.family is None
    assert report.settings.shuffle is False


def test_exclude_other_family_is_parsed_without_family_filter(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_probe(monkeypatch)
    report = scan("192.0.2.10", ports=80, exclude="2001:db8::1", family=4)
    assert [host.address for host in report.hosts] == ["192.0.2.10"]
    assert report.settings.family == 4


def test_mixed_family_ordering_with_fake_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _fake_probe(monkeypatch)
    report = scan(["2001:db8::1", "192.0.2.10"], ports=[80, 22])
    assert [host.address for host in report.hosts] == ["192.0.2.10", "2001:db8::1"]
    assert [host.family for host in report.hosts] == [4, 6]
    for host in report.hosts:
        assert [item.port for item in host.ports] == [22, 80]
    assert seen
    assert report.planned == 4
    assert report.completed == 4


def test_interrupt_after_all_probes_returns_completed_report(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_probe(monkeypatch)
    from lupaxa.port_scanner import api as api_module

    real_run = api_module._run_scan

    def run_then_interrupt(factory: object) -> None:
        real_run(factory)  # type: ignore[arg-type]
        raise KeyboardInterrupt

    monkeypatch.setattr(api_module, "_run_scan", run_then_interrupt)
    try:
        report = scan("192.0.2.10", ports=[80, 81], concurrency=1)
    except ScanInterrupted:
        pytest.fail("KeyboardInterrupt after every probe completed must return the report")
    assert report.interrupted is False
    assert report.completed == 2
    assert report.planned == 2


def test_callback_keyboard_interrupt_becomes_scan_interrupted(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_probe(monkeypatch)

    def on_progress(_progress: Progress) -> None:
        raise KeyboardInterrupt

    with pytest.raises(ScanInterrupted) as caught:
        scan("192.0.2.10", ports=[80, 81], concurrency=1, on_progress=on_progress)
    report = caught.value.report
    assert report.interrupted is True
    assert report.completed == 1
    assert len(report.hosts) == 1
    assert len(report.hosts[0].ports) == 1
    assert caught.value.__cause__ is None


def test_interrupt_during_resolution_stays_keyboard_interrupt(dns: DnsMap, monkeypatch: pytest.MonkeyPatch) -> None:
    dns["slow.example"] = ["192.0.2.10"]

    def interrupt(_hostname: str) -> list[IPAddress]:
        raise KeyboardInterrupt

    monkeypatch.setattr(targets, "_lookup", interrupt)
    with pytest.raises(KeyboardInterrupt) as caught:
        scan("slow.example", ports=80)
    assert type(caught.value) is KeyboardInterrupt


def test_scan_inside_asyncio_run(open_port: int) -> None:
    async def runner() -> Report:
        return scan("127.0.0.1", ports=open_port, timeout=2.0)

    report = asyncio.run(runner())
    assert report.hosts[0].ports[0].state == "open"
    assert report.interrupted is False


def test_helper_thread_propagates_exceptions_unchanged(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_probe(monkeypatch)

    def on_progress(_progress: Progress) -> None:
        raise RuntimeError("callback failed")

    async def runner() -> None:
        scan("192.0.2.10", ports=80, on_progress=on_progress)

    with pytest.raises(RuntimeError, match="callback failed"):
        asyncio.run(runner())


def test_on_progress_receives_progress_events(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_probe(monkeypatch)
    events: list[Progress] = []
    report = scan("192.0.2.10", ports=[22, 80], on_progress=events.append)
    assert [event.completed for event in events] == [1, 2]
    assert events[-1].total == 2
    assert events[-1].address == "192.0.2.10"
    assert report.completed == 2


def test_integer_timeout_and_rate_are_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_probe(monkeypatch)
    report = scan("192.0.2.10", ports=80, timeout=2, rate=5, family=4, shuffle=False)
    assert report.settings.timeout == 2.0
    assert report.settings.rate == 5.0
    assert report.settings.family == 4


def test_hostname_targets_use_dns_fixture(dns: DnsMap, monkeypatch: pytest.MonkeyPatch) -> None:
    dns["app.example"] = ["192.0.2.10"]
    _fake_probe(monkeypatch)
    report = scan("app.example", ports=80)
    assert report.hosts[0].address == "192.0.2.10"
    assert report.hosts[0].targets == ("app.example",)


def test_partial_hosts_omitted_on_interrupt(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_probe(monkeypatch)
    calls = 0

    def on_progress(_progress: Progress) -> None:
        nonlocal calls
        calls += 1
        raise KeyboardInterrupt

    with pytest.raises(ScanInterrupted) as caught:
        scan(["192.0.2.10", "192.0.2.11"], ports=80, concurrency=1, on_progress=on_progress)
    report = caught.value.report
    assert calls == 1
    assert report.interrupted is True
    assert [host.address for host in report.hosts] == ["192.0.2.10"]
    assert report.planned == 2
    assert report.completed == 1


@pytest.mark.skipif(os.name != "posix", reason="Unix signals only")
def test_sigint_while_probes_hang_raises_scan_interrupted(monkeypatch: pytest.MonkeyPatch) -> None:
    started = _hang_connect(monkeypatch)

    def deliver() -> None:
        started.wait(timeout=5)
        time.sleep(0.05)
        os.kill(os.getpid(), signal.SIGINT)

    worker = threading.Thread(target=deliver)
    worker.start()
    began = time.monotonic()
    with _default_sigint(), pytest.raises(ScanInterrupted) as caught:
        scan("192.0.2.10", ports=80, timeout=30.0, concurrency=1)
    elapsed = time.monotonic() - began
    worker.join(timeout=2)
    assert elapsed < 5
    assert caught.value.report.interrupted is True
    assert caught.value.report.planned == 1
    assert caught.value.report.completed == 0
    assert caught.value.report.hosts == ()


@pytest.mark.skipif(os.name != "posix", reason="Unix signals only")
def test_helper_thread_interrupt_before_loop_exists(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_probe(monkeypatch)
    entered = threading.Event()
    real_new_event_loop = asyncio.new_event_loop

    def delayed_loop() -> asyncio.AbstractEventLoop:
        entered.set()
        time.sleep(0.4)
        return real_new_event_loop()

    monkeypatch.setattr(asyncio, "new_event_loop", delayed_loop)

    def deliver() -> None:
        entered.wait(timeout=5)
        os.kill(os.getpid(), signal.SIGINT)

    worker = threading.Thread(target=deliver)
    worker.start()

    async def runner() -> None:
        scan("192.0.2.10", ports=80, timeout=5.0)

    began = time.monotonic()
    with _default_sigint(), pytest.raises(ScanInterrupted):
        asyncio.run(runner())
    elapsed = time.monotonic() - began
    worker.join(timeout=2)
    assert elapsed < 5


@pytest.mark.skipif(os.name != "posix", reason="Unix signals only")
def test_sigint_hanging_probe_inside_asyncio_run(monkeypatch: pytest.MonkeyPatch) -> None:
    started = _hang_connect(monkeypatch)

    def deliver() -> None:
        started.wait(timeout=5)
        time.sleep(0.05)
        os.kill(os.getpid(), signal.SIGINT)

    worker = threading.Thread(target=deliver)
    worker.start()

    async def runner() -> None:
        scan("192.0.2.10", ports=80, timeout=30.0, concurrency=1)

    began = time.monotonic()
    with _default_sigint(), pytest.raises(ScanInterrupted) as caught:
        asyncio.run(runner())
    elapsed = time.monotonic() - began
    worker.join(timeout=2)
    assert elapsed < 5
    assert caught.value.report.interrupted is True
    assert caught.value.report.completed == 0
    assert caught.value.report.hosts == ()


@pytest.mark.skipif(os.name != "posix", reason="Unix signals only")
def test_interrupt_after_helper_loop_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_probe(monkeypatch)
    closed = threading.Event()
    release = threading.Event()
    real_close = asyncio.BaseEventLoop.close

    def close_then_pause(self: asyncio.AbstractEventLoop) -> None:
        real_close(self)
        if threading.current_thread() is not threading.main_thread():
            closed.set()
            release.wait(timeout=5)

    monkeypatch.setattr(asyncio.BaseEventLoop, "close", close_then_pause)

    def deliver() -> None:
        closed.wait(timeout=5)
        os.kill(os.getpid(), signal.SIGINT)
        release.set()

    worker = threading.Thread(target=deliver)
    worker.start()

    async def collect() -> Report:
        return scan("192.0.2.10", ports=80, timeout=5.0)

    began = time.monotonic()
    try:
        with _default_sigint():
            report = asyncio.run(collect())
    except KeyboardInterrupt:
        worker.join(timeout=2)
        release.set()
        pytest.fail("KeyboardInterrupt after every probe completed must return the report")
    elapsed = time.monotonic() - began
    worker.join(timeout=2)
    release.set()
    assert elapsed < 5
    assert report.interrupted is False
    assert report.completed == 1
    assert report.planned == 1
    assert report.hosts[0].address == "192.0.2.10"
