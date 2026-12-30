"""Public scan entry point, option validation, and interruption handling."""

from __future__ import annotations

import asyncio
import math
import signal
import threading
import time
from collections.abc import Callable, Coroutine, Sequence
from typing import Any

from lupaxa.port_scanner.exceptions import InvalidOptionError, InvalidTargetError, ScanInterrupted
from lupaxa.port_scanner.models import HostReport, Report, Settings, TargetError
from lupaxa.port_scanner.ports import DEFAULT_PORTS, PortSpec, select_ports
from lupaxa.port_scanner.scanner import ProgressCallback, Results, effective_concurrency, run_probes
from lupaxa.port_scanner.targets import DEFAULT_MAX_HOSTS, Host, TargetSpec, parse_targets, resolve_targets

_CoroFactory = Callable[[], Coroutine[Any, Any, None]]
_THREAD_STOP = (Exception, KeyboardInterrupt, SystemExit)


def scan(
    targets: TargetSpec,
    ports: PortSpec = DEFAULT_PORTS,
    *,
    exclude: TargetSpec = (),
    exclude_ports: PortSpec = (),
    family: int | None = None,
    timeout: float = 2.0,
    concurrency: int = 200,
    rate: float | None = None,
    shuffle: bool = False,
    max_hosts: int = DEFAULT_MAX_HOSTS,
    on_progress: ProgressCallback | None = None,
) -> Report:
    """Validate options, resolve targets, probe, and return a complete report."""
    timeout_value = _require_positive_float(timeout, "timeout")
    rate_value = None if rate is None else _require_positive_float(rate, "rate")
    concurrency_value = _require_positive_int(concurrency, "concurrency")
    max_hosts_value = _require_positive_int(max_hosts, "max_hosts")
    family_value = _require_family(family)
    shuffle_value = _require_bool(shuffle, "shuffle")
    _require_progress(on_progress)

    selected = select_ports(ports, exclude_ports)
    include = parse_targets(targets, family=family_value)
    if not include:
        raise InvalidTargetError("No targets")
    excluded = parse_targets(exclude, family=None)
    hosts, errors = resolve_targets(include, excluded, family=family_value, max_hosts=max_hosts_value)

    settings = Settings(timeout=timeout_value, concurrency=effective_concurrency(concurrency_value), rate=rate_value, shuffle=shuffle_value, family=family_value)
    if not hosts:
        return Report(settings=settings, planned=0, hosts=(), errors=errors, duration_seconds=0.0, interrupted=False)

    results: Results = {}
    planned = len(hosts) * len(selected)
    started = time.monotonic()
    try:
        _run_scan(lambda: run_probes(hosts, selected, settings, results, on_progress))
    except KeyboardInterrupt:
        duration = time.monotonic() - started
        completed = sum(len(bucket) for bucket in results.values())
        if completed >= planned:
            return _build_report(hosts, results, settings, errors, planned, duration, interrupted=False)
        raise ScanInterrupted(_build_report(hosts, results, settings, errors, planned, duration, interrupted=True)) from None
    duration = time.monotonic() - started
    return _build_report(hosts, results, settings, errors, planned, duration, interrupted=False)


def _require_positive_float(value: object, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise InvalidOptionError(f"Invalid {name}")
    try:
        finite = math.isfinite(value)
    except OverflowError as exc:
        raise InvalidOptionError(f"Invalid {name}") from exc
    if not finite or value <= 0:
        raise InvalidOptionError(f"Invalid {name}")
    return float(value)


def _require_positive_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise InvalidOptionError(f"Invalid {name}")
    return value


def _require_family(value: object) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value not in (4, 6):
        raise InvalidOptionError("Invalid family")
    return value


def _require_bool(value: object, name: str) -> bool:
    if not isinstance(value, bool):
        raise InvalidOptionError(f"Invalid {name}")
    return value


def _require_progress(value: object) -> None:
    if value is not None and not callable(value):
        raise InvalidOptionError("Invalid on_progress")


def _run_scan(factory: _CoroFactory) -> None:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        asyncio.run(factory())
        return
    _run_scan_in_thread(factory)


def _run_scan_in_thread(factory: _CoroFactory) -> None:
    lock = threading.Lock()
    done = threading.Event()
    state: dict[str, object] = {"loop": None, "task": None, "error": None, "cancel": False}

    def runner() -> None:
        loop: asyncio.AbstractEventLoop | None = None
        try:
            with lock:
                if state["cancel"]:
                    return
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            with lock:
                state["loop"] = loop
                cancelled = bool(state["cancel"])
            if cancelled:
                return
            task: asyncio.Task[None] = loop.create_task(factory())
            with lock:
                state["task"] = task
                cancelled = bool(state["cancel"])
            if cancelled:
                task.cancel()
            loop.run_until_complete(task)
        except asyncio.CancelledError as exc:
            state["error"] = exc
        except _THREAD_STOP as exc:
            state["error"] = exc
        finally:
            with lock:
                state["loop"] = None
                state["task"] = None
            if loop is not None:
                try:
                    _shutdown_loop(loop)
                except asyncio.CancelledError as exc:
                    if state["error"] is None:
                        state["error"] = exc
                except _THREAD_STOP as exc:
                    if state["error"] is None:
                        state["error"] = exc
                asyncio.set_event_loop(None)
            done.set()

    thread = threading.Thread(target=runner, name="port-scanner-loop", daemon=True)
    # asyncio.run turns SIGINT into a cancellation that cannot arrive while this thread blocks.
    previous_handler = signal.getsignal(signal.SIGINT)
    take_over = threading.current_thread() is threading.main_thread() and previous_handler is not None
    if take_over:
        signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        thread.start()
        try:
            _wait_for(done)
        except KeyboardInterrupt:
            with lock:
                state["cancel"] = True
                loop = state["loop"]
                task = state["task"]
                if isinstance(loop, asyncio.AbstractEventLoop) and isinstance(task, asyncio.Future):
                    loop.call_soon_threadsafe(task.cancel)
            thread.join()
            raise
        thread.join()
        error = state["error"]
        if isinstance(error, (*_THREAD_STOP, asyncio.CancelledError)):
            raise error
    finally:
        if take_over:
            signal.signal(signal.SIGINT, previous_handler)


def _wait_for(done: threading.Event) -> None:
    done.wait()


def _shutdown_loop(loop: asyncio.AbstractEventLoop) -> None:
    try:
        pending = asyncio.all_tasks(loop)
        for pending_task in pending:
            pending_task.cancel()
        if pending:
            loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
        loop.run_until_complete(loop.shutdown_asyncgens())
        loop.run_until_complete(loop.shutdown_default_executor())
    finally:
        loop.close()


def _build_report(hosts: Sequence[Host], results: Results, settings: Settings, errors: Sequence[TargetError], planned: int, duration: float, *, interrupted: bool) -> Report:
    reports: list[HostReport] = []
    for index, host in enumerate(hosts):
        bucket = results.get(index, [])
        if interrupted and not bucket:
            continue
        ports = tuple(sorted(bucket, key=lambda item: item.port))
        reports.append(HostReport(address=str(host.address), family=host.address.version, targets=host.targets, ports=ports))
    return Report(settings=settings, planned=planned, hosts=tuple(reports), errors=tuple(errors), duration_seconds=duration, interrupted=interrupted)
