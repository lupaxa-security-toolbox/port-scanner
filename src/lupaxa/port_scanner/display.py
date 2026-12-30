"""Rich progress, result tables, group listing, and CSV output."""

from __future__ import annotations

import csv
import os
import re
import time
import unicodedata
from collections.abc import Iterator
from contextlib import contextmanager
from typing import TextIO

from rich.console import Console
from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn
from rich.table import Table
from rich.text import Text

from lupaxa.port_scanner.models import STATES, HostReport, PortResult, Report
from lupaxa.port_scanner.models import Progress as ScanProgress
from lupaxa.port_scanner.scanner import ProgressCallback
from lupaxa.port_scanner.services import PORT_GROUPS

_STATE_STYLE = {
    "open": "green",
    "closed": "dim",
    "timeout": "yellow",
    "unreachable": "red",
    "error": "red",
}
_PORT_WIDTH = 6
_STATE_WIDTH = 12
_SERVICE_WIDTH = 16
_TIME_WIDTH = 12
_GROUP_WIDTH = 16
_PROGRESS_INTERVAL = 0.1
_COLUMNS_RE = re.compile(r"[0-9]{1,12}")


def clean(text: str) -> str:
    """Show control, format, and surrogate characters as visible escapes."""
    return "".join(char.encode("unicode_escape").decode("ascii") if unicodedata.category(char) in {"Cc", "Cf", "Cs"} else char for char in text)


def _console(stream: TextIO, *, color: bool) -> Console:
    terminal = bool(getattr(stream, "isatty", lambda: False)())
    coloured = color and terminal and "NO_COLOR" not in os.environ
    width = _width()
    return Console(file=stream, highlight=False, markup=False, emoji=False, force_terminal=terminal, color_system="standard" if coloured else None, width=width)


def _width() -> int | None:
    raw = os.environ.get("COLUMNS", "")
    if _COLUMNS_RE.fullmatch(raw) is None:
        return None
    return max(int(raw), 80)


def _plain(text: str, *, style: str = "") -> Text:
    return Text(clean(text), style=style)


def _rows(host: HostReport, show_all: bool) -> tuple[PortResult, ...]:
    return host.ports if show_all else host.open_ports


def _heading(host: HostReport) -> str:
    differing = [target for target in host.targets if target != host.address]
    if not differing:
        return host.address
    return f"{host.address} ({', '.join(differing)})"


def _service_cell(result: PortResult) -> Text:
    if result.service is None:
        return _plain("-", style="dim")
    return _plain(result.service)


def _time_cell(result: PortResult) -> Text:
    return _plain(f"{result.elapsed_ms:.2f} ms")


def _table() -> Table:
    table = Table(expand=True)
    table.add_column("Port", overflow="fold", width=_PORT_WIDTH)
    table.add_column("State", overflow="fold", width=_STATE_WIDTH)
    table.add_column("Usual Service", overflow="fold", width=_SERVICE_WIDTH)
    table.add_column("Time", overflow="fold", width=_TIME_WIDTH)
    table.add_column("Reason", overflow="fold", ratio=1)
    return table


@contextmanager
def progress_display(stream: TextIO, *, color: bool = True) -> Iterator[ProgressCallback]:
    """Yield a progress callback that drives a transient bar on a TTY."""
    terminal = bool(getattr(stream, "isatty", lambda: False)())
    if not terminal:

        def _ignore(_event: ScanProgress) -> None:
            return

        yield _ignore
        return
    console = _console(stream, color=color)
    opened = 0
    last = 0.0
    with Progress(TextColumn("{task.description}"), BarColumn(), MofNCompleteColumn(), TextColumn("{task.fields[opened]} open"), console=console, transient=True) as progress:
        task_id = progress.add_task("Scanning", total=1, opened=0)

        def on_progress(event: ScanProgress) -> None:
            nonlocal opened, last
            if event.result.is_open:
                opened += 1
            now = time.monotonic()
            if event.completed in {1, event.total} or now - last >= _PROGRESS_INTERVAL:
                progress.update(task_id, completed=event.completed, total=event.total, opened=opened)
                last = now

        yield on_progress


def render_report(report: Report, stream: TextIO, *, color: bool = True, show_all: bool = False) -> None:
    """Print host tables, the no-open-ports line, and the scan summary."""
    console = _console(stream, color=color)
    missing = 0
    for host in report.hosts:
        rows = _rows(host, show_all)
        if not host.open_ports:
            missing += 1
        if not rows:
            continue
        console.print(_plain(_heading(host), style="bold"))
        table = _table()
        for result in rows:
            table.add_row(_plain(str(result.port)), _plain(result.state, style=_STATE_STYLE[result.state]), _service_cell(result), _time_cell(result), _plain(result.reason))
        console.print(table)
    if not show_all and missing:
        noun = "host" if missing == 1 else "hosts"
        console.print(_plain(f"{missing} {noun} had no open ports."))
    counts = report.summary
    parts = ", ".join(f"{counts[state]} {state}" for state in STATES)
    prefix = "Partial scan" if report.interrupted else "Scanned"
    host_noun = "host" if len(report.hosts) == 1 else "hosts"
    probe_noun = "probe" if report.completed == 1 else "probes"
    console.print(_plain(f"{prefix}: {len(report.hosts)} {host_noun}, {report.completed} {probe_noun} in {report.duration_seconds:.2f}s: {parts}"))


def render_groups(stream: TextIO, *, color: bool = True) -> None:
    """Print each named port group and its ports."""
    console = _console(stream, color=color)
    table = Table(expand=True)
    table.add_column("Group", overflow="fold", width=_GROUP_WIDTH)
    table.add_column("Ports", overflow="fold", ratio=1)
    for name, ports in PORT_GROUPS.items():
        shown = "1-65535" if name == "all" else ", ".join(str(port) for port in ports)
        table.add_row(_plain(name), _plain(shown))
    console.print(table)


def write_csv(report: Report, stream: TextIO, *, show_all: bool = False) -> None:
    """Write the fixed CSV header and one row per shown result."""
    writer = csv.writer(stream, lineterminator="\n")
    writer.writerow(["address", "targets", "port", "state", "service", "elapsed_ms", "reason"])
    for host in report.hosts:
        targets = " ".join(host.targets)
        for result in _rows(host, show_all):
            service = "" if result.service is None else result.service
            writer.writerow([host.address, targets, result.port, result.state, service, result.elapsed_ms, result.reason])
