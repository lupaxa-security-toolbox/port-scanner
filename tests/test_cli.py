"""CLI tables, JSON, CSV, input files, colour, and exit codes."""

from __future__ import annotations

import csv
import json
import os
import re
import sys
from io import StringIO
from pathlib import Path

import pytest

from lupaxa.port_scanner import scanner, service_name
from lupaxa.port_scanner.cli import main
from lupaxa.port_scanner.display import _width, clean, progress_display, render_groups, render_report, write_csv
from lupaxa.port_scanner.exceptions import ScanInterrupted
from lupaxa.port_scanner.models import HostReport, PortResult, Progress, Report, Settings
from lupaxa.port_scanner.targets import IPAddress
from lupaxa.port_scanner.version import __version__
from tests.conftest import DnsMap

_CSV_HEADER = "address,targets,port,state,service,elapsed_ms,reason"


class _Tty(StringIO):
    def isatty(self) -> bool:
        return True


def _clear_colour_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    monkeypatch.setenv("TERM", "xterm")
    monkeypatch.delenv("COLUMNS", raising=False)


def _compact(text: str) -> str:
    return "".join(text.split())


def _closed_result(port: int, *, reason: str = "connection refused", service: str | None = None) -> PortResult:
    return PortResult(port=port, state="closed", service=service_name(port) if service is None else service, elapsed_ms=1.25, reason=reason)


def _open_result(port: int, *, reason: str = "connected", service: str | None = None, elapsed_ms: float = 12.34) -> PortResult:
    return PortResult(port=port, state="open", service=service_name(port) if service is None else service, elapsed_ms=elapsed_ms, reason=reason)


def _fake_probe(monkeypatch: pytest.MonkeyPatch, results: dict[tuple[str, int], PortResult] | None = None) -> list[tuple[str, int]]:
    seen: list[tuple[str, int]] = []

    async def probe(address: IPAddress, port: int, timeout: float) -> PortResult:
        seen.append((str(address), port))
        if results is not None and (str(address), port) in results:
            return results[(str(address), port)]
        if results is not None:
            for (host, mapped), result in results.items():
                if host == "*" and mapped == port:
                    return result
        return _closed_result(port)

    monkeypatch.setattr(scanner, "probe", probe)
    return seen


def _sample_report(*, interrupted: bool = False) -> Report:
    open_port = _open_result(22)
    closed_port = _closed_result(80)
    unknown = PortResult(port=81, state="open", service=None, elapsed_ms=12.34, reason="connected")
    host = HostReport(address="192.0.2.10", family=4, targets=("example.com",), ports=(open_port, closed_port, unknown))
    empty = HostReport(address="192.0.2.11", family=4, targets=("192.0.2.11",), ports=(_closed_result(22), _closed_result(80)))
    return Report(settings=Settings(), planned=5, hosts=(host, empty), duration_seconds=1.5, interrupted=interrupted)


def _render(report: Report, *, show_all: bool = False) -> str:
    stream = StringIO()
    render_report(report, stream, show_all=show_all)
    return stream.getvalue()


def test_clean_escapes_control_characters() -> None:
    assert clean("a\tb") == "a\\tb"
    assert clean("ok\x1b[31m") == "ok\\x1b[31m"
    assert clean("keep[bold]text") == "keep[bold]text"
    assert clean("zw\u200bsp") == "zw\\u200bsp"
    assert clean("lone\ud800end") == "lone\\ud800end"


def test_help_returns_zero(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--help"]) == 0
    assert "usage:" in capsys.readouterr().out.lower()


def test_version_prints_package_version(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--version"]) == 0
    assert capsys.readouterr().out.strip() == __version__


def test_missing_target_exits_2(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 2
    assert capsys.readouterr().err


def test_ipv4_with_ipv6_exits_2(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["192.0.2.10", "--ipv4", "--ipv6"]) == 2
    assert capsys.readouterr().err


def test_invalid_ports_exit_2(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["192.0.2.10", "-p", "not-a-port"]) == 2
    assert capsys.readouterr().err


def test_list_groups_without_targets(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--list-groups"]) == 0
    out = capsys.readouterr().out
    compact = _compact(out)
    for name in ("all", "common", "web", "remote-access", "databases", "mail", "file-sharing", "messaging", "containers"):
        assert name in compact
    assert "1-65535" in compact
    assert "80" in compact
    stream = StringIO()
    render_groups(stream)
    assert "1-65535" in stream.getvalue()


def test_default_table_lists_only_open_ports(open_port: int, closed_port: int, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["127.0.0.1", "-p", f"{open_port},{closed_port}"]) == 0
    captured = capsys.readouterr()
    compact = _compact(captured.out)
    assert str(open_port) in compact
    assert "open" in compact
    assert re.search(r"[0-9]+\.[0-9]{2} ms", captured.out)
    assert "UsualService" in compact
    assert "Reason" in compact
    assert str(closed_port) not in compact
    assert "\x1b" not in captured.out
    assert "\x1b" not in captured.err


def test_all_table_lists_every_result(open_port: int, closed_port: int, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["127.0.0.1", "-p", f"{open_port},{closed_port}", "--all"]) == 0
    compact = _compact(capsys.readouterr().out)
    assert str(open_port) in compact
    assert str(closed_port) in compact
    assert "closed" in compact
    assert "noopenports" not in compact


def test_default_json_filters_ports(open_port: int, closed_port: int, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["127.0.0.1", "-p", f"{open_port},{closed_port}", "--format", "json"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["interrupted"] is False
    ports = printed["hosts"][0]["ports"]
    assert [item["port"] for item in ports] == [open_port]
    assert printed["summary"]["closed"] == 1
    assert printed["summary"]["open"] == 1


def test_all_json_includes_every_port(open_port: int, closed_port: int, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["127.0.0.1", "-p", f"{open_port},{closed_port}", "--all", "--format", "json"]) == 0
    printed = json.loads(capsys.readouterr().out)
    ports = {item["port"]: item["state"] for item in printed["hosts"][0]["ports"]}
    assert ports[open_port] == "open"
    assert ports[closed_port] == "closed"


def test_csv_header_is_exact_with_no_rows(closed_port: int, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["127.0.0.1", "-p", str(closed_port), "--format", "csv"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == _CSV_HEADER
    assert lines[1:] == []


def test_default_csv_lists_only_open_ports(open_port: int, closed_port: int, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["127.0.0.1", "-p", f"{open_port},{closed_port}", "--format", "csv"]) == 0
    rows = list(csv.DictReader(StringIO(capsys.readouterr().out)))
    assert [row["port"] for row in rows] == [str(open_port)]
    assert rows[0]["address"] == "127.0.0.1"
    assert rows[0]["state"] == "open"
    assert rows[0]["reason"] == "connected"


def test_all_csv_lists_every_port(open_port: int, closed_port: int, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["127.0.0.1", "-p", f"{open_port},{closed_port}", "--all", "--format", "csv"]) == 0
    rows = list(csv.DictReader(StringIO(capsys.readouterr().out)))
    assert {row["port"] for row in rows} == {str(open_port), str(closed_port)}


def test_write_csv_empty_service_and_header() -> None:
    report = _sample_report()
    stream = StringIO()
    write_csv(report, stream, show_all=False)
    text = stream.getvalue()
    assert text.splitlines()[0] == _CSV_HEADER
    rows = list(csv.DictReader(StringIO(text)))
    unknown = next(row for row in rows if row["port"] == "81")
    assert unknown["service"] == ""
    assert unknown["targets"] == "example.com"
    stream = StringIO()
    write_csv(Report(settings=Settings(), planned=0), stream)
    assert stream.getvalue() == f"{_CSV_HEADER}\n"


def test_render_report_heading_time_and_missing_service() -> None:
    text = _render(_sample_report())
    assert "192.0.2.10 (example.com)" in text
    assert "12.34 ms" in text
    compact = _compact(text)
    assert "UsualService" in compact
    lines = [line for line in text.splitlines() if "81" in line and "open" in line]
    assert lines
    assert "-" in lines[0]
    assert "no open ports" in text.lower()
    all_text = _render(_sample_report(), show_all=True)
    assert "no open ports" not in all_text.lower()
    assert "192.0.2.11" in all_text


def test_interrupted_summary_is_partial() -> None:
    text = _render(_sample_report(interrupted=True), show_all=True)
    assert "partial" in text.lower()


def test_repeated_ports_and_targets(dns: DnsMap, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    dns["app.example"] = ["192.0.2.10"]
    dns["db.example"] = ["192.0.2.11"]
    seen = _fake_probe(monkeypatch)
    assert main(["app.example", "-p", "22", "db.example", "-p", "80", "--all", "--format", "json"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert {host["address"] for host in printed["hosts"]} == {"192.0.2.10", "192.0.2.11"}
    assert {port for _address, port in seen} == {22, 80}


def test_intermixed_host_and_ports(dns: DnsMap, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    dns["one.example"] = ["192.0.2.10"]
    dns["two.example"] = ["192.0.2.11"]
    seen = _fake_probe(monkeypatch)
    assert main(["one.example", "-p", "22", "two.example"]) == 0
    assert {address for address, _port in seen} == {"192.0.2.10", "192.0.2.11"}
    assert {port for _address, port in seen} == {22}


def test_input_files_with_comments(tmp_path: Path, dns: DnsMap, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    dns["app.example"] = ["192.0.2.10"]
    targets = tmp_path / "targets.txt"
    ports = tmp_path / "ports.txt"
    targets.write_text("# hosts\napp.example, 192.0.2.11\n\n192.0.2.12  # extra\n", encoding="utf-8")
    ports.write_text("22, 80\n# skip\n443\n", encoding="utf-8")
    seen = _fake_probe(monkeypatch)
    assert main(["--targets-file", str(targets), "--ports-file", str(ports), "--all", "--format", "csv"]) == 0
    assert {address for address, _port in seen} == {"192.0.2.10", "192.0.2.11", "192.0.2.12"}
    assert {port for _address, port in seen} == {22, 80, 443}
    rows = list(csv.DictReader(StringIO(capsys.readouterr().out)))
    assert rows


def test_ports_file_alone_skips_default_range(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ports = tmp_path / "ports.txt"
    ports.write_text("22\n", encoding="utf-8")
    seen = _fake_probe(monkeypatch)
    assert main(["192.0.2.10", "--ports-file", str(ports)]) == 0
    assert seen == [("192.0.2.10", 22)]


def test_repeated_exclude_and_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    first = tmp_path / "a.txt"
    second = tmp_path / "b.txt"
    first.write_text("22\n", encoding="utf-8")
    second.write_text("80\n", encoding="utf-8")
    seen = _fake_probe(monkeypatch)
    argv = ["192.0.2.10-192.0.2.12", "--ports-file", str(first), "--ports-file", str(second), "--exclude", "192.0.2.11", "--exclude", "192.0.2.12"]
    assert main(argv) == 0
    assert {address for address, _port in seen} == {"192.0.2.10"}
    assert {port for _address, port in seen} == {22, 80}


def test_unreadable_and_empty_files_exit_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    missing = tmp_path / "missing.txt"
    empty = tmp_path / "empty.txt"
    empty.write_text("# only comments\n\n", encoding="utf-8")
    assert main(["192.0.2.10", "--targets-file", str(missing)]) == 2
    assert capsys.readouterr().err
    assert main(["--targets-file", str(empty)]) == 2
    assert capsys.readouterr().err


def test_output_leaves_stdout_empty(tmp_path: Path, open_port: int, capsys: pytest.CaptureFixture[str]) -> None:
    dest = tmp_path / "report.json"
    assert main(["127.0.0.1", "-p", str(open_port), "--format", "json", "-o", str(dest)]) == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    printed = json.loads(dest.read_text(encoding="utf-8"))
    assert printed["hosts"][0]["ports"][0]["port"] == open_port
    assert "\x1b" not in dest.read_text(encoding="utf-8")


def test_invalid_input_leaves_existing_output_intact(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    dest = tmp_path / "keep.txt"
    dest.write_text("keep-me\n", encoding="utf-8")
    assert main(["192.0.2.10", "-p", "not-a-port", "-o", str(dest)]) == 2
    assert dest.read_text(encoding="utf-8") == "keep-me\n"
    assert capsys.readouterr().out == ""


def test_unresolved_target_exits_1(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["missing.example", "-p", "80"]) == 1
    captured = capsys.readouterr()
    assert "missing.example:" in captured.err
    assert "Name or service not known" in captured.err


def test_failed_exclusion_exits_1(dns: DnsMap, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    dns["app.example"] = ["192.0.2.10"]
    _fake_probe(monkeypatch)
    assert main(["app.example", "--exclude", "missing.example", "-p", "80"]) == 1
    err = capsys.readouterr().err
    assert "missing.example" in err
    assert "cannot resolve excluded target missing.example" in err


def test_unwritable_output_exits_1(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    _fake_probe(monkeypatch)
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("x", encoding="utf-8")
    dest = blocker / "out.txt"
    assert main(["192.0.2.10", "-p", "80", "-o", str(dest)]) == 1
    assert capsys.readouterr().err


def test_directory_output_exits_1(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["192.0.2.10", "-p", "80", "-o", str(tmp_path)]) == 1
    assert capsys.readouterr().err


def test_interrupt_writes_partial_output_and_exits_130(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    report = _sample_report(interrupted=True)

    def boom(*_args: object, **_kwargs: object) -> Report:
        raise ScanInterrupted(report)

    monkeypatch.setattr("lupaxa.port_scanner.cli.scan", boom)
    assert main(["192.0.2.10", "-p", "22", "--all"]) == 130
    captured = capsys.readouterr()
    assert "192.0.2.10" in captured.out
    assert "partial" in captured.out.lower()


def test_interrupt_exit_130_even_if_write_fails(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    report = _sample_report(interrupted=True)

    def boom(*_args: object, **_kwargs: object) -> Report:
        raise ScanInterrupted(report)

    monkeypatch.setattr("lupaxa.port_scanner.cli.scan", boom)
    dest = tmp_path / "out.txt"
    dest.write_text("old\n", encoding="utf-8")

    def fail_open(*_args: object, **_kwargs: object) -> object:
        raise OSError("disk full")

    monkeypatch.setattr("builtins.open", fail_open)
    assert main(["192.0.2.10", "-p", "22", "-o", str(dest)]) == 130


def test_keyboard_interrupt_before_scan_exits_130(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_args: object, **_kwargs: object) -> Report:
        raise KeyboardInterrupt

    monkeypatch.setattr("lupaxa.port_scanner.cli.scan", boom)
    assert main(["192.0.2.10", "-p", "22"]) == 130


def test_piped_output_has_no_ansi(open_port: int, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.setenv("NO_COLOR", "1")
    assert main(["127.0.0.1", "-p", str(open_port)]) == 0
    captured = capsys.readouterr()
    assert "\x1b" not in captured.out
    assert "\x1b" not in captured.err


def test_no_color_disables_ansi_on_a_tty(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_colour_env(monkeypatch)
    monkeypatch.setenv("NO_COLOR", "1")
    stream = _Tty()
    render_report(_sample_report(), stream, color=True)
    assert "\x1b" not in stream.getvalue()
    stream = _Tty()
    render_report(_sample_report(), stream, color=False)
    assert "\x1b" not in stream.getvalue()


def test_tty_output_uses_ansi(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_colour_env(monkeypatch)
    stream = _Tty()
    render_report(_sample_report(), stream, color=True)
    assert "\x1b[" in stream.getvalue()


def test_no_color_flag_through_main_suppresses_ansi_on_a_tty(open_port: int, monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_colour_env(monkeypatch)
    coloured = _Tty()
    monkeypatch.setattr(sys, "stdout", coloured)
    monkeypatch.setattr(sys, "stderr", _Tty())
    assert main(["127.0.0.1", "-p", str(open_port)]) == 0
    assert "\x1b[" in coloured.getvalue()
    stdout = _Tty()
    monkeypatch.setattr(sys, "stdout", stdout)
    monkeypatch.setattr(sys, "stderr", _Tty())
    assert main(["127.0.0.1", "-p", str(open_port), "--no-color"]) == 0
    assert "\x1b" not in stdout.getvalue()


def test_markup_is_literal_and_escape_is_visible(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    result = PortResult(port=80, state="open", service="[bold]http", elapsed_ms=12.34, reason="keep\x1bme")
    _fake_probe(monkeypatch, {("*", 80): result})
    assert main(["192.0.2.10", "-p", "80"]) == 0
    out = capsys.readouterr().out
    assert "[bold]http" in _compact(out)
    assert "keep\\x1bme" in _compact(out)
    assert "\x1b" not in out


@pytest.mark.parametrize("columns", [80, 140])
def test_tables_share_width(monkeypatch: pytest.MonkeyPatch, columns: int) -> None:
    monkeypatch.setenv("COLUMNS", str(columns))
    report = Report(
        settings=Settings(),
        planned=4,
        hosts=(
            HostReport(address="192.0.2.10", family=4, targets=("192.0.2.10",), ports=(_open_result(22),)),
            HostReport(address="192.0.2.11", family=4, targets=("192.0.2.11",), ports=(_open_result(80),)),
        ),
        duration_seconds=0.2,
    )
    tops = [line for line in _render(report).splitlines() if line.startswith("┏")]
    assert len(tops) == 2
    assert {len(line) for line in tops} == {columns}
    assert len({line.index("┳") for line in tops}) == 1


def test_errors_go_to_stderr_for_json(dns: DnsMap, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    dns["app.example"] = ["192.0.2.10"]
    _fake_probe(monkeypatch)
    assert main(["app.example", "missing.example", "-p", "80", "--format", "json"]) == 1
    captured = capsys.readouterr()
    printed = json.loads(captured.out)
    assert printed["errors"][0]["target"] == "missing.example"
    assert "missing.example:" in captured.err


def test_utf8_sig_targets_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "targets.txt"
    path.write_bytes(b"\xef\xbb\xbf192.0.2.10\n")
    seen = _fake_probe(monkeypatch)
    assert main(["--targets-file", str(path), "-p", "80"]) == 0
    assert seen == [("192.0.2.10", 80)]


def test_default_ports_are_1_to_1024(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _fake_probe(monkeypatch)
    assert main(["192.0.2.10"]) == 0
    assert [port for _address, port in seen] == list(range(1, 1025))


def test_comma_separated_positional_targets(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _fake_probe(monkeypatch)
    assert main(["192.0.2.10,192.0.2.11", "-p", "80"]) == 0
    assert {address for address, _port in seen} == {"192.0.2.10", "192.0.2.11"}


@pytest.mark.skipif(os.name != "posix", reason="permission bits")
def test_readonly_output_file_exits_1(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    _fake_probe(monkeypatch)
    dest = tmp_path / "locked.txt"
    dest.write_text("keep\n", encoding="utf-8")
    dest.chmod(0o444)
    try:
        if os.access(dest, os.W_OK):
            pytest.skip("filesystem does not honour write bits")
        code = main(["192.0.2.10", "-p", "80", "-o", str(dest)])
        assert dest.read_text(encoding="utf-8") == "keep\n"
    finally:
        dest.chmod(0o644)
    assert code == 1
    assert capsys.readouterr().err


@pytest.mark.parametrize(
    ("flag", "value"),
    [
        ("--timeout", "nan"),
        ("--timeout", "inf"),
        ("--timeout", "+2"),
        ("--timeout", "-1"),
        ("--timeout", "1e2"),
        ("--timeout", "2,5"),
        ("--timeout", "1.2.3"),
        ("--timeout", "1234567890123"),
        ("--rate", "nan"),
        ("--rate", "1e-2"),
        ("--concurrency", "2.0"),
        ("--concurrency", "1e2"),
        ("--concurrency", "+200"),
        ("--concurrency", "1234567890123"),
        ("--max-hosts", "2.5"),
        ("--max-hosts", "0x10"),
    ],
)
def test_invalid_numeric_spellings_exit_2(flag: str, value: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    _fake_probe(monkeypatch)
    assert main(["192.0.2.10", "-p", "80", flag, value]) == 2
    assert capsys.readouterr().err


@pytest.mark.parametrize("timeout", ["2", "0.5", ".5", "5."])
def test_accepted_timeout_spellings(timeout: str, monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _fake_probe(monkeypatch)
    assert main(["192.0.2.10", "-p", "80", "--timeout", timeout]) == 0
    assert seen == [("192.0.2.10", 80)]


def test_exclude_ports_skips_listed_ports(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _fake_probe(monkeypatch)
    assert main(["192.0.2.10", "-p", "22,80,443", "--exclude-ports", "80", "--exclude-ports", "443"]) == 0
    assert seen == [("192.0.2.10", 22)]


def test_progress_bar_on_fake_tty(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_colour_env(monkeypatch)
    stream = _Tty()
    event = Progress(completed=1, total=2, address="192.0.2.10", result=_open_result(80))
    with progress_display(stream) as on_progress:
        on_progress(event)
        drawn = stream.getvalue()
    compact = _compact(drawn)
    assert drawn
    assert "Scanning" in compact
    assert "open" in compact


def test_progress_bar_silent_when_not_a_tty() -> None:
    stream = StringIO()
    event = Progress(completed=1, total=1, address="192.0.2.10", result=_open_result(80))
    with progress_display(stream) as on_progress:
        on_progress(event)
    assert stream.getvalue() == ""


def test_unbounded_columns_are_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("COLUMNS", "9" * 13)
    assert _width() is None
    monkeypatch.setenv("COLUMNS", "²")
    assert _width() is None
    monkeypatch.setenv("COLUMNS", "140")
    assert _width() == 140
