"""Command-line interface for port-scanner."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import TextIO

from lupaxa.port_scanner.api import scan
from lupaxa.port_scanner.display import clean, progress_display, render_groups, render_report, write_csv
from lupaxa.port_scanner.exceptions import InvalidInputError, InvalidTargetError, ResolutionError, ScanInterrupted
from lupaxa.port_scanner.models import Report
from lupaxa.port_scanner.ports import DEFAULT_PORTS, PortSpec
from lupaxa.port_scanner.targets import DEFAULT_MAX_HOSTS
from lupaxa.port_scanner.version import __version__

_ENTRY_SPLIT = re.compile(r"[,\s]+")
_INT_RE = re.compile(r"[0-9]{1,12}")
_FLOAT_RE = re.compile(r"(?:[0-9]{1,12}(?:\.[0-9]{0,12})?|\.[0-9]{1,12})")


def _parse_int(text: str) -> int:
    if _INT_RE.fullmatch(text) is None:
        raise argparse.ArgumentTypeError(f"invalid integer: {text}")
    return int(text)


def _parse_float(text: str) -> float:
    if _FLOAT_RE.fullmatch(text) is None:
        raise argparse.ArgumentTypeError(f"invalid number: {text}")
    return float(text)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="port-scanner", description="Scan hosts for open TCP ports and report their state.")
    parser.add_argument("targets", nargs="*", metavar="TARGET", help="host, address, CIDR block, or range; comma-separated values are allowed")
    parser.add_argument("-p", "--ports", action="extend", nargs=1, metavar="SPEC", help="ports, ranges, names, or groups; may be repeated")
    parser.add_argument("--exclude-ports", action="extend", nargs=1, metavar="SPEC", help="ports to leave out; may be repeated")
    parser.add_argument("--exclude", action="extend", nargs=1, metavar="TARGETS", help="targets to leave out; may be repeated")
    parser.add_argument("--targets-file", action="extend", nargs=1, metavar="FILE", help="file of targets; may be repeated")
    parser.add_argument("--ports-file", action="extend", nargs=1, metavar="FILE", help="file of ports; may be repeated")
    family = parser.add_mutually_exclusive_group()
    family.add_argument("--ipv4", action="store_true", help="scan IPv4 addresses only")
    family.add_argument("--ipv6", action="store_true", help="scan IPv6 addresses only")
    parser.add_argument("--timeout", type=_parse_float, default=2.0, help="seconds to wait for each connection (default: 2)")
    parser.add_argument("--concurrency", type=_parse_int, default=200, help="maximum simultaneous connections (default: 200)")
    parser.add_argument("--rate", type=_parse_float, default=None, help="maximum new connections per second")
    parser.add_argument("--shuffle", action="store_true", help="probe address and port pairs in random order")
    parser.add_argument("--max-hosts", type=_parse_int, default=DEFAULT_MAX_HOSTS, help=f"maximum addresses to scan (default: {DEFAULT_MAX_HOSTS})")
    parser.add_argument("--all", action="store_true", help="show every result, not only open ports")
    parser.add_argument("--format", choices=("table", "json", "csv"), default="table", help="output format (default: table)")
    parser.add_argument("-o", "--output", metavar="FILE", help="write the chosen format to FILE")
    parser.add_argument("--list-groups", action="store_true", help="print named port groups and exit")
    parser.add_argument("--no-color", action="store_true", help="disable colour in table output")
    parser.add_argument("--version", action="version", version=__version__)
    return parser


def _exit_code(exc: SystemExit) -> int:
    code = exc.code
    if code in (0, None):
        return 0
    if isinstance(code, int):
        return code
    return 2


def _read_entries(path: str) -> list[str]:
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError) as exc:
        raise InvalidInputError(f"Cannot read {path}") from exc
    entries: list[str] = []
    for line in text.splitlines():
        content = line.split("#", 1)[0]
        for part in _ENTRY_SPLIT.split(content):
            if part:
                entries.append(part)
    if not entries:
        raise InvalidInputError(f"No entries in {path}")
    return entries


def _check_output(path: str) -> None:
    target = Path(path)
    if target.exists() and target.is_dir():
        raise OSError(f"Output path is a directory: {path}")
    if target.exists():
        if not os.access(target, os.W_OK):
            raise OSError(f"Cannot write {path}")
        return
    parent = target.parent if target.parent != Path("") else Path(".")
    if not parent.is_dir() or not os.access(parent, os.W_OK):
        raise OSError(f"Cannot write {path}")


def _collect_targets(args: argparse.Namespace) -> list[str]:
    targets = list(args.targets)
    for path in args.targets_file or []:
        targets.extend(_read_entries(path))
    if not targets:
        raise InvalidTargetError("No targets")
    return targets


def _collect_ports(args: argparse.Namespace) -> PortSpec:
    ports = list(args.ports or [])
    files = list(args.ports_file or [])
    for path in files:
        ports.extend(_read_entries(path))
    if not args.ports and not files:
        return DEFAULT_PORTS
    return ports


def _family(args: argparse.Namespace) -> int | None:
    if args.ipv4:
        return 4
    if args.ipv6:
        return 6
    return None


def _print_errors(report: Report) -> None:
    for error in report.errors:
        print(f"{clean(error.target)}: {clean(error.message)}", file=sys.stderr)


def _write_report(report: Report, stream: TextIO, *, output_format: str, color: bool, show_all: bool) -> None:
    if output_format == "json":
        stream.write(json.dumps(report.to_dict(open_only=not show_all), indent=2))
        stream.write("\n")
        return
    if output_format == "csv":
        write_csv(report, stream, show_all=show_all)
        return
    render_report(report, stream, color=color, show_all=show_all)


def _emit(report: Report, args: argparse.Namespace, *, color: bool) -> None:
    if args.output is None:
        _write_report(report, sys.stdout, output_format=args.format, color=color, show_all=args.all)
        return
    with open(args.output, "w", encoding="utf-8", newline="") as handle:
        _write_report(report, handle, output_format=args.format, color=False, show_all=args.all)


def main(argv: list[str] | None = None) -> int:
    """Parse arguments, scan, write the report, and return the process exit code."""
    parser = _parser()
    try:
        args = parser.parse_intermixed_args(argv)
    except SystemExit as exc:
        return _exit_code(exc)
    color = not args.no_color
    if args.list_groups:
        render_groups(sys.stdout, color=color)
        return 0
    if args.output is not None:
        try:
            _check_output(args.output)
        except OSError as exc:
            print(clean(str(exc)), file=sys.stderr)
            return 1
    try:
        targets = _collect_targets(args)
        ports = _collect_ports(args)
        exclude = tuple(args.exclude) if args.exclude else ()
        exclude_ports = tuple(args.exclude_ports) if args.exclude_ports else ()
        interrupted = False
        try:
            with progress_display(sys.stderr, color=color) as on_progress:
                report = scan(
                    targets,
                    ports,
                    exclude=exclude,
                    exclude_ports=exclude_ports,
                    family=_family(args),
                    timeout=args.timeout,
                    concurrency=args.concurrency,
                    rate=args.rate,
                    shuffle=args.shuffle,
                    max_hosts=args.max_hosts,
                    on_progress=on_progress,
                )
        except ScanInterrupted as exc:
            report = exc.report
            interrupted = True
        except KeyboardInterrupt:
            return 130
        _print_errors(report)
        try:
            _emit(report, args, color=color)
        except OSError as exc:
            if interrupted:
                return 130
            print(clean(str(exc)), file=sys.stderr)
            return 1
        if interrupted:
            return 130
        return 1 if report.errors else 0
    except InvalidInputError as exc:
        print(clean(str(exc)), file=sys.stderr)
        return 2
    except ResolutionError as exc:
        print(clean(str(exc)), file=sys.stderr)
        return 1
