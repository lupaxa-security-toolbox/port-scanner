"""Models, result serialisation, and the exception hierarchy."""

from __future__ import annotations

from dataclasses import FrozenInstanceError, fields, is_dataclass

import pytest

from lupaxa.port_scanner.exceptions import InvalidInputError, InvalidOptionError, InvalidPortError, InvalidTargetError, PortScannerError, ResolutionError, ScanInterrupted
from lupaxa.port_scanner.models import STATES, HostReport, PortResult, Progress, Report, Settings, TargetError


def _port(port: int, state: str, service: str | None = None, elapsed_ms: float = 1.0, reason: str = "ok") -> PortResult:
    return PortResult(port=port, state=state, service=service, elapsed_ms=elapsed_ms, reason=reason)  # type: ignore[arg-type]


def _host(*, ports: tuple[PortResult, ...] | None = None) -> HostReport:
    if ports is None:
        ports = (
            _port(22, "open", "ssh", 12.34, "connected"),
            _port(23, "closed", "telnet", 1.2, "connection refused"),
            _port(80, "timeout", "http", 2000.0, "timed out after 2s"),
        )
    return HostReport(address="192.0.2.10", family=4, targets=("example.com",), ports=ports)


def _report(*, hosts: tuple[HostReport, ...] | None = None, errors: tuple[TargetError, ...] | None = None, duration_seconds: float = 2.414, interrupted: bool = False) -> Report:
    if hosts is None:
        hosts = (_host(),)
    if errors is None:
        errors = (TargetError(target="missing.example", message="Name or service not known"),)
    return Report(settings=Settings(), planned=1024, hosts=hosts, errors=errors, duration_seconds=duration_seconds, interrupted=interrupted)


def test_states_order() -> None:
    assert STATES == ("open", "closed", "timeout", "unreachable", "error")


def test_models_are_frozen_slotted_dataclasses() -> None:
    for cls in (PortResult, HostReport, TargetError, Settings, Progress, Report):
        assert is_dataclass(cls)
        assert cls.__dataclass_params__.frozen is True
        assert hasattr(cls, "__slots__")
    result = _port(22, "open", "ssh")
    with pytest.raises(FrozenInstanceError):
        result.port = 80  # type: ignore[misc]


def test_settings_defaults() -> None:
    settings = Settings()
    assert settings.timeout == 2.0
    assert settings.concurrency == 200
    assert settings.rate is None
    assert settings.shuffle is False
    assert settings.family is None
    assert [field.name for field in fields(Settings)] == ["timeout", "concurrency", "rate", "shuffle", "family"]


def test_port_result_is_open_property() -> None:
    assert _port(22, "open", "ssh").is_open is True
    assert _port(22, "closed", "ssh").is_open is False
    assert isinstance(PortResult.is_open, property)


def test_port_result_to_dict_uses_lists_not_tuples() -> None:
    payload = _port(22, "open", "ssh", 12.34, "connected").to_dict()
    assert payload == {"port": 22, "state": "open", "service": "ssh", "elapsed_ms": 12.34, "reason": "connected"}
    assert list(payload) == ["port", "state", "service", "elapsed_ms", "reason"]
    assert _port(81, "closed").to_dict()["service"] is None


def test_host_summary_always_has_five_states() -> None:
    host = _host(ports=(_port(22, "open", "ssh"),))
    assert isinstance(HostReport.summary, property)
    assert host.summary == {"open": 1, "closed": 0, "timeout": 0, "unreachable": 0, "error": 0}
    assert list(host.summary) == list(STATES)
    empty = _host(ports=())
    assert empty.summary == {"open": 0, "closed": 0, "timeout": 0, "unreachable": 0, "error": 0}


def test_host_open_ports_property() -> None:
    host = _host()
    assert isinstance(HostReport.open_ports, property)
    assert host.open_ports == (_port(22, "open", "ssh", 12.34, "connected"),)


def test_host_to_dict_open_only_filters_ports() -> None:
    host = _host()
    full = host.to_dict()
    filtered = host.to_dict(open_only=True)
    assert full["targets"] == ["example.com"]
    assert isinstance(full["targets"], list)
    assert isinstance(full["ports"], list)
    assert [row["port"] for row in full["ports"]] == [22, 23, 80]
    assert [row["port"] for row in filtered["ports"]] == [22]
    assert filtered["summary"] == full["summary"] == host.summary
    assert filtered["address"] == "192.0.2.10"
    assert list(full) == ["address", "family", "targets", "summary", "ports"]


def test_report_completed_and_summary_properties() -> None:
    report = _report()
    assert isinstance(Report.completed, property)
    assert isinstance(Report.summary, property)
    assert report.completed == 3
    assert report.summary == {"open": 1, "closed": 1, "timeout": 1, "unreachable": 0, "error": 0}
    empty = Report(settings=Settings(), planned=0)
    assert empty.completed == 0
    assert empty.summary == {"open": 0, "closed": 0, "timeout": 0, "unreachable": 0, "error": 0}


def test_report_to_dict_keys_order_and_rounding() -> None:
    payload = _report().to_dict()
    assert list(payload) == ["interrupted", "duration_seconds", "settings", "probes", "summary", "hosts", "errors"]
    assert payload["interrupted"] is False
    assert payload["duration_seconds"] == 2.41
    assert payload["settings"] == {"timeout": 2.0, "concurrency": 200, "rate": None, "shuffle": False, "family": None}
    assert list(payload["settings"]) == ["timeout", "concurrency", "rate", "shuffle", "family"]
    assert payload["probes"] == {"planned": 1024, "completed": 3}
    assert list(payload["probes"]) == ["planned", "completed"]
    assert payload["summary"] == {"open": 1, "closed": 1, "timeout": 1, "unreachable": 0, "error": 0}
    assert isinstance(payload["hosts"], list)
    assert isinstance(payload["errors"], list)
    assert payload["hosts"][0]["targets"] == ["example.com"]
    assert payload["errors"] == [{"target": "missing.example", "message": "Name or service not known"}]
    assert list(payload["errors"][0]) == ["target", "message"]


def test_report_to_dict_open_only_keeps_hosts_and_summaries() -> None:
    closed_host = HostReport(address="192.0.2.11", family=4, targets=("other.example",), ports=(_port(22, "closed", "ssh"),))
    report = _report(hosts=(_host(), closed_host))
    payload = report.to_dict(open_only=True)
    assert len(payload["hosts"]) == 2
    assert payload["hosts"][0]["ports"] == [{"port": 22, "state": "open", "service": "ssh", "elapsed_ms": 12.34, "reason": "connected"}]
    assert payload["hosts"][1]["ports"] == []
    assert payload["hosts"][0]["summary"] == {"open": 1, "closed": 1, "timeout": 1, "unreachable": 0, "error": 0}
    assert payload["hosts"][1]["summary"] == {"open": 0, "closed": 1, "timeout": 0, "unreachable": 0, "error": 0}
    assert payload["summary"] == {"open": 1, "closed": 2, "timeout": 1, "unreachable": 0, "error": 0}
    assert payload["probes"] == {"planned": 1024, "completed": 4}
    assert payload["errors"] == [{"target": "missing.example", "message": "Name or service not known"}]


def test_progress_fields() -> None:
    result = _port(22, "open", "ssh")
    progress = Progress(completed=1, total=10, address="192.0.2.10", result=result)
    assert progress.completed == 1
    assert progress.total == 10
    assert progress.address == "192.0.2.10"
    assert progress.result is result


def test_exception_hierarchy() -> None:
    assert issubclass(PortScannerError, Exception)
    assert issubclass(InvalidInputError, PortScannerError)
    assert issubclass(InvalidInputError, ValueError)
    assert issubclass(InvalidTargetError, InvalidInputError)
    assert issubclass(InvalidPortError, InvalidInputError)
    assert issubclass(InvalidOptionError, InvalidInputError)
    assert issubclass(ResolutionError, PortScannerError)
    assert not issubclass(ResolutionError, InvalidInputError)
    assert issubclass(ScanInterrupted, KeyboardInterrupt)
    assert not issubclass(ScanInterrupted, Exception)


def test_scan_interrupted_holds_report() -> None:
    report = _report(interrupted=True)
    interrupted = ScanInterrupted(report)
    assert interrupted.report is report
    with pytest.raises(ScanInterrupted) as caught:
        raise interrupted
    assert caught.value.report is report
    with pytest.raises(BaseException) as caught_base:
        raise ScanInterrupted(report)
    assert not isinstance(caught_base.value, Exception)
