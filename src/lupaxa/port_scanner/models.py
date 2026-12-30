"""Frozen report, result, and option dataclasses."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

State = Literal["open", "closed", "timeout", "unreachable", "error"]
STATES: tuple[State, ...] = ("open", "closed", "timeout", "unreachable", "error")


def _empty_summary() -> dict[str, int]:
    return {state: 0 for state in STATES}


@dataclass(frozen=True, slots=True)
class PortResult:
    """Outcome of one TCP connection attempt."""

    port: int
    state: State
    service: str | None
    elapsed_ms: float
    reason: str

    @property
    def is_open(self) -> bool:
        """Return whether the probe connected."""
        return self.state == "open"

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-ready mapping of this result."""
        return {
            "port": self.port,
            "state": self.state,
            "service": self.service,
            "elapsed_ms": self.elapsed_ms,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class HostReport:
    """All probe results for one resolved address."""

    address: str
    family: int
    targets: tuple[str, ...]
    ports: tuple[PortResult, ...]

    @property
    def summary(self) -> dict[str, int]:
        """Return counts for every state, including zeros."""
        counts = _empty_summary()
        for result in self.ports:
            counts[result.state] += 1
        return counts

    @property
    def open_ports(self) -> tuple[PortResult, ...]:
        """Return the open results in report order."""
        return tuple(result for result in self.ports if result.is_open)

    def to_dict(self, *, open_only: bool = False) -> dict[str, object]:
        """Return a JSON-ready mapping. ``open_only`` filters only the ports list."""
        ports = self.open_ports if open_only else self.ports
        return {
            "address": self.address,
            "family": self.family,
            "targets": list(self.targets),
            "summary": self.summary,
            "ports": [result.to_dict() for result in ports],
        }


@dataclass(frozen=True, slots=True)
class TargetError:
    """A target that could not be resolved."""

    target: str
    message: str


@dataclass(frozen=True, slots=True)
class Settings:
    """Scan options recorded on the report."""

    timeout: float = 2.0
    concurrency: int = 200
    rate: float | None = None
    shuffle: bool = False
    family: int | None = None


@dataclass(frozen=True, slots=True)
class Progress:
    """Progress event delivered after each finished probe."""

    completed: int
    total: int
    address: str
    result: PortResult


@dataclass(frozen=True, slots=True)
class Report:
    """Complete scan report, including closed and failed probes."""

    settings: Settings
    planned: int
    hosts: tuple[HostReport, ...] = ()
    errors: tuple[TargetError, ...] = ()
    duration_seconds: float = 0.0
    interrupted: bool = False

    @property
    def completed(self) -> int:
        """Return the number of finished probes."""
        return sum(len(host.ports) for host in self.hosts)

    @property
    def summary(self) -> dict[str, int]:
        """Return counts for every state across all hosts."""
        counts = _empty_summary()
        for host in self.hosts:
            for state, count in host.summary.items():
                counts[state] += count
        return counts

    def to_dict(self, *, open_only: bool = False) -> dict[str, object]:
        """Return the spec report mapping. ``open_only`` filters only host port lists."""
        return {
            "interrupted": self.interrupted,
            "duration_seconds": round(self.duration_seconds, 2),
            "settings": {
                "timeout": self.settings.timeout,
                "concurrency": self.settings.concurrency,
                "rate": self.settings.rate,
                "shuffle": self.settings.shuffle,
                "family": self.settings.family,
            },
            "probes": {"planned": self.planned, "completed": self.completed},
            "summary": self.summary,
            "hosts": [host.to_dict(open_only=open_only) for host in self.hosts],
            "errors": [{"target": error.target, "message": error.message} for error in self.errors],
        }
