"""Library exception hierarchy."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from lupaxa.port_scanner.models import Report


class PortScannerError(Exception):
    """Base class for every port-scanner library error."""


class InvalidInputError(PortScannerError, ValueError):
    """Raised when caller-supplied input is malformed or unusable."""


class InvalidTargetError(InvalidInputError):
    """Raised for a malformed target, no targets, too many addresses, or nothing left to scan."""


class InvalidPortError(InvalidInputError):
    """Raised for a malformed or unknown port, or when no ports remain."""


class InvalidOptionError(InvalidInputError):
    """Raised for any other invalid scan option."""


class ResolutionError(PortScannerError):
    """Raised when an excluded hostname could not be resolved."""


class ScanInterrupted(KeyboardInterrupt):
    """Raised when probing is interrupted; ``report`` holds the results collected so far."""

    def __init__(self, report: Report) -> None:
        super().__init__()
        self.report = report
