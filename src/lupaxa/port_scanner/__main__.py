"""Allow ``python -m lupaxa.port_scanner`` to run the CLI."""

from __future__ import annotations

from lupaxa.port_scanner.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
