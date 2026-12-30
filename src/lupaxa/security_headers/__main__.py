"""Allow ``python -m lupaxa.security_headers`` to run the CLI."""

from __future__ import annotations

from lupaxa.security_headers.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
