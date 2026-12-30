"""Command-line interface for security-headers."""

from __future__ import annotations

import argparse
import json
import sys

from lupaxa.security_headers.api import inspect_many
from lupaxa.security_headers.display import clean, progress_display, render_report
from lupaxa.security_headers.exceptions import InvalidTargetError
from lupaxa.security_headers.fetch import DEFAULT_MAX_REDIRECTS, DEFAULT_TIMEOUT
from lupaxa.security_headers.version import __version__


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="security-headers", description="Inspect and report the HTTP security headers of a website.")
    parser.add_argument("urls", nargs="+", metavar="URL", help="URL or host to inspect")
    parser.add_argument("--format", choices=("table", "json"), default="table", help="output format (default: table)")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help=f"seconds to wait for each network operation (default: {DEFAULT_TIMEOUT:g})")
    parser.add_argument("--max-redirects", type=int, default=DEFAULT_MAX_REDIRECTS, help=f"maximum redirects to follow (default: {DEFAULT_MAX_REDIRECTS})")
    parser.add_argument("--insecure", action="store_true", help="skip certificate verification for the fetch")
    parser.add_argument("--user-agent", help="User-Agent header to send")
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


def main(argv: list[str] | None = None) -> int:
    """Parse arguments, inspect every URL, and return the process exit code."""
    parser = _parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return _exit_code(exc)
    color = not args.no_color
    try:
        with progress_display(sys.stderr, color=color) as on_progress:
            reports = inspect_many(
                args.urls,
                timeout=args.timeout,
                max_redirects=args.max_redirects,
                verify=not args.insecure,
                user_agent=args.user_agent,
                on_progress=on_progress,
            )
    except InvalidTargetError as exc:
        print(clean(str(exc)), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    failed = False
    for report in reports:
        if report.error is not None:
            failed = True
            print(clean(report.error), file=sys.stderr)
    if args.format == "json":
        print(json.dumps([report.to_dict() for report in reports], indent=2, ensure_ascii=True))
        return 1 if failed else 0
    for report in reports:
        if report.error is None:
            render_report(report, sys.stdout, color=color)
    return 1 if failed else 0
