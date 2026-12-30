"""Rich progress spinner and report tables."""

from __future__ import annotations

import os
import unicodedata
from collections.abc import Iterator
from contextlib import contextmanager
from typing import TextIO

from rich.cells import cell_len
from rich.console import Console
from rich.table import Table
from rich.text import Text

from lupaxa.security_headers.fetch import ProgressCallback
from lupaxa.security_headers.models import Cookie, HeaderPairs, Progress, Report, SecurityHeader, Transport

_NAME_STYLE = "cyan"
_NOTE_STYLE = "dim"
_CSP_HEADERS = frozenset({"content-security-policy", "content-security-policy-report-only"})
_REDIRECT_TEXT = {
    "https": "Redirects to HTTPS",
    "http": "Stays on HTTP",
    "loop": "Redirect loop",
    "too-many-redirects": "Too many redirects",
    "invalid-redirect": "Invalid redirect",
    "refused": "Connection refused",
    "error": "Request error",
    "not-tested": "Not tested",
}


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
    if raw.isdigit():
        return max(int(raw), 80)
    return None


def _plain(text: str, *, style: str = "") -> Text:
    return Text(clean(text), style=style)


@contextmanager
def progress_display(stream: TextIO, *, color: bool = True) -> Iterator[ProgressCallback]:
    """Yield a progress callback that drives a transient spinner on a TTY."""
    terminal = bool(getattr(stream, "isatty", lambda: False)())
    if not terminal:

        def _ignore(_event: Progress) -> None:
            return

        yield _ignore
        return
    console = _console(stream, color=color)
    with console.status(_plain("Inspecting"), spinner="dots") as status:

        def on_progress(event: Progress) -> None:
            status.update(_plain(f"{event.message} {event.url}"))

        yield on_progress


def render_report(report: Report, stream: TextIO, *, color: bool = True) -> None:
    """Print one successful report as a heading and tables. Failed reports are skipped."""
    if report.error is not None:
        return
    console = _console(stream, color=color)
    console.print(_plain(report.final_url or report.url, style="bold"))
    console.print(_plain(f"Status: {report.status_code}"))
    names = [name for name, _ in report.headers]
    names.extend(name for hop in report.redirects for name, _ in hop.headers)
    names.extend(header.name for header in report.security_headers)
    names.extend(cookie.name for cookie in report.cookies)
    if report.transport is not None:
        names.append("TLS Certificate")
    width = min(max((cell_len(clean(name)) for name in names), default=0), console.width * 2 // 5)
    width = max(width, len("Header"))
    for hop in report.redirects:
        console.print(_plain(f"Redirect: {hop.url} -> {hop.status_code} -> {hop.location}"))
        if hop.headers:
            console.print(_pairs_table(f"Headers from {hop.url}", hop.headers, width))
    if report.transport is not None:
        console.print(_transport_table(report.transport, width))
    if report.security_headers:
        table = _table("Security Headers", width, "Header", "Value")
        for header in report.security_headers:
            table.add_row(_plain(header.name, style=_NAME_STYLE), _header_cell(header))
        console.print(table)
    if report.cookies:
        table = _table("Cookies", width, "Name", "Value", "Attributes")
        for cookie in report.cookies:
            table.add_row(_plain(cookie.name, style=_NAME_STYLE), _value(cookie.value), _attributes(cookie))
        console.print(table)
    shown = {header.name.lower() for header in report.security_headers} | {"set-cookie"}
    others = tuple((name, value) for name, value in report.headers if name.lower() not in shown)
    if others:
        console.print(_pairs_table("Other Headers", others, width))


def _table(title: str, width: int, first: str, *columns: str) -> Table:
    table = Table(title=_plain(title, style="bold"), title_justify="left", expand=True)
    table.add_column(first, overflow="fold", width=width)
    for column in columns:
        table.add_column(column, overflow="fold", ratio=1)
    return table


def _pairs_table(title: str, pairs: HeaderPairs, width: int) -> Table:
    table = _table(title, width, "Header", "Value")
    for name, value in pairs:
        table.add_row(_plain(name, style=_NAME_STYLE), _value(value))
    return table


def _value(text: str) -> Text:
    return _plain(text) if text else _plain("(empty)", style=_NOTE_STYLE)


def _lines(lines: list[Text]) -> Text:
    return Text("\n").join(lines)


def _with_detail(text: str, detail: str | None) -> Text:
    return _lines([_plain(text), _plain(detail, style=_NOTE_STYLE)]) if detail else _plain(text)


def _transport_table(transport: Transport, width: int) -> Table:
    table = _table("Transport", width, "Item", "Observed")
    table.add_row(_plain("HTTPS", style=_NAME_STYLE), _with_detail("Available" if transport.https_available else "Unavailable", transport.https_error))
    trusted = {True: "Trusted", False: "Not trusted", None: "Not tested"}[transport.certificate_trusted]
    table.add_row(_plain("TLS Certificate", style=_NAME_STYLE), _with_detail(trusted, transport.certificate_error))
    table.add_row(_plain("HTTP to HTTPS", style=_NAME_STYLE), _with_detail(_REDIRECT_TEXT[transport.http_redirect], transport.http_redirect_detail))
    return table


def _header_cell(header: SecurityHeader) -> Text:
    lines: list[Text] = [] if header.present else [_plain("Not set", style=_NOTE_STYLE)]
    for value in header.values:
        lines.extend(_value(line) for line in _split_value(header, value))
    lines.extend(_plain(f"- {note}", style=_NOTE_STYLE) for note in header.notes)
    return _lines(lines)


def _split_value(header: SecurityHeader, value: str) -> list[str]:
    """Break long policies at their separators so each directive gets a line."""
    name = header.name.lower()
    if name in _CSP_HEADERS:
        return _break_after(value, ";,")
    if name in {"permissions-policy", "permissions-policy-report-only"}:
        return _break_after(value, ",")
    return [value]


def _break_after(value: str, separators: str) -> list[str]:
    lines: list[str] = []
    start = 0
    for index, char in enumerate(value):
        if char in separators:
            lines.append(value[start : index + 1].strip())
            start = index + 1
    tail = value[start:].strip()
    if tail or not lines:
        lines.append(tail)
    return lines


def _attributes(cookie: Cookie) -> Text:
    if not cookie.attributes:
        return _plain("None", style=_NOTE_STYLE)
    return _lines([_plain(name if value is None else f"{name}={value}") for name, value in cookie.attributes])
