"""CLI tables, JSON, sanitising, and exit codes."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from dataclasses import replace
from io import StringIO

import pytest

from lupaxa.security_headers import inspect_headers
from lupaxa.security_headers.cli import main
from lupaxa.security_headers.display import clean, render_report
from lupaxa.security_headers.models import Redirect, Report, Transport
from lupaxa.security_headers.version import __version__
from tests.samples import SAMPLE_HEADERS
from tests.server import LocalServer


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


def _sample_report(**headers: str) -> Report:
    return inspect_headers(headers or SAMPLE_HEADERS)


def _render(report: Report) -> str:
    stream = StringIO()
    render_report(report, stream)
    return stream.getvalue()


def _letters(text: str) -> str:
    return "".join(char for char in text if char.isalnum())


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


def test_missing_url_exits_2(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 2
    captured = capsys.readouterr()
    assert captured.err


def test_bad_url_exits_2(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["ftp://example.com"]) == 2
    err = capsys.readouterr().err
    assert err
    assert "\x1b" not in err


def test_bad_timeout_exits_2(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["example.com", "--timeout", "nope"]) == 2
    assert capsys.readouterr().err
    assert main(["example.com", "--timeout", "0"]) == 2
    assert capsys.readouterr().err


def test_table_output_lists_headers(serve: Callable[..., LocalServer], trust_fixture: None, capsys: pytest.CaptureFixture[str]) -> None:
    server = serve({"/": (200, [*SAMPLE_HEADERS.items(), ("X-Other", "shown")])}, tls=True)
    assert main([f"{server.url}/", "--timeout", "2"]) == 0
    compact = _compact(capsys.readouterr().out)
    for title in ("Transport", "TLSCertificate", "HTTPtoHTTPS", "SecurityHeaders", "OtherHeaders", "X-Other", *SAMPLE_HEADERS):
        assert title in compact
    assert "Grade" not in compact and "Score" not in compact


def test_json_output_is_a_list(serve: Callable[..., LocalServer], trust_fixture: None, capsys: pytest.CaptureFixture[str]) -> None:
    server = serve({"/": (200, list(SAMPLE_HEADERS.items()))}, tls=True)
    assert main([f"{server.url}/", "--format", "json", "--timeout", "2"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert isinstance(printed, list)
    assert len(printed) == 1
    assert printed[0]["url"] == f"{server.url}/"
    assert printed[0]["error"] is None
    assert printed[0]["security_headers"]
    assert "grade" not in printed[0] and "score" not in printed[0]


def test_unreachable_url_exits_1(closed_port: int, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([f"http://127.0.0.1:{closed_port}/", "--timeout", "1"]) == 1
    captured = capsys.readouterr()
    assert captured.err
    compact = _compact(captured.out)
    assert compact == ""


def test_keyboard_interrupt_exits_130(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_args: object, **_kwargs: object) -> list[Report]:
        raise KeyboardInterrupt

    monkeypatch.setattr("lupaxa.security_headers.cli.inspect_many", boom)
    assert main(["https://example.com/"]) == 130


def test_piped_output_has_no_ansi(serve: Callable[..., LocalServer], trust_fixture: None, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.setenv("NO_COLOR", "1")
    server = serve({"/": (200, list(SAMPLE_HEADERS.items()))}, tls=True)
    assert main([f"{server.url}/", "--timeout", "2"]) == 0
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


def test_no_color_flag_through_main_suppresses_ansi_on_a_tty(serve: Callable[..., LocalServer], monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_colour_env(monkeypatch)
    server = serve({"/": (200, [("X-Content-Type-Options", "nosniff")])})
    coloured = _Tty()
    monkeypatch.setattr(sys, "stdout", coloured)
    monkeypatch.setattr(sys, "stderr", _Tty())
    assert main([f"{server.url}/", "--timeout", "2"]) == 0
    assert "\x1b[" in coloured.getvalue()
    stdout = _Tty()
    monkeypatch.setattr(sys, "stdout", stdout)
    monkeypatch.setattr(sys, "stderr", _Tty())
    assert main([f"{server.url}/", "--no-color", "--timeout", "2"]) == 0
    assert "\x1b" not in stdout.getvalue()
    assert "Notset" in _compact(stdout.getvalue())


def test_tty_output_uses_ansi(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_colour_env(monkeypatch)
    stream = _Tty()
    render_report(_sample_report(), stream, color=True)
    assert "\x1b[" in stream.getvalue()


def test_markup_is_literal_and_escape_is_visible(serve: Callable[..., LocalServer], capsys: pytest.CaptureFixture[str]) -> None:
    server = serve({"/": (200, [("X-Test", "[bold]keep\x1bme")])})
    assert main([f"{server.url}/", "--timeout", "2"]) == 0
    out = capsys.readouterr().out
    assert "[bold]keep\\x1bme" in _compact(out)
    assert "\x1b" not in out


def test_failed_report_is_not_rendered() -> None:
    assert _render(Report("https://example.com/", error="failed to fetch")) == ""


@pytest.mark.parametrize("name", ["X-Long", "Referrer-Policy"])
def test_long_values_are_not_truncated(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    monkeypatch.setenv("COLUMNS", "40")
    value = "abcdefghijklmnopqrstuvwxyz0123456789" * 10
    text = _render(inspect_headers({name: value}))
    assert value in _letters(text)
    assert "…" not in text


def test_csp_directives_get_their_own_lines() -> None:
    lines = _render(inspect_headers({"Content-Security-Policy": "default-src 'self'; img-src data:"})).splitlines()
    assert any("default-src 'self';" in line and "img-src" not in line for line in lines)
    assert any("img-src data:" in line for line in lines)


def test_redirects_and_their_headers_are_shown() -> None:
    hop = Redirect("https://example.com/", 301, "https://www.example.com/", (("X-Hop", "first"),))
    compact = _compact(_render(Report("https://example.com/", final_url="https://www.example.com/", status_code=200, redirects=(hop,))))
    assert "https://example.com/->301->https://www.example.com/" in compact
    assert "X-Hop" in compact


def test_json_unreachable_includes_error_and_exits_1(closed_port: int, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([f"http://127.0.0.1:{closed_port}/", "--format", "json", "--timeout", "1"]) == 1
    captured = capsys.readouterr()
    printed = json.loads(captured.out)
    assert isinstance(printed, list)
    assert printed[0]["error"]
    assert captured.err


@pytest.mark.parametrize("output", ["table", "json"])
def test_cookie_values_and_attributes_are_shown(serve: Callable[..., LocalServer], capsys: pytest.CaptureFixture[str], output: str) -> None:
    server = serve({"/": (200, [("Set-Cookie", "sid=visible-cookie; Path=/; Custom=yes")])})
    assert main([f"{server.url}/", "--format", output, "--timeout", "2"]) == 0
    out = _compact(capsys.readouterr().out)
    assert "visible-cookie" in out and "Custom" in out


@pytest.mark.parametrize("columns", [80, 140])
def test_tables_share_width_and_first_column(monkeypatch: pytest.MonkeyPatch, columns: int) -> None:
    monkeypatch.setenv("COLUMNS", str(columns))
    hop = Redirect("https://example.com/", 301, "https://www.example.com/", (("X-Hop", "1"),))
    report = inspect_headers({"Server": "nginx", "Set-Cookie": "sid=abc; Path=/", "X-Other": "1"})
    report = replace(report, redirects=(hop,), transport=Transport(True, True, "https"))
    tops = [line for line in _render(report).splitlines() if line.startswith("┏")]
    assert len(tops) == 5
    assert {len(line) for line in tops} == {columns}
    assert len({line.index("┳") for line in tops}) == 1
