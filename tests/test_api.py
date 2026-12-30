"""Public inspect() and inspect_many() API."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from lupaxa.security_headers import inspect, inspect_headers, inspect_many
from lupaxa.security_headers.exceptions import FetchError, InvalidTargetError
from lupaxa.security_headers.models import Progress, Report
from tests.samples import SAMPLE_HEADERS
from tests.server import LocalServer


def test_inspect_and_inspect_many_are_exported() -> None:
    import lupaxa.security_headers as pkg

    assert "inspect" in pkg.__all__
    assert "inspect_many" in pkg.__all__
    assert pkg.inspect is inspect
    assert pkg.inspect_many is inspect_many
    assert pkg.inspect_headers is inspect_headers


def test_inspect_uses_normalised_input_url(serve: Callable[..., LocalServer], trust_fixture: None) -> None:
    server = serve({"/path": (200, list(SAMPLE_HEADERS.items()))}, tls=True)
    report = inspect(f"HTTPS://127.0.0.1:{server.port}/path")
    assert isinstance(report, Report)
    assert report.url == f"https://127.0.0.1:{server.port}/path"
    assert report.final_url == f"https://127.0.0.1:{server.port}/path"
    assert report.status_code == 200
    assert report.error is None
    assert report.transport is not None
    assert report.header("content-security-policy") is not None


def test_inspect_raises_fetch_error(closed_port: int) -> None:
    url = f"http://127.0.0.1:{closed_port}/"
    with pytest.raises(FetchError, match=url):
        inspect(url, timeout=1.0)


@pytest.mark.parametrize("timeout", [True, False, 0, -1, float("inf"), float("nan"), "10", None])
def test_inspect_rejects_invalid_timeout(timeout: object, closed_port: int) -> None:
    with pytest.raises(InvalidTargetError):
        inspect(f"http://127.0.0.1:{closed_port}/", timeout=timeout)  # type: ignore[arg-type]


def test_inspect_rejects_huge_timeout_without_overflow(closed_port: int) -> None:
    with pytest.raises(InvalidTargetError):
        inspect(f"http://127.0.0.1:{closed_port}/", timeout=10**10000)  # type: ignore[arg-type]


@pytest.mark.parametrize("max_redirects", [True, False, -1, 1.5, "5", None])
def test_inspect_rejects_invalid_max_redirects(max_redirects: object, closed_port: int) -> None:
    with pytest.raises(InvalidTargetError):
        inspect(f"http://127.0.0.1:{closed_port}/", max_redirects=max_redirects)  # type: ignore[arg-type]


@pytest.mark.parametrize("user_agent", ["", "agent\n", "agent\x00", "agént", "agent\x7f", 1, b"agent"])
def test_inspect_rejects_invalid_user_agent(user_agent: object, closed_port: int) -> None:
    with pytest.raises(InvalidTargetError):
        inspect(f"http://127.0.0.1:{closed_port}/", user_agent=user_agent)  # type: ignore[arg-type]


@pytest.mark.parametrize("verify", [1, 0, "yes", None])
def test_inspect_rejects_non_bool_verify(verify: object, closed_port: int) -> None:
    with pytest.raises(InvalidTargetError):
        inspect(f"http://127.0.0.1:{closed_port}/", verify=verify)  # type: ignore[arg-type]


def test_inspect_rejects_non_callable_on_progress(closed_port: int) -> None:
    with pytest.raises(InvalidTargetError):
        inspect(f"http://127.0.0.1:{closed_port}/", on_progress="progress")  # type: ignore[arg-type]


def test_inspect_accepts_printable_ascii_user_agent(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/": (200, [])})
    report = inspect(f"{server.url}/", user_agent="Custom Agent/1.0")
    assert report.status_code == 200
    assert server.requests[0][1]
    headers = {name.lower(): value for name, value in server.requests[0][1]}
    assert headers["user-agent"] == "Custom Agent/1.0"


def test_inspect_many_returns_good_and_errored_reports(serve: Callable[..., LocalServer], trust_fixture: None, closed_port: int) -> None:
    server = serve({"/": (200, list(SAMPLE_HEADERS.items()))}, tls=True)
    good = f"{server.url}/"
    bad = f"http://127.0.0.1:{closed_port}/"
    reports = inspect_many([good, bad], timeout=1.0)
    assert len(reports) == 2
    assert reports[0].url == good
    assert reports[0].error is None
    assert reports[0].status_code == 200
    assert reports[1].url == bad
    assert reports[1].error
    assert reports[1].final_url is None
    assert reports[1].status_code is None
    assert reports[1].transport is None
    assert reports[1].security_headers == ()


def test_inspect_many_rejects_invalid_url_before_any_request(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/": (200, [])})
    with pytest.raises(InvalidTargetError):
        inspect_many([f"{server.url}/", "ftp://example.com"])
    assert server.requests == []


def test_inspect_many_rejects_bare_string(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/": (200, [])})
    with pytest.raises(InvalidTargetError):
        inspect_many(f"{server.url}/")  # type: ignore[arg-type]
    assert server.requests == []


def test_inspect_emits_progress(serve: Callable[..., LocalServer], trust_fixture: None) -> None:
    server = serve({"/": (200, [])}, tls=True)
    events: list[Progress] = []
    inspect(f"{server.url}/", on_progress=events.append)
    assert events[0].url == f"{server.url}/"
    assert events[0].message


def test_inspect_keeps_redirect_headers(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/": (302, [("Location", "/next"), ("X-Hop", "1")]), "/next": (200, [])})
    report = inspect(f"{server.url}/")
    assert ("X-Hop", "1") in report.redirects[0].headers


def test_inspect_headers_is_offline() -> None:
    report = inspect_headers(SAMPLE_HEADERS, url="Example.COM", status_code=404)
    assert report.url == report.final_url == "https://example.com/"
    assert report.status_code == 404
    assert report.transport is None and report.redirects == ()


@pytest.mark.parametrize("status_code", [99, 1000, True, 200.0, "200", None])
def test_inspect_headers_rejects_invalid_status_code(status_code: object) -> None:
    with pytest.raises(InvalidTargetError):
        inspect_headers(SAMPLE_HEADERS, status_code=status_code)  # type: ignore[arg-type]


def test_inspect_headers_rejects_invalid_url() -> None:
    with pytest.raises(InvalidTargetError):
        inspect_headers(SAMPLE_HEADERS, url="ftp://example.com")
