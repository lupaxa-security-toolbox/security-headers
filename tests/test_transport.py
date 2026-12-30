"""HTTPS, certificate, and HTTP-to-HTTPS transport probes."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from lupaxa.security_headers import inspect
from lupaxa.security_headers.fetch import Options, fetch
from lupaxa.security_headers.models import Progress, Transport
from lupaxa.security_headers.target import parse_target
from lupaxa.security_headers.transport import inspect_transport
from tests.samples import SAMPLE_HEADERS
from tests.server import LocalServer


def _use_ports(monkeypatch: pytest.MonkeyPatch, *, http: int | None = None, https: int | None = None) -> None:
    from lupaxa.security_headers import transport

    if http is not None:
        monkeypatch.setattr(transport, "HTTP_PORT", http)
    if https is not None:
        monkeypatch.setattr(transport, "HTTPS_PORT", https)


def test_trusted_https_with_upgrading_http_is_observed(serve: Callable[..., LocalServer], trust_fixture: None, monkeypatch: pytest.MonkeyPatch) -> None:
    https = serve({"/": (200, list(SAMPLE_HEADERS.items()))}, tls=True)
    http = serve({"/": (301, [("Location", f"{https.url}/")])})
    _use_ports(monkeypatch, http=http.port, https=https.port)
    report = inspect(f"{https.url}/")
    transport = report.transport
    assert transport is not None
    assert transport.https_available is True
    assert transport.certificate_trusted is True
    assert transport.http_redirect == "https"
    assert [path for path, _headers in http.requests] == ["/"]
    assert report.url == f"{https.url}/"
    assert report.final_url == f"{https.url}/"


def test_verify_false_reports_untrusted_certificate(serve: Callable[..., LocalServer], monkeypatch: pytest.MonkeyPatch) -> None:
    https = serve({"/": (200, [])}, tls=True)
    http = serve({"/": (301, [("Location", f"{https.url}/")])})
    _use_ports(monkeypatch, http=http.port, https=https.port)
    report = inspect(f"{https.url}/", verify=False)
    transport = report.transport
    assert transport is not None
    assert transport.https_available is True
    assert transport.certificate_trusted is False
    assert transport.certificate_error
    assert transport.http_redirect == "https"


def test_plain_http_without_https_is_unavailable(serve: Callable[..., LocalServer], monkeypatch: pytest.MonkeyPatch) -> None:
    http = serve({"/": (200, [])})
    _use_ports(monkeypatch, http=http.port)
    report = inspect(f"{http.url}/")
    transport = report.transport
    assert transport is not None
    assert transport.https_available is False
    assert transport.certificate_trusted is None
    assert transport.http_redirect == "not-tested"


def test_http_that_stays_on_http_is_reported(serve: Callable[..., LocalServer], trust_fixture: None, monkeypatch: pytest.MonkeyPatch) -> None:
    https = serve({"/": (200, [])}, tls=True)
    http = serve({"/": (200, [])})
    _use_ports(monkeypatch, http=http.port, https=https.port)
    report = inspect(f"{https.url}/")
    transport = report.transport
    assert transport is not None
    assert transport.https_available is True
    assert transport.certificate_trusted is True
    assert transport.http_redirect == "http"


def test_refused_http_port_is_refused(serve: Callable[..., LocalServer], trust_fixture: None, monkeypatch: pytest.MonkeyPatch) -> None:
    https = serve({"/": (200, [])}, tls=True)
    _use_ports(monkeypatch, https=https.port)
    report = inspect(f"{https.url}/")
    transport = report.transport
    assert transport is not None
    assert transport.https_available is True
    assert transport.certificate_trusted is True
    assert transport.http_redirect == "refused"


def test_non_default_port_redirect_is_not_tested(serve: Callable[..., LocalServer], trust_fixture: None) -> None:
    https = serve({"/": (200, [])}, tls=True)
    report = inspect(f"{https.url}/")
    transport = report.transport
    assert transport is not None
    assert transport.https_available is True
    assert transport.certificate_trusted is True
    assert transport.http_redirect == "not-tested"


def test_max_redirects_zero_still_tests_the_upgrade(serve: Callable[..., LocalServer], trust_fixture: None, monkeypatch: pytest.MonkeyPatch) -> None:
    https = serve({"/": (200, [("X-Final", "https")])}, tls=True)
    http = serve({"/": (301, [("Location", f"{https.url}/")])})
    _use_ports(monkeypatch, http=http.port, https=https.port)
    report = inspect(f"{http.url}/", max_redirects=0)
    assert report.status_code == 301
    assert report.final_url == f"{http.url}/"
    transport = report.transport
    assert transport is not None
    assert transport.https_available is True
    assert transport.certificate_trusted is True
    assert transport.http_redirect == "https"
    assert [path for path, _headers in http.requests] == ["/", "/"]


def test_original_http_to_https_chain_is_reused(serve: Callable[..., LocalServer], trust_fixture: None, monkeypatch: pytest.MonkeyPatch) -> None:
    https = serve({"/": (200, [])}, tls=True)
    http = serve({"/": (301, [("Location", f"{https.url}/")])})
    _use_ports(monkeypatch, http=http.port, https=https.port)
    report = inspect(f"{http.url}/")
    assert report.final_url == f"{https.url}/"
    transport = report.transport
    assert transport is not None
    assert transport.http_redirect == "https"
    assert [path for path, _headers in http.requests] == ["/"]


def test_http_redirect_loop(serve: Callable[..., LocalServer], trust_fixture: None, monkeypatch: pytest.MonkeyPatch) -> None:
    https = serve({"/": (200, [])}, tls=True)
    http = serve({"/": (302, [("Location", "/again")]), "/again": (302, [("Location", "/")])})
    _use_ports(monkeypatch, http=http.port, https=https.port)
    report = inspect(f"{https.url}/")
    transport = report.transport
    assert transport is not None
    assert transport.http_redirect == "loop"


def test_invalid_http_redirect_target(serve: Callable[..., LocalServer], trust_fixture: None, monkeypatch: pytest.MonkeyPatch) -> None:
    https = serve({"/": (200, [])}, tls=True)
    http = serve({"/": (302, [("Location", "ftp://example.com/file")])})
    _use_ports(monkeypatch, http=http.port, https=https.port)
    report = inspect(f"{https.url}/")
    transport = report.transport
    assert transport is not None
    assert transport.http_redirect == "invalid-redirect"


def test_inspect_transport_never_raises(serve: Callable[..., LocalServer], monkeypatch: pytest.MonkeyPatch) -> None:
    http = serve({"/": (200, [])})
    _use_ports(monkeypatch, http=http.port)
    response = fetch(parse_target(f"{http.url}/"), Options())
    transport = inspect_transport(response, Options())
    assert isinstance(transport, Transport)
    assert transport.https_error


def test_transport_progress_is_emitted(serve: Callable[..., LocalServer], trust_fixture: None, monkeypatch: pytest.MonkeyPatch) -> None:
    https = serve({"/": (200, [])}, tls=True)
    http = serve({"/": (301, [("Location", f"{https.url}/")])})
    _use_ports(monkeypatch, http=http.port, https=https.port)
    events: list[Progress] = []
    inspect(f"{https.url}/", on_progress=events.append)
    messages = [event.message for event in events]
    assert "checking https" in messages
    assert "checking certificate" in messages
    assert "checking https-redirect" in messages


def test_fifth_http_redirect_to_https(serve: Callable[..., LocalServer], trust_fixture: None, monkeypatch: pytest.MonkeyPatch) -> None:
    https = serve({"/": (200, [])}, tls=True)
    http = serve(
        {
            "/": (302, [("Location", "/2")]),
            "/2": (302, [("Location", "/3")]),
            "/3": (302, [("Location", "/4")]),
            "/4": (302, [("Location", "/5")]),
            "/5": (302, [("Location", f"{https.url}/")]),
        }
    )
    _use_ports(monkeypatch, http=http.port, https=https.port)
    report = inspect(f"{https.url}/")
    transport = report.transport
    assert transport is not None
    assert transport.http_redirect == "https"
    assert [path for path, _headers in http.requests] == ["/", "/2", "/3", "/4", "/5"]


def test_sixth_http_redirect_to_https_exceeds_limit(serve: Callable[..., LocalServer], trust_fixture: None, monkeypatch: pytest.MonkeyPatch) -> None:
    https = serve({"/": (200, [])}, tls=True)
    http = serve(
        {
            "/": (302, [("Location", "/2")]),
            "/2": (302, [("Location", "/3")]),
            "/3": (302, [("Location", "/4")]),
            "/4": (302, [("Location", "/5")]),
            "/5": (302, [("Location", "/6")]),
            "/6": (302, [("Location", f"{https.url}/")]),
        }
    )
    _use_ports(monkeypatch, http=http.port, https=https.port)
    report = inspect(f"{https.url}/")
    transport = report.transport
    assert transport is not None
    assert transport.http_redirect == "too-many-redirects"


def test_http_probe_keeps_path_and_query(serve: Callable[..., LocalServer], trust_fixture: None, monkeypatch: pytest.MonkeyPatch) -> None:
    https = serve({"/search": (200, [])}, tls=True)
    http = serve({"/search": (301, [("Location", f"{https.url}/search?q=headers")])})
    _use_ports(monkeypatch, http=http.port, https=https.port)
    report = inspect(f"{https.url}/search?q=headers")
    transport = report.transport
    assert transport is not None
    assert transport.http_redirect == "https"
    assert [path for path, _headers in http.requests] == ["/search?q=headers"]
