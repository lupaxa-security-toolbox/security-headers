"""HTTP fetching, TLS, and redirect following."""

from __future__ import annotations

import socket
import ssl
import threading
from collections.abc import Callable

import pytest

from lupaxa.security_headers.exceptions import CertificateError, FetchError, RedirectError
from lupaxa.security_headers.fetch import DEFAULT_MAX_REDIRECTS, DEFAULT_TIMEOUT, DEFAULT_USER_AGENT, Options, fetch, redirect_target, request, tls_context
from lupaxa.security_headers.models import Progress
from lupaxa.security_headers.target import parse_target
from lupaxa.security_headers.version import __version__
from tests.server import LocalServer


def _header(headers: list[tuple[str, str]], name: str) -> str | None:
    lowered = name.lower()
    for key, value in headers:
        if key.lower() == lowered:
            return value
    return None


def test_defaults() -> None:
    assert DEFAULT_TIMEOUT == 10.0
    assert DEFAULT_MAX_REDIRECTS == 5
    expected_user_agent = f"lupaxa-security-headers/{__version__}"
    assert expected_user_agent == DEFAULT_USER_AGENT
    options = Options()
    assert options.timeout == DEFAULT_TIMEOUT
    assert options.max_redirects == DEFAULT_MAX_REDIRECTS
    assert options.verify is True
    assert options.user_agent == DEFAULT_USER_AGENT
    assert options.on_progress is None


def test_tls_context_minimum_version() -> None:
    verified = tls_context(True)
    unverified = tls_context(False)
    assert verified.minimum_version == ssl.TLSVersion.TLSv1_2
    assert unverified.minimum_version == ssl.TLSVersion.TLSv1_2
    assert unverified.check_hostname is False
    assert unverified.verify_mode == ssl.CERT_NONE
    assert verified.verify_mode == ssl.CERT_REQUIRED


def test_custom_port_and_query_reach_the_server(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/search": (200, [("Content-Type", "text/plain")])})
    response = fetch(parse_target(f"{server.url}/search?q=headers"), Options())
    assert response.status_code == 200
    assert response.target.port == server.port
    assert response.target.query == "q=headers"
    assert server.requests[0][0] == "/search?q=headers"
    assert response.headers.get("content-type") == "text/plain"


def test_relative_redirect(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/start": (302, [("Location", "/final")]), "/final": (200, [("X-Final", "yes")])})
    response = fetch(parse_target(f"{server.url}/start"), Options())
    assert response.status_code == 200
    assert response.target.path == "/final"
    assert response.headers.get("x-final") == "yes"
    assert len(response.redirects) == 1
    assert response.redirects[0].url == f"{server.url}/start"
    assert response.redirects[0].status_code == 302
    assert response.redirects[0].location == f"{server.url}/final"


def test_scheme_relative_redirect_follows_host(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/final": (200, [("X-Hop", "1")])})
    server.routes["/start"] = (301, [("Location", f"//127.0.0.1:{server.port}/final")])
    response = fetch(parse_target(f"{server.url}/start"), Options())
    assert response.status_code == 200
    assert response.redirects[0].location == f"{server.url}/final"
    assert [path for path, _headers in server.requests] == ["/start", "/final"]


def test_each_hop_requested_once(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/a": (302, [("Location", "/b")]), "/b": (307, [("Location", "/c")]), "/c": (200, [])})
    response = fetch(parse_target(f"{server.url}/a"), Options())
    assert response.status_code == 200
    assert [path for path, _headers in server.requests] == ["/a", "/b", "/c"]
    assert [hop.location for hop in response.redirects] == [f"{server.url}/b", f"{server.url}/c"]


def test_redirect_loop_raises(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/a": (302, [("Location", "/b")]), "/b": (302, [("Location", "/a")])})
    with pytest.raises(RedirectError, match=server.url):
        fetch(parse_target(f"{server.url}/a"), Options())
    assert [path for path, _headers in server.requests] == ["/a", "/b"]


def test_redirect_limit_raises(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/1": (302, [("Location", "/2")]), "/2": (302, [("Location", "/3")]), "/3": (200, [])})
    with pytest.raises(RedirectError, match="/1"):
        fetch(parse_target(f"{server.url}/1"), Options(max_redirects=1))


def test_ftp_redirect_raises(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/start": (302, [("Location", "ftp://example.com/file")])})
    with pytest.raises(RedirectError, match="ftp://example.com/file|/start"):
        fetch(parse_target(f"{server.url}/start"), Options())


def test_max_redirects_zero_returns_the_redirect(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/start": (302, [("Location", "/final")]), "/final": (200, [])})
    response = fetch(parse_target(f"{server.url}/start"), Options(max_redirects=0))
    assert response.status_code == 302
    assert response.redirects == ()
    assert [path for path, _headers in server.requests] == ["/start"]


def test_max_redirects_zero_does_not_resolve_location(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/start": (302, [("Location", "ftp://example.com/file")])})
    response = fetch(parse_target(f"{server.url}/start"), Options(max_redirects=0))
    assert response.status_code == 302
    assert response.headers.get("location") == "ftp://example.com/file"
    assert response.redirects == ()
    assert [path for path, _headers in server.requests] == ["/start"]


def test_cookies_are_not_carried_between_hops(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/start": (302, [("Location", "/final"), ("Set-Cookie", "sid=secret")]), "/final": (200, [])})
    fetch(parse_target(f"{server.url}/start"), Options())
    assert [path for path, _headers in server.requests] == ["/start", "/final"]
    assert _header(server.requests[1][1], "Cookie") is None


def test_redirect_limit_stops_before_extra_request(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/1": (302, [("Location", "/2")]), "/2": (302, [("Location", "/3")]), "/3": (200, [])})
    with pytest.raises(RedirectError, match="/1"):
        fetch(parse_target(f"{server.url}/1"), Options(max_redirects=1))
    assert [path for path, _headers in server.requests] == ["/1", "/2"]


def test_304_is_final(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/cached": (304, [("Location", "/other")]), "/other": (200, [])})
    response = fetch(parse_target(f"{server.url}/cached"), Options())
    assert response.status_code == 304
    assert response.redirects == ()
    assert [path for path, _headers in server.requests] == ["/cached"]


def test_redirect_without_location_is_final(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/start": (302, [])})
    response = fetch(parse_target(f"{server.url}/start"), Options())
    assert response.status_code == 302
    assert redirect_target(response) is None


def test_first_location_header_wins(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/start": (302, [("Location", "/first"), ("Location", "/second")]), "/first": (200, [("X-Which", "first")]), "/second": (200, [("X-Which", "second")])})
    response = fetch(parse_target(f"{server.url}/start"), Options())
    assert response.headers.get("x-which") == "first"
    assert response.redirects[0].location == f"{server.url}/first"


def test_utf8_location_is_redecoded(serve: Callable[..., LocalServer]) -> None:
    latin1_utf8 = "/caf\xc3\xa9"
    server = serve({"/start": (302, [("Location", latin1_utf8)]), "/%C3%A9": (200, []), "/caf%C3%A9": (200, [("X-Decoded", "yes")])})
    response = fetch(parse_target(f"{server.url}/start"), Options())
    assert response.status_code == 200
    assert response.headers.get("x-decoded") == "yes"
    assert response.redirects[0].location == f"{server.url}/caf%C3%A9"


def test_refused_connection_raises_fetch_error(closed_port: int) -> None:
    url = f"http://127.0.0.1:{closed_port}/"
    with pytest.raises(FetchError, match=url) as caught:
        fetch(parse_target(url), Options(timeout=1.0))
    assert not isinstance(caught.value, CertificateError)
    assert caught.value.__cause__ is not None


def test_non_http_reply_raises_fetch_error() -> None:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    port = int(sock.getsockname()[1])

    def reply() -> None:
        conn, _addr = sock.accept()
        try:
            conn.sendall(b"this is not http\r\n")
        finally:
            conn.close()

    thread = threading.Thread(target=reply, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{port}/"
    try:
        with pytest.raises(FetchError, match=url):
            fetch(parse_target(url), Options(timeout=1.0))
    finally:
        thread.join(timeout=2)
        sock.close()


def test_self_signed_raises_certificate_error(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/": (200, [])}, tls=True)
    url = f"{server.url}/"
    with pytest.raises(CertificateError, match=url) as caught:
        fetch(parse_target(url), Options())
    assert isinstance(caught.value, FetchError)
    assert caught.value.__cause__ is not None


def test_verify_false_accepts_self_signed(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/": (200, [("X-Ok", "1")])}, tls=True)
    response = fetch(parse_target(f"{server.url}/"), Options(verify=False))
    assert response.status_code == 200
    assert response.headers.get("x-ok") == "1"


def test_trust_fixture_accepts_self_signed(serve: Callable[..., LocalServer], trust_fixture: None) -> None:
    server = serve({"/": (200, [("X-Ok", "trusted")])}, tls=True)
    response = fetch(parse_target(f"{server.url}/"), Options())
    assert response.status_code == 200
    assert response.headers.get("x-ok") == "trusted"


def test_trust_fixture_honours_verify_false(serve: Callable[..., LocalServer], trust_fixture: None) -> None:
    server = serve({"/": (200, [])}, tls=True)
    response = fetch(parse_target(f"{server.url}/"), Options(verify=False))
    assert response.status_code == 200


def test_custom_user_agent_is_sent(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/": (200, [])})
    fetch(parse_target(f"{server.url}/"), Options(user_agent="CustomAgent/1.0"))
    assert _header(server.requests[0][1], "User-Agent") == "CustomAgent/1.0"
    assert _header(server.requests[0][1], "Accept") == "text/html,application/xhtml+xml,*/*;q=0.8"
    assert _header(server.requests[0][1], "Accept-Encoding") == "identity"
    assert _header(server.requests[0][1], "Connection") == "close"


def test_default_user_agent_is_sent(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/": (200, [])})
    fetch(parse_target(f"{server.url}/"), Options())
    assert _header(server.requests[0][1], "User-Agent") == DEFAULT_USER_AGENT


def test_progress_is_emitted(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/start": (302, [("Location", "/final")]), "/final": (200, [])})
    events: list[Progress] = []
    fetch(parse_target(f"{server.url}/start"), Options(on_progress=events.append))
    assert [event.url for event in events] == [f"{server.url}/start", f"{server.url}/final"]
    assert all(event.message for event in events)


def test_on_progress_errors_are_not_fetch_errors(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/": (200, [])})

    def boom(_progress: Progress) -> None:
        raise RuntimeError("progress failed")

    with pytest.raises(RuntimeError, match="progress failed"):
        fetch(parse_target(f"{server.url}/"), Options(on_progress=boom))


def test_oversized_timeout_raises_fetch_error(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/": (200, [])})
    url = f"{server.url}/"
    with pytest.raises(FetchError, match=url):
        request(parse_target(url), Options(timeout=1e20))


def test_unknown_route_returns_404(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/known": (200, [])})
    response = fetch(parse_target(f"{server.url}/missing"), Options())
    assert response.status_code == 404


def test_redirect_to_own_port_after_route_mutation(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/final": (200, [("X-Ready", "1")])})
    server.routes["/start"] = (302, [("Location", f"{server.url}/final")])
    response = fetch(parse_target(f"{server.url}/start"), Options())
    assert response.status_code == 200
    assert response.headers.get("x-ready") == "1"


def test_server_header_is_suppressed(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/": (200, [])})
    response = fetch(parse_target(f"{server.url}/"), Options())
    assert response.headers.get("server") is None


def test_request_does_not_follow_redirects(serve: Callable[..., LocalServer]) -> None:
    server = serve({"/start": (302, [("Location", "/final")]), "/final": (200, [])})
    response = request(parse_target(f"{server.url}/start"), Options())
    assert response.status_code == 302
    assert response.redirects == ()
    nxt = redirect_target(response)
    assert nxt is not None
    assert nxt.url == f"{server.url}/final"
