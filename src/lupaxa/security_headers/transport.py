"""HTTPS, certificate, and HTTP-to-HTTPS probes."""

from __future__ import annotations

import socket
import ssl

from lupaxa.security_headers.exceptions import FetchError, InvalidTargetError, RedirectError
from lupaxa.security_headers.fetch import Options, Response
from lupaxa.security_headers.models import HttpRedirect, Transport
from lupaxa.security_headers.target import Target, parse_target

HTTP_PORT = 80
HTTPS_PORT = 443
_PROBE_REDIRECTS = 5


def inspect_transport(response: Response, options: Options) -> Transport:
    """Observe HTTPS availability, certificate trust, and HTTP-to-HTTPS redirection. Network errors are recorded, never raised."""
    target = response.target
    port = target.port if target.is_https else HTTPS_PORT
    url = _host_url("https", target.host, port)
    options.emit(url, "checking https")
    options.emit(url, "checking certificate")
    if target.is_https and options.verify:
        outcome, error = "verified", None
    else:
        outcome, error = _verified_handshake(target.host, port, options.timeout)
    available = outcome != "unavailable"
    redirect, detail = _http_redirect(response, options, available)
    return Transport(
        https_available=available,
        certificate_trusted=(outcome == "verified") if available else None,
        http_redirect=redirect,
        certificate_error=error if outcome == "untrusted" else None,
        https_error=None if available else error,
        http_redirect_detail=detail,
    )


def _verified_handshake(host: str, port: int, timeout: float) -> tuple[str, str | None]:
    from lupaxa.security_headers import fetch as fetch_module

    sock: socket.socket | None = None
    wrapped: ssl.SSLSocket | None = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        context = fetch_module.tls_context(True)
        wrapped = context.wrap_socket(sock, server_hostname=host)
        return "verified", None
    except ssl.SSLCertVerificationError as exc:
        return "untrusted", exc.verify_message or str(exc)
    except (OSError, ssl.SSLError, OverflowError, ValueError) as exc:
        return "unavailable", str(exc) or type(exc).__name__
    finally:
        if wrapped is not None:
            wrapped.close()
        elif sock is not None:
            sock.close()


def _http_redirect(response: Response, options: Options, available: bool) -> tuple[HttpRedirect, str]:
    probe_url = _http_probe_url(response.target)
    options.emit(probe_url, "checking https-redirect")
    if not available:
        return "not-tested", "HTTPS is unavailable."
    if not _uses_default_port(response.target):
        return "not-tested", "The final URL uses a non-default port."
    reused = _reused_upgrade(response)
    if reused is not None:
        return "https", reused
    return _probe_http_redirect(probe_url, options)


def _probe_http_redirect(probe_url: str, options: Options) -> tuple[HttpRedirect, str]:
    from lupaxa.security_headers import fetch as fetch_module

    current = parse_target(probe_url)
    seen: set[str] = set()
    followed = 0
    probe_options = Options(timeout=options.timeout, max_redirects=0, verify=options.verify, user_agent=options.user_agent, on_progress=options.on_progress)
    while True:
        if current.url in seen:
            return "loop", f"Redirect loop at {current.url}"
        seen.add(current.url)
        try:
            hop = fetch_module.request(current, probe_options)
        except FetchError as exc:
            if isinstance(exc.__cause__, ConnectionRefusedError):
                return "refused", f"Connection refused by {current.url}"
            return "error", str(exc)
        try:
            nxt = fetch_module.redirect_target(hop)
        except RedirectError as exc:
            return "invalid-redirect", str(exc)
        if nxt is None:
            return "http", f"{current.url} returned {hop.status_code}"
        if followed >= _PROBE_REDIRECTS:
            return "too-many-redirects", f"More than {_PROBE_REDIRECTS} redirects from {probe_url}"
        if nxt.is_https:
            return "https", f"{current.url} -> {hop.status_code} -> {nxt.url}"
        followed += 1
        current = nxt


def _reused_upgrade(response: Response) -> str | None:
    host = response.target.host
    for hop in response.redirects:
        try:
            source = parse_target(hop.url)
            destination = parse_target(hop.location)
        except InvalidTargetError:
            continue
        if not source.is_https and source.host == host and source.port == HTTP_PORT and destination.is_https and destination.host == host:
            return f"{hop.url} -> {hop.status_code} -> {hop.location}"
    return None


def _uses_default_port(target: Target) -> bool:
    expected = HTTPS_PORT if target.is_https else HTTP_PORT
    return target.port == expected


def _http_probe_url(target: Target) -> str:
    return _host_url("http", target.host, HTTP_PORT, path=target.request_uri)


def _host_url(scheme: str, host: str, port: int, path: str = "/") -> str:
    authority = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    if port != default_port:
        authority = f"{authority}:{port}"
    return f"{scheme}://{authority}{path}"
