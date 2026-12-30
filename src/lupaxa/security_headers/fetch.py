"""HTTP requests, TLS contexts, and redirect following."""

from __future__ import annotations

import http.client
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urljoin

from lupaxa.security_headers.exceptions import CertificateError, FetchError, RedirectError
from lupaxa.security_headers.headers import Headers
from lupaxa.security_headers.models import Progress, Redirect
from lupaxa.security_headers.target import Target, parse_target
from lupaxa.security_headers.version import __version__

DEFAULT_TIMEOUT = 10.0
DEFAULT_MAX_REDIRECTS = 5
DEFAULT_USER_AGENT = f"lupaxa-security-headers/{__version__}"
ProgressCallback = Callable[[Progress], None]
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_ACCEPT = "text/html,application/xhtml+xml,*/*;q=0.8"


@dataclass(frozen=True)
class Options:
    """Fetch options for timeouts, redirects, TLS verification, and progress."""

    timeout: float = DEFAULT_TIMEOUT
    max_redirects: int = DEFAULT_MAX_REDIRECTS
    verify: bool = True
    user_agent: str = DEFAULT_USER_AGENT
    on_progress: ProgressCallback | None = None

    def emit(self, url: str, message: str) -> None:
        """Send a progress event when a callback is configured."""
        if self.on_progress is not None:
            self.on_progress(Progress(url, message))


@dataclass(frozen=True)
class Response:
    """One HTTP response, including any redirect hops that led to it."""

    target: Target
    status_code: int
    headers: Headers
    redirects: tuple[Redirect, ...] = ()


def tls_context(verify: bool) -> ssl.SSLContext:
    """Return a TLS client context that requires TLS 1.2 or newer."""
    if verify:
        context = ssl.create_default_context()
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def request(target: Target, options: Options) -> Response:
    """Perform one GET and return the status and headers without reading the body."""
    options.emit(target.url, "requesting")
    connection: http.client.HTTPConnection | None = None
    try:
        if target.is_https:
            from lupaxa.security_headers import fetch as fetch_module

            context = fetch_module.tls_context(options.verify)
            connection = http.client.HTTPSConnection(target.host, target.port, timeout=options.timeout, context=context)
        else:
            connection = http.client.HTTPConnection(target.host, target.port, timeout=options.timeout)
        connection.request("GET", target.request_uri, headers={"Accept": _ACCEPT, "Accept-Encoding": "identity", "Connection": "close", "User-Agent": options.user_agent})
        raw = connection.getresponse()
        return Response(target, raw.status, Headers(raw.getheaders()))
    except ssl.SSLCertVerificationError as exc:
        raise CertificateError(f"certificate verification failed for {target.url}: {exc}") from exc
    except (OSError, http.client.HTTPException, ValueError, OverflowError) as exc:
        raise FetchError(f"failed to fetch {target.url}: {exc}") from exc
    finally:
        if connection is not None:
            connection.close()


def redirect_target(response: Response) -> Target | None:
    """Return the next target for a redirect response, or ``None`` when it is final."""
    if response.status_code not in _REDIRECT_STATUSES:
        return None
    locations = response.headers.get_all("location")
    if not locations:
        return None
    location = _decode_location(locations[0])
    try:
        resolved = urljoin(response.target.url, location)
        return parse_target(resolved)
    except ValueError as exc:
        raise RedirectError(f"invalid redirect from {response.target.url} to {location}: {exc}") from exc


def fetch(target: Target, options: Options) -> Response:
    """GET ``target``, following redirects until a final response is reached."""
    seen: set[str] = set()
    redirects: list[Redirect] = []
    current = target
    while True:
        if current.url in seen:
            raise RedirectError(f"redirect loop at {current.url}")
        seen.add(current.url)
        response = request(current, options)
        nxt = redirect_target(response) if options.max_redirects else None
        if nxt is None:
            return Response(response.target, response.status_code, response.headers, tuple(redirects))
        if len(redirects) >= options.max_redirects:
            raise RedirectError(f"too many redirects from {target.url}")
        redirects.append(Redirect(current.url, response.status_code, nxt.url, tuple(response.headers)))
        current = nxt


def _decode_location(value: str) -> str:
    try:
        return value.encode("latin-1").decode("utf-8")
    except UnicodeError:
        return value
