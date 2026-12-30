"""Public inspection entry points."""

from __future__ import annotations

import math
from collections.abc import Iterable

from lupaxa.security_headers.cookies import parse_cookies
from lupaxa.security_headers.describe import describe_headers
from lupaxa.security_headers.exceptions import InvalidTargetError, SecurityHeadersError
from lupaxa.security_headers.fetch import DEFAULT_MAX_REDIRECTS, DEFAULT_TIMEOUT, DEFAULT_USER_AGENT, Options, ProgressCallback, fetch
from lupaxa.security_headers.headers import HeaderInput, Headers
from lupaxa.security_headers.models import Redirect, Report, Transport
from lupaxa.security_headers.target import Target, parse_target
from lupaxa.security_headers.transport import inspect_transport


def inspect(
    url: str,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    verify: bool = True,
    user_agent: str | None = None,
    on_progress: ProgressCallback | None = None,
) -> Report:
    """Fetch ``url`` and return a report, including transport observations."""
    options = _options(timeout=timeout, max_redirects=max_redirects, verify=verify, user_agent=user_agent, on_progress=on_progress)
    target = parse_target(url)
    response = fetch(target, options)
    transport = inspect_transport(response, options)
    return _report(target.url, response.target, response.status_code, response.headers, response.redirects, transport)


def inspect_many(
    urls: Iterable[str],
    *,
    timeout: float = DEFAULT_TIMEOUT,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    verify: bool = True,
    user_agent: str | None = None,
    on_progress: ProgressCallback | None = None,
) -> list[Report]:
    """Inspect every URL, capturing a per-URL error instead of raising after validation."""
    if isinstance(urls, str):
        raise InvalidTargetError("invalid target")
    try:
        targets = [parse_target(url) for url in urls]
    except TypeError as exc:
        raise InvalidTargetError("invalid target") from exc
    options = _options(timeout=timeout, max_redirects=max_redirects, verify=verify, user_agent=user_agent, on_progress=on_progress)
    reports: list[Report] = []
    for target in targets:
        try:
            reports.append(inspect(target.url, timeout=options.timeout, max_redirects=options.max_redirects, verify=options.verify, user_agent=options.user_agent, on_progress=options.on_progress))
        except SecurityHeadersError as exc:
            reports.append(Report(url=target.url, error=str(exc)))
    return reports


def inspect_headers(headers: HeaderInput, *, url: str = "https://example.com/", status_code: int = 200) -> Report:
    """Describe ``headers`` without making a network request."""
    if not isinstance(status_code, int) or isinstance(status_code, bool) or status_code < 100 or status_code > 999:
        raise InvalidTargetError("invalid status code")
    target = parse_target(url)
    return _report(target.url, target, status_code, Headers(headers))


def _report(url: str, target: Target, status_code: int, headers: Headers, redirects: tuple[Redirect, ...] = (), transport: Transport | None = None) -> Report:
    return Report(
        url=url,
        final_url=target.url,
        status_code=status_code,
        redirects=redirects,
        transport=transport,
        security_headers=describe_headers(headers, target.is_https),
        cookies=parse_cookies(headers),
        headers=tuple(headers),
    )


def _options(*, timeout: object, max_redirects: object, verify: object, user_agent: object, on_progress: object) -> Options:
    return Options(timeout=_timeout(timeout), max_redirects=_max_redirects(max_redirects), verify=_verify(verify), user_agent=_user_agent(user_agent), on_progress=_on_progress(on_progress))


def _timeout(timeout: object) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise InvalidTargetError("invalid timeout")
    try:
        value = float(timeout)
    except OverflowError as exc:
        raise InvalidTargetError("invalid timeout") from exc
    if not math.isfinite(value) or value <= 0:
        raise InvalidTargetError("invalid timeout")
    return value


def _max_redirects(max_redirects: object) -> int:
    if isinstance(max_redirects, bool) or not isinstance(max_redirects, int) or max_redirects < 0:
        raise InvalidTargetError("invalid max_redirects")
    return max_redirects


def _verify(verify: object) -> bool:
    if not isinstance(verify, bool):
        raise InvalidTargetError("invalid verify")
    return verify


def _user_agent(user_agent: object) -> str:
    if user_agent is None:
        return DEFAULT_USER_AGENT
    if not isinstance(user_agent, str) or not user_agent:
        raise InvalidTargetError("invalid user agent")
    if any(ord(char) < 32 or ord(char) > 126 for char in user_agent):
        raise InvalidTargetError("invalid user agent")
    return user_agent


def _on_progress(on_progress: object) -> ProgressCallback | None:
    if on_progress is None:
        return None
    if not callable(on_progress):
        raise InvalidTargetError("invalid on_progress")
    return on_progress
