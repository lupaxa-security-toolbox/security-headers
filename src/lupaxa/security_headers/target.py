"""URL parsing and normalisation."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

from lupaxa.security_headers.exceptions import InvalidTargetError

_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_LABEL = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$")
_PATH_SAFE = "/%:@!$&'()*+,;=-._~%"
_QUERY_SAFE = f"{_PATH_SAFE}?"
_DEFAULT_PORTS = {"http": 80, "https": 443}


@dataclass(frozen=True)
class Target:
    """A normalised HTTP or HTTPS request target."""

    scheme: str
    host: str
    port: int
    path: str = "/"
    query: str = ""

    @property
    def is_https(self) -> bool:
        """Return whether the scheme is HTTPS."""
        return self.scheme == "https"

    @property
    def request_uri(self) -> str:
        """Return the path plus ``?query`` when a query is present."""
        if self.query:
            return f"{self.path}?{self.query}"
        return self.path

    @property
    def url(self) -> str:
        """Return the canonical URL, bracketing IPv6 and omitting default ports."""
        host = f"[{self.host}]" if ":" in self.host else self.host
        default_port = _DEFAULT_PORTS.get(self.scheme)
        authority = host if self.port == default_port else f"{host}:{self.port}"
        return f"{self.scheme}://{authority}{self.request_uri}"


def parse_target(url: str) -> Target:
    """Parse and normalise ``url`` into a ``Target``."""
    try:
        return _parse_target(url)
    except InvalidTargetError:
        raise
    except Exception as exc:
        raise InvalidTargetError("invalid target") from exc


def _parse_target(url: str) -> Target:
    if not isinstance(url, str):
        raise InvalidTargetError("invalid target")
    if not url or any(char.isspace() or not char.isprintable() for char in url):
        raise InvalidTargetError("invalid target")
    candidate = url if _SCHEME.match(url) else f"https://{url}"
    try:
        parts = urlsplit(candidate)
        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise InvalidTargetError("invalid target") from exc
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        raise InvalidTargetError("invalid target")
    if parts.username is not None or parts.password is not None:
        raise InvalidTargetError("invalid target")
    if not host:
        raise InvalidTargetError("invalid target")
    host = _normalise_host(host)
    if port is None:
        port = _DEFAULT_PORTS[scheme]
    if port < 1 or port > 65535:
        raise InvalidTargetError("invalid target")
    path = parts.path or "/"
    if not path.startswith("/"):
        path = f"/{path}"
    path = quote(path, safe=_PATH_SAFE)
    query = quote(parts.query, safe=_QUERY_SAFE)
    return Target(scheme, host, port, path, query)


def _normalise_host(host: str) -> str:
    if ":" in host:
        try:
            return str(ipaddress.IPv6Address(host))
        except ValueError as exc:
            raise InvalidTargetError("invalid target") from exc
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise InvalidTargetError("invalid target") from exc
    if not ascii_host or len(ascii_host) > 253:
        raise InvalidTargetError("invalid target")
    labels = ascii_host.split(".")
    if any(not _LABEL.fullmatch(label) for label in labels):
        raise InvalidTargetError("invalid target")
    return ascii_host
