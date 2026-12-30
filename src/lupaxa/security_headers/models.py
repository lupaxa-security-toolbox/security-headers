"""Frozen report models."""

from __future__ import annotations

from dataclasses import dataclass, field, fields, is_dataclass
from typing import Literal

HeaderPairs = tuple[tuple[str, str], ...]
HttpRedirect = Literal["https", "http", "loop", "too-many-redirects", "invalid-redirect", "refused", "error", "not-tested"]


@dataclass(frozen=True)
class Progress:
    """Progress event emitted before a request or transport probe."""

    url: str
    message: str


@dataclass(frozen=True)
class Redirect:
    """One redirect hop and the headers it returned."""

    url: str
    status_code: int
    location: str
    headers: HeaderPairs = ()


@dataclass(frozen=True)
class Transport:
    """What was observed about HTTPS, the certificate, and the HTTP port."""

    https_available: bool
    certificate_trusted: bool | None
    http_redirect: HttpRedirect
    certificate_error: str | None = None
    https_error: str | None = None
    http_redirect_detail: str | None = None


@dataclass(frozen=True)
class SecurityHeader:
    """One security-related header, with every raw value and its parsed contents."""

    name: str
    values: tuple[str, ...] = ()
    details: dict[str, object] = field(default_factory=dict)
    notes: tuple[str, ...] = ()

    @property
    def present(self) -> bool:
        """Return whether the response included this header."""
        return bool(self.values)


@dataclass(frozen=True)
class Cookie:
    """One Set-Cookie header, including its value and every attribute."""

    name: str
    value: str
    secure: bool = False
    http_only: bool = False
    same_site: str | None = None
    domain: str | None = None
    path: str | None = None
    expires: str | None = None
    max_age: str | None = None
    attributes: tuple[tuple[str, str | None], ...] = ()


@dataclass(frozen=True)
class Report:
    """Inspection result for one URL."""

    url: str
    final_url: str | None = None
    status_code: int | None = None
    redirects: tuple[Redirect, ...] = ()
    transport: Transport | None = None
    security_headers: tuple[SecurityHeader, ...] = ()
    cookies: tuple[Cookie, ...] = ()
    headers: HeaderPairs = ()
    error: str | None = None

    def header(self, name: str) -> SecurityHeader | None:
        """Return the security header called ``name``, ignoring case, or ``None``."""
        wanted = name.lower()
        for item in self.security_headers:
            if item.name.lower() == wanted:
                return item
        return None

    def to_dict(self) -> dict[str, object]:
        """Return the report as a JSON-serialisable dictionary."""
        return _fields(self)


def _fields(item: object) -> dict[str, object]:
    data = {entry.name: _plain(entry.name, getattr(item, entry.name)) for entry in fields(item)}  # type: ignore[arg-type]
    if isinstance(item, SecurityHeader):
        return {"name": data.pop("name"), "present": item.present, **data}
    return data


def _plain(name: str, value: object) -> object:
    if name in {"headers", "attributes"} and isinstance(value, tuple):
        return [{"name": key, "value": text} for key, text in value]
    if is_dataclass(value) and not isinstance(value, type):
        return _fields(value)
    if isinstance(value, (list, tuple)):
        return [_plain("", item) for item in value]
    if isinstance(value, dict):
        return {key: _plain("", item) for key, item in value.items()}
    return value
