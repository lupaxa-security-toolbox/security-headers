"""Set-Cookie parsing."""

from __future__ import annotations

from lupaxa.security_headers.headers import Headers
from lupaxa.security_headers.models import Cookie


def parse_cookies(headers: Headers) -> tuple[Cookie, ...]:
    """Parse every Set-Cookie header in the order received."""
    return tuple(parse_cookie(value) for value in headers.get_all("set-cookie"))


def parse_cookie(header: str) -> Cookie:
    """Parse one Set-Cookie value. A pair without ``=`` has an empty name, as in browsers."""
    pair, _, rest = header.partition(";")
    name, separator, value = pair.partition("=")
    if not separator:
        name, value = "", pair
    attributes: list[tuple[str, str | None]] = []
    latest: dict[str, str] = {}
    for part in rest.split(";"):
        part = part.strip()
        if not part:
            continue
        key, separator, text = part.partition("=")
        key, text = key.strip(), text.strip()
        attributes.append((key, text if separator else None))
        latest[key.lower()] = text
    return Cookie(
        name=name.strip(),
        value=value.strip(),
        secure="secure" in latest,
        http_only="httponly" in latest,
        same_site=latest.get("samesite"),
        domain=latest.get("domain"),
        path=latest.get("path"),
        expires=latest.get("expires"),
        max_age=latest.get("max-age"),
        attributes=tuple(attributes),
    )
