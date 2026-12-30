"""Parse security-related response headers and describe what they do."""

from __future__ import annotations

from collections.abc import Callable

from lupaxa.security_headers.csp import describe_csp, parse_policies
from lupaxa.security_headers.headers import Headers
from lupaxa.security_headers.models import SecurityHeader

Description = tuple[dict[str, object], list[str]]
Describer = Callable[[tuple[str, ...], Headers, bool], Description]

_MAX_INT_DIGITS = 18

_REFERRER = {
    "no-referrer": "No referrer is sent.",
    "no-referrer-when-downgrade": "The full URL is sent, except from HTTPS to HTTP.",
    "origin": "Only the origin is sent.",
    "origin-when-cross-origin": "The full URL is sent to the same origin and only the origin elsewhere.",
    "same-origin": "The full URL is sent to the same origin and nothing elsewhere.",
    "strict-origin": "Only the origin is sent, except from HTTPS to HTTP.",
    "strict-origin-when-cross-origin": "The full URL is sent to the same origin, only the origin to other HTTPS sites, and nothing from HTTPS to HTTP.",
    "unsafe-url": "The full URL is sent with every request.",
}
_COOP = {
    "unsafe-none": "Windows opened across origins can keep a reference to each other.",
    "same-origin-allow-popups": "Other origins lose their reference to this window, but popups it opens keep theirs.",
    "same-origin": "This window is isolated from windows on other origins.",
    "noopener-allow-popups": "The link to the window that opened this one is cut.",
}
_COEP = {
    "unsafe-none": "Cross-origin resources load without opting in.",
    "require-corp": "Cross-origin resources must opt in through CORS or Cross-Origin-Resource-Policy.",
    "credentialless": "Cross-origin resources without CORS load without credentials.",
}
_CORP = {
    "same-site": "Only pages on the same site can embed this resource.",
    "same-origin": "Only pages on the same origin can embed this resource.",
    "cross-origin": "Pages on any origin can embed this resource.",
}
_XFO = {
    "deny": "No page can embed this one in a frame.",
    "sameorigin": "Only pages on the same origin can embed this one in a frame.",
}


def describe_headers(headers: Headers, https: bool) -> tuple[SecurityHeader, ...]:
    """Describe the core security headers, present or not, and any other known ones that were sent."""
    found: list[SecurityHeader] = []
    for name, describer in _CORE:
        values = tuple(headers.get_all(name))
        if values:
            found.append(_entry(name, values, describer, headers, https))
        elif name == "X-Frame-Options" and _has_frame_ancestors(headers):
            found.append(SecurityHeader(name, notes=("frame-ancestors in Content-Security-Policy controls framing.",)))
        else:
            found.append(SecurityHeader(name))
    for name, describer in _OPTIONAL:
        values = tuple(headers.get_all(name))
        if values:
            found.append(_entry(name, values, describer, headers, https))
    return tuple(found)


def _entry(name: str, values: tuple[str, ...], describer: Describer | None, headers: Headers, https: bool) -> SecurityHeader:
    if describer is None:
        return SecurityHeader(name, values)
    details, notes = describer(values, headers, https)
    return SecurityHeader(name, values, details, tuple(notes))


def _joined(values: tuple[str, ...]) -> str:
    return ", ".join(values)


def _tokens(values: tuple[str, ...]) -> list[str]:
    return [token.strip() for token in _joined(values).split(",") if token.strip()]


def _unrecognised(value: str) -> str:
    return f"Unrecognised value: {value}" if value else "The value is empty."


def _uint(text: str) -> int | None:
    if not text or len(text) > _MAX_INT_DIGITS or not (text.isascii() and text.isdigit()):
        return None
    return int(text)


def _duration(seconds: int) -> str:
    for unit, size in (("day", 86400), ("hour", 3600), ("minute", 60)):
        if seconds >= size:
            amount = f"{seconds / size:.1f}".removesuffix(".0")
            return f"{amount} {unit}" if amount == "1" else f"{amount} {unit}s"
    return "1 second" if seconds == 1 else f"{seconds} seconds"


def _directives(value: str) -> list[tuple[str, str | None]]:
    pairs: list[tuple[str, str | None]] = []
    for part in value.split(";"):
        part = part.strip()
        if not part:
            continue
        name, separator, text = part.partition("=")
        pairs.append((name.strip(), text.strip() if separator else None))
    return pairs


def _hsts(values: tuple[str, ...], _headers: Headers, https: bool) -> Description:
    notes: list[str] = []
    if not https:
        notes.append("Browsers ignore this header on HTTP responses.")
    if len(values) > 1:
        notes.append(f"{len(values)} headers were sent; browsers use the first.")
    seen: dict[str, str | None] = {}
    for name, text in _directives(values[0]):
        key = name.lower()
        if key in seen:
            notes.append(f"{name} is repeated, so browsers ignore this header.")
            continue
        seen[key] = text
    max_age: int | None = None
    if "max-age" not in seen:
        notes.append("max-age is not set.")
    else:
        raw = seen["max-age"] or ""
        if len(raw) >= 2 and raw[0] == raw[-1] == '"':
            raw = raw[1:-1]
        max_age = _uint(raw)
        if max_age is None:
            notes.append(_unrecognised(raw))
        elif max_age == 0:
            notes.append("max-age is 0, which removes any stored policy.")
        else:
            notes.append(f"Browsers remember to use HTTPS for {_duration(max_age)}.")
    return {"max_age": max_age, "include_subdomains": "includesubdomains" in seen, "preload": "preload" in seen}, notes


def _csp(values: tuple[str, ...], _headers: Headers, _https: bool) -> Description:
    return describe_csp(values)


def _csp_report_only(values: tuple[str, ...], _headers: Headers, _https: bool) -> Description:
    return describe_csp(values, report_only=True)


def _has_frame_ancestors(headers: Headers) -> bool:
    return any("frame-ancestors" in policy for policy in parse_policies(headers.get_all("content-security-policy")))


def _xfo(values: tuple[str, ...], headers: Headers, _https: bool) -> Description:
    notes: list[str] = []
    if _has_frame_ancestors(headers):
        notes.append("Browsers use frame-ancestors from Content-Security-Policy instead of this header.")
    tokens = list(dict.fromkeys(token.lower() for token in _tokens(values)))
    if len(tokens) > 1:
        notes.append("Different values were sent.")
    elif not tokens:
        notes.append(_unrecognised(""))
    elif tokens[0] in _XFO:
        notes.append(_XFO[tokens[0]])
    elif tokens[0].split()[0] == "allow-from":
        notes.append("Current browsers do not support ALLOW-FROM.")
    else:
        notes.append(_unrecognised(_joined(values)))
    return {}, notes


def _content_type_options(values: tuple[str, ...], _headers: Headers, _https: bool) -> Description:
    first = _joined(values).split(",", 1)[0].strip().lower()
    return {}, ["MIME type sniffing is disabled." if first == "nosniff" else _unrecognised(_joined(values))]


def _referrer(values: tuple[str, ...], _headers: Headers, _https: bool) -> Description:
    tokens = _tokens(values)
    known = [token.lower() for token in tokens if token.lower() in _REFERRER]
    notes = [_unrecognised(token) for token in tokens if token.lower() not in _REFERRER]
    if not tokens:
        notes.append(_unrecognised(""))
    if not known:
        return {"effective": None}, notes
    effective = known[-1]
    if len(tokens) > 1:
        notes.append(f"{effective} applies.")
    notes.append(_REFERRER[effective])
    return {"effective": effective}, notes


def _split_members(value: str) -> list[str]:
    members: list[str] = []
    start = 0
    quoted = escaped = False
    depth = 0
    for index, char in enumerate(value):
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char == "(":
            depth += 1
        elif char == ")" and depth:
            depth -= 1
        elif char == "," and not depth:
            members.append(value[start:index].strip())
            start = index + 1
    members.append(value[start:].strip())
    return [member for member in members if member]


def _permissions(values: tuple[str, ...], _headers: Headers, _https: bool) -> Description:
    features: dict[str, str] = {}
    notes: list[str] = []
    for member in _split_members(_joined(values)):
        name, separator, allowlist = member.partition("=")
        if not separator or not name.strip() or " " in name.strip():
            notes.append(_unrecognised(member))
            continue
        name = name.strip()
        if name in features:
            notes.append(f"{name} is repeated; the last value applies.")
        features[name] = allowlist.strip()
    if not features and not notes:
        notes.append(_unrecognised(""))
    return {"features": features}, notes


def _xss(values: tuple[str, ...], _headers: Headers, _https: bool) -> Description:
    value = _joined(values)
    mode = value.split(";", 1)[0].strip()
    if mode == "0":
        return {}, ["The legacy XSS filter is turned off."]
    if mode == "1":
        return {}, ["The legacy XSS filter is turned on. Current browsers do not have this filter."]
    return {}, [_unrecognised(value)]


def _cross_origin(meanings: dict[str, str], *, parameters: bool = True, report_only: bool = False) -> Describer:
    def describe(values: tuple[str, ...], _headers: Headers, _https: bool) -> Description:
        value = _joined(values)
        token = value.split(";", 1)[0].strip() if parameters else value
        notes = [meanings[token]] if token in meanings else [_unrecognised(value)]
        if report_only:
            notes.insert(0, "Report-only: violations are reported and the policy is not enforced.")
        return {"policy": token}, notes

    return describe


def _cors_origin(values: tuple[str, ...], _headers: Headers, _https: bool) -> Description:
    origin = _joined(values)
    if not origin:
        return {}, [_unrecognised(origin)]
    if "," in origin:
        return {}, ["More than one origin was sent; browsers reject a list."]
    if origin == "*":
        return {}, ["Pages on any origin can read this response."]
    if origin == "null":
        return {}, ["Pages with an opaque origin, such as sandboxed frames, can read this response."]
    return {}, ["Pages on this origin can read the response."]


def _cors_credentials(values: tuple[str, ...], headers: Headers, _https: bool) -> Description:
    value = _joined(values)
    if value != "true":
        return {}, [_unrecognised(value)]
    if headers.get("access-control-allow-origin") == "*":
        return {}, ["Browsers reject credentialed requests when Access-Control-Allow-Origin is *."]
    return {}, ["The allowed origin can read responses to requests that include credentials."]


def _note(text: str) -> Describer:
    return lambda _values, _headers, _https: ({}, [text])


_CORE: tuple[tuple[str, Describer | None], ...] = (
    ("Strict-Transport-Security", _hsts),
    ("Content-Security-Policy", _csp),
    ("X-Frame-Options", _xfo),
    ("X-Content-Type-Options", _content_type_options),
    ("Referrer-Policy", _referrer),
    ("Permissions-Policy", _permissions),
    ("Cross-Origin-Opener-Policy", _cross_origin(_COOP)),
    ("Cross-Origin-Embedder-Policy", _cross_origin(_COEP)),
    ("Cross-Origin-Resource-Policy", _cross_origin(_CORP, parameters=False)),
)

_OPTIONAL: tuple[tuple[str, Describer | None], ...] = (
    ("Content-Security-Policy-Report-Only", _csp_report_only),
    ("Permissions-Policy-Report-Only", _permissions),
    ("Cross-Origin-Opener-Policy-Report-Only", _cross_origin(_COOP, report_only=True)),
    ("Cross-Origin-Embedder-Policy-Report-Only", _cross_origin(_COEP, report_only=True)),
    ("X-XSS-Protection", _xss),
    ("Access-Control-Allow-Origin", _cors_origin),
    ("Access-Control-Allow-Credentials", _cors_credentials),
    ("Access-Control-Allow-Methods", None),
    ("Access-Control-Allow-Headers", None),
    ("Access-Control-Expose-Headers", None),
    ("Access-Control-Max-Age", None),
    ("Clear-Site-Data", None),
    ("Reporting-Endpoints", None),
    ("Report-To", None),
    ("NEL", None),
    ("Feature-Policy", _note("Legacy predecessor of Permissions-Policy.")),
    ("Expect-CT", _note("Legacy header that current browsers ignore.")),
    ("Public-Key-Pins", _note("Legacy header that current browsers ignore.")),
    ("Public-Key-Pins-Report-Only", _note("Legacy header that current browsers ignore.")),
    ("Server", None),
    ("X-Powered-By", None),
    ("X-AspNet-Version", None),
    ("X-AspNetMvc-Version", None),
)
