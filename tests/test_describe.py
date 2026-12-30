"""Descriptive parsing of security headers and cookies."""

from __future__ import annotations

import json

import pytest

from lupaxa.security_headers import inspect_headers
from lupaxa.security_headers.cookies import parse_cookie
from lupaxa.security_headers.csp import parse_policies
from lupaxa.security_headers.describe import describe_headers
from lupaxa.security_headers.headers import HeaderInput, Headers
from lupaxa.security_headers.models import SecurityHeader
from tests.samples import SAMPLE_HEADERS


def _one(name: str, *values: str, https: bool = True, extra: tuple[tuple[str, str], ...] = ()) -> SecurityHeader:
    found = describe_headers(Headers([(name, value) for value in values] + list(extra)), https)
    return next(item for item in found if item.name == name)


def _notes(header: SecurityHeader) -> str:
    return " ".join(header.notes)


def test_absent_core_headers_are_listed_and_optional_ones_omitted() -> None:
    found = describe_headers(Headers(), True)
    assert [item.name for item in found][:2] == ["Strict-Transport-Security", "Content-Security-Policy"]
    assert len(found) == 9
    assert all(not item.present and not item.notes for item in found)


def test_every_sample_header_is_described() -> None:
    found = describe_headers(Headers(SAMPLE_HEADERS), True)
    assert {item.name for item in found if item.present} == set(SAMPLE_HEADERS)


@pytest.mark.parametrize(
    ("value", "max_age", "note"),
    [
        ("max-age=31536000; includeSubDomains; preload", 31536000, "365 days"),
        ('includeSubDomains; MAX-AGE="86400"', 86400, "1 day."),
        ("max-age=7200", 7200, "2 hours"),
        ("max-age=90", 90, "1.5 minutes"),
        ("max-age=5", 5, "5 seconds"),
        ("max-age=0", 0, "removes"),
        ("max-age=abc", None, "Unrecognised value: abc"),
        ("max-age=" + "9" * 5000, None, "Unrecognised"),
        ("includeSubDomains", None, "max-age is not set"),
        ("max-age=1; max-age=2", 1, "repeated"),
    ],
)
def test_hsts(value: str, max_age: int | None, note: str) -> None:
    header = _one("Strict-Transport-Security", value)
    assert header.details["max_age"] == max_age
    assert note in _notes(header)


def test_hsts_flags_repeats_and_http() -> None:
    header = _one("Strict-Transport-Security", "max-age=60; includeSubDomains; preload", "max-age=1", https=False)
    assert header.values == ("max-age=60; includeSubDomains; preload", "max-age=1")
    assert header.details == {"max_age": 60, "include_subdomains": True, "preload": True}
    assert "HTTP responses" in _notes(header) and "use the first" in _notes(header)


def test_csp_keeps_case_and_first_directive() -> None:
    assert parse_policies(["SCRIPT-SRC 'nonce-AbC'; script-src *; upgrade-insecure-requests", " , img-src *"]) == [
        {"script-src": ("'nonce-AbC'",), "upgrade-insecure-requests": ()},
        {"img-src": ("*",)},
    ]


@pytest.mark.parametrize(
    ("value", "note"),
    [
        ("frame-ancestors 'self'", "Neither script-src nor default-src"),
        ("default-src 'self'", "default-src applies"),
        ("script-src 'nonce-a' 'unsafe-inline'", "is ignored"),
        ("script-src 'nonce-a' 'strict-dynamic'", "ignore host"),
        ("script-src a; script-src b", "repeated"),
        ("script-src a, img-src b", "Policy 2:"),
        (";;", "No directives"),
    ],
)
def test_csp_notes(value: str, note: str) -> None:
    assert note in _notes(_one("Content-Security-Policy", value))


def test_report_only_csp() -> None:
    header = _one("Content-Security-Policy-Report-Only", "frame-ancestors 'none'")
    assert header.details == {"policies": [{"frame-ancestors": ["'none'"]}]}
    assert "Report-only" in _notes(header) and "no effect" in _notes(header)


def test_xfo_is_reported_alongside_frame_ancestors() -> None:
    header = _one("X-Frame-Options", "DENY", extra=(("Content-Security-Policy", "frame-ancestors 'self'"),))
    assert header.values == ("DENY",)
    assert "frame-ancestors" in _notes(header)


@pytest.mark.parametrize(
    ("name", "value", "note"),
    [
        ("X-Frame-Options", "sameorigin", "same origin"),
        ("X-Frame-Options", "DENY, SAMEORIGIN", "Different values"),
        ("X-Frame-Options", "ALLOW-FROM https://a.example", "ALLOW-FROM"),
        ("X-Frame-Options", "bogus", "Unrecognised value: bogus"),
        ("X-Frame-Options", "", "empty"),
        ("X-Content-Type-Options", "NoSniff", "sniffing is disabled"),
        ("X-Content-Type-Options", "sniff", "Unrecognised"),
        ("Referrer-Policy", "unsafe-url", "every request"),
        ("Referrer-Policy", "no-referrer, strict-origin", "strict-origin applies"),
        ("Referrer-Policy", "bogus", "Unrecognised value: bogus"),
        ("Referrer-Policy", "", "empty"),
        ("Permissions-Policy", "camera 'none'", "Unrecognised"),
        ("Permissions-Policy", "camera=(), camera=*", "repeated"),
        ("Permissions-Policy", "", "empty"),
        ("X-XSS-Protection", "0", "turned off"),
        ("X-XSS-Protection", "1; mode=block", "turned on"),
        ("X-XSS-Protection", "x", "Unrecognised"),
        ("Cross-Origin-Opener-Policy", 'same-origin; report-to="x"', "isolated"),
        ("Cross-Origin-Opener-Policy", "Same-Origin", "Unrecognised"),
        ("Cross-Origin-Embedder-Policy", "require-corp", "opt in"),
        ("Cross-Origin-Resource-Policy", "cross-origin", "any origin"),
        ("Cross-Origin-Opener-Policy-Report-Only", "same-origin", "Report-only"),
        ("Access-Control-Allow-Origin", "*", "any origin"),
        ("Access-Control-Allow-Origin", "null", "opaque"),
        ("Access-Control-Allow-Origin", "https://a.example", "this origin"),
        ("Access-Control-Allow-Origin", "https://a.example, https://b.example", "More than one"),
        ("Access-Control-Allow-Origin", "", "empty"),
        ("Access-Control-Allow-Credentials", "true", "credentials"),
        ("Access-Control-Allow-Credentials", "yes", "Unrecognised"),
        ("Feature-Policy", "camera 'none'", "Legacy"),
        ("Expect-CT", "max-age=0", "Legacy"),
    ],
)
def test_notes(name: str, value: str, note: str) -> None:
    header = _one(name, value)
    assert header.values == (value,)
    assert note in _notes(header)


def test_cors_credentials_with_wildcard() -> None:
    assert "reject" in _notes(_one("Access-Control-Allow-Credentials", "true", extra=(("Access-Control-Allow-Origin", "*"),)))


def test_permissions_policy_members() -> None:
    header = _one("Permissions-Policy", 'camera=(), geolocation=(self "https://a.example/x,y"), usb=*;report-to=main')
    assert header.details == {"features": {"camera": "()", "geolocation": '(self "https://a.example/x,y")', "usb": "*;report-to=main"}}


def test_server_headers_are_reported_verbatim() -> None:
    header = _one("Server", "nginx/1.25.1")
    assert header.values == ("nginx/1.25.1",) and header.notes == ()


def test_cookie_keeps_value_and_all_attributes() -> None:
    cookie = parse_cookie("sid=a=b; Secure; httponly; SameSite=lax; Domain=a.example; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Max-Age=0; Custom=1")
    assert (cookie.name, cookie.value, cookie.secure, cookie.http_only) == ("sid", "a=b", True, True)
    assert (cookie.same_site, cookie.domain, cookie.path, cookie.max_age) == ("lax", "a.example", "/", "0")
    assert cookie.expires == "Wed, 21 Oct 2026 07:28:00 GMT"
    assert cookie.attributes[0] == ("Secure", None) and cookie.attributes[-1] == ("Custom", "1")


def test_nameless_and_empty_cookies() -> None:
    assert (parse_cookie("token").name, parse_cookie("token").value) == ("", "token")
    assert parse_cookie("").attributes == ()


def test_report_contains_everything_received() -> None:
    headers: HeaderInput = [("Set-Cookie", "sid=visible; Max-Age=0"), ("X-Custom", "1"), ("X-Custom", "2")]
    report = inspect_headers(headers)
    assert report.headers == tuple(headers)
    assert report.cookies[0].value == "visible"
    assert "visible" in json.dumps(report.to_dict())


def test_absent_xfo_points_to_frame_ancestors() -> None:
    header = inspect_headers({"Content-Security-Policy": "frame-ancestors 'none'"}).header("X-Frame-Options")
    assert header is not None and not header.present
    assert "frame-ancestors" in _notes(header)
