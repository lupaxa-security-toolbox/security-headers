"""Models, errors, headers, and target parsing."""

from __future__ import annotations

from dataclasses import FrozenInstanceError

import pytest

from lupaxa.security_headers.exceptions import InvalidTargetError
from lupaxa.security_headers.headers import Headers
from lupaxa.security_headers.models import Cookie, Progress, Redirect, Report, SecurityHeader, Transport
from lupaxa.security_headers.target import parse_target


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.com", "https://example.com/"),
        ("Example.COM:8443/a?b=1#frag", "https://example.com:8443/a?b=1"),
        ("http://example.com:80", "http://example.com/"),
        ("https://[::1]:8443/x", "https://[::1]:8443/x"),
        ("bücher.example/é", "https://xn--bcher-kva.example/%C3%A9"),
        ("example.com/?next=http://other", "https://example.com/?next=http://other"),
    ],
)
def test_normalise(raw, expected):
    assert parse_target(raw).url == expected


@pytest.mark.parametrize("raw", ["", "ftp://example.com", "https://", "https://u:p@example.com", "example.com:99999", "example.com:0", "exa mple.com", "a.com/\x1b", "bad!host"])
def test_invalid(raw):
    with pytest.raises(InvalidTargetError):
        parse_target(raw)


def test_headers():
    h = Headers([("X-A", "1"), ("x-a", "2")])
    assert h.get_all("X-A") == ["1", "2"] and h.get("x-a") == "1, 2" and h.get("none") is None
    with pytest.raises(InvalidTargetError):
        Headers([("a", 1)])


def test_report_to_dict() -> None:
    header = SecurityHeader("Content-Security-Policy", ("img-src *",), {"policies": [{"img-src": ("*",)}]}, ("note",))
    report = Report(
        "https://example.com/",
        final_url="https://www.example.com/",
        status_code=200,
        redirects=(Redirect("https://example.com/", 301, "https://www.example.com/", (("X-A", "1"),)),),
        transport=Transport(True, True, "https"),
        security_headers=(header,),
        cookies=(Cookie("sid", "abc", attributes=(("Secure", None),)),),
        headers=(("Server", "nginx"),),
    )
    payload = report.to_dict()
    assert list(payload) == ["url", "final_url", "status_code", "redirects", "transport", "security_headers", "cookies", "headers", "error"]
    assert payload["redirects"] == [{"url": "https://example.com/", "status_code": 301, "location": "https://www.example.com/", "headers": [{"name": "X-A", "value": "1"}]}]
    assert payload["transport"]["http_redirect"] == "https"  # type: ignore[index]
    assert payload["security_headers"] == [{"name": "Content-Security-Policy", "present": True, "values": ["img-src *"], "details": {"policies": [{"img-src": ["*"]}]}, "notes": ["note"]}]
    assert payload["cookies"][0]["attributes"] == [{"name": "Secure", "value": None}]  # type: ignore[index]
    assert payload["headers"] == [{"name": "Server", "value": "nginx"}]
    assert report.header("content-security-policy") is header
    assert report.header("missing") is None
    assert Report("https://bad.example/", error="nope").to_dict()["transport"] is None


def test_frozen_models() -> None:
    progress = Progress("https://example.com/", "fetch")
    with pytest.raises(FrozenInstanceError):
        progress.url = "https://other.example/"  # type: ignore[misc]
    report = Report("https://example.com/")
    with pytest.raises(FrozenInstanceError):
        report.url = "https://other.example/"  # type: ignore[misc]
