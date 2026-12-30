"""Inspect and report the HTTP security headers of a website."""

from lupaxa.security_headers.api import inspect, inspect_headers, inspect_many
from lupaxa.security_headers.exceptions import CertificateError, FetchError, InvalidTargetError, RedirectError, SecurityHeadersError
from lupaxa.security_headers.models import Cookie, Progress, Redirect, Report, SecurityHeader, Transport
from lupaxa.security_headers.version import __version__, get_version

__all__ = [
    "CertificateError",
    "Cookie",
    "FetchError",
    "InvalidTargetError",
    "Progress",
    "Redirect",
    "RedirectError",
    "Report",
    "SecurityHeader",
    "SecurityHeadersError",
    "Transport",
    "__version__",
    "get_version",
    "inspect",
    "inspect_headers",
    "inspect_many",
]
