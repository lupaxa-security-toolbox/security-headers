"""Library exception hierarchy."""

from __future__ import annotations


class SecurityHeadersError(Exception):
    """Base error for the security-headers library."""


class InvalidTargetError(SecurityHeadersError, ValueError):
    """Raised when a URL or option is invalid."""


class FetchError(SecurityHeadersError):
    """Raised when a request fails because of DNS, connection, timeout, TLS, or a malformed HTTP response."""


class CertificateError(FetchError):
    """Raised when certificate verification fails and verification is enabled."""


class RedirectError(SecurityHeadersError):
    """Raised when redirects exceed the limit, loop, or point at an invalid target."""
