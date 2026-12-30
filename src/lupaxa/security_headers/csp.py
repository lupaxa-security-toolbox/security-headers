"""Content-Security-Policy parsing."""

from __future__ import annotations

Policy = dict[str, tuple[str, ...]]

_TRUST_PREFIXES = ("'nonce-", "'sha256-", "'sha384-", "'sha512-")


def parse_policies(values: list[str] | tuple[str, ...]) -> list[Policy]:
    """Split CSP header values into policies, keeping source casing and the first copy of each directive."""
    return [policy for policy, _ in _parse(values)]


def describe_csp(values: tuple[str, ...], *, report_only: bool = False) -> tuple[dict[str, object], list[str]]:
    """Return the parsed policies and factual notes about how they apply."""
    parsed = _parse(values)
    notes: list[str] = []
    if not parsed:
        return {"policies": []}, ["No directives were found."]
    if report_only:
        notes.append("Report-only: violations are reported and nothing is blocked.")
    if len(parsed) > 1:
        notes.append(f"{len(parsed)} policies were sent; each one applies.")
    for index, (policy, repeated) in enumerate(parsed, start=1):
        prefix = f"Policy {index}: " if len(parsed) > 1 else ""
        found = [f"{name} is repeated; the first copy applies." for name in repeated]
        found.extend(_describe(policy, report_only=report_only))
        notes.extend(prefix + note for note in found)
    return {"policies": [{name: list(sources) for name, sources in policy.items()} for policy, _ in parsed]}, notes


def _parse(values: list[str] | tuple[str, ...]) -> list[tuple[Policy, list[str]]]:
    parsed: list[tuple[Policy, list[str]]] = []
    for value in values:
        for chunk in value.split(","):
            policy: Policy = {}
            repeated: list[str] = []
            for part in chunk.split(";"):
                tokens = part.split()
                if not tokens:
                    continue
                name = tokens[0].lower()
                if name in policy:
                    repeated.append(name)
                else:
                    policy[name] = tuple(tokens[1:])
            if policy:
                parsed.append((policy, repeated))
    return parsed


def _describe(policy: Policy, *, report_only: bool) -> list[str]:
    notes: list[str] = []
    source = "script-src" if "script-src" in policy else "default-src" if "default-src" in policy else None
    if source is None:
        notes.append("Neither script-src nor default-src is set.")
    else:
        if source == "default-src":
            notes.append("script-src is not set, so default-src applies to scripts.")
        sources = [item.lower() for item in policy[source]]
        trusted = any(item.startswith(_TRUST_PREFIXES) for item in sources)
        if "'unsafe-inline'" in sources and trusted:
            notes.append(f"'unsafe-inline' in {source} is ignored because a nonce or hash is present.")
        if "'strict-dynamic'" in sources:
            notes.append(f"'strict-dynamic' in {source} makes browsers ignore host and scheme sources.")
    if report_only and "frame-ancestors" in policy:
        notes.append("frame-ancestors has no effect in a report-only policy.")
    return notes
