"""Case-insensitive multi-value HTTP header container."""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping

from lupaxa.security_headers.exceptions import InvalidTargetError

HeaderInput = Mapping[str, str] | Iterable[tuple[str, str]]


class Headers:
    """Store response headers with their original names and stripped values. Lookups ignore case."""

    def __init__(self, headers: HeaderInput = ()) -> None:
        self._items: list[tuple[str, str]] = []
        self._values: dict[str, list[str]] = {}
        try:
            for name, value in _pairs(headers):
                if not isinstance(name, str) or not isinstance(value, str):
                    raise InvalidTargetError("header names and values must be strings")
                key = name.lower()
                stripped = value.strip()
                self._items.append((name, stripped))
                self._values.setdefault(key, []).append(stripped)
        except InvalidTargetError:
            raise
        except Exception as exc:
            raise InvalidTargetError("invalid headers") from exc

    def __iter__(self) -> Iterator[tuple[str, str]]:
        return iter(self._items)

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and name.lower() in self._values

    def get_all(self, name: str) -> list[str]:
        """Return every value for ``name``, or an empty list."""
        if not isinstance(name, str):
            return []
        return list(self._values.get(name.lower(), []))

    def get(self, name: str) -> str | None:
        """Return the values for ``name`` joined with ``, ``, or ``None``."""
        values = self.get_all(name)
        if not values:
            return None
        return ", ".join(values)


def _pairs(headers: HeaderInput) -> Iterable[tuple[object, object]]:
    if isinstance(headers, (str, bytes, bytearray)):
        raise InvalidTargetError("invalid headers")
    if isinstance(headers, Mapping):
        return headers.items()
    return headers
