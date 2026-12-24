"""Dependency-injected logger seam for framework-decoupled ``core/`` and ``cep_bridge.py``.

Satisfies two simultaneous invariants:
1. AstrBot Cloud review strictly forbids Python's built-in ``logging`` /
   ``logging.getLogger`` in plugin code (all runtime logs must flow through
   ``astrbot.api.logger``).
2. ``core/`` and ``cep_bridge.py`` remain 100% decoupled from ``astrbot`` so
   unit tests run standalone without requiring the framework.

``main.py`` (the sole file permitted to import ``astrbot``) injects
``astrbot.api.logger`` into ``WebFetchService`` and ``WebFetchCepBridge``;
standalone callers and tests fall back to :data:`NULL_LOGGER`.
"""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

__all__ = [
    "LoggerLike",
    "NullLogger",
    "NULL_LOGGER",
]


@runtime_checkable
class LoggerLike(Protocol):
    """Structural logger interface accepting lazy ``%``-formatting arguments."""

    def debug(self, msg: object, *args: Any, **kwargs: Any) -> None: ...

    def info(self, msg: object, *args: Any, **kwargs: Any) -> None: ...

    def warning(self, msg: object, *args: Any, **kwargs: Any) -> None: ...

    def error(self, msg: object, *args: Any, **kwargs: Any) -> None: ...

    def exception(self, msg: object, *args: Any, **kwargs: Any) -> None: ...


class NullLogger:
    """Stateless no-op fallback logger used when no host logger is injected."""

    __slots__ = ()

    def debug(self, msg: object, *args: Any, **kwargs: Any) -> None:
        return None

    def info(self, msg: object, *args: Any, **kwargs: Any) -> None:
        return None

    def warning(self, msg: object, *args: Any, **kwargs: Any) -> None:
        return None

    def error(self, msg: object, *args: Any, **kwargs: Any) -> None:
        return None

    def exception(self, msg: object, *args: Any, **kwargs: Any) -> None:
        return None


NULL_LOGGER = NullLogger()
