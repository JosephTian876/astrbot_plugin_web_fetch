"""Core modules for astrbot_plugin_web_fetch (framework-independent)."""

from .config import Settings, parse_settings, validate_settings
from .errors import (
    ChallengeBlockedError,
    FetchFailedError,
    SecurityBlockedError,
    UnsupportedContentError,
    WebFetchError,
)

__all__ = [
    "ChallengeBlockedError",
    "FetchFailedError",
    "SecurityBlockedError",
    "Settings",
    "UnsupportedContentError",
    "WebFetchError",
    "parse_settings",
    "validate_settings",
]
