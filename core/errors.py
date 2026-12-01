"""Structured exception hierarchy for astrbot_plugin_web_fetch."""

from __future__ import annotations


class WebFetchError(Exception):
    """Base exception carrying a clear, user/LLM-friendly Chinese message."""

    def __init__(self, message: str, *, url: str = "") -> None:
        super().__init__(message)
        self.user_message = message
        self.url = url


class SecurityBlockedError(WebFetchError):
    """Raised when a URL or redirect target violates SSRF or domain rules."""

    def __init__(self, message: str, *, url: str = "", reason_code: str = "ssrf") -> None:
        super().__init__(message, url=url)
        self.reason_code = reason_code


class ChallengeBlockedError(WebFetchError):
    """Raised when a page requires human verification (CAPTCHA) or login.

    Callers MUST NOT attempt to solve, wait out, or bypass this condition.
    """

    def __init__(
        self,
        message: str,
        *,
        url: str = "",
        challenge_type: str = "captcha",
        status_code: int | None = None,
    ) -> None:
        super().__init__(message, url=url)
        self.challenge_type = challenge_type
        self.status_code = status_code


class UnsupportedContentError(WebFetchError):
    """Raised when the response Content-Type is binary or non-textual."""

    def __init__(self, message: str, *, url: str = "", content_type: str = "") -> None:
        super().__init__(message, url=url)
        self.content_type = content_type


class FetchFailedError(WebFetchError):
    """Raised when all enabled fetch tiers fail to retrieve readable content."""

    def __init__(
        self,
        message: str,
        *,
        url: str = "",
        attempts: tuple[str, ...] = (),
    ) -> None:
        super().__init__(message, url=url)
        self.attempts = attempts
