"""Resilient 3-tier web fetch & Markdown extraction pipeline."""

from __future__ import annotations

import asyncio
from contextvars import ContextVar
import importlib
import importlib.util
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import urljoin

import httpcore
import httpx

from .config import Settings
from .errors import (
    ChallengeBlockedError,
    FetchFailedError,
    SecurityBlockedError,
    UnsupportedContentError,
)
from .logger import NULL_LOGGER, LoggerLike
from .extractor import (
    ChallengeDetection,
    ExtractedDocument,
    decode_response_bytes,
    detect_challenge,
    detect_spa_shell,
    extract_by_content_type,
    extract_html,
    extract_markdown_title,
    format_challenge_notice,
    is_unsupported_media_type,
    parse_media_type,
)
from .pagination import (
    CachedDocument,
    TTLLRUCache,
    format_paginated_response,
    normalize_cache_url,
    slice_content,
)
from .security import (
    DNSResolver,
    URLSecurityGuard,
    default_dns_resolver,
    domain_matches,
    is_ip_blocked,
    normalize_hostname,
    parse_ip_literal,
)

TAVILY_EXTRACT_ENDPOINT = "https://api.tavily.com/extract"

_REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
_TAVILY_RETRYABLE_STATUSES = frozenset({401, 403, 429, 432, 433})
_PLAYWRIGHT_BLOCKED_RESOURCE_TYPES = frozenset(
    {"image", "media", "font", "stylesheet", "manifest", "other"}
)
_HTTP2_AVAILABLE = importlib.util.find_spec("h2") is not None

_DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/134.0.0.0 Safari/537.36"
)

_DEFAULT_HEADERS = {
    "User-Agent": _DEFAULT_USER_AGENT,
    "Accept": "text/markdown, text/html;q=0.9, application/xhtml+xml;q=0.9, application/xml;q=0.8, text/plain;q=0.8, */*;q=0.5",
    "Accept-Language": "zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7",
    "Cache-Control": "no-cache",
}


def is_playwright_package_available() -> bool:
    """Return True if ``playwright.async_api`` is importable in the current runtime."""
    try:
        return (
            importlib.util.find_spec("playwright") is not None
            and importlib.util.find_spec("playwright.async_api") is not None
        )
    except (ModuleNotFoundError, ValueError):
        return False


def _merge_notices(*parts: str) -> str:
    cleaned = [p.strip() for p in parts if p and p.strip()]
    return "；".join(dict.fromkeys(cleaned))


def _process_tier1_response_sync(
    *,
    raw_bytes: bytes,
    header_charset: str | None,
    media_type: str,
    status_code: int,
    headers_dict: dict[str, str],
    start_url: str,
    current_url: str,
    min_content_chars: int,
) -> tuple[ExtractedDocument, ChallengeDetection | None, bool]:
    """CPU-bound Tier 1 decode + extraction + challenge/SPA detection (run in worker thread)."""
    decoded = decode_response_bytes(raw_bytes, header_charset=header_charset)
    extracted = extract_by_content_type(
        decoded,
        media_type=media_type,
        url=current_url,
    )
    challenge = detect_challenge(
        status_code=status_code,
        headers=headers_dict,
        html=decoded if "html" in media_type else "",
        extracted_text=extracted.markdown,
        title=extracted.title,
        requested_url=start_url,
        final_url=current_url,
    )
    is_spa = (
        challenge is None
        and status_code < 400
        and "html" in media_type
        and detect_spa_shell(
            decoded,
            extracted.markdown,
            min_content_chars=min_content_chars,
        )
    )
    return extracted, challenge, is_spa


def _process_tier3_html_sync(
    *,
    html: str,
    rendered_title: str,
    status_code: int,
    requested_url: str,
    final_url: str,
) -> tuple[ExtractedDocument, str, ChallengeDetection | None]:
    """CPU-bound Tier 3 HTML extraction + challenge detection (run in worker thread)."""
    extracted = extract_html(html, url=final_url)
    title = extracted.title or rendered_title
    challenge = detect_challenge(
        status_code=status_code,
        headers=None,
        html=html,
        extracted_text=extracted.markdown,
        title=title,
        requested_url=requested_url,
        final_url=final_url,
    )
    return extracted, title, challenge


_PINNED_DNS_TARGETS: ContextVar[dict[tuple[str, int], tuple[str, ...]] | None] = (
    ContextVar("web_fetch_pinned_dns_targets", default=None)
)


def _normalize_playwright_proxy_url(proxy_url: str) -> str:
    """Normalize ``socks5h://`` proxy URLs to ``socks5://`` for Playwright/Chromium."""
    if proxy_url.lower().startswith("socks5h://"):
        return "socks5://" + proxy_url[len("socks5h://") :]
    return proxy_url


class _SSRFPinnedNetworkBackend(httpcore.AsyncNetworkBackend):
    """httpcore backend that dials pre-validated pinned IPs to prevent DNS rebinding.

    ``httpcore`` passes ``origin.host`` to ``connect_tcp`` and separately passes
    ``origin.host`` to ``stream.start_tls(server_hostname=...)`` and the HTTP
    ``Host`` header. Connecting directly to the pinned IP eliminates the TOCTOU
    DNS-rebinding window while preserving TLS SNI and certificate verification.
    """

    def __init__(
        self,
        *,
        dns_resolver: DNSResolver,
        inner: httpcore.AsyncNetworkBackend | None = None,
        allow_tun_fake_ip: bool = False,
    ) -> None:
        self._dns_resolver = dns_resolver
        self._allow_tun_fake_ip = bool(allow_tun_fake_ip)
        if inner is not None:
            self._inner = inner
        else:
            from httpcore._backends.auto import AutoBackend

            self._inner = AutoBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        norm_host = normalize_hostname(host)
        pinned_map = _PINNED_DNS_TARGETS.get()
        pinned_ips = pinned_map.get((norm_host, port)) if pinned_map else None

        if pinned_ips:
            candidate_ips = pinned_ips
        else:
            # Defense-in-depth fallback if connect_tcp is invoked without a pinned entry.
            literal = parse_ip_literal(norm_host)
            if literal is not None:
                candidate_ips = (str(literal),)
            else:
                try:
                    resolved = await self._dns_resolver(norm_host, port)
                except OSError as exc:
                    raise SecurityBlockedError(
                        f"无法解析目标域名 {norm_host} 的 DNS 记录（{exc}）。",
                        reason_code="dns_failed",
                    ) from exc
                if not resolved:
                    raise SecurityBlockedError(
                        f"目标域名 {norm_host} 未返回任何可用 IP 地址。",
                        reason_code="dns_empty",
                    )
                candidate_ips = tuple(resolved)

        is_fqdn_host = (parse_ip_literal(norm_host) is None) and ("." in norm_host)
        allow_fake_ip = self._allow_tun_fake_ip and is_fqdn_host
        for ip_str in candidate_ips:
            blocked, reason = is_ip_blocked(
                ip_str,
                allow_benchmark_fake_ip=allow_fake_ip,
            )
            if blocked:
                raise SecurityBlockedError(
                    f"拒绝访问：连接层 SSRF 校验拦截了受限 IP 地址 — {reason}。",
                    reason_code="blocked_dns_ip",
                )

        last_exc: Exception | None = None
        for ip_str in candidate_ips:
            try:
                return await self._inner.connect_tcp(
                    host=ip_str,
                    port=port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout, OSError) as exc:
                last_exc = exc

        assert last_exc is not None
        raise last_exc

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        raise SecurityBlockedError(
            "拒绝访问：禁止通过本机 Unix 套接字建立连接。",
            reason_code="unix_socket_blocked",
        )

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class _SSRFPinnedHTTPTransport(httpx.AsyncHTTPTransport):
    """Direct ``httpx`` async transport backed by ``_SSRFPinnedNetworkBackend``."""

    def __init__(
        self,
        *,
        dns_resolver: DNSResolver,
        limits: httpx.Limits,
        trust_env: bool = False,
        http2: bool = _HTTP2_AVAILABLE,
        inner_backend: httpcore.AsyncNetworkBackend | None = None,
        allow_tun_fake_ip: bool = False,
    ) -> None:
        super().__init__(limits=limits, trust_env=trust_env, http2=http2)
        ssl_context = httpx.create_ssl_context(verify=True, trust_env=trust_env)
        if http2 and hasattr(ssl_context, "set_alpn_protocols"):
            ssl_context.set_alpn_protocols(["h2", "http/1.1"])
        pinned_backend = _SSRFPinnedNetworkBackend(
            dns_resolver=dns_resolver,
            inner=inner_backend,
            allow_tun_fake_ip=allow_tun_fake_ip,
        )
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl_context,
            max_connections=limits.max_connections,
            max_keepalive_connections=limits.max_keepalive_connections,
            keepalive_expiry=limits.keepalive_expiry,
            http1=True,
            http2=http2,
            network_backend=pinned_backend,
        )


@dataclass(frozen=True)
class PlaywrightResult:
    """Raw rendered output returned by a Tier 3 Playwright runner."""

    final_url: str
    title: str
    html: str
    status_code: int = 200


PlaywrightRunner = Callable[[str, bool], Awaitable[PlaywrightResult]]


@dataclass(frozen=True)
class _Tier1Outcome:
    doc: CachedDocument | None = None
    final_url: str = ""
    is_spa_shell: bool = False
    error_reason: str = ""
    allow_fallback: bool = False


class WebFetchService:
    """Coordinates SSRF validation, caching, pagination, and the 3-tier fetch cascade."""

    def __init__(
        self,
        settings: Settings,
        *,
        dns_resolver: DNSResolver = default_dns_resolver,
        direct_client: httpx.AsyncClient | None = None,
        proxy_client: httpx.AsyncClient | None = None,
        playwright_runner: PlaywrightRunner | None = None,
        inner_network_backend: httpcore.AsyncNetworkBackend | None = None,
        clock: Callable[[], float] = time.monotonic,
        logger: LoggerLike | None = None,
    ) -> None:
        self._settings = settings
        self._clock = clock
        self._logger: LoggerLike = logger if logger is not None else NULL_LOGGER
        self._dns_resolver = dns_resolver
        self._inner_network_backend = inner_network_backend
        self._guard = URLSecurityGuard(
            allowed_domains=settings.allowed_domains,
            blocked_domains=settings.blocked_domains,
            dns_resolver=dns_resolver,
            allow_tun_fake_ip=settings.allow_tun_fake_ip,
        )
        self._cache = TTLLRUCache(
            max_entries=settings.cache_max_entries,
            ttl_sec=settings.cache_ttl_sec,
            clock=clock,
        )
        self._direct_client = direct_client
        self._owns_direct_client = direct_client is None
        self._proxy_client = proxy_client
        self._owns_proxy_client = proxy_client is None
        self._playwright_runner = playwright_runner
        self._playwright_semaphore = asyncio.Semaphore(
            max(1, settings.playwright_max_concurrency)
        )
        self._in_flight: int = 0
        self._drain_event: asyncio.Event | None = None

    @property
    def settings(self) -> Settings:
        return self._settings

    @property
    def cache(self) -> TTLLRUCache:
        return self._cache

    def should_use_proxy(self, hostname: str) -> bool:
        """Decide whether ``hostname`` should route through ``settings.proxy_url``."""
        if not self._settings.proxy_url:
            return False
        for bypass in self._settings.proxy_bypass_domains:
            if domain_matches(hostname, bypass):
                return False
        return True

    def _get_client(self, *, via_proxy: bool) -> httpx.AsyncClient:
        """Lazily initialize and return the appropriate shared ``httpx.AsyncClient``."""
        limits = httpx.Limits(
            max_connections=20,
            max_keepalive_connections=10,
        )
        if via_proxy and self._settings.proxy_url:
            if self._proxy_client is None:
                self._proxy_client = httpx.AsyncClient(
                    proxy=self._settings.proxy_url,
                    follow_redirects=False,
                    trust_env=False,
                    http2=_HTTP2_AVAILABLE,
                    timeout=httpx.Timeout(self._settings.timeout_sec),
                    limits=limits,
                    headers=dict(_DEFAULT_HEADERS),
                )
            return self._proxy_client

        if self._direct_client is None:
            trust_env = not bool(self._settings.proxy_url)
            transport = _SSRFPinnedHTTPTransport(
                dns_resolver=self._dns_resolver,
                limits=limits,
                trust_env=trust_env,
                http2=_HTTP2_AVAILABLE,
                inner_backend=self._inner_network_backend,
                allow_tun_fake_ip=self._settings.allow_tun_fake_ip,
            )
            self._direct_client = httpx.AsyncClient(
                transport=transport,
                follow_redirects=False,
                # When an explicit proxy_url is configured, bypass domains MUST go
                # strictly direct rather than picking up ambient env proxy vars.
                trust_env=trust_env,
                timeout=httpx.Timeout(self._settings.timeout_sec),
                headers=dict(_DEFAULT_HEADERS),
            )
        return self._direct_client

    async def aclose(self) -> None:
        """Gracefully close owned HTTP clients and clear transient cache."""
        if self._owns_direct_client and self._direct_client is not None:
            await self._direct_client.aclose()
            self._direct_client = None
        if self._owns_proxy_client and self._proxy_client is not None:
            await self._proxy_client.aclose()
            self._proxy_client = None

    async def aclose_graceful(self, *, drain_timeout_sec: float = 5.0) -> None:
        """Wait briefly for active in-flight fetches to drain before closing HTTP pools."""
        if self._in_flight > 0:
            if self._drain_event is None:
                self._drain_event = asyncio.Event()
            if self._in_flight > 0:
                try:
                    await asyncio.wait_for(
                        self._drain_event.wait(),
                        timeout=max(0.05, float(drain_timeout_sec)),
                    )
                except asyncio.TimeoutError:
                    self._logger.debug(
                        "[web_fetch] 等待在途抓取排空超时（剩余=%d），执行强制关闭旧连接池。",
                        self._in_flight,
                    )
        await self.aclose()

    def _stream_wall_timeout_sec(self) -> float:
        """Overall wall-clock timeout budget for Tier 1 redirect + streaming download."""
        override = float(self._settings.stream_timeout_sec)
        if override > 0:
            return override
        base = float(self._settings.timeout_sec)
        if base >= 2.0:
            return max(base * 2.0, 20.0)
        return max(0.05, base * 2.0)

    async def fetch_formatted(
        self,
        url: str,
        *,
        max_chars: int | None = None,
        offset: int = 0,
        render_js: bool = False,
    ) -> str:
        """Fetch ``url``, apply pagination, and return formatted Chinese Markdown output."""
        doc, from_cache = await self.fetch_document(url, render_js=render_js)
        effective_max = self._clamp_max_chars(max_chars)
        safe_offset = max(0, offset)
        page = slice_content(
            doc.content,
            offset=safe_offset,
            max_chars=effective_max,
        )
        return format_paginated_response(doc, page, from_cache=from_cache)

    def _can_use_playwright(self) -> bool:
        """Check whether Tier 3 Playwright is enabled AND actually available to run."""
        if not self._settings.playwright_fallback_enabled:
            return False
        if self._playwright_runner is not None:
            return True
        return is_playwright_package_available()

    @staticmethod
    def _attach_notice(doc: CachedDocument, extra_notice: str) -> CachedDocument:
        merged = _merge_notices(doc.notice, extra_notice)
        if merged == doc.notice:
            return doc
        return replace(doc, notice=merged)

    async def fetch_document(
        self,
        url: str,
        *,
        render_js: bool = False,
    ) -> tuple[CachedDocument, bool]:
        """Execute SSRF check, cache lookup, and the 3-tier fetch cascade."""
        self._in_flight += 1
        try:
            return await self._fetch_document_inner(url, render_js=render_js)
        finally:
            self._in_flight = max(0, self._in_flight - 1)
            if self._in_flight == 0 and self._drain_event is not None:
                self._drain_event.set()

    async def _fetch_document_inner(
        self,
        url: str,
        *,
        render_js: bool = False,
    ) -> tuple[CachedDocument, bool]:
        """Internal implementation of ``fetch_document`` tracked for graceful drain."""
        # Always validate syntax & domain policy first (even before checking cache!).
        precheck = self._guard.validate_syntax_and_policy(url)
        normalized_key_url = normalize_cache_url(precheck.url)
        cache_key = f"{'js' if render_js else 'std'}:{normalized_key_url}"

        cached = self._cache.get(cache_key)
        if cached is not None:
            return cached, True

        # If render_js=False, also reuse a cached JS-rendered document for the same URL
        # (e.g. an earlier auto-escalated SPA fetch followed by offset pagination).
        if not render_js:
            cached_js = self._cache.get(f"js:{normalized_key_url}")
            if cached_js is not None:
                return cached_js, True

        attempts: list[str] = []
        render_js_notice = ""
        playwright_attempted_for_render_js = False

        # Explicit render_js=True path: check availability upfront so missing Playwright
        # or Chromium gracefully falls back to Tier 1/2 instead of hard-crashing.
        if render_js:
            if self._can_use_playwright():
                playwright_attempted_for_render_js = True
                resolved_url, via_proxy = await self._preflight_validate_redirects(
                    precheck.url
                )
                try:
                    doc = await self._fetch_tier3_playwright(
                        resolved_url,
                        via_proxy=via_proxy,
                    )
                    self._store_cache(normalized_key_url, doc, is_js=True)
                    return doc, False
                except (
                    SecurityBlockedError,
                    ChallengeBlockedError,
                    UnsupportedContentError,
                ):
                    raise
                except Exception as exc:  # noqa: BLE001
                    attempts.append(f"Tier 3 (Playwright): {type(exc).__name__}: {exc}")
                    render_js_notice = (
                        "无头浏览器（Playwright）当前不可用或启动失败，已自动降级为 HTTP / 云端抓取，动态 JS 渲染内容可能不完整。"
                    )
                    self._logger.warning(
                        "[web_fetch] render_js=true 时 Playwright 不可用，降级为 Tier 1/2：%s",
                        exc,
                    )
            else:
                reason = (
                    "未安装 playwright"
                    if self._settings.playwright_fallback_enabled
                    else "配置中未启用无头浏览器兜底"
                )
                attempts.append(f"Tier 3 (Playwright): {reason}")
                render_js_notice = (
                    f"当前环境{reason}，已自动降级为 HTTP / 云端抓取，动态 JS 渲染内容可能不完整。"
                )

        # Tier 1: Fast proxy-aware httpx + Markdown extraction.
        tier1 = await self._fetch_tier1_httpx(precheck.url)
        if tier1.doc is not None and not tier1.is_spa_shell:
            final_doc = self._attach_notice(tier1.doc, render_js_notice)
            self._store_cache(normalized_key_url, final_doc, is_js=False)
            return final_doc, False

        target_for_fallback = tier1.final_url or precheck.url
        if tier1.is_spa_shell:
            attempts.append("Tier 1 (HTTP): 检测到纯前端 JS 空壳页面")
        elif tier1.error_reason:
            attempts.append(f"Tier 1 (HTTP): {tier1.error_reason}")

        if not tier1.allow_fallback and not tier1.is_spa_shell:
            raise FetchFailedError(
                f"抓取网页失败：{tier1.error_reason or '未能提取到有效内容'}",
                url=target_for_fallback,
                attempts=tuple(attempts),
            )

        # Tier 2: Optional Tavily Extract fallback.
        if self._settings.tavily_fallback_enabled and self._settings.tavily_api_keys:
            tavily_doc, tavily_err = await self._fetch_tier2_tavily(
                requested_url=precheck.url,
                target_url=target_for_fallback,
            )
            if tavily_doc is not None:
                final_doc = self._attach_notice(tavily_doc, render_js_notice)
                self._store_cache(normalized_key_url, final_doc, is_js=False)
                return final_doc, False
            if tavily_err:
                attempts.append(f"Tier 2 (Tavily): {tavily_err}")

        # Tier 3: Optional Headless Playwright SPA fallback — ONLY for empty JS shells
        # when Playwright is genuinely available, NEVER to bypass CAPTCHAs or hard HTTP failures.
        if (
            (tier1.is_spa_shell or render_js)
            and not playwright_attempted_for_render_js
            and self._can_use_playwright()
        ):
            try:
                final_precheck = self._guard.validate_syntax_and_policy(
                    target_for_fallback
                )
                via_proxy = self.should_use_proxy(final_precheck.hostname)
                await self._guard.validate_for_request(
                    target_for_fallback, via_proxy=via_proxy
                )
                pw_doc = await self._fetch_tier3_playwright(
                    target_for_fallback,
                    via_proxy=via_proxy,
                )
                self._store_cache(normalized_key_url, pw_doc, is_js=True)
                return pw_doc, False
            except (SecurityBlockedError, ChallengeBlockedError):
                raise
            except Exception as exc:  # noqa: BLE001
                attempts.append(f"Tier 3 (Playwright): {type(exc).__name__}: {exc}")

        # If Tier 1 returned minimal static text (SPA shell) and Tier 3 could not run,
        # explain clearly why.
        if tier1.is_spa_shell and not playwright_attempted_for_render_js and not self._can_use_playwright():
            if not self._settings.playwright_fallback_enabled:
                attempts.append("Tier 3 (Playwright): 未启用无头浏览器兜底")
            elif not render_js:
                attempts.append("Tier 3 (Playwright): 当前环境未安装 playwright")

        summary = "；".join(attempts) if attempts else "未能获取到网页正文"
        raise FetchFailedError(
            f"无法提取该网页的有效正文（{summary}）。",
            url=target_for_fallback,
            attempts=tuple(attempts),
        )

    def _store_cache(
        self, normalized_key_url: str, doc: CachedDocument, *, is_js: bool
    ) -> None:
        prefix = "js" if is_js else "std"
        self._cache.set(f"{prefix}:{normalized_key_url}", doc)
        final_norm = normalize_cache_url(doc.final_url)
        if final_norm != normalized_key_url:
            self._cache.set(f"{prefix}:{final_norm}", doc)

    def _clamp_max_chars(self, max_chars: int | None) -> int:
        if max_chars is None:
            return self._settings.default_max_chars
        return max(200, min(self._settings.hard_max_chars, int(max_chars)))

    # ------------------------------------------------------------------
    # Tier 1: Fast Proxy-Aware httpx + Manual Redirect Validation
    # ------------------------------------------------------------------

    async def _preflight_validate_redirects(self, start_url: str) -> tuple[str, bool]:
        """Resolve and SSRF-validate server-side 3xx hops before invoking Playwright.

        Reads status & headers only (no body download) so redirect-to-localhost
        or metadata blind SSRF is blocked before Chromium ever navigates.
        """
        current_url = start_url
        via_proxy = False
        hops = 0

        while True:
            syntax = self._guard.validate_syntax_and_policy(current_url)
            via_proxy = self.should_use_proxy(syntax.hostname)
            validated = await self._guard.validate_for_request(
                current_url, via_proxy=via_proxy
            )
            client = self._get_client(via_proxy=via_proxy)
            pin_token = (
                _PINNED_DNS_TARGETS.set(
                    {(validated.hostname, validated.port): validated.resolved_ips}
                )
                if (not via_proxy and validated.resolved_ips)
                else None
            )
            try:
                async with client.stream("GET", current_url) as response:
                    status = response.status_code
                    if status in _REDIRECT_STATUS_CODES:
                        location = response.headers.get("location", "").strip()
                        if not location:
                            return current_url, via_proxy
                        hops += 1
                        if hops > self._settings.max_redirects:
                            raise FetchFailedError(
                                f"抓取网页失败：重定向次数超过上限（{self._settings.max_redirects} 次）",
                                url=current_url,
                            )
                        current_url = urljoin(current_url, location)
                        continue

                    headers_dict = dict(response.headers)
                    media_type, _ = parse_media_type(
                        headers_dict.get("content-type", "")
                    )
                    if is_unsupported_media_type(media_type):
                        raise UnsupportedContentError(
                            f"该链接指向非网页文本资源（Content-Type: {media_type}），"
                            "不支持作为网页正文抓取。",
                            url=current_url,
                            content_type=media_type,
                        )
                    challenge = detect_challenge(
                        status_code=status,
                        headers=headers_dict,
                        html="",
                        extracted_text="",
                        requested_url=start_url,
                        final_url=current_url,
                    )
                    if challenge is not None:
                        raise ChallengeBlockedError(
                            format_challenge_notice(current_url, challenge),
                            url=current_url,
                            challenge_type=challenge.challenge_type,
                            status_code=status,
                        )
                    return current_url, via_proxy
            except (
                SecurityBlockedError,
                ChallengeBlockedError,
                UnsupportedContentError,
                FetchFailedError,
            ):
                raise
            except httpx.HTTPError as exc:
                # Current URL already passed SSRF validation; if a site drops
                # non-browser HTTP preflight handshakes, let Playwright attempt
                # the validated URL directly.
                self._logger.debug(
                    "[web_fetch] Playwright 预检跳过（%s）：%s",
                    type(exc).__name__,
                    current_url,
                )
                return current_url, via_proxy
            finally:
                if pin_token is not None:
                    _PINNED_DNS_TARGETS.reset(pin_token)

    async def _fetch_tier1_httpx(self, start_url: str) -> _Tier1Outcome:
        state: dict[str, Any] = {
            "current_url": start_url,
            "used_proxy": False,
        }
        wall_timeout = self._stream_wall_timeout_sec()

        async def _download_with_redirects() -> (
            _Tier1Outcome | tuple[int, str, str | None, bytes, bool, dict[str, str]]
        ):
            hops = 0
            while True:
                current_url = str(state["current_url"])
                syntax = self._guard.validate_syntax_and_policy(current_url)
                via_proxy = self.should_use_proxy(syntax.hostname)
                state["used_proxy"] = via_proxy
                validated = await self._guard.validate_for_request(
                    current_url, via_proxy=via_proxy
                )

                client = self._get_client(via_proxy=via_proxy)
                pin_token = (
                    _PINNED_DNS_TARGETS.set(
                        {(validated.hostname, validated.port): validated.resolved_ips}
                    )
                    if (not via_proxy and validated.resolved_ips)
                    else None
                )
                try:
                    async with client.stream("GET", current_url) as response:
                        status = response.status_code

                        if status in _REDIRECT_STATUS_CODES:
                            location = response.headers.get("location", "").strip()
                            if not location:
                                return _Tier1Outcome(
                                    final_url=current_url,
                                    error_reason=f"HTTP {status} 重定向缺少 Location 头",
                                    allow_fallback=True,
                                )
                            hops += 1
                            if hops > self._settings.max_redirects:
                                return _Tier1Outcome(
                                    final_url=current_url,
                                    error_reason=f"重定向次数超过上限（{self._settings.max_redirects} 次）",
                                    allow_fallback=False,
                                )
                            state["current_url"] = urljoin(current_url, location)
                            continue

                        media_type, header_charset = parse_media_type(
                            response.headers.get("content-type", "")
                        )
                        if is_unsupported_media_type(media_type):
                            raise UnsupportedContentError(
                                f"该链接指向非网页文本资源（Content-Type: {media_type}），"
                                "不支持作为网页正文抓取。",
                                url=current_url,
                                content_type=media_type,
                            )

                        raw_bytes, download_truncated = await self._read_bounded_stream(
                            response
                        )
                        headers_dict = dict(response.headers)
                        return (
                            status,
                            media_type,
                            header_charset,
                            raw_bytes,
                            download_truncated,
                            headers_dict,
                        )
                finally:
                    if pin_token is not None:
                        _PINNED_DNS_TARGETS.reset(pin_token)

        try:
            download_result = await asyncio.wait_for(
                _download_with_redirects(),
                timeout=wall_timeout,
            )
        except (SecurityBlockedError, UnsupportedContentError, ChallengeBlockedError):
            raise
        except asyncio.TimeoutError:
            return _Tier1Outcome(
                final_url=str(state["current_url"]),
                error_reason=f"流式下载总耗时超时（{wall_timeout:g}s）",
                allow_fallback=True,
            )
        except httpx.TimeoutException as exc:
            return _Tier1Outcome(
                final_url=str(state["current_url"]),
                error_reason=f"请求超时（{self._settings.timeout_sec:g}s）：{exc}",
                allow_fallback=True,
            )
        except httpx.HTTPError as exc:
            return _Tier1Outcome(
                final_url=str(state["current_url"]),
                error_reason=f"网络请求失败（{type(exc).__name__}）：{exc}",
                allow_fallback=True,
            )

        if isinstance(download_result, _Tier1Outcome):
            return download_result

        (
            status,
            media_type,
            header_charset,
            raw_bytes,
            download_truncated,
            headers_dict,
        ) = download_result
        current_url = str(state["current_url"])
        used_proxy = bool(state["used_proxy"])

        extracted, challenge, is_spa = await asyncio.to_thread(
            _process_tier1_response_sync,
            raw_bytes=raw_bytes,
            header_charset=header_charset,
            media_type=media_type,
            status_code=status,
            headers_dict=headers_dict,
            start_url=start_url,
            current_url=current_url,
            min_content_chars=self._settings.min_content_chars,
        )

        # Ethical anti-bot/CAPTCHA/login-wall check MUST run before any fallback!
        if challenge is not None:
            raise ChallengeBlockedError(
                format_challenge_notice(current_url, challenge),
                url=current_url,
                challenge_type=challenge.challenge_type,
                status_code=status,
            )

        if status >= 400:
            # 404 / 410 mean the resource does not exist; no point escalating tiers.
            allow_fallback = status not in {404, 410}
            return _Tier1Outcome(
                final_url=current_url,
                error_reason=f"目标站点返回 HTTP {status}",
                allow_fallback=allow_fallback,
            )

        if is_spa:
            return _Tier1Outcome(
                final_url=current_url,
                is_spa_shell=True,
                allow_fallback=True,
            )

        if not extracted.markdown.strip():
            return _Tier1Outcome(
                final_url=current_url,
                error_reason="页面未提取到可见正文",
                allow_fallback=True,
            )

        truncation_notice = ""
        if download_truncated:
            cap_mb = self._settings.max_download_bytes / (1024 * 1024)
            truncation_notice = f"页面原始体积达到下载保护上限（{cap_mb:g} MB），末尾部分内容已被安全截断。"

        source_tier = "HTTP 代理" if used_proxy else "HTTP 直抓"
        doc = CachedDocument(
            requested_url=start_url,
            final_url=current_url,
            title=extracted.title,
            content=extracted.markdown,
            source_tier=source_tier,
            content_type=media_type,
            fetched_at=self._clock(),
            notice=truncation_notice,
        )
        return _Tier1Outcome(doc=doc, final_url=current_url)

    async def _read_bounded_stream(self, response: httpx.Response) -> tuple[bytes, bool]:
        """Read response body incrementally with a hard memory ceiling and truncation flag."""
        limit = self._settings.max_download_bytes
        buf = bytearray()
        truncated = False
        async for chunk in response.aiter_bytes():
            if not chunk:
                continue
            remaining = limit - len(buf)
            if remaining <= 0:
                truncated = True
                break
            if len(chunk) > remaining:
                buf.extend(chunk[:remaining])
                truncated = True
                break
            buf.extend(chunk)
        return bytes(buf), truncated

    # ------------------------------------------------------------------
    # Tier 2: Tavily Extract Fallback
    # ------------------------------------------------------------------

    async def _fetch_tier2_tavily(
        self,
        *,
        requested_url: str,
        target_url: str,
    ) -> tuple[CachedDocument | None, str]:
        via_proxy = self.should_use_proxy("api.tavily.com")
        client = self._get_client(via_proxy=via_proxy)
        last_error = "未返回有效正文"

        for api_key in self._settings.tavily_api_keys:
            try:
                response = await client.post(
                    TAVILY_EXTRACT_ENDPOINT,
                    json={"urls": [target_url], "format": "markdown"},
                    headers={
                        "Authorization": f"Bearer {api_key}",
                        "Content-Type": "application/json",
                    },
                    timeout=httpx.Timeout(self._settings.timeout_sec),
                )
            except httpx.HTTPError as exc:
                last_error = f"请求 Tavily 失败（{type(exc).__name__}）"
                continue

            if response.status_code in _TAVILY_RETRYABLE_STATUSES:
                last_error = f"Tavily 返回 HTTP {response.status_code}"
                continue
            if response.status_code != 200:
                last_error = f"Tavily 返回 HTTP {response.status_code}"
                break

            try:
                payload = response.json()
            except ValueError:
                last_error = "Tavily 返回非 JSON 响应"
                break

            results = payload.get("results") if isinstance(payload, dict) else None
            if not isinstance(results, list) or not results:
                last_error = "Tavily 未能提取到页面内容"
                break

            item = results[0] if isinstance(results[0], dict) else {}
            raw_content = str(item.get("raw_content") or item.get("content") or "").strip()
            title = str(item.get("title") or "").strip() or extract_markdown_title(raw_content)
            final_url = str(item.get("url") or target_url).strip() or target_url

            if not raw_content:
                last_error = "Tavily 返回正文为空"
                break

            # Still verify Tavily didn't merely scrape a CAPTCHA/login interstitial.
            challenge = await asyncio.to_thread(
                detect_challenge,
                status_code=200,
                headers=None,
                html=raw_content,
                extracted_text=raw_content,
                title=title,
                requested_url=requested_url,
                final_url=final_url,
            )
            if challenge is not None:
                raise ChallengeBlockedError(
                    format_challenge_notice(final_url, challenge),
                    url=final_url,
                    challenge_type=challenge.challenge_type,
                    status_code=200,
                )

            return (
                CachedDocument(
                    requested_url=requested_url,
                    final_url=final_url,
                    title=title,
                    content=raw_content,
                    source_tier="Tavily Extract",
                    content_type="text/markdown",
                    fetched_at=self._clock(),
                ),
                "",
            )

        return None, last_error

    # ------------------------------------------------------------------
    # Tier 3: Headless Playwright SPA Fallback (Resource-Blocked & SSRF-Guarded)
    # ------------------------------------------------------------------

    async def _fetch_tier3_playwright(
        self,
        url: str,
        *,
        via_proxy: bool,
    ) -> CachedDocument:
        async with self._playwright_semaphore:
            runner = self._playwright_runner or self._default_playwright_runner
            rendered = await runner(url, via_proxy)

        final_url = rendered.final_url or url
        # Re-validate final URL after any client-side JS redirects.
        final_syntax = self._guard.validate_syntax_and_policy(final_url)
        await self._guard.validate_for_request(
            final_url,
            via_proxy=self.should_use_proxy(final_syntax.hostname),
        )

        extracted, title, challenge = await asyncio.to_thread(
            _process_tier3_html_sync,
            html=rendered.html,
            rendered_title=rendered.title,
            status_code=rendered.status_code,
            requested_url=url,
            final_url=final_url,
        )
        if challenge is not None:
            raise ChallengeBlockedError(
                format_challenge_notice(final_url, challenge),
                url=final_url,
                challenge_type=challenge.challenge_type,
                status_code=rendered.status_code,
            )

        if not extracted.markdown.strip():
            raise FetchFailedError(
                "无头浏览器渲染完成，但页面仍未输出可读正文。",
                url=final_url,
            )

        return CachedDocument(
            requested_url=url,
            final_url=final_url,
            title=title,
            content=extracted.markdown,
            source_tier="无头浏览器渲染",
            content_type="text/html",
            fetched_at=self._clock(),
        )

    async def _default_playwright_runner(
        self,
        url: str,
        via_proxy: bool,
    ) -> PlaywrightResult:
        """Render an SPA page in a short-lived headless Chromium context.

        Blocks heavy resources (images/fonts/media/stylesheets) for speed and
        low RAM, and runs SSRF validation on every intercepted browser request.
        """
        try:
            pw_async = importlib.import_module("playwright.async_api")
        except ImportError as exc:
            raise FetchFailedError(
                "未安装 playwright，无法使用无头浏览器渲染兜底。", url=url
            ) from exc

        timeout_ms = int(self._settings.playwright_timeout_sec * 1000)
        launch_kwargs: dict[str, object] = {
            "headless": True,
            "args": [
                "--disable-dev-shm-usage",
                "--disable-gpu",
                "--no-first-run",
                "--disable-background-networking",
            ],
        }
        if via_proxy and self._settings.proxy_url:
            proxy_cfg: dict[str, str] = {
                "server": _normalize_playwright_proxy_url(self._settings.proxy_url)
            }
            if self._settings.proxy_bypass_domains:
                bypass_tokens: list[str] = []
                for pat in self._settings.proxy_bypass_domains:
                    cleaned = pat.strip().lstrip("*").lstrip(".")
                    if cleaned:
                        bypass_tokens.append(f".{cleaned}")
                        bypass_tokens.append(cleaned)
                if bypass_tokens:
                    proxy_cfg["bypass"] = ",".join(dict.fromkeys(bypass_tokens))
            launch_kwargs["proxy"] = proxy_cfg

        async with pw_async.async_playwright() as p:
            browser = await p.chromium.launch(**launch_kwargs)
            try:
                context = await browser.new_context(
                    user_agent=_DEFAULT_USER_AGENT,
                    locale="zh-CN",
                    java_script_enabled=True,
                )
                try:
                    page = await context.new_page()

                    async def _route_guard(route: object) -> None:
                        req = getattr(route, "request")
                        res_type = str(getattr(req, "resource_type", "")).lower()
                        if res_type in _PLAYWRIGHT_BLOCKED_RESOURCE_TYPES:
                            await getattr(route, "abort")()
                            return
                        req_url = str(getattr(req, "url", ""))
                        if req_url.startswith(("http://", "https://")):
                            try:
                                parsed_req = self._guard.validate_syntax_and_policy(req_url)
                                req_via_proxy = self.should_use_proxy(parsed_req.hostname)
                                await self._guard.validate_for_request(
                                    req_url, via_proxy=req_via_proxy
                                )
                            except SecurityBlockedError:
                                self._logger.warning(
                                    "[web_fetch] Playwright SSRF 路由拦截：%s", req_url
                                )
                                await getattr(route, "abort")("blockedbyclient")
                                return
                        elif not req_url.startswith(("about:", "blob:", "data:")):
                            await getattr(route, "abort")("blockedbyclient")
                            return
                        await getattr(route, "continue_")()

                    await page.route("**/*", _route_guard)
                    resp = await page.goto(
                        url,
                        wait_until="domcontentloaded",
                        timeout=timeout_ms,
                    )
                    try:
                        await page.wait_for_load_state(
                            "networkidle",
                            timeout=min(5000, max(1500, timeout_ms // 2)),
                        )
                    except Exception:
                        # Best-effort settle: analytics beacons should not fail rendering.
                        pass

                    status_code = resp.status if resp is not None else 200
                    final_url = page.url or url
                    title = await page.title()
                    html = await page.content()
                    return PlaywrightResult(
                        final_url=final_url,
                        title=title,
                        html=html,
                        status_code=status_code,
                    )
                finally:
                    await context.close()
            finally:
                await browser.close()
