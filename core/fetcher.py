"""Resilient 3-tier web fetch & Markdown extraction pipeline."""

from __future__ import annotations

import asyncio
import importlib
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from urllib.parse import urljoin

import httpx

from .config import Settings
from .errors import (
    ChallengeBlockedError,
    FetchFailedError,
    SecurityBlockedError,
    UnsupportedContentError,
)
from .extractor import (
    decode_response_bytes,
    detect_challenge,
    detect_spa_shell,
    extract_by_content_type,
    extract_html,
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
from .security import DNSResolver, URLSecurityGuard, default_dns_resolver, domain_matches

logger = logging.getLogger(__name__)

TAVILY_EXTRACT_ENDPOINT = "https://api.tavily.com/extract"

_REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
_PLAYWRIGHT_BLOCKED_RESOURCE_TYPES = frozenset(
    {"image", "media", "font", "stylesheet", "manifest", "other"}
)

_DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/134.0.0.0 Safari/537.36"
)

_DEFAULT_HEADERS = {
    "User-Agent": _DEFAULT_USER_AGENT,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,text/plain;q=0.8,*/*;q=0.5",
    "Accept-Language": "zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7",
    "Cache-Control": "no-cache",
}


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
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._settings = settings
        self._clock = clock
        self._guard = URLSecurityGuard(
            allowed_domains=settings.allowed_domains,
            blocked_domains=settings.blocked_domains,
            dns_resolver=dns_resolver,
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
        if via_proxy and self._settings.proxy_url:
            if self._proxy_client is None:
                self._proxy_client = httpx.AsyncClient(
                    proxy=self._settings.proxy_url,
                    follow_redirects=False,
                    trust_env=False,
                    timeout=httpx.Timeout(self._settings.timeout_sec),
                    limits=httpx.Limits(
                        max_connections=20,
                        max_keepalive_connections=10,
                    ),
                    headers=dict(_DEFAULT_HEADERS),
                )
            return self._proxy_client

        if self._direct_client is None:
            self._direct_client = httpx.AsyncClient(
                follow_redirects=False,
                # When an explicit proxy_url is configured, bypass domains MUST go
                # strictly direct rather than picking up ambient env proxy vars.
                trust_env=(not bool(self._settings.proxy_url)),
                timeout=httpx.Timeout(self._settings.timeout_sec),
                limits=httpx.Limits(
                    max_connections=20,
                    max_keepalive_connections=10,
                ),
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

    async def fetch_document(
        self,
        url: str,
        *,
        render_js: bool = False,
    ) -> tuple[CachedDocument, bool]:
        """Execute SSRF check, cache lookup, and the 3-tier fetch cascade."""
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

        # Explicit render_js=True path: jump directly to Tier 3 when enabled.
        if render_js and self._settings.playwright_fallback_enabled:
            via_proxy = self.should_use_proxy(precheck.hostname)
            await self._guard.validate_for_request(precheck.url, via_proxy=via_proxy)
            doc = await self._fetch_tier3_playwright(
                precheck.url,
                via_proxy=via_proxy,
            )
            self._store_cache(normalized_key_url, doc, is_js=True)
            return doc, False

        # Tier 1: Fast proxy-aware httpx + Markdown extraction.
        tier1 = await self._fetch_tier1_httpx(precheck.url)
        if tier1.doc is not None and not tier1.is_spa_shell:
            self._store_cache(normalized_key_url, tier1.doc, is_js=False)
            return tier1.doc, False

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
                self._store_cache(normalized_key_url, tavily_doc, is_js=False)
                return tavily_doc, False
            if tavily_err:
                attempts.append(f"Tier 2 (Tavily): {tavily_err}")

        # Tier 3: Optional Headless Playwright SPA fallback — ONLY for empty JS shells
        # (or explicit render_js=True), NEVER to bypass CAPTCHAs or hard HTTP failures.
        if (tier1.is_spa_shell or render_js) and self._settings.playwright_fallback_enabled:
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

        # If Tier 1 returned minimal static text (SPA shell) and fallbacks were disabled
        # or unavailable, return a clear failure explaining why.
        if tier1.is_spa_shell and not self._settings.playwright_fallback_enabled:
            attempts.append("Tier 3 (Playwright): 未启用无头浏览器兜底")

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

    async def _fetch_tier1_httpx(self, start_url: str) -> _Tier1Outcome:
        current_url = start_url
        used_proxy = False
        hops = 0

        try:
            while True:
                syntax = self._guard.validate_syntax_and_policy(current_url)
                via_proxy = self.should_use_proxy(syntax.hostname)
                used_proxy = via_proxy
                await self._guard.validate_for_request(
                    current_url, via_proxy=via_proxy
                )

                client = self._get_client(via_proxy=via_proxy)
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
                        current_url = urljoin(current_url, location)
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

                    raw_bytes = await self._read_bounded_stream(response)
                    headers_dict = dict(response.headers)
                    break

        except (SecurityBlockedError, UnsupportedContentError, ChallengeBlockedError):
            raise
        except httpx.TimeoutException as exc:
            return _Tier1Outcome(
                final_url=current_url,
                error_reason=f"请求超时（{self._settings.timeout_sec:g}s）：{exc}",
                allow_fallback=True,
            )
        except httpx.HTTPError as exc:
            return _Tier1Outcome(
                final_url=current_url,
                error_reason=f"网络请求失败（{type(exc).__name__}）：{exc}",
                allow_fallback=True,
            )

        decoded = decode_response_bytes(raw_bytes, header_charset=header_charset)
        extracted = extract_by_content_type(
            decoded,
            media_type=media_type,
            url=current_url,
        )

        # Ethical anti-bot/CAPTCHA/login-wall check MUST run before any fallback!
        challenge = detect_challenge(
            status_code=status,
            headers=headers_dict,
            html=decoded if "html" in media_type else "",
            extracted_text=extracted.markdown,
            title=extracted.title,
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

        if status >= 400:
            # 404 / 410 mean the resource does not exist; no point escalating tiers.
            allow_fallback = status not in {404, 410}
            return _Tier1Outcome(
                final_url=current_url,
                error_reason=f"目标站点返回 HTTP {status}",
                allow_fallback=allow_fallback,
            )

        if "html" in media_type and detect_spa_shell(
            decoded,
            extracted.markdown,
            min_content_chars=self._settings.min_content_chars,
        ):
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

        source_tier = "HTTP 代理" if used_proxy else "HTTP 直抓"
        doc = CachedDocument(
            requested_url=start_url,
            final_url=current_url,
            title=extracted.title,
            content=extracted.markdown,
            source_tier=source_tier,
            content_type=media_type,
            fetched_at=self._clock(),
        )
        return _Tier1Outcome(doc=doc, final_url=current_url)

    async def _read_bounded_stream(self, response: httpx.Response) -> bytes:
        """Read response body incrementally with a hard memory ceiling."""
        limit = self._settings.max_download_bytes
        buf = bytearray()
        async for chunk in response.aiter_bytes():
            if not chunk:
                continue
            remaining = limit - len(buf)
            if remaining <= 0:
                break
            if len(chunk) > remaining:
                buf.extend(chunk[:remaining])
                break
            buf.extend(chunk)
        return bytes(buf)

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

            if response.status_code in {401, 403, 429}:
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
            title = str(item.get("title") or "").strip()
            final_url = str(item.get("url") or target_url).strip() or target_url

            if not raw_content:
                last_error = "Tavily 返回正文为空"
                break

            # Still verify Tavily didn't merely scrape a CAPTCHA/login interstitial.
            challenge = detect_challenge(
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

        extracted = extract_html(rendered.html, url=final_url)
        title = extracted.title or rendered.title

        # Ethical boundary: if the rendered SPA presents a CAPTCHA/login wall,
        # stop immediately and report honestly — NEVER interact with or bypass it.
        challenge = detect_challenge(
            status_code=rendered.status_code,
            headers=None,
            html=rendered.html,
            extracted_text=extracted.markdown,
            title=title,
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
            proxy_cfg: dict[str, str] = {"server": self._settings.proxy_url}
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
                                logger.warning(
                                    "[web_fetch] Playwright SSRF 路由拦截：%s", req_url
                                )
                                await getattr(route, "abort")("blockedbyclient")
                                return
                        elif not req_url.startswith("about:"):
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
