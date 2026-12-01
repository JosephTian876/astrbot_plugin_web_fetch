"""Tests for the 3-tier fetch pipeline, proxy routing, SSRF redirect blocking, and fallbacks."""

from __future__ import annotations

import json

import httpx
import pytest

from core.config import Settings
from core.errors import (
    ChallengeBlockedError,
    FetchFailedError,
    SecurityBlockedError,
    UnsupportedContentError,
)
from core.fetcher import PlaywrightResult, WebFetchService


async def _public_dns(host: str, port: int) -> list[str]:
    if host in {"internal-rebind.example.com"}:
        return ["127.0.0.1"]
    return ["93.184.216.34"]


async def test_proxy_routing_and_paginated_cache_hit() -> None:
    direct_calls: list[str] = []
    proxy_calls: list[str] = []

    long_body = "<article><h1>文章标题</h1>" + ("<p>这是用于验证代理路由与缓存分页的长正文段落。</p>" * 40) + "</article>"

    def direct_handler(req: httpx.Request) -> httpx.Response:
        direct_calls.append(str(req.url))
        return httpx.Response(
            200,
            headers={"content-type": "text/html; charset=utf-8"},
            text=f"<html><head><title>国内文章</title></head><body>{long_body}</body></html>",
        )

    def proxy_handler(req: httpx.Request) -> httpx.Response:
        proxy_calls.append(str(req.url))
        return httpx.Response(
            200,
            headers={"content-type": "text/html; charset=utf-8"},
            text=f"<html><head><title>Overseas Doc</title></head><body>{long_body}</body></html>",
        )

    settings = Settings(
        proxy_url="http://127.0.0.1:7890",
        proxy_bypass_domains=(".cn", "bilibili.com"),
        default_max_chars=400,
        cache_ttl_sec=600,
    )
    direct_client = httpx.AsyncClient(transport=httpx.MockTransport(direct_handler))
    proxy_client = httpx.AsyncClient(transport=httpx.MockTransport(proxy_handler))
    service = WebFetchService(
        settings,
        dns_resolver=_public_dns,
        direct_client=direct_client,
        proxy_client=proxy_client,
    )
    try:
        # Domestic bypass domain goes direct.
        cn_out = await service.fetch_formatted(
            "https://www.bilibili.com/read/cv12345", max_chars=400, offset=0
        )
        assert "抓取通道：HTTP 直抓" in cn_out
        assert len(direct_calls) == 1
        assert len(proxy_calls) == 0

        # Overseas domain goes through proxy.
        p1 = await service.fetch_formatted(
            "https://en.wikipedia.org/wiki/Python", max_chars=400, offset=0
        )
        assert "抓取通道：HTTP 代理" in p1
        assert "可用 offset=" in p1
        assert len(proxy_calls) == 1

        # Second paginated call hits cache (zero extra HTTP calls!).
        p2 = await service.fetch_formatted(
            "https://en.wikipedia.org/wiki/Python#History", max_chars=400, offset=400
        )
        assert "HTTP 代理（缓存命中）" in p2
        assert len(proxy_calls) == 1
    finally:
        await direct_client.aclose()
        await proxy_client.aclose()


@pytest.mark.parametrize(
    "evil_location",
    [
        "http://127.0.0.1:6199/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:8080/secret",
        "file:///etc/passwd",
        "http://internal-rebind.example.com/private",
    ],
)
async def test_redirect_to_ssrf_target_is_blocked_before_connect(
    evil_location: str,
) -> None:
    visited: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        visited.append(str(req.url))
        return httpx.Response(302, headers={"location": evil_location})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    service = WebFetchService(
        Settings(tavily_fallback_enabled=False, playwright_fallback_enabled=False),
        dns_resolver=_public_dns,
        direct_client=client,
    )
    try:
        with pytest.raises(SecurityBlockedError):
            await service.fetch_formatted("https://public.example.com/redirect")
        # Only the initial public URL was contacted; the redirect target was NEVER fetched.
        assert visited == ["https://public.example.com/redirect"]
    finally:
        await client.aclose()


async def test_safe_redirect_and_streaming_size_cap_and_binary_rejection() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/old":
            return httpx.Response(301, headers={"location": "/new"})
        if req.url.path == "/new":
            return httpx.Response(
                200,
                headers={"content-type": "text/plain; charset=utf-8"},
                text="A" * 10000,
            )
        if req.url.path == "/file.pdf":
            return httpx.Response(
                200,
                headers={"content-type": "application/pdf"},
                content=b"%PDF-1.7 binary",
            )
        return httpx.Response(404)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    service = WebFetchService(
        Settings(max_download_bytes=2048, tavily_fallback_enabled=False),
        dns_resolver=_public_dns,
        direct_client=client,
    )
    try:
        doc, _ = await service.fetch_document("https://example.com/old")
        assert doc.final_url == "https://example.com/new"
        assert len(doc.content) <= 2048

        with pytest.raises(UnsupportedContentError):
            await service.fetch_document("https://example.com/file.pdf")
    finally:
        await client.aclose()


async def test_captcha_stops_immediately_without_calling_fallbacks() -> None:
    tavily_called = False
    playwright_called = False

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal tavily_called
        if req.url.host == "api.tavily.com":
            tavily_called = True
            return httpx.Response(200, json={"results": []})
        return httpx.Response(
            403,
            headers={
                "content-type": "text/html; charset=utf-8",
                "cf-mitigated": "challenge",
            },
            text="<html><title>Just a moment...</title><body>Cloudflare check</body></html>",
        )

    async def fake_pw(url: str, via_proxy: bool) -> PlaywrightResult:
        nonlocal playwright_called
        playwright_called = True
        return PlaywrightResult(final_url=url, title="X", html="<p>bypassed</p>")

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    service = WebFetchService(
        Settings(
            tavily_fallback_enabled=True,
            tavily_api_keys=("tvly-test-key",),
            playwright_fallback_enabled=True,
        ),
        dns_resolver=_public_dns,
        direct_client=client,
        playwright_runner=fake_pw,
    )
    try:
        with pytest.raises(ChallengeBlockedError) as exc_info:
            await service.fetch_formatted("https://protected.example.com/article")
        assert "Cloudflare" in exc_info.value.user_message
        assert "不会尝试破解" in exc_info.value.user_message
        assert tavily_called is False
        assert playwright_called is False
    finally:
        await client.aclose()


async def test_tier2_tavily_fallback_and_key_rotation() -> None:
    seen_auth_headers: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "api.tavily.com":
            auth = req.headers.get("authorization", "")
            seen_auth_headers.append(auth)
            if auth == "Bearer key-rate-limited":
                return httpx.Response(429, json={"error": "rate limit"})
            body = json.loads(req.content.decode("utf-8"))
            assert body["urls"] == ["https://spa.example.com/post"]
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "url": "https://spa.example.com/post",
                            "title": "Tavily 提取标题",
                            "raw_content": "# 正文\n通过 Tavily Extract 成功恢复的完整 Markdown 内容。",
                        }
                    ]
                },
            )
        # Tier 1 returns an empty SPA shell.
        return httpx.Response(
            200,
            headers={"content-type": "text/html; charset=utf-8"},
            text='<html><head><title>App</title></head><body><div id="root"></div><script src="/app.js"></script></body></html>',
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    service = WebFetchService(
        Settings(
            tavily_fallback_enabled=True,
            tavily_api_keys=("key-rate-limited", "key-valid"),
            playwright_fallback_enabled=False,
        ),
        dns_resolver=_public_dns,
        direct_client=client,
    )
    try:
        output = await service.fetch_formatted("https://spa.example.com/post")
        assert "抓取通道：Tavily Extract" in output
        assert "Tavily 提取标题" in output
        assert "通过 Tavily Extract 成功恢复" in output
        assert seen_auth_headers == ["Bearer key-rate-limited", "Bearer key-valid"]
    finally:
        await client.aclose()


async def test_tier3_playwright_spa_fallback_and_client_redirect_ssrf_guard() -> None:
    pw_calls: list[tuple[str, bool]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/html; charset=utf-8"},
            text='<html><body><div id="root"></div><script src="/main.js"></script></body></html>',
        )

    async def fake_pw(url: str, via_proxy: bool) -> PlaywrightResult:
        pw_calls.append((url, via_proxy))
        if "evil-js-redirect" in url:
            return PlaywrightResult(
                final_url="http://127.0.0.1:6199/internal",
                title="Local",
                html="<p>secret</p>",
            )
        return PlaywrightResult(
            final_url=url,
            title="动态 SPA 文档",
            html="<html><body><article><h1>动态渲染正文</h1><p>"
            + ("这是由前端异步渲染生成的完整技术文档内容。" * 15)
            + "</p></article></body></html>",
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    service = WebFetchService(
        Settings(
            tavily_fallback_enabled=False,
            playwright_fallback_enabled=True,
        ),
        dns_resolver=_public_dns,
        direct_client=client,
        playwright_runner=fake_pw,
    )
    try:
        out = await service.fetch_formatted("https://react-app.example.com/guide")
        assert "抓取通道：无头浏览器渲染" in out
        assert "动态渲染正文" in out
        assert len(pw_calls) == 1

        # Client-side JS redirect to loopback inside Playwright MUST be blocked!
        with pytest.raises(SecurityBlockedError):
            await service.fetch_formatted(
                "https://evil-js-redirect.example.com/", render_js=True
            )
    finally:
        await client.aclose()


async def test_404_does_not_escalate_to_tavily() -> None:
    tavily_called = False

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal tavily_called
        if req.url.host == "api.tavily.com":
            tavily_called = True
        return httpx.Response(404, text="Not Found")

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    service = WebFetchService(
        Settings(tavily_fallback_enabled=True, tavily_api_keys=("tvly-key",)),
        dns_resolver=_public_dns,
        direct_client=client,
    )
    try:
        with pytest.raises(FetchFailedError):
            await service.fetch_formatted("https://example.com/does-not-exist")
        assert tavily_called is False
    finally:
        await client.aclose()
