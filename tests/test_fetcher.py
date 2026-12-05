"""Tests for the 3-tier fetch pipeline, proxy routing, SSRF redirect blocking, and fallbacks."""

from __future__ import annotations

import json

import httpcore
import httpx
import pytest

from core.config import Settings
from core.errors import (
    ChallengeBlockedError,
    FetchFailedError,
    SecurityBlockedError,
    UnsupportedContentError,
)
from core.fetcher import (
    PlaywrightResult,
    WebFetchService,
    _SSRFPinnedNetworkBackend,
)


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


class _FakeAsyncStream(httpcore.AsyncNetworkStream):
    """Minimal in-memory HTTP/1.1 stream recording sent bytes and TLS SNI."""

    def __init__(self, raw_response: bytes, sni_log: list[str | None]) -> None:
        self._buf = raw_response
        self._pos = 0
        self._sni_log = sni_log
        self.sent_requests: list[bytes] = []

    async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        if self._pos >= len(self._buf):
            return b""
        chunk = self._buf[self._pos : self._pos + max_bytes]
        self._pos += len(chunk)
        return chunk

    async def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self.sent_requests.append(bytes(buffer))

    async def aclose(self) -> None:
        return None

    async def start_tls(
        self,
        ssl_context,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore.AsyncNetworkStream:
        self._sni_log.append(server_hostname)
        return self

    def get_extra_info(self, info: str):
        return None


class _RecordingBackend(httpcore.AsyncNetworkBackend):
    """Records every (host, port) dialed by _SSRFPinnedNetworkBackend."""

    def __init__(self, raw_response: bytes) -> None:
        self.dialed: list[tuple[str, int]] = []
        self.sni_log: list[str | None] = []
        self.streams: list[_FakeAsyncStream] = []
        self._raw_response = raw_response

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options=None,
    ) -> httpcore.AsyncNetworkStream:
        self.dialed.append((host, port))
        stream = _FakeAsyncStream(self._raw_response, self.sni_log)
        self.streams.append(stream)
        return stream

    async def connect_unix_socket(
        self, path: str, timeout: float | None = None, socket_options=None
    ) -> httpcore.AsyncNetworkStream:
        raise AssertionError("Unix sockets must never be dialed")

    async def sleep(self, seconds: float) -> None:
        return None


async def test_dns_rebinding_toctou_is_prevented_by_pinned_tcp_backend() -> None:
    dns_calls = 0

    async def rebinding_dns(host: str, port: int) -> list[str]:
        nonlocal dns_calls
        dns_calls += 1
        # Simulate TTL=0 DNS rebinding: 1st query returns public IP, 2nd flips to loopback.
        if dns_calls == 1:
            return ["93.184.216.34"]
        return ["127.0.0.1"]

    body = (
        "<html><head><title>Pinned OK</title></head>"
        "<body><article><h1>DNS Pinning</h1>"
        "<p>" + ("安全固定公网 IP 防重绑定正文内容。" * 12) + "</p>"
        "</article></body></html>"
    ).encode("utf-8")
    raw_http = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"Connection: close\r\n"
        + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
        + body
    )
    recording = _RecordingBackend(raw_http)

    service = WebFetchService(
        Settings(tavily_fallback_enabled=False, playwright_fallback_enabled=False),
        dns_resolver=rebinding_dns,
        inner_network_backend=recording,
    )
    try:
        # 1. Request #1 (HTTPS): validate_for_request resolves 93.184.216.34 ONCE;
        #    connect_tcp MUST dial the pinned IP 93.184.216.34 (no 2nd DNS lookup!),
        #    while preserving original TLS SNI and HTTP Host header!
        doc, _ = await service.fetch_document("https://rebind.example.com/article")
        assert doc.title == "Pinned OK"
        assert dns_calls == 1
        assert recording.dialed == [("93.184.216.34", 443)]
        assert recording.sni_log == ["rebind.example.com"]
        assert b"Host: rebind.example.com\r\n" in b"".join(
            recording.streams[0].sent_requests
        )

        # 2. Request #2 on a fresh path: DNS has now flipped to 127.0.0.1 -> BLOCKED
        #    before connect_tcp is ever called again!
        with pytest.raises(SecurityBlockedError) as exc_info:
            await service.fetch_document("https://rebind.example.com/after-flip")
        assert exc_info.value.reason_code == "blocked_dns_ip"
        assert recording.dialed == [("93.184.216.34", 443)]

        # 3. Direct defense-in-depth test on unpinned _SSRFPinnedNetworkBackend:
        #    even if called outside _PINNED_DNS_TARGETS, loopback DNS is blocked!
        pinned_backend = _SSRFPinnedNetworkBackend(
            dns_resolver=rebinding_dns,
            inner=recording,
        )
        with pytest.raises(SecurityBlockedError) as unpinned_exc:
            await pinned_backend.connect_tcp("rebind.example.com", 443)
        assert unpinned_exc.value.reason_code == "blocked_dns_ip"
        assert recording.dialed == [("93.184.216.34", 443)]
    finally:
        await service.aclose()


@pytest.mark.parametrize(
    "evil_location",
    [
        "http://127.0.0.1:6199/admin",
        "http://169.254.169.254/latest/meta-data/",
        "file:///etc/passwd",
        "http://localhost\\.example.com/",
    ],
)
async def test_render_js_true_blocks_3xx_redirect_to_ssrf_before_playwright_runs(
    evil_location: str,
) -> None:
    pw_called = False

    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": evil_location})

    async def fake_pw(url: str, via_proxy: bool) -> PlaywrightResult:
        nonlocal pw_called
        pw_called = True
        return PlaywrightResult(final_url=url, title="ShouldNotRun", html="<p>bad</p>")

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    service = WebFetchService(
        Settings(tavily_fallback_enabled=False, playwright_fallback_enabled=True),
        dns_resolver=_public_dns,
        direct_client=client,
        playwright_runner=fake_pw,
    )
    try:
        with pytest.raises(SecurityBlockedError):
            await service.fetch_formatted(
                "https://spa-redirect.example.com/start", render_js=True
            )
        assert pw_called is False
    finally:
        await client.aclose()


async def test_render_js_true_follows_safe_public_3xx_and_passes_final_url_to_playwright() -> None:
    pw_seen_urls: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/old":
            return httpx.Response(302, headers={"location": "https://spa.example.com/app"})
        return httpx.Response(
            200,
            headers={"content-type": "text/html; charset=utf-8"},
            text='<html><body><div id="root"></div></body></html>',
        )

    async def fake_pw(url: str, via_proxy: bool) -> PlaywrightResult:
        pw_seen_urls.append(url)
        return PlaywrightResult(
            final_url=url,
            title="SPA 应用",
            html="<html><body><article><h1>SPA 成功</h1><p>"
            + ("重定向验证通过后的动态正文内容。" * 10)
            + "</p></article></body></html>",
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    service = WebFetchService(
        Settings(tavily_fallback_enabled=False, playwright_fallback_enabled=True),
        dns_resolver=_public_dns,
        direct_client=client,
        playwright_runner=fake_pw,
    )
    try:
        out = await service.fetch_formatted(
            "https://spa.example.com/old", render_js=True
        )
        assert pw_seen_urls == ["https://spa.example.com/app"]
        assert "SPA 成功" in out
    finally:
        await client.aclose()


@pytest.mark.parametrize(
    ("raw_proxy", "expected"),
    [
        ("socks5h://127.0.0.1:7890", "socks5://127.0.0.1:7890"),
        ("SOCKS5H://user:pass@127.0.0.1:1080", "socks5://user:pass@127.0.0.1:1080"),
        ("socks5://127.0.0.1:7890", "socks5://127.0.0.1:7890"),
        ("http://127.0.0.1:7890", "http://127.0.0.1:7890"),
    ],
)
def test_normalize_playwright_proxy_url(raw_proxy: str, expected: str) -> None:
    from core.fetcher import _normalize_playwright_proxy_url

    assert _normalize_playwright_proxy_url(raw_proxy) == expected


async def test_default_playwright_runner_normalizes_socks5h_proxy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import importlib
    from types import SimpleNamespace

    captured_launch_kwargs: dict[str, object] = {}

    class _FakePage:
        url = "https://example.com/spa"

        async def route(self, _pattern: str, _handler: object) -> None:
            return None

        async def goto(self, _url: str, **_kwargs: object) -> None:
            return None

        async def wait_for_load_state(self, _state: str, **_kwargs: object) -> None:
            return None

        async def title(self) -> str:
            return "Proxy SPA"

        async def content(self) -> str:
            return "<html><body><article><p>rendered</p></article></body></html>"

        async def close(self) -> None:
            return None

    class _FakeContext:
        async def new_page(self) -> _FakePage:
            return _FakePage()

        async def close(self) -> None:
            return None

    class _FakeBrowser:
        async def new_context(self, **_kwargs: object) -> _FakeContext:
            return _FakeContext()

        async def close(self) -> None:
            return None

    class _FakeChromium:
        async def launch(self, **kwargs: object) -> _FakeBrowser:
            captured_launch_kwargs.update(kwargs)
            return _FakeBrowser()

    class _FakeAsyncPlaywright:
        async def __aenter__(self) -> SimpleNamespace:
            return SimpleNamespace(chromium=_FakeChromium())

        async def __aexit__(self, *_exc: object) -> None:
            return None

    fake_pw_mod = SimpleNamespace(async_playwright=lambda: _FakeAsyncPlaywright())
    real_import = importlib.import_module

    def fake_import(name: str, package: str | None = None):
        if name == "playwright.async_api":
            return fake_pw_mod
        return real_import(name, package)

    monkeypatch.setattr(importlib, "import_module", fake_import)

    service = WebFetchService(
        Settings(
            proxy_url="socks5h://127.0.0.1:7890",
            proxy_bypass_domains=("baidu.com",),
            playwright_fallback_enabled=True,
        ),
        dns_resolver=_public_dns,
    )
    try:
        res = await service._default_playwright_runner(
            "https://example.com/spa", via_proxy=True
        )
        assert res.title == "Proxy SPA"
        proxy_cfg = captured_launch_kwargs.get("proxy")
        assert isinstance(proxy_cfg, dict)
        assert proxy_cfg["server"] == "socks5://127.0.0.1:7890"
        assert "baidu.com" in proxy_cfg["bypass"]
    finally:
        await service.aclose()
