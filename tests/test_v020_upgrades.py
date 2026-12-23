"""Comprehensive unit tests for web_fetch v0.2.0 root-cause fixes and upgrades."""

from __future__ import annotations

import asyncio
import json
import tempfile
from types import SimpleNamespace

import httpx
import pytest

from core.config import Settings, parse_settings
from core.errors import ChallengeBlockedError, SecurityBlockedError
from core.extractor import extract_by_content_type, extract_html, extract_markdown_title
from core.fetcher import (
    PlaywrightResult,
    WebFetchService,
    _DEFAULT_HEADERS,
    _HTTP2_AVAILABLE,
    _SSRFPinnedHTTPTransport,
)


async def _public_dns(host: str, port: int) -> list[str]:
    return ["93.184.216.34"]


WECHAT_ARTICLE_HTML = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta property="og:title" content="微信公众号深度技术复盘：异步事件循环优化" />
  <title></title>
  <script>window.__wx_init__ = true;</script>
</head>
<body>
  <div id="js_article" class="rich_media">
    <h1 class="rich_media_title" id="activity-name">微信公众号深度技术复盘：异步事件循环优化</h1>
    <div class="cookie-banner">隐私提示</div>
    <div style="display: none;">微小隐藏提示</div>
    <div class="rich_media_content" id="js_content" style="visibility: hidden;">
      <section>
        <p>在真实生产环境中，微信公众号文章通常把整篇正文放在带有 visibility: hidden 样式的 js_content 容器里，再由前端脚本解除隐藏。</p>
        <p>过去提取器看到 visibility: hidden 就把整个节点 decompose 删除，导致微信文章整篇变成空白并错误升级到海外 Tavily 兜底。</p>
        <p>修复之后，即使没有执行任何页面脚本，也能完整保留正文段落、标题与结构化列表，毫秒级返回干净 Markdown。</p>
      </section>
      <section>
        <h2>核心收益</h2>
        <ul>
          <li>零空白误删：完整保留 #js_content 与其他 JS 解锁的大段正文容器。</li>
          <li>依然精准过滤微小隐藏广告与导航噪声。</li>
        </ul>
      </section>
    </div>
  </div>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# 1. P0 WeChat Official Account (#js_content visibility:hidden) extraction fix
# ---------------------------------------------------------------------------


def test_wechat_js_content_visibility_hidden_is_preserved_not_deleted() -> None:
    doc = extract_html(
        WECHAT_ARTICLE_HTML,
        url="https://mp.weixin.qq.com/s/demo-article",
        engine="bs4",
    )
    assert doc.engine == "bs4"
    assert "微信公众号深度技术复盘" in doc.title
    assert "visibility: hidden" in doc.markdown
    assert "零空白误删" in doc.markdown
    assert "## 核心收益" in doc.markdown
    # Genuine small hidden noise and cookie banner are still stripped!
    assert "微小隐藏提示" not in doc.markdown
    assert "隐私提示" not in doc.markdown


def test_generic_large_visibility_hidden_article_preserved_while_tiny_hidden_stripped() -> None:
    html = """<!DOCTYPE html>
    <html><head><title>通用 JS 解锁页面</title></head>
    <body>
      <span style="visibility: hidden;">隐藏小图标文字</span>
      <div class="article-body" style="visibility: hidden; opacity: 0;">
        <h1>延迟显现的正文</h1>
        <p>""" + ("这是一段依赖前端脚本解除隐藏的真实文章内容，长度足以证明它是核心正文而非弹窗噪声。" * 5) + """</p>
      </div>
    </body></html>
    """
    doc = extract_html(html, url="https://blog.example.com/post", engine="bs4")
    assert "延迟显现的正文" in doc.markdown
    assert "核心正文而非弹窗噪声" in doc.markdown
    assert "隐藏小图标文字" not in doc.markdown


# ---------------------------------------------------------------------------
# 2. P0 render_js=true graceful fallback when playwright is absent or broken
# ---------------------------------------------------------------------------


async def test_render_js_true_gracefully_falls_back_to_tier1_when_playwright_absent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("core.fetcher.is_playwright_package_available", lambda: False)

    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/html; charset=utf-8"},
            text=(
                "<html><head><title>静态降级页</title></head>"
                "<body><article><h1>无需浏览器也能读</h1>"
                "<p>" + ("当未安装 Playwright 时，render_js=true 应优雅降级为 HTTP 抓取并返回清晰说明。" * 6) + "</p>"
                "</article></body></html>"
            ),
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    service = WebFetchService(
        Settings(
            tavily_fallback_enabled=False,
            playwright_fallback_enabled=True,
        ),
        dns_resolver=_public_dns,
        direct_client=client,
    )
    try:
        output = await service.fetch_formatted(
            "https://docs.example.com/guide", render_js=True
        )
        assert "静态降级页" in output
        assert "无需浏览器也能读" in output
        assert "抓取通道：HTTP 直抓" in output
        assert "说明：" in output
        assert "未安装 playwright" in output
    finally:
        await client.aclose()


async def test_render_js_true_falls_back_to_tier2_tavily_when_playwright_launch_crashes() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "api.tavily.com":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "url": "https://spa.example.com/dashboard",
                            "raw_content": "# SPA 云端恢复标题\n\n通过 Tavily Extract 成功恢复正文内容。",
                        }
                    ]
                },
            )
        # Tier 1 sees an empty SPA shell
        return httpx.Response(
            200,
            headers={"content-type": "text/html; charset=utf-8"},
            text='<html><body><div id="root"></div><script src="/bundle.js"></script></body></html>',
        )

    async def broken_playwright(_url: str, _via_proxy: bool) -> PlaywrightResult:
        raise RuntimeError("Executable doesn't exist at /ms-playwright/chromium")

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    service = WebFetchService(
        Settings(
            tavily_fallback_enabled=True,
            tavily_api_keys=("tvly-key-ok",),
            playwright_fallback_enabled=True,
        ),
        dns_resolver=_public_dns,
        direct_client=client,
        playwright_runner=broken_playwright,
    )
    try:
        output = await service.fetch_formatted(
            "https://spa.example.com/dashboard", render_js=True
        )
        assert "标题：SPA 云端恢复标题" in output
        assert "抓取通道：Tavily Extract" in output
        assert "已自动降级" in output
    finally:
        await client.aclose()


async def test_render_js_true_still_enforces_ssrf_and_challenge_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("core.fetcher.is_playwright_package_available", lambda: False)

    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            403,
            headers={"content-type": "text/html", "cf-mitigated": "challenge"},
            text="<html><title>Just a moment...</title></html>",
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    service = WebFetchService(
        Settings(playwright_fallback_enabled=True, tavily_fallback_enabled=False),
        dns_resolver=_public_dns,
        direct_client=client,
    )
    try:
        with pytest.raises(SecurityBlockedError):
            await service.fetch_formatted("http://127.0.0.1:8080/secret", render_js=True)
        with pytest.raises(ChallengeBlockedError):
            await service.fetch_formatted("https://protected.example.com/", render_js=True)
    finally:
        await client.aclose()


# ---------------------------------------------------------------------------
# 3. P0 Async event-loop hygiene (asyncio.to_thread offloading)
# ---------------------------------------------------------------------------


async def test_tier1_and_tier3_extraction_offload_to_worker_thread(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    to_thread_calls: list[str] = []
    real_to_thread = asyncio.to_thread

    async def spy_to_thread(func, /, *args, **kwargs):
        to_thread_calls.append(getattr(func, "__name__", str(func)))
        return await real_to_thread(func, *args, **kwargs)

    monkeypatch.setattr("core.fetcher.asyncio.to_thread", spy_to_thread)

    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/html; charset=utf-8"},
            text="<html><head><title>异步线程验证</title></head><body><article><p>"
            + ("验证解析任务在独立工作线程执行而不阻塞事件循环。" * 10)
            + "</p></article></body></html>",
        )

    async def fake_pw(url: str, via_proxy: bool) -> PlaywrightResult:
        return PlaywrightResult(
            final_url=url,
            title="PW 异步验证",
            html="<html><body><article><p>"
            + ("无头浏览器渲染结果的 DOM 提取也在工作线程运行。" * 8)
            + "</p></article></body></html>",
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    service = WebFetchService(
        Settings(playwright_fallback_enabled=True, tavily_fallback_enabled=False),
        dns_resolver=_public_dns,
        direct_client=client,
        playwright_runner=fake_pw,
    )
    try:
        await service.fetch_document("https://async.example.com/t1")
        assert "_process_tier1_response_sync" in to_thread_calls

        await service.fetch_document("https://async.example.com/t3", render_js=True)
        assert "_process_tier3_html_sync" in to_thread_calls
    finally:
        await client.aclose()


# ---------------------------------------------------------------------------
# 4. P1 Tavily 432/433 rotation, Markdown H1 title, Accept header, HTTP/2 & truncation notice
# ---------------------------------------------------------------------------


async def test_tavily_rotates_on_432_and_433_and_extracts_markdown_title() -> None:
    seen_keys: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "api.tavily.com":
            auth = req.headers.get("authorization", "")
            seen_keys.append(auth)
            if auth == "Bearer key-432-quota":
                return httpx.Response(432, json={"error": "plan quota exceeded"})
            if auth == "Bearer key-433-limit":
                return httpx.Response(433, json={"error": "usage limit reached"})
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "url": "https://spa.example.com/doc",
                            "title": "",
                            "raw_content": "```python\n# not a title\n```\n\n# 真正的文档主标题\n\n这里是完整的文档正文内容。",
                        }
                    ]
                },
            )
        return httpx.Response(
            200,
            headers={"content-type": "text/html; charset=utf-8"},
            text='<html><body><div id="root"></div><script src="/app.js"></script></body></html>',
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    service = WebFetchService(
        Settings(
            tavily_fallback_enabled=True,
            tavily_api_keys=("key-432-quota", "key-433-limit", "key-ok"),
            playwright_fallback_enabled=False,
        ),
        dns_resolver=_public_dns,
        direct_client=client,
    )
    try:
        output = await service.fetch_formatted("https://spa.example.com/doc")
        assert seen_keys == [
            "Bearer key-432-quota",
            "Bearer key-433-limit",
            "Bearer key-ok",
        ]
        assert "标题：真正的文档主标题" in output
        assert "（无标题）" not in output
    finally:
        await client.aclose()


async def test_accept_markdown_header_native_markdown_extraction_http2_and_truncation_notice() -> None:
    assert _DEFAULT_HEADERS["Accept"].startswith("text/markdown, text/html;q=0.9")

    md_doc = extract_by_content_type(
        "# [Fast Markdown Docs](https://docs.example.com)\n\n直接返回原生 Markdown 零 HTML 解析开销。",
        media_type="text/markdown",
        url="https://docs.example.com/md",
    )
    assert md_doc.engine == "markdown"
    assert md_doc.title == "Fast Markdown Docs"
    assert extract_markdown_title("Setext 标题\n=========\n正文") == "Setext 标题"

    # Verify HTTP/2 is automatically enabled on _SSRFPinnedHTTPTransport when h2 is installed
    transport = _SSRFPinnedHTTPTransport(
        dns_resolver=_public_dns,
        limits=httpx.Limits(max_connections=4, max_keepalive_connections=2),
    )
    assert transport._pool._http2 is _HTTP2_AVAILABLE
    await transport.aclose()

    # Verify truncation notice when download hits max_download_bytes
    def big_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/plain; charset=utf-8"},
            text="X" * 5000,
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(big_handler))
    service = WebFetchService(
        Settings(max_download_bytes=1024, tavily_fallback_enabled=False),
        dns_resolver=_public_dns,
        direct_client=client,
    )
    try:
        formatted = await service.fetch_formatted("https://big.example.com/log.txt")
        assert "说明：" in formatted
        assert "截断" in formatted
    finally:
        await client.aclose()


# ---------------------------------------------------------------------------
# 5. P1 Anti-collision tool suppression (keeps web_search_deepseek, hides deepseek_fetch_web_page)
# ---------------------------------------------------------------------------


async def test_suppress_redundant_builtin_fetch_tools_keeps_web_search_deepseek() -> None:
    from tests.test_plugin import _load_plugin_main_module

    class _FakeToolSet:
        def __init__(self, names: list[str]) -> None:
            self.names = list(names)

        def remove_tool(self, name: str) -> None:
            self.names = [n for n in self.names if n != name]

    with tempfile.TemporaryDirectory(prefix="webfetch_dedup_") as temp_root:
        main_mod = _load_plugin_main_module(temp_root)
        ctx = SimpleNamespace(get_config=lambda: {})

        # Default (false): does not alter toolset
        plugin_off = main_mod.WebFetchPlugin(ctx, config={"enabled": True})
        assert plugin_off.settings.suppress_redundant_builtin_fetch_tools is False
        req_off = SimpleNamespace(
            func_tool=_FakeToolSet(["web_search_deepseek", "deepseek_fetch_web_page", "web_fetch"])
        )
        await plugin_off.suppress_redundant_fetch_tools(SimpleNamespace(), req_off)
        assert "deepseek_fetch_web_page" in req_off.func_tool.names

        # Enabled (true): removes redundant fetch tools while preserving web_search_deepseek & web_fetch!
        plugin_on = main_mod.WebFetchPlugin(
            ctx,
            config={"enabled": True, "suppress_redundant_builtin_fetch_tools": True},
        )
        req_on = SimpleNamespace(
            func_tool=_FakeToolSet(
                [
                    "web_search_deepseek",
                    "deepseek_fetch_web_page",
                    "tavily_extract_web_page",
                    "web_fetch",
                ]
            )
        )
        await plugin_on.suppress_redundant_fetch_tools(SimpleNamespace(), req_on)
        assert req_on.func_tool.names == ["web_search_deepseek", "web_fetch"]

        # Verify authoritative docstring mentions pagination, cache, anti-truncation
        doc = main_mod.WebFetchPlugin.web_fetch.__doc__ or ""
        assert "无损分页" in doc
        assert "缓存" in doc
        assert "截断" in doc

        parsed = parse_settings({"suppress_redundant_builtin_fetch_tools": "true"})
        assert parsed.suppress_redundant_builtin_fetch_tools is True
        await plugin_off.terminate()
        await plugin_on.terminate()


async def test_playwright_route_guard_allows_blob_and_data_while_blocking_file_and_ssrf(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import importlib

    captured_handler = {}
    actions: list[tuple[str, str]] = []

    class _FakeRoute:
        def __init__(self, url: str, resource_type: str = "script") -> None:
            self.request = SimpleNamespace(url=url, resource_type=resource_type)

        async def continue_(self) -> None:
            actions.append(("continue", self.request.url))

        async def abort(self, code: str = "") -> None:
            actions.append((f"abort:{code}", self.request.url))

    class _FakePage:
        url = "https://spa.example.com/"

        async def route(self, _pattern: str, handler) -> None:
            captured_handler["fn"] = handler

        async def goto(self, _url: str, **_kwargs) -> None:
            return None

        async def wait_for_load_state(self, _state: str, **_kwargs) -> None:
            return None

        async def title(self) -> str:
            return "SPA"

        async def content(self) -> str:
            return "<html><body><article><p>rendered</p></article></body></html>"

    class _FakeContext:
        async def new_page(self) -> _FakePage:
            return _FakePage()

        async def close(self) -> None:
            return None

    class _FakeBrowser:
        async def new_context(self, **_kwargs) -> _FakeContext:
            return _FakeContext()

        async def close(self) -> None:
            return None

    class _FakeChromium:
        async def launch(self, **_kwargs) -> _FakeBrowser:
            return _FakeBrowser()

    class _FakeAsyncPW:
        async def __aenter__(self):
            return SimpleNamespace(chromium=_FakeChromium())

        async def __aexit__(self, *_exc):
            return None

    real_import = importlib.import_module
    monkeypatch.setattr(
        importlib,
        "import_module",
        lambda name, package=None: SimpleNamespace(async_playwright=lambda: _FakeAsyncPW())
        if name == "playwright.async_api"
        else real_import(name, package),
    )

    service = WebFetchService(
        Settings(playwright_fallback_enabled=True),
        dns_resolver=_public_dns,
    )
    try:
        await service._default_playwright_runner("https://spa.example.com/", via_proxy=False)
        guard = captured_handler["fn"]
        await guard(_FakeRoute("blob:https://spa.example.com/worker-1"))
        await guard(_FakeRoute("data:text/javascript;base64,Y29uc29sZS5sb2coMSk="))
        await guard(_FakeRoute("file:///etc/passwd"))
        await guard(_FakeRoute("http://127.0.0.1:6199/admin"))
        assert actions == [
            ("continue", "blob:https://spa.example.com/worker-1"),
            ("continue", "data:text/javascript;base64,Y29uc29sZS5sb2coMSk="),
            ("abort:blockedbyclient", "file:///etc/passwd"),
            ("abort:blockedbyclient", "http://127.0.0.1:6199/admin"),
        ]
    finally:
        await service.aclose()
