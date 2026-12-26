"""astrbot_plugin_web_fetch —— AstrBot v4 薄适配入口。

这是整个插件唯一允许 import astrbot 的模块；所有核心逻辑（SSRF 防护、
正文提取、短时缓存分页与三层抓取流水线）均位于 ``core/`` 包内，可完全脱离
AstrBot 框架独立测试与复用。

遵守的 AstrBot v4 框架约束：
- 绝不定义 ``__del__``（否则框架 ``_terminate_plugin`` 会跳过 ``terminate()``）；
- ``initialize`` / ``terminate`` 直接定义在本类上；
- ``__init__`` 的 ``config`` 参数提供默认值 ``None``；
- ``@filter.llm_tool`` 装饰方法直接定义在 ``main.py`` 中，参数类型仅使用
  AstrBot ``SUPPORTED_TYPES``（``string`` / ``number`` / ``boolean``）。
"""

from __future__ import annotations

import copy
import math
from typing import Any
from urllib.parse import urlsplit

from astrbot.api import AstrBotConfig, logger as astrbot_logger
from astrbot.api.event import AstrMessageEvent, filter
from astrbot.api.provider import ProviderRequest
from astrbot.api.star import Context, Star

from .cep_bridge import WebFetchCepBridge
from .core.config import Settings, parse_bool, parse_settings, validate_settings
from .core.errors import WebFetchError
from .core.fetcher import WebFetchService

__all__ = [
    "WebFetchPlugin",
    "TOOL_NAME",
    "TOOL_PARAMETERS_SCHEMA",
    "REDUNDANT_BUILTIN_FETCH_TOOLS",
]

TOOL_NAME = "web_fetch"
REDUNDANT_BUILTIN_FETCH_TOOLS: frozenset[str] = frozenset(
    {
        "deepseek_fetch_web_page",
        "tavily_extract_web_page",
        "firecrawl_extract_web_page",
        "exa_get_contents",
    }
)

# 仅使用 AstrBot func_tool_manager.SUPPORTED_TYPES 中的类型（不写 integer）。
TOOL_PARAMETERS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "url": {
            "type": "string",
            "description": "必填。要阅读的公网 http 或 https 网页完整链接（含搜索结果链接、微信公众号文章、文档站等）。",
        },
        "max_chars": {
            "type": "number",
            "description": "可选。单次最多返回的字符数，留空时采用插件默认上限（如 8000）。",
        },
        "offset": {
            "type": "number",
            "description": "可选。无损分页续读的起始字符偏移量，默认 0；续读长文时填入上次工具返回的 offset，毫秒级命中缓存不丢失内容。",
        },
        "render_js": {
            "type": "boolean",
            "description": "可选。仅在纯前端 JS 动态页面（SPA）需要浏览器渲染时设为 true，默认 false；若环境未装无头浏览器会自动优雅降级为 HTTP/云端抓取。",
        },
    },
    "required": ["url"],
}


def _coerce_optional_int(value: Any) -> int | None:
    """Safely coerce LLM-supplied numeric arguments (int/float/str/None)."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(parsed):
        return None
    return int(parsed)


def _mask_proxy_for_log(proxy_url: str) -> str:
    """Hide proxy credentials if any before logging."""
    if not proxy_url:
        return "直连/跟随系统"
    parsed = urlsplit(proxy_url)
    host = parsed.hostname or ""
    port = f":{parsed.port}" if parsed.port else ""
    return f"{parsed.scheme}://{host}{port}" if host else "<invalid>"


class WebFetchPlugin(Star):
    """三层高可用网页正文抓取插件（网页正文抓取）。"""

    def __init__(
        self,
        context: Context,
        config: AstrBotConfig | None = None,
    ) -> None:
        super().__init__(context)
        self.config = config
        self._terminated: bool = False
        host_config = self._read_host_config()
        self.settings: Settings = parse_settings(config, host_config=host_config)
        self.service: WebFetchService = WebFetchService(
            self.settings, logger=astrbot_logger
        )
        self._cep_bridge: WebFetchCepBridge = WebFetchCepBridge(
            self, logger=astrbot_logger
        )

    def _read_host_config(self) -> Any:
        """Read AstrBot core config safely to auto-reuse websearch_tavily_key."""
        try:
            getter = getattr(self.context, "get_config", None)
            if callable(getter):
                return getter()
        except Exception as exc:  # noqa: BLE001
            astrbot_logger.debug("[web_fetch] 读取 AstrBot 核心配置失败（忽略）：%r", exc)
        return None

    async def initialize(self) -> None:
        """插件加载后校验配置、规范化工具 schema 并尝试挂载 CEP v2 能力桥接。"""
        self._terminated = False
        for warning in validate_settings(self.settings):
            astrbot_logger.warning("[web_fetch] 配置提醒：%s", warning)

        self._configure_registered_tool()
        self._cep_bridge.attach_from_context(self.context)

        if not self.settings.enabled:
            astrbot_logger.info("[web_fetch] 插件已在配置中停用，已隐藏 web_fetch 工具。")
            return

        astrbot_logger.info(
            "[web_fetch] 已就绪。代理=%s，超时=%gs，单页上限=%d字，Tavily兜底=%s(%s)，无头渲染=%s",
            _mask_proxy_for_log(self.settings.proxy_url),
            self.settings.timeout_sec,
            self.settings.default_max_chars,
            self.settings.tavily_fallback_enabled,
            self.settings.tavily_key_source,
            self.settings.playwright_fallback_enabled,
        )

    def on_companion_cep_ready(self, extension_api: Any) -> bool:
        """Zero-polling CEP v2 hook invoked by host on startup or hot-reload."""
        if self._terminated:
            return False
        return self._cep_bridge.attach(extension_api)

    async def apply_runtime_settings(self) -> Settings:
        """Hot-refresh Settings, WebFetchService, and llm_tools active state."""
        old_settings = self.settings
        old_service = self.service
        host_config = self._read_host_config()
        new_settings = parse_settings(self.config, host_config=host_config)

        # Preserve any externally injected (non-owned) test/runtime hooks while
        # rebuilding owned HTTP pools & TTL cache cleanly for updated settings.
        direct_client = (
            None
            if getattr(old_service, "_owns_direct_client", True)
            else getattr(old_service, "_direct_client", None)
        )
        proxy_client = (
            None
            if getattr(old_service, "_owns_proxy_client", True)
            else getattr(old_service, "_proxy_client", None)
        )
        new_service = WebFetchService(
            new_settings,
            dns_resolver=old_service._dns_resolver,
            direct_client=direct_client,
            proxy_client=proxy_client,
            playwright_runner=old_service._playwright_runner,
            inner_network_backend=old_service._inner_network_backend,
            clock=old_service._clock,
            logger=old_service._logger,
        )

        # Carry over unexpired cache entries only when cache policy is unchanged.
        if (
            new_settings.cache_ttl_sec == old_settings.cache_ttl_sec
            and new_settings.cache_max_entries == old_settings.cache_max_entries
            and new_settings.cache_ttl_sec > 0
            and new_settings.cache_max_entries > 0
        ):
            now = old_service._clock()
            for key, (expires_at, doc) in list(old_service.cache._entries.items()):
                if now < expires_at:
                    new_service.cache._entries[key] = (expires_at, doc)

        self.settings = new_settings
        self.service = new_service
        self._configure_registered_tool()

        try:
            await old_service.aclose_graceful()
        except Exception as exc:  # noqa: BLE001
            astrbot_logger.debug("[web_fetch] 热刷新释放旧 HTTP 客户端失败（已忽略）：%r", exc)

        return new_settings

    async def _cep_fetch_article(self, request: dict[str, Any]) -> dict[str, Any]:
        """Delegate CEP v2 ``web.fetch_article`` requests to the standalone bridge."""
        return await self._cep_bridge.fetch_article(request)

    def _configure_registered_tool(self) -> None:
        """Apply explicit required=['url'] schema and enabled flag on the registered tool."""
        try:
            from astrbot.core.provider.register import llm_tools
        except Exception as exc:  # noqa: BLE001
            astrbot_logger.debug("[web_fetch] 无法访问 llm_tools 注册表：%r", exc)
            return

        tool = llm_tools.get_func(TOOL_NAME)
        if tool is None:
            astrbot_logger.warning("[web_fetch] 未在 llm_tools 中找到已注册工具 %s。", TOOL_NAME)
            return

        tool.parameters = copy.deepcopy(TOOL_PARAMETERS_SCHEMA)
        tool.active = bool(self.settings.enabled)

    async def terminate(self) -> None:
        """插件卸载或重载时注销 CEP v2 注册并优雅释放 HTTP 连接池与缓存。"""
        self._terminated = True
        try:
            self._cep_bridge.detach()
        except Exception as exc:  # noqa: BLE001
            astrbot_logger.warning("[web_fetch] 注销 CEP v2 桥接时出错（已忽略）：%r", exc)
        try:
            await self.service.aclose()
        except Exception as exc:  # noqa: BLE001
            astrbot_logger.warning("[web_fetch] 关闭 HTTP 客户端时出错（已忽略）：%r", exc)

    @filter.on_llm_request(priority=100000)
    async def suppress_redundant_fetch_tools(
        self,
        event: AstrMessageEvent,
        req: ProviderRequest,
    ) -> None:
        """Deterministically hide redundant builtin fetch tools while preserving search tools."""
        _ = event
        if not self.settings.enabled or not self.settings.suppress_redundant_builtin_fetch_tools:
            return
        toolset = getattr(req, "func_tool", None)
        if toolset is None or not callable(getattr(toolset, "remove_tool", None)):
            return
        for tool_name in REDUNDANT_BUILTIN_FETCH_TOOLS:
            toolset.remove_tool(tool_name)

    @filter.llm_tool(name=TOOL_NAME)
    async def web_fetch(
        self,
        event: AstrMessageEvent,
        url: str,
        max_chars: int | None = None,
        offset: int = 0,
        render_js: bool = False,
    ) -> str:
        """首选的公网只读网页全文阅读工具：提取干净 Markdown 正文，支持无损分页、缓存加速与防截断。

        阅读用户发送的链接或联网搜索（如 web_search_deepseek）返回的结果页面时请优先使用本工具。
        内置国内外代理分流、原生 Markdown 直出、微信公众号正文提取与 SSRF 安全护栏；
        遇到长文不会硬截断丢失信息，请保持 url 不变并传入返回的 offset 即可毫秒级命中缓存无损续读；
        遇到验证码或登录墙时会如实说明，绝不越权或绕过。

        Args:
            url(string): 必填。要阅读的公网 http 或 https 网页完整链接。
            max_chars(number): 可选。单次最多返回的字符数，默认采用插件配置（8000）。
            offset(number): 可选。无损分页续读的起始字符偏移量，默认 0；续读长文时填入上次返回的 offset。
            render_js(boolean): 可选。仅在纯前端 JS 动态页面（SPA）需要无头渲染时开启，默认 false；环境无 Playwright 时自动降级。
        """
        _ = event  # Unused directly; kept for AstrBot llm_tool calling convention.
        if not self.settings.enabled:
            return "网页正文抓取插件当前已停用，无法执行 web_fetch。"

        parsed_max_chars = _coerce_optional_int(max_chars)
        parsed_offset = max(0, _coerce_optional_int(offset) or 0)
        parsed_render_js = parse_bool(render_js, False)

        try:
            return await self.service.fetch_formatted(
                url,
                max_chars=parsed_max_chars,
                offset=parsed_offset,
                render_js=parsed_render_js,
            )
        except WebFetchError as exc:
            astrbot_logger.info(
                "[web_fetch] 抓取未完成（%s）url=%s",
                type(exc).__name__,
                str(url)[:120],
            )
            return exc.user_message
        except Exception as exc:  # noqa: BLE001
            astrbot_logger.exception(
                "[web_fetch] 未预期异常 url=%s: %r", str(url)[:120], exc
            )
            return f"抓取网页时发生未预期错误（{type(exc).__name__}），请稍后重试或检查链接是否有效。"
