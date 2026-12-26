"""Standalone, MIT-safe CEP v2 bridge for astrbot_plugin_web_fetch.

Connects this plugin to ``astrbot_plugin_private_companion`` purely via
duck-typed ``star.star_cls.extension_api`` discovery and JSON-compatible
dict/scalar payloads:

- ZERO imports of ``astrbot_plugin_private_companion`` internals;
- ZERO imports of ``astrbot`` framework modules;
- 100% silent no-op when ``private_companion`` is absent or on an older version;
- Strict zero-secret sanitization (never exposes proxy credentials, Tavily keys,
  or domain allow/block lists);
- Preserves hard-stop security semantics (``blocked`` / ``challenge``) for
  ``web.fetch_article``.
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import json
import math
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

if __package__:
    from .core import fetcher as _fetcher_mod
    from .core.config import Settings
    from .core.errors import (
        ChallengeBlockedError,
        FetchFailedError,
        SecurityBlockedError,
        UnsupportedContentError,
        WebFetchError,
    )
    from .core.logger import NULL_LOGGER, LoggerLike
    from .core.pagination import slice_content
else:
    from core import fetcher as _fetcher_mod
    from core.config import Settings
    from core.errors import (
        ChallengeBlockedError,
        FetchFailedError,
        SecurityBlockedError,
        UnsupportedContentError,
        WebFetchError,
    )
    from core.logger import NULL_LOGGER, LoggerLike
    from core.pagination import slice_content

__all__ = [
    "COMPANION_PLUGIN_ID",
    "PLUGIN_ID",
    "PANEL_ID",
    "PROVIDER_ID",
    "SERVICE_TYPE_WEB_FETCH",
    "CAPABILITY_PANEL_PROTOCOL",
    "CAPABILITY_STATUS_SCHEMA",
    "SERVICE_PROVIDER_PROTOCOL",
    "SAFE_SETTING_KEYS",
    "FORBIDDEN_SETTING_KEYS",
    "find_companion_extension_api",
    "WebFetchCepBridge",
]

COMPANION_PLUGIN_ID = "astrbot_plugin_private_companion"
PLUGIN_ID = "astrbot_plugin_web_fetch"
PANEL_ID = "web_fetch.main"
PROVIDER_ID = "astrbot_plugin_web_fetch"
SERVICE_TYPE_WEB_FETCH = "web.fetch_article"

CAPABILITY_PANEL_PROTOCOL = "companion.capability-panel.v1"
CAPABILITY_STATUS_SCHEMA = "companion.capability-status.v1"
SERVICE_PROVIDER_PROTOCOL = "companion.service-provider.v1"

PANEL_SLOT = "understanding.web"
PANEL_SECONDARY_SLOTS: tuple[str, ...] = ("models.search",)
PANEL_TITLE = "网页正文抓取"
PANEL_SUBTITLE = "三层高可用抓取 · 代理分流 · 缓存分页"
PANEL_ICON = "globe"
PANEL_PRIORITY = 60
PANEL_CONFIG_ROUTE = "/#/extension/plugins"
SERVICE_PRIORITY = 60
SERVICE_DEFAULT_TIMEOUT_SEC = 18.0
SERVICE_MIN_TIMEOUT_SEC = 2.0
SERVICE_MAX_TIMEOUT_SEC = 35.0
SERVICE_MIN_MAX_CHARS = 200
SERVICE_HARD_MAX_CHARS_CAP = 24000

_ALLOWED_PROXY_SCHEMES = frozenset({"http", "https", "socks5", "socks5h"})
_VERSION_LINE_RE = re.compile(r"^version\s*:\s*['\"]?([^'\"\r\n#]+)['\"]?", re.MULTILINE)

SAFE_SETTING_KEYS: frozenset[str] = frozenset(
    {
        "enabled",
        "timeout_sec",
        "default_max_chars",
        "cache_ttl_sec",
        "tavily_fallback_enabled",
        "playwright_fallback_enabled",
        "suppress_redundant_builtin_fetch_tools",
    }
)

FORBIDDEN_SETTING_KEYS: frozenset[str] = frozenset(
    {
        "proxy_url",
        "allow_tun_fake_ip",
        "tavily_api_key",
        "allowed_domains",
        "blocked_domains",
        "proxy_bypass_domains",
        "hard_max_chars",
        "max_download_mb",
        "cache_max_entries",
        "playwright_timeout_sec",
    }
)

_CACHED_PLUGIN_VERSION: str | None = None


def _read_plugin_version() -> str:
    """Read plugin version from sibling ``metadata.yaml`` without external deps."""
    global _CACHED_PLUGIN_VERSION
    if _CACHED_PLUGIN_VERSION is not None:
        return _CACHED_PLUGIN_VERSION
    version = "0.4.0"
    try:
        meta_path = Path(__file__).resolve().parent / "metadata.yaml"
        if meta_path.is_file():
            text = meta_path.read_text(encoding="utf-8")
            match = _VERSION_LINE_RE.search(text)
            if match:
                parsed = match.group(1).strip()
                if parsed:
                    version = parsed[:32]
    except Exception:  # noqa: BLE001
        pass
    _CACHED_PLUGIN_VERSION = version
    return version


def _extract_api_from_star(star: Any) -> Any | None:
    """Return ``star.star_cls.extension_api`` if ``star`` is active private_companion."""
    if star is None or not getattr(star, "activated", False):
        return None
    plugin_id = (
        getattr(star, "root_dir_name", None)
        or getattr(star, "name", None)
        or ""
    )
    if str(plugin_id).strip() != COMPANION_PLUGIN_ID:
        return None
    star_cls = getattr(star, "star_cls", None)
    return getattr(star_cls, "extension_api", None)


def find_companion_extension_api(context: Any) -> Any | None:
    """Discover ``astrbot_plugin_private_companion``'s ``extension_api`` via duck-typing."""
    if context is None:
        return None

    get_all_stars = getattr(context, "get_all_stars", None)
    if callable(get_all_stars):
        try:
            stars = get_all_stars() or ()
        except Exception:  # noqa: BLE001
            stars = ()
        for star in stars:
            api = _extract_api_from_star(star)
            if api is not None:
                return api

    get_registered_star = getattr(context, "get_registered_star", None)
    if callable(get_registered_star):
        try:
            star = get_registered_star(COMPANION_PLUGIN_ID)
        except Exception:  # noqa: BLE001
            star = None
        api = _extract_api_from_star(star)
        if api is not None:
            return api

    return None


def _read_capabilities(api: Any) -> Mapping[str, Any] | None:
    """Safely invoke ``api.capabilities()`` if available."""
    getter = getattr(api, "capabilities", None)
    if not callable(getter):
        return None
    try:
        caps = getter()
    except Exception:  # noqa: BLE001
        return None
    return caps if isinstance(caps, Mapping) else None


def _supports_capability_panels(api: Any) -> bool:
    """Check whether ``api`` supports ``companion.capability-panel.v1``."""
    if not callable(getattr(api, "register_capability_panel", None)):
        return False
    caps = _read_capabilities(api)
    if caps is None:
        return True
    protocols = caps.get("protocols")
    if isinstance(protocols, Mapping) and "capability_panels" in protocols:
        return protocols.get("capability_panels") == CAPABILITY_PANEL_PROTOCOL
    primitives = caps.get("cep_v2_primitives")
    if isinstance(primitives, (list, tuple, set, frozenset)):
        return "register_capability_panel" in primitives
    return True


def _supports_service_providers(api: Any) -> bool:
    """Check whether ``api`` supports ``companion.service-provider.v1``."""
    if not callable(getattr(api, "register_service_provider", None)):
        return False
    caps = _read_capabilities(api)
    if caps is None:
        return True
    protocols = caps.get("protocols")
    if isinstance(protocols, Mapping) and "service_providers" in protocols:
        return protocols.get("service_providers") == SERVICE_PROVIDER_PROTOCOL
    primitives = caps.get("cep_v2_primitives")
    if isinstance(primitives, (list, tuple, set, frozenset)):
        return "register_service_provider" in primitives
    return True


def _inspect_proxy_status(proxy_url: str) -> tuple[bool, bool, bool]:
    """Return ``(configured, valid, is_socks)`` without ever exposing the URL."""
    raw = str(proxy_url or "").strip()
    if not raw:
        return False, True, False
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return True, False, False
    scheme = (parsed.scheme or "").lower()
    valid = scheme in _ALLOWED_PROXY_SCHEMES and bool(parsed.hostname)
    return True, valid, scheme.startswith("socks")


def _compute_values_revision(values: Mapping[str, Any]) -> str:
    """Compute a deterministic optimistic-lock revision from safe setting values."""
    canonical = json.dumps(values, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def _parse_bounded_int_param(
    value: Any, *, default: int, minimum: int, maximum: int
) -> int:
    if value is None or isinstance(value, bool):
        return max(minimum, min(maximum, default))
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return max(minimum, min(maximum, default))
    if not math.isfinite(parsed):
        return max(minimum, min(maximum, default))
    return max(minimum, min(maximum, int(parsed)))


def _parse_bounded_float_param(
    value: Any, *, default: float, minimum: float, maximum: float
) -> float:
    if value is None or isinstance(value, bool):
        return max(minimum, min(maximum, default))
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return max(minimum, min(maximum, default))
    if not math.isfinite(parsed):
        return max(minimum, min(maximum, default))
    return max(minimum, min(maximum, parsed))


class WebFetchCepBridge:
    """Manages CEP v2 capability panel and ``web.fetch_article`` provider lifecycle."""

    def __init__(self, plugin: Any, *, logger: LoggerLike | None = None) -> None:
        self._plugin = plugin
        self._logger: LoggerLike = logger if logger is not None else NULL_LOGGER
        self._api: Any | None = None
        self._panel_token: Any | None = None
        self._service_token: Any | None = None

    @property
    def is_attached(self) -> bool:
        return self._api is not None and (
            self._panel_token is not None or self._service_token is not None
        )

    @property
    def panel_token(self) -> Any | None:
        return self._panel_token

    @property
    def service_token(self) -> Any | None:
        return self._service_token

    def attach_from_context(self, context: Any) -> bool:
        """Probe AstrBot ``context`` for ``private_companion`` and attach if available."""
        if getattr(self._plugin, "_terminated", False):
            return False
        api = find_companion_extension_api(context)
        if api is None:
            return False
        return self.attach(api)

    def attach(self, api: Any) -> bool:
        """Attach capability panel and service provider onto ``api`` (idempotent)."""
        if api is None or getattr(self._plugin, "_terminated", False):
            return False

        supports_panels = _supports_capability_panels(api)
        supports_services = _supports_service_providers(api)
        if not supports_panels and not supports_services:
            return False

        # Re-attaching to a brand-new host API instance (e.g., private_companion hot-reload):
        # cleanly detach stale tokens before registering against the new host generation.
        if self._api is not None and self._api is not api:
            self.detach()

        # Idempotent fast-path when already attached to the same host generation.
        if self._api is api:
            panel_done = (not supports_panels) or (self._panel_token is not None)
            service_done = (not supports_services) or (self._service_token is not None)
            if panel_done and service_done:
                return True

        registered_any = False

        if supports_panels and self._panel_token is None:
            try:
                self._panel_token = api.register_capability_panel(
                    panel_id=PANEL_ID,
                    plugin_id=PLUGIN_ID,
                    plugin=self._plugin,
                    slot=PANEL_SLOT,
                    secondary_slots=PANEL_SECONDARY_SLOTS,
                    title=PANEL_TITLE,
                    subtitle=PANEL_SUBTITLE,
                    icon=PANEL_ICON,
                    priority=PANEL_PRIORITY,
                    is_active=self.is_panel_active,
                    get_status=self.get_status,
                    settings_schema=self.build_settings_schema(),
                    update_settings=self.update_settings,
                    actions=self.build_actions(),
                    run_action=self.run_action,
                    service_types=(SERVICE_TYPE_WEB_FETCH,),
                    config_route=PANEL_CONFIG_ROUTE,
                )
                registered_any = registered_any or (self._panel_token is not None)
            except Exception as exc:  # noqa: BLE001
                self._logger.debug("[web_fetch] CEP 能力面板注册跳过：%r", exc)
                self._panel_token = None

        if supports_services and self._service_token is None:
            try:
                self._service_token = api.register_service_provider(
                    service_type=SERVICE_TYPE_WEB_FETCH,
                    provider_id=PROVIDER_ID,
                    plugin_id=PLUGIN_ID,
                    plugin=self._plugin,
                    display_name=PANEL_TITLE,
                    handler=self.fetch_article,
                    priority=SERVICE_PRIORITY,
                    timeout_seconds=SERVICE_DEFAULT_TIMEOUT_SEC,
                    is_active=self.is_service_active,
                    metadata={"markdown": True, "cache": True},
                )
                registered_any = registered_any or (self._service_token is not None)
            except Exception as exc:  # noqa: BLE001
                self._logger.debug("[web_fetch] CEP 服务提供方注册跳过：%r", exc)
                self._service_token = None

        if self._panel_token is not None or self._service_token is not None:
            self._api = api
            return True

        self._api = None
        return registered_any

    def detach(self) -> None:
        """Unregister all active CEP v2 capability panel and service provider tokens."""
        api = self._api
        panel_token = self._panel_token
        service_token = self._service_token

        self._api = None
        self._panel_token = None
        self._service_token = None

        if api is None:
            return

        if panel_token is not None:
            unreg_panel = getattr(api, "unregister_capability_panel", None)
            if callable(unreg_panel):
                try:
                    unreg_panel(panel_token)
                except Exception as exc:  # noqa: BLE001
                    self._logger.debug("[web_fetch] 注销 CEP 能力面板失败（已忽略）：%r", exc)

        if service_token is not None:
            unreg_service = getattr(api, "unregister_service_provider", None)
            if callable(unreg_service):
                try:
                    unreg_service(service_token)
                except Exception as exc:  # noqa: BLE001
                    self._logger.debug("[web_fetch] 注销 CEP 服务提供方失败（已忽略）：%r", exc)

    # ------------------------------------------------------------------
    # Liveness callbacks (fast, strict bool)
    # ------------------------------------------------------------------

    def is_panel_active(self) -> bool:
        """Panel remains visible even when disabled so users can inspect or re-enable it."""
        return not bool(getattr(self._plugin, "_terminated", False))

    def is_service_active(self) -> bool:
        """Service provider is active only while plugin is alive and enabled."""
        if getattr(self._plugin, "_terminated", False):
            return False
        settings: Settings = self._plugin.settings
        return bool(settings.enabled)

    # ------------------------------------------------------------------
    # Capability Panel Schema, Actions, Status & Safe Settings Update
    # ------------------------------------------------------------------

    def build_settings_schema(self) -> list[dict[str, Any]]:
        """Return the 7 strictly safe runtime parameters (ZERO secrets/allowlists)."""
        pw_available = _fetcher_mod.is_playwright_package_available()
        pw_desc = (
            "仅对纯前端 JS 空壳页按需启用 Playwright 渲染（当前环境已检测到 playwright）。"
            if pw_available
            else "仅对纯前端 JS 空壳页按需启用 Playwright 渲染（当前环境未安装 playwright，开启后会自动跳过）。"
        )
        return [
            {
                "key": "enabled",
                "label": "启用网页正文抓取",
                "type": "bool",
                "description": "关闭后停用 web_fetch 工具与宿主正文抓取服务。",
                "default": True,
            },
            {
                "key": "timeout_sec",
                "label": "默认抓取超时",
                "type": "float",
                "min": 5.0,
                "max": 60.0,
                "step": 1.0,
                "unit": "秒",
                "description": "单次 HTTP 请求与云端提取的默认超时时间（5–60 秒）。",
                "default": 15.0,
            },
            {
                "key": "default_max_chars",
                "label": "单页返回字符上限",
                "type": "int",
                "min": 1000,
                "max": 30000,
                "step": 500,
                "unit": "字",
                "description": "单次抓取默认返回的正文字符预算（运行时不超过硬保护上限）。",
                "default": 8000,
            },
            {
                "key": "cache_ttl_sec",
                "label": "正文缓存时长",
                "type": "int",
                "min": 0,
                "max": 3600,
                "step": 60,
                "unit": "秒",
                "description": "同一网页分页续读与重复访问的短时缓存时长，设为 0 关闭缓存。",
                "default": 600,
            },
            {
                "key": "tavily_fallback_enabled",
                "label": "启用 Tavily 云端兜底",
                "type": "bool",
                "description": "直抓失败或遇空壳页面时自动尝试 Tavily Extract（凭据请在插件完整配置页管理）。",
                "default": True,
            },
            {
                "key": "playwright_fallback_enabled",
                "label": "启用无头浏览器 SPA 兜底",
                "type": "bool",
                "description": pw_desc,
                "default": False,
            },
            {
                "key": "suppress_redundant_builtin_fetch_tools",
                "label": "隐藏内置重复抓页工具",
                "type": "bool",
                "description": "隐藏 AstrBot 内置同名读页工具并保留联网搜索，统一由 web_fetch 承接网页阅读。",
                "default": False,
            },
        ]

    def build_actions(self) -> list[dict[str, Any]]:
        """Return safe operational actions for the capability panel."""
        return [
            {
                "id": "clear_cache",
                "label": "清空网页正文缓存",
                "icon": "trash-2",
                "tone": "neutral",
            }
        ]

    def _safe_values(self, settings: Settings) -> dict[str, Any]:
        return {
            "enabled": bool(settings.enabled),
            "timeout_sec": float(settings.timeout_sec),
            "default_max_chars": int(settings.default_max_chars),
            "cache_ttl_sec": int(settings.cache_ttl_sec),
            "tavily_fallback_enabled": bool(settings.tavily_fallback_enabled),
            "playwright_fallback_enabled": bool(settings.playwright_fallback_enabled),
            "suppress_redundant_builtin_fetch_tools": bool(
                settings.suppress_redundant_builtin_fetch_tools
            ),
        }

    def _sanitized_warnings(
        self,
        settings: Settings,
        *,
        proxy_configured: bool,
        proxy_valid: bool,
        proxy_is_socks: bool,
        playwright_available: bool,
    ) -> list[str]:
        """Build sanitized Chinese warnings guaranteed free of credentials or raw URLs."""
        warnings: list[str] = []
        if proxy_configured:
            if not proxy_valid:
                warnings.append(
                    "代理地址格式无效，请在插件完整配置页检查（仅支持 http/https/socks5）。"
                )
            elif proxy_is_socks and importlib.util.find_spec("socksio") is None:
                warnings.append(
                    "已配置 SOCKS 代理但当前环境未安装 socksio，代理请求可能会失败。"
                )

        if settings.tavily_fallback_enabled and not settings.tavily_api_keys:
            warnings.append(
                "已启用 Tavily Extract 兜底，但插件与核心配置中均未检测到可用凭据，兜底层将自动跳过。"
            )

        if settings.playwright_fallback_enabled and not playwright_available:
            warnings.append(
                "已启用无头浏览器 SPA 兜底，但当前 Python 环境未安装 playwright，Tier 3 将自动跳过。"
            )

        return warnings[:4]

    def get_status(self) -> dict[str, Any]:
        """Build ``companion.capability-status.v1`` snapshot with zero secret exposure."""
        settings: Settings = self._plugin.settings
        service = self._plugin.service
        terminated = bool(getattr(self._plugin, "_terminated", False))
        playwright_available = _fetcher_mod.is_playwright_package_available()
        proxy_configured, proxy_valid, proxy_is_socks = _inspect_proxy_status(
            settings.proxy_url
        )

        warnings = self._sanitized_warnings(
            settings,
            proxy_configured=proxy_configured,
            proxy_valid=proxy_valid,
            proxy_is_socks=proxy_is_socks,
            playwright_available=playwright_available,
        )

        # Active fetch tiers display (sanitized).
        tiers = ["直抓"]
        if settings.tavily_fallback_enabled and settings.tavily_api_keys:
            tiers.append("Tavily")
        if settings.playwright_fallback_enabled and playwright_available:
            tiers.append("Playwright")
        engine_value = " → ".join(tiers)

        if not proxy_configured:
            proxy_detail = "直连 / 跟随系统"
            proxy_badge = {"label": "代理分流: 直连模式", "tone": "neutral"}
        elif not proxy_valid:
            proxy_detail = "代理配置格式异常"
            proxy_badge = {"label": "代理分流: 配置异常", "tone": "warn"}
        elif settings.proxy_bypass_domains:
            proxy_detail = f"代理分流中（{len(settings.proxy_bypass_domains)} 条直连规则）"
            proxy_badge = {"label": "代理分流: 国内外分流", "tone": "ok"}
        else:
            proxy_detail = "全局代理模式"
            proxy_badge = {"label": "代理分流: 全局代理", "tone": "neutral"}

        # Cache KPI.
        cache_count = len(service.cache)
        cache_enabled = settings.cache_ttl_sec > 0 and settings.cache_max_entries > 0
        if cache_enabled:
            cache_value = f"{cache_count} / {settings.cache_max_entries} 篇"
            cache_detail = f"TTL {settings.cache_ttl_sec} 秒"
            cache_tone = "ok" if settings.enabled else "neutral"
        else:
            cache_value = "已关闭"
            cache_detail = "缓存 TTL 为 0 秒"
            cache_tone = "neutral"

        # Content budget KPI.
        budget_value = f"默认 {settings.default_max_chars} 字"
        budget_detail = f"硬上限 {settings.hard_max_chars} 字 · 超时 {settings.timeout_sec:g} 秒"

        # Redundant builtin fetch tool governance KPI.
        if settings.suppress_redundant_builtin_fetch_tools:
            dedup_value = "已隐藏内置重复抓页"
            dedup_detail = "保留联网搜索，统一由 web_fetch 读页"
            dedup_tone = "ok"
        else:
            dedup_value = "未启用隐藏"
            dedup_detail = "与内置读页工具并行共存"
            dedup_tone = "neutral"

        metrics = [
            {
                "label": "抓取引擎",
                "value": engine_value,
                "detail": proxy_detail,
                "tone": "warn" if (proxy_configured and not proxy_valid) else ("ok" if settings.enabled else "neutral"),
            },
            {
                "label": "正文缓存",
                "value": cache_value,
                "detail": cache_detail,
                "tone": cache_tone,
            },
            {
                "label": "正文预算",
                "value": budget_value,
                "detail": budget_detail,
                "tone": "neutral",
            },
            {
                "label": "重复工具治理",
                "value": dedup_value,
                "detail": dedup_detail,
                "tone": dedup_tone,
            },
        ]

        # Read-only security & feature posture badges (zero secrets, zero raw allowlists).
        if settings.tavily_api_keys:
            source_label = "独立配置" if settings.tavily_key_source == "plugin" else "复用核心"
            if settings.tavily_fallback_enabled:
                tavily_badge = {"label": f"Tavily 兜底: 已配（{source_label}）", "tone": "ok"}
            else:
                tavily_badge = {"label": f"Tavily 兜底: 已配但关闭", "tone": "neutral"}
        else:
            if settings.tavily_fallback_enabled:
                tavily_badge = {"label": "Tavily 兜底: 未配", "tone": "warn"}
            else:
                tavily_badge = {"label": "Tavily 兜底: 未配（关闭）", "tone": "neutral"}

        if settings.playwright_fallback_enabled and playwright_available:
            pw_badge = {"label": "SPA 渲染: 已就绪", "tone": "ok"}
        elif settings.playwright_fallback_enabled:
            pw_badge = {"label": "SPA 渲染: 缺少依赖", "tone": "warn"}
        else:
            pw_badge = {"label": "SPA 渲染: 未启用", "tone": "neutral"}

        ssrf_label = (
            "SSRF 拦截: 已开启（TUN 兼容）"
            if settings.allow_tun_fake_ip
            else "SSRF 拦截: 已开启"
        )
        badges: list[dict[str, str]] = [
            {"label": ssrf_label, "tone": "ok"},
            proxy_badge,
            tavily_badge,
            pw_badge,
        ]
        if settings.allowed_domains or settings.blocked_domains:
            badges.append(
                {
                    "label": (
                        f"域名策略: 白名单 {len(settings.allowed_domains)} / "
                        f"黑名单 {len(settings.blocked_domains)}"
                    ),
                    "tone": "neutral",
                }
            )

        if terminated:
            state = "unavailable"
            state_label = "已停止"
            summary = "网页正文抓取插件已停止运行。"
        elif not settings.enabled:
            state = "disabled"
            state_label = "已停用"
            summary = "插件已在配置中停用，工具与宿主网页正文服务均已暂停。"
        elif warnings:
            state = "degraded"
            state_label = "部分降级"
            summary = f"直抓通道可用，存在 {len(warnings)} 项配置提醒，缺失兜底层将自动跳过。"
        else:
            state = "ready"
            state_label = "运行中"
            summary = f"当前启用 {engine_value}（{proxy_detail}），支持防 SSRF 与无损分页缓存。"

        values = self._safe_values(settings)
        return {
            "schema": CAPABILITY_STATUS_SCHEMA,
            "state": state,
            "state_label": state_label,
            "summary": summary[:160],
            "version": _read_plugin_version(),
            "metrics": metrics,
            "badges": badges[:6],
            "warnings": warnings,
            "values": values,
            "revision": _compute_values_revision(values),
        }

    def _validate_changes(
        self, changes: Mapping[str, Any]
    ) -> tuple[dict[str, Any], str | None, str | None]:
        """Strictly validate changes against the 7 allowed runtime settings."""
        if not isinstance(changes, Mapping):
            return {}, "invalid_changes", "配置变更格式无效，应为键值对字典。"

        forbidden = sorted(key for key in changes if key not in SAFE_SETTING_KEYS)
        if forbidden:
            return (
                {},
                "forbidden_setting",
                f"不允许通过快捷面板修改以下配置项：{', '.join(forbidden)}",
            )

        validated: dict[str, Any] = {}
        bool_keys = {
            "enabled",
            "tavily_fallback_enabled",
            "playwright_fallback_enabled",
            "suppress_redundant_builtin_fetch_tools",
        }
        int_bounds: dict[str, tuple[int, int]] = {
            "default_max_chars": (1000, 30000),
            "cache_ttl_sec": (0, 3600),
        }

        for key, raw_val in changes.items():
            if key in bool_keys:
                if not isinstance(raw_val, bool):
                    return {}, "invalid_value", f"配置项 {key} 必须为布尔值。"
                validated[key] = raw_val
            elif key == "timeout_sec":
                if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
                    return {}, "invalid_value", "timeout_sec 必须为数值（5–60 秒）。"
                num = float(raw_val)
                if not math.isfinite(num) or num < 5.0 or num > 60.0:
                    return {}, "invalid_value", "timeout_sec 必须在 5 到 60 秒之间。"
                validated[key] = num
            elif key in int_bounds:
                low, high = int_bounds[key]
                if isinstance(raw_val, bool):
                    return {}, "invalid_value", f"{key} 必须为整数（{low}–{high}）。"
                if isinstance(raw_val, int):
                    int_val = raw_val
                elif isinstance(raw_val, float) and math.isfinite(raw_val) and raw_val.is_integer():
                    int_val = int(raw_val)
                else:
                    return {}, "invalid_value", f"{key} 必须为整数（{low}–{high}）。"
                if int_val < low or int_val > high:
                    return {}, "invalid_value", f"{key} 必须在 {low} 到 {high} 之间。"
                validated[key] = int_val

        return validated, None, None

    async def update_settings(self, changes: Mapping[str, Any]) -> dict[str, Any]:
        """Validate, persist, and hot-reload safe runtime parameters."""
        if getattr(self._plugin, "_terminated", False):
            return {
                "ok": False,
                "error": "plugin_terminated",
                "message": "插件已停止，无法更新配置。",
            }

        validated, err_code, err_msg = self._validate_changes(changes)
        if err_code is not None:
            return {"ok": False, "error": err_code, "message": err_msg or "参数校验失败。"}

        if not validated:
            status = self.get_status()
            return {
                "ok": True,
                "applied": {},
                "values": status["values"],
                "revision": status["revision"],
                "message": "未检测到需要更新的配置项。",
            }

        # Keep default_max_chars consistent with hard_max_chars ceiling.
        clamped_note = ""
        current_hard_max = int(self._plugin.settings.hard_max_chars)
        if (
            "default_max_chars" in validated
            and current_hard_max >= 1000
            and validated["default_max_chars"] > current_hard_max
        ):
            validated["default_max_chars"] = current_hard_max
            clamped_note = f"（单页上限已按硬上限对齐为 {current_hard_max} 字）"

        config_obj = getattr(self._plugin, "config", None)
        if config_obj is None:
            config_obj = {}
            self._plugin.config = config_obj

        sentinel = object()
        previous: dict[str, Any] = {
            key: config_obj.get(key, sentinel) if isinstance(config_obj, Mapping) else sentinel
            for key in validated
        }

        try:
            for key, val in validated.items():
                config_obj[key] = val
            save_fn = getattr(config_obj, "save_config", None)
            if callable(save_fn):
                await asyncio.to_thread(save_fn)
        except Exception as exc:  # noqa: BLE001
            # Roll back mutated keys so memory stays consistent with disk.
            for key, prev_val in previous.items():
                try:
                    if prev_val is sentinel:
                        if key in config_obj:
                            del config_obj[key]
                    else:
                        config_obj[key] = prev_val
                except Exception:  # noqa: BLE001
                    pass
            self._logger.warning("[web_fetch] 保存快捷配置失败：%r", exc)
            return {
                "ok": False,
                "error": "save_failed",
                "message": f"保存配置失败（{type(exc).__name__}）。",
            }

        # Hot-refresh runtime Settings, WebFetchService, and registered tool state.
        refresh = getattr(self._plugin, "apply_runtime_settings", None)
        if callable(refresh):
            res = refresh()
            if asyncio.iscoroutine(res):
                await res

        status = self.get_status()
        return {
            "ok": True,
            "applied": dict(validated),
            "values": status["values"],
            "revision": status["revision"],
            "status": status,
            "message": f"配置已保存并热更新生效{clamped_note}。",
        }

    async def run_action(self, action_id: str) -> dict[str, Any]:
        """Execute a bounded safe operational action declared in ``actions``."""
        if getattr(self._plugin, "_terminated", False):
            return {
                "ok": False,
                "error": "plugin_terminated",
                "message": "插件已停止，无法执行操作。",
            }

        normalized = str(action_id or "").strip()
        if normalized == "clear_cache":
            cache = self._plugin.service.cache
            cleared = len(cache)
            cache.clear()
            msg = (
                f"已清空网页正文缓存（共释放 {cleared} 篇）。"
                if cleared > 0
                else "当前网页正文缓存已为空。"
            )
            return {
                "ok": True,
                "action_id": "clear_cache",
                "cleared": cleared,
                "message": msg,
            }

        return {
            "ok": False,
            "error": "unknown_action",
            "message": f"不支持的运维动作：{normalized or '<empty>'}",
        }

    # ------------------------------------------------------------------
    # Service Provider: web.fetch_article
    # ------------------------------------------------------------------

    async def fetch_article(self, request: Mapping[str, Any]) -> dict[str, Any]:
        """CEP v2 ``web.fetch_article`` provider backed by ``WebFetchService``.

        Always enforces ``render_js=False``, clamps ``max_chars`` and
        ``timeout_seconds``, and preserves ``blocked`` / ``challenge`` hard-stop
        statuses so the host NEVER bypasses SSRF or anti-bot guardrails.
        """
        if getattr(self._plugin, "_terminated", False) or not self._plugin.settings.enabled:
            return {
                "ok": False,
                "status": "error",
                "title": "",
                "content": "",
                "final_url": "",
                "source_tier": "",
                "from_cache": False,
                "reason": "plugin_disabled",
            }

        if not isinstance(request, Mapping):
            return {
                "ok": False,
                "status": "error",
                "title": "",
                "content": "",
                "final_url": "",
                "source_tier": "",
                "from_cache": False,
                "reason": "invalid_request",
            }

        url = str(request.get("url") or "").strip()
        if not url:
            return {
                "ok": False,
                "status": "error",
                "title": "",
                "content": "",
                "final_url": "",
                "source_tier": "",
                "from_cache": False,
                "reason": "empty_url",
            }

        settings: Settings = self._plugin.settings
        max_chars_cap = min(
            max(SERVICE_MIN_MAX_CHARS, int(settings.hard_max_chars)),
            SERVICE_HARD_MAX_CHARS_CAP,
        )
        effective_max_chars = _parse_bounded_int_param(
            request.get("max_chars"),
            default=min(int(settings.default_max_chars), max_chars_cap),
            minimum=SERVICE_MIN_MAX_CHARS,
            maximum=max_chars_cap,
        )
        effective_timeout = _parse_bounded_float_param(
            request.get("timeout_seconds"),
            default=min(float(settings.timeout_sec), SERVICE_MAX_TIMEOUT_SEC),
            minimum=SERVICE_MIN_TIMEOUT_SEC,
            maximum=SERVICE_MAX_TIMEOUT_SEC,
        )

        try:
            doc, from_cache = await asyncio.wait_for(
                self._plugin.service.fetch_document(url, render_js=False),
                timeout=effective_timeout,
            )
        except SecurityBlockedError as exc:
            return {
                "ok": False,
                "status": "blocked",
                "title": "",
                "content": "",
                "final_url": exc.url or url,
                "source_tier": "",
                "from_cache": False,
                "reason": exc.reason_code or "security_blocked",
            }
        except ChallengeBlockedError as exc:
            return {
                "ok": False,
                "status": "challenge",
                "title": "",
                "content": "",
                "final_url": exc.url or url,
                "source_tier": "",
                "from_cache": False,
                "reason": exc.challenge_type or "challenge",
            }
        except UnsupportedContentError as exc:
            return {
                "ok": False,
                "status": "unsupported",
                "title": "",
                "content": "",
                "final_url": exc.url or url,
                "source_tier": "",
                "from_cache": False,
                "reason": exc.content_type or "unsupported_content",
            }
        except asyncio.TimeoutError:
            return {
                "ok": False,
                "status": "error",
                "title": "",
                "content": "",
                "final_url": url,
                "source_tier": "",
                "from_cache": False,
                "reason": "timeout",
            }
        except (FetchFailedError, WebFetchError) as exc:
            return {
                "ok": False,
                "status": "error",
                "title": "",
                "content": "",
                "final_url": exc.url or url,
                "source_tier": "",
                "from_cache": False,
                "reason": str(exc.user_message or type(exc).__name__)[:200],
            }
        except Exception as exc:  # noqa: BLE001
            self._logger.debug("[web_fetch] CEP fetch_article 异常：%r", exc)
            return {
                "ok": False,
                "status": "error",
                "title": "",
                "content": "",
                "final_url": url,
                "source_tier": "",
                "from_cache": False,
                "reason": type(exc).__name__,
            }

        effective_offset = _parse_bounded_int_param(
            request.get("offset"),
            default=0,
            minimum=0,
            maximum=10_000_000,
        )
        page = slice_content(
            doc.content,
            offset=effective_offset,
            max_chars=effective_max_chars,
        )
        content = page.text.strip()
        title = str(doc.title or "").strip()
        final_url = str(doc.final_url or url).strip()
        source_tier = str(doc.source_tier or "").strip()

        if content:
            return {
                "ok": True,
                "status": "full",
                "title": title,
                "content": content,
                "final_url": final_url,
                "source_tier": source_tier,
                "from_cache": bool(from_cache),
                "offset": page.start_index,
                "total_chars": page.total_chars,
                "has_more": page.has_more,
                "next_offset": page.next_offset,
                "reason": "",
            }
        if title:
            return {
                "ok": True,
                "status": "title_only",
                "title": title,
                "content": "",
                "final_url": final_url,
                "source_tier": source_tier,
                "from_cache": bool(from_cache),
                "offset": page.start_index,
                "total_chars": page.total_chars,
                "has_more": page.has_more,
                "next_offset": page.next_offset,
                "reason": "empty_content",
            }
        return {
            "ok": False,
            "status": "error",
            "title": "",
            "content": "",
            "final_url": final_url,
            "source_tier": source_tier,
            "from_cache": bool(from_cache),
            "reason": "empty_content",
        }
