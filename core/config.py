"""Typed configuration parsing, clamping, and validation."""

from __future__ import annotations

import importlib.util
import math
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

DEFAULT_PROXY_BYPASS_DOMAINS: tuple[str, ...] = (
    ".cn",
    "bilibili.com",
    "douban.com",
    "zhihu.com",
    "baidu.com",
    "qq.com",
    "163.com",
    "weibo.com",
    "gitee.com",
    "csdn.net",
    "juejin.cn",
)

_TRUE_TOKENS = frozenset({"1", "true", "yes", "on"})
_FALSE_TOKENS = frozenset({"0", "false", "no", "off"})
_ALLOWED_PROXY_SCHEMES = frozenset({"http", "https", "socks5", "socks5h"})


def parse_bool(value: Any, default: bool) -> bool:
    """Parse a boolean setting strictly without falling for ``bool('false')``."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        token = value.strip().lower()
        if token in _TRUE_TOKENS:
            return True
        if token in _FALSE_TOKENS:
            return False
    return default


def parse_float(value: Any, default: float, *, minimum: float, maximum: float) -> float:
    """Parse and clamp a float setting."""
    if isinstance(value, bool) or value is None:
        return default
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(parsed):
        return default
    return max(minimum, min(maximum, parsed))


def parse_int(value: Any, default: int, *, minimum: int, maximum: int) -> int:
    """Parse and clamp an integer setting."""
    if isinstance(value, bool) or value is None:
        return default
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(parsed):
        return default
    return max(minimum, min(maximum, int(parsed)))


def parse_domain_list(value: Any, default: tuple[str, ...] = ()) -> tuple[str, ...]:
    """Normalize a domain list from JSON array or comma/newline-separated string."""
    if value is None:
        return default
    if isinstance(value, str):
        raw_items = value.replace("\r", "\n").replace(",", "\n").split("\n")
    elif isinstance(value, (list, tuple, set)):
        raw_items = [str(item) for item in value if item is not None]
    else:
        return default

    seen: set[str] = set()
    cleaned: list[str] = []
    for item in raw_items:
        token = item.strip().lower()
        if not token or token in seen:
            continue
        seen.add(token)
        cleaned.append(token)
    return tuple(cleaned)


def extract_host_tavily_keys(host_config: Any) -> tuple[str, ...]:
    """Safely extract ``provider_settings.websearch_tavily_key`` from AstrBot config."""
    if not isinstance(host_config, Mapping):
        return ()
    provider_settings = host_config.get("provider_settings")
    if not isinstance(provider_settings, Mapping):
        return ()
    raw_keys = provider_settings.get("websearch_tavily_key")
    if isinstance(raw_keys, str):
        key = raw_keys.strip()
        return (key,) if key else ()
    if isinstance(raw_keys, (list, tuple)):
        keys: list[str] = []
        seen: set[str] = set()
        for item in raw_keys:
            if not isinstance(item, str):
                continue
            key = item.strip()
            if key and key not in seen:
                seen.add(key)
                keys.append(key)
        return tuple(keys)
    return ()


@dataclass(frozen=True)
class Settings:
    """Validated, immutable runtime configuration for the web fetch service."""

    enabled: bool = True
    proxy_url: str = ""
    allow_tun_fake_ip: bool = False
    proxy_bypass_domains: tuple[str, ...] = DEFAULT_PROXY_BYPASS_DOMAINS
    timeout_sec: float = 15.0
    stream_timeout_sec: float = 0.0
    default_max_chars: int = 8000
    hard_max_chars: int = 24000
    max_download_bytes: int = 5 * 1024 * 1024
    cache_ttl_sec: int = 600
    cache_max_entries: int = 64
    tavily_fallback_enabled: bool = True
    tavily_api_keys: tuple[str, ...] = field(default=(), repr=False)
    tavily_key_source: str = "none"
    playwright_fallback_enabled: bool = False
    playwright_timeout_sec: float = 20.0
    allowed_domains: tuple[str, ...] = ()
    blocked_domains: tuple[str, ...] = ()
    suppress_redundant_builtin_fetch_tools: bool = False
    max_redirects: int = 5
    min_content_chars: int = 160
    playwright_max_concurrency: int = 2


def parse_settings(
    raw_config: Mapping[str, Any] | None = None,
    *,
    host_config: Any = None,
) -> Settings:
    """Parse plugin config dict + optional AstrBot host config into ``Settings``."""
    cfg = raw_config if isinstance(raw_config, Mapping) else {}

    enabled = parse_bool(cfg.get("enabled"), True)

    raw_proxy = cfg.get("proxy_url", "")
    proxy_url = raw_proxy.strip() if isinstance(raw_proxy, str) else ""
    allow_tun_fake_ip = parse_bool(cfg.get("allow_tun_fake_ip"), False)

    if "proxy_bypass_domains" in cfg:
        proxy_bypass_domains = parse_domain_list(cfg.get("proxy_bypass_domains"), ())
    else:
        proxy_bypass_domains = DEFAULT_PROXY_BYPASS_DOMAINS

    timeout_sec = parse_float(cfg.get("timeout_sec"), 15.0, minimum=2.0, maximum=120.0)
    hard_max_chars = parse_int(
        cfg.get("hard_max_chars"), 24000, minimum=1000, maximum=100000
    )
    default_max_chars = parse_int(
        cfg.get("default_max_chars"), 8000, minimum=500, maximum=hard_max_chars
    )

    max_download_mb = parse_float(
        cfg.get("max_download_mb"), 5.0, minimum=0.5, maximum=50.0
    )
    max_download_bytes = int(max_download_mb * 1024 * 1024)

    cache_ttl_sec = parse_int(cfg.get("cache_ttl_sec"), 600, minimum=0, maximum=86400)
    cache_max_entries = parse_int(
        cfg.get("cache_max_entries"), 64, minimum=0, maximum=512
    )

    tavily_fallback_enabled = parse_bool(cfg.get("tavily_fallback_enabled"), True)
    explicit_key = cfg.get("tavily_api_key", "")
    explicit_key_str = explicit_key.strip() if isinstance(explicit_key, str) else ""

    if explicit_key_str:
        tavily_api_keys = (explicit_key_str,)
        tavily_key_source = "plugin"
    else:
        host_keys = extract_host_tavily_keys(host_config)
        if host_keys:
            tavily_api_keys = host_keys
            tavily_key_source = "astrbot_core"
        else:
            tavily_api_keys = ()
            tavily_key_source = "none"

    playwright_fallback_enabled = parse_bool(
        cfg.get("playwright_fallback_enabled"), False
    )
    playwright_timeout_sec = parse_float(
        cfg.get("playwright_timeout_sec"), 20.0, minimum=5.0, maximum=90.0
    )

    allowed_domains = parse_domain_list(cfg.get("allowed_domains"), ())
    blocked_domains = parse_domain_list(cfg.get("blocked_domains"), ())
    suppress_redundant_builtin_fetch_tools = parse_bool(
        cfg.get("suppress_redundant_builtin_fetch_tools"), False
    )

    return Settings(
        enabled=enabled,
        proxy_url=proxy_url,
        allow_tun_fake_ip=allow_tun_fake_ip,
        proxy_bypass_domains=proxy_bypass_domains,
        timeout_sec=timeout_sec,
        default_max_chars=default_max_chars,
        hard_max_chars=hard_max_chars,
        max_download_bytes=max_download_bytes,
        cache_ttl_sec=cache_ttl_sec,
        cache_max_entries=cache_max_entries,
        tavily_fallback_enabled=tavily_fallback_enabled,
        tavily_api_keys=tavily_api_keys,
        tavily_key_source=tavily_key_source,
        playwright_fallback_enabled=playwright_fallback_enabled,
        playwright_timeout_sec=playwright_timeout_sec,
        allowed_domains=allowed_domains,
        blocked_domains=blocked_domains,
        suppress_redundant_builtin_fetch_tools=suppress_redundant_builtin_fetch_tools,
    )


def validate_settings(settings: Settings) -> list[str]:
    """Return non-fatal Chinese configuration warnings for startup diagnostics."""
    warnings: list[str] = []

    if settings.proxy_url:
        parsed = urlsplit(settings.proxy_url)
        if parsed.scheme.lower() not in _ALLOWED_PROXY_SCHEMES or not parsed.hostname:
            warnings.append(
                f"proxy_url={settings.proxy_url!r} 格式无效，仅支持 http/https/socks5 代理地址。"
            )
        elif parsed.scheme.lower().startswith("socks") and not importlib.util.find_spec(
            "socksio"
        ):
            warnings.append(
                "配置了 SOCKS 代理但当前环境未安装 socksio，SOCKS 代理请求可能会失败。"
            )

    if settings.tavily_fallback_enabled and not settings.tavily_api_keys:
        warnings.append(
            "已启用 Tavily Extract 兜底，但插件配置与 AstrBot 核心配置中均未找到 Tavily API Key，兜底层将自动跳过。"
        )

    if settings.playwright_fallback_enabled and not importlib.util.find_spec(
        "playwright"
    ):
        warnings.append(
            "已启用无头浏览器 SPA 兜底，但当前 Python 环境未安装 playwright，Tier 3 将自动跳过。"
        )

    return warnings
