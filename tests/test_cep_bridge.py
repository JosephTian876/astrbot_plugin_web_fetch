"""Comprehensive pytest suite for the standalone CEP v2 bridge of astrbot_plugin_web_fetch."""

from __future__ import annotations

import ast
import asyncio
import json
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from cep_bridge import (
    CAPABILITY_PANEL_PROTOCOL,
    CAPABILITY_STATUS_SCHEMA,
    COMPANION_PLUGIN_ID,
    FORBIDDEN_SETTING_KEYS,
    PANEL_ID,
    PLUGIN_ID,
    PROVIDER_ID,
    SAFE_SETTING_KEYS,
    SERVICE_PROVIDER_PROTOCOL,
    SERVICE_TYPE_WEB_FETCH,
    WebFetchCepBridge,
    find_companion_extension_api,
)
from core.config import Settings, parse_settings
from core.fetcher import PlaywrightResult, WebFetchService

PLUGIN_ROOT = Path(__file__).resolve().parent.parent


async def _public_dns(host: str, port: int) -> list[str]:
    return ["93.184.216.34"]


class _PersistableConfig(dict):
    """Dict-like stand-in for AstrBotConfig with save_config() tracking."""

    def __init__(self, *args: Any, fail_on_save: bool = False, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.save_count: int = 0
        self.fail_on_save: bool = fail_on_save

    def save_config(self) -> None:
        if self.fail_on_save:
            raise OSError("disk full")
        self.save_count += 1


class _FakeCompanionApiV2:
    """Duck-typed fake of private_companion's CEP v2 extension_api."""

    def __init__(
        self,
        *,
        support_panels: bool = True,
        support_services: bool = True,
        panel_protocol: str = CAPABILITY_PANEL_PROTOCOL,
        service_protocol: str = SERVICE_PROVIDER_PROTOCOL,
        raise_on_unregister: bool = False,
    ) -> None:
        self._support_panels = support_panels
        self._support_services = support_services
        self._panel_protocol = panel_protocol
        self._service_protocol = service_protocol
        self._raise_on_unregister = raise_on_unregister
        self.panels: dict[str, dict[str, Any]] = {}
        self.services: dict[str, dict[str, Any]] = {}
        self.unregistered_panels: list[str] = []
        self.unregistered_services: list[str] = []
        self._seq = 0

    def capabilities(self) -> dict[str, Any]:
        protocols: dict[str, str] = {"cep": "cep.v2"}
        primitives: list[str] = ["register_extension"]
        if self._support_panels:
            protocols["capability_panels"] = self._panel_protocol
            primitives.extend(["register_capability_panel", "unregister_capability_panel"])
        if self._support_services:
            protocols["service_providers"] = self._service_protocol
            primitives.extend(["register_service_provider", "unregister_service_provider"])
        return {
            "cep": "cep.v2",
            "protocols": protocols,
            "cep_v2_primitives": primitives,
        }

    def register_capability_panel(self, panel_id: str, **kwargs: Any) -> str:
        if not self._support_panels:
            raise AttributeError("register_capability_panel unsupported")
        self._seq += 1
        token = f"panel-tok-{self._seq}"
        self.panels[token] = {"panel_id": panel_id, **kwargs}
        return token

    def unregister_capability_panel(self, token: str) -> bool:
        if self._raise_on_unregister:
            raise RuntimeError("host already torn down")
        self.unregistered_panels.append(token)
        return self.panels.pop(token, None) is not None

    def register_service_provider(
        self, service_type: str, provider_id: str, **kwargs: Any
    ) -> str:
        if not self._support_services:
            raise AttributeError("register_service_provider unsupported")
        self._seq += 1
        token = f"svc-tok-{self._seq}"
        self.services[token] = {
            "service_type": service_type,
            "provider_id": provider_id,
            **kwargs,
        }
        return token

    def unregister_service_provider(self, token: str) -> bool:
        if self._raise_on_unregister:
            raise RuntimeError("host already torn down")
        self.unregistered_services.append(token)
        return self.services.pop(token, None) is not None


class _FakeLegacyCompanionApi:
    """Older private_companion extension_api lacking CEP v2 capability/service primitives."""

    def capabilities(self) -> dict[str, Any]:
        return {
            "cep": "cep.v2",
            "protocols": {"cep": "cep.v2", "external_memory": "companion.external-memory.v1"},
            "cep_v2_primitives": ["register_extension", "context_providers"],
        }


def _make_companion_star(api: Any, *, activated: bool = True, root_dir: str = COMPANION_PLUGIN_ID) -> Any:
    return SimpleNamespace(
        root_dir_name=root_dir,
        name=root_dir,
        activated=activated,
        star_cls=SimpleNamespace(extension_api=api),
    )


class _StandalonePluginStub:
    """Framework-free stand-in mirroring WebFetchPlugin attributes & hot-refresh."""

    def __init__(
        self,
        config: dict[str, Any] | None = None,
        *,
        host_config: dict[str, Any] | None = None,
        direct_client: httpx.AsyncClient | None = None,
        playwright_runner: Any = None,
    ) -> None:
        self.config = config if config is not None else _PersistableConfig()
        self._host_config = host_config
        self._terminated = False
        self.settings: Settings = parse_settings(self.config, host_config=host_config)
        self.service: WebFetchService = WebFetchService(
            self.settings,
            dns_resolver=_public_dns,
            direct_client=direct_client,
            playwright_runner=playwright_runner,
        )
        self.reload_count = 0

    async def apply_runtime_settings(self) -> Settings:
        old_service = self.service
        self.settings = parse_settings(self.config, host_config=self._host_config)
        direct_client = None if old_service._owns_direct_client else old_service._direct_client
        self.service = WebFetchService(
            self.settings,
            dns_resolver=old_service._dns_resolver,
            direct_client=direct_client,
            playwright_runner=old_service._playwright_runner,
            clock=old_service._clock,
        )
        self.reload_count += 1
        await old_service.aclose()
        return self.settings


# ---------------------------------------------------------------------------
# 1. Architectural Hygiene: MIT-Safe Zero-Import Boundary
# ---------------------------------------------------------------------------


def test_cep_bridge_and_core_have_zero_forbidden_imports() -> None:
    """Verify MIT-safe boundary: ZERO companion imports; ZERO astrbot imports outside main.py."""
    checked_files = [
        PLUGIN_ROOT / "cep_bridge.py",
        *sorted((PLUGIN_ROOT / "core").glob("*.py")),
    ]
    for file_path in checked_files:
        tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith("astrbot_plugin_private_companion"), file_path
                    assert not alias.name.startswith("astrbot"), file_path
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                assert not mod.startswith("astrbot_plugin_private_companion"), file_path
                assert not mod.startswith("astrbot"), file_path

    # main.py may import astrbot, but MUST NEVER import private_companion internals.
    main_tree = ast.parse((PLUGIN_ROOT / "main.py").read_text(encoding="utf-8"))
    for node in ast.walk(main_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert "private_companion" not in alias.name
        elif isinstance(node, ast.ImportFrom):
            assert "private_companion" not in (node.module or "")


# ---------------------------------------------------------------------------
# 2. Standalone No-Op & Legacy Host Degradation
# ---------------------------------------------------------------------------


async def test_standalone_noop_when_companion_absent_inactive_or_legacy() -> None:
    stub = _StandalonePluginStub()
    bridge = WebFetchCepBridge(stub)

    # Absent context / empty stars -> silent no-op.
    assert find_companion_extension_api(None) is None
    assert bridge.attach_from_context(SimpleNamespace(get_all_stars=lambda: [])) is False
    assert bridge.is_attached is False

    # Inactive private_companion star -> ignored.
    api_v2 = _FakeCompanionApiV2()
    ctx_inactive = SimpleNamespace(
        get_all_stars=lambda: [_make_companion_star(api_v2, activated=False)]
    )
    assert find_companion_extension_api(ctx_inactive) is None
    assert bridge.attach_from_context(ctx_inactive) is False
    assert not api_v2.panels and not api_v2.services

    # Older private_companion without capability/service primitives -> silent no-op.
    legacy_api = _FakeLegacyCompanionApi()
    ctx_legacy = SimpleNamespace(
        get_all_stars=lambda: [_make_companion_star(legacy_api, activated=True)]
    )
    assert find_companion_extension_api(ctx_legacy) is legacy_api
    assert bridge.attach_from_context(ctx_legacy) is False
    assert bridge.is_attached is False

    # Incompatible protocol versions -> silent no-op.
    future_api = _FakeCompanionApiV2(
        panel_protocol="companion.capability-panel.v99",
        service_protocol="companion.service-provider.v99",
    )
    assert bridge.attach(future_api) is False
    assert bridge.is_attached is False

    await stub.service.aclose()


# ---------------------------------------------------------------------------
# 3. Cold-Load, on_companion_cep_ready Hot-Reload Re-Attach & terminate() Cleanup
# ---------------------------------------------------------------------------


async def test_cold_load_on_ready_reattach_and_terminate_cleanup() -> None:
    stub = _StandalonePluginStub(_PersistableConfig(enabled=True))
    bridge = WebFetchCepBridge(stub)

    # Cold-load discovery via context.get_all_stars().
    api1 = _FakeCompanionApiV2()
    ctx = SimpleNamespace(get_all_stars=lambda: [_make_companion_star(api1, activated=True)])
    assert bridge.attach_from_context(ctx) is True
    assert bridge.is_attached is True
    assert len(api1.panels) == 1
    assert len(api1.services) == 1

    panel_spec = next(iter(api1.panels.values()))
    assert panel_spec["panel_id"] == PANEL_ID
    assert panel_spec["plugin_id"] == PLUGIN_ID
    assert panel_spec["plugin"] is stub
    assert panel_spec["slot"] == "understanding.web"
    assert panel_spec["secondary_slots"] == ("models.search",)
    assert panel_spec["title"] == "网页正文抓取"
    assert panel_spec["subtitle"] == "三层高可用抓取 · 代理分流 · 缓存分页"
    assert panel_spec["icon"] == "globe"
    assert panel_spec["priority"] == 60
    assert panel_spec["service_types"] == (SERVICE_TYPE_WEB_FETCH,)
    assert panel_spec["config_route"] == "/#/extension/plugins"
    assert panel_spec["is_active"]() is True

    svc_spec = next(iter(api1.services.values()))
    assert svc_spec["service_type"] == SERVICE_TYPE_WEB_FETCH
    assert svc_spec["provider_id"] == PROVIDER_ID
    assert svc_spec["plugin_id"] == PLUGIN_ID
    assert svc_spec["plugin"] is stub
    assert svc_spec["priority"] == 60
    assert svc_spec["is_active"]() is True

    # Idempotent re-attach to the exact same API instance does not duplicate registrations.
    first_panel_tok = bridge.panel_token
    first_svc_tok = bridge.service_token
    assert bridge.attach(api1) is True
    assert bridge.panel_token == first_panel_tok
    assert bridge.service_token == first_svc_tok
    assert len(api1.panels) == 1 and len(api1.services) == 1

    # Host hot-reload provides a fresh extension_api instance: old tokens cleanly detached,
    # new tokens registered cleanly on api2.
    api2 = _FakeCompanionApiV2()
    assert bridge.attach(api2) is True
    assert first_panel_tok in api1.unregistered_panels
    assert first_svc_tok in api1.unregistered_services
    assert len(api1.panels) == 0 and len(api1.services) == 0
    assert len(api2.panels) == 1 and len(api2.services) == 1

    # Detach cleanly unregisters both panel & service tokens.
    second_panel_tok = bridge.panel_token
    second_svc_tok = bridge.service_token
    bridge.detach()
    assert bridge.is_attached is False
    assert second_panel_tok in api2.unregistered_panels
    assert second_svc_tok in api2.unregistered_services
    assert len(api2.panels) == 0 and len(api2.services) == 0

    # Terminated plugin refuses subsequent re-attach and reports inactive.
    stub._terminated = True
    assert bridge.is_panel_active() is False
    assert bridge.is_service_active() is False
    assert bridge.attach(api2) is False
    assert len(api2.panels) == 0 and len(api2.services) == 0

    await stub.service.aclose()


async def test_detach_ignores_host_unregister_errors() -> None:
    stub = _StandalonePluginStub()
    bridge = WebFetchCepBridge(stub)
    flaky_api = _FakeCompanionApiV2(raise_on_unregister=True)
    assert bridge.attach(flaky_api) is True
    # Must not raise even if host raises during unregister.
    bridge.detach()
    assert bridge.is_attached is False
    await stub.service.aclose()


# ---------------------------------------------------------------------------
# 4. Zero-Secret Status Sanitization & Live KPIs
# ---------------------------------------------------------------------------


async def test_status_sanitization_leaks_zero_secrets_and_reports_four_kpis(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("core.fetcher.is_playwright_package_available", lambda: False)

    secret_cfg = _PersistableConfig(
        enabled=True,
        proxy_url="http://alice:SuperSecretProxyPass999@127.0.0.1:7890",
        proxy_bypass_domains=[".cn", "secret-bypass-internal.example"],
        tavily_fallback_enabled=True,
        tavily_api_key="tvly-SUPER-SECRET-TOKEN-987654321",
        playwright_fallback_enabled=False,
        allowed_domains=["secret-allow.corp.example"],
        blocked_domains=["secret-block.corp.example"],
        default_max_chars=9000,
        hard_max_chars=24000,
        cache_ttl_sec=600,
        cache_max_entries=64,
        suppress_redundant_builtin_fetch_tools=True,
    )
    stub = _StandalonePluginStub(secret_cfg)
    bridge = WebFetchCepBridge(stub)

    status = bridge.get_status()
    schema = bridge.build_settings_schema()
    actions = bridge.build_actions()

    # Check protocol shape & KPIs.
    assert status["schema"] == CAPABILITY_STATUS_SCHEMA
    assert status["state"] == "ready"
    assert status["state_label"] == "运行中"
    assert status["version"]
    assert len(status["metrics"]) == 4
    metric_labels = [m["label"] for m in status["metrics"]]
    assert metric_labels == ["抓取引擎", "正文缓存", "正文预算", "重复工具治理"]
    assert "直抓 → Tavily" in status["metrics"][0]["value"]
    assert "代理分流中" in status["metrics"][0]["detail"]
    assert status["metrics"][1]["value"] == "0 / 64 篇"
    assert "TTL 600 秒" in status["metrics"][1]["detail"]
    assert "9000" in status["metrics"][2]["value"]
    assert "已隐藏内置重复抓页" in status["metrics"][3]["value"]

    # Read-only security badges present.
    badge_text = " | ".join(b["label"] for b in status["badges"])
    assert "SSRF 拦截: 已开启" in badge_text
    assert "代理分流: 国内外分流" in badge_text
    assert "Tavily 兜底: 已配" in badge_text

    # Safe values contain ONLY the 7 whitelisted keys.
    assert set(status["values"].keys()) == SAFE_SETTING_KEYS
    assert isinstance(status["revision"], str) and len(status["revision"]) == 16

    # ZERO secrets, credentials, raw proxy host/port, raw API keys, or raw domain lists!
    serialized = json.dumps(
        {"status": status, "schema": schema, "actions": actions},
        ensure_ascii=False,
    )
    for forbidden_secret in (
        "SuperSecretProxyPass999",
        "alice",
        "127.0.0.1:7890",
        "tvly-SUPER-SECRET-TOKEN-987654321",
        "secret-allow.corp.example",
        "secret-block.corp.example",
        "secret-bypass-internal.example",
    ):
        assert forbidden_secret not in serialized

    # Malformed proxy URL containing embedded credentials MUST NOT leak into warnings either!
    bad_proxy_stub = _StandalonePluginStub(
        _PersistableConfig(
            enabled=True,
            proxy_url="ftp://bob:LeakyPass888@10.20.30.40:9999",
            tavily_fallback_enabled=True,
            tavily_api_key="",
            playwright_fallback_enabled=True,
        )
    )
    bad_bridge = WebFetchCepBridge(bad_proxy_stub)
    bad_status = bad_bridge.get_status()
    assert bad_status["state"] == "degraded"
    assert len(bad_status["warnings"]) == 3
    bad_serialized = json.dumps(bad_status, ensure_ascii=False)
    for leaky in ("LeakyPass888", "bob", "10.20.30.40", "9999", "ftp://"):
        assert leaky not in bad_serialized

    # Disabled state reported cleanly while panel remains active.
    disabled_stub = _StandalonePluginStub(_PersistableConfig(enabled=False))
    disabled_bridge = WebFetchCepBridge(disabled_stub)
    disabled_status = disabled_bridge.get_status()
    assert disabled_status["state"] == "disabled"
    assert disabled_bridge.is_panel_active() is True
    assert disabled_bridge.is_service_active() is False

    await stub.service.aclose()
    await bad_proxy_stub.service.aclose()
    await disabled_stub.service.aclose()


# ---------------------------------------------------------------------------
# 5. Safe Settings Schema, Strict Validation, Hot-Update & Rollback
# ---------------------------------------------------------------------------


async def test_settings_schema_whitelist_and_safe_hot_update_with_persistence() -> None:
    cfg = _PersistableConfig(
        enabled=True,
        proxy_url="http://127.0.0.1:7890",
        tavily_api_key="tvly-keep-untouched",
        allowed_domains=["docs.python.org"],
        blocked_domains=["bad.example"],
        proxy_bypass_domains=[".cn"],
        timeout_sec=15.0,
        default_max_chars=8000,
        hard_max_chars=24000,
        cache_ttl_sec=600,
        tavily_fallback_enabled=True,
        playwright_fallback_enabled=False,
        suppress_redundant_builtin_fetch_tools=False,
    )
    stub = _StandalonePluginStub(cfg)
    bridge = WebFetchCepBridge(stub)

    # Schema exposes exact 7 safe keys and zero sensitive/forbidden keys.
    schema = bridge.build_settings_schema()
    schema_keys = {item["key"] for item in schema}
    assert schema_keys == SAFE_SETTING_KEYS
    assert schema_keys.isdisjoint(FORBIDDEN_SETTING_KEYS)

    # Every forbidden key is rejected fail-closed without mutating config or saving.
    for forbidden_key in (
        "proxy_url",
        "tavily_api_key",
        "allowed_domains",
        "blocked_domains",
        "proxy_bypass_domains",
        "hard_max_chars",
        "unknown_field",
    ):
        res = await bridge.update_settings({forbidden_key: "injected"})
        assert res["ok"] is False
        assert res["error"] == "forbidden_setting"
    assert cfg.save_count == 0
    assert cfg["proxy_url"] == "http://127.0.0.1:7890"
    assert cfg["tavily_api_key"] == "tvly-keep-untouched"

    # Invalid types & out-of-range values are rejected fail-closed.
    for bad_payload in (
        {"enabled": "true"},
        {"timeout_sec": 1.0},
        {"timeout_sec": 120.0},
        {"timeout_sec": float("nan")},
        {"timeout_sec": True},
        {"default_max_chars": 500},
        {"default_max_chars": 50000},
        {"default_max_chars": True},
        {"cache_ttl_sec": -10},
        {"cache_ttl_sec": 7200},
        {"cache_ttl_sec": 12.5},
        {"tavily_fallback_enabled": 1},
    ):
        res = await bridge.update_settings(bad_payload)
        assert res["ok"] is False
        assert res["error"] == "invalid_value"
    assert cfg.save_count == 0

    # Valid hot-update persists via save_config(), hot-refreshes settings/service, and updates revision.
    rev_before = bridge.get_status()["revision"]
    ok_res = await bridge.update_settings(
        {
            "timeout_sec": 25.0,
            "default_max_chars": 12000,
            "cache_ttl_sec": 180,
            "tavily_fallback_enabled": False,
            "playwright_fallback_enabled": True,
            "suppress_redundant_builtin_fetch_tools": True,
        }
    )
    assert ok_res["ok"] is True
    assert cfg.save_count == 1
    assert stub.reload_count == 1
    assert stub.settings.timeout_sec == 25.0
    assert stub.settings.default_max_chars == 12000
    assert stub.settings.cache_ttl_sec == 180
    assert stub.settings.tavily_fallback_enabled is False
    assert stub.settings.playwright_fallback_enabled is True
    assert stub.settings.suppress_redundant_builtin_fetch_tools is True
    # Untouched secrets stay intact.
    assert stub.settings.proxy_url == "http://127.0.0.1:7890"
    assert stub.settings.tavily_api_keys == ("tvly-keep-untouched",)
    assert ok_res["revision"] != rev_before

    # Save failure rolls back config atomically so disk and memory stay consistent.
    cfg.fail_on_save = True
    fail_res = await bridge.update_settings({"timeout_sec": 45.0, "enabled": False})
    assert fail_res["ok"] is False
    assert fail_res["error"] == "save_failed"
    assert cfg["timeout_sec"] == 25.0
    assert cfg["enabled"] is True

    await stub.service.aclose()


# ---------------------------------------------------------------------------
# 6. clear_cache Action & web.fetch_article Service Provider Contract
# ---------------------------------------------------------------------------


async def test_clear_cache_action_and_fetch_article_service_contract() -> None:
    playwright_calls: list[str] = []

    async def forbidden_playwright(url: str, via_proxy: bool) -> PlaywrightResult:
        playwright_calls.append(url)
        return PlaywrightResult(final_url=url, title="PW", html="<p>pw</p>")

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/article":
            return httpx.Response(
                200,
                headers={"content-type": "text/html; charset=utf-8"},
                text=(
                    "<html><head><title>深度技术文章</title></head>"
                    "<body><article><h1>深度技术文章</h1>"
                    "<p>" + ("这是一段用于测试 CEP v2 网页正文抓取服务契约的长正文段落。\n" * 30) + "</p>"
                    "</article></body></html>"
                ),
            )
        if req.url.path == "/challenge":
            return httpx.Response(
                403,
                headers={"content-type": "text/html; charset=utf-8", "cf-mitigated": "challenge"},
                text="<html><title>Just a moment...</title></html>",
            )
        if req.url.path == "/binary.pdf":
            return httpx.Response(
                200,
                headers={"content-type": "application/pdf"},
                content=b"%PDF-1.7 binary payload",
            )
        return httpx.Response(404, headers={"content-type": "text/html"}, text="Not Found")

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    stub = _StandalonePluginStub(
        _PersistableConfig(
            enabled=True,
            tavily_fallback_enabled=False,
            playwright_fallback_enabled=True,
            default_max_chars=8000,
            cache_ttl_sec=600,
        ),
        direct_client=mock_client,
        playwright_runner=forbidden_playwright,
    )
    bridge = WebFetchCepBridge(stub)

    try:
        rev_before_fetch = bridge.get_status()["revision"]

        # 1) Normal full article fetch + forced render_js=False + max_chars clamping.
        res1 = await bridge.fetch_article(
            {
                "url": "https://docs.example.com/article",
                "max_chars": 260,
                "timeout_seconds": 10.0,
                "purpose": "chat_link",
                "render_js": True,  # MUST be ignored and forced to False!
            }
        )
        assert res1["ok"] is True
        assert res1["status"] == "full"
        assert res1["title"] == "深度技术文章"
        assert 0 < len(res1["content"]) <= 260
        assert res1["final_url"] == "https://docs.example.com/article"
        assert res1["source_tier"] == "HTTP 直抓"
        assert res1["from_cache"] is False
        assert res1["reason"] == ""
        assert playwright_calls == []

        # Cache KPI reflects 1 cached article, while settings revision stays stable!
        status_cached = bridge.get_status()
        assert status_cached["metrics"][1]["value"] == "1 / 64 篇"
        assert status_cached["revision"] == rev_before_fetch

        # Second call hits LRU cache!
        res2 = await bridge.fetch_article({"url": "https://docs.example.com/article"})
        assert res2["ok"] is True
        assert res2["status"] == "full"
        assert res2["from_cache"] is True

        # 2) clear_cache action clears cached articles cleanly.
        clear_res = await bridge.run_action("clear_cache")
        assert clear_res["ok"] is True
        assert clear_res["cleared"] == 1
        assert "1 篇" in clear_res["message"]
        assert bridge.get_status()["metrics"][1]["value"] == "0 / 64 篇"

        clear_empty = await bridge.run_action("clear_cache")
        assert clear_empty["ok"] is True
        assert clear_empty["cleared"] == 0

        unknown_act = await bridge.run_action("drop_database")
        assert unknown_act["ok"] is False
        assert unknown_act["error"] == "unknown_action"

        # 3) CRITICAL SECURITY CONTRACT: SSRF -> status="blocked" (NEVER "error"!)
        blocked = await bridge.fetch_article({"url": "http://127.0.0.1:6199/admin"})
        assert blocked["ok"] is False
        assert blocked["status"] == "blocked"
        assert blocked["reason"]

        # 4) CRITICAL SECURITY CONTRACT: CAPTCHA -> status="challenge" (NEVER "error"!)
        challenge = await bridge.fetch_article({"url": "https://docs.example.com/challenge"})
        assert challenge["ok"] is False
        assert challenge["status"] == "challenge"
        assert challenge["reason"]

        # 5) Unsupported binary content -> status="unsupported".
        unsupported = await bridge.fetch_article({"url": "https://docs.example.com/binary.pdf"})
        assert unsupported["ok"] is False
        assert unsupported["status"] == "unsupported"

        # 6) Empty URL / invalid payload -> clean error dict.
        empty_res = await bridge.fetch_article({"url": "   "})
        assert empty_res["ok"] is False
        assert empty_res["status"] == "error"
        assert empty_res["reason"] == "empty_url"

        # 7) Timeout enforcement with clamped timeout_seconds.
        async def slow_fetch(*args: Any, **kwargs: Any) -> Any:
            await asyncio.sleep(5.0)

        orig_fetch_doc = stub.service.fetch_document
        stub.service.fetch_document = slow_fetch  # type: ignore[method-assign]
        try:
            # Monkeypatch minimum timeout check via direct wait_for timeout test using real 2s or fast monkeypatch
            import cep_bridge as cb_mod

            orig_min = cb_mod.SERVICE_MIN_TIMEOUT_SEC
            cb_mod.SERVICE_MIN_TIMEOUT_SEC = 0.05
            try:
                timeout_res = await bridge.fetch_article(
                    {"url": "https://docs.example.com/slow", "timeout_seconds": 0.05}
                )
            finally:
                cb_mod.SERVICE_MIN_TIMEOUT_SEC = orig_min
            assert timeout_res["ok"] is False
            assert timeout_res["status"] == "error"
            assert timeout_res["reason"] == "timeout"
        finally:
            stub.service.fetch_document = orig_fetch_doc  # type: ignore[method-assign]

        # 8) Disabled plugin returns plugin_disabled and reports inactive service.
        await bridge.update_settings({"enabled": False})
        assert bridge.is_service_active() is False
        disabled_res = await bridge.fetch_article({"url": "https://docs.example.com/article"})
        assert disabled_res["ok"] is False
        assert disabled_res["status"] == "error"
        assert disabled_res["reason"] == "plugin_disabled"
    finally:
        await mock_client.aclose()
        await stub.service.aclose()


# ---------------------------------------------------------------------------
# 7. Real WebFetchPlugin (main.py) End-to-End Integration with AstrBot v4
# ---------------------------------------------------------------------------


async def test_web_fetch_plugin_cep_lifecycle_end_to_end() -> None:
    from tests.test_plugin import _load_plugin_main_module

    with tempfile.TemporaryDirectory(prefix="webfetch_cep_e2e_") as temp_root:
        main_mod = _load_plugin_main_module(temp_root)
        from astrbot.core.provider.register import llm_tools

        cls = main_mod.WebFetchPlugin
        assert "__del__" not in cls.__dict__
        assert "on_companion_cep_ready" in cls.__dict__

        # Start BEFORE private_companion loads (no stars yet).
        stars_box: list[Any] = []
        fake_ctx = SimpleNamespace(
            get_config=lambda: {},
            get_all_stars=lambda: list(stars_box),
        )
        cfg = _PersistableConfig(enabled=True, timeout_sec=15.0, default_max_chars=8000)
        plugin = cls(fake_ctx, config=cfg)

        await plugin.initialize()
        assert plugin._cep_bridge.is_attached is False

        # Host starts later and invokes zero-polling on_companion_cep_ready(api)!
        api1 = _FakeCompanionApiV2()
        assert plugin.on_companion_cep_ready(api1) is True
        assert plugin._cep_bridge.is_attached is True
        assert len(api1.panels) == 1
        assert len(api1.services) == 1

        # Calling update_settings(enabled=False) hot-toggles llm_tools active flag & persists!
        panel_spec = next(iter(api1.panels.values()))
        update_res = await panel_spec["update_settings"](
            {"enabled": False, "default_max_chars": 4000}
        )
        assert update_res["ok"] is True
        assert cfg.save_count == 1
        assert plugin.settings.enabled is False
        assert plugin.settings.default_max_chars == 4000
        registered_tool = llm_tools.get_func(main_mod.TOOL_NAME)
        assert registered_tool is not None
        assert registered_tool.active is False

        # Re-enable via capability panel restores llm_tools active=True!
        reenable_res = await panel_spec["update_settings"]({"enabled": True})
        assert reenable_res["ok"] is True
        assert registered_tool.active is True

        # Host hot-reloads with a brand-new extension_api instance.
        api2 = _FakeCompanionApiV2()
        assert plugin.on_companion_cep_ready(api2) is True
        assert len(api1.panels) == 0 and len(api1.services) == 0
        assert len(api2.panels) == 1 and len(api2.services) == 1

        # Plugin _cep_fetch_article enforces blocked status cleanly.
        blocked = await plugin._cep_fetch_article({"url": "http://169.254.169.254/latest/meta-data/"})
        assert blocked["ok"] is False
        assert blocked["status"] == "blocked"

        # Cache preservation across non-cache setting change vs reset on cache_ttl_sec=0.
        from core.pagination import CachedDocument

        plugin.service.cache.set(
            "std:https://example.com/keep",
            CachedDocument(
                requested_url="https://example.com/keep",
                final_url="https://example.com/keep",
                title="Keep",
                content="Preserved content",
                source_tier="HTTP 直抓",
            ),
        )
        assert len(plugin.service.cache) == 1
        panel_spec2 = next(iter(api2.panels.values()))
        keep_res = await panel_spec2["update_settings"](
            {"suppress_redundant_builtin_fetch_tools": True}
        )
        assert keep_res["ok"] is True
        assert len(plugin.service.cache) == 1

        disable_cache_res = await panel_spec2["update_settings"]({"cache_ttl_sec": 0})
        assert disable_cache_res["ok"] is True
        assert len(plugin.service.cache) == 0
        assert panel_spec2["get_status"]()["metrics"][1]["value"] == "已关闭"

        # default_max_chars exceeding hard_max_chars aligns cleanly with hard cap.
        cap_res = await panel_spec2["update_settings"]({"default_max_chars": 28000})
        assert cap_res["ok"] is True
        assert plugin.settings.default_max_chars == 24000
        assert cfg["default_max_chars"] == 24000

        # terminate() cleanly unregisters panel & service tokens from api2.
        await plugin.terminate()
        assert plugin._cep_bridge.is_attached is False
        assert len(api2.panels) == 0 and len(api2.services) == 0
        assert plugin.on_companion_cep_ready(api2) is False

        # Cold-load while disabled still mounts capability panel (for inspect/re-enable)
        # while keeping service provider inactive!
        api3 = _FakeCompanionApiV2()
        stars_box.append(_make_companion_star(api3, activated=True))
        disabled_plugin = cls(fake_ctx, config=_PersistableConfig(enabled=False))
        await disabled_plugin.initialize()
        assert disabled_plugin._cep_bridge.is_attached is True
        assert len(api3.panels) == 1
        assert len(api3.services) == 1
        disabled_panel = next(iter(api3.panels.values()))
        disabled_svc = next(iter(api3.services.values()))
        assert disabled_panel["is_active"]() is True
        assert disabled_panel["get_status"]()["state"] == "disabled"
        assert disabled_svc["is_active"]() is False
        await disabled_plugin.terminate()
        assert len(api3.panels) == 0 and len(api3.services) == 0
