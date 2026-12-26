"""Tests for config parsing, schema sanity, and AstrBot v4 plugin entrypoint."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import sys
import tempfile
import types
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from core.config import parse_float, parse_int, parse_settings, validate_settings

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
_ENV_ASTRBOT_APP_DIR = os.environ.get("ASTRBOT_APP_DIR", "").strip()
ASTRBOT_APP_DIR = (
    Path(_ENV_ASTRBOT_APP_DIR)
    if _ENV_ASTRBOT_APP_DIR
    else PLUGIN_ROOT.parent / "AstrBot"
)


def test_parse_settings_strict_bools_clamping_and_host_tavily_reuse() -> None:
    host_cfg = {
        "provider_settings": {
            "websearch_tavily_key": ["tvly-core-secret-1", "tvly-core-secret-2"],
        }
    }
    settings = parse_settings(
        {
            "enabled": "false",
            "proxy_url": "  http://127.0.0.1:7890  ",
            "timeout_sec": 999,
            "default_max_chars": 50000,
            "hard_max_chars": 20000,
            "tavily_fallback_enabled": "true",
            "tavily_api_key": "",
            "allowed_domains": "Docs.Python.Org, wikipedia.org",
        },
        host_config=host_cfg,
    )
    assert settings.enabled is False
    assert settings.proxy_url == "http://127.0.0.1:7890"
    assert settings.timeout_sec == 120.0
    assert settings.hard_max_chars == 20000
    assert settings.default_max_chars == 20000  # Clamped to hard_max_chars
    assert settings.tavily_api_keys == ("tvly-core-secret-1", "tvly-core-secret-2")
    assert settings.tavily_key_source == "astrbot_core"
    assert settings.allowed_domains == ("docs.python.org", "wikipedia.org")
    # Secrets MUST NOT leak in repr(settings).
    assert "tvly-core-secret-1" not in repr(settings)

    # Explicit plugin key overrides host key.
    override = parse_settings({"tavily_api_key": "tvly-plugin-own"}, host_config=host_cfg)
    assert override.tavily_api_keys == ("tvly-plugin-own",)
    assert override.tavily_key_source == "plugin"


@pytest.mark.parametrize(
    "bad_value",
    ["inf", "-inf", "Infinity", "-Infinity", "nan", "NaN", "1e400", float("inf"), float("-inf"), float("nan")],
)
def test_parse_int_and_float_reject_non_finite_values(bad_value: object) -> None:
    assert parse_int(bad_value, 42, minimum=0, maximum=100) == 42
    assert parse_float(bad_value, 15.0, minimum=2.0, maximum=120.0) == 15.0
    settings = parse_settings(
        {
            "timeout_sec": bad_value,
            "default_max_chars": bad_value,
            "hard_max_chars": bad_value,
            "cache_ttl_sec": bad_value,
        }
    )
    assert settings.timeout_sec == 15.0
    assert settings.default_max_chars == 8000
    assert settings.hard_max_chars == 24000
    assert settings.cache_ttl_sec == 600


def test_conf_schema_and_metadata_are_valid_chinese_files() -> None:
    schema_path = PLUGIN_ROOT / "_conf_schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    expected_keys = {
        "enabled",
        "proxy_url",
        "proxy_bypass_domains",
        "timeout_sec",
        "default_max_chars",
        "hard_max_chars",
        "max_download_mb",
        "cache_ttl_sec",
        "cache_max_entries",
        "tavily_fallback_enabled",
        "tavily_api_key",
        "playwright_fallback_enabled",
        "playwright_timeout_sec",
        "allowed_domains",
        "blocked_domains",
    }
    assert expected_keys.issubset(schema.keys())
    for key, entry in schema.items():
        assert isinstance(entry.get("description"), str) and entry["description"].strip(), key
        assert isinstance(entry.get("hint"), str) and entry["hint"].strip(), key
        assert "default" in entry, key

    warnings = validate_settings(parse_settings({"proxy_url": "ftp://bad-proxy"}))
    assert any("proxy_url" in w for w in warnings)


def _load_plugin_main_module(root_dir: str):
    """Import main.py as a package module against the real AstrBot v4 runtime."""
    os.environ.setdefault("ASTRBOT_ROOT", root_dir)
    if ASTRBOT_APP_DIR.exists() and str(ASTRBOT_APP_DIR) not in sys.path:
        sys.path.insert(0, str(ASTRBOT_APP_DIR))
    if not importlib.util.find_spec("astrbot"):
        pytest.skip("AstrBot runtime not available on sys.path")

    pkg_name = "astrbot_plugin_web_fetch"
    if PLUGIN_ROOT.name == pkg_name:
        parent_dir = str(PLUGIN_ROOT.parent)
        if parent_dir not in sys.path:
            sys.path.insert(0, parent_dir)
    elif pkg_name not in sys.modules:
        pkg = types.ModuleType(pkg_name)
        pkg.__path__ = [str(PLUGIN_ROOT)]
        pkg.__package__ = pkg_name
        sys.modules[pkg_name] = pkg
    return importlib.import_module(f"{pkg_name}.main")


def test_astrbot_cloud_logging_and_static_compliance() -> None:
    """Enforce AstrBot Cloud full-repo static checks: ZERO stdlib logging, __del__, or prod print()."""
    skip_dirs = {".git", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache"}
    all_py_files = sorted(
        path
        for path in PLUGIN_ROOT.rglob("*.py")
        if not any(part in skip_dirs for part in path.parts)
    )
    assert all_py_files

    for file_path in all_py_files:
        rel_parts = file_path.relative_to(PLUGIN_ROOT).parts
        is_test = "tests" in rel_parts
        tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name != "logging" and not alias.name.startswith("logging."), (
                        f"Forbidden stdlib logging import in {file_path}:{node.lineno}"
                    )
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                assert mod != "logging" and not mod.startswith("logging."), (
                    f"Forbidden stdlib logging import in {file_path}:{node.lineno}"
                )
            elif (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id == "logging"
            ):
                raise AssertionError(
                    f"Forbidden logging.{node.attr} usage in {file_path}:{node.lineno}"
                )
            elif isinstance(node, ast.Call):
                if not is_test and isinstance(node.func, ast.Name):
                    assert node.func.id != "print", (
                        f"Forbidden print() call in {file_path}:{node.lineno}"
                    )
                elif isinstance(node.func, ast.Attribute):
                    assert node.func.attr != "getLogger", (
                        f"Forbidden getLogger() call in {file_path}:{node.lineno}"
                    )
                fn_name = getattr(node.func, "attr", None) or getattr(node.func, "id", None)
                if fn_name in {"import_module", "__import__"}:
                    for arg in node.args:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                            assert arg.value != "logging" and not arg.value.startswith(
                                "logging."
                            ), f"Forbidden dynamic logging import in {file_path}:{node.lineno}"
            elif isinstance(node, ast.FunctionDef):
                assert node.name != "__del__", (
                    f"Forbidden __del__ method in {file_path}:{node.lineno}"
                )

    gitattributes = (PLUGIN_ROOT / ".gitattributes").read_text(encoding="utf-8")
    assert "docs/architecture.png export-ignore" in gitattributes
    assert "tests/ export-ignore" in gitattributes


async def test_astrbot_v4_plugin_invariants_and_end_to_end_tool_call() -> None:
    with tempfile.TemporaryDirectory(prefix="webfetch_astrbot_") as temp_root:
        await _run_astrbot_v4_integration(temp_root)


async def _run_astrbot_v4_integration(temp_root: str) -> None:
    main_mod = _load_plugin_main_module(temp_root)
    from astrbot.core.agent.tool import FunctionTool
    from astrbot.core.provider.func_tool_manager import SUPPORTED_TYPES
    from astrbot.core.provider.register import llm_tools

    cls = main_mod.WebFetchPlugin
    # Critical AstrBot v4 lifecycle invariants:
    assert "__del__" not in cls.__dict__
    assert "initialize" in cls.__dict__
    assert "terminate" in cls.__dict__

    # Verify dependency-injected astrbot.api.logger flows cleanly into service & CEP bridge.
    from astrbot.api import logger as astrbot_logger
    from core.logger import NULL_LOGGER, LoggerLike

    assert isinstance(NULL_LOGGER, LoggerLike)
    NULL_LOGGER.debug("noop %s", 1)
    NULL_LOGGER.warning("noop %s", 2)

    # Verify schema passes AstrBot's Pydantic FunctionTool validation & SUPPORTED_TYPES.
    schema = main_mod.TOOL_PARAMETERS_SCHEMA
    for prop in schema["properties"].values():
        assert prop["type"] in SUPPORTED_TYPES
    ft = FunctionTool(
        name=main_mod.TOOL_NAME,
        description="test",
        parameters=schema,
    )
    assert ft.parameters["required"] == ["url"]

    fake_context = SimpleNamespace(
        get_config=lambda: {
            "provider_settings": {"websearch_tavily_key": ["tvly-reused"]}
        }
    )
    plugin = cls(fake_context, config={"enabled": True, "default_max_chars": 2000})
    assert plugin.service._logger is astrbot_logger
    assert plugin._cep_bridge._logger is astrbot_logger
    await plugin.initialize()

    registered = llm_tools.get_func(main_mod.TOOL_NAME)
    assert registered is not None
    assert registered.parameters.get("required") == ["url"]

    # Inject mocked transport into service to verify end-to-end tool call.
    async def mock_dns(host: str, port: int) -> list[str]:
        return ["93.184.216.34"]

    mock_client = httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda req: (
                httpx.Response(
                    403,
                    headers={
                        "content-type": "text/html; charset=utf-8",
                        "cf-mitigated": "challenge",
                    },
                    text="<html><title>Just a moment...</title></html>",
                )
                if req.url.path == "/challenge"
                else httpx.Response(
                    200,
                    headers={"content-type": "text/html; charset=utf-8"},
                    text="<html><head><title>测试页</title></head><body><article><h1>你好林清</h1><p>这是一段干净的测试正文内容。</p></article></body></html>",
                )
            )
        )
    )
    plugin.service = main_mod.WebFetchService(
        plugin.settings,
        dns_resolver=mock_dns,
        direct_client=mock_client,
    )
    try:
        ok_res = await plugin.web_fetch(
            event=SimpleNamespace(),  # type: ignore[arg-type]
            url="https://example.com/hello",
            max_chars=1000,
            offset=0,
            render_js=False,
        )
        assert "标题：测试页" in ok_res
        assert "你好林清" in ok_res

        # SSRF returns clean Chinese refusal instead of raising uncaught exception.
        blocked_res = await plugin.web_fetch(
            event=SimpleNamespace(),  # type: ignore[arg-type]
            url="http://127.0.0.1:6199/",
        )
        assert "拒绝访问" in blocked_res
        assert "127.0.0.1" in blocked_res

        # CAPTCHA returns honest Chinese notice instead of raising uncaught exception.
        captcha_res = await plugin.web_fetch(
            event=SimpleNamespace(),  # type: ignore[arg-type]
            url="https://example.com/challenge",
        )
        assert "Cloudflare" in captcha_res
        assert "不会尝试破解" in captcha_res

        # Proxy credential masking helper never leaks password.
        assert "secretpass" not in main_mod._mask_proxy_for_log(
            "http://alice:secretpass@127.0.0.1:7890"
        )
        assert "127.0.0.1:7890" in main_mod._mask_proxy_for_log(
            "http://alice:secretpass@127.0.0.1:7890"
        )

        # Non-finite LLM numeric arguments safely fall back without raising.
        for bad_num in ("inf", "-inf", "nan", "1e400", float("inf"), float("nan")):
            assert main_mod._coerce_optional_int(bad_num) is None
        non_finite_res = await plugin.web_fetch(
            event=SimpleNamespace(),  # type: ignore[arg-type]
            url="https://example.com/hello",
            max_chars="inf",  # type: ignore[arg-type]
            offset="nan",  # type: ignore[arg-type]
        )
        assert "标题：测试页" in non_finite_res

        # Disabled plugin deactivates tool cleanly and returns friendly message.
        disabled_plugin = cls(fake_context, config={"enabled": False})
        await disabled_plugin.initialize()
        assert llm_tools.get_func(main_mod.TOOL_NAME).active is False
        disabled_res = await disabled_plugin.web_fetch(
            event=SimpleNamespace(),  # type: ignore[arg-type]
            url="https://example.com/hello",
        )
        assert "已停用" in disabled_res
        await disabled_plugin.terminate()

        # Re-enabling plugin restores tool.active = True on initialize().
        reenabled_plugin = cls(fake_context, config={"enabled": True})
        await reenabled_plugin.initialize()
        assert llm_tools.get_func(main_mod.TOOL_NAME).active is True
        await reenabled_plugin.terminate()
    finally:
        await mock_client.aclose()
        await plugin.terminate()
