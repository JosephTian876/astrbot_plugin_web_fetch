"""Tests for v0.4.0 upgrades: Clash TUN Fake-IP, wall-clock streaming timeout, login hint, CEP pagination."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

import httpcore
import httpx
import pytest

from cep_bridge import FORBIDDEN_SETTING_KEYS, WebFetchCepBridge
from core.config import Settings, parse_settings
from core.errors import FetchFailedError, SecurityBlockedError
from core.extractor import ChallengeDetection, format_challenge_notice
from core.fetcher import (
    WebFetchService,
    _PINNED_DNS_TARGETS,
    _SSRFPinnedNetworkBackend,
)
from core.security import URLSecurityGuard


class _FakeInnerBackend(httpcore.AsyncNetworkBackend):
    """Records dialed (host, port) pairs without touching the network."""

    def __init__(self) -> None:
        self.dialed: list[tuple[str, int]] = []

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        self.dialed.append((host, port))
        return SimpleNamespace()  # type: ignore[return-value]

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        raise AssertionError("unix socket must never be dialed")

    async def sleep(self, seconds: float) -> None:
        await asyncio.sleep(seconds)


async def test_tun_fake_ip_disabled_by_default_with_self_rescue_hint() -> None:
    async def tun_dns(host: str, port: int) -> list[str]:
        return ["198.18.0.42"]

    settings = parse_settings({})
    assert settings.allow_tun_fake_ip is False

    guard = URLSecurityGuard(dns_resolver=tun_dns, allow_tun_fake_ip=False)
    with pytest.raises(SecurityBlockedError) as exc_info:
        await guard.validate_for_request("https://docs.python.org/3/", via_proxy=False)
    assert exc_info.value.reason_code == "blocked_dns_ip"
    assert "allow_tun_fake_ip" in exc_info.value.user_message
    assert "TUN" in exc_info.value.user_message


async def test_tun_fake_ip_enabled_permits_fqdn_but_never_weakens_real_ssrf() -> None:
    async def mixed_dns(host: str, port: int) -> list[str]:
        table = {
            "docs.python.org": ["198.18.0.42"],
            "mixed.example.com": ["198.18.0.42", "127.0.0.1"],
            "lan.example.com": ["192.168.1.10"],
            "meta.example.com": ["169.254.169.254"],
            "ula.example.com": ["fd00::1"],
            "redis": ["198.18.0.55"],
        }
        return table[host]

    settings = parse_settings({"allow_tun_fake_ip": True})
    assert settings.allow_tun_fake_ip is True

    guard = URLSecurityGuard(dns_resolver=mixed_dns, allow_tun_fake_ip=True)

    # 1. Public FQDN resolved to 198.18.x.x is allowed when allow_tun_fake_ip=True.
    ok = await guard.validate_for_request("https://docs.python.org/3/", via_proxy=False)
    assert ok.resolved_ips == ("198.18.0.42",)

    # 2. Literal 198.18.x.x IP MUST STILL be blocked!
    with pytest.raises(SecurityBlockedError) as lit_exc:
        await guard.validate_for_request("http://198.18.0.42/", via_proxy=False)
    assert lit_exc.value.reason_code == "blocked_ip_literal"

    # 3. Single-label intranet hostname MUST STILL be blocked!
    with pytest.raises(SecurityBlockedError):
        await guard.validate_for_request("http://redis:6379/", via_proxy=False)

    # 4. Real localhost, private LAN, cloud metadata, IPv6 ULA, and mixed answers MUST STILL be blocked!
    for bad_url in (
        "http://127.0.0.1:8080/",
        "http://localhost/admin",
        "http://192.168.1.1/",
        "https://mixed.example.com/",
        "https://lan.example.com/",
        "https://meta.example.com/",
        "https://ula.example.com/",
    ):
        with pytest.raises(SecurityBlockedError):
            await guard.validate_for_request(bad_url, via_proxy=False)

    # 5. Connection layer (_SSRFPinnedNetworkBackend) also enforces the exact same rule.
    inner = _FakeInnerBackend()
    strict_backend = _SSRFPinnedNetworkBackend(
        dns_resolver=mixed_dns,
        inner=inner,
        allow_tun_fake_ip=False,
    )
    tok = _PINNED_DNS_TARGETS.set({("docs.python.org", 443): ("198.18.0.42",)})
    try:
        with pytest.raises(SecurityBlockedError):
            await strict_backend.connect_tcp("docs.python.org", 443)
    finally:
        _PINNED_DNS_TARGETS.reset(tok)

    tun_backend = _SSRFPinnedNetworkBackend(
        dns_resolver=mixed_dns,
        inner=inner,
        allow_tun_fake_ip=True,
    )
    tok2 = _PINNED_DNS_TARGETS.set({("docs.python.org", 443): ("198.18.0.42",)})
    try:
        await tun_backend.connect_tcp("docs.python.org", 443)
        assert inner.dialed == [("198.18.0.42", 443)]
    finally:
        _PINNED_DNS_TARGETS.reset(tok2)

    # Even with allow_tun_fake_ip=True, dialing literal IP or loopback at backend MUST fail.
    with pytest.raises(SecurityBlockedError):
        await tun_backend.connect_tcp("198.18.0.42", 80)
    tok3 = _PINNED_DNS_TARGETS.set({("evil.example.com", 443): ("127.0.0.1",)})
    try:
        with pytest.raises(SecurityBlockedError):
            await tun_backend.connect_tcp("evil.example.com", 443)
    finally:
        _PINNED_DNS_TARGETS.reset(tok3)


async def test_tier1_overall_wall_clock_stream_timeout_aborts_slow_drip() -> None:
    """A slow-drip server sending tiny chunks periodically MUST be cut off at wall-clock budget."""

    class _SlowDripStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            for idx in range(50):
                await asyncio.sleep(0.06)
                yield f"<p>chunk {idx}</p>".encode("utf-8")

        async def aclose(self) -> None:
            return None

    async def public_dns(host: str, port: int) -> list[str]:
        return ["93.184.216.34"]

    transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200,
            headers={"content-type": "text/html; charset=utf-8"},
            stream=_SlowDripStream(),
        )
    )
    client = httpx.AsyncClient(transport=transport)
    service = WebFetchService(
        Settings(
            timeout_sec=10.0,
            stream_timeout_sec=0.18,
            tavily_fallback_enabled=False,
            playwright_fallback_enabled=False,
        ),
        dns_resolver=public_dns,
        direct_client=client,
    )
    try:
        with pytest.raises(FetchFailedError) as exc_info:
            await service.fetch_document("https://slow.example.com/drip")
        assert "流式下载总耗时超时" in exc_info.value.user_message
    finally:
        await client.aclose()


def test_login_wall_gently_mentions_bsk_browser_while_captcha_never_does() -> None:
    login_notice = format_challenge_notice(
        "https://member.example.com/article",
        ChallengeDetection(
            challenge_type="login_wall",
            label="需要登录访问",
            detail="目标页面提示必须登录账号后才能查看正文。",
        ),
    )
    assert "bsk_browser" in login_notice
    assert "不会绕过账号认证" in login_notice

    captcha_notice = format_challenge_notice(
        "https://cf.example.com/article",
        ChallengeDetection(
            challenge_type="cloudflare",
            label="Cloudflare 人机验证",
            detail="检测到 Cloudflare 安全校验。",
        ),
    )
    assert "bsk_browser" not in captcha_notice
    assert "不会尝试破解" in captcha_notice


async def test_cep_bridge_pagination_async_save_and_tun_forbidden_key() -> None:
    assert "allow_tun_fake_ip" in FORBIDDEN_SETTING_KEYS

    async def public_dns(host: str, port: int) -> list[str]:
        return ["93.184.216.34"]

    long_body = "\n\n".join(f"第 {i} 段测试正文内容用于验证 CEP 分页续读功能。" for i in range(60))
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda req: httpx.Response(
                200,
                headers={"content-type": "text/html; charset=utf-8"},
                text=f"<html><head><title>长文标题</title></head><body><article>{long_body}</article></body></html>",
            )
        )
    )
    save_calls: list[str] = []

    class _Cfg(dict):
        def save_config(self) -> None:
            save_calls.append("saved")

    cfg = _Cfg({"allow_tun_fake_ip": True})
    settings = parse_settings(cfg)
    service = WebFetchService(settings, dns_resolver=public_dns, direct_client=client)
    stub = SimpleNamespace(
        config=cfg,
        settings=settings,
        service=service,
        _terminated=False,
    )
    bridge = WebFetchCepBridge(stub)

    try:
        # TUN compatibility badge shown, and forbidden from CEP quick-settings mutation.
        status = bridge.get_status()
        assert any("TUN 兼容" in b["label"] for b in status["badges"])
        bad = await bridge.update_settings({"allow_tun_fake_ip": False})
        assert bad["ok"] is False
        assert bad["error"] == "forbidden_setting"

        # Valid setting triggers offloaded save_config cleanly.
        good = await bridge.update_settings({"timeout_sec": 20.0})
        assert good["ok"] is True
        assert save_calls == ["saved"]

        # Paginated CEP fetch_article supports offset + has_more + next_offset.
        page1 = await bridge.fetch_article(
            {"url": "https://docs.example.com/long", "max_chars": 300, "offset": 0}
        )
        assert page1["ok"] is True
        assert page1["has_more"] is True
        assert page1["next_offset"] > 0
        assert page1["total_chars"] > len(page1["content"])

        page2 = await bridge.fetch_article(
            {
                "url": "https://docs.example.com/long",
                "max_chars": 300,
                "offset": page1["next_offset"],
            }
        )
        assert page2["ok"] is True
        assert page2["from_cache"] is True
        assert page2["offset"] == page1["next_offset"]
        assert page2["content"] != page1["content"]
    finally:
        await service.aclose_graceful()
        await client.aclose()
