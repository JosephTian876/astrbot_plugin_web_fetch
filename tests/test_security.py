"""SSRF protection, URL hygiene, IP classification, and domain policy tests."""

from __future__ import annotations

import pytest

from core.errors import SecurityBlockedError
from core.security import (
    URLSecurityGuard,
    domain_matches,
    is_ip_blocked,
    parse_ip_literal,
)


@pytest.mark.parametrize(
    "ip_str",
    [
        "127.0.0.1",
        "127.255.255.254",
        "10.0.0.1",
        "10.255.255.254",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.0.1",
        "192.168.1.100",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "198.18.0.1",
        "::1",
        "::",
        "fe80::1",
        "fc00::1",
        "fd12:3456:789a::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.5",
        "::ffff:169.254.169.254",
        "::ffff:192.168.1.1",
        "2002:7f00:0001::1",  # 6to4 embedding 127.0.0.1
        "64:ff9b::7f00:1",  # NAT64 embedding 127.0.0.1
        "64:ff9b::a9fe:a9fe",  # NAT64 embedding 169.254.169.254
    ],
)
def test_private_and_reserved_ips_are_blocked(ip_str: str) -> None:
    blocked, reason = is_ip_blocked(ip_str)
    assert blocked is True, f"Expected {ip_str} to be blocked"
    assert reason


@pytest.mark.parametrize(
    "ip_str",
    [
        "93.184.216.34",
        "1.1.1.1",
        "8.8.8.8",
        "2606:2800:220:1:248:1893:25c8:1946",
    ],
)
def test_public_ips_are_allowed(ip_str: str) -> None:
    blocked, reason = is_ip_blocked(ip_str)
    assert blocked is False, f"Expected public IP {ip_str} to be allowed, got: {reason}"


@pytest.mark.parametrize(
    ("raw_host", "expected_ip"),
    [
        ("2130706433", "127.0.0.1"),
        ("0x7f000001", "127.0.0.1"),
        ("0177.0.0.1", "127.0.0.1"),
        ("127.1", "127.0.0.1"),
        ("127.0.1", "127.0.0.1"),
        ("0x7f.0.0.1", "127.0.0.1"),
        ("0", "0.0.0.0"),
    ],
)
def test_legacy_obfuscated_ipv4_literals_are_parsed_and_blocked(
    raw_host: str, expected_ip: str
) -> None:
    parsed = parse_ip_literal(raw_host)
    assert parsed is not None
    assert str(parsed) == expected_ip
    guard = URLSecurityGuard()
    with pytest.raises(SecurityBlockedError) as exc_info:
        guard.validate_syntax_and_policy(f"http://{raw_host}/secret")
    assert exc_info.value.reason_code == "blocked_ip_literal"


@pytest.mark.parametrize(
    ("bad_url", "expected_code"),
    [
        ("", "empty_url"),
        ("file:///etc/passwd", "disallowed_scheme"),
        ("file:///C:/Windows/win.ini", "disallowed_scheme"),
        ("ftp://example.com/file.txt", "disallowed_scheme"),
        ("gopher://127.0.0.1:6379/_INFO", "disallowed_scheme"),
        ("javascript:alert(1)", "disallowed_scheme"),
        ("data:text/html,<h1>hi</h1>", "disallowed_scheme"),
        ("http://user:pass@example.com/page", "embedded_credentials"),
        ("https://example.com@127.0.0.1/", "embedded_credentials"),
        ("http://example.com:0/", "invalid_port"),
        ("http://example.com:99999/", "invalid_port"),
        ("https://example.com/has space", "invalid_chars"),
        ("https://example.com/\r\nX-Injected: 1", "invalid_chars"),
        ("http://localhost:6199/", "local_hostname"),
        ("http://sub.localhost/test", "local_hostname"),
        ("http://printer.local/status", "local_hostname"),
        ("http://metadata.google.internal/computeMetadata/v1/", "local_hostname"),
        ("http://127.0.0.1:8080/api", "blocked_ip_literal"),
        ("http://[::1]:6199/", "blocked_ip_literal"),
        ("http://[fe80::1]/", "blocked_ip_literal"),
        ("http://[fd00::1]/", "blocked_ip_literal"),
        ("http://[::ffff:127.0.0.1]/", "blocked_ip_literal"),
        ("http://169.254.169.254/latest/meta-data/", "blocked_ip_literal"),
        ("http://192.168.1.1/router", "blocked_ip_literal"),
        ("http://10.0.0.1/internal", "blocked_ip_literal"),
        ("http://172.16.0.1/internal", "blocked_ip_literal"),
    ],
)
def test_syntax_and_ssrf_literal_blocking(bad_url: str, expected_code: str) -> None:
    guard = URLSecurityGuard()
    with pytest.raises(SecurityBlockedError) as exc_info:
        guard.validate_syntax_and_policy(bad_url)
    assert exc_info.value.reason_code == expected_code


def test_domain_matches_rules() -> None:
    assert domain_matches("example.com", "example.com")
    assert domain_matches("docs.example.com", "example.com")
    assert not domain_matches("notexample.com", "example.com")
    assert domain_matches("news.tsinghua.edu.cn", ".cn")
    assert not domain_matches("mycn.com", ".cn")
    assert domain_matches("sub.wiki.org", "*.wiki.org")
    assert domain_matches("wiki.org", "*.wiki.org")


def test_domain_allowlist_and_denylist_precedence() -> None:
    guard = URLSecurityGuard(
        allowed_domains=("python.org", "wikipedia.org"),
        blocked_domains=("secret.python.org",),
    )

    ok = guard.validate_syntax_and_policy("https://docs.python.org/3/")
    assert ok.hostname == "docs.python.org"

    with pytest.raises(SecurityBlockedError) as denied:
        guard.validate_syntax_and_policy("https://secret.python.org/admin")
    assert denied.value.reason_code == "blocked_domain"

    with pytest.raises(SecurityBlockedError) as unlisted:
        guard.validate_syntax_and_policy("https://evil.example.com/")
    assert unlisted.value.reason_code == "not_in_allowlist"

    with pytest.raises(SecurityBlockedError) as lookalike:
        guard.validate_syntax_and_policy("https://python.org.evil.com/")
    assert lookalike.value.reason_code == "not_in_allowlist"


@pytest.mark.parametrize(
    "backslash_url",
    [
        "http://localhost\\.example.com/",
        "http://127.0.0.1\\foo",
        "https://169.254.169.254\\.example.com/latest/meta-data/",
        "http://example.com\\@127.0.0.1/",
        "https://sub\\example.com/page",
    ],
)
async def test_backslash_host_parser_differential_is_blocked_even_with_allowlist_and_proxy(
    backslash_url: str,
) -> None:
    async def nxdomain_dns(host: str, port: int) -> list[str]:
        raise OSError("NXDOMAIN")

    guard = URLSecurityGuard(
        allowed_domains=("example.com",),
        dns_resolver=nxdomain_dns,
    )
    with pytest.raises(SecurityBlockedError) as exc_info:
        guard.validate_syntax_and_policy(backslash_url)
    assert exc_info.value.reason_code == "invalid_hostname"

    with pytest.raises(SecurityBlockedError) as req_exc:
        await guard.validate_for_request(backslash_url, via_proxy=True)
    assert req_exc.value.reason_code == "invalid_hostname"


async def test_dns_resolution_blocks_private_and_mixed_answers() -> None:
    async def resolver(host: str, port: int) -> list[str]:
        mapping = {
            "public.example.com": ["93.184.216.34"],
            "rebind.example.com": ["93.184.216.34", "127.0.0.1"],
            "meta.example.com": ["169.254.169.254"],
            "ula.example.com": ["fd00::1234"],
            "fakeip.example.com": ["198.18.0.15"],
        }
        if host not in mapping:
            raise OSError("NXDOMAIN")
        return mapping[host]

    guard = URLSecurityGuard(dns_resolver=resolver)

    validated = await guard.validate_for_request("https://public.example.com/post")
    assert validated.resolved_ips == ("93.184.216.34",)

    # Mixed public + loopback MUST be rejected even with via_proxy=True.
    for via_proxy in (False, True):
        with pytest.raises(SecurityBlockedError) as exc_info:
            await guard.validate_for_request(
                "https://rebind.example.com/", via_proxy=via_proxy
            )
        assert exc_info.value.reason_code == "blocked_dns_ip"

    with pytest.raises(SecurityBlockedError):
        await guard.validate_for_request("https://meta.example.com/", via_proxy=True)

    with pytest.raises(SecurityBlockedError):
        await guard.validate_for_request("https://ula.example.com/", via_proxy=True)

    # Clash Fake-IP (198.18.0.0/15): blocked on direct connect, tolerated on proxied FQDN.
    with pytest.raises(SecurityBlockedError):
        await guard.validate_for_request("https://fakeip.example.com/", via_proxy=False)
    proxied_ok = await guard.validate_for_request(
        "https://fakeip.example.com/", via_proxy=True
    )
    assert proxied_ok.hostname == "fakeip.example.com"

    # Unresolvable DNS fails closed on direct connect, tolerated only for proxied public FQDN,
    # and NEVER tolerated for single-label intranet hostnames like "redis".
    with pytest.raises(SecurityBlockedError):
        await guard.validate_for_request("https://missing.example.com/", via_proxy=False)
    proxied_dns_ok = await guard.validate_for_request(
        "https://missing.example.com/", via_proxy=True
    )
    assert proxied_dns_ok.hostname == "missing.example.com"
    with pytest.raises(SecurityBlockedError):
        await guard.validate_for_request("http://redis:6379/", via_proxy=True)
