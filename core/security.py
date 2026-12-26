"""Strict SSRF protection, URL hygiene, and domain policy enforcement."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

from .errors import SecurityBlockedError

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
DNSResolver = Callable[[str, int], Awaitable[list[str]]]

MAX_URL_LENGTH = 8192

_ALLOWED_SCHEMES = frozenset({"http", "https"})

_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "broadcasthost",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
    }
)

_BLOCKED_HOSTNAME_SUFFIXES = (
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".home.arpa",
    ".lan",
)

_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")
_BENCHMARK_NETWORK = ipaddress.IPv4Network("198.18.0.0/15")
_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")


@dataclass(frozen=True)
class ValidatedURL:
    """Result of passing SSRF & domain policy validation."""

    url: str
    scheme: str
    hostname: str
    port: int
    resolved_ips: tuple[str, ...] = ()


def normalize_hostname(hostname: str) -> str:
    """Lowercase, strip IPv6 brackets and trailing dot, and IDNA-normalize."""
    cleaned = hostname.strip()
    if "\\" in cleaned:
        raise SecurityBlockedError(
            f"拒绝访问：域名包含非法反斜杠字符（{hostname!r}）。",
            reason_code="invalid_hostname",
        )
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    cleaned = cleaned.rstrip(".").lower()
    if not cleaned:
        return ""
    if "%" in cleaned:
        # Preserve zone id marker so caller can detect and block scoped IPv6.
        return cleaned
    if not cleaned.isascii():
        try:
            cleaned = cleaned.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise SecurityBlockedError(
                f"拒绝访问：域名编码无效（{hostname!r}）。",
                reason_code="invalid_hostname",
            ) from exc
    return cleaned


def domain_matches(hostname: str, pattern: str) -> bool:
    """Return True if ``hostname`` equals or is a subdomain of ``pattern``.

    Supports plain domains (``example.com``), leading-dot suffixes (``.cn``),
    and wildcard prefixes (``*.example.com``).
    """
    norm_host = normalize_hostname(hostname)
    norm_pat = pattern.strip().lower()
    if norm_pat.startswith("*."):
        norm_pat = norm_pat[2:]
    norm_pat = norm_pat.lstrip(".").rstrip(".")
    if not norm_host or not norm_pat:
        return False
    if not norm_pat.isascii():
        try:
            norm_pat = norm_pat.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return False
    return norm_host == norm_pat or norm_host.endswith(f".{norm_pat}")


def _parse_legacy_ipv4(hostname: str) -> ipaddress.IPv4Address | None:
    """Detect non-canonical IPv4 forms accepted by OS resolvers (hex/octal/shorthand).

    Catches SSRF bypass payloads such as ``2130706433``, ``0x7f000001``,
    ``0177.0.0.1``, and ``127.1``.
    """
    parts = hostname.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    if any(not part for part in parts):
        return None

    nums: list[int] = []
    for part in parts:
        # Leading +/- or underscores are not valid host numeric octets.
        if part[0] in "+-" or "_" in part:
            return None
        try:
            if part.startswith(("0x", "0X")):
                val = int(part, 16)
            elif len(part) > 1 and part.startswith("0"):
                # Octal notation (reject invalid octal digits like '08' by parsing base 8).
                val = int(part, 8)
            else:
                val = int(part, 10)
        except ValueError:
            return None
        if val < 0:
            return None
        nums.append(val)

    if len(nums) == 1:
        if nums[0] > 0xFFFFFFFF:
            return None
        return ipaddress.IPv4Address(nums[0])

    # BSD inet_aton semantics: all parts except the last must fit in 8 bits,
    # and the final part holds the remaining (5 - len) * 8 bits.
    if any(n > 0xFF for n in nums[:-1]):
        return None
    last_max = (1 << (8 * (5 - len(nums)))) - 1
    if nums[-1] > last_max:
        return None

    packed = 0
    for idx, val in enumerate(nums[:-1]):
        packed |= val << (24 - idx * 8)
    packed |= nums[-1]
    return ipaddress.IPv4Address(packed)


def parse_ip_literal(hostname: str) -> IPAddress | None:
    """Parse canonical IPv4/IPv6 or non-canonical IPv4 literals."""
    if not hostname:
        return None
    if "%" in hostname:
        # Scoped IPv6 address (e.g. fe80::1%eth0) — always parse base address.
        base = hostname.split("%", 1)[0]
        try:
            return ipaddress.ip_address(base)
        except ValueError:
            return None
    try:
        return ipaddress.ip_address(hostname)
    except ValueError:
        return _parse_legacy_ipv4(hostname)


def _unwrap_embedded_ipv4(addr: IPAddress) -> list[IPAddress]:
    """Return the address plus any embedded IPv4 views (mapped/6to4/Teredo/NAT64)."""
    candidates: list[IPAddress] = [addr]
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            candidates.append(addr.ipv4_mapped)
        if addr.sixtofour is not None:
            candidates.append(addr.sixtofour)
        if addr.teredo is not None:
            server_ip, client_ip = addr.teredo
            candidates.append(server_ip)
            candidates.append(client_ip)
        if addr in _NAT64_WELL_KNOWN or addr in _NAT64_LOCAL:
            candidates.append(ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF))
    return candidates


def is_ip_blocked(
    ip: IPAddress | str,
    *,
    allow_benchmark_fake_ip: bool = False,
) -> tuple[bool, str]:
    """Return ``(blocked, reason)`` for an IPv4 or IPv6 address.

    Blocks loopback, RFC1918 private networks, link-local (including cloud
    metadata ``169.254.169.254``), IPv6 ULA/link-local, CGNAT, multicast,
    unspecified, reserved, and IPv4-mapped/embedded equivalents.
    """
    addr = ipaddress.ip_address(ip) if isinstance(ip, str) else ip

    for candidate in _unwrap_embedded_ipv4(addr):
        if candidate.is_loopback:
            return True, f"环回地址 ({candidate})"
        if candidate.is_unspecified:
            return True, f"未指定地址 ({candidate})"
        if candidate.is_link_local:
            return True, f"链路本地 / 元数据地址 ({candidate})"
        if candidate.is_multicast:
            return True, f"组播地址 ({candidate})"
        if isinstance(candidate, ipaddress.IPv4Address):
            if candidate in _CGNAT_NETWORK:
                return True, f"共享内网地址 CGNAT ({candidate})"
            if candidate in _BENCHMARK_NETWORK:
                if allow_benchmark_fake_ip:
                    continue
                return True, f"基准测试/保留网段 ({candidate})"
        if candidate.is_private:
            return True, f"私有内网地址 ({candidate})"
        if candidate.is_reserved or not candidate.is_global:
            return True, f"非公网保留地址 ({candidate})"

    return False, ""


async def default_dns_resolver(hostname: str, port: int) -> list[str]:
    """Resolve ``hostname`` to unique IP strings via the event loop resolver."""
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(
        hostname,
        port,
        family=socket.AF_UNSPEC,
        type=socket.SOCK_STREAM,
    )
    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        if ip_str and ip_str not in seen:
            seen.add(ip_str)
            ips.append(ip_str)
    return ips


class URLSecurityGuard:
    """Enforces URL hygiene, domain allow/deny rules, and DNS-backed SSRF checks."""

    def __init__(
        self,
        *,
        allowed_domains: tuple[str, ...] = (),
        blocked_domains: tuple[str, ...] = (),
        dns_resolver: DNSResolver = default_dns_resolver,
        allow_tun_fake_ip: bool = False,
    ) -> None:
        self._allowed_domains = allowed_domains
        self._blocked_domains = blocked_domains
        self._dns_resolver = dns_resolver
        self._allow_tun_fake_ip = bool(allow_tun_fake_ip)

    def validate_syntax_and_policy(self, raw_url: str) -> ValidatedURL:
        """Synchronously validate URL syntax, scheme, credentials, domain policy, and IP literals."""
        if not isinstance(raw_url, str):
            raise SecurityBlockedError(
                "拒绝访问：URL 必须是字符串。", reason_code="invalid_type"
            )
        url = raw_url.strip()
        if not url:
            raise SecurityBlockedError(
                "拒绝访问：URL 不能为空。", reason_code="empty_url"
            )
        if len(url) > MAX_URL_LENGTH:
            raise SecurityBlockedError(
                f"拒绝访问：URL 长度超出上限（最大 {MAX_URL_LENGTH} 字符）。",
                url=url[:128],
                reason_code="url_too_long",
            )
        if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
            raise SecurityBlockedError(
                "拒绝访问：URL 包含非法空白或控制字符。",
                url=url[:128],
                reason_code="invalid_chars",
            )

        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        if scheme not in _ALLOWED_SCHEMES:
            raise SecurityBlockedError(
                f"拒绝访问：仅允许 http/https 协议，已拦截 {scheme or '空'} 协议。",
                url=url,
                reason_code="disallowed_scheme",
            )

        if "\\" in parsed.netloc:
            raise SecurityBlockedError(
                "拒绝访问：URL 主机部分包含非法反斜杠字符（防解析差异 SSRF）。",
                url=url,
                reason_code="invalid_hostname",
            )

        if parsed.username is not None or parsed.password is not None:
            raise SecurityBlockedError(
                "拒绝访问：不允许在 URL 中嵌入用户名或密码凭据。",
                url=url,
                reason_code="embedded_credentials",
            )

        try:
            port = parsed.port
        except ValueError as exc:
            raise SecurityBlockedError(
                "拒绝访问：URL 端口号无效。",
                url=url,
                reason_code="invalid_port",
            ) from exc

        if port is not None and not (1 <= port <= 65535):
            raise SecurityBlockedError(
                f"拒绝访问：URL 端口 {port} 超出有效范围。",
                url=url,
                reason_code="invalid_port",
            )

        if not parsed.hostname:
            raise SecurityBlockedError(
                "拒绝访问：URL 缺少主机名。",
                url=url,
                reason_code="missing_host",
            )

        hostname = normalize_hostname(parsed.hostname)
        if not hostname:
            raise SecurityBlockedError(
                "拒绝访问：URL 主机名无效。",
                url=url,
                reason_code="invalid_hostname",
            )

        if "%" in hostname:
            raise SecurityBlockedError(
                "拒绝访问：禁止访问带作用域标识的链路本地 IPv6 地址。",
                url=url,
                reason_code="scoped_ipv6",
            )

        if hostname in _BLOCKED_HOSTNAMES or hostname.endswith(
            _BLOCKED_HOSTNAME_SUFFIXES
        ):
            raise SecurityBlockedError(
                f"拒绝访问：禁止访问本机或内网保留主机名（{hostname}）。",
                url=url,
                reason_code="local_hostname",
            )

        # Domain denylist always wins over allowlist.
        for blocked in self._blocked_domains:
            if domain_matches(hostname, blocked):
                raise SecurityBlockedError(
                    f"拒绝访问：域名 {hostname} 命中插件黑名单规则（{blocked}）。",
                    url=url,
                    reason_code="blocked_domain",
                )

        if self._allowed_domains and not any(
            domain_matches(hostname, allowed) for allowed in self._allowed_domains
        ):
            raise SecurityBlockedError(
                f"拒绝访问：域名 {hostname} 不在插件配置的允许白名单内。",
                url=url,
                reason_code="not_in_allowlist",
            )

        # Check IP literals strictly (never permit benchmark/fake-ip literals!).
        literal_ip = parse_ip_literal(hostname)
        if literal_ip is not None:
            blocked, reason = is_ip_blocked(literal_ip, allow_benchmark_fake_ip=False)
            if blocked:
                raise SecurityBlockedError(
                    f"拒绝访问：SSRF 防护拦截了受限 IP 地址 — {reason}。",
                    url=url,
                    reason_code="blocked_ip_literal",
                )
            resolved_ips: tuple[str, ...] = (str(literal_ip),)
        else:
            resolved_ips = ()

        effective_port = port if port is not None else (443 if scheme == "https" else 80)
        return ValidatedURL(
            url=url,
            scheme=scheme,
            hostname=hostname,
            port=effective_port,
            resolved_ips=resolved_ips,
        )

    async def validate_for_request(
        self,
        raw_url: str,
        *,
        via_proxy: bool = False,
    ) -> ValidatedURL:
        """Run full syntax, policy, and DNS-resolution SSRF validation before connect."""
        validated = self.validate_syntax_and_policy(raw_url)
        if validated.resolved_ips:
            return validated

        # Single-label hostnames (e.g. 'intranet', 'redis', 'db') without a dot
        # are internal names and should never pass via proxy remote DNS fallback.
        is_fqdn = "." in validated.hostname

        try:
            resolved = await self._dns_resolver(validated.hostname, validated.port)
        except OSError as exc:
            if via_proxy and is_fqdn:
                # When routing through an explicit proxy (e.g. local Clash/V2Ray
                # for overseas domains), local DNS may be unavailable while the
                # proxy resolves the public FQDN remotely.
                return validated
            raise SecurityBlockedError(
                f"无法解析目标域名 {validated.hostname} 的 DNS 记录（{exc}）。",
                url=validated.url,
                reason_code="dns_failed",
            ) from exc

        if not resolved:
            if via_proxy and is_fqdn:
                return validated
            raise SecurityBlockedError(
                f"目标域名 {validated.hostname} 未返回任何可用 IP 地址。",
                url=validated.url,
                reason_code="dns_empty",
            )

        for ip_str in resolved:
            try:
                parsed_ip = ipaddress.ip_address(ip_str)
            except ValueError as exc:
                raise SecurityBlockedError(
                    f"目标域名 {validated.hostname} 返回了无效 IP 地址（{ip_str}）。",
                    url=validated.url,
                    reason_code="dns_invalid_ip",
                ) from exc

            # Even when via_proxy=True or allow_tun_fake_ip=True, loopback /
            # RFC1918 / link-local / ULA / CGNAT / multicast are ALWAYS blocked.
            # Only Clash/Mihomo TUN Fake-IP (198.18.0.0/15) resolved from a
            # public FQDN (never an IP literal or single-label intranet host)
            # is tolerated when proxied or explicitly opted into TUN mode.
            allow_fake_ip = is_fqdn and (via_proxy or self._allow_tun_fake_ip)
            blocked, reason = is_ip_blocked(
                parsed_ip,
                allow_benchmark_fake_ip=allow_fake_ip,
            )
            if blocked:
                if (
                    is_fqdn
                    and isinstance(parsed_ip, ipaddress.IPv4Address)
                    and parsed_ip in _BENCHMARK_NETWORK
                    and not via_proxy
                    and not self._allow_tun_fake_ip
                ):
                    raise SecurityBlockedError(
                        f"拒绝访问：域名 {validated.hostname} 解析到受限保留网段 — {reason}。"
                        "若本机正在使用 Clash / Mihomo 等 TUN 虚拟网卡（Fake-IP）模式，"
                        "请在插件配置中填写 proxy_url 或开启 allow_tun_fake_ip（兼容 TUN 虚拟网卡模式）。",
                        url=validated.url,
                        reason_code="blocked_dns_ip",
                    )
                raise SecurityBlockedError(
                    f"拒绝访问：域名 {validated.hostname} 解析到受限内网/保留地址 — {reason}。",
                    url=validated.url,
                    reason_code="blocked_dns_ip",
                )

        return ValidatedURL(
            url=validated.url,
            scheme=validated.scheme,
            hostname=validated.hostname,
            port=validated.port,
            resolved_ips=tuple(resolved),
        )
