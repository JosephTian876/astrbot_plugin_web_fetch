"""Tests for URL cache normalization, TTL/LRU eviction, and lossless pagination."""

from __future__ import annotations

from core.pagination import (
    CachedDocument,
    TTLLRUCache,
    format_paginated_response,
    normalize_cache_url,
    slice_content,
)


class _FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def test_normalize_cache_url_canonicalizes_host_port_and_fragment() -> None:
    u1 = normalize_cache_url("https://Example.COM:443/article?page=1#section-2")
    u2 = normalize_cache_url("https://example.com/article?page=1#top")
    assert u1 == u2 == "https://example.com/article?page=1"

    assert normalize_cache_url("http://example.com:80") == "http://example.com/"
    assert normalize_cache_url("https://example.com:8443/a") == "https://example.com:8443/a"


def test_ttl_lru_cache_expiration_and_eviction() -> None:
    clock = _FakeClock()
    cache = TTLLRUCache(max_entries=2, ttl_sec=60.0, clock=clock)

    d1 = CachedDocument("https://a.com", "https://a.com", "A", "aaa", "HTTP 直抓")
    d2 = CachedDocument("https://b.com", "https://b.com", "B", "bbb", "HTTP 直抓")
    d3 = CachedDocument("https://c.com", "https://c.com", "C", "ccc", "HTTP 直抓")

    cache.set("a", d1)
    cache.set("b", d2)
    # Touch "a" so "b" becomes LRU.
    assert cache.get("a") is d1
    cache.set("c", d3)
    assert cache.get("b") is None
    assert cache.get("a") is d1
    assert cache.get("c") is d3
    assert len(cache) == 2

    # Advance past TTL -> entries expire cleanly.
    clock.advance(61.0)
    assert cache.get("a") is None
    assert cache.get("c") is None
    assert len(cache) == 0


def test_lossless_pagination_continuity_and_line_snapping() -> None:
    paragraphs = [
        f"## 第 {i} 节\n这是第 {i} 段用于验证分页无缝续读的中文正文内容，包含 Markdown 语法与标点。\n"
        for i in range(1, 80)
    ]
    full_text = "\n".join(paragraphs)

    reconstructed: list[str] = []
    offset = 0
    pages = 0
    while True:
        page = slice_content(full_text, offset=offset, max_chars=900, snap_window=150)
        reconstructed.append(page.text)
        pages += 1
        if page.has_more:
            # Verify line-boundary snap landed cleanly on a newline.
            assert page.text.endswith("\n")
            assert page.next_offset > offset
            offset = page.next_offset
        else:
            break

    assert pages >= 4
    assert "".join(reconstructed) == full_text


def test_format_paginated_response_messages() -> None:
    content = "甲" * 1200
    doc = CachedDocument(
        requested_url="https://example.com/long",
        final_url="https://example.com/long",
        title="超长文章",
        content=content,
        source_tier="HTTP 直抓",
    )

    page1 = slice_content(content, offset=0, max_chars=500)
    out1 = format_paginated_response(doc, page1, from_cache=False)
    assert "标题：超长文章" in out1
    assert "返回第 1–500 字，共 1200 字，可用 offset=500 继续阅读" in out1
    assert 'offset=500' in out1

    page2 = slice_content(content, offset=500, max_chars=700)
    out2 = format_paginated_response(doc, page2, from_cache=True)
    assert "HTTP 直抓（缓存命中）" in out2
    assert "返回第 501–1200 字，共 1200 字（已是末尾）" in out2

    page_eof = slice_content(content, offset=1500, max_chars=500)
    out_eof = format_paginated_response(doc, page_eof, from_cache=True)
    assert "已超出正文总长度" in out_eof
