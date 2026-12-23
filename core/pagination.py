"""Short-TTL LRU content cache and lossless offset-based pagination."""

from __future__ import annotations

import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit


def normalize_cache_url(url: str) -> str:
    """Normalize a URL for cache keying (lowercase host, drop default port & fragment)."""
    parsed = urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").rstrip(".").lower()
    try:
        port = parsed.port
    except ValueError:
        port = None

    if ":" in hostname and not hostname.startswith("["):
        netloc = f"[{hostname}]"
    else:
        netloc = hostname

    if port is not None and not (
        (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    ):
        netloc = f"{netloc}:{port}"

    path = parsed.path or "/"
    return urlunsplit((scheme, netloc, path, parsed.query, ""))


@dataclass(frozen=True)
class CachedDocument:
    """A fetched, extracted webpage stored in the short-TTL LRU cache."""

    requested_url: str
    final_url: str
    title: str
    content: str
    source_tier: str
    content_type: str = "text/html"
    fetched_at: float = 0.0
    notice: str = ""


class TTLLRUCache:
    """In-memory bounded LRU cache with per-entry TTL expiration."""

    def __init__(
        self,
        *,
        max_entries: int = 64,
        ttl_sec: float = 600.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max_entries = max(0, max_entries)
        self._ttl_sec = max(0.0, float(ttl_sec))
        self._clock = clock
        self._entries: OrderedDict[str, tuple[float, CachedDocument]] = OrderedDict()

    def get(self, key: str) -> CachedDocument | None:
        """Retrieve a non-expired document and mark it most-recently used."""
        if self._max_entries <= 0 or self._ttl_sec <= 0:
            return None
        record = self._entries.get(key)
        if record is None:
            return None
        expires_at, doc = record
        if self._clock() >= expires_at:
            self._entries.pop(key, None)
            return None
        self._entries.move_to_end(key)
        return doc

    def set(self, key: str, doc: CachedDocument) -> None:
        """Insert or update a cached document, evicting oldest entries as needed."""
        if self._max_entries <= 0 or self._ttl_sec <= 0:
            return
        expires_at = self._clock() + self._ttl_sec
        self._entries[key] = (expires_at, doc)
        self._entries.move_to_end(key)
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)

    def clear(self) -> None:
        """Remove all cached entries."""
        self._entries.clear()

    def __len__(self) -> int:
        now = self._clock()
        expired = [k for k, (exp, _) in self._entries.items() if now >= exp]
        for key in expired:
            self._entries.pop(key, None)
        return len(self._entries)


@dataclass(frozen=True)
class PageSlice:
    """Result of slicing a document at ``offset`` with budget ``max_chars``."""

    text: str
    start_index: int
    end_index: int
    total_chars: int
    has_more: bool
    next_offset: int
    out_of_range: bool = False


def slice_content(
    content: str,
    *,
    offset: int = 0,
    max_chars: int = 8000,
    snap_window: int = 200,
) -> PageSlice:
    """Slice ``content`` with lossless pagination continuity.

    When more content remains and ``max_chars`` is large enough, the slice end
    gently snaps back to a nearby newline (within ``snap_window`` chars) so
    Markdown blocks and sentences stay intact while guaranteeing exact
    ``next_offset`` continuity (concatenating all pages reproduces ``content``
    character-for-character with zero gaps and zero overlap).
    """
    total = len(content)
    safe_offset = max(0, offset)
    safe_max = max(1, max_chars)

    if total == 0:
        return PageSlice(
            text="",
            start_index=0,
            end_index=0,
            total_chars=0,
            has_more=False,
            next_offset=0,
            out_of_range=False,
        )

    if safe_offset >= total:
        return PageSlice(
            text="",
            start_index=safe_offset,
            end_index=total,
            total_chars=total,
            has_more=False,
            next_offset=total,
            out_of_range=True,
        )

    end = min(total, safe_offset + safe_max)
    if end < total and snap_window > 0 and safe_max >= snap_window * 2:
        window_start = max(safe_offset + 1, end - snap_window)
        newline_pos = content.rfind("\n", window_start, end)
        if newline_pos != -1:
            end = newline_pos + 1

    chunk = content[safe_offset:end]
    return PageSlice(
        text=chunk,
        start_index=safe_offset,
        end_index=end,
        total_chars=total,
        has_more=end < total,
        next_offset=end,
        out_of_range=False,
    )


def format_paginated_response(
    doc: CachedDocument,
    page: PageSlice,
    *,
    from_cache: bool = False,
) -> str:
    """Format an extracted document slice into a clean Chinese LLM tool result."""
    source_label = f"{doc.source_tier}（缓存命中）" if from_cache else doc.source_tier
    title_line = doc.title.strip() if doc.title.strip() else "（无标题）"

    header_lines = [
        f"标题：{title_line}",
        f"链接：{doc.final_url}",
        f"抓取通道：{source_label}",
    ]
    if doc.notice.strip():
        header_lines.append(f"说明：{doc.notice.strip()}")

    if page.out_of_range:
        header_lines.append(
            f"分页状态：offset={page.start_index} 已超出正文总长度（共 {page.total_chars} 字），全文已读完。"
        )
        return "\n".join(header_lines)

    if page.total_chars == 0:
        header_lines.append("分页状态：页面正文为空（共 0 字）。")
        return "\n".join(header_lines)

    display_start = page.start_index + 1
    display_end = page.end_index
    if page.has_more:
        header_lines.append(
            f"分页状态：返回第 {display_start}–{display_end} 字，共 {page.total_chars} 字，"
            f"可用 offset={page.next_offset} 继续阅读"
        )
    elif page.start_index == 0:
        header_lines.append(f"分页状态：已返回全部内容（共 {page.total_chars} 字）")
    else:
        header_lines.append(
            f"分页状态：返回第 {display_start}–{display_end} 字，共 {page.total_chars} 字（已是末尾）"
        )

    body = page.text.rstrip()
    result = "\n".join(header_lines) + "\n---\n" + body
    if page.has_more:
        result += (
            f"\n\n[提示：后续仍有 {page.total_chars - page.end_index} 字，"
            f"可调用 web_fetch(url=\"{doc.final_url}\", offset={page.next_offset}) 继续阅读]"
        )
    return result
