"""HTML-to-Markdown extraction, SPA shell detection, and ethical challenge detection."""

from __future__ import annotations

import codecs
import importlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from html import unescape
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

try:
    from bs4 import BeautifulSoup, Comment, Tag
except ImportError:  # pragma: no cover - optional fallback path
    BeautifulSoup = None  # type: ignore[assignment]
    Comment = None  # type: ignore[assignment]
    Tag = None  # type: ignore[assignment]

try:
    from markdownify import MarkdownConverter
except ImportError:  # pragma: no cover - optional fallback path
    MarkdownConverter = None  # type: ignore[assignment]

try:
    from charset_normalizer import from_bytes as charset_from_bytes
except ImportError:  # pragma: no cover - optional fallback path
    charset_from_bytes = None  # type: ignore[assignment]


_META_CHARSET_RE = re.compile(
    rb"<meta[^>]+charset=['\"]?\s*([a-zA-Z0-9._-]+)", re.IGNORECASE
)
_XML_ENCODING_RE = re.compile(
    rb"<\?xml[^>]+encoding=['\"]([a-zA-Z0-9._-]+)['\"]", re.IGNORECASE
)
_BLANK_LINES_RE = re.compile(r"\n{3,}")
_EMPTY_MD_LINK_RE = re.compile(r"\[\s*\]\([^)]*\)")
_MULTI_SPACE_RE = re.compile(r"[ \t]{2,}")

_NOISE_TAGS = (
    "script",
    "style",
    "noscript",
    "iframe",
    "svg",
    "canvas",
    "template",
    "button",
    "form",
    "input",
    "select",
    "textarea",
    "dialog",
    "menu",
)

_CHROME_TAGS = ("nav", "footer", "aside")

_BOILERPLATE_TOKEN_RE = re.compile(
    r"(?:^|[-_])(?:cookie|consent|gdpr|sidebar|breadcrumb|share|social|"
    r"advert|ad-banner|adsbox|sponsor|promo|popup|modal|newsletter|subscribe|"
    r"related-posts|comment-form|toolbar|navbar)(?:$|[-_])",
    re.IGNORECASE,
)

_DISPLAY_NONE_RE = re.compile(r"display\s*:\s*none", re.IGNORECASE)
_VISIBILITY_HIDDEN_RE = re.compile(r"visibility\s*:\s*hidden", re.IGNORECASE)
_HIDDEN_STYLE_RE = re.compile(
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden)", re.IGNORECASE
)
_JS_REVEALED_CONTENT_IDS = frozenset({"js_content"})
_JS_REVEALED_CONTENT_CLASSES = frozenset({"rich_media_content"})
_MD_ATX_HEADING_RE = re.compile(r"^(#{1,3})\s+(.+?)\s*#*$")
_MD_INLINE_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]+\)")

# Empty SPA root elements like <div id="root"></div> or <div id="__next"> </div>
_EMPTY_SPA_ROOT_RE = re.compile(
    r"<(?:div|main|section)\b[^>]*\bid\s*=\s*['\"]"
    r"(?:root|app|__next|__nuxt|mount|react-root|app-root)['\"][^>]*>\s*</(?:div|main|section)>"
    r"|<app-root\b[^>]*>\s*</app-root>",
    re.IGNORECASE,
)

_NOSCRIPT_BLOCK_RE = re.compile(
    r"<noscript\b[^>]*>(.*?)</noscript>", re.IGNORECASE | re.DOTALL
)

_NOSCRIPT_JS_HINTS = (
    "enable javascript",
    "requires javascript",
    "javascript is required",
    "need to enable javascript",
    "turn on javascript",
    "without javascript enabled",
    "doesn't work properly without javascript",
    "请开启 javascript",
    "请启用 javascript",
    "开启javascript",
    "启用javascript",
    "需要启用 javascript",
)

_CLOUDFLARE_STRONG_TITLES = (
    "just a moment...",
    "attention required! | cloudflare",
    "checking your browser",
    "请稍候…",
    "请稍候...",
)

_CLOUDFLARE_STRONG_MARKERS = (
    "__cf_chl_opt",
    "cdn-cgi/challenge-platform",
    "cf-challenge-running",
    'id="challenge-form"',
    'id="challenge-running"',
    "data-cf-challenge",
)

_CAPTCHA_WIDGET_MARKERS: tuple[tuple[str, str, str], ...] = (
    ("challenges.cloudflare.com/turnstile", "cloudflare_turnstile", "Cloudflare Turnstile 人机验证"),
    ("cf-turnstile", "cloudflare_turnstile", "Cloudflare Turnstile 人机验证"),
    ("g-recaptcha", "recaptcha", "Google reCAPTCHA 人机验证"),
    ("recaptcha/api.js", "recaptcha", "Google reCAPTCHA 人机验证"),
    ("h-captcha", "hcaptcha", "hCaptcha 人机验证"),
    ("hcaptcha.com/1/api.js", "hcaptcha", "hCaptcha 人机验证"),
    ("altcha-widget", "altcha", "Altcha 工作量证明人机验证"),
    ("px-captcha", "perimeterx", "PerimeterX 反爬人机验证"),
    ("geo.captcha-delivery.com", "datadome", "DataDome 反爬人机验证"),
    ("gt_captcha", "geetest", "极验 (GeeTest) 滑块验证"),
    ("geetest_captcha", "geetest", "极验 (GeeTest) 滑块验证"),
)

_CAPTCHA_TEXT_PHRASES: tuple[tuple[str, str, str], ...] = (
    ("verify you are human", "anti_bot", "站方人机身份验证"),
    ("confirm you are human", "anti_bot", "站方人机身份验证"),
    ("are you a robot", "anti_bot", "站方人机身份验证"),
    ("complete the captcha", "captcha", "图形/交互验证码"),
    ("security check to access", "anti_bot", "站点安全验证"),
    ("checking if the site connection is secure", "cloudflare", "Cloudflare 安全验证"),
    ("请完成安全验证", "captcha", "站点安全验证"),
    ("完成人机验证", "captcha", "站方人机验证"),
    ("人机验证", "captcha", "站方人机验证"),
    ("滑动拼图", "captcha", "滑块人机验证"),
    ("滑块验证", "captcha", "滑块人机验证"),
    ("拖动滑块", "captcha", "滑块人机验证"),
)

_LOGIN_PATH_HINTS = (
    "/login",
    "/signin",
    "/sign-in",
    "/sign_in",
    "/passport/login",
    "/accounts/login",
    "/auth/login",
    "/user/login",
    "/session/new",
)

_LOGIN_TEXT_HINTS = (
    "sign in to continue",
    "log in to continue",
    "log in to view",
    "sign in to view",
    "please sign in",
    "please log in",
    "请先登录",
    "登录后查看",
    "登录后继续",
    "扫码登录",
    "立即登录",
    "需要登录",
)

_NON_TEXT_MIME_PREFIXES = (
    "image/",
    "video/",
    "audio/",
    "font/",
)

_NON_TEXT_MIMES = frozenset(
    {
        "application/pdf",
        "application/zip",
        "application/gzip",
        "application/x-gzip",
        "application/x-tar",
        "application/x-7z-compressed",
        "application/x-rar-compressed",
        "application/octet-stream",
        "application/msword",
        "application/vnd.ms-excel",
        "application/vnd.ms-powerpoint",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "application/wasm",
    }
)


@dataclass(frozen=True)
class ExtractedDocument:
    """Structured result of extracting readable content from a webpage."""

    title: str
    markdown: str
    engine: str


@dataclass(frozen=True)
class ChallengeDetection:
    """Detected anti-bot verification or login gate."""

    challenge_type: str
    label: str
    detail: str


def parse_media_type(content_type: str) -> tuple[str, str | None]:
    """Return ``(media_type, charset)`` from a ``Content-Type`` header."""
    if not content_type:
        return "text/html", None
    parts = [segment.strip() for segment in content_type.split(";")]
    media_type = parts[0].lower() if parts else "text/html"
    charset: str | None = None
    for part in parts[1:]:
        if "=" in part:
            key, val = part.split("=", 1)
            if key.strip().lower() == "charset":
                charset = val.strip().strip("\"'")
                break
    return media_type, charset


def is_unsupported_media_type(media_type: str) -> bool:
    """Return True if ``media_type`` is a binary/non-text asset we should reject early."""
    mt = (media_type or "").lower().strip()
    if not mt:
        return False
    if any(mt.startswith(prefix) for prefix in _NON_TEXT_MIME_PREFIXES):
        return True
    return mt in _NON_TEXT_MIMES


def _is_valid_encoding(name: str | None) -> bool:
    if not name:
        return False
    try:
        codecs.lookup(name)
        return True
    except LookupError:
        return False


def decode_response_bytes(raw: bytes, header_charset: str | None = None) -> str:
    """Decode HTTP response bytes cleanly across UTF-8, GBK/GB18030, and Shift_JIS."""
    if not raw:
        return ""

    head = raw[:4096]
    meta_match = _META_CHARSET_RE.search(head) or _XML_ENCODING_RE.search(head)
    meta_charset = meta_match.group(1).decode("ascii", errors="ignore") if meta_match else None

    # HTTP/1.1 specifies ISO-8859-1 as default for text/* when omitted, which
    # frequently mis-decodes UTF-8/GBK Chinese pages. Prefer explicit meta charset
    # or strict UTF-8 before falling back to latin-1.
    header_norm = (header_charset or "").strip().lower()
    candidates: list[str] = []
    if _is_valid_encoding(header_charset) and header_norm not in {"iso-8859-1", "latin-1", "latin1"}:
        candidates.append(header_charset)  # type: ignore[arg-type]
    if _is_valid_encoding(meta_charset):
        candidates.append(meta_charset)  # type: ignore[arg-type]
    candidates.append("utf-8")

    seen: set[str] = set()
    for enc in candidates:
        key = enc.lower()
        if key in seen:
            continue
        seen.add(key)
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue

    if charset_from_bytes is not None:
        best = charset_from_bytes(raw).best()
        if best is not None:
            return str(best)

    for fallback_enc in ("gb18030", header_charset or "utf-8", "utf-8"):
        if _is_valid_encoding(fallback_enc):
            try:
                return raw.decode(fallback_enc)
            except UnicodeDecodeError:
                continue

    return raw.decode("utf-8", errors="replace")


def detect_challenge(
    *,
    status_code: int,
    headers: Mapping[str, str] | None,
    html: str,
    extracted_text: str,
    title: str = "",
    requested_url: str = "",
    final_url: str = "",
) -> ChallengeDetection | None:
    """Detect CAPTCHA / Cloudflare Turnstile / anti-bot / login walls cleanly.

    Carefully avoids false positives on normal articles that merely include a
    comment-form CAPTCHA widget in the footer.
    """
    norm_headers = {k.lower(): v.lower() for k, v in (headers or {}).items()}
    if norm_headers.get("cf-mitigated") == "challenge":
        return ChallengeDetection(
            challenge_type="cloudflare",
            label="Cloudflare 人机验证",
            detail="响应头包含 cf-mitigated: challenge，页面受 Cloudflare 安全挑战保护。",
        )

    lower_html = html.lower()
    lower_title = title.strip().lower()
    lower_text = extracted_text.lower()
    text_len = len(extracted_text.strip())

    # Unconditional strong Cloudflare interstitial signals.
    if lower_title in _CLOUDFLARE_STRONG_TITLES and (
        "cloudflare" in lower_html
        or any(marker in lower_html for marker in _CLOUDFLARE_STRONG_MARKERS)
    ):
        return ChallengeDetection(
            challenge_type="cloudflare",
            label="Cloudflare 人机验证",
            detail="页面返回 Cloudflare 安全校验等待页，需要人工通过浏览器验证。",
        )

    if any(marker in lower_html for marker in _CLOUDFLARE_STRONG_MARKERS) and (
        status_code in {403, 429, 503} or text_len < 800
    ):
        return ChallengeDetection(
            challenge_type="cloudflare",
            label="Cloudflare 人机验证",
            detail="检测到 Cloudflare 挑战脚本（challenge-platform / __cf_chl_opt）。",
        )

    # CAPTCHA widgets / anti-bot phrases: only treat as a gate when the page is
    # blocked (403/429/503) or lacks substantial real article text (< 800 chars).
    is_short_or_blocked = status_code in {403, 429, 503} or text_len < 800
    if is_short_or_blocked:
        for marker, ctype, label in _CAPTCHA_WIDGET_MARKERS:
            if marker in lower_html:
                return ChallengeDetection(
                    challenge_type=ctype,
                    label=label,
                    detail=f"页面正文受限并检测到 {label} 组件。",
                )

        combined_text = f"{lower_title}\n{lower_text}"
        for phrase, ctype, label in _CAPTCHA_TEXT_PHRASES:
            if phrase in combined_text:
                return ChallengeDetection(
                    challenge_type=ctype,
                    label=label,
                    detail=f"页面提示需要完成「{phrase}」。",
                )

    # Login walls: HTTP 401, redirect into a login route, or short 403 login prompt.
    if status_code == 401:
        return ChallengeDetection(
            challenge_type="login_wall",
            label="需要登录（HTTP 401）",
            detail="目标页面要求身份认证后才能查看。",
        )

    req_path = urlsplit(requested_url).path.lower() if requested_url else ""
    fin_path = urlsplit(final_url).path.lower() if final_url else ""
    redirected_to_login = (
        bool(fin_path)
        and fin_path != req_path
        and any(hint in fin_path for hint in _LOGIN_PATH_HINTS)
        and not any(hint in req_path for hint in _LOGIN_PATH_HINTS)
    )
    if redirected_to_login and text_len < 800:
        return ChallengeDetection(
            challenge_type="login_wall",
            label="需要登录（已跳转至登录页）",
            detail="访问该链接时被站点重定向至登录页面。",
        )

    if (status_code == 403 or redirected_to_login) and text_len < 600:
        combined_text = f"{lower_title}\n{lower_text}"
        if any(hint in combined_text for hint in _LOGIN_TEXT_HINTS):
            return ChallengeDetection(
                challenge_type="login_wall",
                label="需要登录访问",
                detail="目标页面提示必须登录账号后才能查看正文。",
            )

    return None


def format_challenge_notice(url: str, detection: ChallengeDetection) -> str:
    """Return a clear, honest Chinese explanation when a page is challenge-gated."""
    if detection.challenge_type == "login_wall":
        return (
            "⚠️ 无法自动读取该网页（目标页面需要登录）\n"
            f"- 链接：{url}\n"
            f"- 检测类型：{detection.label}\n"
            f"- 详情：{detection.detail}\n"
            "- 说明：本插件定位为无状态公网只读抓取工具，不会绕过账号认证或读取隐私登录态。\n"
            "- 建议：可在浏览器中自行登录后查看；若当前环境已安装并授权 `bsk_browser` 等已登录浏览器工具，"
            "也可以交由该工具打开需要登录态的页面（如同时遇到人机验证码仍需人工完成）。"
        )
    return (
        "⚠️ 无法自动读取该网页（触发人机验证或反爬校验）\n"
        f"- 链接：{url}\n"
        f"- 检测类型：{detection.label}\n"
        f"- 详情：{detection.detail}\n"
        "- 说明：本插件遵循合规访问边界，不会尝试破解、点击或绕过验证码与反爬校验。\n"
        "- 建议：请在浏览器中自行打开完成验证，或在授权范围内通过人工确认后查看。"
    )


def detect_spa_shell(
    html: str,
    extracted_text: str,
    *,
    min_content_chars: int = 160,
) -> bool:
    """Return True if HTML looks like a JS-only SPA shell with no static content."""
    clean_len = len(extracted_text.strip())
    if clean_len >= min_content_chars:
        return False

    lower_html = html.lower()
    has_script = "<script" in lower_html

    for match in _NOSCRIPT_BLOCK_RE.finditer(html):
        noscript_text = unescape(re.sub(r"<[^>]+>", " ", match.group(1))).lower()
        if any(hint in noscript_text for hint in _NOSCRIPT_JS_HINTS):
            return True

    if has_script and _EMPTY_SPA_ROOT_RE.search(html):
        return True

    if len(html) >= 1500 and lower_html.count("<script") >= 2 and clean_len < 100:
        return True

    return False


def _clean_markdown(text: str) -> str:
    """Normalize extracted Markdown whitespace and strip empty link artifacts."""
    if not text:
        return ""
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\u00a0", " ")
    text = _EMPTY_MD_LINK_RE.sub("", text)
    lines = [line.rstrip() for line in text.split("\n")]
    joined = "\n".join(lines)
    joined = _BLANK_LINES_RE.sub("\n\n", joined)
    return joined.strip()


def _extract_title_from_html_regex(html: str) -> str:
    match = re.search(r"<title\b[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    if not match:
        return ""
    return _MULTI_SPACE_RE.sub(" ", unescape(match.group(1))).strip()


class _StdlibMarkdownParser(HTMLParser):
    """Zero-dependency stdlib HTML-to-Markdown fallback extractor."""

    _SKIP_TAGS = frozenset(
        {"script", "style", "noscript", "svg", "iframe", "nav", "footer", "aside", "template"}
    )

    def __init__(self, base_url: str = "") -> None:
        super().__init__(convert_charrefs=True)
        self._base_url = base_url
        self._skip_depth = 0
        self._in_title = False
        self._in_pre = False
        self._title_parts: list[str] = []
        self._out: list[str] = []
        self._link_href: str | None = None
        self._link_text: list[str] = []

    @property
    def title(self) -> str:
        return _MULTI_SPACE_RE.sub(" ", "".join(self._title_parts)).strip()

    @property
    def markdown(self) -> str:
        return _clean_markdown("".join(self._out))

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag == "title":
            self._in_title = True
            return
        if tag in self._SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return

        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag in {"h1", "h2", "h3", "h4", "h5", "h6"}:
            level = int(tag[1])
            self._out.append(f"\n\n{'#' * level} ")
        elif tag in {"p", "div", "section", "article", "main", "tr"}:
            self._out.append("\n\n")
        elif tag == "br":
            self._out.append("\n")
        elif tag == "li":
            self._out.append("\n- ")
        elif tag == "blockquote":
            self._out.append("\n\n> ")
        elif tag == "pre":
            self._in_pre = True
            self._out.append("\n\n```\n")
        elif tag == "code" and not self._in_pre:
            self._out.append("`")
        elif tag in {"td", "th"}:
            self._out.append(" | ")
        elif tag == "a":
            href = attr_map.get("href", "").strip()
            if href and not href.startswith(("#", "javascript:", "data:", "mailto:")):
                self._link_href = urljoin(self._base_url, href) if self._base_url else href
                self._link_text = []

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "title":
            self._in_title = False
            return
        if tag in self._SKIP_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if self._skip_depth > 0:
            return

        if tag in {"h1", "h2", "h3", "h4", "h5", "h6", "p", "blockquote"}:
            self._out.append("\n\n")
        elif tag == "pre":
            self._in_pre = False
            self._out.append("\n```\n\n")
        elif tag == "code" and not self._in_pre:
            self._out.append("`")
        elif tag == "a" and self._link_href is not None:
            label = _MULTI_SPACE_RE.sub(" ", "".join(self._link_text)).strip()
            if label:
                self._out.append(f"[{label}]({self._link_href})")
            self._link_href = None
            self._link_text = []

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_parts.append(data)
            return
        if self._skip_depth > 0:
            return
        text = data if self._in_pre else _MULTI_SPACE_RE.sub(" ", data)
        if self._link_href is not None:
            self._link_text.append(text)
        else:
            self._out.append(text)


def extract_markdown_title(markdown: str) -> str:
    """Extract a clean page title from the first Markdown heading outside fenced code blocks."""
    if not markdown:
        return ""
    in_fence = False
    fallback_h2 = ""
    lines = markdown.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    for idx, raw_line in enumerate(lines[:80]):
        line = raw_line.strip()
        if line.startswith(("```", "~~~")):
            in_fence = not in_fence
            continue
        if in_fence or not line:
            continue
        match = _MD_ATX_HEADING_RE.match(line)
        if match:
            level = len(match.group(1))
            heading = _MD_INLINE_LINK_RE.sub(r"\1", match.group(2)).strip(" *_`")
            heading = _MULTI_SPACE_RE.sub(" ", heading).strip()
            if heading:
                if level == 1:
                    return heading[:200]
                if not fallback_h2:
                    fallback_h2 = heading[:200]
            continue
        if idx + 1 < len(lines):
            nxt = lines[idx + 1].strip()
            if len(nxt) >= 3 and set(nxt) == {"="}:
                heading = _MD_INLINE_LINK_RE.sub(r"\1", line).strip(" *_`")
                heading = _MULTI_SPACE_RE.sub(" ", heading).strip()
                if heading:
                    return heading[:200]
    return fallback_h2


def _is_js_revealed_article_container(tag: Tag) -> bool:
    """Return True for known JS-revealed article containers such as WeChat ``#js_content``."""
    tag_id = str(tag.get("id") or "").strip().lower()
    if tag_id in _JS_REVEALED_CONTENT_IDS:
        return True
    classes = tag.get("class") or []
    if isinstance(classes, str):
        class_tokens = {tok.strip().lower() for tok in classes.split() if tok.strip()}
    else:
        class_tokens = {str(tok).strip().lower() for tok in classes if tok}
    return bool(class_tokens & _JS_REVEALED_CONTENT_CLASSES)


def _has_boilerplate_marker(tag: Tag) -> bool:
    """Conservatively check whether a non-primary container looks like boilerplate.

    Short-circuits expensive descendant scans until a rule actually matches, and
    protects JS-revealed real content containers (e.g., WeChat ``<div id="js_content"
    style="visibility: hidden;">``) from accidental deletion.
    """
    if tag.name in {"html", "body", "main", "article"}:
        return False
    if _is_js_revealed_article_container(tag):
        return False

    def _protects_primary_descendant() -> bool:
        if tag.find(["article", "main"]) is not None:
            return True
        if tag.find(id="js_content") is not None:
            return True
        return False

    role = str(tag.get("role") or "").lower()
    if role in {"navigation", "banner", "contentinfo", "complementary", "dialog"}:
        return not _protects_primary_descendant()

    if tag.has_attr("hidden") or str(tag.get("aria-hidden") or "").lower() == "true":
        if _protects_primary_descendant():
            return False
        if len(tag.get_text(" ", strip=True)) >= 600:
            return False
        return True

    style = str(tag.get("style") or "")
    if style and _HIDDEN_STYLE_RE.search(style):
        if _protects_primary_descendant():
            return False
        text_len = len(tag.get_text(" ", strip=True))
        if _VISIBILITY_HIDDEN_RE.search(style) and not _DISPLAY_NONE_RE.search(style):
            # Pages like WeChat Official Accounts render real articles inside
            # visibility:hidden containers until JS reveals them on load.
            if text_len >= 160:
                return False
        elif text_len >= 600 and len(tag.find_all(["p", "section"], limit=3)) >= 2:
            return False
        return True

    classes = tag.get("class") or []
    class_str = " ".join(classes) if isinstance(classes, list) else str(classes)
    ident = f"{tag.get('id') or ''} {class_str}".strip()
    if ident and _BOILERPLATE_TOKEN_RE.search(ident):
        if _protects_primary_descendant():
            return False
        # Protect real content blocks that happen to contain a boilerplate word in class.
        text_len = len(tag.get_text(" ", strip=True))
        if text_len < 1200:
            return True
    return False


def _select_main_container(soup: BeautifulSoup) -> Tag:
    """Pick the primary readable content container using lightweight readability scoring."""
    wechat_node = soup.find(id="js_content")
    if wechat_node is not None and len(wechat_node.get_text(" ", strip=True)) >= 120:
        return wechat_node

    articles = [
        node for node in soup.find_all("article") if len(node.get_text(" ", strip=True)) >= 160
    ]
    if len(articles) == 1:
        return articles[0]
    if len(articles) > 1:
        main_node = soup.find("main") or soup.find(attrs={"role": "main"})
        if main_node is not None and len(main_node.get_text(" ", strip=True)) >= 160:
            return main_node
        wrapper = soup.new_tag("div")
        for article in articles:
            wrapper.append(article)
        return wrapper

    main_node = soup.find("main") or soup.find(attrs={"role": "main"})
    if main_node is not None and len(main_node.get_text(" ", strip=True)) >= 160:
        return main_node

    body = soup.body if soup.body is not None else soup

    best_node: Tag = body
    best_score = 0.0
    for candidate in body.find_all(["div", "section"]):
        text = candidate.get_text(" ", strip=True)
        text_len = len(text)
        if text_len < 160:
            continue
        link_text_len = sum(len(a.get_text(" ", strip=True)) for a in candidate.find_all("a"))
        non_link_len = max(0, text_len - link_text_len)
        link_density = link_text_len / max(1, text_len)
        if link_density > 0.65:
            continue
        paragraphs = len(candidate.find_all(["p", "pre", "li", "h2", "h3"]))
        score = non_link_len * (1.0 - 0.5 * link_density) + paragraphs * 35.0
        if score > best_score:
            best_score = score
            best_node = candidate

    # If the best div is only a small fraction of body text, prefer full cleaned body.
    body_len = len(body.get_text(" ", strip=True))
    if best_node is not body and body_len > 0:
        best_len = len(best_node.get_text(" ", strip=True))
        if best_len < body_len * 0.25 and best_len < 600:
            return body
    return best_node


def _extract_with_bs4(html: str, base_url: str = "") -> ExtractedDocument:
    """Extract clean Markdown using BeautifulSoup4 + markdownify."""
    assert BeautifulSoup is not None
    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:
        soup = BeautifulSoup(html, "html.parser")

    # Extract title before stripping chrome.
    title = ""
    og_title = soup.find("meta", attrs={"property": "og:title"})
    if og_title and og_title.get("content"):
        title = str(og_title["content"]).strip()
    if not title:
        wechat_title = soup.find(id="activity-name")
        if wechat_title:
            title = wechat_title.get_text(" ", strip=True)
    if not title and soup.title and soup.title.string:
        title = str(soup.title.string).strip()
    if not title:
        h1 = soup.find("h1")
        if h1:
            title = h1.get_text(" ", strip=True)
    title = _MULTI_SPACE_RE.sub(" ", title).strip()

    # Remove HTML comments and non-content elements.
    if Comment is not None:
        for comment in soup.find_all(string=lambda s: isinstance(s, Comment)):
            comment.extract()
    for tag in soup.find_all(_NOISE_TAGS):
        tag.decompose()
    for tag in soup.find_all(_CHROME_TAGS):
        if tag.find(["article", "main"]) is None:
            tag.decompose()

    # Remove standalone site <header> outside <article>/<main>.
    for header in list(soup.find_all("header")):
        if header.find_parent(["article", "main"]) is None and header.find(["article", "main"]) is None:
            header.decompose()

    for node in list(soup.find_all(True)):
        if node.attrs is None:
            continue
        if _has_boilerplate_marker(node):
            node.decompose()

    container = _select_main_container(soup)

    # Resolve relative links to absolute URLs and drop script/data pseudo-links.
    for anchor in container.find_all("a"):
        href = str(anchor.get("href") or "").strip()
        if not href or href.startswith(("#", "javascript:", "data:")):
            anchor.unwrap()
        elif base_url:
            anchor["href"] = urljoin(base_url, href)

    if MarkdownConverter is not None:
        converter = MarkdownConverter(
            heading_style="ATX",
            bullets="-",
            strip=["img"],
        )
        markdown = _clean_markdown(converter.convert_soup(container))
    else:
        parser = _StdlibMarkdownParser(base_url=base_url)
        parser.feed(str(container))
        markdown = parser.markdown

    return ExtractedDocument(title=title, markdown=markdown, engine="bs4")


def _extract_with_trafilatura(html: str, base_url: str = "") -> ExtractedDocument | None:
    """Optional fast-path using trafilatura when installed in the runtime."""
    try:
        trafilatura = importlib.import_module("trafilatura")
    except ImportError:
        return None

    try:
        extracted = trafilatura.extract(
            html,
            url=base_url or None,
            output_format="markdown",
            include_links=True,
            include_tables=True,
            include_formatting=True,
            favor_recall=True,
        )
    except Exception:
        return None

    if not extracted or not extracted.strip():
        return None

    title = _extract_title_from_html_regex(html)
    try:
        metadata = trafilatura.extract_metadata(html, default_url=base_url or None)
        if metadata is not None and getattr(metadata, "title", None):
            title = str(metadata.title).strip()
    except Exception:
        pass

    return ExtractedDocument(
        title=title,
        markdown=_clean_markdown(extracted),
        engine="trafilatura",
    )


def extract_html(
    html: str,
    *,
    url: str = "",
    engine: str = "auto",
) -> ExtractedDocument:
    """Extract readable title + Markdown from an HTML document.

    Engine cascade in ``auto`` mode:
    ``trafilatura`` (if installed) -> ``BeautifulSoup4 + markdownify`` -> stdlib ``html.parser``.
    """
    if engine == "stdlib":
        parser = _StdlibMarkdownParser(base_url=url)
        parser.feed(html)
        return ExtractedDocument(
            title=parser.title or _extract_title_from_html_regex(html),
            markdown=parser.markdown,
            engine="stdlib",
        )

    if engine in {"auto", "trafilatura"}:
        traf = _extract_with_trafilatura(html, base_url=url)
        if traf is not None:
            return traf
        if engine == "trafilatura":
            return ExtractedDocument(
                title=_extract_title_from_html_regex(html),
                markdown="",
                engine="trafilatura",
            )

    if engine in {"auto", "bs4"} and BeautifulSoup is not None:
        return _extract_with_bs4(html, base_url=url)

    parser = _StdlibMarkdownParser(base_url=url)
    parser.feed(html)
    return ExtractedDocument(
        title=parser.title or _extract_title_from_html_regex(html),
        markdown=parser.markdown,
        engine="stdlib",
    )


def extract_by_content_type(
    raw_text: str,
    *,
    media_type: str,
    url: str = "",
    engine: str = "auto",
) -> ExtractedDocument:
    """Dispatch extraction by response media type (HTML, plain text, Markdown, JSON, XML)."""
    mt = (media_type or "text/html").lower().strip()

    if mt in {"text/markdown", "text/x-markdown"}:
        cleaned = _clean_markdown(raw_text)
        return ExtractedDocument(
            title=extract_markdown_title(cleaned),
            markdown=cleaned,
            engine="markdown",
        )

    if mt == "text/plain":
        return ExtractedDocument(
            title="",
            markdown=_clean_markdown(raw_text),
            engine="plaintext",
        )

    if mt == "application/json" or mt.endswith("+json"):
        try:
            parsed = json.loads(raw_text)
            pretty = json.dumps(parsed, ensure_ascii=False, indent=2)
        except ValueError:
            pretty = raw_text.strip()
        return ExtractedDocument(
            title="JSON 数据",
            markdown=f"```json\n{pretty}\n```",
            engine="json",
        )

    if mt in {"application/xml", "text/xml", "application/rss+xml", "application/atom+xml"}:
        if BeautifulSoup is not None:
            soup = BeautifulSoup(raw_text, "html.parser")
            title_tag = soup.find("title")
            title = title_tag.get_text(" ", strip=True) if title_tag else ""
            text = _clean_markdown(soup.get_text("\n", strip=True))
            return ExtractedDocument(title=title, markdown=text, engine="xml")
        return ExtractedDocument(
            title="",
            markdown=_clean_markdown(raw_text),
            engine="xml",
        )

    return extract_html(raw_text, url=url, engine=engine)
