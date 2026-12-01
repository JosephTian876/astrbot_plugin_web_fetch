"""Tests for HTML->Markdown extraction, SPA shell detection, and ethical challenge detection."""

from __future__ import annotations

import pytest

from core.extractor import (
    decode_response_bytes,
    detect_challenge,
    detect_spa_shell,
    extract_by_content_type,
    extract_html,
    format_challenge_notice,
    is_unsupported_media_type,
    parse_media_type,
)


ARTICLE_HTML = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <title>海港城交响乐团音乐会回顾 - 音乐周刊</title>
  <style>.secret { display: none; }</style>
  <script>window.__TRACK__ = "noise";</script>
</head>
<body>
  <header><nav><a href="/">首页</a><a href="/about">关于</a></nav></header>
  <div class="cookie-banner">请接受全部 Cookie 以继续浏览</div>
  <main>
    <article>
      <h1>市立音乐厅冬夜演出记录</h1>
      <p>昨晚的曲目涵盖肖邦第一钢琴协奏曲与拉威尔《悼念公主的帕凡舞曲》，
         现场弦乐声部细腻克制，铜管在第三乐章的推进极具张力。这段正文足够长，
         用于验证正文容器优先级高于侧边栏和导航栏，并保留结构化排版。</p>
      <h2>演出亮点</h2>
      <ul>
        <li>钢琴独奏音色清澈，强弱对比自然。</li>
        <li>参见<a href="/notes/program-2026">节目单详情</a>与<a href="javascript:void(0)">无效脚本链接</a>。</li>
      </ul>
      <pre><code>tempo = "Adagio"</code></pre>
    </article>
  </main>
  <aside class="sidebar">广告推荐：限时折扣</aside>
  <footer>版权所有 © 2026</footer>
</body>
</html>
"""


def test_bs4_extracts_clean_markdown_and_strips_noise() -> None:
    doc = extract_html(
        ARTICLE_HTML,
        url="https://music.example.com/reviews/harbor-city",
        engine="bs4",
    )
    assert doc.engine == "bs4"
    assert "海港城交响乐团" in doc.title
    assert "# 市立音乐厅冬夜演出记录" in doc.markdown
    assert "## 演出亮点" in doc.markdown
    assert "[节目单详情](https://music.example.com/notes/program-2026)" in doc.markdown
    assert "tempo = \"Adagio\"" in doc.markdown

    # Noise stripped cleanly.
    assert "window.__TRACK__" not in doc.markdown
    assert "请接受全部 Cookie" not in doc.markdown
    assert "广告推荐" not in doc.markdown
    assert "版权所有" not in doc.markdown
    assert "javascript:void(0)" not in doc.markdown


def test_stdlib_fallback_extracts_readable_markdown() -> None:
    doc = extract_html(
        ARTICLE_HTML,
        url="https://music.example.com/reviews/harbor-city",
        engine="stdlib",
    )
    assert doc.engine == "stdlib"
    assert "海港城交响乐团" in doc.title
    assert "市立音乐厅冬夜演出记录" in doc.markdown
    assert "[节目单详情](https://music.example.com/notes/program-2026)" in doc.markdown
    assert "window.__TRACK__" not in doc.markdown
    assert "版权所有" not in doc.markdown


def test_non_html_content_types_and_binary_rejection() -> None:
    json_doc = extract_by_content_type(
        '{"name":"林清","city":"Harbor City"}',
        media_type="application/json",
        url="https://api.example.com/info",
    )
    assert json_doc.engine == "json"
    assert "```json" in json_doc.markdown
    assert '"city": "Harbor City"' in json_doc.markdown

    plain_doc = extract_by_content_type(
        "第一行\r\n\r\n\r\n\r\n第二行  ",
        media_type="text/plain",
    )
    assert plain_doc.markdown == "第一行\n\n第二行"

    assert is_unsupported_media_type("application/pdf")
    assert is_unsupported_media_type("image/png")
    assert is_unsupported_media_type("video/mp4")
    assert not is_unsupported_media_type("text/html")
    assert not is_unsupported_media_type("application/json")
    assert parse_media_type("text/html; charset=GBK") == ("text/html", "GBK")


def test_decode_gbk_chinese_html_despite_latin1_header() -> None:
    gbk_html = '<html><head><meta charset="gbk"><title>中文测试</title></head><body><p>海港城室内乐演出</p></body></html>'.encode(
        "gb18030"
    )
    decoded = decode_response_bytes(gbk_html, header_charset="ISO-8859-1")
    assert "海港城室内乐演出" in decoded


def test_spa_shell_detection() -> None:
    spa_html = """<!DOCTYPE html>
    <html><head><title>App</title></head>
    <body>
      <div id="root"></div>
      <script src="/static/main.js"></script>
    </body></html>
    """
    assert detect_spa_shell(spa_html, "") is True

    noscript_spa = """<!DOCTYPE html>
    <html><body>
      <noscript>You need to enable JavaScript to run this app.</noscript>
      <div id="app"></div>
      <script src="/bundle.js"></script>
    </body></html>
    """
    assert detect_spa_shell(noscript_spa, "") is True

    tiny_static = "<html><body><h1>维护公告</h1><p>今晚十点维护十分钟。</p></body></html>"
    assert detect_spa_shell(tiny_static, "维护公告 今晚十点维护十分钟。") is False

    ssr_page = "<html><body><div id='root'>" + ("真实文章正文内容。" * 40) + "</div><script src='/app.js'></script></body></html>"
    assert detect_spa_shell(ssr_page, "真实文章正文内容。" * 40) is False


def test_ethical_challenge_detection_covers_cloudflare_captcha_and_login() -> None:
    # 1. Cloudflare header challenge
    cf_header = detect_challenge(
        status_code=403,
        headers={"cf-mitigated": "challenge"},
        html="<html><title>Just a moment...</title></html>",
        extracted_text="Just a moment...",
        title="Just a moment...",
    )
    assert cf_header is not None
    assert cf_header.challenge_type == "cloudflare"
    notice = format_challenge_notice("https://protected.example.com", cf_header)
    assert "不会尝试破解、点击或绕过验证码" in notice

    # 2. Cloudflare Turnstile widget
    turnstile = detect_challenge(
        status_code=200,
        headers={},
        html='<html><body><div class="cf-turnstile"></div><script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script><p>Verify you are human</p></body></html>',
        extracted_text="Verify you are human",
    )
    assert turnstile is not None
    assert turnstile.challenge_type == "cloudflare_turnstile"

    # 3. Google reCAPTCHA gate
    recaptcha = detect_challenge(
        status_code=403,
        headers={},
        html='<html><body><div class="g-recaptcha"></div><p>请完成安全验证</p></body></html>',
        extracted_text="请完成安全验证",
    )
    assert recaptcha is not None
    assert recaptcha.challenge_type == "recaptcha"

    # 4. Login wall redirect
    login_wall = detect_challenge(
        status_code=200,
        headers={},
        html="<html><body><h1>请先登录</h1></body></html>",
        extracted_text="请先登录",
        title="登录",
        requested_url="https://site.example.com/private/doc/123",
        final_url="https://site.example.com/login?next=/private/doc/123",
    )
    assert login_wall is not None
    assert login_wall.challenge_type == "login_wall"

    # 5. Anti-false-positive: normal long article with comment-box reCAPTCHA MUST NOT trigger!
    long_article_text = "这是一篇完整的开源技术博客正文内容，讨论异步并发与缓存架构设计。" * 35
    normal_blog = detect_challenge(
        status_code=200,
        headers={},
        html=f'<html><body><article>{long_article_text}</article><div class="g-recaptcha"></div></body></html>',
        extracted_text=long_article_text,
        title="技术博客",
    )
    assert normal_blog is None
