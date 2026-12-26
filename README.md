# 网页正文抓取 (`astrbot_plugin_web_fetch`)

> 当前版本 **0.4.0** ｜ 适配 **AstrBot >= 4.16** ｜ **MIT License**
>
> 高可用、严格防 SSRF、支持国内外代理分流、长文无损分页续读与可选 CEP v2 陪伴小屋联动的 AstrBot v4 独立网页正文抓取插件。
>
> *A lightweight, SSRF-hardened, proxy-aware 3-tier web fetch & Markdown extraction plugin for AstrBot v4, featuring lossless offset pagination, strict anti-bot compliance, and optional CEP v2 Companion Cottage integration.*

---

## 架构总览

![astrbot_plugin_web_fetch 系统架构](docs/architecture.png)

---

## 核心特性

- **极简单一工具**：只向大模型暴露一个低噪声工具 `web_fetch(url, max_chars, offset, render_js)`，最小化系统提示词与 Tool Schema Token 开销。
- **纵深 SSRF 安全防护（`core/security.py`）**：
  - 仅允许 `http://` 与 `https://`，拒绝 `file://`、`ftp://`、`gopher://`、`data:` 等危险协议、反斜杠非法主机名与 URL 内嵌账号密码；
  - 拦截环回地址（`127.0.0.0/8`、`::1`）、RFC 1918 私网（`10/8`、`172.16/12`、`192.168/16`）、链路本地与云元数据地址（`169.254.169.254`、`fe80::/10`）、IPv6 ULA（`fc00::/7`）、CGNAT（`100.64/10`）、IPv4-mapped/6to4/Teredo/NAT64 IPv6，以及八进制/十六进制/整数混淆 IP（如 `2130706433`、`0x7f000001`、`127.1`）；
  - 直连通道采用 **`_SSRFPinnedNetworkBackend`** 绑定预校验公网 IP 建连，根除 DNS 重绑定 TOCTOU 窗口，并采用**手动逐跳重定向循环**，在每一次 `301/302/303/307/308` 跳转与无头浏览器全路由子请求前重新执行完整 SSRF 校验；
  - 支持域名白名单与黑名单（黑名单优先级高于白名单）。
- **三层高可用抓取流水线（`core/fetcher.py` & `core/extractor.py`）**：
  1. **Tier 1（极速异步直抓 + 智能代理分流）**：复用异步 `httpx` 连接池（支持 HTTP/2 与 `Accept: text/markdown` 原生直出），自动按「直连域名列表」区分国内直连与海外代理，流式体积限流防内存溢出；正文解码与提取通过 `asyncio.to_thread` 卸载至工作线程防止阻塞主事件循环，完整保留微信公众号 `#js_content`（`visibility: hidden`）等前端解锁正文容器，并经由 `trafilatura`（可选）→ `BeautifulSoup4 + markdownify` → Python 标准库 `html.parser` 三级无 C 编译依赖引擎输出纯净 Markdown。
  2. **Tier 2（Tavily Extract 多 Key 云端兜底，可选）**：当 Tier 1 遇连接超时、空壳页或非验证码访问受限时自动回退；若插件未单独填密钥，可**零重复配置自动复用** AstrBot 核心已配置的 `websearch_tavily_key`，遇到 `401/403/429/432/433` 时自动轮换下一把 Key，并对云端返回内容同样执行人机验证复检。
  3. **Tier 3（无头 Playwright SPA 兜底，可选）**：**仅**当页面为纯前端 JS 渲染空壳（如 `<div id="root"></div>`）或调用方显式指定 `render_js=true` 时按需启动；自动屏蔽图片、字体、音视频与样式表，执行全路由 SSRF 拦截并在结束后立即关闭浏览器释放全部内存；若当前环境未安装 Playwright 或浏览器启动失败，自动优雅降级至 Tier 1/2 并附带清晰中文提示。
- **合规反爬与人机验证边界**：自动识别 Cloudflare Turnstile / Managed Challenge、reCAPTCHA、hCaptcha、Altcha、PerimeterX、DataDome、GeeTest 与登录墙；触发后立即中止并向模型返回清晰坦诚的中文说明，**绝不尝试破解、等待或绕过任何验证码**（同时避免对正文底部带有评论框验证码的正常文章误判）。
- **短时 LRU 缓存与无损分页续读（`core/pagination.py`）**：按规范化 URL（忽略 `#fragment`、默认端口与大小写差异）缓存已提取正文；长文自动在换行边界附近对齐切分并返回精确的 `offset`，续读零遗漏、零重复、毫秒级命中缓存。
- **内置重复抓页工具静态去重（`main.py`）**：可选开启 `suppress_redundant_builtin_fetch_tools = true`，在 `on_llm_request` 中确定性移除 `deepseek_fetch_web_page` 等重复内置读页工具，同时完整保留 `web_search_deepseek` 联网搜索与 KV-Cache 稳定前缀。
- **可选 CEP v2 陪伴小屋联动（`cep_bridge.py`）**：零侵入鸭子类型接入「我会永远陪着你」（`astrbot_plugin_private_companion`）的 `understanding.web` / `models.search` 能力面板与 `web.fetch_article` 服务；支持 7 项安全配置热更新与一键清空缓存，绝不暴露代理凭据、Tavily 密钥或域名黑白名单；未安装陪伴插件时自动静默跳过，零额外依赖。
- **零内置 `logging` 注入式日志架构（`core/logger.py`）**：`core/` 与 `cep_bridge.py` 保持完全脱离 AstrBot 框架，同时由 `main.py` 注入 `astrbot.api.logger`（独立测试退回 `NULL_LOGGER`），全仓库零 `import logging` / `logging.getLogger`，符合插件市场静态审核规范。

---

## 目录结构

```text
astrbot_plugin_web_fetch/
├── main.py                  # AstrBot v4 唯一框架入口（web_fetch 工具、静态去重与生命周期）
├── cep_bridge.py            # 独立 MIT-safe CEP v2 能力面板与 web.fetch_article 服务桥接
├── metadata.yaml            # 插件元数据
├── _conf_schema.json        # AstrBot WebUI 中文配置表单
├── CHANGELOG.md             # 版本更新日志
├── docs/
│   ├── architecture.png     # 高清系统架构图
│   └── architecture.html    # 架构图矢量源码
├── core/                    # 100% 脱离 AstrBot 框架的核心模块
│   ├── config.py            # 强类型配置解析、非有限数钳制与核心 Tavily Key 自动复用
│   ├── errors.py            # 结构化中文异常体系（SSRF / 验证码 / 不支持类型 / 抓取失败）
│   ├── extractor.py         # HTML→Markdown 提取、编码纠偏、微信 #js_content 与挑战检测
│   ├── fetcher.py           # 三层抓取流水线、DNS-Pinning 传输层、多 Key 轮换与 Playwright 兜底
│   ├── logger.py            # 依赖注入日志接口（LoggerLike / NullLogger）
│   ├── pagination.py        # 规范化 URL TTL/LRU 缓存与无损 offset 分页切片
│   └── security.py          # SSRF 纵深校验、混淆 IP 解析与域名黑白名单
└── tests/                   # 全量自动化单元测试与合规护栏套件
```

---

## 安装与部署

1. 将本插件目录 `astrbot_plugin_web_fetch` 放入 AstrBot 插件目录（如 `data/plugins/astrbot_plugin_web_fetch`），或通过 AstrBot 管理后台从 Git 仓库安装。
2. 依赖均为纯 Python 轻量包（`httpx`、`beautifulsoup4`、`markdownify`），无需任何 C/Rust 编译环境；AstrBot v4 运行环境默认已自带。
3. 如需启用 **Tier 3 无头浏览器 SPA 兜底**，确保环境中已安装 `playwright` 及 Chromium 内核（例如已配置 `PLAYWRIGHT_BROWSERS_PATH` 或运行 `playwright install chromium`）。
4. 重载插件并在 AstrBot WebUI「插件配置 → 网页正文抓取」中按需调整参数（若已安装陪伴插件，也可在陪伴小屋能力面板直接调节 7 项安全参数并查看实时状态）。

---

## 配置说明（`_conf_schema.json`）

| 配置项 | 中文名称 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `enabled` | 启用网页正文抓取 | `true` | 关闭后隐藏 `web_fetch` 工具与 CEP 服务 |
| `proxy_url` | 代理服务器地址 | `""` | 如 `http://127.0.0.1:7890` 或 `socks5://127.0.0.1:7890`，留空则直连/跟随环境变量 |
| `allow_tun_fake_ip` | 兼容 Clash/Mihomo TUN 虚拟网卡（Fake-IP）模式 | `false` | 本机开启全局 TUN 且未填 `proxy_url` 时开启，仅放行公网域名解析出的 `198.18.0.0/15`，不削弱本机/局域网/明文 IP 的 SSRF 防护 |
| `proxy_bypass_domains` | 直连域名列表（不走代理） | `[".cn", "bilibili.com", ...]` | 命中列表域名及其子域名时绕过代理直接连接 |
| `timeout_sec` | 默认抓取超时（秒） | `15.0` | 单次 HTTP / Tavily 请求超时（2–120 秒） |
| `default_max_chars` | 单页返回字符上限 | `8000` | 单次调用默认返回的最大字符数 |
| `hard_max_chars` | 单次调用最大字符保护上限 | `24000` | 防止模型传入极大 `max_chars` 撑爆上下文 |
| `max_download_mb` | 单页最大下载体积（MB） | `5.0` | 流式读取内存保护上限 |
| `cache_ttl_sec` | 网页正文缓存时长（秒） | `600` | 分页续读缓存有效期（设 `0` 关闭） |
| `cache_max_entries` | 最多缓存的网页数量 | `64` | 内存 LRU 缓存容量上限 |
| `tavily_fallback_enabled` | 启用 Tavily Extract 云端兜底 | `true` | 留空下方 Key 时自动复用 AstrBot 核心 `websearch_tavily_key` |
| `tavily_api_key` | Tavily API Key（可选） | `""` | 显式填写时会覆盖核心密钥 |
| `playwright_fallback_enabled` | 启用无头浏览器 SPA 兜底 | `false` | 仅在 SPA 空壳或 `render_js=true` 时启用 |
| `playwright_timeout_sec` | 无头浏览器渲染超时（秒） | `20.0` | Tier 3 渲染等待超时 |
| `allowed_domains` | 域名白名单 | `[]` | 留空不限制；填写后仅放行列表内域名及子域名 |
| `blocked_domains` | 域名黑名单 | `[]` | 始终拦截的域名及子域名（优先级高于白名单） |
| `suppress_redundant_builtin_fetch_tools` | 隐藏内置重复抓页工具 | `false` | 开启后每轮静态隐藏 `deepseek_fetch_web_page` 等重复读页工具，同时完整保留 `web_search_deepseek` 搜索工具与 KV-Cache 稳定前缀 |

---

## 避免 `deepseek_fetch_web_page` 顶替 `web_fetch`（不丢失 `web_search_deepseek`）

当 AstrBot 核心开启 `web_search: true` 且 `websearch_provider: "deepseek"` 时，核心会同时注入 `web_search_deepseek` 与 `deepseek_fetch_web_page`，且 `web_search_deepseek` 描述中会引导模型去调 `deepseek_fetch_web_page`（无分页、无缓存、无长度防截断、无 SSRF 策略控制）。

推荐通过以下**任一方式**让 `web_search_deepseek`（搜索）+ `web_fetch`（读页）优雅分工，**绝不丢失联网搜索**：

1. **插件一键静态去重（推荐，零改 AstrBot 核心代码）**：在 `astrbot_plugin_web_fetch` 配置中开启 **`suppress_redundant_builtin_fetch_tools = true`**。插件会在每次 `on_llm_request` 中**确定性静态移除**重复的内置读页工具（`deepseek_fetch_web_page`、`tavily_extract_web_page`、`firecrawl_extract_web_page`、`exa_get_contents`），**完整保留 `web_search_deepseek`**，既节省每轮 Tool Schema Token，又保证工具列表每轮恒定、完全兼容 KV-Cache。
2. **宿主/陪伴插件工具白名单收口**：若在下游插件（如 `private_companion`）中维护精简工具白名单，可放行 `web_search_deepseek` 与 `web_fetch` 并显式排除 `deepseek_fetch_web_page`。

> **安全边界提醒**：本插件严格定位为**无状态公网只读阅读工具**，遇到登录墙或验证码时只会如实回报，**绝不**自动回退至管理员专属已登录浏览器（如 `admin_only` 的 `bsk_browser`），防止越权与间接提示词注入泄露登录态。

---

## 工具接口与分页示例

模型调用参数：

```json
{
  "url": "https://docs.python.org/3/library/asyncio.html",
  "max_chars": 8000,
  "offset": 0,
  "render_js": false
}
```

典型返回头：

```text
标题：asyncio — Asynchronous I/O
链接：https://docs.python.org/3/library/asyncio.html
抓取通道：HTTP 代理
分页状态：返回第 1–7935 字，共 21480 字，可用 offset=7935 继续阅读
---
...（纯净 Markdown 正文）...

[提示：后续仍有 13545 字，可调用 web_fetch(url="https://docs.python.org/3/library/asyncio.html", offset=7935) 继续阅读]
```

---

## 开发与测试

所有核心模块（`core/` 与 `cep_bridge.py`）完全解耦 AstrBot 框架，可直接运行自动化测试：

```powershell
pytest -v
```

测试覆盖：
- `tests/test_security.py`：IPv4/IPv6 私网、回环、云元数据、混淆 IP、DNS 解析拦截、黑白名单
- `tests/test_extractor.py`：HTML→Markdown 提取（BS4 与 stdlib 回退）、GBK 编码纠偏、SPA 空壳检测、验证码/登录墙检测与防误判
- `tests/test_pagination.py`：URL 规范化、TTL/LRU 淘汰、无损多页拼接与中文进度提示
- `tests/test_fetcher.py`：代理分流、重定向 SSRF 拦截、流式体积限制、验证码即时中止、Tier 1→2→3 降级链路
- `tests/test_v020_upgrades.py`：微信公众号 `#js_content` 正文保留、缺 Playwright 优雅降级、工作线程卸载、Tavily `432/433` 多 Key 轮换、原生 Markdown/HTTP2 与内置工具防冲突
- `tests/test_cep_bridge.py`：MIT-safe 零框架导入边界、CEP v2 能力面板状态与 7 项热更新、零密钥脱敏、`web.fetch_article` 服务硬拦截与端到端生命周期
- `tests/test_plugin.py`：配置严格解析、主机密钥复用、AstrBot v4 生命周期不变量、注入式日志与插件市场静态合规校验

---

## 许可协议

本项目采用 [MIT License](LICENSE) 开源发布。
