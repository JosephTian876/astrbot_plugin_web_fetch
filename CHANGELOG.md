# 更新日志

## 0.3.0

### 新增
- 新增独立、MIT-safe 的 **CEP v2 通用能力面板与 `web.fetch_article` 服务桥接 (`cep_bridge.py`)**：
  - 通过纯鸭子类型发现机制按需接入「我会永远陪着你」（`astrbot_plugin_private_companion`）陪伴小屋的 `understanding.web` / `models.search` 能力槽位，提供实时运行状态、7 项安全配置热更新与一键清空缓存操作；
  - 向宿主暴露 `web.fetch_article` 通用正文读取服务，强制遵循 `render_js=False`、字符预算与超时边界，并原样保留 `blocked`（SSRF 拦截）与 `challenge`（验证码/登录墙）硬终止语义；
  - 严格执行零密钥与零黑白名单脱敏策略，未安装陪伴插件或宿主版本较旧时自动静默跳过，零额外依赖。
- 新增 **注入式日志接口 (`core/logger.py`)**：由 `main.py` 将 `astrbot.api.logger` 注入 `WebFetchService` 与 `WebFetchCepBridge`（独立测试退回 `NULL_LOGGER`），移除全仓库所有 `import logging` / `logging.getLogger` 并新增 AST 静态合规单测护栏，满足 AstrBot 插件市场日志规范。
- 新增系统架构总览图 (`docs/architecture.png`) 并同步更新 `README.md` 与 `CHANGELOG.md`。

## 0.2.0

### 新增与优化
- **微信公众号 `#js_content` 正文无损保留**：修复提取器误删带有 `visibility: hidden` 样式的大段前端解锁正文容器（如微信公众号 `#js_content` / `.rich_media_content`）的问题，同时继续精准过滤微小隐藏广告与导航噪声，并优化标题提取与模板扫描短路径。
- **可选静态隐藏内置重复抓页工具 (`suppress_redundant_builtin_fetch_tools`)**：在 `on_llm_request` 中确定性隐藏 `deepseek_fetch_web_page`、`tavily_extract_web_page`、`firecrawl_extract_web_page`、`exa_get_contents`，完整保留 `web_search_deepseek` 联网搜索与 KV-Cache 稳定前缀。
- **优雅降级与非阻塞提取**：当 `render_js=true` 但环境未安装 Playwright 或 Chromium 启动失败时，自动降级至 Tier 1 / Tier 2 并附带清晰中文提示；将解码、HTML 提取与反爬检测通过 `asyncio.to_thread` 卸载至工作线程。
- **Tier 1 / Tier 2 传输增强**：Tier 1 支持 `Accept: text/markdown` 原生直出与自动 HTTP/2（检测到 `h2` 时）；Tier 2 Tavily 多 Key 轮换新增 `432` / `433` 限额状态码自动切 Key。
- 强化 `web_fetch` 工具描述，引导模型优先使用无损分页续读。

## 0.1.1

### 修复与加固
- 加固配置数值解析，拒绝 `NaN` / `Inf` 等非有限数值导致异常。
- 规范化 Playwright / Chromium 的 `socks5h://` 代理地址映射为 `socks5://`。
- 修复插件启停切换时已注册 `web_fetch` 工具 `active` 状态同步。

## 0.1.0

### 新增
- 首次发布独立 AstrBot v4 网页正文抓取插件 `astrbot_plugin_web_fetch`（**网页正文抓取**）。
- 实现纵深 SSRF 安全防线（`core/security.py` + `_SSRFPinnedNetworkBackend` IP 绑定防 DNS 重绑定、逐跳重定向校验、Playwright 3xx 预检与反斜杠主机名拦截）。
- 实现三层递进抓取流水线（Tier 1 代理分流 `httpx` → Tier 2 Tavily Extract 兜底 → Tier 3 资源拦截无头 Playwright SPA 渲染）、合规验证码/登录墙即停机制与 TTL/LRU 缓存无损 `offset` 分页续读。
