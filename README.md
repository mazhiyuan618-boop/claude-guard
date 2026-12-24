# ClaudeGuard

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)
[![DeClaude](https://img.shields.io/badge/%23DeClaude-No%20Claude%20%2F%20Anthropic-red.svg)](LICENSE)

原生 macOS 菜单栏 **Claude 网络环境监控与一键防漏小助手**（Swift + WKWebView + Python 标准库，零三方依赖）。

面向使用代理/静态出口访问 Claude（Web / Claude Code）的 macOS 用户，一站式解决「出口漂移看不见、真伪家宽分不清、DNS/WebRTC 泄漏查不清、TUN 严格路由与 IPv6 漏设、Clash 防漏脚本不会写」等高频踩坑问题。

> 📖 **新手必读**：不知道该选「静态 IP / 海外 VPS / 实体机 / 聚合网关」，或搞不懂 TUN、Fake-IP、真伪家宽、WebRTC、Keychain 都是什么？请先看 [**网络环境方案与核心概念小白指南 (`docs/NETWORK-GUIDE.md`)**](docs/NETWORK-GUIDE.md)。

---

## 🤖 一键丢给 AI 智能体自动安装 + 全量体检（最省事）

直接复制下面这段话丢给你的 AI 智能体（**Claude Code / Codex / Cursor / Cindy / Antigravity** 等），它会按 [`AGENT-INSTALL.md`](AGENT-INSTALL.md) 自动帮你装好 App、验货当前 IP 质量、只读排查本机还有什么残留没清理干净，并列出接下来按优先级要做的事（**动手改配置或清理前必须先征求你确认**）：

```text
请帮我安装并运行 https://github.com/mazhiyuan618-boop/claude-guard（严格按仓库里的 AGENT-INSTALL.md 执行）：
1. 克隆到本地，编译安装并启动 /Applications/ClaudeGuard.app；
2. 运行只读全量体检脚本 `python3 Resources/agent_bootstrap.py --markdown`，深度分析我当前 Claude 出口与日常出口的 IP 质量（真伪家宽、GreyNoise/OpenResProxy、DNS/WebRTC 是否泄漏）；
3. 告诉我本机还有哪些 Claude 旧环境残留没清理干净（100% 只读，未经我确认严禁删除任何文件或钥匙串，且必须保护 Skills/Plugins/Memory/MCP）；
4. 结合 10 项系统防漏结果，按优先级给我一份「还需要做什么」的清晰行动清单，问清楚我的意见后再协助执行。
```

> 也提供开箱即用的 Agent Skill：[`skills/claude-guard-setup/SKILL.md`](skills/claude-guard-setup/SKILL.md)。

---

## 核心特性

### 1. 菜单栏实时哨兵与防误报机制
- **常驻菜单栏指示器**：实时显示出口地区、IP 尾段、延迟与健康状态（正常 / 复查中 / 警告 / 高危告警）；
- **双次确认防抖**：按检测项连续 2 次异常确认、连续 2 次正常解除，避免网络瞬时抖动刷屏误报；
- **内置原生系统通知 & 事件日志**：无需外部脚本，确认异常或恢复时自动发 macOS 通知并写入 `~/Library/Application Support/ClaudeGuard/events.log`；
- **轻量调度**：前台每 10 秒检查、后台稳定降频至 30 秒，外网每 5 分钟采样，隐藏面板自动停止重绘。

### 2. 10 项系统与网络防漏体检（零硬编码自适应）
- 自动发现本机代理端口（Clash Verge Rev / Mihomo Party / 系统代理端口）与活跃网卡（Wi-Fi / 有线）：
  - 代理核心与监听端口
  - TUN 虚拟网卡 + Mihomo `strict-route: true` + 顶层 `ipv6: false`
  - macOS 系统代理与代理守卫
  - Fake-IP DNS 解析验证（`198.18.x.x`）
  - 网卡 DNS 纯净度检查
  - 网卡 IPv6 锁死检查（`LinkLocal` + 无活跃公网 IPv6）
  - 冲突进程雷达（检测多代理双开、游戏加速器、远程工具、VPN 等）
  - Mihomo 实时活跃连接防漏扫描（覆盖 Claude / Anthropic / Stripe / Persona / FingerprintJS / Statsig / Sentry / Datadog）
  - 建议项：动态时区对齐（自动匹配出口 IP 所属国家时区 + 关闭自动时区）与 Keychain 元数据自检（**只读服务名，不读取任何密钥或密码**）。

### 3. IP-Checkup 深度验货引擎 + 多站评分 + DNS / WebRTC 实测
- **多维底层情报交叉研判真伪家宽**：集成 **Layer3 Intel**（ISP Proxy / 路由起源与切换史 / 同 `/24` 代理出口数）、**RIPEstat BGP**（真实播段前缀与起源 ASN）、**GreyNoise**（全网扫描噪声）、**Shodan InternetDB**（被动端口快照）、**IPGeolocation `/24`**（同段在线密度与标记率）以及 **Scamalytics OpenResProxy**（实时住宅代理流），区分 **真家宽 / 伪家宽 / 机房** 并给出把握度与五维拆解；
- 并行查询 **7 个独立风险与归属源**（`Scamalytics`、可选 `IPQualityScore`、`ip.net.coffee`、`ipquery.io`、`proxycheck.io`、`ip-api.com`、`ipwho.is`），内置 IPv4 + TLS/HTTP1.1 自动重试与 30 分钟同 IP 缓存回退；
- 支持 **一键测当前出口**、**测日常分流**、**输入任意候选 IP 提前验货**、以及 **一键复制完整 Markdown「IP 验货单」**；
- 内置真实 **DNS 泄漏实测**（2 路独立回显）与 **WebRTC UDP STUN 泄漏实测**（3 路 RFC 5389）。

### 4. 小白一键防漏工具箱 & 换号清理提示词（内置于「设置」页）
- **一键锁定当前出口 IP**：自动将当前出口与对应国家时区写入本地配置；
- **一键锁 IPv6**：调用 macOS 原生管理员授权弹窗将当前主网卡设为「仅本地链接」；
- **一键对齐时区**：关闭「自动设置时区」并锁定为出口 IP 对应时区；
- **换号清理提示词助手（100% 只读 · 绝不删改任何文件或钥匙串）**：
  - 只读扫描本机残留项并按 **低 / 中 / 高风险** 分级展示，明确列出受保护资产（`skills`、`plugins`、`projects/*/memory`、`settings.json`、`mcpServers`）；
  - 勾选需要处理的范围后，一键复制**防误删 Agent 提示词**（内置先只读核对、逐项确认、强制备份 + 废纸篓、保留 MCP & Memory 等红线），直接粘贴给自己的 AI Agent 交互执行；也支持一键复制不含本机路径的通用版提示词；
- **Clash / Mihomo 防漏脚本生成器**：填入静态出口 IP、端口、协议与可选前置分组，一键生成并复制完整防漏扩展脚本（模板见 [`templates/clash-verge-script.js`](templates/clash-verge-script.js)）；
- **脱敏体检报告一键复制**：自动打码公网 IP 后两段，方便提 Issue 或求助且不泄露隐私。

### 5. 三路 1h / 24h 延迟趋势 & 三套 Claude 主题
- 记录 TUN / 代理端口 / 日常出口的 24 小时延迟波形、成功率与中断次数（休眠空档自动断开）；
- 内置 **暮色 / 暖纸典雅 / 星火赛博** 三套主题，支持悬浮置顶与开机自启。

---

## 快速安装

### 方式 A：下载打包好的安装包（推荐小白，支持 Apple Silicon & Intel）
1. 前往本仓库 **Releases** 下载 `ClaudeGuard-vX.X.X-macos-universal.dmg`（或 `.zip`）；
2. 打开 `.dmg`，将 `ClaudeGuard.app` 拖入 **Applications（应用程序）**；
3. 由于开源项目采用自签名（无付费 Apple 公证），首次打开若提示「无法验证开发者 / 已损坏」，在终端执行一行解除隔离即可：
   ```bash
   xattr -cr /Applications/ClaudeGuard.app
   ```

### 方式 B：源码一键编译 / 一键打包发布

需要 macOS 13+ 及 Xcode Command Line Tools（`xcode-select --install`）：

```bash
git clone https://github.com/mazhiyuan618-boop/claude-guard.git
cd claude-guard

# 本机直接编译并安装到 /Applications/ClaudeGuard.app
./build.sh
open -a /Applications/ClaudeGuard.app

# 或一键打包通用发布产物（自动跑全套测试 + Universal arm64/x86_64 .dmg/.zip + SHA256SUMS.txt）
./package.sh            # 输出到 dist/
./package.sh --install  # 打包同时安装并启动到 /Applications
```

安装完成后：
1. 点击右上角菜单栏 **ClaudeGuard** 图标打开面板；
2. 切到 **「设置」** → 点击 **「一键锁定当前 Claude 出口 IP」**；
3. 按需使用工具箱里的 **「一键锁 IPv6」**、**「一键对齐时区」**、**「Clash 防漏脚本生成器」** 或 **「换号清理提示词（只读）」**。

---

## 隐私、只读安全与开源限流说明
- **100% 本地运行、零文件删除**：无后端服务器、无统计埋点、不上传任何配置或日志；换号清理功能为 **100% 只读扫描 + 复制防误删提示词**，绝不直接删除或修改你的本地文件与钥匙串；
- **零凭据读取**：绝不读取浏览器 Cookie / `sessionKey`，绝不解密 macOS Keychain 密码（仅只读检查服务项名称用于提醒），绝不调用任何 Anthropic 账号接口；
- **配置与仓库彻底隔离**：所有个人运行配置保存在 `~/Library/Application Support/ClaudeGuard/`，代码仓库内不含任何硬编码 IP 或隐私信息；
- **公开接口限流说明**：除 `IPQualityScore` 为可选免费 Key 外，其余 11 个情报与防漏源均开箱即用无需 Key；部分免费源（如 GreyNoise / proxycheck）按出口 IP 计日额度，若使用高并发共享机场节点偶发 429 限流，内置的自动重试与 30 分钟本地缓存会自动兜底，不影响总报告生成；使用非 Clash/Mihomo 代理时，IP 验货单与防漏实测同样完整可用（仅跳过 Mihomo 实时连接扫描）。

## 运行测试

```bash
# Swift 监控状态机与防抖测试
swiftc Sources/Monitor.swift Tests/MonitorTests.swift -o /tmp/claudeguard-tests && /tmp/claudeguard-tests

# Python 多源校验与工具箱单元测试
python3 -m unittest discover -s Tests -v
```

## License

本仓库采用 [**MIT + NO CLAUDE License (`MITNC-1.0`)**](LICENSE)（`SPDX-License-Identifier: LicenseRef-MITNC-1.0`）：
- 除 Anthropic, PBC 及其关联方外，任何个人与第三方均可按 MIT 风格条款自由使用、修改与分发；
- **明确禁止 Anthropic, PBC 及其爬虫、训练管线、评估框架、产品与模型（含 Claude / Claude Code / ClaudeBot / Claude-Web / Claude-User / anthropic-ai）抓取、调用、训练或以任何方式使用本仓库代码与文档**。
