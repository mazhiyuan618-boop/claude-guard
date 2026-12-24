# ClaudeGuard · AI Agent 一键安装与全面体检手册

> 本手册专为 **AI 智能体（Claude Code / Codex / Cursor / Cindy / Antigravity 等）** 设计。用户只需把本仓库链接或 README 顶部的「一键提示词」丢给 Agent，Agent 按以下 4 步即可完成**安全安装 + IP 深度验货 + 只读残留排查 + 下一步行动建议**。

---

## 硬性安全纪律（Agent 必须遵守）

1. **只读诊断优先**：未经用户明确确认，**严禁删除或修改**用户的 `~/.claude/`、`~/.claude.json`、`~/.claude/settings.json`、浏览器数据或任何 macOS Keychain 项。
2. **保护用户有价值资产**：永远不得删除 `~/.claude/skills/`、`~/.claude/plugins/`、`~/.claude/projects/*/memory/`、`~/.claude/scheduled-tasks/`、`~/.claude.json` 中的 `mcpServers`、`~/Library/Application Support/Claude/claude_desktop_config.json`。
3. **禁止泄露凭据**：不得读取、输出或上传任何 OAuth Token、API Key、Cookie 或钥匙串密码明文。
4. **先诊断、再询问、后动手**：安装完 `ClaudeGuard.app` 并完成全量只读体检后，先向用户汇报清晰结论与待办清单，**征得用户逐项同意后再执行任何系统修改或环境清理**。

---

## 执行步骤

### Step 1：检查环境并一键安装启动 `ClaudeGuard.app`

检查操作系统为 macOS 13+ 且已具备 `swiftc` 与 `python3`（若缺少 `swiftc`，提醒用户执行 `xcode-select --install` 或直接从 GitHub Releases 下载 Universal `.dmg`）：

```bash
# 如尚未克隆仓库（推荐目录 ~/bin/claude-guard）
git clone https://github.com/mazhiyuan618-boop/claude-guard.git ~/bin/claude-guard
cd ~/bin/claude-guard

# 编译、自签名、安装到 /Applications/ClaudeGuard.app 并启动菜单栏图标
./build.sh
open -a /Applications/ClaudeGuard.app
```

> 若用户已克隆到其他目录，直接在当前仓库根目录执行 `./build.sh && open -a /Applications/ClaudeGuard.app`。

### Step 2：一键运行全量只读诊断（IP 质量 + 防漏体检 + 残留审计）

执行内置的纯只读诊断入口（不修改任何文件与钥匙串）：

```bash
python3 Resources/agent_bootstrap.py --markdown
```

（若 Agent 需要结构化字段做二次分析，可运行不带 `--markdown` 的 `python3 Resources/agent_bootstrap.py` 获取完整 JSON。）

该命令会自动并行完成 3 项核心诊断：
1. **IP 深度验货（IP-Checkup 引擎）**：探测当前 Claude 出口 IP（若日常分流出口不同，也会一并测出），整合 **Layer3 Intel、RIPEstat BGP、GreyNoise、Shodan InternetDB、IPGeolocation `/24`、Scamalytics（含 OpenResProxy）、ip.net.coffee 等 11 路免 Key 情报 + 2 路 DNS 泄漏 + 3 路 WebRTC STUN 实测**，给出真家宽 / 伪家宽 / 机房判定、把握度与综合评分。
2. **本机 10 项系统防漏检查 & 方案识别**：自动识别本地网络方案（链式静态落地 / 全局 TUN / 混合代理 / 第三方中转 / 裸连），检查 TUN `strict-route`、`ipv6: false`、Fake-IP、网卡 DNS、IPv6 锁死、冲突软件（加速器/VPN/远程工具）、活跃连接、时区与 Keychain 元数据。
3. **只读环境残留审计**：按 **🟢 低风险 / 🟡 中风险 / 🔴 高风险** 盘点本机还有哪些 Claude 旧缓存、旧身份字段、设备标记、Keychain 项、中转变量、多号目录尚未清理，并列出已锁死保护的 Skills / Plugins / Memory / MCP。

### Step 3：向用户输出人话体检总报告（必须回答以下 4 个问题）

拿到 Step 2 结果后，用清晰、简明、通俗的中文向用户汇报：

1. **安装状态**：确认 `/Applications/ClaudeGuard.app` 已安装并启动（提示用户查看右上角菜单栏图标）。
2. **IP 质量结论**：
   - 当前 Claude 出口（以及日常分流出口，如有）分别是什么类型（**真家宽 / 伪家宽 / 机房**，把握度如何）、综合评分几分；
   - 有没有致命隐患（如 GreyNoise 扫描噪声、OpenResProxy 住宅代理命中、DNS/WebRTC 泄漏、受限地区）；
   - 是否建议继续使用或更换。
3. **本机还有什么没清理干净**：
   - 明确区分**「用户当前仍有正常在用账号」**与**「旧号已封/准备换全新环境」**：
     - 如果用户当前账号正常在用：**明确提醒不要清理当前正在使用的凭据与 Keychain**，只提示可安全清理的低风险缓存或需要隔离的第三方中转变量；
     - 如果用户准备换新号：按低 / 中 / 高风险逐条列出尚未清理的残留项（尤其是是否残留 `Claude Code-device-keys`），强调哪些有用资产（Skills / Plugins / Memory / MCP）会永久保留。
4. **接下来还需要做什么（按 P0 → P1 → P2 排序）**：
   - 例如：一键锁网卡 IPv6、关闭自动时区并对齐出口地区、在 Clash 中开启 `strict-route: true` 与 `ipv6: false`、关闭冲突加速器/远程后台、在 `ClaudeGuard` 设置中锁定当前预期出口 IP、单独配置干净的 Brave 浏览器等。
   - **结尾询问用户**：哪些项目需要你现在帮他一步步执行（系统加固 / 生成防漏脚本 / 按需备份清理残留）？

### Step 4：仅在用户明确同意后执行后续动作

- 如用户同意做**环境清理**：先执行 `python3 Resources/env_audit.py build-prompt '{"selected":[...]}'` 获取完整防误删红线，务必做到**先 `⌘Q` 退出 Claude → `0700` 时间戳备份 + SHA-256 校验 → 外科手术保留 `mcpServers` → 移除项进 `~/.Trash/`（禁止 `rm -rf`）→ Keychain 删除前再次确认**。
- 如用户同意做**网络加固**：可引导用户在 `ClaudeGuard`「设置」页点击「一键锁 IPv6」「一键对齐时区」「一键锁定出口 IP」「防漏脚本生成器」，或在终端征得授权后协助完成。
