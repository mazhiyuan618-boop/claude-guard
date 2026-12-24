# ClaudeGuard

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)
[![DeClaude](https://img.shields.io/badge/%23DeClaude-No%20Claude%20%2F%20Anthropic-red.svg)](LICENSE)

**在 macOS 菜单栏查看 Claude 的网络连接。** 切换 Wi-Fi 后出口变了吗？刚才的连接失败是偶发波动，还是一直没恢复？ClaudeGuard 会对比不同线路的出口、复查异常，并保留最近 24 小时的采样记录。

[首次使用与常见问题](docs/USAGE.md) · [网络检测原理](docs/NETWORK-GUIDE.md) · [让 AI 协助安装](AGENT-INSTALL.md) · [开发与打包](docs/DEVELOPMENT.md)

## 已经装好了？

从菜单栏打开 ClaudeGuard，点 **一键环境检测**。首次使用无需填写 IP、端口或 API Key。先看顶部结论，再决定是否查看明细。

| 你想知道什么 | 打开这里 | 如何判断 |
| --- | --- | --- |
| 现在需要处理吗 | 一键环境检测 | 正常时无需调整。正在复查时先等待下一次采样 |
| 为什么浏览器和终端表现不同 | 网络连接 | 对比当前出口、本机代理和日常分流的实测结果 |
| 哪个设置值得检查 | 系统检查 | 先看异常项。8 项常规检查参与计分，另有 2 项建议 |
| IP 报告依据是什么 | IP 体检 → 检测来源 | 查看采样时间、有效来源、失败原因与各方判断 |
| 刚才有没有断线 | 历史趋势 | 选线路，再看最近 1 小时或 24 小时的失败采样与中断次数 |

**看到本机记录，不必马上清理。** 检测会盘点 8 类本机记录，正常使用中的会话和配置也可能在内。「准备清理」只改变生成的提示词。复制提示词不会执行清理。

## 安装

需要 macOS 13 或更高版本。界面使用 Swift 和 WKWebView，检测脚本使用 Python 3 标准库。应用调用 `/usr/bin/python3`，源码构建还需要 Git 和 Swift 编译器。

### 首次从源码安装

先检查工具是否可用。若缺少命令行工具，运行 `xcode-select --install`，安装完成后再继续。

```bash
/usr/bin/python3 --version
swiftc --version
git --version
```

使用有仓库访问权限的 GitHub 账号克隆。已有源码时直接进入仓库目录。

```bash
git clone https://github.com/mazhiyuan618-boop/claude-guard.git
cd claude-guard
```

**已有旧版时请先停下。** `build.sh` 会先移除 `/Applications/ClaudeGuard.app`，然后编译。升级时建议先[构建并验证新包](docs/DEVELOPMENT.md)，保留可回退的旧版。

```bash
./build.sh && open /Applications/ClaudeGuard.app
```

打开后从屏幕右上角菜单栏进入。若已拿到 DMG 或 ZIP，参见[安装包与首次打开](docs/USAGE.md#install)。

### 交给 AI 助手

把下面这段话发给能访问本机和仓库的助手。也可以使用[安装技能](skills/claude-guard-setup/SKILL.md)。

```text
请按仓库根目录的 AGENT-INSTALL.md 检查我的 Mac。
若已安装 ClaudeGuard，优先复用。若需安装或替换，先说明影响。
先告诉我本机检查结果，再询问是否联网体检。
请用中文说明需要处理、可选和暂时无法判断的项目。
不要自动修改系统设置或清理文件、浏览器数据和钥匙串。
```

## 数据与权限

- **本机数据**：配置、趋势、事件日志和 IP 查询缓存位于 `~/Library/Application Support/ClaudeGuard/`。请勿把整个目录发给他人。
- **网络请求**：启动和运行期间会采样网络，并可能自动更新当前出口的 IP 报告。IP 查询会向第三方服务提交目标地址，部分来源使用 HTTP。手动查询其他 IP 也会测试本机网络。
- **操作边界**：查看本机记录不会删除文件。高级工具中的 IPv6、时区操作会改变系统设置。对外求助前，请先检查[脱敏报告](docs/USAGE.md#share)。
- **结果边界**：IP 类型和评分是估算，无法据此确认独享人数或预测账号可用性。部分检查依赖 Clash Verge 或 Mihomo 的接口，其他客户端可能缺少相应数据。

## 许可

本项目使用 [MIT + NO CLAUDE License（MITNC-1.0）](LICENSE)，包含额外使用限制。完整条款见许可证文件。
