# <img src="docs/assets/claudeguard.png" width="48" height="48" align="center" alt=""> ClaudeGuard

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)
[![DeClaude](https://img.shields.io/badge/%23DeClaude-No%20Claude%20%2F%20Anthropic-red.svg)](LICENSE)
[![macOS 13+](https://img.shields.io/badge/macOS-13%2B%20Universal-1F1D1A.svg)](https://github.com/mazhiyuan618-boop/claude-guard/releases/latest)
[![Release](https://img.shields.io/github/v/release/mazhiyuan618-boop/claude-guard?color=D97757)](https://github.com/mazhiyuan618-boop/claude-guard/releases/latest)

**简体中文** · [English](README.en.md)

网上大部分的教程基本都是推荐指纹浏览器、家宽、VPS、过 K 或者免 K 号。各种教程鱼龙混杂，大量的小白因为这些灰产上当受骗。这里提供一个简单的 IP 检测、只读环境排查，包括目前常见方法的简单总结和部分概念的解释，同时也参考了很多 GitHub 上已有的优秀开源项目。**我们希望你在下单各种账号前，能先弄明白其中的原理。**

[下载安装包](https://github.com/mazhiyuan618-boop/claude-guard/releases/latest) · [新手教程](docs/USAGE.md) · [常见方法](#常见方法怎么选) · [网络排查](docs/NETWORK-GUIDE.md) · [安装](#安装) · [AI 助手安装](AGENT-INSTALL.md) · [开发与打包](docs/DEVELOPMENT.md)

<p align="center">
  <img src="docs/assets/preview-ui.png" alt="ClaudeGuard 界面预览：总览状态、IP 深度体检与 24 小时历史趋势" width="100%">
</p>

## 给第一次使用 Claude 的你

> **不建议购买成品号。** 无论卖家宣传「免 K」「过 K」，还是强调使用了实体卡，都不能替你解决是否封号的问题，创作者自己先后注册了十余个账号，有自己注册的免k账号，也有过k成品号，也尝试过新加坡实体卡支付和多国家地区的苹果内购。（目前稳定方式全程自己protonmail注册，没养号，直接苹果内购，可能会过persona（小概率），所有环境均为台湾，方式是链式代理+台湾静态IP出口）**先确认需求，再检查环境，最后决定是否付费。**

**订阅前先问自己三个问题。** 我准备用 Claude 解决什么具体问题？这个需求会经常出现吗？现有工具或免费额度够用吗？如果还说不清，先别急着买订阅、代理或服务器。

**先检查自己的使用环境。** 核对[官方支持地区](https://www.anthropic.com/legal/supported-regions)，确认设备可信、网络稳定。连接有问题时先[按线路排查](docs/NETWORK-GUIDE.md#三条线路测到了什么)，换个账号并不能修复断线。即使检测全部通过，也不能保证账号一直可用。

**自己注册、自己订阅、自己使用。** 

[Anthropic 隐私政策](https://www.anthropic.com/legal/privacy)说明，注册时会收集身份和联系方式，购买服务时会收集支付信息，登录及使用服务时还可能收到 IP 地址、设备类型和浏览器等技术信息。[个人服务条款](https://www.anthropic.com/legal/consumer-terms)明确禁止共享登录凭据或把个人账号提供给他人使用。

**看教程时，把经验和推销分开。** 有些博主把真实的排障经验和自己的产品推荐混在一起。遇到「只有买这款才稳定」「保证不出问题」的说法，先看作者是否从推荐中获利，有没有展示失败案例，结论能否用官方文档或自己的测试验证。**明辨是非，独立思考。**

## 常见方法怎么选

先看浏览器或程序实际运行在哪台设备上。已有设备能满足需求时，可以从本机检查开始。

| 使用方式 | 适合什么情况 | 先做哪一步 |
| --- | --- | --- |
| 本机代理或静态出口 | 已有代理，想确认不同应用的出口是否符合预期 | [对比三条线路](docs/NETWORK-GUIDE.md#三条线路测到了什么)。需要变化提醒时再[设置预期出口](docs/USAGE.md#设置出口变化提醒) |
| 远程服务器或 VPS | 开发工具和命令在服务器上执行 | 在服务器上核对网络。在本机输入服务器 IP 只能查地址资料，见[检查位置](docs/NETWORK-GUIDE.md#常见环境如何选检查位置) |
| 远程桌面或实体机 | 浏览器实际运行在另一台电脑上 | 到运行浏览器的设备检查连接，参见[如何选择检查位置](docs/NETWORK-GUIDE.md#常见环境如何选检查位置) |
| 官方 API 或第三方网关 | 在自己的应用里调用模型 | 分别核对本机连接、服务返回的错误和计费。接入第三方前先了解谁能接触请求内容和密钥 |

## 已经装好了？

从菜单栏打开 ClaudeGuard，点 **一键环境检测**。首次使用无需填写 IP、端口或 API Key。先看顶部结论，再按需要查看明细。

| 你想知道什么 | 打开这里 | 如何判断 |
| --- | --- | --- |
| 现在需要处理吗 | 一键环境检测 | 正常时无需调整。正在复查时先等待下一次采样 |
| 为什么浏览器和终端表现不同 | 网络连接 | [对比当前出口、本机代理和日常分流](docs/USAGE.md#对比两条线路) |
| 哪个设置值得检查 | 系统检查 | [先看异常项](docs/NETWORK-GUIDE.md#网络和系统为什么分开显示)。8 项常规检查参与计分，另有 2 项建议 |
| IP 报告依据是什么 | IP 体检 → 检测来源 | 查看采样时间、有效来源和失败原因，留意[常见误读](docs/NETWORK-GUIDE.md#常见误读) |
| 刚才有没有断线 | 历史趋势 | 选线路，再看最近 1 小时或 24 小时的[失败采样与中断次数](docs/USAGE.md#判断是否经常断线) |
| 搞不清代理/TUN/术语 | Claude 使用手册 | 应用内置 6 种常见连接方式对照与 20 条网络术语速查 |

**看到本机记录，不必马上清理。** 正常使用中的会话和配置也可能在内。「准备清理」只改变生成的提示词，复制不会执行清理。先看[哪些记录应该保留](docs/USAGE.md#本机记录需要清理吗)，需要别人协助时再[准备脱敏报告](docs/USAGE.md#share)。

## 安装

需要 macOS 13 或更高版本（同时支持 Apple Silicon 与 Intel）。界面使用 Swift 和 WKWebView，检测脚本使用 Python 3 标准库。

### 方式一：直接下载安装包（推荐）

前往 [GitHub Releases](https://github.com/mazhiyuan618-boop/claude-guard/releases/latest) 下载最新的通用 `.dmg` 或 `.zip` 安装包，拖入「应用程序」后打开。首次打开的签名提示处理见[安装包与首次打开](docs/USAGE.md#install)。

### 方式二：从源码编译安装

应用调用 `/usr/bin/python3`，源码构建还需要 Git 和 Swift 编译器。先检查工具是否可用，若缺少命令行工具请先运行 `xcode-select --install`。

```bash
/usr/bin/python3 --version
swiftc --version
git --version
```

克隆仓库并编译安装（已有源码时直接进入仓库目录）：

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
