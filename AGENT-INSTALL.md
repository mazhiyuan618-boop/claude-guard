# 用 AI 助手安装与检查 ClaudeGuard

[返回首页](README.md) · [面板操作](docs/USAGE.md) · [构建与升级](docs/DEVELOPMENT.md)

把下面的请求和本仓库交给能够访问目标 Mac 的助手。只想检查本机时，保留第一段即可。

```text
请检查这台 Mac 是否具备运行 ClaudeGuard 的条件，以及是否已经安装。
如果已安装，请复用现有版本。只读检查本机记录，给我脱敏摘要。
不要自动修改设置或删除任何数据。

如果需要安装、启动应用或运行联网体检，请先说明影响并确认授权。
检查后告诉我哪些问题需要处理、哪些可以暂时不管、哪些还没查到。
```

## 1. 识别目标设备与现有安装

在用户指定的 Mac 上执行。若助手运行在另一台设备上，应先确认命令实际作用于目标 Mac。

```bash
sw_vers -productVersion
uname -m
/usr/bin/python3 --version
if test -d /Applications/ClaudeGuard.app; then
  codesign --verify --strict /Applications/ClaudeGuard.app
fi
```

- 应用要求 macOS 13 或更高版本。签名验证仅检查本地包的一致性，仍需确认安装包来源。
- 已安装时，优先使用应用内的脚本。仅做检查无需重新编译。
- 未安装时，若仅需运行仓库脚本，可从源码目录检查，无需先写入「应用程序」。用户要求安装时再按 [README](README.md) 操作。
- `./build.sh` 先移除现有应用再编译。旧版存在时，先说明覆盖影响并确认用户授权，按[升级流程](docs/DEVELOPMENT.md#upgrade)保留可恢复副本。

## 2. 按用户的目标选一种检查

先在同一终端设置脚本目录。没有安装应用时，请在仓库根目录执行。

```bash
if test -f /Applications/ClaudeGuard.app/Contents/Resources/env_audit.py; then
  CG_RES=/Applications/ClaudeGuard.app/Contents/Resources
else
  CG_RES="$PWD/Resources"
fi
```

### 仅检查本机记录

```bash
/usr/bin/python3 -B "$CG_RES/env_audit.py" scan
```

这一步只读盘点本机文件、进程和钥匙串元数据，无需启动应用。JSON 可能包含路径、服务名和账号标识。只在本机处理，汇报类别、数量和未能检查的项目即可。`keychain_unavailable` 为真时，钥匙串状态待核实。

### 用户同意后进行联网体检

应用启动后会自动采样网络。下面的独立命令会主动访问第三方 IP、DNS 和 STUN 服务，并可能更新本机 IP 缓存。先说明这点，确认在用户授权范围内。选择面板检查或命令行体检即可，避免重复查询。

```bash
/usr/bin/python3 -B "$CG_RES/agent_bootstrap.py" --markdown
```

- 默认检查系统、本机记录和当前出口。检测到不同的日常出口时，还会查询该地址。
- 加 `--no-daily` 仅跳过额外的日常 IP 体检，仍有联网请求。
- 去掉 `--markdown` 可得到 JSON。两种输出都可能含完整 IP 和设备信息。不要原样上传或发到群聊。

## 3. 汇报后停下来

用用户能理解的语言，先说结论，再说依据。示例：

> 已完成本机检查。发现对话记录和缓存，可能仍在使用，建议保留。尚未进行联网体检，所以无法判断当前出口是否稳定。

报告应区分安装状态、实际测到的结果、未验证项和后续选择。不得把单次探测当成持续异常，也不得用 IP 评分保证账号可用。若使用面板，可参考[网络检测原理](docs/NETWORK-GUIDE.md)。

## 4. 将检查与变更分开

- 检查、预览提示词和生成方案均不授权执行清理。用户选择「暂不清理」时到此结束。
- 仅在用户明确要求时列出变更方案。说明每项影响、恢复方法和拟处理范围，执行前逐项确认。不要批量处理通配路径。
- 保留 Skills、Plugins、项目 Memory、定时任务、MCP 配置、个人偏好、在用会话和浏览器资料。不要展示、复制或上传凭据。
- 涉及文件变更时先备份并校验。无法由文件备份恢复的操作，尤其钥匙串删除，必须单独明确确认。不要将调整 IPv6、时区、代理或安装脚本作为默认步骤。
