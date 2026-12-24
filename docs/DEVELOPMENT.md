# 构建、测试与升级

[返回首页](../README.md) · [基础操作](USAGE.md) · [AI 安装手册](../AGENT-INSTALL.md)

以下命令均在 macOS 的仓库根目录执行。先检查 `swiftc --version`、`xcrun --show-sdk-path` 和 `/usr/bin/python3 --version`。需要安装命令行工具时运行 `xcode-select --install`。

## 选择构建方式

| 命令 | 输出和影响 |
| --- | --- |
| `./build.sh` | 先移除 `/Applications/ClaudeGuard.app`，再在原位置编译、复制资源并签名。适合首次本机构建 |
| `./package.sh` | 默认运行测试并在 `dist/` 中创建应用、DMG、ZIP 和 `SHA256SUMS.txt`。不替换已安装的应用 |
| `./package.sh --install` | 打包后退出并替换已安装应用，再启动新版本。仅在准备好更新时使用 |

默认版本来自 [VERSION](../VERSION)。[打包脚本](../package.sh) 先编译 arm64，再尝试编译 x86_64。成功合并后文件名标记为 `universal`，否则为 `arm64`。分发前请核实实际架构。再次打包会覆盖同名产物。

<a id="upgrade"></a>
## 升级已有安装

1. 确认当前源码版本，保留未提交的修改。若要保留旧的 `dist/` 产物，先将其另存。
2. 在替换已安装应用之前先构建并校验新包。

```bash
./package.sh &&
codesign --verify --strict --verbose=2 dist/ClaudeGuard.app &&
lipo -archs dist/ClaudeGuard.app/Contents/MacOS/ClaudeGuard &&
(cd dist && shasum -a 256 -c SHA256SUMS.txt)
```

3. 任何一步失败时停止替换，旧应用仍可使用。确认通过后，在「设置」中退出旧应用，将其备份到其他目录，再把 `dist/ClaudeGuard.app` 拷入「应用程序」。
4. 启动新版本，确认菜单栏能打开，现有偏好仍在。允许联网时运行「一键环境检测」。如需回退，退出新版本后还原旧应用。

备份应用包不会包含用户数据。配置、日志、趋势和查询缓存在 `~/Library/Application Support/ClaudeGuard/`。如需备份，请单独保管，不要加入 Git。

## 独立运行测试

```bash
python3 -m unittest discover -s Tests -v
mkdir -p .build
swiftc Sources/Monitor.swift Tests/MonitorTests.swift -o .build/monitor-tests &&
.build/monitor-tests
```

面板改动还应检查以下流程：

- 从首页进入检测页，进入网络或系统详情，再返回。原有检查结果应保留。
- 分别模拟网络超时、本机记录读取失败、无记录和有记录。未完成项应显示待核实或重试提示。
- 切换到日常分流时，当前出口的后台更新不应替换屏幕上的报告。
- 检查「暂不清理」「准备清理」和通用版提示词。复制操作不得触发文件或系统设置变更。

## 从哪里看实现

| 想了解的行为 | 源文件 |
| --- | --- |
| 菜单栏、定时器、面板与系统操作 | [main.swift](../Sources/main.swift) |
| 异常复查、恢复条件与趋势持久化 | [Monitor.swift](../Sources/Monitor.swift) |
| 页面跳转与按钮状态 | [hud.html](../Resources/hud.html) |
| 系统检查、网络采样与配置发现 | [probe.py](../Resources/probe.py) · [cg_config.py](../Resources/cg_config.py) |
| IP 检测与缓存 | [ip_check.py](../Resources/ip_check.py) |
| 本机盘点、提示词与命令行体检 | [env_audit.py](../Resources/env_audit.py) · [agent_bootstrap.py](../Resources/agent_bootstrap.py) |
| 设置、报告脱敏与脚本生成 | [toolbox.py](../Resources/toolbox.py) · [脚本模板](../templates/clash-verge-script.js) |

[发布工作流](../.github/workflows/release.yml) 支持手动构建和版本标签触发。仅由 `v*` 标签触发的运行会进入 GitHub Release 发布步骤。
