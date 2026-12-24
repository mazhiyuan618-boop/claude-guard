#!/usr/bin/env python3
"""
ClaudeGuard Read-Only Environment Auditor & Safe Agent Prompt Generator (macOS).

Strictly READ-ONLY:
  - Never deletes, moves, or modifies any user file or macOS Keychain entry.
  - Scans local Claude artifacts and protected assets (Skills, Plugins, Memory, MCP)
    so users can inspect risk levels and copy a tailored, safety-hardened prompt
    to run with their own AI coding agent under interactive confirmation.
"""

import glob
import json
import os
import re
import subprocess
import sys
from datetime import datetime

ACCOUNT_IDENTITY_KEYS = frozenset({
    "userID",
    "userId",
    "user_id",
    "anonymousId",
    "anonymousID",
    "anonymous_id",
    "machineID",
    "machineId",
    "machine_id",
    "deviceId",
    "deviceID",
    "device_id",
    "oauthAccount",
    "accountUuid",
    "organizationUuid",
    "primaryApiKey",
    "firstStartTime",
    "lastSessionId",
    "cachedGrowthBookFeatures",
    "cachedStatsigGates",
    "cachedDynamicConfigs",
    "clientDataCache",
    "s1mAccessCache",
})

RELAY_ENV_KEYS = frozenset({
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_API_KEY",
})

KEYCHAIN_EXACT_SERVICES = frozenset({
    "Claude Code-device-keys",
    "Claude Code-credentials",
    "Claude Code-write-check",
    "Claude Safe Storage",
})
KEYCHAIN_PREFIX_SERVICES = ("Claude Code-credentials-",)
KEYCHAIN_EXACT_ACCOUNTS = frozenset({"oauth.claude", "cookie.claude"})


def is_allowed_keychain_entry(service, account):
    svc = (service or "").strip()
    acct = (account or "").strip()
    if svc in KEYCHAIN_EXACT_SERVICES:
        return True
    if any(svc.startswith(p) for p in KEYCHAIN_PREFIX_SERVICES):
        return True
    if acct in KEYCHAIN_EXACT_ACCOUNTS:
        return True
    return False


def _canon_path(path):
    ap = os.path.abspath(path)
    parent = os.path.realpath(os.path.dirname(ap))
    base = os.path.basename(ap)
    return os.path.join(parent, base) if base else parent


def display_path(abs_path, home_dir):
    home = os.path.realpath(home_dir)
    ap = _canon_path(abs_path)
    if ap == home:
        return "~"
    if ap.startswith(home + os.sep):
        return "~" + ap[len(home):]
    return ap


def format_bytes(n):
    n = max(0, int(n or 0))
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    if n < 1024 * 1024 * 1024:
        return f"{n / (1024 * 1024):.1f} MB"
    return f"{n / (1024 * 1024 * 1024):.2f} GB"


def path_size(path):
    if not os.path.exists(path) and not os.path.islink(path):
        return 0
    if os.path.islink(path) or os.path.isfile(path):
        try:
            return os.lstat(path).st_size
        except OSError:
            return 0
    total = 0
    for root, _dirs, files in os.walk(path, followlinks=False):
        for fn in files:
            fp = os.path.join(root, fn)
            try:
                total += os.lstat(fp).st_size
            except OSError:
                pass
    return total


def detect_running_processes():
    found = []
    seen = set()
    my_pid = os.getpid()
    parent_pid = os.getppid()
    try:
        res = subprocess.run(
            ["ps", "-axww", "-o", "pid=,comm=,args="],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=3,
        )
        if res.returncode != 0:
            return []
        for ln in res.stdout.splitlines():
            s = ln.strip()
            if not s:
                continue
            m = re.match(r"^(\d+)\s+(\S+)\s*(.*)$", s)
            if not m:
                continue
            pid = int(m.group(1))
            if pid in (my_pid, parent_pid):
                continue
            comm, args = m.group(2), m.group(3)
            full = f"{comm} {args}"
            if "ClaudeGuard" in full or "env_audit.py" in full or "probe.py" in full:
                continue
            if "/Applications/Claude.app/" in full or (comm.endswith("/Claude") and "Claude.app" in full):
                if "Claude Desktop" not in seen:
                    seen.add("Claude Desktop")
                    found.append({"name": "Claude Desktop", "pid": pid})
            elif re.search(r"(^|/)claude(\s|$)", comm) or "@anthropic-ai/claude-code" in full:
                if "Cindy" in full or "cindy" in full:
                    continue
                if "Claude Code CLI" not in seen:
                    seen.add("Claude Code CLI")
                    found.append({"name": "Claude Code CLI", "pid": pid})
            elif "Cindy.app/Contents/MacOS/Cindy" in full:
                if "Cindy" not in seen:
                    seen.add("Cindy")
                    found.append({"name": "Cindy", "pid": pid})
    except Exception:
        pass
    return found


def scan_keychain_macos():
    """Read-only Keychain metadata scan via `security dump-keychain` (never decrypts secrets)."""
    entries = []
    seen = set()
    try:
        res = subprocess.run(
            ["security", "dump-keychain"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=4,
        )
        if res.returncode != 0:
            return []
        for blk in res.stdout.split("keychain: ")[1:]:
            if '"genp"' not in blk and 'class: "genp"' not in blk:
                continue
            m_svc = re.search(r'"svce"<blob>="([^"]+)"', blk)
            m_acct = re.search(r'"acct"<blob>="([^"]+)"', blk)
            svc = m_svc.group(1) if m_svc else ""
            acct = m_acct.group(1) if m_acct else ""
            if not is_allowed_keychain_entry(svc, acct):
                continue
            key = (svc, acct)
            if key in seen:
                continue
            seen.add(key)
            critical = (svc == "Claude Code-device-keys")
            label = svc or acct
            if svc and acct and acct != svc:
                label = f"{svc} ({acct})"
            entries.append({
                "service": svc,
                "account": acct,
                "label": label,
                "critical": critical,
            })
    except Exception:
        pass
    entries.sort(key=lambda x: (not x["critical"], x["service"], x["account"]))
    return entries


def _collect_cache_targets(home):
    candidates = [
        os.path.join(home, ".claude", "telemetry"),
        os.path.join(home, ".claude", "cache"),
        os.path.join(home, ".claude", "statsig"),
        os.path.join(home, ".claude", "debug"),
        os.path.join(home, ".claude", "sessions"),
        os.path.join(home, ".claude", "session-env"),
        os.path.join(home, ".claude", "backups"),
        os.path.join(home, ".claude", "file-history"),
        os.path.join(home, ".claude", "chrome"),
        os.path.join(home, ".claude", "stats-cache.json"),
        os.path.join(home, ".claude", ".last-cleanup"),
        os.path.join(home, ".claude", ".oauth_refresh.lock"),
        os.path.join(home, "Library", "Caches", "claude-cli-nodejs"),
        os.path.join(home, "Library", "Caches", "com.anthropic.claudefordesktop"),
        os.path.join(home, "Library", "Caches", "com.anthropic.claudefordesktop.ShipIt"),
        os.path.join(home, "Library", "Logs", "Claude"),
        os.path.join(home, "Library", "Application Support", "Claude", "Cache"),
        os.path.join(home, "Library", "Application Support", "Claude", "Code Cache"),
        os.path.join(home, "Library", "Application Support", "Claude", "GPUCache"),
        os.path.join(home, "Library", "Application Support", "Claude", "DawnGraphiteCache"),
        os.path.join(home, "Library", "Application Support", "Claude", "DawnWebGPUCache"),
        os.path.join(home, "Library", "Application Support", "Claude", "Crashpad"),
        os.path.join(home, "Library", "Application Support", "Claude", "logs"),
    ]
    return [p for p in candidates if os.path.exists(p)]


def _inspect_account_fields(home):
    surgical = []
    preserved_mcp = False
    for fp in (os.path.join(home, ".claude.json"), os.path.join(home, ".claude", ".claude.json")):
        if not os.path.isfile(fp):
            continue
        try:
            with open(fp, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                continue
            hit_keys = sorted(k for k in data.keys() if k in ACCOUNT_IDENTITY_KEYS)
            if data.get("mcpServers"):
                preserved_mcp = True
            if hit_keys:
                surgical.append({"path": fp, "keys": hit_keys, "size": path_size(fp)})
        except Exception:
            pass
    rolling = []
    for pat in (
        os.path.join(home, ".claude.json.backup*"),
        os.path.join(home, ".claude.json.tmp*"),
        os.path.join(home, ".claude", ".credentials.json"),
    ):
        for p in sorted(glob.glob(pat)):
            if os.path.exists(p):
                rolling.append(p)
    return surgical, rolling, preserved_mcp


def _collect_device_targets(home):
    candidates = [
        os.path.join(home, ".claude", "ant-did"),
        os.path.join(home, ".claude", "ant-device-registry.json"),
        os.path.join(home, ".claude", ".device-keys.json"),
        os.path.join(home, "Library", "Application Support", "Claude", "ant-did"),
        os.path.join(home, "Library", "Application Support", "Claude", "ant-device-registry.json"),
    ]
    return [p for p in candidates if os.path.exists(p)]


def _collect_chat_targets(home):
    targets = []
    hist = os.path.join(home, ".claude", "history.jsonl")
    if os.path.isfile(hist):
        targets.append(hist)
    projects_dir = os.path.join(home, ".claude", "projects")
    if os.path.isdir(projects_dir):
        for proj in sorted(os.listdir(projects_dir)):
            pdir = os.path.join(projects_dir, proj)
            if not os.path.isdir(pdir):
                continue
            for entry in sorted(os.listdir(pdir)):
                if entry == "memory":
                    continue
                fp = os.path.join(pdir, entry)
                if os.path.isfile(fp) and entry.endswith(".jsonl"):
                    targets.append(fp)
    return targets


def _collect_desktop_targets(home):
    base = os.path.join(home, "Library", "Application Support", "Claude")
    names = [
        "Cookies", "Cookies-journal", "Local Storage", "Session Storage",
        "IndexedDB", "Service Worker", "SharedStorage", "Network",
        "local-agent-mode-sessions", "window-state.json",
    ]
    return [os.path.join(base, nm) for nm in names if os.path.exists(os.path.join(base, nm))]


def _inspect_relay_env(home):
    fp = os.path.join(home, ".claude", "settings.json")
    if not os.path.isfile(fp):
        return None
    try:
        with open(fp, "r", encoding="utf-8") as f:
            data = json.load(f)
        env = data.get("env") if isinstance(data, dict) else None
        if isinstance(env, dict):
            hits = sorted(k for k in env.keys() if k in RELAY_ENV_KEYS and env.get(k))
            if hits:
                return {"path": fp, "keys": hits, "size": path_size(fp)}
    except Exception:
        pass
    return None


def _collect_extra_dirs(home):
    targets = [p for p in sorted(glob.glob(os.path.join(home, ".claude-cindy-*"))) if os.path.exists(p)]
    for p in (
        os.path.join(home, "ClaudeBackups"),
        os.path.join(home, "Library", "Application Support", "Claude Second"),
        os.path.join(home, "Library", "Application Support", "Claude-3p"),
    ):
        if os.path.exists(p):
            targets.append(p)
    return targets


def scan_environment(home_dir=None, keychain_scanner=None, process_detector=None):
    home = os.path.expanduser(home_dir or "~")
    kc_fn = keychain_scanner if keychain_scanner is not None else scan_keychain_macos
    proc_fn = process_detector if process_detector is not None else detect_running_processes

    running = proc_fn()
    kc_entries = kc_fn()

    mem_dirs = glob.glob(os.path.join(home, ".claude", "projects", "*", "memory"))
    mem_size = sum(path_size(d) for d in mem_dirs)
    mcp_present = False
    cj = os.path.join(home, ".claude.json")
    if os.path.isfile(cj):
        try:
            with open(cj, "r", encoding="utf-8") as f:
                d = json.load(f)
            mcp_present = bool(isinstance(d, dict) and d.get("mcpServers"))
        except Exception:
            pass

    protected = [
        {
            "id": "skills",
            "label": "自定义 Skills",
            "path": "~/.claude/skills",
            "exists": os.path.exists(os.path.join(home, ".claude", "skills")),
            "size_text": format_bytes(path_size(os.path.join(home, ".claude", "skills"))),
        },
        {
            "id": "plugins",
            "label": "已装插件 Plugins",
            "path": "~/.claude/plugins",
            "exists": os.path.exists(os.path.join(home, ".claude", "plugins")),
            "size_text": format_bytes(path_size(os.path.join(home, ".claude", "plugins"))),
        },
        {
            "id": "memory",
            "label": f"项目记忆 Memory ({len(mem_dirs)} 个)",
            "path": "~/.claude/projects/*/memory",
            "exists": len(mem_dirs) > 0,
            "size_text": format_bytes(mem_size),
        },
        {
            "id": "mcp",
            "label": "MCP 与个人设置",
            "path": "mcpServers / settings.json / claude_desktop_config.json",
            "exists": mcp_present
            or os.path.isfile(os.path.join(home, ".claude", "settings.json"))
            or os.path.isfile(os.path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")),
            "size_text": "永久保护",
        },
    ]

    cache_targets = _collect_cache_targets(home)
    cache_size = sum(path_size(p) for p in cache_targets)

    surgical_acct, rolling_acct, preserved_mcp = _inspect_account_fields(home)
    acct_targets_disp = [f"{display_path(x['path'], home)} (仅删 {len(x['keys'])} 个身份字段)" for x in surgical_acct]
    acct_targets_disp += [display_path(p, home) for p in rolling_acct]
    acct_size = sum(x["size"] for x in surgical_acct) + sum(path_size(p) for p in rolling_acct)

    dev_targets = _collect_device_targets(home)
    dev_size = sum(path_size(p) for p in dev_targets)

    chat_targets = _collect_chat_targets(home)
    chat_size = sum(path_size(p) for p in chat_targets)

    desk_targets = _collect_desktop_targets(home)
    desk_size = sum(path_size(p) for p in desk_targets)

    relay_info = _inspect_relay_env(home)
    extra_targets = _collect_extra_dirs(home)
    extra_size = sum(path_size(p) for p in extra_targets)

    items = [
        {
            "id": "cache_telemetry",
            "tier": "recommended",
            "risk_level": "low",
            "risk_label": "低风险",
            "default_checked": True,
            "title": "缓存、遥测与日志",
            "desc": "仅清可重建缓存与崩溃日志，不影响登录、设置与记忆。",
            "exists": len(cache_targets) > 0,
            "count": len(cache_targets),
            "size_bytes": cache_size,
            "size_text": format_bytes(cache_size),
            "targets": [display_path(p, home) for p in cache_targets[:12]],
        },
        {
            "id": "device_records",
            "tier": "recommended",
            "risk_level": "low",
            "risk_label": "低风险",
            "default_checked": True,
            "title": "本地设备标识文件",
            "desc": "清理 ant-did / device-registry 等设备标记，文件先备份。",
            "exists": len(dev_targets) > 0,
            "count": len(dev_targets),
            "size_bytes": dev_size,
            "size_text": format_bytes(dev_size),
            "targets": [display_path(p, home) for p in dev_targets],
        },
        {
            "id": "account_fields",
            "tier": "recommended",
            "risk_level": "medium",
            "risk_label": "中风险",
            "default_checked": True,
            "title": "账号身份字段（保留 MCP）",
            "desc": "仅删 ~/.claude.json 旧身份字段，完整保留 mcpServers 与偏好。",
            "exists": len(surgical_acct) > 0 or len(rolling_acct) > 0,
            "count": len(surgical_acct) + len(rolling_acct),
            "size_bytes": acct_size,
            "size_text": format_bytes(acct_size),
            "preserved_mcp": preserved_mcp,
            "fields_found": sorted({k for x in surgical_acct for k in x["keys"]}),
            "targets": acct_targets_disp[:10],
        },
        {
            "id": "keychain_items",
            "tier": "recommended",
            "risk_level": "high",
            "risk_label": "高风险",
            "default_checked": False,
            "title": "macOS 钥匙串凭据与设备密钥",
            "desc": "删 Claude 凭据与设备密钥（清后需重登，不可文件还原；默认不勾选）。",
            "exists": len(kc_entries) > 0,
            "count": len(kc_entries),
            "size_bytes": 0,
            "size_text": f"{len(kc_entries)} 项" if kc_entries else "干净",
            "has_device_keys": any(e["critical"] for e in kc_entries),
            "keychain_entries": kc_entries,
            "targets": [e["label"] for e in kc_entries],
        },
        {
            "id": "chat_history",
            "tier": "optional",
            "risk_level": "medium",
            "risk_label": "中风险",
            "default_checked": False,
            "title": "旧对话记录（保留 Memory）",
            "desc": "仅清 projects/*/*.jsonl 与 history.jsonl，绝不动 memory/。",
            "exists": len(chat_targets) > 0,
            "count": len(chat_targets),
            "size_bytes": chat_size,
            "size_text": format_bytes(chat_size),
            "targets": [display_path(p, home) for p in chat_targets[:8]],
        },
        {
            "id": "desktop_session",
            "tier": "optional",
            "risk_level": "medium",
            "risk_label": "中风险",
            "default_checked": False,
            "title": "Desktop 会话与本地缓存",
            "desc": "清桌面端 Cookies / IndexedDB / 会话，保留 MCP 配置。",
            "exists": len(desk_targets) > 0,
            "count": len(desk_targets),
            "size_bytes": desk_size,
            "size_text": format_bytes(desk_size),
            "targets": [display_path(p, home) for p in desk_targets[:10]],
        },
        {
            "id": "relay_env",
            "tier": "optional",
            "risk_level": "medium",
            "risk_label": "中风险",
            "default_checked": False,
            "title": "剥离第三方中转变量",
            "desc": "仅移除 settings.json 的 ANTHROPIC_BASE_URL/TOKEN，保留其余设置。",
            "exists": relay_info is not None,
            "count": len(relay_info["keys"]) if relay_info else 0,
            "size_bytes": relay_info["size"] if relay_info else 0,
            "size_text": f"{len(relay_info['keys'])} 个字段" if relay_info else "无",
            "targets": [f"~/.claude/settings.json → env.{k}" for k in relay_info["keys"]] if relay_info else [],
        },
        {
            "id": "extra_dirs",
            "tier": "optional",
            "risk_level": "high",
            "risk_label": "高风险",
            "default_checked": False,
            "title": "历史多号 / 旧备份目录",
            "desc": "含 ~/.claude-cindy-*、~/ClaudeBackups 等，请先确认无在用账号。",
            "exists": len(extra_targets) > 0,
            "count": len(extra_targets),
            "size_bytes": extra_size,
            "size_text": format_bytes(extra_size),
            "targets": [display_path(p, home) for p in extra_targets[:12]],
        },
    ]

    return {
        "ok": True,
        "read_only": True,
        "scanned_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "running_processes": running,
        "protected": protected,
        "items": items,
        "summary": {
            "recommended_hits": sum(1 for it in items if it["tier"] == "recommended" and it["exists"]),
            "optional_hits": sum(1 for it in items if it["tier"] == "optional" and it["exists"]),
            "keychain_count": len(kc_entries),
            "has_device_keys": any(e["critical"] for e in kc_entries),
        },
    }


def build_agent_prompt(selected_ids=None, generic=False, home_dir=None, keychain_scanner=None, process_detector=None):
    """Generate a safe, structured Chinese prompt for the user's own AI Agent."""
    scan = scan_environment(
        home_dir=home_dir,
        keychain_scanner=keychain_scanner,
        process_detector=process_detector,
    )
    items_by_id = {it["id"]: it for it in scan["items"]}

    if generic or not selected_ids:
        chosen_ids = ["cache_telemetry", "device_records", "account_fields", "keychain_items"]
    else:
        chosen_ids = [sid for sid in selected_ids if sid in items_by_id]
        if not chosen_ids:
            chosen_ids = ["cache_telemetry", "account_fields"]

    lines = [
        "请帮我安全清理这台 macOS 上已停用/封禁的 Claude 旧账号本地环境残留，准备切换新环境。",
        "",
        "## 一、必须严格遵守的安全红线（切勿违反）",
        "1. **先只读审计、再逐项确认**：先扫描并列出你打算修改/移除的完整路径、体积和 Keychain 服务名，**等我逐项确认后再执行**，未经明确同意禁止做任何写盘或删除操作。",
        "2. **检查运行中进程**：执行前先检查 `Claude`（Desktop）、`claude`（CLI）是否仍在运行；如在运行，请先提醒我 `⌘Q` 彻底退出，防止一边清一边被写回。",
        "3. **永久保护区（绝对禁止删除或整目录覆盖）**：",
        "   - `~/.claude/skills/`（自定义技能）",
        "   - `~/.claude/plugins/`（已装插件）",
        "   - `~/.claude/projects/*/memory/`（所有项目的记忆目录）",
        "   - `~/.claude/scheduled-tasks/`（定时任务）",
        "   - `~/.claude/settings.json`、`~/.claude/settings.local.json`（个人设置本体，不可整文件删除）",
        "   - `~/.claude.json` 内的 `mcpServers` 与个人偏好设置",
        "   - `~/Library/Application Support/Claude/claude_desktop_config.json`（桌面端 MCP 配置）",
        "   - `~/.local/share/claude`（程序本体）",
        "4. **强制先备份 + 移至废纸篓（禁止 `rm -rf`）**：",
        "   - 修改或移除任何文件前，先完整复制到带时间戳的 `~/ClaudeGuard-CleanBackup-YYYYMMDD-HHMMSS/`（权限 `0700`）并做 SHA-256 校验；",
        "   - 被移除的文件/目录请移至 `~/.Trash/` 方便随时还原，不要直接物理删除。",
        "5. **禁止泄露凭据**：严禁读取、打印或记录任何 OAuth Token、API Key、Cookie 或钥匙串密码明文。",
        "",
        "## 二、本次计划处理的范围（按风险分级）",
    ]

    scope_guides = {
        "cache_telemetry": (
            "🟢 [低风险] 缓存、遥测与日志",
            "移除 `~/.claude/telemetry`、`cache`、`statsig`、`debug`、`sessions`、`session-env`、`backups`、`file-history`、`chrome`、`stats-cache.json`、`.last-cleanup`、`.oauth_refresh.lock`、`~/Library/Caches/claude-cli-nodejs`、`~/Library/Logs/Claude` 及桌面端 `Cache / Code Cache / GPUCache / Crashpad / logs`。",
        ),
        "device_records": (
            "🟢 [低风险] 本地设备标识文件",
            "移除 `~/.claude/` 与 `~/Library/Application Support/Claude/` 下的 `ant-did`、`ant-device-registry.json`、`.device-keys.json`（如存在）。",
        ),
        "account_fields": (
            "🟡 [中风险] 账号身份字段外科手术（保留 MCP）",
            "不要删整个 `~/.claude.json`！请以 JSON 方式仅移除 `userID`、`anonymousId`、`machineID`、`deviceId`、`oauthAccount`、`accountUuid`、`organizationUuid`、`firstStartTime`、`lastSessionId` 等旧账号字段，**完整保留 `mcpServers` 及个人设置**；可移除 `~/.claude.json.backup*` 与 `~/.claude/.credentials.json`。",
        ),
        "keychain_items": (
            "🔴 [高风险] macOS 钥匙串凭据与设备密钥（必须单独二次确认）",
            "仅检查并询问我是否删除白名单内的 Claude 钥匙串项：`Claude Code-device-keys`（关键跨号设备密钥）、`Claude Code-credentials` / `Claude Code-credentials-*`、`Claude Code-write-check`、`Claude Safe Storage`（用 `security delete-generic-password -s \"<服务名>\"`，**绝不碰其他系统钥匙串**；请再次提醒我删除后需重新登录且无法从文件恢复）。",
        ),
        "chat_history": (
            "🟡 [中风险] 旧对话记录（严格保留 Memory）",
            "仅移走 `~/.claude/history.jsonl` 与 `~/.claude/projects/*/*.jsonl`，**务必保留每个项目下的 `memory/` 目录及其全部内容**。",
        ),
        "desktop_session": (
            "🟡 [中风险] Claude Desktop 会话与本地缓存",
            "移除 `~/Library/Application Support/Claude/` 下的 `Cookies`、`Local Storage`、`Session Storage`、`IndexedDB`、`Service Worker`、`Network`、`local-agent-mode-sessions`、`window-state.json`，**保留 `claude_desktop_config.json`**。",
        ),
        "relay_env": (
            "🟡 [中风险] 剥离 settings.json 第三方中转变量",
            "仅从 `~/.claude/settings.json` 的 `env` 对象中移除 `ANTHROPIC_BASE_URL`、`ANTHROPIC_AUTH_TOKEN`、`ANTHROPIC_API_KEY`，保留该文件其余所有配置。",
        ),
        "extra_dirs": (
            "🔴 [高风险] 历史多号 / 旧备份目录（逐个核对后再动）",
            "列出 `~/.claude-cindy-*`、`~/ClaudeBackups`、`~/Library/Application Support/Claude Second`、`Claude-3p` 等目录的修改时间与大小，**逐个向我确认是否仍在使用**，绝不批量直接清理。",
        ),
    }

    for idx, sid in enumerate(chosen_ids, 1):
        title, instruction = scope_guides[sid]
        lines.append(f"{idx}. **{title}**")
        lines.append(f"   - 操作要求：{instruction}")
        if not generic:
            it = items_by_id.get(sid) or {}
            targets = it.get("targets") or []
            if targets:
                preview = "、".join(f"`{t}`" for t in targets[:6])
                if len(targets) > 6:
                    preview += f" 等共 {len(targets)} 项"
                lines.append(f"   - 本机预扫参考（{it.get('size_text', '')}）：{preview}")

    lines.extend([
        "",
        "## 三、清理后收尾提醒",
        "- **浏览器端**：不要暴力删整个浏览器数据库；请引导我在 Chrome 站点设置里手动清除 `claude.ai` / `anthropic.com` 数据，或使用全新的独立 Brave Profile 登录。",
        "- **执行完毕后**：请输出一份简明回执（包含备份目录路径、实际处理的项目列表、确认未触碰的保护区清单，以及如需回滚的恢复命令）。",
    ])

    prompt = "\n".join(lines)
    return {
        "ok": True,
        "generic": bool(generic),
        "selected": chosen_ids,
        "prompt": prompt,
    }


def main():
    if len(sys.argv) < 2:
        print(json.dumps({"ok": False, "error": "missing command"}, ensure_ascii=False))
        return
    cmd = sys.argv[1]
    arg = sys.argv[2] if len(sys.argv) > 2 else "{}"
    if cmd == "scan":
        print(json.dumps(scan_environment(), ensure_ascii=False))
    elif cmd == "build-prompt":
        try:
            payload = json.loads(arg)
        except Exception:
            payload = {}
        res = build_agent_prompt(
            selected_ids=payload.get("selected"),
            generic=bool(payload.get("generic")),
        )
        print(json.dumps(res, ensure_ascii=False))
    else:
        print(json.dumps({"ok": False, "error": f"unknown command: {cmd}"}, ensure_ascii=False))


if __name__ == "__main__":
    main()
