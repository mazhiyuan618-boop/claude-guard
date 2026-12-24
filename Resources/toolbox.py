#!/usr/bin/env python3
"""
ClaudeGuard CLI helper for Settings & Phase 2 One-Click Toolbox.
Subcommands:
  get-config
  set-config <json>
  lock-current-ip
  generate-clash-script <json>
  sanitize-report <json>
"""
import json
import os
import re
import subprocess
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)
import cg_config  # noqa: E402


def fetch_current_claude_exit():
    try:
        res = subprocess.run(
            ["curl", "-sS", "--max-time", "7", "--noproxy", "*", "https://claude.ai/cdn-cgi/trace"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=9,
        )
        if res.returncode == 0:
            ip = loc = ""
            for ln in res.stdout.splitlines():
                if ln.startswith("ip="):
                    ip = ln.split("=", 1)[1].strip()
                elif ln.startswith("loc="):
                    loc = ln.split("=", 1)[1].strip()
            return ip, loc
    except Exception:
        pass
    return "", ""


def cmd_get_config():
    cfg = cg_config.load_config()
    cfg["detected_port"] = cg_config.detect_proxy_port(cfg)
    cfg["detected_socket"] = cg_config.detect_mihomo_socket(cfg) or ""
    cfg["detected_service"] = cg_config.detect_active_network_service()
    print(json.dumps({"ok": True, "config": cfg}, ensure_ascii=False))


def cmd_set_config(raw_json):
    try:
        updates = json.loads(raw_json)
        if not isinstance(updates, dict):
            raise ValueError("invalid payload")
    except Exception as e:
        print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False))
        return
    cfg = cg_config.save_config(updates)
    print(json.dumps({"ok": True, "config": cfg}, ensure_ascii=False))


def cmd_lock_current_ip():
    ip, loc = fetch_current_claude_exit()
    if not ip:
        print(json.dumps({"ok": False, "error": "无法探测当前 Claude 出口 IP，请确认代理在线"}, ensure_ascii=False))
        return
    tz_list = cg_config.COUNTRY_TIMEZONES.get(loc.upper(), [])
    updates = {"expected_ip": ip}
    if tz_list:
        updates["expected_timezone"] = tz_list[0]
    cfg = cg_config.save_config(updates)
    print(json.dumps({"ok": True, "ip": ip, "loc": loc, "config": cfg}, ensure_ascii=False))


def cmd_generate_clash_script(raw_json):
    try:
        params = json.loads(raw_json)
    except Exception as e:
        print(json.dumps({"ok": False, "error": f"参数错误: {e}"}, ensure_ascii=False))
        return

    server = str(params.get("server") or "").strip()
    if not server:
        print(json.dumps({"ok": False, "error": "请填写静态出口 IP 或域名"}, ensure_ascii=False))
        return
    try:
        port = int(params.get("port") or 443)
        if not (1 <= port <= 65535):
            raise ValueError("端口超出范围")
    except Exception:
        print(json.dumps({"ok": False, "error": "端口必须为 1-65535 整数"}, ensure_ascii=False))
        return

    ptype = str(params.get("type") or "http").strip().lower()
    if ptype not in ("http", "socks5"):
        ptype = "http"

    def js_esc(v):
        return str(v or "").replace("\\", "\\\\").replace('"', '\\"').replace("\n", "")

    tpl_paths = [
        os.path.join(SCRIPT_DIR, "clash-verge-script.js"),
        os.path.join(os.path.dirname(SCRIPT_DIR), "templates", "clash-verge-script.js"),
    ]
    tpl = None
    for p in tpl_paths:
        if os.path.exists(p):
            with open(p, "r", encoding="utf-8") as f:
                tpl = f.read()
            break
    if not tpl:
        print(json.dumps({"ok": False, "error": "未找到防漏脚本模板文件"}, ensure_ascii=False))
        return

    rendered = (
        tpl.replace("__STATIC_SERVER__", js_esc(server))
        .replace("__STATIC_PORT__", str(port))
        .replace("__STATIC_TYPE__", js_esc(ptype))
        .replace("__STATIC_USER__", js_esc(params.get("username") or ""))
        .replace("__STATIC_PASS__", js_esc(params.get("password") or ""))
        .replace("__DIALER_PROXY__", js_esc(params.get("dialer_proxy") or ""))
    )
    print(json.dumps({"ok": True, "script": rendered}, ensure_ascii=False))


def mask_ip(text):
    def _repl(m):
        parts = m.group(0).split(".")
        try:
            a, b = int(parts[0]), int(parts[1])
        except ValueError:
            return m.group(0)
        if a in (10, 127) or (a == 192 and b == 168) or (a == 198 and b in (18, 19)) or (a == 172 and 16 <= b <= 31):
            return m.group(0)
        return f"{parts[0]}.{parts[1]}.*.*"
    return re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", _repl, str(text or ""))


def cmd_sanitize_report(raw_json):
    try:
        bundle = json.loads(raw_json)
    except Exception:
        bundle = {}
    tel = bundle.get("telemetry") or {}
    ipr = bundle.get("ip_report") or {}

    lines = [
        "# ClaudeGuard 脱敏体检报告",
        f"- 采样时间：{tel.get('timestamp') or '--'}",
        f"- 总体状态：{tel.get('overall') or '--'} · {mask_ip(tel.get('headline') or '')} ({tel.get('score', '--')}%)",
        "",
        "## 防漏检查项",
    ]
    for s in tel.get("shields") or []:
        tag = "建议" if s.get("advisory") else s.get("level", "")
        lines.append(f"- [{tag}] {s.get('name')}: {mask_ip(s.get('detail'))}")

    if ipr and ipr.get("ok"):
        lines.extend([
            "",
            "## IP 体检摘要",
            f"- 目标 IP：{mask_ip(ipr.get('ip'))} ({ipr.get('country_code', '?')} · {ipr.get('asn', '?')})",
            f"- 综合评分：{ipr.get('score', '--')} ({ipr.get('verdict', '')})",
        ])
        leaks = ipr.get("leaks") or {}
        if leaks.get("dns"):
            lines.append(f"- DNS 泄漏：{mask_ip(leaks['dns'].get('label'))} ({leaks['dns'].get('detail')})")
        if leaks.get("webrtc"):
            lines.append(f"- WebRTC 泄漏：{mask_ip(leaks['webrtc'].get('label'))} ({leaks['webrtc'].get('detail')})")

    md = "\n".join(lines)
    print(json.dumps({"ok": True, "markdown": md}, ensure_ascii=False))


def main():
    if len(sys.argv) < 2:
        print(json.dumps({"ok": False, "error": "missing command"}))
        return
    cmd = sys.argv[1]
    arg = sys.argv[2] if len(sys.argv) > 2 else "{}"
    if cmd == "get-config":
        cmd_get_config()
    elif cmd == "set-config":
        cmd_set_config(arg)
    elif cmd == "lock-current-ip":
        cmd_lock_current_ip()
    elif cmd == "generate-clash-script":
        cmd_generate_clash_script(arg)
    elif cmd == "sanitize-report":
        cmd_sanitize_report(arg)
    else:
        print(json.dumps({"ok": False, "error": f"unknown command: {cmd}"}))


if __name__ == "__main__":
    main()
