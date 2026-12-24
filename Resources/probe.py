#!/usr/bin/env python3
"""
ClaudeGuard Telemetry Probe (Read-only, Open-Source Edition)
Collects live Claude exit IP, latency, auto-discovered proxy/Mihomo chain & active
connections, macOS anti-leak shields, conflict process radar, and event logs.
Zero hardcoded personal IPs, credentials, or usernames.
"""
import concurrent.futures
import json
import os
import plistlib
import re
import socket
import subprocess
import sys
import time
import urllib.parse

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)
import cg_config  # noqa: E402

HOME = os.path.expanduser("~")
LAUNCH_AGENT_PLIST = os.path.join(
    HOME, "Library", "LaunchAgents", "com.local.claudeguard.plist"
)


def run_cmd(cmd, timeout=5):
    try:
        res = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )
        return res.returncode, res.stdout, res.stderr
    except Exception as e:
        return -1, "", str(e)


def check_port_open(host="127.0.0.1", port=7890, timeout=0.5):
    if not port or port <= 0:
        return False
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, int(port)))
        return True
    except Exception:
        return False
    finally:
        try:
            s.close()
        except Exception:
            pass


def mihomo_get(sock_path, path):
    if not sock_path or not os.path.exists(sock_path):
        return None
    rc, out, _ = run_cmd(
        ["curl", "-sS", "--max-time", "2", "--unix-socket", sock_path, f"http://localhost{path}"],
        timeout=3,
    )
    if rc != 0 or not out:
        return None
    try:
        return json.loads(out)
    except Exception:
        return None


def check_proxy_core(proxy_port, sock_path):
    rc, out, _ = run_cmd(["pgrep", "-f", "verge-mihomo|mihomo|clash-meta|sing-box"], timeout=2)
    pids = [x.strip() for x in out.splitlines() if x.strip()]
    port_ok = check_port_open("127.0.0.1", proxy_port)
    if pids and port_ok:
        return {
            "ok": True,
            "level": "ok",
            "pid": pids[0],
            "port": proxy_port,
            "detail": f"PID {pids[0]} · :{proxy_port} 正常",
        }
    if port_ok:
        return {
            "ok": True,
            "level": "ok",
            "pid": None,
            "port": proxy_port,
            "detail": f"本地代理 :{proxy_port} 正常",
        }
    if sock_path and os.path.exists(sock_path):
        return {
            "ok": False,
            "level": "warn",
            "pid": pids[0] if pids else None,
            "port": proxy_port,
            "detail": f"核心在线但 :{proxy_port} 未监听",
        }
    return {
        "ok": False,
        "level": "alert",
        "pid": None,
        "port": proxy_port,
        "detail": f"代理核心未运行 (:{proxy_port} 关闭)",
    }


def check_tun(sock_path):
    rc, out, _ = run_cmd(["ifconfig"], timeout=2)
    iface = None
    if rc == 0:
        cur = None
        for line in out.splitlines():
            if not line.startswith("\t") and not line.startswith(" ") and ":" in line:
                cur = line.split(":", 1)[0]
            elif "198.18." in line and cur and cur.startswith("utun"):
                iface = cur
                break
    if iface is None:
        return {
            "ok": False,
            "level": "warn" if not sock_path else "alert",
            "interface": "未启用",
            "strict_route": False,
            "detail": "TUN 未接管（如用软路由/系统代理可忽略）",
        }

    cfg = mihomo_get(sock_path, "/configs") or {}
    if not cfg:
        return {
            "ok": True,
            "level": "ok",
            "interface": iface,
            "strict_route": None,
            "detail": f"{iface} 已接管",
        }

    tun_cfg = cfg.get("tun") if isinstance(cfg.get("tun"), dict) else {}
    strict_route = bool(tun_cfg.get("strict-route", False))
    top_ipv6 = bool(cfg.get("ipv6", False))

    if strict_route and not top_ipv6:
        return {
            "ok": True,
            "level": "ok",
            "interface": iface,
            "strict_route": True,
            "detail": f"{iface} · 严格路由 ON",
        }
    if not strict_route:
        return {
            "ok": False,
            "level": "warn",
            "interface": iface,
            "strict_route": False,
            "detail": f"{iface} · strict-route 未开",
        }
    return {
        "ok": False,
        "level": "warn",
        "interface": iface,
        "strict_route": True,
        "detail": f"{iface} · 核心 IPv6 未关",
    }


def check_sysproxy_and_guard(proxy_port):
    rc, out, _ = run_cmd(["scutil", "--proxy"], timeout=2)
    http_on = bool(re.search(r"HTTPEnable\s*:\s*1", out))
    https_on = bool(re.search(r"HTTPSEnable\s*:\s*1", out))
    socks_on = bool(re.search(r"SOCKSEnable\s*:\s*1", out))
    port_m = re.search(r"HTTPPort\s*:\s*(\d+)", out)
    active_port = int(port_m.group(1)) if port_m else 0
    sysproxy_ok = http_on and https_on and (active_port == proxy_port or active_port > 0)

    guard_on = None
    verge_yaml = cg_config.detect_verge_yaml()
    if os.path.exists(verge_yaml):
        try:
            with open(verge_yaml, "r", encoding="utf-8") as f:
                txt = f.read()
            guard_on = bool(re.search(r"^enable_proxy_guard:\s*true\b", txt, re.M))
        except Exception:
            pass

    if sysproxy_ok and (guard_on is True or guard_on is None):
        suffix = " · 守卫 ON" if guard_on else ""
        return {
            "ok": True,
            "level": "ok",
            "sysproxy": True,
            "guard": guard_on,
            "detail": f":{active_port or proxy_port} 已开启{suffix}",
        }
    if sysproxy_ok:
        return {
            "ok": False,
            "level": "warn",
            "sysproxy": True,
            "guard": False,
            "detail": f":{active_port or proxy_port} 已开启 · 守卫未开",
        }
    return {
        "ok": False,
        "level": "warn",
        "sysproxy": False,
        "guard": guard_on,
        "detail": "系统代理关闭 (仅靠 TUN)",
    }


def check_fakeip_dns():
    rc, out, _ = run_cmd(["dscacheutil", "-q", "host", "-a", "name", "claude.ai"], timeout=3)
    ips = re.findall(r"ip_address:\s*(\S+)", out)
    fake_ips = [ip for ip in ips if ip.startswith("198.18.")]
    if fake_ips:
        return {
            "ok": True,
            "level": "ok",
            "ip": fake_ips[0],
            "detail": f"Fake-IP {fake_ips[0]}",
        }
    if ips:
        return {
            "ok": False,
            "level": "warn",
            "ip": ips[0],
            "detail": f"非 Fake-IP ({ips[0]})",
        }
    return {
        "ok": False,
        "level": "warn",
        "ip": None,
        "detail": "DNS 解析无响应",
    }


def check_ipv6(service_name):
    wifi_method = "Unknown"
    try:
        with open("/Library/Preferences/SystemConfiguration/preferences.plist", "rb") as f:
            p = plistlib.load(f)
        cur_set_id = p.get("CurrentSet", "").split("/")[-1]
        cur_set = (p.get("Sets") or {}).get(cur_set_id, {})
        active_services = (
            cur_set.get("Network", {}).get("Service", {})
            if isinstance(cur_set, dict)
            else {}
        )
        all_services = p.get("NetworkServices") or {}
        for sid in active_services.keys():
            svc = all_services.get(sid, {})
            if svc.get("UserDefinedName") == service_name or svc.get("Interface", {}).get("DeviceName") == "en0":
                wifi_method = svc.get("IPv6", {}).get("ConfigMethod", "Unknown")
                break
        if wifi_method == "Unknown":
            for svc in all_services.values():
                if svc.get("UserDefinedName") == service_name:
                    m = svc.get("IPv6", {}).get("ConfigMethod", "Unknown")
                    if m == "LinkLocal":
                        wifi_method = m
                        break
                    wifi_method = m
    except Exception:
        pass

    rc, nwi, _ = run_cmd(["scutil", "--nwi"], timeout=2)
    has_v6 = "No IPv6 states found" not in nwi and "IPv6 network interface information" in nwi

    if wifi_method in ("LinkLocal", "Off") and not has_v6:
        return {
            "ok": True,
            "level": "ok",
            "method": wifi_method,
            "service": service_name,
            "detail": f"{wifi_method} · 无公网 IPv6",
        }
    if not has_v6:
        return {
            "ok": False,
            "level": "warn",
            "method": wifi_method,
            "service": service_name,
            "detail": f"{service_name} 为 {wifi_method} (建议改仅本地链接)",
        }
    return {
        "ok": False,
        "level": "alert",
        "method": wifi_method,
        "service": service_name,
        "detail": f"检测到活跃公网 IPv6 ({wifi_method})",
    }


def check_timezone_locale(exit_loc, cfg):
    tz = "Unknown"
    try:
        tz_path = os.readlink("/etc/localtime")
        if "zoneinfo/" in tz_path:
            tz = tz_path.split("zoneinfo/", 1)[1]
    except Exception:
        pass

    auto_tz = None
    try:
        with open("/Library/Preferences/com.apple.timezone.auto.plist", "rb") as f:
            pl = plistlib.load(f)
        auto_tz = bool(pl.get("Active", False))
    except Exception:
        pass

    _, loc_out, _ = run_cmd(["defaults", "read", "-g", "AppleLocale"], timeout=2)
    locale = loc_out.strip() or "unknown"

    expected_tzs = cg_config.expected_timezones_for(exit_loc, cfg)
    tz_ok = (tz in expected_tzs) if expected_tzs else (tz not in ("Asia/Shanghai", "Asia/Chongqing", "Asia/Harbin", "PRC"))
    auto_ok = auto_tz is False

    short_tz = tz.split("/")[-1] if "/" in tz else tz
    if tz_ok and auto_ok:
        return {
            "ok": True,
            "level": "ok",
            "tz": tz,
            "auto": False,
            "locale": locale,
            "detail": f"{short_tz} · 自动关 · {locale}",
        }
    if tz_ok:
        return {
            "ok": False,
            "level": "warn",
            "tz": tz,
            "auto": True,
            "locale": locale,
            "detail": f"{short_tz} · 自动时区未关",
        }
    target_hint = expected_tzs[0].split("/")[-1] if expected_tzs else "出口地区"
    return {
        "ok": False,
        "level": "warn",
        "tz": tz,
        "auto": auto_tz,
        "locale": locale,
        "detail": f"{short_tz} (建议对齐 {target_hint})",
    }


def check_wifi_dns(service_name, tun_ok=False, fakeip_ok=False):
    rc, out, _ = run_cmd(["networksetup", "-getdnsservers", service_name], timeout=2)
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    if not lines or any("aren't any DNS Servers" in ln for ln in lines):
        return {
            "ok": True,
            "level": "ok",
            "servers": [],
            "detail": "自动 DHCP (无国内硬编码)",
        }
    if lines == ["114.114.114.114"] and tun_ok and fakeip_ok:
        return {
            "ok": True,
            "level": "ok",
            "servers": lines,
            "detail": "TUN 劫持生效 (→DoH)",
        }
    cn_dns = {
        "114.114.114.114", "114.114.115.115",
        "223.5.5.5", "223.6.6.6",
        "119.29.29.29", "180.76.76.76", "182.254.116.116",
    }
    bad = [s for s in lines if s in cn_dns]
    if bad:
        return {
            "ok": False,
            "level": "warn",
            "servers": lines,
            "detail": f"检测到国内 DNS: {','.join(bad)}",
        }
    return {
        "ok": True,
        "level": "ok",
        "servers": lines,
        "detail": " / ".join(lines[:2]),
    }


def check_keychain_fingerprint():
    rc, out, _ = run_cmd(["security", "dump-keychain"], timeout=3)
    if rc != 0:
        return {
            "ok": False,
            "level": "warn",
            "detail": "未能读取，已跳过",
        }
    svces = re.findall(r'"svce"<blob>="([^"]+)"', out)
    has_device_keys = any(s == "Claude Code-device-keys" for s in svces)
    cred_items = sorted({s for s in svces if s.startswith("Claude Code-credentials")})

    if len(cred_items) > 1:
        return {
            "ok": False,
            "level": "alert",
            "detail": f"发现 {len(cred_items)} 套凭证 (串号风险)",
        }
    if has_device_keys:
        return {
            "ok": False,
            "level": "warn",
            "detail": "检测到设备密钥 (换号需清)",
        }
    if len(cred_items) == 1:
        return {
            "ok": True,
            "level": "ok",
            "detail": "单凭证 · 无 device-keys",
        }
    return {
        "ok": True,
        "level": "ok",
        "detail": "未发现多号残留",
    }


def check_conflicts():
    rc, out, _ = run_cmd(["ps", "-axww", "-o", "pid=,comm=,args="], timeout=2)
    found = []
    seen = set()
    rules = [
        ("影子代理", "alert", r"AWCloudCore|/影子\.app/"),
        ("多号切换器", "alert", r"Claude Switcher|CC Switch|claude-switcher|cc-switch"),
        ("CodexBar", "alert", r"CodexBar|ClaudeBar|UsageBar"),
        ("雷神加速器", "warn", r"leigod|Leigod"),
        ("UU远程", "warn", r"UURemote"),
        ("OpenVPN", "alert", r"\bopenvpn\b"),
        ("Cisco VPN", "alert", r"vpnagentd|AnyConnect"),
        ("深信服 VPN", "alert", r"EasyConnect|Sangfor"),
        ("Tailscale", "warn", r"\btailscaled\b"),
    ]
    for line in out.splitlines():
        for label, sev, pat in rules:
            if label not in seen and re.search(pat, line, re.I):
                seen.add(label)
                found.append({"name": label, "level": sev})

    if not found:
        return {
            "ok": True,
            "level": "ok",
            "items": [],
            "detail": "零冲突 (无多代理/切换器/VPN)",
        }
    has_alert = any(x["level"] == "alert" for x in found)
    names = "、".join(x["name"] for x in found)
    return {
        "ok": False,
        "level": "alert" if has_alert else "warn",
        "items": found,
        "detail": f"检测到: {names}",
    }


def check_mihomo_chain_and_connections(sock_path, cfg):
    all_proxies = (mihomo_get(sock_path, "/proxies") or {}).get("proxies") or {}
    conns_data = mihomo_get(sock_path, "/connections") or {}

    claude_group_name = str(cfg.get("claude_group") or "").strip()
    if not claude_group_name:
        for name, info in all_proxies.items():
            if info.get("type") in ("Selector", "Fallback", "URLTest") and "claude" in name.lower():
                claude_group_name = name
                break

    claude_group = all_proxies.get(claude_group_name) or {}
    landing = claude_group.get("now") or ("直连/自动" if not all_proxies else "未配置分组")
    landing_node = all_proxies.get(landing) or {}

    front_group_name = str(cfg.get("front_group") or "").strip() or str(landing_node.get("dialer-proxy") or "")
    front_group = all_proxies.get(front_group_name) or {}
    front = front_group.get("now") or (front_group_name if front_group_name else "直连落地")

    landing_kw = str(cfg.get("landing_keyword") or "").strip()
    if landing_kw:
        landing_ok = landing_kw in landing
    elif claude_group_name:
        landing_ok = bool(landing) and landing not in ("DIRECT", "REJECT")
    else:
        # Generic users without Mihomo or custom Claude group: don't falsely alert
        landing_ok = True

    claude_hosts = (
        "claude.ai", "anthropic.com", "claude.com", "clau.de",
        "claudeusercontent.com", "stripe.com", "withpersona.com", "frompersona.com",
        "fpcdn.io", "fptls.com", "fpjs.io",
        "statsigapi.net", "featuregates.org", "sentry.io", "datadoghq.com",
        "160.79.",
    )
    active_claude = []
    leaked_conns = []
    for c in conns_data.get("connections") or []:
        meta = c.get("metadata") or {}
        host = meta.get("host") or meta.get("destinationIP") or ""
        chains = c.get("chains") or []
        h_low = host.lower()
        if any(k in h_low for k in claude_hosts):
            if landing_kw:
                is_safe = any(landing_kw in ch for ch in chains)
            elif claude_group_name:
                is_safe = any(ch == claude_group_name or ch == landing for ch in chains) and "DIRECT" not in chains
            else:
                is_safe = "DIRECT" not in chains and "REJECT" not in chains
            item = {
                "host": host,
                "port": meta.get("destinationPort", ""),
                "chains": chains,
                "safe": is_safe,
                "upload": c.get("upload", 0),
                "download": c.get("download", 0),
                "start": c.get("start", ""),
            }
            active_claude.append(item)
            if not is_safe:
                leaked_conns.append(item)

    return {
        "group": claude_group_name or "自动",
        "landing": landing,
        "front": front,
        "landing_ok": landing_ok,
        "total_connections": len(conns_data.get("connections") or []),
        "claude_connections": active_claude[:20],
        "leaked_count": len(leaked_conns),
    }


def read_event_logs():
    logs = []
    paths = [cg_config.EVENTS_LOG_PATH]
    if os.path.exists(cg_config.LEGACY_WATCHDOG_LOG):
        paths.append(cg_config.LEGACY_WATCHDOG_LOG)

    collected = []
    for p in paths:
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                for ln in f.readlines()[-20:]:
                    ln = ln.strip()
                    if not ln:
                        continue
                    m = re.match(r"^\[([^\]]+)\]\s*(.*)$", ln)
                    ts = m.group(1) if m else ""
                    msg = m.group(2) if m else ln
                    kind = "info"
                    if "ALERT" in msg or "告警" in msg:
                        kind = "alert"
                    elif "RECOVERED" in msg or msg.startswith("OK:") or "恢复" in msg:
                        kind = "ok"
                    elif "wake" in msg.lower():
                        kind = "wake"
                    collected.append({"ts": ts, "msg": msg, "kind": kind})
        except Exception:
            pass
    collected.sort(key=lambda x: x["ts"], reverse=True)
    return collected[:20]


def check_guard_and_leaks(leaked_count):
    logs = read_event_logs()
    if leaked_count > 0:
        return {
            "ok": False,
            "level": "alert",
            "detail": f"发现 {leaked_count} 条异常直连/偏离连接!",
            "logs": logs,
        }
    return {
        "ok": True,
        "level": "ok",
        "detail": "内置哨兵在线 · 活跃连接 0 泄漏",
        "logs": logs,
    }


def probe_trace(mode="tun", proxy_port=7890):
    t0 = time.monotonic()
    cmd = ["curl", "-sS", "--max-time", "7"]
    if mode == "tun":
        cmd += ["--noproxy", "*"]
    else:
        cmd += ["-x", f"http://127.0.0.1:{proxy_port}"]
    cmd.append("https://claude.ai/cdn-cgi/trace")

    rc, out, err = run_cmd(cmd, timeout=9)
    rtt_ms = int((time.monotonic() - t0) * 1000)
    if rc != 0 or not out:
        return {
            "ok": False, "ip": None, "loc": None, "colo": None,
            "rtt_ms": rtt_ms, "error": err.strip()[:80] or "超时/不可达",
        }
    fields = {}
    for line in out.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            fields[k.strip()] = v.strip()
    ip = fields.get("ip")
    return {
        "ok": bool(ip),
        "ip": ip,
        "loc": fields.get("loc"),
        "colo": fields.get("colo"),
        "rtt_ms": rtt_ms,
        "error": None if ip else "解析失败",
    }


def probe_daily_ip():
    t0 = time.monotonic()
    rc, out, _ = run_cmd(
        ["curl", "-sS", "--max-time", "6", "--noproxy", "*", "https://api.ipify.org"],
        timeout=8,
    )
    rtt_ms = int((time.monotonic() - t0) * 1000)
    ip = out.strip() if rc == 0 else ""
    if re.match(r"^[0-9a-fA-F:.]+$", ip):
        return {"ok": True, "ip": ip, "rtt_ms": rtt_ms}
    return {"ok": False, "ip": None, "rtt_ms": rtt_ms}


def detect_relay_setting():
    """Read-only check whether ~/.claude/settings.json sets a non-official ANTHROPIC_BASE_URL."""
    path = os.path.join(HOME, ".claude", "settings.json")
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        env = data.get("env") if isinstance(data, dict) else None
        base = (env.get("ANTHROPIC_BASE_URL") if isinstance(env, dict) else None) or data.get("ANTHROPIC_BASE_URL")
        if isinstance(base, str) and base.strip():
            u = urllib.parse.urlparse(base.strip())
            host = (u.hostname or "").lower()
            if host and not host.endswith("anthropic.com"):
                return host
    except Exception:
        pass
    return None


def detect_local_scheme(core, tun, sysproxy, ipv6, tz, conflicts, chain, network, expected_ip):
    relay_host = detect_relay_setting()
    has_local_proxy = bool(core.get("ok") or (tun.get("interface") not in (None, "未启用")) or sysproxy.get("sysproxy"))
    has_tailscale = any(x.get("name") == "Tailscale" for x in (conflicts.get("items") or []))
    is_chained = bool(chain.get("front") and chain.get("front") not in ("直连落地", "未知"))
    has_static_setup = bool(expected_ip or (chain.get("group") and chain.get("group") != "自动") or is_chained)

    badges = []
    quick_action = None

    if not has_local_proxy:
        tun_net = (network or {}).get("tun") or {}
        loc = str(tun_net.get("loc") or "").upper()
        if tun_net.get("ok") and loc and loc not in ("CN", "HK", "MO", "RU"):
            return {
                "id": "native_overseas",
                "tag": "方案 3",
                "name": "原生海外直连 / 本地宽带",
                "level": "ok",
                "suitability": "适合使用",
                "badges": [loc, "原生直连"],
                "advice": "原生海外直连环境，核心防漏已就绪，目前适合直接使用 Claude。",
                "quick_action": None,
                "relay_host": relay_host,
            }
        if relay_host:
            return {
                "id": "api_gateway",
                "tag": "方案 5",
                "name": "第三方 API 网关 / 中转",
                "level": "ok",
                "suitability": "适合使用",
                "badges": ["API 中转", relay_host],
                "advice": "通过自定义 ANTHROPIC_BASE_URL 调用，不触及官方订阅登录风控，目前适合使用。",
                "quick_action": None,
                "relay_host": relay_host,
            }
        return {
            "id": "no_proxy",
            "tag": "未就绪",
            "name": "未检测到本地代理或直连",
            "level": "alert",
            "suitability": "暂不适合",
            "badges": ["核心离线"],
            "advice": "必须先启动本地代理核心（Clash Verge / Mihomo）后再使用 Claude。",
            "quick_action": {"id": "openClash", "label": "打开代理"},
            "relay_host": relay_host,
        }

    if has_tailscale and not has_static_setup:
        return {
            "id": "vps_tunnel",
            "tag": "方案 2",
            "name": "远程隧道 / 海外 VPS",
            "level": "ok",
            "suitability": "适合使用",
            "badges": ["Tailscale", "远程模式"],
            "advice": "检测到 Tailscale 隧道；如 Claude 跑在海外 VPS 上，确认 VPS 出口干净即可放心使用。",
            "quick_action": {"id": "openIP", "label": "测 VPS IP"},
            "relay_host": relay_host,
        }

    if has_static_setup:
        if is_chained:
            badges.append("链式代理")
        if expected_ip:
            badges.append("已锁 IP")
        if tun.get("strict_route"):
            badges.append("严格路由")
        name = "静态出口 + 本地防漏" + ("（链式）" if is_chained else "")
        level = "ok"
        suitability = "适合使用"

        # ONLY true must-do blockers trigger non-ok status; no perpetual nagging!
        non_ts_conflicts = [x for x in (conflicts.get("items") or []) if x.get("name") != "Tailscale"]
        if chain.get("leaked_count", 0) > 0:
            level = "alert"
            suitability = "暂不适合"
            advice = "必须处理：检测到 Claude 活跃连接走偏，请先排查代理规则再继续使用。"
            quick_action = {"id": "openClash", "label": "打开 Clash"}
        elif non_ts_conflicts:
            level = "alert"
            suitability = "暂不适合"
            advice = f"必须处理：检测到冲突软件（{non_ts_conflicts[0].get('name', 'VPN/加速器')}），使用 Claude 前请先彻底退出。"
            quick_action = None
        elif not ipv6.get("ok"):
            level = "warn"
            suitability = "需先处理"
            advice = "必须处理：网卡 IPv6 未锁死，切热点易漏真实 IPv6，建议一键设为仅本地链接。"
            quick_action = {"id": "fixIPv6", "label": "一键锁 IPv6"}
        elif tun.get("strict_route") is False:
            level = "warn"
            suitability = "需先处理"
            advice = "必须处理：TUN 严格路由未开启，mDNSResponder 可能穿透走本地 DNS。"
            quick_action = {"id": "openClash", "label": "打开 Clash"}
        elif tz is not None and not tz.get("ok"):
            level = "warn"
            suitability = "需先处理"
            advice = "必须处理：系统时区未锁死或与出口地区不一致，建议一键对齐。"
            quick_action = {"id": "fixTimezone", "label": "一键对齐时区"}
        elif not expected_ip:
            level = "warn"
            suitability = "需先处理"
            advice = "建议先锁定当前静态出口 IP，避免后续切节点时无感知漂移。"
            quick_action = {"id": "lockCurrentIP", "label": "一键锁 IP"}
        else:
            advice = "必须防漏项已全部就绪，目前适合使用 Claude；保持「一机一号」即可。"

        return {
            "id": "static_local",
            "tag": "方案 1",
            "name": name,
            "level": level,
            "suitability": suitability,
            "badges": badges[:3],
            "advice": advice,
            "quick_action": quick_action,
            "relay_host": relay_host,
        }

    # Local proxy without dedicated static isolation
    badges = [f":{core.get('port', 7890)}", "未锁静态IP"]
    return {
        "id": "shared_proxy",
        "tag": "方案 4",
        "name": "普通代理 / 共享节点（未隔离）",
        "level": "warn",
        "suitability": "谨慎可用",
        "badges": badges,
        "advice": "未锁定专用静态出口，共享动态节点易连坐；如长期使用建议配静态出口并生成防漏脚本。",
        "quick_action": {"id": "goSettings", "label": "去配防漏脚本"},
        "relay_host": relay_host,
    }


def main():
    full_mode = "--full" in sys.argv
    advisory = full_mode or "--light" not in sys.argv

    cfg = cg_config.load_config()
    expected_ip = str(cfg.get("expected_ip") or "").strip()
    proxy_port = cg_config.detect_proxy_port(cfg)
    sock_path = cg_config.detect_mihomo_socket(cfg)
    service_name = cg_config.detect_active_network_service()

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        f_core = ex.submit(check_proxy_core, proxy_port, sock_path)
        f_tun = ex.submit(check_tun, sock_path)
        f_sysproxy = ex.submit(check_sysproxy_and_guard, proxy_port)
        f_dns = ex.submit(check_fakeip_dns)
        f_ipv6 = ex.submit(check_ipv6, service_name)
        f_keychain = ex.submit(check_keychain_fingerprint) if advisory else None
        f_conflicts = ex.submit(check_conflicts)
        f_chain = ex.submit(check_mihomo_chain_and_connections, sock_path, cfg)

        f_trace_tun = ex.submit(probe_trace, "tun", proxy_port) if full_mode else None
        f_trace_7890 = ex.submit(probe_trace, "proxy", proxy_port) if full_mode else None
        f_daily = ex.submit(probe_daily_ip) if full_mode else None

        core = f_core.result()
        tun = f_tun.result()
        sysproxy = f_sysproxy.result()
        dns = f_dns.result()
        wifidns = check_wifi_dns(service_name, tun_ok=tun["ok"], fakeip_ok=dns["ok"])
        ipv6 = f_ipv6.result()
        conflicts = f_conflicts.result()
        chain = f_chain.result()
        guard = check_guard_and_leaks(chain["leaked_count"])

        network = None
        exit_loc = ""
        if full_mode:
            t_tun = f_trace_tun.result()
            t_7890 = f_trace_7890.result()
            t_daily = f_daily.result()
            exit_loc = t_tun.get("loc") or ""
            # If user hasn't locked an expected_ip yet, match is true as long as exit is reachable
            t_tun["matched"] = t_tun["ok"] and (not expected_ip or t_tun["ip"] == expected_ip)
            t_7890["matched"] = t_7890["ok"] and (not expected_ip or t_7890["ip"] == expected_ip)
            ref_ip = expected_ip or t_tun.get("ip") or ""
            network = {
                "tun": t_tun,
                "proxy7890": t_7890,
                "daily": t_daily,
                "separated": bool(t_daily["ok"] and t_daily["ip"] and ref_ip and t_daily["ip"] != ref_ip),
            }

        tz = None
        if advisory:
            tz = check_timezone_locale(exit_loc, cfg)
            keychain = f_keychain.result()

    scheme = detect_local_scheme(core, tun, sysproxy, ipv6, tz, conflicts, chain, network, expected_ip)

    shields = [
        {"id": "mihomo", "name": "代理核心", **core},
        {"id": "tun", "name": "TUN & 严格路由", **tun},
        {"id": "sysproxy", "name": "系统代理 & 守卫", **sysproxy},
        {"id": "dns", "name": "Fake-IP DNS", **dns},
        {"id": "wifidns", "name": f"{service_name} DNS", **wifidns},
        {"id": "ipv6", "name": f"{service_name} IPv6", **ipv6},
        {"id": "conflicts", "name": "冲突进程雷达", **conflicts},
        {
            "id": "watchdog",
            "name": "哨兵 & 连接防漏",
            "ok": guard["ok"],
            "level": guard["level"],
            "detail": guard["detail"],
        },
    ]

    if advisory:
        shields.extend([
            {"id": "tz", "name": "时区与地区", "advisory": True, **tz},
            {"id": "keychain", "name": "钥匙串检查", "advisory": True, **keychain},
        ])

    scored = [s for s in shields if not s.get("advisory")]
    passed = sum(1 for s in scored if s["ok"])
    alerts = [s for s in scored if s["level"] == "alert"]
    warns = [s for s in scored if s["level"] == "warn"]

    overall = "secure"
    headline = "网络检查通过"
    if not chain["landing_ok"]:
        overall = "alert"
        headline = f"落地分组异常 ({chain['landing']})"
    if alerts:
        overall = "alert"
        headline = f"高危告警: {alerts[0]['name']}"
    elif warns:
        overall = "warn"
        headline = f"注意: {warns[0]['name']}"

    if network is not None:
        if not network["tun"]["ok"]:
            overall = "alert"
            headline = "TUN 出口不可达"
        elif expected_ip and not network["tun"]["matched"]:
            overall = "alert"
            headline = f"出口 IP 漂移 ({network['tun']['ip']})"
        elif expected_ip and network["proxy7890"]["ok"] and not network["proxy7890"]["matched"]:
            overall = "alert"
            headline = f"代理端口出口漂移 ({network['proxy7890']['ip']})"

    score = int(round((passed / len(scored)) * 100))
    if overall == "alert":
        score = min(score, 45)

    payload = {
        "timestamp": time.strftime("%H:%M:%S"),
        "epoch": int(time.time()),
        "mode": "full" if full_mode else "fast",
        "expected_ip": expected_ip,
        "proxy_port": proxy_port,
        "service_name": service_name,
        "notifications_enabled": bool(cfg.get("notifications_enabled", True)),
        "expected_timezone": str(cfg.get("expected_timezone") or ""),
        "overall": overall,
        "headline": headline,
        "score": score,
        "passed": passed,
        "total": len(scored),
        "chain": chain,
        "shields": shields,
        "scheme": scheme,
        "watchdog_logs": guard["logs"],
        "network": network,
        "autostart": os.path.exists(LAUNCH_AGENT_PLIST),
    }
    print(json.dumps(payload, ensure_ascii=False))


if __name__ == "__main__":
    main()
