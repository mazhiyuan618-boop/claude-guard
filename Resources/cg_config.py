#!/usr/bin/env python3
"""
Shared configuration & auto-discovery helper for ClaudeGuard.
All user-specific settings live outside the repository in:
  ~/Library/Application Support/ClaudeGuard/config.json
"""
import json
import os
import re
import socket
import subprocess

APP_SUPPORT_DIR = os.path.expanduser("~/Library/Application Support/ClaudeGuard")
CONFIG_PATH = os.path.join(APP_SUPPORT_DIR, "config.json")
EVENTS_LOG_PATH = os.path.join(APP_SUPPORT_DIR, "events.log")
LEGACY_WATCHDOG_LOG = os.path.expanduser("~/Library/Logs/proxy7890-watchdog.log")

DEFAULT_CONFIG = {
    "expected_ip": "",
    "proxy_port": 0,
    "mihomo_socket": "",
    "claude_group": "",
    "front_group": "",
    "landing_keyword": "",
    "expected_timezone": "",
    "notifications_enabled": True,
    "ipqs_api_key": "",
}

COUNTRY_TIMEZONES = {
    "TW": ["Asia/Taipei"],
    "JP": ["Asia/Tokyo"],
    "SG": ["Asia/Singapore"],
    "KR": ["Asia/Seoul"],
    "GB": ["Europe/London"],
    "UK": ["Europe/London"],
    "DE": ["Europe/Berlin"],
    "FR": ["Europe/Paris"],
    "NL": ["Europe/Amsterdam"],
    "CH": ["Europe/Zurich"],
    "IE": ["Europe/Dublin"],
    "US": [
        "America/Los_Angeles",
        "America/New_York",
        "America/Chicago",
        "America/Denver",
        "America/Phoenix",
        "America/Anchorage",
        "Pacific/Honolulu",
    ],
    "CA": [
        "America/Toronto",
        "America/Vancouver",
        "America/Edmonton",
        "America/Winnipeg",
        "America/Halifax",
    ],
    "AU": ["Australia/Sydney", "Australia/Melbourne", "Australia/Brisbane", "Australia/Perth"],
    "NZ": ["Pacific/Auckland"],
}

COMMON_MIHOMO_SOCKETS = (
    "/tmp/verge/verge-mihomo.sock",
    "/tmp/mihomo-party.sock",
    "/tmp/clash-meta.sock",
    "/tmp/clash-verge.sock",
)

COMMON_VERGE_YAMLS = (
    os.path.expanduser("~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/verge.yaml"),
    os.path.expanduser("~/Library/Application Support/io.github.zzzgydi.clash-verge/verge.yaml"),
)


def load_config():
    cfg = dict(DEFAULT_CONFIG)
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            for k in DEFAULT_CONFIG:
                if k in data:
                    cfg[k] = data[k]
    except Exception:
        pass
    return cfg


def save_config(updates):
    cfg = load_config()
    for k, v in updates.items():
        if k in DEFAULT_CONFIG:
            cfg[k] = v
    os.makedirs(APP_SUPPORT_DIR, mode=0o700, exist_ok=True)
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.replace(tmp, CONFIG_PATH)
    return cfg


def _run(cmd, timeout=2):
    try:
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
        return res.returncode, res.stdout
    except Exception:
        return -1, ""


def _port_open(port, host="127.0.0.1", timeout=0.35):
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


def detect_verge_yaml():
    for path in COMMON_VERGE_YAMLS:
        if os.path.exists(path):
            return path
    return COMMON_VERGE_YAMLS[0]


def detect_mihomo_socket(cfg=None):
    if cfg is None:
        cfg = load_config()
    custom = str(cfg.get("mihomo_socket") or "").strip()
    if custom and os.path.exists(custom):
        return custom
    for sock in COMMON_MIHOMO_SOCKETS:
        if os.path.exists(sock):
            return sock
    return None


def detect_proxy_port(cfg=None):
    if cfg is None:
        cfg = load_config()
    configured = int(cfg.get("proxy_port") or 0)
    if configured > 0:
        return configured

    # 1. Active macOS system proxy port
    rc, out = _run(["scutil", "--proxy"], timeout=2)
    if rc == 0:
        m = re.search(r"HTTPPort\s*:\s*(\d+)", out)
        if m and int(m.group(1)) > 0:
            return int(m.group(1))

    # 2. Clash Verge verge.yaml mixed port
    vy = detect_verge_yaml()
    if os.path.exists(vy):
        try:
            with open(vy, "r", encoding="utf-8") as f:
                txt = f.read()
            m = re.search(r"^verge_mixed_port:\s*(\d+)", txt, re.M)
            if m and int(m.group(1)) > 0:
                return int(m.group(1))
        except Exception:
            pass

    # 3. Probe common local proxy ports
    for p in (7890, 7897, 7898, 6152, 10808, 20171):
        if _port_open(p):
            return p
    return 7890


def detect_active_network_service():
    """Return the active macOS network service name (e.g. 'Wi-Fi', 'Ethernet')."""
    rc, out = _run(["route", "-n", "get", "default"], timeout=2)
    dev = None
    if rc == 0:
        m = re.search(r"interface:\s*(\S+)", out)
        if m:
            dev = m.group(1)
    if dev and not dev.startswith("utun"):
        rc2, order = _run(["networksetup", "-listnetworkserviceorder"], timeout=2)
        if rc2 == 0:
            cur_name = None
            for line in order.splitlines():
                m1 = re.match(r"^\(\d+\)\s+(.+)$", line.strip())
                if m1:
                    cur_name = m1.group(1).strip()
                elif dev in line and cur_name and not cur_name.startswith("*"):
                    return cur_name
    return "Wi-Fi"


def expected_timezones_for(country_code, cfg=None):
    if cfg is None:
        cfg = load_config()
    explicit = str(cfg.get("expected_timezone") or "").strip()
    if explicit:
        return [explicit]
    cc = str(country_code or "").upper()
    return COUNTRY_TIMEZONES.get(cc, [])
