#!/usr/bin/env python3
"""
Claude Guard IP Intelligence & Suitability Checker
Queries 5 independent IP intelligence sources in parallel + local Mihomo proxy chain.
Scores are local estimates. IP Coffee observes only the connection made to it.
"""
import concurrent.futures
import json
import ipaddress
from html import unescape
import os
import re
import socket
import struct
import subprocess
import sys
import time
import urllib.parse

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)
import cg_config  # noqa: E402

MIHOMO_SOCK = cg_config.detect_mihomo_socket() or "/tmp/verge/verge-mihomo.sock"

BLOCKED_COUNTRIES = {
    "CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU", "VE", "AF", "SD", "SS", "MM", "ER", "LY", "SO", "YE"
}
SUPPORTED_COUNTRIES = {
    "US", "CA", "GB", "UK", "TW", "JP", "SG", "KR", "AU", "NZ", "DE", "FR", "NL", "SE", "CH",
    "NO", "DK", "FI", "IE", "ES", "IT", "PT", "BE", "AT", "PL", "CZ", "IL", "IN", "BR", "MX",
    "MY", "TH", "PH", "ID", "VN", "AE", "SA", "ZA", "AR", "CL", "CO", "PE"
}

RESIDENTIAL_ISP_HINTS = (
    "chunghwa", "hinet", "taiwan mobile", "far eastone", "kbro", "tbc", "so-net taiwan",
    "comcast", "xfinity", "verizon", "at&t", "charter", "spectrum", "cox", "t-mobile",
    "ntt", "kddi", "softbank", "sony network", "ocn", "so-net",
    "singtel", "starhub", "m1 ", "myrepublic",
    "bt ", "virgin media", "sky uk", "deutsche telekom", "vodafone", "orange ", "free sas",
    "bell canada", "rogers", "telus", "telstra", "optus"
)

DATACENTER_HINTS = (
    "amazon", "aws", "google cloud", "google llc", "microsoft", "azure",
    "digitalocean", "vultr", "linode", "akamai connected", "hetzner", "ovh",
    "alibaba", "aliyun", "tencent", "oracle cloud", "choopa", "cloudflare",
    "datacamp", "m247", "leaseweb", "contabo", "scaleway", "hostinger",
    "bandwagon", "it7", "racknerd", "dmit", "zenlayer", "psychz", "quadranet"
)


def run_cmd(cmd, timeout=7):
    try:
        res = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout
        )
        return res.returncode, res.stdout, res.stderr
    except subprocess.TimeoutExpired:
        return 28, "", ""
    except Exception as e:
        return -1, "", str(e)


def valid_score(value):
    return type(value) in (int, float) and 0 <= value <= 100


def validate_source(name, data, ip):
    if not isinstance(data, dict) or not data:
        raise ValueError("响应为空或格式错误")
    if data.get("status") in ("error", "fail", "denied") or data.get("success") is False or data.get("error"):
        reason = str(data.get("message") or data.get("error") or "").lower()
        if any(x in reason for x in ("quota", "limit", "too many")):
            raise ValueError("服务限流或配额用尽")
        if any(x in reason for x in ("private", "reserved", "invalid ip")):
            raise ValueError("地址无效或不支持")
        raise ValueError("服务未接受查询")
    if name == "proxycheck":
        key = next((k for k in data if normalized_ip(k) == ip), None)
        if not key:
            if any(normalized_ip(k) for k in data):
                raise ValueError("返回的 IP 与目标不符")
            raise ValueError("缺少目标记录")
        data = data[key]
        if not isinstance(data, dict):
            raise ValueError("返回记录格式错误")
    else:
        returned = data.get("query" if name == "ip-api" else "ip")
        ret_ip = normalized_ip(returned) if isinstance(returned, str) else None
        if not ret_ip:
            raise ValueError("未返回有效的目标 IP")
        if ret_ip != ip:
            cidr_ok = False
            if name == "ip.net.coffee" and isinstance(data.get("cidr"), str):
                try:
                    net = ipaddress.ip_network(data["cidr"], strict=False)
                    target_addr = ipaddress.ip_address(ip)
                    ret_addr = ipaddress.ip_address(ret_ip)
                    min_prefix = 24 if net.version == 4 else 64
                    if net.prefixlen >= min_prefix and target_addr in net and ret_addr in net:
                        data["_cidr_cached"] = str(net)
                        cidr_ok = True
                except ValueError:
                    pass
            if not cidr_ok:
                raise ValueError("返回 IP 与目标地址不符")

    nested = {"ipquery": ("isp", "location", "risk"), "ipwho": ("connection", "timezone"),
              "proxycheck": ("devices",)}
    for field in nested.get(name, ()):
        if data.get(field) is not None and not isinstance(data[field], dict):
            raise ValueError("字段格式错误")
    risk = data.get("risk")
    if name == "ipquery":
        risk = (risk or {}).get("risk_score")
    elif name == "ip.net.coffee":
        risk = data.get("trust_score")
    if name in ("ipquery", "ip.net.coffee", "proxycheck") and risk is not None and not valid_score(risk):
        raise ValueError("风险数值无效")
    if name == "ip-api" and data.get("status") != "success":
        raise ValueError("未返回成功状态")
    if name == "ipwho" and data.get("success") is not True:
        raise ValueError("未返回成功状态")
    if name == "ipquery":
        useful = valid_score(risk) or (data.get("isp") or {}).get("asn") or (data.get("location") or {}).get("country_code")
    elif name == "proxycheck":
        useful = valid_score(risk) or str(data.get("proxy")).lower() in ("yes", "no") or data.get("asn")
    elif name == "ip.net.coffee":
        useful = valid_score(risk) or data.get("asn")
    elif name == "ip-api":
        useful = data.get("countryCode") or data.get("as") or isinstance(data.get("proxy"), bool)
    else:
        useful = data.get("country_code") or (data.get("connection") or {}).get("asn")
    if not useful:
        raise ValueError("缺少有效检测字段")
    for record in [data] + [data.get(k) or {} for k in nested.get(name, ())]:
        for field in ("type", "country_code", "countryCode", "isocode", "as", "hostname", "company_type"):
            if record.get(field) is not None and not isinstance(record[field], str):
                raise ValueError("字段类型异常")
    return data


def parse_scamalytics_html(html, ip):
    ip_m = re.search(r'"ip"\s*:\s*"([^"]+)"', html)
    if not ip_m or normalized_ip(ip_m.group(1)) != ip:
        raise ValueError("返回 IP 与目标地址不符")
    sc_m = re.search(r'"score"\s*:\s*"?(\d{1,3})"?', html)
    if not sc_m:
        raise ValueError("未解析到 Scamalytics 欺诈分")
    score = int(sc_m.group(1))
    if not (0 <= score <= 100):
        raise ValueError("风险数值无效")
    rk_m = re.search(r'"risk"\s*:\s*"([^"]+)"', html)
    bl_m = re.search(r'"is_blacklisted_external"\s*:\s*(true|false)', html, re.I)

    def _tbl_flag(label):
        m = re.search(
            rf"<th>\s*{re.escape(label)}\s*</th>\s*<td[^>]*>\s*<div[^>]*>\s*(Yes|No)\s*</div>",
            html,
            re.I | re.S,
        )
        return (m.group(1).lower() == "yes") if m else None

    return {
        "ip": ip,
        "score": score,
        "risk": (rk_m.group(1).strip() if rk_m else "unknown"),
        "is_blacklisted_external": (bl_m.group(1).lower() == "true") if bl_m else False,
        "vpn": _tbl_flag("Anonymizing VPN"),
        "tor": _tbl_flag("Tor Exit Node"),
        "server": _tbl_flag("Server"),
        "public_proxy": _tbl_flag("Public Proxy"),
        "web_proxy": _tbl_flag("Web Proxy"),
        "openresproxy": _tbl_flag("Residential Proxy Detected"),
    }


def validate_ipqs_json(data):
    if not isinstance(data, dict):
        raise ValueError("响应格式异常")
    if data.get("success") is not True:
        msg = str(data.get("message") or "未返回成功状态")
        if re.search(r"limit|quota|credit", msg, re.I):
            raise ValueError("配额已用尽或限流")
        if re.search(r"invalid.*key|unauthorized", msg, re.I):
            raise ValueError("API Key 无效")
        raise ValueError(msg[:40])
    fs = data.get("fraud_score")
    if not valid_score(fs):
        raise ValueError("风险数值无效")
    return data


RETRIABLE_CURL_RC = {7, 28, 35, 52, 56}
RETRIABLE_HTTP_STATUS = {"500", "502", "503", "504", "520", "522", "524"}
SOURCE_CACHE_PATH = os.path.join(cg_config.APP_SUPPORT_DIR, "ip-source-cache-v1.json")
SOURCE_CACHE_TTL = 1800  # 30 minutes per-IP fallback cache


def _load_source_cache(cache_path=SOURCE_CACHE_PATH):
    try:
        if os.path.isfile(cache_path):
            with open(cache_path, "r", encoding="utf-8") as f:
                obj = json.load(f)
            if isinstance(obj, dict):
                return obj
    except Exception:
        pass
    return {}


def _save_source_cache(cache_obj, cache_path=SOURCE_CACHE_PATH):
    try:
        os.makedirs(os.path.dirname(cache_path), exist_ok=True)
        # Keep at most 20 recent IPs and prune entries older than 2 hours
        now = int(time.time())
        cleaned = {}
        for ip_k, src_map in cache_obj.items():
            if not isinstance(src_map, dict):
                continue
            fresh = {
                sk: sv for sk, sv in src_map.items()
                if isinstance(sv, dict) and now - int(sv.get("ts") or 0) <= 7200
            }
            if fresh:
                cleaned[ip_k] = fresh
        if len(cleaned) > 20:
            oldest = sorted(
                cleaned.keys(),
                key=lambda k: max((int(v.get("ts") or 0) for v in cleaned[k].values()), default=0),
            )
            for k in oldest[:-20]:
                cleaned.pop(k, None)
        tmp = cache_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cleaned, f, ensure_ascii=False)
        os.replace(tmp, cache_path)
    except Exception:
        pass


def query_source(name, ip, url, timeout=6, retries=2, retry_delay=0.18):
    if name == "ipqs" and not url:
        return {}, {
            "sampled_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "elapsed_ms": 0,
            "transport": "HTTPS",
            "optional": True,
            "error": "未配置免费 Key（设置页可填）",
        }
    start = time.monotonic()
    errors = {5: "代理解析失败", 6: "DNS 解析失败", 7: "连接失败", 28: "请求超时",
              35: "TLS 握手失败", 52: "服务未返回数据", 56: "连接中断",
              60: "证书验证失败", 63: "响应过大", -1: "请求执行失败"}
    total_attempts = max(1, int(retries) + 1)
    last_meta = {}

    for attempt in range(total_attempts):
        if attempt > 0 and retry_delay > 0:
            time.sleep(retry_delay * attempt)

        req_timeout = timeout + (2 if attempt > 0 else 0)
        cmd = [
            "curl", "-q", "-sS", "-4",
            "--connect-timeout", str(min(5, req_timeout)),
            "--max-time", str(req_timeout),
            "--max-filesize", "262144",
        ]
        # Progressive TLS/ALPN fallback on retries to survive flaky proxy/middlebox handshakes
        if attempt == 1:
            cmd.append("--http1.1")
        elif attempt >= 2:
            cmd.extend(["--http1.1", "--tlsv1.2", "--noproxy", "*"])
        cmd.extend(["-w", "\n%{http_code}", url])

        rc, out, _ = run_cmd(cmd, timeout=req_timeout + 2)
        body, _, status = out.rpartition("\n")
        meta = {
            "sampled_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "elapsed_ms": round((time.monotonic() - start) * 1000),
            "transport": "HTTPS" if url.startswith("https:") else "HTTP",
            "attempts": attempt + 1,
        }

        if rc:
            meta["error"] = errors.get(rc, f"请求失败（curl {rc}）")
            last_meta = meta
            if rc in RETRIABLE_CURL_RC and attempt + 1 < total_attempts:
                continue
            return {}, meta

        if not re.fullmatch(r"2[0-9]{2}", status):
            reason = {"429": "请求限流", "401": "认证失败", "403": "拒绝访问",
                      "404": "接口不存在"}.get(status, "服务响应异常")
            meta["error"] = f"{reason} · HTTP {status}" if status.isdigit() else reason
            last_meta = meta
            if status in RETRIABLE_HTTP_STATUS and attempt + 1 < total_attempts:
                continue
            return {}, meta

        try:
            if name == "scamalytics":
                return parse_scamalytics_html(body, ip), meta
            if name == "ipqs":
                return validate_ipqs_json(json.loads(body)), meta
            return validate_source(name, json.loads(body), ip), meta
        except (json.JSONDecodeError, RecursionError):
            meta["error"] = "响应不是有效 JSON"
            last_meta = meta
            # Occasional truncated body over flaky TLS: retry once
            if attempt + 1 < total_attempts and not body.strip():
                continue
            return {}, meta
        except ValueError as error:
            meta["error"] = str(error)
            return {}, meta

    return {}, last_meta


def mihomo_get(path):
    if not os.path.exists(MIHOMO_SOCK):
        return None
    rc, out, _ = run_cmd(
        ["curl", "-sS", "--max-time", "2", "--unix-socket", MIHOMO_SOCK, f"http://localhost{path}"],
        timeout=3,
    )
    if rc != 0 or not out:
        return None
    try:
        return json.loads(out)
    except Exception:
        return None


def normalized_ip(value):
    try:
        addr = ipaddress.ip_address(value)
        return str(addr.ipv4_mapped or addr) if addr.version == 6 else str(addr)
    except ValueError:
        return None


def coffee_observation():
    # Query the real Net.Coffee endpoint (ip.net.coffee) with IPv4 + HTTP/1.1 retry on TLS reset
    rc, body = -1, ""
    for attempt in range(2):
        cmd = [
            "curl", "-q", "-fsS", "-4", "--connect-timeout", "4", "--max-time", "5", "--max-filesize", "16384",
            "--noproxy", "*",
        ]
        if attempt > 0:
            cmd.extend(["--http1.1", "--tlsv1.2"])
        cmd.append("https://ip.net.coffee/cdn-cgi/trace")
        rc, body, _ = run_cmd(cmd, timeout=7)
        if rc == 0:
            break
        if rc not in RETRIABLE_CURL_RC:
            break
        time.sleep(0.18)
    if rc:
        msg = {28: "请求超时", 35: "TLS 握手失败", 60: "证书验证失败", 6: "域名解析失败"}
        return {"ok": False, "error": msg.get(rc, "服务暂不可达")}
    fields = {}
    for line in body.splitlines():
        key, _, value = line.strip().partition("=")
        if key in {"ip", "loc", "tls", "http", "colo"}:
            fields[key] = value.strip()[:64]
    ip = normalized_ip(fields.get("ip"))
    if not ip:
        return {"ok": False, "error": "未取得有效出口地址"}

    # Enrich with ip.net.coffee public risk API
    risk_data, meta = query_source("ip.net.coffee", ip, f"https://ip.net.coffee/api/iprisk/{ip}", 5)
    trust = risk_data.get("trust_score")
    abuser = risk_data.get("abuser_score")
    asn_num = risk_data.get("asn")
    details = [
        fields.get("loc"),
        f"AS{asn_num}" if asn_num else "",
        f"信任分 {trust}" if type(trust) in (int, float) else "",
        f"滥用 {abuser}" if abuser else "",
        fields.get("tls"),
        fields.get("http"),
    ]
    return {"ok": True, "ip": ip, "detail": " · ".join(x for x in details if x),
            "_sample": (risk_data, meta)}


def observe_exit():
    primary = coffee_observation()
    if primary["ok"]:
        return dict(primary, source="ip.net.coffee")

    # A trace only describes the request made to that host, not the Claude connection.
    rc, body, _ = run_cmd([
        "curl", "-q", "-fsS", "--max-time", "4", "--max-filesize", "16384",
        "--noproxy", "*", "https://www.cloudflare.com/cdn-cgi/trace",
    ], timeout=6)
    fields = {}
    if not rc:
        for line in body.splitlines():
            key, _, value = line.partition("=")
            if key in {"ip", "http", "tls", "loc"}:
                fields[key] = value.strip()[:64]
    ip = normalized_ip(fields.get("ip"))
    result = {"ok": bool(ip), "source": "Cloudflare", "primary_error": primary["error"]}
    if ip:
        detail = [fields.get(key) for key in ("loc", "tls", "http")]
        result.update(ip=ip, detail=" · ".join(v for v in detail if v))
    else:
        result["error"] = "请求超时" if rc == 28 else "未取得有效出口地址"
    return result


def route_report(claude, daily, observer):
    result = {"claude": claude, "daily": daily, "observer": observer}
    if observer.get("ok"):
        matches = [label for label, address in (("Claude", claude), ("日常", daily))
                   if normalized_ip(address) == observer["ip"]]
        if matches:
            result["comparison"] = "与" + "、".join(matches) + "出口一致"
        elif claude and daily:
            result["comparison"] = "与两路出口不同，可能按域名或协议分流"
        else:
            result["comparison"] = "出口信息不完整，暂无法确认"
    return result


def get_live_exits(include_observer=True):
    def _trace_ip(url, attempts=2):
        for attempt in range(attempts):
            cmd = [
                "curl", "-q", "-sS", "-4", "--connect-timeout", "4", "--max-time", "6",
                "--noproxy", "*",
            ]
            if attempt > 0:
                cmd.extend(["--http1.1", "--tlsv1.2"])
            cmd.append(url)
            rc, out, _ = run_cmd(cmd, timeout=8)
            if rc == 0:
                for ln in out.splitlines():
                    if ln.startswith("ip="):
                        val = normalized_ip(ln.split("=", 1)[1].strip())
                        if val:
                            return val
            if rc not in RETRIABLE_CURL_RC and rc != 0:
                break
            if attempt + 1 < attempts:
                time.sleep(0.18)
        return None

    def _claude():
        return (
            _trace_ip("https://claude.ai/cdn-cgi/trace", attempts=2)
            or _trace_ip("https://anthropic.com/cdn-cgi/trace", attempts=1)
        )

    def _daily():
        for url in ("https://api.ipify.org", "https://icanhazip.com"):
            for attempt in range(2):
                cmd = [
                    "curl", "-q", "-sS", "-4", "--http1.1",
                    "--connect-timeout", "3", "--max-time", "5", "--noproxy", "*", url,
                ]
                rc, out, _ = run_cmd(cmd, timeout=7)
                ip = normalized_ip(out.strip()) if rc == 0 else None
                if ip:
                    return ip
                if rc not in RETRIABLE_CURL_RC:
                    break
                time.sleep(0.15)
        return _trace_ip("https://www.cloudflare.com/cdn-cgi/trace", attempts=1)

    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
        fc = ex.submit(_claude)
        fd = ex.submit(_daily)
        observer = ex.submit(observe_exit) if include_observer else None
        return normalized_ip(fc.result()), normalized_ip(fd.result()), observer.result() if observer else None


def inspect_local_chain(target_ip, claude_exit_ip, daily_exit_ip):
    cfg = cg_config.load_config()
    all_proxies = (mihomo_get("/proxies") or {}).get("proxies") or {}

    claude_group_name = str(cfg.get("claude_group") or "").strip()
    if not claude_group_name:
        for name, info in all_proxies.items():
            if info.get("type") in ("Selector", "Fallback", "URLTest") and "claude" in name.lower():
                claude_group_name = name
                break

    claude_g = all_proxies.get(claude_group_name) or {}
    landing_name = claude_g.get("now") or ""
    landing_detail = all_proxies.get(landing_name) or {}
    landing_type = landing_detail.get("type", "")
    dialer = str(landing_detail.get("dialer-proxy") or "")

    front_group_name = str(cfg.get("front_group") or "").strip() or dialer
    front_g = all_proxies.get(front_group_name) or {}
    front_name = front_g.get("now") or front_group_name

    has_static_auth = bool(cfg.get("expected_ip") and target_ip == cfg.get("expected_ip"))
    port = cg_config.detect_proxy_port(cfg)

    if claude_exit_ip and target_ip == claude_exit_ip:
        if dialer or (landing_name and front_name):
            proto = landing_type or "HTTP"
            return {
                "relation": "claude_exit",
                "is_chained": True,
                "is_dedicated_config": has_static_auth,
                "label": "链式静态代理（已锁定）" if has_static_auth else "链式代理",
                "detail": f"TUN/:{port} → 前置({front_name or '中转'}) → 落地({landing_name} · {proto})",
            }
        return {
            "relation": "claude_exit",
            "is_chained": False,
            "is_dedicated_config": has_static_auth,
            "label": "固定代理出口" if has_static_auth else "单跳代理出口",
            "detail": f"当前分组 {claude_group_name or '默认'} → {landing_name or '自动路由'}",
        }

    if daily_exit_ip and target_ip == daily_exit_ip:
        return {
            "relation": "daily_exit",
            "is_chained": False,
            "is_dedicated_config": False,
            "label": "日常分流节点",
            "detail": "与本次日常出口地址一致，共用情况未知",
        }

    return {
        "relation": "external",
        "is_chained": False,
        "is_dedicated_config": False,
        "label": "外部指定 IP（按原生网络评估）",
        "detail": "未经过本机链路，仅按客观 IP 情报与真实风控标准打分",
    }


def parse_ipgeo_c24_html(html, c_net):
    txt = re.sub(r"<script[\s\S]*?</script>|<style[\s\S]*?</style>", " ", html)
    txt = re.sub(r"<[^>]+>", "\n", txt)
    lns = [ln.strip() for ln in txt.splitlines() if ln.strip()]
    joined = "\n".join(lns)
    m_resp = re.search(r"Responding IPs\s*\n\s*(\d+)\s*\n\s*\(([0-9.]+)%\)", joined)
    if not m_resp:
        m_resp = re.search(r"\n(\d+)\s*\n\s*addresses answered ping", joined)
    m_flag = re.search(r"Security\s*\n\s*(\d+)\s*\n\s*flagged addresses", joined)
    m_anon = re.search(r"\nAnonymous\s*\n\s*(\d+)\s*\n\s*([0-9.]+)%", joined)
    m_atk = re.search(r"\nKnown attacker\s*\n\s*(\d+)\s*\n\s*([0-9.]+)%", joined)
    m_spam = re.search(r"\nSpam\s*\n\s*(\d+)", joined)
    if not m_resp and not m_flag:
        return None
    resp_cnt = int(m_resp.group(1)) if m_resp else None
    resp_pct = float(m_resp.group(2)) if (m_resp and m_resp.lastindex and m_resp.lastindex >= 2) else (
        round(resp_cnt * 100.0 / 256.0, 1) if resp_cnt is not None else None
    )
    return {
        "cidr": f"{c_net}/24",
        "responding": resp_cnt,
        "responding_pct": resp_pct,
        "flagged": int(m_flag.group(1)) if m_flag else 0,
        "anonymous": int(m_anon.group(1)) if m_anon else 0,
        "known_attacker": int(m_atk.group(1)) if m_atk else 0,
        "spam": int(m_spam.group(1)) if m_spam else 0,
    }


def fetch_deep_intel(ip, timeout=6):
    """Fetch IP-Checkup v1.5.6 deep intelligence (Layer3, GreyNoise, Shodan, RIPEstat, IPGeo /24)."""
    def _curl_raw(url, accept_404=False, max_bytes="393216"):
        start = time.monotonic()
        for attempt in range(2):
            if attempt > 0:
                time.sleep(0.18)
            cmd = [
                "curl", "-q", "-sSL", "-4",
                "--connect-timeout", "4", "--max-time", str(timeout + (2 if attempt else 0)),
                "--max-filesize", max_bytes,
                "-A", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
            ]
            if attempt > 0:
                cmd.extend(["--http1.1", "--tlsv1.2"])
            cmd.extend(["-w", "\n%{http_code}", url])
            rc, out, _ = run_cmd(cmd, timeout=timeout + 4)
            body, _, status = out.rpartition("\n")
            elapsed = round((time.monotonic() - start) * 1000)
            if rc == 0 and (re.fullmatch(r"2[0-9]{2}", status) or (accept_404 and status == "404")):
                return True, status, body, elapsed
            if rc not in RETRIABLE_CURL_RC and status not in RETRIABLE_HTTP_STATUS:
                break
        return False, status if "status" in locals() else "", "", round((time.monotonic() - start) * 1000)

    def _layer3():
        url = f"https://api.layer3intel.com/open/{ip}"
        ok, _, body, ms = _curl_raw(url)
        if not ok:
            return {"ok": False, "url": url, "elapsed_ms": ms}
        try:
            d = json.loads(body)
            if isinstance(d, dict) and normalized_ip(d.get("ip")) == ip:
                return {"ok": True, "url": url, "elapsed_ms": ms, "data": d}
        except Exception:
            pass
        return {"ok": False, "url": url, "elapsed_ms": ms}

    def _greynoise():
        url = f"https://api.greynoise.io/v3/community/{ip}"
        ok, status, body, ms = _curl_raw(url, accept_404=True)
        if not ok:
            return {"ok": False, "url": url, "elapsed_ms": ms}
        try:
            d = json.loads(body)
            if isinstance(d, dict):
                return {"ok": True, "url": url, "elapsed_ms": ms, "status": status, "data": d}
        except Exception:
            pass
        return {"ok": False, "url": url, "elapsed_ms": ms}

    def _shodan():
        url = f"https://internetdb.shodan.io/{ip}"
        ok, status, body, ms = _curl_raw(url, accept_404=True)
        if not ok:
            return {"ok": False, "url": url, "elapsed_ms": ms}
        if status == "404":
            return {"ok": True, "url": url, "elapsed_ms": ms, "data": {"ip": ip, "ports": [], "hostnames": [], "tags": [], "vulns": [], "not_indexed": True}}
        try:
            d = json.loads(body)
            if isinstance(d, dict) and normalized_ip(d.get("ip")) == ip:
                return {"ok": True, "url": url, "elapsed_ms": ms, "data": d}
        except Exception:
            pass
        return {"ok": False, "url": url, "elapsed_ms": ms}

    def _ripestat():
        url = f"https://stat.ripe.net/data/network-info/data.json?resource={ip}"
        ok, _, body, ms = _curl_raw(url)
        if not ok:
            return {"ok": False, "url": url, "elapsed_ms": ms}
        try:
            d = (json.loads(body) or {}).get("data") or {}
            if d.get("prefix") or d.get("asns"):
                return {"ok": True, "url": url, "elapsed_ms": ms, "data": d}
        except Exception:
            pass
        return {"ok": False, "url": url, "elapsed_ms": ms}

    def _ipgeo_c24():
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return {"ok": False}
        if addr.version != 4:
            return {"ok": False}
        c_net = ".".join(ip.split(".")[:3]) + ".0"
        url = f"https://ipgeolocation.io/browse/ipv4/{c_net}/24"
        ok, _, body, ms = _curl_raw(url, max_bytes="524288")
        if not ok:
            return {"ok": False, "url": url, "elapsed_ms": ms}
        parsed = parse_ipgeo_c24_html(body, c_net)
        if parsed:
            return {"ok": True, "url": url, "elapsed_ms": ms, "data": parsed}
        return {"ok": False, "url": url, "elapsed_ms": ms}

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        futs = {
            "layer3": ex.submit(_layer3),
            "greynoise": ex.submit(_greynoise),
            "shodan": ex.submit(_shodan),
            "ripestat": ex.submit(_ripestat),
            "ipgeo_c24": ex.submit(_ipgeo_c24),
        }
        return {k: f.result() for k, f in futs.items()}


def _score_tier(score):
    if score is None:
        return "—", "未评分", "░░░░░░░░░░"
    filled = max(0, min(10, int((score + 5) // 10)))
    bar = "█" * filled + "░" * (10 - filled)
    if score >= 90:
        return "👑", "夯", bar
    if score >= 80:
        return "🔥", "顶级", bar
    if score >= 70:
        return "🏅", "人上人", bar
    if score >= 50:
        return "🗿", "NPC", bar
    return "💩", "拉完了", bar


def analyze_ip(ip, claude_exit_ip, daily_exit_ip, coffee_sample=None, leaks=None, cache_path=None, deep_intel=None):
    cfg = cg_config.load_config()
    ipqs_key = str(cfg.get("ipqs_api_key") or "").strip()
    ipqs_url = (
        f"https://www.ipqualityscore.com/api/json/ip/{urllib.parse.quote(ipqs_key)}/{ip}?strictness=0&allow_public_access_points=true"
        if ipqs_key else ""
    )
    urls = {
        "Scamalytics": f"https://scamalytics.com/ip/{ip}",
        "IPQualityScore": ipqs_url,
        "ip.net.coffee": f"https://ip.net.coffee/api/iprisk/{ip}",
        "ipquery": f"https://api.ipquery.io/{ip}?format=json",
        "proxycheck": f"https://proxycheck.io/v2/{ip}?vpn=1&asn=1&risk=1",
        "ip-api": f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,regionName,city,isp,org,as,mobile,proxy,hosting,query",
        "ipwho": f"https://ipwho.is/{ip}",
    }
    query_name_map = {"Scamalytics": "scamalytics", "IPQualityScore": "ipqs"}
    # Cap concurrency to 4 to avoid burst TLS handshake resets over shared proxy nodes
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        pending = {
            name: ex.submit(query_source, query_name_map.get(name, name), ip, url)
            for name, url in urls.items()
            if name != "ip.net.coffee" or coffee_sample is None
        }
        chain = ex.submit(inspect_local_chain, ip, claude_exit_ip, daily_exit_ip)
        deep_fut = ex.submit(fetch_deep_intel, ip) if (deep_intel is None and cache_path) else None
        results = {name: job.result() for name, job in pending.items()}
        if coffee_sample is not None:
            results["ip.net.coffee"] = coffee_sample
        conn = chain.result()
        deep = deep_intel if isinstance(deep_intel, dict) else (deep_fut.result() if deep_fut else {})

    # Optional per-IP short-term fallback cache (prevents transient TLS blips from dropping a source)
    if cache_path:
        now = int(time.time())
        cache_all = _load_source_cache(cache_path)
        ip_cache = cache_all.get(ip) if isinstance(cache_all.get(ip), dict) else {}
        dirty = False
        for name in urls:
            data_i, meta_i = results[name]
            if data_i:
                ip_cache[name] = {"data": data_i, "meta": meta_i, "ts": now}
                dirty = True
            elif not meta_i.get("optional"):
                cached = ip_cache.get(name)
                if isinstance(cached, dict) and cached.get("data"):
                    age = now - int(cached.get("ts") or 0)
                    if 0 <= age <= SOURCE_CACHE_TTL:
                        fb_meta = dict(cached.get("meta") or {})
                        fb_meta["cached_fallback"] = True
                        fb_meta["cached_age_min"] = max(1, round(age / 60))
                        fb_meta["live_error"] = meta_i.get("error", "")
                        fb_meta.pop("error", None)
                        results[name] = (cached["data"], fb_meta)
        for dkey in ("layer3", "greynoise", "shodan", "ripestat", "ipgeo_c24"):
            dentry = deep.get(dkey) if isinstance(deep.get(dkey), dict) else {}
            ckey = f"__deep_{dkey}"
            if dentry.get("ok"):
                ip_cache[ckey] = {"entry": dentry, "ts": now}
                dirty = True
            else:
                cached = ip_cache.get(ckey)
                if isinstance(cached, dict) and isinstance(cached.get("entry"), dict):
                    age = now - int(cached.get("ts") or 0)
                    if 0 <= age <= SOURCE_CACHE_TTL:
                        fb_e = dict(cached["entry"])
                        fb_e["cached_fallback"] = True
                        fb_e["cached_age_min"] = max(1, round(age / 60))
                        deep[dkey] = fb_e
        if dirty:
            cache_all[ip] = ip_cache
            _save_source_cache(cache_all, cache_path)

    scam, ipqs, coffee, ipq, pchk, ipapi, ipwho = (results[name][0] for name in urls)
    l3_wrap = deep.get("layer3") or {}
    l3 = l3_wrap.get("data") if l3_wrap.get("ok") else {}
    gn_wrap = deep.get("greynoise") or {}
    gn = gn_wrap.get("data") if gn_wrap.get("ok") else {}
    sh_wrap = deep.get("shodan") or {}
    shodan = sh_wrap.get("data") if sh_wrap.get("ok") else {}
    rp_wrap = deep.get("ripestat") or {}
    ripestat = rp_wrap.get("data") if rp_wrap.get("ok") else {}
    c24_wrap = deep.get("ipgeo_c24") or {}
    c24 = c24_wrap.get("data") if c24_wrap.get("ok") else {}

    l3_net = (l3.get("network") or {}) if isinstance(l3, dict) else {}
    l3_route = (l3.get("routing") or {}) if isinstance(l3, dict) else {}
    l3_pmap = (l3.get("proxy_map") or {}) if isinstance(l3, dict) else {}
    l3_flags = (l3.get("flags") or {}) if isinstance(l3, dict) else {}
    l3_type = str(l3.get("type") or "").lower()
    l3_net_type = str(l3_net.get("type") or "").lower()
    l3_shape = str(l3_route.get("shape") or "").lower()
    l3_origins = int(l3_route.get("origins") or 0)
    l3_since = str(l3_route.get("current_since") or "")
    l3_exits_24 = l3_pmap.get("exits_24") if type(l3_pmap.get("exits_24")) is int else None
    l3_always_24 = l3_pmap.get("always_on_24") if type(l3_pmap.get("always_on_24")) is int else None

    bgp_prefix = str(ripestat.get("prefix") or l3_net.get("prefix") or "")
    bgp_asn = (
        f"AS{ripestat['asns'][0]}" if (isinstance(ripestat.get("asns"), list) and ripestat["asns"])
        else (f"AS{l3_net['asn']}" if l3_net.get("asn") else "")
    )
    openresproxy_hit = bool(scam.get("openresproxy") is True)
    gn_noise = bool(gn.get("noise") is True)
    gn_class = str(gn.get("classification") or "").lower()
    gn_last_seen = str(gn.get("last_seen") or "")
    shodan_ports = shodan.get("ports") if isinstance(shodan.get("ports"), list) else []
    shodan_hostnames = shodan.get("hostnames") if isinstance(shodan.get("hostnames"), list) else []
    c24_resp = c24.get("responding") if type(c24.get("responding")) is int else None
    c24_resp_pct = c24.get("responding_pct") if type(c24.get("responding_pct")) in (int, float) else None
    c24_flagged = c24.get("flagged") if type(c24.get("flagged")) is int else None
    c24_anon = c24.get("anonymous") if type(c24.get("anonymous")) is int else None
    c24_atk = c24.get("known_attacker") if type(c24.get("known_attacker")) is int else None

    cc = (
        (ipq.get("location") or {}).get("country_code")
        or pchk.get("isocode")
        or ipapi.get("countryCode")
        or ipwho.get("country_code")
        or (l3.get("location") or {}).get("country")
        or "??"
    ).upper()
    country = (
        (ipq.get("location") or {}).get("country")
        or pchk.get("country")
        or ipapi.get("country")
        or ipwho.get("country")
        or "未知"
    )
    city = (
        (ipq.get("location") or {}).get("city")
        or ipapi.get("city")
        or ipwho.get("city")
        or pchk.get("city")
        or (l3.get("location") or {}).get("city")
        or ""
    )
    tz = (
        (ipq.get("location") or {}).get("timezone")
        or pchk.get("timezone")
        or (ipwho.get("timezone") or {}).get("id")
        or (l3.get("location") or {}).get("timezone")
        or ""
    )
    asn = (
        bgp_asn
        or (ipq.get("isp") or {}).get("asn")
        or pchk.get("asn")
        or (f"AS{(ipwho.get('connection') or {}).get('asn')}" if (ipwho.get("connection") or {}).get("asn") else "")
        or (ipapi.get("as", "").split(" ")[0] if ipapi.get("as") else "")
        or "未知"
    )
    isp = (
        l3_net.get("name")
        or ipapi.get("isp")
        or pchk.get("provider")
        or (ipq.get("isp") or {}).get("isp")
        or (ipwho.get("connection") or {}).get("isp")
        or "未知"
    )
    org = (
        l3_net.get("company")
        or pchk.get("organisation")
        or ipapi.get("org")
        or (ipq.get("isp") or {}).get("org")
        or (ipwho.get("connection") or {}).get("org")
        or isp
    )
    hostname = pchk.get("hostname") or (shodan_hostnames[0] if shodan_hostnames else "") or ""
    pchk_type = pchk.get("type") or ""
    ipwho_type = (ipwho.get("connection") or {}).get("type") or ""

    ipq_risk_obj = ipq.get("risk") or {}
    ipq_risk = ipq_risk_obj.get("risk_score")
    pchk_risk = pchk.get("risk")
    devices = pchk.get("devices") or {}
    def device_count(key):
        value = str(devices.get(key, ""))
        return int(value) if re.fullmatch(r"[0-9]{1,10}", value) else None
    addr_count, subnet_count = device_count("address"), device_count("subnet")
    dev_addr, dev_subnet = addr_count or 0, subnet_count or 0

    is_proxy_hits = []
    if scam.get("vpn"):
        is_proxy_hits.append("Scamalytics:VPN")
    if scam.get("tor"):
        is_proxy_hits.append("Scamalytics:Tor")
    if scam.get("public_proxy") or scam.get("web_proxy"):
        is_proxy_hits.append("Scamalytics:Proxy")
    if scam.get("is_blacklisted_external"):
        is_proxy_hits.append("Scamalytics:Blacklist")
    if ipqs.get("proxy"):
        is_proxy_hits.append("IPQS:Proxy")
    if ipqs.get("vpn"):
        is_proxy_hits.append("IPQS:VPN")
    if ipqs.get("tor"):
        is_proxy_hits.append("IPQS:Tor")
    if ipqs.get("recent_abuse"):
        is_proxy_hits.append("IPQS:Abuse")
    if coffee.get("is_proxy"):
        is_proxy_hits.append("net.coffee:Proxy")
    if coffee.get("is_vpn"):
        is_proxy_hits.append("net.coffee:VPN")
    if coffee.get("is_tor"):
        is_proxy_hits.append("net.coffee:Tor")
    if coffee.get("is_abuser"):
        is_proxy_hits.append("net.coffee:Abuser")
    if ipq_risk_obj.get("is_proxy"):
        is_proxy_hits.append("ipquery:Proxy")
    if ipq_risk_obj.get("is_vpn"):
        is_proxy_hits.append("ipquery:VPN")
    if ipq_risk_obj.get("is_tor"):
        is_proxy_hits.append("ipquery:Tor")
    if str(pchk.get("proxy", "")).lower() == "yes":
        is_proxy_hits.append(f"proxycheck:{pchk_type or 'Proxy'}")
    if ipapi.get("proxy") is True:
        is_proxy_hits.append("ip-api:Proxy")

    dc_hits = 0
    dc_sources = []
    if scam.get("server") is True:
        dc_hits += 1
        dc_sources.append("Scamalytics")
    if coffee.get("is_datacenter") is True:
        dc_hits += 1
        dc_sources.append("net.coffee")
    if ipq_risk_obj.get("is_datacenter") is True:
        dc_hits += 1
        dc_sources.append("ipquery")
    if ipapi.get("hosting") is True:
        dc_hits += 1
        dc_sources.append("ip-api")
    if ipwho_type.lower() == "hosting":
        dc_hits += 1
        dc_sources.append("ipwho")
    if pchk_type.lower() in ("hosting", "vpn", "datacenter", "compromised server"):
        dc_hits += 1
        dc_sources.append("proxycheck")

    if l3_flags.get("proxy") or l3_flags.get("vpn") or l3_flags.get("tor"):
        is_proxy_hits.append("Layer3:Proxy/VPN")
    if l3_type == "hosting" or l3_net_type == "hosting":
        dc_hits += 1
        dc_sources.append("Layer3")

    is_mobile = bool(ipqs.get("mobile") or coffee.get("is_mobile") or ipq_risk_obj.get("is_mobile") or ipapi.get("mobile"))
    is_dynamic_rdns = bool(
        re.search(r"dynamic|dhcp|pppoe|adsl|vdsl|dialup", hostname, re.I)
    )
    isp_org_low = f"{isp} {org} {hostname}".lower()
    is_known_res_isp = any(k in isp_org_low for k in RESIDENTIAL_ISP_HINTS)
    is_known_dc_brand = any(k in isp_org_low for k in DATACENTER_HINTS)

    sources_ok = sum(1 for x in (scam, ipqs, coffee, ipq, pchk, ipapi, ipwho) if x)
    scam_score = scam.get("score")
    ipqs_score = ipqs.get("fraud_score")
    coffee_trust = coffee.get("trust_score")
    coffee_risk = (100 - coffee_trust) if type(coffee_trust) in (int, float) and 0 <= coffee_trust <= 100 else None
    risk_vals = [v for v in (scam_score, ipqs_score, coffee_risk, ipq_risk, pchk_risk) if valid_score(v)]
    max_risk = max(risk_vals) if risk_vals else 0

    # --- IP-Checkup v1.5.6: 5-Dimension Independent Intelligence Engine ---
    # 1. 类型判定（机房 / 伪家宽 / 真家宽 / ISP 接入未证实）+ 把握度
    has_isp_shell = bool(
        is_known_res_isp
        or coffee.get("isResidential") is True
        or str(coffee.get("company_type") or "").lower() == "isp"
        or pchk_type.lower() == "business"
        or (l3_net.get("company") and l3_net.get("name") and str(l3_net.get("company")).lower() != str(l3_net.get("name")).lower())
    )
    hosting_by_routing = bool(
        l3_type == "hosting"
        or l3_net_type == "hosting"
        or l3_shape == "rotating"
        or (c24_resp_pct is not None and c24_resp_pct >= 70.0)
    )
    dc_majority = (dc_hits >= 3) or (dc_hits >= 2 and sources_ok <= 4)

    ip_type = "未知"
    type_confidence = "低"
    is_residential = False
    is_fake_residential = False

    if not sources_ok and not l3:
        ip_type, type_confidence = "未知", "低"
        line_level, line_label, line_detail = "warn", "暂无法判断", "未取得网络信息"
    elif is_mobile:
        is_residential = True
        ip_type, type_confidence = "移动蜂窝", "中"
        line_level, line_label = "ok", "移动蜂窝网络 (Mobile)"
        line_detail = f"{isp} · 非机房"
    elif has_isp_shell and hosting_by_routing and not is_dynamic_rdns:
        is_fake_residential = True
        ip_type = "伪家宽"
        proofs = sum([
            l3_type == "hosting" or l3_net_type == "hosting",
            l3_shape == "rotating" or l3_origins >= 2,
            c24_resp_pct is not None and c24_resp_pct >= 70.0,
            bool(shodan_ports),
        ])
        type_confidence = "高" if proofs >= 2 else "中"
        line_level = "warn"
        line_label = f"伪家宽 · ISP 壳托管型（把握：{type_confidence}）"
        ev = []
        if l3_net.get("company") and l3_net.get("name"):
            ev.append(f"登记 {l3_net['company']} / 播段 {asn} {l3_net['name']}")
        if l3_shape == "rotating" and l3_since:
            ev.append(f"{l3_since} 切换起源")
        if c24_resp is not None and c24_resp_pct is not None:
            ev.append(f"同 /24 在线 {c24_resp}/256 ({c24_resp_pct:.1f}%)")
        if not ev:
            ev.append(f"{org} · {dc_hits}/{max(1, sources_ok)} 库标机房")
        line_detail = " · ".join(ev)
    elif is_known_dc_brand or (dc_majority and not is_known_res_isp) or (l3_type == "hosting" and not has_isp_shell):
        ip_type = "机房"
        type_confidence = "高" if (is_known_dc_brand or l3_type == "hosting") else "中"
        line_level = "alert" if is_known_dc_brand else "warn"
        line_label = f"机房 / 数据中心（把握：{type_confidence}）"
        line_detail = f"{isp} · {dc_hits}/{max(1, sources_ok)} 库标机房 ({', '.join(dc_sources)})"
    elif (l3_type == "residential" or l3_net_type == "access" or is_known_res_isp) and not hosting_by_routing:
        is_residential = True
        ip_type = "真家宽（已检出住宅代理）" if openresproxy_hit else "真家宽"
        proofs = sum([
            l3_type == "residential" or l3_net_type == "access",
            l3_shape == "stable" and l3_origins == 1,
            is_dynamic_rdns,
            c24_resp_pct is not None and c24_resp_pct < 50.0,
        ])
        type_confidence = "高" if proofs >= 2 else "中"
        line_level = "warn" if openresproxy_hit else "ok"
        line_label = f"{ip_type}（把握：{type_confidence}）"
        ev = [isp]
        if l3_shape == "stable" and l3_route.get("first_seen"):
            ev.append(f"单起源稳定自 {l3_route['first_seen'][:4]}")
        if c24_resp is not None and c24_resp_pct is not None:
            ev.append(f"同 /24 在线 {c24_resp}/256 ({c24_resp_pct:.1f}%)")
        if hostname:
            ev.append(f"rDNS {hostname}")
        if openresproxy_hit:
            ev.append("OpenResProxy 命中住宅代理")
        line_detail = " · ".join(ev)
    elif pchk_type.lower() == "business" or dc_hits >= 1:
        ip_type = "ISP 接入未证实"
        type_confidence = "中"
        line_level = "ok"
        line_label = f"静态商宽 / ISP 接入未证实（把握：{type_confidence}）"
        extra = f" · {dc_hits}/{max(1, sources_ok)} 库({', '.join(dc_sources)})标机房" if dc_hits >= 1 else ""
        line_detail = f"{org}{extra}"
    else:
        ip_type = "ISP 接入未证实"
        type_confidence = "低"
        line_level = "ok"
        line_label = f"普通 ISP（把握：{type_confidence}）"
        line_detail = f"{org} · {dc_hits}/{max(1, sources_ok)} 库标机房"

    # 2. 历史信誉（融合黑名单 + OpenResProxy + GreyNoise）
    rep_issues = list(is_proxy_hits)
    if openresproxy_hit:
        rep_issues.append("OpenResProxy 实时命中住宅代理")
    if gn_noise:
        gn_tag = f"GreyNoise 扫描噪声 ({gn_class or 'unknown'}" + (f", {gn_last_seen})" if gn_last_seen else ")")
        rep_issues.append(gn_tag)

    if is_proxy_hits or max_risk >= 60 or (gn_noise and gn_class == "malicious"):
        purity_level = "alert"
    elif openresproxy_hit or gn_noise or not risk_vals or max_risk >= 25:
        purity_level = "warn"
    else:
        purity_level = "ok"

    if openresproxy_hit:
        purity_label = "命中住宅代理流 · 黑库干净" if not is_proxy_hits else "命中代理与黑名单"
    elif gn_noise:
        purity_label = f"常规干净 · GreyNoise 有扫描噪声"
    elif risk_vals:
        purity_label = f"常规黑库干净 · 最高风险 {max_risk}/100"
    else:
        purity_label = "暂无风险分"

    purity_detail = " · ".join(rep_issues) if rep_issues else (
        "Scamalytics / GreyNoise / 多源未见黑名单、扫描噪声或公开代理标记" if risk_vals else "风险数据不足，请稍后重试"
    )

    # 3. 网络画像（目标部署 + 暴露端口 + 本地链路）
    profile_bits = []
    if bgp_prefix:
        profile_bits.append(f"BGP {bgp_prefix}")
    if l3_net.get("rpki"):
        profile_bits.append(f"RPKI:{l3_net['rpki']}")
    if sh_wrap.get("ok"):
        profile_bits.append(
            f"Shodan 暴露端口 {','.join(str(p) for p in shodan_ports[:5])}" if shodan_ports else "Shodan 无暴露端口"
        )
    if hostname:
        profile_bits.append(f"PTR {hostname}")
    else:
        profile_bits.append("无住宅 PTR")
    profile_level = "warn" if (conn["relation"] == "daily_exit" or openresproxy_hit) else "ok"
    profile_label = conn["label"] if conn["label"] else (f"{ip_type} · {asn}")
    profile_detail = " · ".join(x for x in [conn["detail"], " · ".join(profile_bits)] if x)

    # 4. 共享情况（实证为主，绝不猜测独享）
    shared_notes = [
        label + ("未返回" if value is None else str(value) + " 台")
        for label, value in (("单 IP 观测 ", addr_count), ("同子网观测 ", subnet_count))
    ]
    if openresproxy_hit:
        shared_level = "warn"
        shared_label = "存在代理共用/复用特征 · 人数未知"
        shared_notes.append("OpenResProxy 命中住宅代理流")
    elif is_dynamic_rdns:
        shared_level = "warn" if conn["relation"] == "daily_exit" else ""
        shared_label = "动态拨号池 · 当期人数未知"
        shared_notes.append("重拨会轮换归属")
    elif dev_addr >= 3:
        shared_level = "warn"
        shared_label = f"观测多设备 ({dev_addr} 台)"
    else:
        shared_level = ""
        shared_label = "当期共享人数未知"
    shared_detail = " · ".join(shared_notes)

    # 5. 同段环境（/24 密度 + 标记率 + Layer3 exits_24）
    c24_parts = []
    if c24_resp is not None and c24_resp_pct is not None:
        c24_parts.append(f"在线 {c24_resp}/256 ({c24_resp_pct:.1f}%)")
    if c24_flagged is not None:
        c24_parts.append(f"异常标记 {c24_flagged} 个 (匿名 {c24_anon or 0} / 攻击 {c24_atk or 0})")
    if l3_exits_24 is not None:
        c24_parts.append(f"Layer3 同 /24 住宅代理出口 {l3_exits_24} 个")
    if c24_parts:
        if (l3_exits_24 or 0) >= 25 or (c24_flagged or 0) >= 25:
            c24_level, c24_label = "warn", f"同段代理偏密集 ({l3_exits_24 or c24_flagged} 处)"
        elif c24_resp_pct is not None and c24_resp_pct >= 70.0:
            c24_level, c24_label = "ok", f"高在线率托管段 · 污染低 ({c24_flagged or 0}/256)"
        else:
            c24_level, c24_label = "ok", f"同段整体干净 ({c24_flagged or 0}/256 标记)"
        c24_detail = " · ".join(c24_parts)
    else:
        c24_level, c24_label, c24_detail = "", "暂无同段 /24 统计", "未取到 IPGeolocation /24 或 Layer3 同段数据"

    native_score = 100
    reasons = []
    blocked = cc in BLOCKED_COUNTRIES

    if blocked:
        native_score = 5
        reasons.append(f"{cc} 为 Claude 不支持/禁区")
    elif cc not in SUPPORTED_COUNTRIES and cc != "??":
        native_score -= 22
        reasons.append(f"{cc} 地区官方支持度存疑")

    if is_proxy_hits:
        native_score -= 45
        reasons.append(f"命中公开代理/VPN 库({', '.join(is_proxy_hits)})")
    if openresproxy_hit:
        native_score -= 28
        reasons.append("OpenResProxy 实时命中住宅代理 (-28)")
    if gn_noise:
        gn_pen = 35 if gn_class == "malicious" else 16
        native_score -= gn_pen
        reasons.append(f"GreyNoise 观测到扫描噪声 ({gn_last_seen or '近期'}, -{gn_pen})")
    if max_risk >= 60:
        native_score -= 35
        reasons.append(f"外部欺诈风险分过高({max_risk})")
    elif max_risk >= 25:
        native_score -= 18
        reasons.append(f"外部风险分偏高({max_risk})")

    if dev_addr >= 3:
        native_score -= 28
        reasons.append(f"单 IP 观测到多台设备({dev_addr})")
    elif dev_addr >= 1:
        native_score -= 8
        reasons.append(f"单 IP 观测设备数 {dev_addr}")

    # Real residential subnets normally have 5-20 neighbors; only penalize noisy subnets
    if dev_subnet >= 30:
        native_score -= 12
        reasons.append(f"同网段观测设备密集({dev_subnet})")
    if (l3_exits_24 or 0) >= 25:
        native_score -= 7
        reasons.append(f"同 /24 住宅代理出口密集 ({l3_exits_24} 个, -7)")

    if ip_type == "机房":
        native_score -= 34
        reasons.append("机房/云服务器 IP 易触发风控 (-34)")
    elif is_fake_residential:
        native_score -= 10
        reasons.append("伪家宽（ISP 壳 + 托管 AS 广播, -10）")
    elif dc_hits >= 1:
        dc_pen = min(6, dc_hits * 3)
        native_score -= dc_pen
        reasons.append(f"{dc_hits}/{max(1, sources_ok)} 库标机房/服务器 (-{dc_pen})")

    native_score = max(0, min(100, native_score))

    # Local routing & live DNS/WebRTC leak overlay (aggregated into final score for local checks)
    score = native_score
    if not blocked:
        if conn["relation"] == "daily_exit":
            score = min(score, 58)
            reasons.append(f"本机日常分流，原始质量分 {native_score}")
        elif conn["relation"] == "claude_exit" and not conn["is_chained"]:
            score = max(0, score - 12)
            reasons.append("本机未走链式静态落地节点")

        if isinstance(leaks, dict) and not leaks.get("manual"):
            dns_l = leaks.get("dns") or {}
            rtc_l = leaks.get("webrtc") or {}
            if dns_l.get("level") == "alert":
                score = max(0, score - 30)
                reasons.append("检测到 DNS 国内泄漏 (-30)")
            if rtc_l.get("level") == "alert":
                score = max(0, score - 35)
                reasons.append("检测到 WebRTC 真实 IP 泄漏 (-35)")
            elif rtc_l.get("level") == "warn":
                score = max(0, score - 15)
                reasons.append("WebRTC STUN 出口不一致 (-15)")

    score = max(0, min(100, score))

    local_tz = ""
    try:
        tz_link = os.readlink("/etc/localtime")
        if "zoneinfo/" in tz_link:
            local_tz = tz_link.split("zoneinfo/", 1)[1]
    except Exception:
        pass
    tz_match = bool(tz and local_tz and tz == local_tz)

    if not risk_vals and not is_proxy_hits:
        verdict_level, verdict = "warn", "风险资料不足"
        score = native_score = None
    elif blocked or score < 50:
        verdict_level, verdict = "alert", f"{ip_type} · 存在高风险标记"
    elif score < 70:
        verdict_level, verdict = "warn", f"{ip_type} · 有实质局限"
    elif score < 85:
        verdict_level, verdict = "ok" if not (openresproxy_hit or gn_noise) else "warn", f"{ip_type} · 质量良好"
    else:
        verdict_level, verdict = "ok", f"{ip_type} · 质量优秀"
    summary = "；".join(reasons) if reasons else purity_label
    tier_icon, tier_name, tier_bar = _score_tier(score)

    coffee_parts = []
    if coffee:
        if coffee.get("_cidr_cached"):
            coffee_parts.append(f"同段缓存 {coffee['_cidr_cached']}")
        if valid_score(coffee_trust):
            coffee_parts.append(f"信任 {int(coffee_trust)}")
        if coffee.get("abuser_score"):
            coffee_parts.append(str(coffee.get("abuser_score")).split(" ")[0])
        coffee_parts.append("住宅" if coffee.get("isResidential") else ("机房" if coffee.get("is_datacenter") else (coffee.get("company_type") or "ISP")))
        if coffee.get("rpki_status"):
            coffee_parts.append(f"RPKI:{coffee.get('rpki_status')}")

    def flag(record, key, yes, no):
        if type(record.get(key)) is not bool:
            return "未提供"
        return yes if record[key] else no

    scam_text = "未返回"
    if scam:
        sc_parts = [f"欺诈 {scam.get('score')}/100", str(scam.get("risk") or "low")]
        if scam.get("is_blacklisted_external"):
            sc_parts.append("黑名单")
        elif scam.get("vpn") or scam.get("public_proxy") or scam.get("tor"):
            sc_parts.append("代理/VPN")
        else:
            sc_parts.append("无代理")
        if scam.get("server") is True:
            sc_parts.append("Server")
        scam_text = " · ".join(sc_parts)

    ipqs_text = "未返回"
    if ipqs:
        iq_parts = [f"欺诈 {ipqs.get('fraud_score')}/100"]
        iq_parts.append("代理/VPN" if (ipqs.get("proxy") or ipqs.get("vpn") or ipqs.get("tor")) else "未标代理")
        if ipqs.get("recent_abuse"):
            iq_parts.append("近期滥用")
        ipqs_text = " · ".join(iq_parts)

    def risk_band(risk_val, hard_alert=False, soft_warn=False):
        if hard_alert or (valid_score(risk_val) and risk_val >= 60):
            return "alert", "高风险"
        if soft_warn or (valid_score(risk_val) and risk_val >= 25):
            return "warn", "中风险"
        return "ok", "低风险"

    # 1. Scamalytics structured scorecard (includes OpenResProxy realtime stream!)
    if scam:
        sc_alert = bool(scam.get("is_blacklisted_external") or scam.get("vpn") or scam.get("tor") or scam.get("public_proxy") or scam.get("web_proxy"))
        sc_lvl, sc_rlbl = risk_band(scam_score, hard_alert=sc_alert, soft_warn=openresproxy_hit)
        if openresproxy_hit and sc_lvl == "warn":
            sc_rlbl = "住宅代理"
        sc_det = [str(scam.get("risk") or "low")]
        sc_det.append("黑名单" if scam.get("is_blacklisted_external") else ("代理/VPN" if sc_alert else "无代理"))
        if openresproxy_hit:
            sc_det.append("OpenResProxy:命中")
        if scam.get("server") is True:
            sc_det.append("Server")
        scam_card = {
            "score_display": f"欺诈 {scam_score}/100",
            "risk_level": sc_lvl,
            "risk_label": sc_rlbl,
            "detail": " · ".join(sc_det),
        }
    else:
        scam_card = {"score_display": "—", "risk_level": "warn", "risk_label": "未返回", "detail": ""}

    # 2. IPQualityScore structured scorecard
    if ipqs:
        iq_alert = bool(ipqs.get("proxy") or ipqs.get("vpn") or ipqs.get("tor") or ipqs.get("recent_abuse"))
        iq_lvl, iq_rlbl = risk_band(ipqs_score, hard_alert=iq_alert)
        iq_det = ["代理/VPN" if (ipqs.get("proxy") or ipqs.get("vpn") or ipqs.get("tor")) else "未标代理"]
        if ipqs.get("recent_abuse"):
            iq_det.append("近期滥用")
        if ipqs.get("bot_status"):
            iq_det.append("Bot")
        ipqs_card = {
            "score_display": f"欺诈 {ipqs_score}/100",
            "risk_level": iq_lvl,
            "risk_label": iq_rlbl,
            "detail": " · ".join(iq_det),
        }
    else:
        ipqs_card = {"score_display": "未配置", "risk_level": "", "risk_label": "可选", "detail": "设置页填入免费 Key 后启用"}

    # 3. ip.net.coffee structured scorecard
    if coffee:
        cf_alert = bool(coffee.get("is_proxy") or coffee.get("is_vpn") or coffee.get("is_tor") or coffee.get("is_abuser"))
        cf_lvl, cf_rlbl = risk_band(coffee_risk, hard_alert=cf_alert, soft_warn=bool(coffee.get("is_datacenter")))
        if cf_lvl == "ok" and valid_score(coffee_trust) and coffee_trust >= 95:
            cf_rlbl = "极低风险"
        cf_det = []
        if coffee.get("_cidr_cached"):
            cf_det.append(f"同段 {coffee['_cidr_cached']}")
        if coffee.get("abuser_score"):
            cf_det.append(f"滥用 {str(coffee.get('abuser_score')).split(' ')[0]}")
        cf_det.append("住宅" if coffee.get("isResidential") else ("机房" if coffee.get("is_datacenter") else (coffee.get("company_type") or "ISP")))
        if coffee.get("rpki_status"):
            cf_det.append(f"RPKI:{coffee.get('rpki_status')}")
        coffee_card = {
            "score_display": f"信任 {int(coffee_trust)}/100" if valid_score(coffee_trust) else "已返回",
            "risk_level": cf_lvl,
            "risk_label": cf_rlbl,
            "detail": " · ".join(cf_det),
        }
    else:
        coffee_card = {"score_display": "—", "risk_level": "warn", "risk_label": "未返回", "detail": ""}

    # 4. ipquery structured scorecard
    if ipq:
        iq2_alert = bool(ipq_risk_obj.get("is_proxy") or ipq_risk_obj.get("is_vpn") or ipq_risk_obj.get("is_tor"))
        iq2_lvl, iq2_rlbl = risk_band(ipq_risk, hard_alert=iq2_alert, soft_warn=bool(ipq_risk_obj.get("is_datacenter")))
        ipq_card = {
            "score_display": f"风险 {ipq_risk}/100" if valid_score(ipq_risk) else "已返回",
            "risk_level": iq2_lvl,
            "risk_label": iq2_rlbl,
            "detail": f"{flag(ipq_risk_obj, 'is_datacenter', '机房', '非机房')} · {flag(ipq_risk_obj, 'is_proxy', '代理', '未标代理')}",
        }
    else:
        ipq_card = {"score_display": "—", "risk_level": "warn", "risk_label": "未返回", "detail": ""}

    # 5. proxycheck structured scorecard
    if pchk:
        pc_alert = str(pchk.get("proxy", "")).lower() == "yes"
        pc_warn = pchk_type.lower() in ("hosting", "vpn", "datacenter", "compromised server")
        pc_lvl, pc_rlbl = risk_band(pchk_risk, hard_alert=pc_alert, soft_warn=pc_warn)
        pchk_card = {
            "score_display": f"风险 {pchk_risk}/100" if valid_score(pchk_risk) else "已返回",
            "risk_level": pc_lvl,
            "risk_label": pc_rlbl,
            "detail": f"{pchk_type or '类型未知'} · 代理:{pchk.get('proxy', '?')}",
        }
    else:
        pchk_card = {"score_display": "—", "risk_level": "warn", "risk_label": "未返回", "detail": ""}

    # 6. ip-api structured scorecard
    if ipapi:
        ia_alert = ipapi.get("proxy") is True
        ia_warn = ipapi.get("hosting") is True
        ia_lvl = "alert" if ia_alert else ("warn" if ia_warn else "ok")
        ia_rlbl = "高风险" if ia_alert else ("机房提示" if ia_warn else "低风险")
        ipapi_card = {
            "score_display": "代理命中" if ia_alert else ("机房标记" if ia_warn else "干净"),
            "risk_level": ia_lvl,
            "risk_label": ia_rlbl,
            "detail": f"{flag(ipapi, 'hosting', '机房', '非机房')} · {flag(ipapi, 'proxy', '代理', '未标代理')}",
        }
    else:
        ipapi_card = {"score_display": "—", "risk_level": "warn", "risk_label": "未返回", "detail": ""}

    # 7. ipwho structured scorecard
    if ipwho:
        iw_warn = ipwho_type.lower() == "hosting"
        ipwho_card = {
            "score_display": f"{ipwho_type or 'ISP'}",
            "risk_level": "warn" if iw_warn else "ok",
            "risk_label": "机房提示" if iw_warn else "低风险",
            "detail": f"地区 {cc} · ASN 类型: {ipwho_type or '未知'}",
        }
    else:
        ipwho_card = {"score_display": "—", "risk_level": "warn", "risk_label": "未返回", "detail": ""}

    sources = [
        {"name": "Scamalytics", "ok": bool(scam), "text": scam_text, **scam_card},
        {"name": "IPQualityScore", "ok": bool(ipqs), "text": ipqs_text, **ipqs_card},
        {"name": "ip.net.coffee", "ok": bool(coffee), "text": " · ".join(coffee_parts) if coffee else "未返回", **coffee_card},
        {
            "name": "ipquery",
            "ok": bool(ipq),
            "text": f"风险 {ipq_risk if ipq_risk is not None else '未知'} · {flag(ipq_risk_obj, 'is_datacenter', '机房', '非机房')} · {flag(ipq_risk_obj, 'is_proxy', '代理', '未标代理')}" if ipq else "未返回",
            **ipq_card,
        },
        {
            "name": "proxycheck",
            "ok": bool(pchk),
            "text": f"风险 {pchk_risk if pchk_risk is not None else '未知'} · {pchk_type or '类型未知'} · 代理:{pchk.get('proxy', '?')}" if pchk else "未返回",
            **pchk_card,
        },
        {
            "name": "ip-api",
            "ok": bool(ipapi),
            "text": f"{flag(ipapi, 'hosting', '机房', '非机房')} · {flag(ipapi, 'proxy', '代理', '未标代理')}" if ipapi else "未返回",
            **ipapi_card,
        },
        {
            "name": "ipwho",
            "ok": bool(ipwho),
            "text": f"类型:{ipwho_type or '未知'} · {cc}" if ipwho else "未返回",
            **ipwho_card,
        },
    ]

    for source in sources:
        source.update(results[source["name"]][1])
        if not source["ok"]:
            source["text"] = source["error"]
            source["detail"] = source["error"]
            if not source.get("optional"):
                source["risk_level"] = "warn"
                source["risk_label"] = "获取失败"
        elif source.get("cached_fallback"):
            age_m = source.get("cached_age_min", 1)
            source["detail"] = (source.get("detail") + " · " if source.get("detail") else "") + f"沿用 {age_m}m 前缓存"
        elif (source.get("attempts") or 1) > 1:
            source["detail"] = (source.get("detail") + " · " if source.get("detail") else "") + f"重试 {source['attempts']} 次成功"

    active_total = sum(1 for s in sources if not s.get("optional") or s.get("ok"))

    # Deep intelligence cards (IP-Checkup v1.5.6: Layer3 / GreyNoise / Shodan / IPGeo /24)
    deep_cards = []
    if l3_wrap.get("ok"):
        l3_rk = (l3.get("risk") or {}).get("score")
        l3_lvl = "alert" if (l3_flags.get("proxy") or l3_flags.get("vpn") or l3_flags.get("tor")) else ("warn" if l3_type == "hosting" else "ok")
        l3_rlbl = "托管/机房" if l3_type == "hosting" else ("住宅接入" if l3_type == "residential" else (l3_type or "已返回"))
        l3_det = []
        if l3_shape:
            l3_det.append(f"路由 {l3_shape}" + (f" ({l3_origins} 起源)" if l3_origins else ""))
        if l3_exits_24 is not None:
            l3_det.append(f"同 /24 代理出口 {l3_exits_24}")
        if l3_net.get("rpki"):
            l3_det.append(f"RPKI:{l3_net['rpki']}")
        deep_cards.append({
            "name": "Layer3 Intel",
            "ok": True,
            "score_display": f"风险 {l3_rk}/100" if valid_score(l3_rk) else l3_rlbl,
            "risk_level": l3_lvl,
            "risk_label": l3_rlbl,
            "detail": " · ".join(l3_det),
            "elapsed_ms": l3_wrap.get("elapsed_ms", 0),
        })
    if gn_wrap.get("ok"):
        gn_lvl = "alert" if (gn_noise and gn_class == "malicious") else ("warn" if gn_noise else "ok")
        gn_rlbl = "恶意扫描" if (gn_noise and gn_class == "malicious") else ("有扫描噪声" if gn_noise else "无扫描")
        gn_det = (f"分类 {gn_class or 'unknown'} · 最近 {gn_last_seen}" if gn_noise else "未观测到互联网背景扫描活动")
        deep_cards.append({
            "name": "GreyNoise",
            "ok": True,
            "score_display": "命中噪声" if gn_noise else "干净",
            "risk_level": gn_lvl,
            "risk_label": gn_rlbl,
            "detail": gn_det,
            "elapsed_ms": gn_wrap.get("elapsed_ms", 0),
        })
    if sh_wrap.get("ok"):
        sh_det = (
            f"开放端口 {', '.join(str(p) for p in shodan_ports[:6])}"
            + (f" · PTR {shodan_hostnames[0]}" if shodan_hostnames else "")
            if shodan_ports else "未收录公网暴露端口"
        )
        deep_cards.append({
            "name": "Shodan InternetDB",
            "ok": True,
            "score_display": f"{len(shodan_ports)} 端口" if shodan_ports else "0 端口",
            "risk_level": "warn" if len(shodan_ports) >= 4 else "ok",
            "risk_label": "有暴露" if shodan_ports else "静默",
            "detail": sh_det,
            "elapsed_ms": sh_wrap.get("elapsed_ms", 0),
        })
    if c24_wrap.get("ok"):
        deep_cards.append({
            "name": f"同段 {c24.get('cidr', '/24')}",
            "ok": True,
            "score_display": f"在线 {c24_resp_pct:.0f}%" if c24_resp_pct is not None else "已扫描",
            "risk_level": c24_level or "ok",
            "risk_label": "高密托管" if (c24_resp_pct or 0) >= 70 else ("家宽密度" if (c24_resp_pct or 100) < 50 else "常规"),
            "detail": f"响应 {c24_resp}/256 · 标记 {c24_flagged} 个 (匿名 {c24_anon} / 攻击 {c24_atk})",
            "elapsed_ms": c24_wrap.get("elapsed_ms", 0),
        })

    # Build ready-to-copy IP-Checkup v1.5.6 Markdown report (grounded strictly in actually fetched URLs)
    today_str = time.strftime("%Y-%m-%d")
    ev_type_links = []
    if rp_wrap.get("ok"):
        ev_type_links.append(f"[RIPEstat]({rp_wrap['url']})")
    if l3_wrap.get("ok"):
        ev_type_links.append(f"[Layer3 Intel]({l3_wrap['url']})")
    if sh_wrap.get("ok"):
        ev_type_links.append(f"[Shodan InternetDB]({sh_wrap['url']})")
    ev_rep_links = []
    if scam:
        ev_rep_links.append(f"[Scamalytics](https://scamalytics.com/ip/{ip})")
    if gn_wrap.get("ok"):
        ev_rep_links.append(f"[GreyNoise]({gn_wrap['url']})")
    ev_c24_links = []
    if c24_wrap.get("ok"):
        ev_c24_links.append(f"[IPGeolocation /24]({c24_wrap['url']})")
    if l3_wrap.get("ok"):
        ev_c24_links.append(f"[Layer3 Intel]({l3_wrap['url']})")

    md_lines = [
        "# 🔍 IP 验货单",
        "",
        f"## `{ip}`",
        "",
        f"{country}（{cc}） · {asn} {isp} · {today_str}",
        "",
        "---",
        "",
        "### 验货结论",
        "",
        f"**{ip_type} · {purity_label}**",
        "",
        f"{summary}。（类型把握：{type_confidence}）",
        "",
        "---",
        "",
        "### 综合评分",
        "",
        (f"# {score}/100 · {tier_icon} {tier_name}" if score is not None else "**有限评价 · 不评分**"),
        "",
        (f"`{tier_bar}`" if score is not None else "目标级风险数据不足，暂不给出综合分。"),
        "",
        f"{summary}。",
        "",
        "---",
        "",
        "### 01 · IP 技术分析",
        "",
        f"**类型判定 · {line_label}**",
        "",
        line_detail,
        *(["", "依据：" + " · ".join(ev_type_links)] if ev_type_links else []),
        "",
        f"**历史信誉 · {purity_label}**",
        "",
        purity_detail,
        *(["", "依据：" + " · ".join(ev_rep_links)] if ev_rep_links else []),
        "",
        f"**网络画像 · {profile_label}**",
        "",
        profile_detail,
        "",
        f"**共享情况 · {shared_label}**",
        "",
        shared_detail,
        "",
        f"**同段环境 · {c24_label}**",
        "",
        c24_detail,
        *(["", "依据：" + " · ".join(ev_c24_links)] if ev_c24_links else []),
        "",
        "---",
        "",
        "### 02 · 整体评价",
        "",
        f"综合多层公开情报，该地址研判为「{ip_type}」（把握：{type_confidence}），常规质量分 {native_score if native_score is not None else '—'}/100，综合评分 {score if score is not None else '—'}/100（{tier_icon} {tier_name}）。主要发现：{summary}。",
        "",
        f"待补查（未查证）：[AbuseIPDB](https://www.abuseipdb.com/check/{ip}) · [Spamhaus](https://check.spamhaus.org/listed/?searchterm={ip})",
        "",
        "ClaudeGuard × IP-Checkup 公开情报研判",
    ]
    checkup_md = "\n".join(md_lines)

    return {
        "coverage": {"valid": sources_ok, "total": active_total, "risk": len(risk_vals)},
        "sampled_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "sample_epoch": int(time.time()),
        "ok": True,
        "relation": conn["relation"],
        "timestamp": time.strftime("%H:%M:%S"),
        "ip": ip,
        "country": country,
        "country_code": cc,
        "city": city,
        "timezone": tz,
        "tz_match": tz_match,
        "local_tz": local_tz,
        "asn": asn,
        "isp": isp,
        "org": org,
        "hostname": hostname,
        "score": score,
        "native_score": native_score,
        "verdict_level": verdict_level,
        "verdict": verdict,
        "summary": summary,
        "checkup": {
            "ip_type": ip_type,
            "confidence": type_confidence,
            "tier_icon": tier_icon,
            "tier_name": tier_name,
            "tier_bar": tier_bar,
            "bgp_prefix": bgp_prefix,
            "openresproxy": openresproxy_hit,
            "greynoise_noise": gn_noise,
            "greynoise_last_seen": gn_last_seen,
            "shodan_ports": shodan_ports,
            "c24_responding_pct": c24_resp_pct,
            "c24_exits_24": l3_exits_24,
            "deep_cards": deep_cards,
            "markdown": checkup_md,
        },
        "dimensions": {
            "residential": {"level": line_level, "label": line_label, "detail": line_detail},
            "purity": {"level": purity_level, "label": purity_label, "detail": purity_detail},
            "connection": {"level": profile_level, "label": profile_label, "detail": profile_detail},
            "shared": {"level": shared_level, "label": shared_label, "detail": shared_detail},
            "subnet": {"level": c24_level, "label": c24_label, "detail": c24_detail},
        },
        "sources": sources,
    }


def fetch_json(url, timeout=5):
    rc, out, _ = run_cmd(["curl", "-q", "-fsS", "--max-time", str(timeout), url], timeout=timeout + 2)
    if rc != 0 or not out:
        return None
    try:
        return json.loads(out)
    except Exception:
        return None


def probe_dns_leak():
    """BrowserLeaks-style multi-probe live DNS leak check (edns.ip-api + Google TXT echo)."""
    def _edns():
        rc, out, _ = run_cmd(
            ["curl", "-q", "-fsSL", "--max-time", "5", "--noproxy", "*", "https://edns.ip-api.com/json"],
            timeout=7,
        )
        if rc == 0 and out:
            try:
                d = json.loads(out)
                dns_obj = d.get("dns") if isinstance(d, dict) else None
                if isinstance(dns_obj, dict):
                    ip = normalized_ip(str(dns_obj.get("ip") or ""))
                    geo = str(dns_obj.get("geo") or "").strip()
                    if ip:
                        return ip, geo
            except Exception:
                pass
        return None, ""

    def _google_txt():
        rc2, out2, _ = run_cmd(["dig", "+short", "+time=2", "+tries=1", "TXT", "o-o.myaddr.l.google.com"], timeout=4)
        if rc2 == 0 and out2:
            for ln in out2.splitlines():
                cand = normalized_ip(ln.strip().strip('"'))
                if cand:
                    return cand
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
        f1 = ex.submit(_edns)
        f2 = ex.submit(_google_txt)
        ip1, geo1 = f1.result()
        ip2 = f2.result()

    servers = []
    if ip1:
        servers.append((ip1, geo1))
    if ip2 and ip2 != ip1:
        servers.append((ip2, ""))

    if not servers:
        return {"ok": False, "level": "warn", "ip": None, "geo": "", "label": "探测超时", "detail": "未能获取上游 DNS 出口"}

    cn_pat = r"\b(china|hong kong|macao|macau|chinanet|china unicom|china mobile|chinamobile|alibaba|aliyun|tencent|114dns|cnnic|cernet|baidu)\b"
    resolved = []
    leaked = []
    for sip, sgeo in servers:
        if not sgeo:
            info = fetch_json(f"http://ip-api.com/json/{sip}?fields=status,country,countryCode,isp", timeout=4) or {}
            if info.get("status") == "success":
                sgeo = f"{info.get('country', '')} - {info.get('isp', '')}".strip(" -")
        resolved.append((sip, sgeo))
        if re.search(cn_pat, sgeo, re.I):
            leaked.append((sip, sgeo))

    if leaked:
        lip, lgeo = leaked[0]
        return {
            "ok": False,
            "level": "alert",
            "ip": lip,
            "geo": lgeo,
            "label": f"检测到国内泄漏 · {lip}",
            "detail": f"上游 DNS 暴露为 {lgeo}",
        }
    primary_ip, primary_geo = resolved[0]
    count_tag = f" ({len(resolved)} 路)" if len(resolved) > 1 else ""
    return {
        "ok": True,
        "level": "ok",
        "ip": primary_ip,
        "geo": primary_geo or "海外加密 DNS",
        "label": f"无泄漏 · {primary_ip}{count_tag}",
        "detail": " / ".join(g for _, g in resolved if g) or "未命中中国大陆 DNS",
    }


def _udp_stun_once(host, port, timeout=2.2):
    tid = os.urandom(12)
    req = struct.pack("!HHI12s", 0x0001, 0, 0x2112A442, tid)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(req, (host, port))
        data, _ = s.recvfrom(1024)
        if len(data) < 20 or data[8:20] != tid:
            return None
        pos = 20
        while pos + 4 <= len(data):
            atype, alen = struct.unpack("!HH", data[pos:pos + 4])
            val = data[pos + 4:pos + 4 + alen]
            if atype == 0x0020 and alen >= 8 and val[1] == 0x01:
                ip_int = struct.unpack("!I", val[4:8])[0] ^ 0x2112A442
                return socket.inet_ntoa(struct.pack("!I", ip_int))
            if atype == 0x0001 and alen >= 8 and val[1] == 0x01:
                return socket.inet_ntoa(val[4:8])
            pos += 4 + ((alen + 3) & ~3)
    except Exception:
        return None
    finally:
        try:
            s.close()
        except Exception:
            pass
    return None


def probe_webrtc_leak(claude_ip, daily_ip):
    """BrowserLeaks-style multi-STUN RFC 5389 UDP check to detect OS WebRTC public IP leaks."""
    stun_targets = [
        ("stun.cloudflare.com", 3478),
        ("stun.l.google.com", 19302),
        ("stun.stunprotocol.org", 3478),
    ]
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
        raw_ips = [ex.submit(_udp_stun_once, h, p).result() for h, p in stun_targets]
    seen_ips = []
    for raw in raw_ips:
        nip = normalized_ip(raw) if raw else None
        if nip and nip not in seen_ips:
            seen_ips.append(nip)

    if not seen_ips:
        return {
            "ok": True,
            "level": "ok",
            "ip": None,
            "label": "无泄漏 · STUN 已阻断",
            "detail": "3 路 UDP STUN 均无公网地址暴露",
        }

    # Check if any reflected IP is unexpected or from blocked/CN regions
    for sip in seen_ips:
        if sip not in (claude_ip, daily_ip):
            info = fetch_json(f"http://ip-api.com/json/{sip}?fields=status,countryCode,country,isp", timeout=4) or {}
            cc = str(info.get("countryCode") or "").upper()
            geo_txt = f"{info.get('country', '')} {info.get('isp', '')}".strip() or "未知归属"
            if cc in BLOCKED_COUNTRIES:
                return {
                    "ok": False,
                    "level": "alert",
                    "ip": sip,
                    "label": f"检测到泄漏 · {sip}",
                    "detail": f"STUN 暴露受限区真实公网 IP ({cc} · {geo_txt})",
                }
            return {
                "ok": False,
                "level": "warn",
                "ip": sip,
                "label": f"出口不一致 · {sip}",
                "detail": f"STUN 返回非当前代理 IP ({cc or '?'} · {geo_txt})",
            }

    stun_ip = seen_ips[0]
    if claude_ip and stun_ip == claude_ip:
        return {
            "ok": True,
            "level": "ok",
            "ip": stun_ip,
            "label": f"无泄漏 · {stun_ip}",
            "detail": "多路 STUN 与 Claude 静态出口完全一致",
        }
    return {
        "ok": True,
        "level": "ok",
        "ip": stun_ip,
        "label": f"无国内泄漏 · {stun_ip}",
        "detail": "多路 STUN 均经代理出口（浏览器建议保持防 WebRTC）",
    }


def main():
    arg = sys.argv[1].strip() if len(sys.argv) > 1 else ""
    manual = arg not in ("", "--daily")
    if manual and ("%" in arg or not normalized_ip(arg)):
        print(json.dumps({"ok": False, "error": "请输入有效的 IPv4 或 IPv6 地址"}))
        return

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
        f_exits = ex.submit(get_live_exits, False)
        f_dns_leak = ex.submit(probe_dns_leak)
        claude_ip, daily_ip, _ = f_exits.result()
        f_webrtc = ex.submit(probe_webrtc_leak, claude_ip, daily_ip)

        if arg == "--daily":
            target = daily_ip
        elif manual:
            target = normalized_ip(arg)
        else:
            target = claude_ip

        leaks = {
            "dns": f_dns_leak.result(),
            "webrtc": f_webrtc.result(),
            "manual": manual,
        }
        if not target:
            print(json.dumps({"ok": False, "leaks": leaks, "error": "无法获取目标出口 IP，请检查网络或手动输入 IP"}, ensure_ascii=False))
            return

        report = analyze_ip(target, claude_ip, daily_ip, leaks=leaks, cache_path=SOURCE_CACHE_PATH)
        report["leaks"] = leaks
    print(json.dumps(report, ensure_ascii=False))


if __name__ == "__main__":
    main()
