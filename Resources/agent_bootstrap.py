#!/usr/bin/env python3
"""
ClaudeGuard Read-Only Full Onboarding Diagnostic (for AI Agents & CLI users).

Strictly READ-ONLY: never modifies or deletes any file, setting, or Keychain entry.
Runs in parallel:
  1. System 10-item anti-leak check & local network scheme recognition (probe.py)
  2. Deep IP-Checkup on Claude exit (+ Daily exit if separated) + DNS/WebRTC leak probes (ip_check.py)
  3. Read-only residual environment audit (env_audit.py)
Then synthesizes a prioritized "what's left to clean / what else to do" checklist.
"""

import argparse
import concurrent.futures
import json
import os
import subprocess
import sys
from datetime import datetime

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)
import env_audit  # noqa: E402
import ip_check  # noqa: E402


def _run_json_script(script_name, args=None, timeout=25):
    cmd = [sys.executable, os.path.join(SCRIPT_DIR, script_name)] + list(args or [])
    try:
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
        if res.returncode == 0 and res.stdout.strip():
            return json.loads(res.stdout)
    except Exception as e:
        return {"ok": False, "error": str(e)}
    return {"ok": False, "error": f"{script_name} failed"}


def build_todo_actions(probe_data, claude_ip_report, daily_ip_report, audit_data):
    """Split findings strictly into MUST-DO blockers vs optional notes (no perpetual nagging)."""
    must_do = []
    optional_notes = []

    # 1. System anti-leak MUST-DO items from probe.py
    shields = (probe_data or {}).get("shields") or []
    for s in shields:
        if s.get("level") == "ok":
            continue
        name = s.get("name") or ""
        detail = s.get("detail") or ""
        advisory = bool(s.get("advisory"))
        entry = {
            "priority": "P0" if s.get("level") == "alert" else "P1",
            "category": "系统防漏",
            "title": f"处理「{name}」异常",
            "reason": detail,
            "requires_confirm": True,
        }
        if advisory and s.get("id") != "tz":
            optional_notes.append(entry)
        else:
            must_do.append(entry)

    # 2. IP quality & DNS/WebRTC leak findings
    if isinstance(claude_ip_report, dict) and claude_ip_report.get("ok"):
        leaks = claude_ip_report.get("leaks") or {}
        dns_l = leaks.get("dns") or {}
        rtc_l = leaks.get("webrtc") or {}
        if dns_l.get("level") == "alert":
            must_do.append({
                "priority": "P0",
                "category": "防漏实测",
                "title": "修复 DNS 国内泄漏",
                "reason": dns_l.get("detail") or "DNS 解析暴露受限地区",
                "requires_confirm": True,
            })
        if rtc_l.get("level") == "alert":
            must_do.append({
                "priority": "P0",
                "category": "防漏实测",
                "title": "修复 WebRTC 真实 IP 泄漏",
                "reason": rtc_l.get("detail") or "UDP STUN 暴露受限地区真实 IP",
                "requires_confirm": True,
            })

        ck = claude_ip_report.get("checkup") or {}
        score = claude_ip_report.get("score")
        if score is not None and score < 50:
            must_do.append({
                "priority": "P0",
                "category": "IP 质量",
                "title": "更换当前 Claude 出口 IP",
                "reason": f"当前评分仅 {score}/100（{claude_ip_report.get('verdict', '')}）：{claude_ip_report.get('summary', '')}",
                "requires_confirm": True,
            })
        elif score is not None and score < 70:
            must_do.append({
                "priority": "P1",
                "category": "IP 质量",
                "title": "建议更换更干净的 Claude 出口 IP",
                "reason": f"当前评分 {score}/100（{claude_ip_report.get('verdict', '')}）：{claude_ip_report.get('summary', '')}",
                "requires_confirm": True,
            })
        elif ck.get("openresproxy") or ck.get("greynoise_noise"):
            notes = []
            if ck.get("openresproxy"):
                notes.append("OpenResProxy 实时命中住宅代理流")
            if ck.get("greynoise_noise"):
                notes.append(f"GreyNoise 观测到扫描噪声 ({ck.get('greynoise_last_seen') or '近期'})")
            optional_notes.append({
                "priority": "P2",
                "category": "IP 观察",
                "title": "当前出口可用，后续可留意此信号",
                "reason": "；".join(notes),
                "requires_confirm": False,
            })

        if not (probe_data or {}).get("expected_ip"):
            must_do.append({
                "priority": "P1",
                "category": "监控配置",
                "title": "在 ClaudeGuard 设置页锁定当前预期出口 IP",
                "reason": "锁定后一旦出口漂移会立即弹窗告警",
                "requires_confirm": True,
            })
    else:
        must_do.append({
            "priority": "P0",
            "category": "网络连通",
            "title": "先确认代理已连接并可访问 Claude 出口",
            "reason": (claude_ip_report or {}).get("error") or "无法获取当前 Claude 出口 IP",
            "requires_confirm": False,
        })

    # 3. Residual cleanup findings: ONLY device-keys is a must-do warning for account switchers; rest are optional!
    items = (audit_data or {}).get("items") or []
    rec_left = [it for it in items if it.get("tier") == "recommended" and it.get("exists")]
    opt_left = [it for it in items if it.get("tier") == "optional" and it.get("exists")]
    has_dk = bool(((audit_data or {}).get("summary") or {}).get("has_device_keys"))
    if has_dk:
        must_do.append({
            "priority": "P0",
            "category": "换号清理",
            "title": "检测到持久跨号设备密钥 Claude Code-device-keys",
            "reason": "若准备换新号必须先清理（当前号正常在用则切勿清理）",
            "requires_confirm": True,
        })
    if rec_left:
        names = "、".join(f"{it['title']}({it['size_text']})" for it in rec_left)
        optional_notes.append({
            "priority": "P2",
            "category": "仅换号时",
            "title": "当前号正常在用无需清理；仅换号时再按需处理",
            "reason": f"扫描到 {len(rec_left)} 项：{names}（清理前须先备份并保护 Skills/Plugins/Memory/MCP）",
            "requires_confirm": True,
        })
    if opt_left:
        names = "、".join(f"{it['title']}({it['size_text']})" for it in opt_left)
        optional_notes.append({
            "priority": "P2",
            "category": "可选整理",
            "title": "可选核对项（不影响当前正常使用）",
            "reason": f"发现 {len(opt_left)} 项：{names}",
            "requires_confirm": True,
        })

    order = {"P0": 0, "P1": 1, "P2": 2}
    must_do.sort(key=lambda x: order.get(x["priority"], 9))
    optional_notes.sort(key=lambda x: order.get(x["priority"], 9))
    return must_do, optional_notes


def evaluate_suitability(probe_data, claude_ip_report, must_do):
    """Give a direct, unambiguous yes/caution/no verdict on whether current environment is suitable."""
    p0 = [x for x in must_do if x["priority"] == "P0"]
    p1 = [x for x in must_do if x["priority"] == "P1"]
    score = (claude_ip_report or {}).get("score") if isinstance(claude_ip_report, dict) else None
    ck = (claude_ip_report or {}).get("checkup") or {} if isinstance(claude_ip_report, dict) else {}
    passed = (probe_data or {}).get("passed", 0)
    total = (probe_data or {}).get("total", 0)

    if p0 or not isinstance(claude_ip_report, dict) or not claude_ip_report.get("ok") or (score is not None and score < 50):
        top_reason = p0[0]["title"] if p0 else "出口不可达或存在高危风险"
        return {
            "suitable": False,
            "level": "alert",
            "badge": "❌ 目前不适合使用",
            "verdict": "目前不适合使用",
            "reason": f"存在 {len(p0)} 项必须立即处理的高危问题（首要：{top_reason}），请先修复后再登录或重度使用 Claude。",
            "must_do_count": len(must_do),
        }
    if p1 or (score is not None and score < 70):
        top_reason = p1[0]["title"] if p1 else f"出口评分偏低 ({score}/100)"
        return {
            "suitable": False,
            "level": "warn",
            "badge": "⚠️ 谨慎可用（需先处理必做项）",
            "verdict": "谨慎可用",
            "reason": f"仍有 {len(must_do)} 项建议先完成的防漏/IP 优化（首要：{top_reason}），处理完即可安心使用。",
            "must_do_count": len(must_do),
        }
    score_txt = f"{score}/100 {ck.get('tier_icon', '')} {ck.get('tier_name', '')}".strip() if score is not None else "正常"
    return {
        "suitable": True,
        "level": "ok",
        "badge": "✅ 目前适合使用",
        "verdict": "目前适合使用",
        "reason": f"全部必须防漏项已就绪（{passed}/{total} 通过），Claude 出口质量 {score_txt} 且 DNS/WebRTC 无泄漏，可以直接正常使用。",
        "must_do_count": 0,
    }


def render_markdown(report):
    suit = report.get("suitability") or {}
    lines = [
        "# ClaudeGuard 全量只读体检报告",
        f"- 检测时间：{report['checked_at']}（100% 只读，未修改或删除任何文件/钥匙串）",
        f"- 安装状态：{'已安装 /Applications/ClaudeGuard.app' if report['app_installed'] else '尚未安装到 /Applications/ClaudeGuard.app'}",
        "",
        f"## 总体结论：{suit.get('badge', '—')}",
        f"- {suit.get('reason', '')}",
        "",
        "## 一、IP 质量深度分析",
    ]
    for label, r in (("Claude 出口", report.get("claude_ip")), ("日常分流出口", report.get("daily_ip"))):
        if not r:
            continue
        if not r.get("ok"):
            lines.append(f"- **{label}**：探测失败（{r.get('error', '未知错误')}）")
            continue
        ck = r.get("checkup") or {}
        lines.append(
            f"- **{label} `{r.get('ip')}`**（{r.get('country', '?')} {r.get('country_code', '')} · {r.get('asn', '')} {r.get('isp', '')}）"
        )
        lines.append(
            f"  - 综合评分：**{r.get('score', '—')}/100 {ck.get('tier_icon', '')} {ck.get('tier_name', '')}** `{ck.get('tier_bar', '')}`（{r.get('verdict', '')}）"
        )
        lines.append(
            f"  - 类型判定：**{ck.get('ip_type', '未知')}**（把握：{ck.get('confidence', '低')}）· BGP `{ck.get('bgp_prefix') or '—'}` · 同段在线 `{ck.get('c24_responding_pct', '—')}%`"
        )
        lines.append(f"  - 关键发现：{r.get('summary', '无明显异常')}")
        leaks = r.get("leaks") or {}
        if leaks:
            dl = leaks.get("dns") or {}
            wl = leaks.get("webrtc") or {}
            lines.append(f"  - 防漏实测：DNS={dl.get('label', '—')} ｜ WebRTC={wl.get('label', '—')}")

    probe = report.get("probe") or {}
    scheme = probe.get("scheme") or {}
    lines.extend([
        "",
        "## 二、本地网络方案与 10 项系统防漏",
        f"- 识别方案：**{scheme.get('name', '未知')}**（{scheme.get('tag', '')} · {scheme.get('suitability', '')}）— {scheme.get('advice', '')}",
        f"- 防漏得分：{probe.get('passed', 0)}/{probe.get('total', 0)} 项通过",
    ])
    for s in probe.get("shields") or []:
        if s.get("level") != "ok":
            tag = "建议" if s.get("advisory") else s.get("level", "")
            lines.append(f"  - [{tag}] {s.get('name')}：{s.get('detail')}")

    audit = report.get("env_audit") or {}
    lines.extend([
        "",
        "## 三、本地环境残留审计（只读 · 未删除任何内容）",
        "- 永久保护资产（严禁删除）：" + "、".join(
            f"{p['label']}({p['size_text']})" for p in (audit.get("protected") or []) if p.get("exists")
        ),
    ])
    hits = [it for it in (audit.get("items") or []) if it.get("exists")]
    if hits:
        for it in hits:
            lines.append(f"- [{it.get('risk_label', '')}] **{it.get('title')}**（{it.get('size_text', '')}）：{it.get('desc', '')}")
    else:
        lines.append("- 未扫描到常见旧环境残留，非常干净。")

    lines.extend(["", "## 四、必须处理的事项"])
    must_do = report.get("must_do") or []
    if must_do:
        for idx, t in enumerate(must_do, 1):
            lines.append(f"{idx}. **[{t['priority']} · {t['category']}] {t['title']}** — {t['reason']}")
    else:
        lines.append("- ✅ **无必须处理项**，当前环境已经就绪，可直接正常使用。")

    opt_notes = report.get("optional_notes") or []
    if opt_notes:
        lines.extend(["", "## 五、可选参考（非必须 · 不影响当前使用）"])
        for idx, t in enumerate(opt_notes, 1):
            lines.append(f"{idx}. **[{t['category']}] {t['title']}** — {t['reason']}")
    return "\n".join(lines)


def run_full_diagnostic(include_daily=True):
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
        f_probe = ex.submit(_run_json_script, "probe.py", ["--full"], 25)
        f_claude_ip = ex.submit(_run_json_script, "ip_check.py", [], 30)
        f_audit = ex.submit(env_audit.scan_environment)

        probe_data = f_probe.result()
        claude_ip = f_claude_ip.result()
        audit_data = f_audit.result()

    daily_ip = None
    if include_daily:
        net = (probe_data or {}).get("network") or {}
        c_addr = (claude_ip or {}).get("ip") or ((net.get("tun") or {}).get("ip"))
        d_addr = (net.get("daily") or {}).get("ip")
        if d_addr and d_addr != c_addr:
            daily_ip = _run_json_script("ip_check.py", ["--daily"], 30)

    must_do, optional_notes = build_todo_actions(probe_data, claude_ip, daily_ip, audit_data)
    suitability = evaluate_suitability(probe_data, claude_ip, must_do)
    report = {
        "ok": True,
        "read_only": True,
        "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "app_installed": os.path.isdir("/Applications/ClaudeGuard.app"),
        "suitability": suitability,
        "probe": probe_data,
        "claude_ip": claude_ip,
        "daily_ip": daily_ip,
        "env_audit": audit_data,
        "must_do": must_do,
        "optional_notes": optional_notes,
        "todo_actions": must_do + optional_notes,
    }
    report["markdown"] = render_markdown(report)
    return report


def main():
    parser = argparse.ArgumentParser(description="ClaudeGuard Read-Only Full Onboarding Diagnostic")
    parser.add_argument("--markdown", action="store_true", help="Output human-readable Markdown instead of JSON")
    parser.add_argument("--no-daily", action="store_true", help="Skip secondary daily exit IP check")
    args = parser.parse_args()
    report = run_full_diagnostic(include_daily=not args.no_daily)
    if args.markdown:
        print(report["markdown"])
    else:
        print(json.dumps(report, ensure_ascii=False))


if __name__ == "__main__":
    main()
