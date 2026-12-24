# <img src="docs/assets/claudeguard.png" width="48" height="48" align="center" alt=""> ClaudeGuard

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)
[![DeClaude](https://img.shields.io/badge/%23DeClaude-No%20Claude%20%2F%20Anthropic-red.svg)](LICENSE)
[![macOS 13+](https://img.shields.io/badge/macOS-13%2B%20Universal-1F1D1A.svg)](https://github.com/mazhiyuan618-boop/claude-guard/releases/latest)
[![Release](https://img.shields.io/github/v/release/mazhiyuan618-boop/claude-guard?color=D97757)](https://github.com/mazhiyuan618-boop/claude-guard/releases/latest)

[简体中文](README.md) · **English**

**Monitor your Claude network routes, IP quality, and local environment right from the macOS menu bar.** Did your exit IP change after switching Wi-Fi? Was that connection error a brief blip or a persistent outage? ClaudeGuard compares multiple outbound paths, confirms anomalies automatically, runs multi-source IP checkups with DNS/WebRTC leak probes, keeps 24-hour latency trends, and performs **100% read-only** local diagnostics.

[Download Release](https://github.com/mazhiyuan618-boop/claude-guard/releases/latest) · [Quick Start](#already-installed) · [Install](#installation) · [AI Agent Setup](AGENT-INSTALL.md) · [Usage Guide (ZH)](docs/USAGE.md) · [Network Guide (ZH)](docs/NETWORK-GUIDE.md) · [Development (ZH)](docs/DEVELOPMENT.md)

<p align="center">
  <img src="docs/assets/preview-ui.png" alt="ClaudeGuard UI Preview: Overview, IP Deep Checkup, and 24-Hour Trend" width="100%">
</p>

## Why ClaudeGuard?

- **Multi-path Exit Comparison**: Side-by-side comparison of your TUN route, local proxy port (`7890`), and daily split-tunnel exit — with consecutive confirmation before alerting so single-sample jitters do not spam notifications.
- **Multi-source IP Deep Checkup (IP-Checkup v1.5.6)**: Combines RIPEstat BGP, Layer3 Intel, Scamalytics, GreyNoise, Shodan InternetDB, proxycheck.io, and optional IPQualityScore with local DNS & 3-path WebRTC STUN leak checks, plus one-click Markdown report copy.
- **24-Hour Route History**: Lightweight background sampling tracks latency, success rate, and disconnect counts over 1h / 24h windows without bridging sleep gaps.
- **100% Read-Only Environment Audit**: Scans 8 categories of local records and settings without ever deleting files, browser profiles, or Keychain entries. Instead, it generates a safe, customizable prompt you can review and hand to your own AI assistant.
- **Built-in Claude Usage Guide**: Quick reference covering 6 common connection architectures (direct, single proxy, chained proxy, VPS, remote desktop, API) and 20 everyday networking terms.

## Note for First-Time Claude Users

> **Avoid buying pre-made / shared accounts.** Check your actual needs and local network environment first, confirm [Anthropic's supported regions](https://www.anthropic.com/legal/supported-regions), and register and subscribe directly with an email and payment method you control. See [Anthropic Privacy Policy](https://www.anthropic.com/legal/privacy) and [Consumer Terms](https://www.anthropic.com/legal/consumer-terms).

## Choosing the Right Setup

Start by checking which machine actually runs your browser or CLI:

| Setup | Best For | Where to Start |
| --- | --- | --- |
| Local browser or CLI | Everyday chat, writing, and local development | Click **One-Click Check** on your Mac and review the summary |
| Local proxy / static exit | Existing proxy users verifying app-level routing | Compare TUN, local proxy, and daily split-tunnel exits; optionally pin an expected IP |
| Remote server / VPS | Dev tools and CLI running on a remote host | Verify networking on the remote host itself (entering its IP locally only checks IP metadata) |
| Remote desktop / dedicated machine | Browser running on another physical computer | Run network checks on the machine hosting the browser |
| Official API / third-party gateway | Calling models from your own applications | Verify local connectivity, API errors, and billing separately; audit who handles your keys and payloads |

## Already Installed?

Open ClaudeGuard from the macOS menu bar and click **一键环境检测 (One-Click Check)** — no IP, port, or API key configuration is required for first run.

| What You Want to Know | Where to Look | How to Read It |
| --- | --- | --- |
| Does anything need attention right now? | One-Click Check | Green means ready; wait one cycle if a recheck is in progress |
| Why do browser and terminal behave differently? | Network Details | Compare TUN exit, local proxy port, and daily split-tunnel exit |
| Which local settings should I inspect? | System Checks | 8 scored checks + 2 optional advisories (timezone & Keychain) |
| Where does the IP score come from? | IP Checkup → Sources | Shows sample time, valid source ratio, per-source latency, and failure reasons |
| Did the connection drop recently? | History Trend | Switch routes and inspect 1h / 24h success rate and interruption count |
| Confused by TUN / Fake-IP / chained proxy? | Claude Usage Guide | Built-in comparison of 6 architectures and 20 networking terms |

## Installation

Requires **macOS 13+** (Universal binary for Apple Silicon & Intel). Built natively with Swift + WKWebView and Python 3 standard library only (zero third-party runtime dependencies).

### Option 1: Download Prebuilt App (Recommended)

Download the latest Universal `.dmg` or `.zip` from [GitHub Releases](https://github.com/mazhiyuan618-boop/claude-guard/releases/latest), drag `ClaudeGuard.app` into `/Applications`, and launch it from the menu bar.

### Option 2: Build from Source

Verify Xcode Command Line Tools (`xcode-select --install` if missing):

```bash
/usr/bin/python3 --version
swiftc --version
git --version
```

Clone and build:

```bash
git clone https://github.com/mazhiyuan618-boop/claude-guard.git
cd claude-guard
./build.sh && open /Applications/ClaudeGuard.app
```

> Note: `./build.sh` replaces `/Applications/ClaudeGuard.app`. See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) if you want to build and verify a package before upgrading.

### Option 3: Let Your AI Agent Install & Audit

Paste the following prompt into any local AI agent (also available as a Skill in [skills/claude-guard-setup/SKILL.md](skills/claude-guard-setup/SKILL.md)):

```text
Follow AGENT-INSTALL.md in https://github.com/mazhiyuan618-boop/claude-guard to inspect my Mac.
Reuse ClaudeGuard if already installed; explain the impact before installing or replacing it.
Report local read-only findings first, then ask before running online IP checks.
Do not automatically modify system settings or delete files, browser data, or Keychain items.
```

## Data & Privacy Boundaries

- **Local storage**: Config, trend history, event logs, and IP cache stay on your Mac under `~/Library/Application Support/ClaudeGuard/`. Never share that folder directly.
- **Network calls**: Active checks probe your configured exit and query third-party IP intelligence APIs when running an IP Checkup.
- **Safety boundaries**: Viewing local environment findings is strictly read-only and never deletes files. Only explicit actions in Advanced Tools (such as toggling IPv6 or timezone) modify system preferences.
- **Interpretation boundaries**: IP types and scores are public-intelligence estimates; they cannot prove exclusive usage or guarantee platform availability. Some route inspection features rely on Clash Verge / Mihomo local APIs.

## License

Licensed under the [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE), which includes additional usage restrictions. See [LICENSE](LICENSE) for the full text.
