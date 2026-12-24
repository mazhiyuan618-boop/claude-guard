---
name: claude-guard-setup
description: One-click install ClaudeGuard on macOS, analyze Claude/daily exit IP quality (true vs fake residential, GreyNoise, OpenResProxy, DNS/WebRTC leaks), audit remaining local Claude environment residuals read-only, and produce a prioritized next-steps checklist before asking for confirmation.
---

# ClaudeGuard One-Click Agent Setup & Audit Skill

When the user asks to install `ClaudeGuard` and check their IP quality, uncleaned environment residuals, and next steps on macOS:

1. Read and strictly follow `AGENT-INSTALL.md` at the repository root.
2. Never delete or modify user files, settings, browser databases, or macOS Keychain entries without explicit per-item user confirmation.
3. Build and launch `/Applications/ClaudeGuard.app` using `./build.sh && open -a /Applications/ClaudeGuard.app`.
4. Run the strictly read-only onboarding diagnostic:
   ```bash
   python3 Resources/agent_bootstrap.py --markdown
   ```
5. Present a clear, plain-language Chinese report covering:
   - Installation verification
   - Deep IP quality verdict (True vs Fake Residential vs Datacenter, GreyNoise, OpenResProxy, `/24` density, DNS/WebRTC leaks)
   - Remaining uncleaned local residuals by risk tier (clearly warning NOT to wipe active credentials if the user's current account is healthy, and confirming Skills/Plugins/Memory/MCP remain protected)
   - Prioritized next actions (`P0` / `P1` / `P2`) and ask the user which actions they want executed next.
