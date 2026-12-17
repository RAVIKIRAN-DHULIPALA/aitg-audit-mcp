# aitg-audit plugin

> **Independent community tool. It is NOT an official OWASP project** and is not affiliated with, endorsed by, or maintained by the OWASP Foundation. It checks against the publicly available OWASP AI Testing Guide (CC BY-SA 4.0).

This plugin launches the `aitg-audit-mcp` Docker image with the current project mounted read-only. It needs Docker, and the image should be pulled in advance.

- Claude Code: `/plugin marketplace add ravikiran-dhulipala/aitg-audit-mcp` then `/plugin install aitg-audit@aitg-tools`
- Codex: `codex plugin marketplace add https://github.com/ravikiran-dhulipala/aitg-audit-mcp` then `codex plugin add aitg-audit@aitg-tools`

See the main README for target configuration, background jobs (`audit_status`) and the notes on Codex and Windows.
