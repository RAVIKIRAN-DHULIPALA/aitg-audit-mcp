# aitg-audit (Codex launcher)

> **Independent community tool. It is NOT an official OWASP project** and is not affiliated with or endorsed by the OWASP Foundation.

This folder is the Codex build of the `aitg-audit` plugin. Codex finds it through `.agents/plugins/marketplace.json`. It launches the same Docker image as the Claude Code plugin in `plugins/aitg-audit`, and mounts the folder Codex was started in (or `AITG_PROJECT_DIR`) read-only.

```bash
codex plugin marketplace add https://github.com/ravikiran-dhulipala/aitg-audit-mcp
codex plugin add aitg-audit@aitg-tools
```

## What's included

- **MCP server:** all `aitg_*` and `audit_*` tools.
- **Skills:** `ai-security-audit` (audit workflow and authorization rules) and `remediate-findings` (fix and re-check). They are identical to the Claude Code plugin's skills.

There are no commands, agents or hooks in this build. OpenAI's plugin directory doesn't accept plugins with hooks, so **Codex doesn't ask you to confirm before a live test**. The skill tells Codex to confirm authorization, and the server refuses any live test without `authorized: true`. Keep `audit_run` and `audit_dynamic_test` on manual approval in Codex if you want a hard stop.

See the main README for usage, environment variables and the Windows notes.
