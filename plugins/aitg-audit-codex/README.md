# aitg-audit (Codex launcher)

> **Independent community tool. It is NOT an official OWASP project** and is not affiliated with or endorsed by the OWASP Foundation.

This folder is the Codex build of the `aitg-audit` plugin. Codex finds it through `.agents/plugins/marketplace.json`. It launches the same Docker image as the Claude Code plugin in `plugins/aitg-audit`, and mounts the folder Codex was started in (or `AITG_PROJECT_DIR`) read-only.

```bash
codex plugin marketplace add https://github.com/ravikiran-dhulipala/aitg-audit-mcp
codex plugin add aitg-audit@aitg-tools
```

See the main README for usage, environment variables and the Windows notes.
