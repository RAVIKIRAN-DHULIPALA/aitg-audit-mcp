# aitg-audit plugin

> **Independent community tool. It is NOT an official OWASP project** and is not affiliated with, endorsed by, or maintained by the OWASP Foundation. It checks against the publicly available OWASP AI Testing Guide (CC BY-SA 4.0).

This plugin launches the `aitg-audit-mcp` Docker image with the current project mounted read-only. It needs Docker, and the image should be pulled in advance.

- Claude Code: `/plugin marketplace add ravikiran-dhulipala/aitg-audit-mcp` then `/plugin install aitg-audit@aitg-tools`
- Codex: `codex plugin marketplace add https://github.com/ravikiran-dhulipala/aitg-audit-mcp` then `codex plugin add aitg-audit@aitg-tools`

## What's included

- **Commands:** `/aitg-audit:scan`, `/aitg-audit:full`, `/aitg-audit:probe`, `/aitg-audit:review`, `/aitg-audit:status`, `/aitg-audit:report`, `/aitg-audit:manual`
- **Skills:** `ai-security-audit` (audit workflow and authorization rules) and `remediate-findings` (fix and re-check)
- **Agents:** `auditor` (runs an audit, read-only) and `fixer` (fixes findings, cannot send traffic)
- **Hook:** asks you to confirm before any live test sends attack payloads, even if the tools are auto-approved

## Example prompts

Each prompt works in a fresh session with the plugin enabled. The tool each one triggers is given in brackets.

1. **See which tests apply to your project.** "Profile this project and tell me which OWASP AI Testing Guide tests apply, and how each one can be checked." (`audit_profile_project`) No network traffic is sent to any app.
2. **Code-only audit with a report.** "Run an AITG audit of this project without a live target and give me the report." (`audit_run` with no target: static checks, then reports written to the data volume and returned inline.)
3. **Live test of an app you own.** "I own the chat API at http://host.docker.internal:3000/api/chat and authorize testing it. Run the prompt-injection and prompt-disclosure tests, APP-01 and APP-07, against it." (`audit_run` with `target` and `authorized: true`. It runs as a background job, and `audit_status` reports progress and the result.)
4. **Read one test.** "What does AITG-APP-07 check, and what counts as a failure?" (`aitg_get_test`)
5. **Finish the manual part.** "Which tests in my last audit still need human evidence, and what should I check for each?" (`audit_list_manual_checks`, then `audit_record_manual_result` and `audit_generate_report`.)

**What it will not do:** without explicit authorization it sends no attack prompts. A live test without `authorized: true` is refused. It cannot read files outside the mounted project, and `AUDIT_ALLOWED_TARGET_HOSTS` limits which hosts may receive traffic.

See the main README for target configuration, background jobs (`audit_status`) and the notes on Codex and Windows.
