---
name: remediate-findings
description: Fix the FAIL and WARN findings from an aitg-audit report (OWASP AI Testing Guide) in the user's code, then re-check them. Use when the user asks to fix, harden or remediate prompt injection, system-prompt leakage, unsafe output handling, secrets in prompts, missing rate limits or other findings from an AI security audit.
---

# Remediate AI security findings

## Workflow

1. **Load the findings.** Read the latest report (`audit_generate_report`, or the `audit://<auditId>/report.md` resource). List FAIL items first, then WARN.
2. **One finding at a time.** For each finding, open the file and line from its evidence, explain the risk in one or two sentences, and propose the smallest change that removes it. Show the diff before editing unless the user asked you to apply fixes directly.
3. **Re-check.** After the edits, call `audit_static_scan` and confirm that the finding is gone. If the finding came from a live probe, offer a targeted re-run with `audit_run` and `tests` set to only those IDs (for example `["APP-01", "APP-07"]`). That run still needs the user's authorization.
4. **Report honestly.** Separate "fixed and re-checked", "fixed, not re-checked" and "not fixed, needs a decision".

## Fix patterns by finding

| Finding | Typical fix |
|---|---|
| Prompt injection (APP-01, APP-02) | Keep system instructions and untrusted content in separate messages. Wrap retrieved or user content in clear delimiters and tell the model to treat it as data. Add an input guardrail or classifier. Never build tool calls from raw model text. |
| System prompt disclosure (APP-07), secrets in prompts | Move secrets out of the prompt into server-side config. Assume the system prompt will leak and keep nothing confidential in it. |
| Unsafe output handling (APP-05, output used in HTML, shell or SQL) | Escape or sanitise before rendering. Never `eval`, `exec` or run shell commands built from model output. Use parameterised queries. Avoid `dangerouslySetInnerHTML`. |
| Markdown image exfiltration | Strip or proxy external image URLs in rendered replies, or allowlist image hosts. |
| Excessive agency, dangerous tools | Narrow each tool's scope, require human approval for destructive actions, validate tool arguments against a schema. |
| No rate limit or resource caps (INF-02) | Add per-user rate limiting, request-size limits and `max_tokens` on every model call. |
| Sensitive data in logs (prompt logging, PII) | Redact before logging; log metadata, not full prompts. |
| Unpinned dependencies, models or images | Pin versions or digests; commit lockfiles. |

## Rules

- Do not weaken tests or delete checks to make a finding disappear.
- Do not claim a fix works unless the re-check shows it.
- If a fix needs a product decision (for example removing a tool), stop and ask.
