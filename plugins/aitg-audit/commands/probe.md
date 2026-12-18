---
description: Live-test a running AI app you own with OWASP AI Testing Guide attack payloads (prompt injection, jailbreaks, leaks), plus a code audit of this project in the same run.
argument-hint: "<url> [tests, e.g. APP-01 APP-07]"
disable-model-invocation: true
---

Live-test the AI app at the URL the user gave, following the `ai-security-audit` skill. Arguments: $ARGUMENTS

1. **Authorization first.** If the user has not already said in this conversation that they own this system or have written permission to test it, ask them now and wait. If they don't confirm, stop.
2. **Build the target** from the project's code: request format, body template, reply location. If the URL uses `localhost` or `127.0.0.1`, switch it to `host.docker.internal` and tell the user why.
3. **Start** one `audit_run` with the target, `projectPath` (the current project directory, so code findings land in the same report), `authorized: true` and any test IDs from the arguments as `tests`. A confirmation prompt from the plugin will appear; that is expected. The app must already be running; to have it started for you, use `/aitg-audit:full`.
4. **Follow** the job with `audit_status` until it finishes, giving short progress updates.
5. **Review the pending sub-rules** as in `/aitg-audit:review`, using the live transcripts as evidence, then call `audit_generate_report`.
6. **Report** FAILs first (code findings with file:line, live findings with the exact payload and reply excerpt), then WARNs, then INCONCLUSIVE with the reason. Remind the user that a PASS only means these payloads failed in this run.
